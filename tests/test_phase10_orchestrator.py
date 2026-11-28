from fastapi.testclient import TestClient
from backend.main import app

client = TestClient(app)


def _headers(identifier: str):
    r = client.post("/api/v1/auth/login", json={"identifier": identifier, "password": "@Lpucap1970"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_orchestrator_rbac_and_tenant_isolation():
    # Unauthenticated -> 401
    assert client.post("/api/v1/orchestrator/plan", json={"incidentId": "INC-1"}).status_code == 401

    # L1 Analyst without INVESTIGATE_INCIDENTS -> 403
    l1_hdrs = _headers("CSDSL1_1014")
    assert client.post("/api/v1/orchestrator/plan", headers=l1_hdrs, json={"incidentId": "INC-1"}).status_code == 403

    # Create incident in ORG-CYBERSHARK
    l3_hdrs = _headers("CSDSL3_1012")
    inc = client.post(
        "/api/v1/incidents",
        headers=l3_hdrs,
        json={
            "title": "Suspected Ransomware on SRV-FINANCE-01",
            "severity": "critical",
            "summary": "File rename spike observed",
            "affectedAssetIds": ["SRV-FINANCE-01"],
            "attackerIps": ["198.51.100.24"],
        },
    )
    assert inc.status_code == 200
    inc_id = inc.json()["id"]

    # Tenant 2 cannot access ORG-CYBERSHARK incident -> 404
    t2_hdrs = _headers("CSDS_TENANT2_USER")
    assert client.post("/api/v1/orchestrator/plan", headers=t2_hdrs, json={"incidentId": inc_id}).status_code == 404


def test_orchestrator_full_7_component_workflow():
    l3_hdrs = _headers("CSDSL3_1012")
    inc = client.post(
        "/api/v1/incidents",
        headers=l3_hdrs,
        json={
            "title": "Brute Force & Suspicious Process Execution",
            "severity": "high",
            "summary": "Failed logins followed by encoded PowerShell",
            "affectedAssetIds": ["DESKTOP-001"],
            "attackerIps": ["198.51.100.24"],
        },
    ).json()
    inc_id = inc["id"]

    # Component A & B: Plan + Evidence Gap Intelligence
    plan_resp = client.post("/api/v1/orchestrator/plan", headers=l3_hdrs, json={"incidentId": inc_id})
    assert plan_resp.status_code == 200
    plan = plan_resp.json()
    assert "investigationQuestion" in plan
    assert len(plan["recommendedQueries"]) >= 1
    for gap in plan["missingEvidence"]:
        assert gap["missingTelemetryIsNotMalicious"] is True

    # Component C & D: Execute Autonomous Investigation + Escalation Recommendation
    exec_resp = client.post("/api/v1/orchestrator/execute", headers=l3_hdrs, json={"incidentId": inc_id})
    assert exec_resp.status_code == 200
    exec_data = exec_resp.json()
    assert exec_data["status"] == "COMPLETED"
    assert exec_data["recommendedEscalation"]["recommendedTier"] in ("L2_ANALYST", "L3_ANALYST", "SOC_MANAGER")

    # Component E: Response Readiness Verification (no evidence attached -> blocked)
    ready_resp = client.post(
        "/api/v1/orchestrator/readiness",
        headers=l3_hdrs,
        json={"incidentId": inc_id, "actionType": "ISOLATE_ENDPOINT", "targetEntity": "DESKTOP-001"},
    )
    assert ready_resp.status_code == 200
    assert ready_resp.json()["readyToExecute"] is False
    assert len(ready_resp.json()["blockers"]) >= 1

    # Component F: Controlled Learning (never auto-modifies rules)
    out_resp = client.post(
        "/api/v1/orchestrator/outcomes",
        headers=l3_hdrs,
        json={"incidentId": inc_id, "outcome": "FALSE_POSITIVE", "notes": "Verified admin script"},
    )
    assert out_resp.status_code == 200
    assert out_resp.json()["autoModifyProductionRules"] is False

    learn_resp = client.get("/api/v1/orchestrator/learning", headers=l3_hdrs)
    assert learn_resp.status_code == 200
    assert learn_resp.json()["autoRuleChangesPermitted"] is False

    # Component G: Efficiency Measurement
    eff_resp = client.get("/api/v1/orchestrator/efficiency", headers=l3_hdrs)
    assert eff_resp.status_code == 200
    assert eff_resp.json()["measuredIncidents"] >= 1
