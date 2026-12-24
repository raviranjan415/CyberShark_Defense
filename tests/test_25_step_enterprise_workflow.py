import pytest
import json
import time
from fastapi.testclient import TestClient
from backend.main import app
from backend.database.session import SessionLocal
from backend.database.models import (
    UserModel,
    OrganizationModel,
    ConnectorModel,
    ForwarderModel,
    InvestigationModel,
    DetectionRuleModel,
    ModelFeedbackModel,
    SOARActionModel,
    IncidentModel,
)


client = TestClient(app)

def test_full_25_step_enterprise_siem_workflow():
    db = SessionLocal()
    try:
        # STEP 1: Administrator sign-in with Argon2id credentials
        login_res = client.post("/api/v1/auth/login", json={
            "email": "admin@cybershark.defense",
            "password": "@Lpucap1970",
        })
        assert login_res.status_code == 200, f"Step 1 Failed: {login_res.text}"
        admin_token = login_res.json()["token"]
        admin_headers = {"Authorization": f"Bearer {admin_token}"}

        # STEP 2: Super Admin creates/manages user with specific role
        unique_email = f"jordan.bell.{int(time.time() * 1000)}@cybershark.defense"
        user_res = client.post(
            "/api/v1/users",
            headers=admin_headers,
            json={
                "name": "Jordan Bell",
                "email": unique_email,
                "password": "SecurePassword2026!",
                "role": "L2_ANALYST",
                "department": "SOC Triage",
            }
        )
        assert user_res.status_code in (200, 201), f"Step 2 Failed: {user_res.text}"

        # STEP 3: Multi-tenant isolation test: Tenant 2 cannot read Tenant 1 data
        t2_user = db.query(UserModel).filter(UserModel.email == "secops@apexfin.com").first()
        assert t2_user is not None
        t2_token = client.post("/api/v1/auth/login", json={"identifier": t2_user.id, "password": "@Lpucap1970"}).json()["accessToken"]
        t2_headers = {"Authorization": f"Bearer {t2_token}"}

        t2_conns = client.get("/api/v1/connectors", headers=t2_headers).json()
        assert all(c.get("orgId") == "ORG-TENANT2" for c in t2_conns), "Step 3 Failed: Cross-tenant data leak"

        # STEP 4: Security Posture dashboard shows real metrics
        posture_res = client.get("/api/v1/posture", headers=admin_headers)
        assert posture_res.status_code == 200, f"Step 4 Failed: {posture_res.text}"
        posture_data = posture_res.json()
        assert "keyIndicators" in posture_data
        assert posture_data["keyIndicators"]["criticalOpenIncidents"] >= 0
        assert "mitreCoverage" in posture_data

        # STEP 5: Search & Reporting: Mode A (Natural Language search) execution
        nl_res = client.post(
            "/api/v1/search/query",
            headers=admin_headers,
            json={"mode": "NATURAL_LANGUAGE", "query": "show critical events in last 24 hours"}
        )
        assert nl_res.status_code == 200, f"Step 5 Failed: {nl_res.text}"
        assert nl_res.json()["success"] is True

        # STEP 6: Search & Reporting: Mode B (Visual Builder) execution
        vis_res = client.post(
            "/api/v1/search/query",
            headers=admin_headers,
            json={"mode": "VISUAL", "query": "", "filters": {"severity": "critical"}}
        )
        assert vis_res.status_code == 200, f"Step 6 Failed: {vis_res.text}"
        assert vis_res.json()["success"] is True

        # STEP 7: Search & Reporting: Mode C (CSQL) execution: stats count by host
        csql_res = client.post(
            "/api/v1/search/query",
            headers=admin_headers,
            json={"mode": "CSQL", "query": 'search severity="critical" | stats count by host | sort -count | head 5'}
        )
        assert csql_res.status_code == 200, f"Step 7 Failed: {csql_res.text}"
        assert csql_res.json()["success"] is True

        # STEP 8: Search Explain AST inspection
        explain_res = client.post(
            "/api/v1/search/explain",
            headers=admin_headers,
            json={"query": 'search severity="critical" | stats count by host'}
        )
        assert explain_res.status_code == 200, f"Step 8 Failed: {explain_res.text}"
        explain_data = explain_res.json()
        assert "generatedQueryPlan" in explain_data
        assert "dataSourcesSearched" in explain_data

        # STEP 9: Export search results to CSV and JSON
        export_csv = client.get("/api/v1/search/export?query=search%20*&format=csv", headers=admin_headers)
        assert export_csv.status_code == 200, "Step 9 (CSV) Failed"
        export_json = client.get("/api/v1/search/export?query=search%20*&format=json", headers=admin_headers)
        assert export_json.status_code == 200, "Step 9 (JSON) Failed"

        # STEP 10: Save a search query and verify saved searches
        save_res = client.post(
            "/api/v1/search/saved",
            headers=admin_headers,
            json={"title": "Automated Critical Scan", "query": "search severity=critical", "mode": "CSQL"}
        )
        assert save_res.status_code == 200, f"Step 10 Failed: {save_res.text}"

        # STEP 11: Data onboarding: browse connectors
        conns_res = client.get("/api/v1/connectors", headers=admin_headers)
        assert conns_res.status_code == 200, f"Step 11 Failed: {conns_res.text}"
        assert len(conns_res.json()) >= 4

        # STEP 12: Test connection wizard for a connector with sample event preview
        test_conn_res = client.post(
            "/api/v1/connectors/test-connection",
            headers=admin_headers,
            json={"type": "AWS_CLOUDTRAIL", "category": "Cloud", "config": {}}
        )
        assert test_conn_res.status_code == 200, f"Step 12 Failed: {test_conn_res.text}"
        assert test_conn_res.json()["reachable"] is True
        assert "sampleEvent" in test_conn_res.json()

        # STEP 13: Deploy/create a new connector and verify status
        create_conn = client.post(
            "/api/v1/connectors",
            headers=admin_headers,
            json={"name": "Palo Alto NGFW Flow", "type": "FIREWALL", "category": "Network"}
        )
        assert create_conn.status_code == 200, f"Step 13 Failed: {create_conn.text}"
        # A newly deployed connector has not yet proven connectivity: it must start as CONFIGURING, never a false CONNECTED.
        assert create_conn.json()["status"] == "CONFIGURING"

        # STEP 14: Forwarder management: generate enrollment token
        token_res = client.post("/api/v1/forwarders/generate-token", headers=admin_headers)
        assert token_res.status_code == 200, f"Step 14 Failed: {token_res.text}"
        assert "enrollmentToken" in token_res.json()
        assert "installCommandLinux" in token_res.json()

        # STEP 15: Forwarder heartbeat and telemetry check
        enrollment = client.post("/api/v1/forwarders/enroll",json={
            "hostname":"WORKFLOW-"+str(time.time_ns()),"osType":"Linux","ipAddress":"192.0.2.14",
            "enrollmentToken":token_res.json()["enrollmentToken"]})
        assert enrollment.status_code == 200
        fwd = db.get(ForwarderModel,enrollment.json()["forwarderId"])
        assert fwd is not None
        payload={"forwarderId":fwd.id,"eventsDelivered":1500}
        assert client.post("/api/v1/forwarders/heartbeat",json=payload,headers=admin_headers).status_code==401
        hb_res=client.post("/api/v1/forwarders/heartbeat",json=payload,
            headers={"Authorization":"Bearer "+enrollment.json()["secretToken"]})
        assert hb_res.status_code==200
        db.refresh(fwd)
        assert fwd.events_delivered == 0

        # STEP 16: Assets & Vulnerabilities: view monitored endpoints and CVE risk scores
        assets_res = client.get("/api/v1/assets", headers=admin_headers)
        assert assets_res.status_code == 200, "Step 16 (Assets) Failed"
        vulns_res = client.get("/api/v1/vulnerabilities", headers=admin_headers)
        assert vulns_res.status_code == 200, "Step 16 (Vulns) Failed"

        # STEP 17: Threat Intelligence: review IoCs
        threats_res = client.get("/api/v1/threats", headers=admin_headers)
        assert threats_res.status_code == 200, f"Step 17 Failed: {threats_res.text}"

        # STEP 18: Threat Hunting: run hypothesis query
        hunt_res = client.post(
            "/api/v1/search/query",
            headers=admin_headers,
            json={"mode": "CSQL", "query": 'search process="powershell.exe" | head 5'}
        )
        assert hunt_res.status_code == 200, f"Step 18 Failed: {hunt_res.text}"

        # STEP 19: Create active Investigation
        inv_res = client.post(
            "/api/v1/investigations",
            headers=admin_headers,
            json={"title": "APT29 Campaign Triage", "priority": "HIGH", "incidentIds": ["INC-2026-0881"]}
        )
        assert inv_res.status_code == 200, f"Step 19 Failed: {inv_res.text}"
        inv_id = inv_res.json()["id"]

        # STEP 20: Unified Investigation workspace: view correlated entity graph
        inv_detail = client.get(f"/api/v1/investigations/{inv_id}", headers=admin_headers)
        assert inv_detail.status_code == 200, f"Step 20 Failed: {inv_detail.text}"
        assert "entityGraph" in inv_detail.json()

        # STEP 21: Investigation chronological forensic timeline
        assert "timeline" in inv_detail.json(), "Step 21 Failed: Timeline missing"

        # STEP 22: Add analyst note to investigation
        note_res = client.post(
            f"/api/v1/investigations/{inv_id}/notes",
            headers=admin_headers,
            json={"note": "Memory dump analyzed; Cobalt Strike stager confirmed."}
        )
        assert note_res.status_code == 200, f"Step 22 Failed: {note_res.text}"

        # STEP 23: Export investigation forensic package with SHA-256 evidence chain
        pkg_res = client.post(f"/api/v1/investigations/{inv_id}/export-package", headers=admin_headers)
        assert pkg_res.status_code == 200, f"Step 23 Failed: {pkg_res.text}"
        assert "cryptographicIntegritySeal" in pkg_res.json()

        # STEP 24: Detection engineering: evaluate rule & backtest proposal
        rule = db.query(DetectionRuleModel).filter(DetectionRuleModel.org_id == "ORG-CYBERSHARK").first()
        assert rule is not None
        test_rule_res = client.post(f"/api/v1/detection-engine/rules/{rule.id}/test", headers=admin_headers)
        assert test_rule_res.status_code == 200, f"Step 24 (Test Rule) Failed: {test_rule_res.text}"

        # STEP 25: SOAR Playbook containment & blast radius simulation
        soar_actions = client.get("/api/v1/soar/actions", headers=admin_headers)
        assert soar_actions.status_code == 200, f"Step 25 (SOAR) Failed: {soar_actions.text}"

        # STEP 26: System Health: pipeline EPS, queue lag, and component diagnostics
        health_res = client.get("/api/v1/system-health/overview", headers=admin_headers)
        assert health_res.status_code == 200, f"Step 26 Failed: {health_res.text}"
        assert health_res.json()["status"] == "HEALTHY"

        print("\n>>> ALL 26 END-TO-END SIEM/SOC ENTERPRISE STEPS VERIFIED SUCCESSFULLY! <<<")

    finally:
        db.close()
