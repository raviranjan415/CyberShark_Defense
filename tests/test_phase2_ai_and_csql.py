"""
Phase 2 Verification Suite A:
- Multi-Model AI Provider Management, Redaction, Fallback, Health Checks & Usage
- 6-Category Alert Fatigue Evaluation, Tuning vs Holdout Splits, Non-Alerted FN/TN & Confusion Metrics
- CSQL v2 Grammar (FROM events WHERE ... GROUP BY ... COUNT()), Autocomplete, 3-Mode Equivalence,
  Cursor Pagination, Cooperative Query Cancellation, and Nesting/Limit Guards.
"""

import json
import uuid
import datetime
from fastapi.testclient import TestClient

from backend.api.deps import hash_password
from backend.database.models import OrganizationModel, UserModel
from backend.database.seed_data import seed_database
from backend.database.session import SessionLocal
from backend.engine.event_store import event_store
from backend.main import app

client = TestClient(app)


def _setup_p2_users(tag: str):
    org_id = f"ORG-P2A-{tag}"
    pwd = "Phase2!StrongPassword99"
    adm_email = f"p2a_adm_{tag.lower()}@p2.local"
    l2_email = f"p2a_l2_{tag.lower()}@p2.local"

    db = SessionLocal()
    try:
        seed_database(db)
        if not db.query(OrganizationModel).filter_by(id=org_id).first():
            db.add(OrganizationModel(id=org_id, name=f"P2A Org {tag}", slug=f"p2a-{tag.lower()}", domain=f"p2a-{tag.lower()}.local", plan="ENTERPRISE", status="ACTIVE"))
        for uid, name, email, role, perms in [
            (f"USR-P2A-ADM-{tag}", "P2A Admin", adm_email, "ORG_ADMIN", ["VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "MANAGE_SETTINGS", "REVIEW_ALERTS", "SEARCH", "VIEW_EVENTS", "INVESTIGATE_INCIDENTS"]),
            (f"USR-P2A-L2-{tag}", "P2A L2", l2_email, "L2_ANALYST", ["VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "REVIEW_ALERTS", "SEARCH", "VIEW_EVENTS", "INVESTIGATE_INCIDENTS"]),
        ]:
            if not db.query(UserModel).filter_by(id=uid).first():
                db.add(UserModel(id=uid, org_id=org_id, name=name, email=email, password_hash=hash_password(pwd), role=role, department="SOC", status="ACTIVE", permissions=json.dumps(perms)))
        db.commit()
    finally:
        db.close()

    adm_tok = client.post("/api/v1/auth/login", json={"identifier": adm_email, "password": pwd}).json()["accessToken"]
    l2_tok = client.post("/api/v1/auth/login", json={"identifier": l2_email, "password": pwd}).json()["accessToken"]
    return org_id, {"Authorization": f"Bearer {adm_tok}"}, {"Authorization": f"Bearer {l2_tok}"}


def test_phase2_ai_providers_redaction_and_6cat_evaluation():
    tag = uuid.uuid4().hex[:6].upper()
    org_id, adm_hdrs, l2_hdrs = _setup_p2_users(tag)

    # 1. List seeded providers + configure custom provider with encrypted API key
    prov_list = client.get("/api/v1/ai/providers", headers=adm_hdrs)
    assert prov_list.status_code == 200, prov_list.text
    assert len(prov_list.json()["providers"]) >= 1
    assert "openai" in prov_list.json()["supportedProviders"]

    created = client.post(
        "/api/v1/ai/providers",
        headers=adm_hdrs,
        json={
            "providerType": "openai",
            "displayName": f"Primary OpenAI {tag}",
            "modelName": "gpt-4o-mini",
            "apiKey": "sk-test-secret-1234567890abcdef",
            "priority": 5,
            "timeoutSeconds": 10.0,
        },
    )
    assert created.status_code == 201, created.text
    p_data = created.json()
    assert p_data["hasApiKey"] is True
    assert "sk-test-secret" not in json.dumps(p_data)

    # L2 cannot configure global settings (403), but can check usage & evaluation
    denied = client.post("/api/v1/ai/providers", headers=l2_hdrs, json={"providerType": "gemini", "displayName": "No", "modelName": "gemini-2.0"})
    assert denied.status_code == 403

    hc = client.post(f"/api/v1/ai/providers/{p_data['id']}/health", headers=adm_hdrs)
    assert hc.status_code == 200

    # 2. Privacy & credential redaction preview
    red = client.post(
        "/api/v1/ai/redact-preview",
        headers=l2_hdrs,
        json={"payload": {"raw": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig AWS AKIAIOSFODNN7EXAMPLE ssn=123-45-6789 email=ops@example.com"}},
    )
    assert red.status_code == 200
    red_str = json.dumps(red.json())
    assert "AKIAIOSFODNN7EXAMPLE" not in red_str
    assert "123-45-6789" not in red_str
    assert "ops@example.com" not in red_str

    # 3. 6-Category Evaluation across tuning & holdout (including non-alerted FN/TN)
    samples = [
        ("holdout", "MALICIOUS", "ALERT_POSITIVE", None),
        ("holdout", "MALICIOUS", "ALERT_POSITIVE", None),
        ("holdout", "BENIGN", "ALERT_POSITIVE", None),
        ("holdout", "BENIGN", "NO_ALERT_NEGATIVE", None),
        ("holdout", "MALICIOUS", "NO_ALERT_NEGATIVE", None),
        ("holdout", "UNCERTAIN", "INSUFFICIENT_EVIDENCE", "INSUFFICIENT_EVIDENCE"),
        ("holdout", "UNCERTAIN", "REQUIRES_HUMAN_REVIEW", "REQUIRES_HUMAN_REVIEW"),
        ("tuning", "MALICIOUS", "ALERT_POSITIVE", None),
    ]
    for split, gt, pred, cat in samples:
        res = client.post(
            "/api/v1/ai/evaluation/samples",
            headers=l2_hdrs,
            json={
                "datasetSplit": split,
                "groundTruthLabel": gt,
                "predictedLabel": pred,
                "evaluationCategory": cat,
                "analystTimeSeconds": 360.0,
                "aiTimeSeconds": 12.0,
            },
        )
        assert res.status_code == 201, res.text

    perf_hold = client.get("/api/v1/ai/performance?datasetSplit=holdout", headers=l2_hdrs)
    assert perf_hold.status_code == 200, perf_hold.text
    m = perf_hold.json()
    assert m["confirmedTruePositives"] == 2
    assert m["confirmedFalsePositives"] == 1
    assert m["confirmedTrueNegatives"] == 1
    assert m["evaluatedFalseNegatives"] == 1
    assert m["insufficientEvidence"] == 1
    assert m["requiresHumanReview"] == 1
    assert abs(m["precision"] - (2 / 3)) < 0.01
    assert abs(m["recall"] - (2 / 3)) < 0.01
    assert abs(m["specificity"] - 0.5) < 0.01

    del_res = client.delete(f"/api/v1/ai/providers/{p_data['id']}", headers=adm_hdrs)
    assert del_res.status_code == 200


def test_phase2_csql_v2_three_mode_equivalence_pagination_and_cancel():
    tag = uuid.uuid4().hex[:6].upper()
    org_id, adm_hdrs, l2_hdrs = _setup_p2_users(tag)

    now = datetime.datetime.now(datetime.timezone.utc)
    for idx in range(5):
        event_store.add_events_batch([
            {
                "id": f"EVT-P2C-{tag}-{idx}",
                "orgId": org_id,
                "timestamp": now.isoformat(),
                "host": "LAB-01" if idx < 3 else "SRV-99",
                "user": "alice.ops" if idx < 4 else "bob.ops",
                "severity": "high" if idx < 3 else "low",
                "eventType": "authentication",
                "category": "authentication",
                "message": "Failed login authentication check",
            }
        ])

    # 1. Versioned CSQL v2 grammar + autocomplete
    ac = client.get("/api/v1/search/autocomplete?prefix=host", headers=l2_hdrs)
    assert ac.status_code == 200
    assert any("host" in s["label"] for s in ac.json()["suggestions"])

    # 2. 3-Mode equivalence: CSQL, NATURAL_LANGUAGE, VISUAL all target matching records cleanly
    q_csql = client.post(
        "/api/v1/search/execute",
        headers=l2_hdrs,
        json={"mode": "CSQL", "query": 'FROM events WHERE severity = "high" AND host.name = "LAB-01"', "pageSize": 2},
    )
    assert q_csql.status_code == 200, q_csql.text
    d_csql = q_csql.json()
    assert d_csql["total"] == 3
    assert len(d_csql["results"]) == 2
    assert d_csql["hasMore"] is True
    assert d_csql["nextCursor"]

    # Cursor page 2 retrieves remaining 1 row
    q_page2 = client.post(
        "/api/v1/search/execute",
        headers=l2_hdrs,
        json={
            "mode": "CSQL",
            "query": 'FROM events WHERE severity = "high" AND host.name = "LAB-01"',
            "pageSize": 2,
            "cursor": d_csql["nextCursor"],
        },
    )
    assert q_page2.status_code == 200
    assert len(q_page2.json()["results"]) == 1
    assert q_page2.json()["hasMore"] is False

    # Visual mode with identical filters yields identical total hits
    q_vis = client.post(
        "/api/v1/search/execute",
        headers=l2_hdrs,
        json={"mode": "VISUAL", "query": "*", "filters": {"severity": "high", "host": "LAB-01"}},
    )
    assert q_vis.status_code == 200
    assert q_vis.json()["total"] == d_csql["total"]

    # FROM events ... GROUP BY user.name COUNT()
    q_grp = client.post(
        "/api/v1/search/execute",
        headers=l2_hdrs,
        json={"mode": "CSQL", "query": 'FROM events WHERE event.category = "authentication" GROUP BY user.name COUNT()'},
    )
    assert q_grp.status_code == 200, q_grp.text
    assert q_grp.json()["results"]

    # Preview Plan works for NL and enforces complexity limit on excessive nesting
    nl_plan = client.post(
        "/api/v1/search/preview-plan",
        headers=l2_hdrs,
        json={"mode": "NATURAL_LANGUAGE", "query": "Show failed login events from the last 24 hours."},
    )
    assert nl_plan.status_code == 200
    assert nl_plan.json()["valid"] is True
    assert nl_plan.json()["generatedCsql"]

    deep_query = "(" * 12 + 'severity="high"' + ")" * 12
    too_deep = client.post("/api/v1/search/execute", headers=l2_hdrs, json={"mode": "CSQL", "query": deep_query})
    assert too_deep.status_code == 400

    # Cooperative query cancellation
    cancel_res = client.post("/api/v1/search/cancel", headers=l2_hdrs, json={"queryId": "Q-TEST-CANCEL"})
    assert cancel_res.status_code == 200
    assert cancel_res.json()["cancelled"] is True
