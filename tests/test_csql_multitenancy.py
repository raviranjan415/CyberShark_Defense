import pytest
from fastapi.testclient import TestClient
from backend.main import app
from backend.database.session import SessionLocal
from backend.database.models import UserModel

from backend.engine.csql_engine import csql_engine

client = TestClient(app)

@pytest.fixture(scope="module")
def admin_token():
    db = SessionLocal()
    try:
        user = db.query(UserModel).filter(UserModel.id == "CSDSADMIN_1011").first()
        token = client.post("/api/v1/auth/login", json={"identifier": user.id, "password": "@Lpucap1970"}).json()["accessToken"]
        return token
    finally:
        db.close()

@pytest.fixture(scope="module")
def tenant2_token():
    db = SessionLocal()
    try:
        user = db.query(UserModel).filter(UserModel.id == "CSDS_TENANT2_USER").first()
        token = client.post("/api/v1/auth/login", json={"identifier": user.id, "password": "@Lpucap1970"}).json()["accessToken"]
        return token
    finally:
        db.close()

def test_csql_engine_pipeline():
    # Test CSQL parser and pipeline
    query = 'search severity="critical" | stats count by host | sort -count | head 5'
    res = csql_engine.execute(query, org_id="ORG-CYBERSHARK", time_range="Last 24 Hours")
    assert res["success"] is True
    assert "explain" in res
    assert res["explain"]["originalQuery"] == query
    assert len(res["explain"]["generatedQueryPlan"]["stages"]) == 4

def test_search_endpoint_three_modes(admin_token):
    headers = {"Authorization": f"Bearer {admin_token}"}

    # Mode A: Natural Language
    res_a = client.post(
        "/api/v1/search/query",
        headers=headers,
        json={"mode": "NATURAL_LANGUAGE", "query": "find failed login attempts in last 24 hours", "timeRange": "Last 24 Hours"}
    )
    assert res_a.status_code == 200
    data_a = res_a.json()
    assert data_a["success"] is True
    assert "explain" in data_a

    # Mode B: Visual Builder
    res_b = client.post(
        "/api/v1/search/query",
        headers=headers,
        json={"mode": "VISUAL", "query": "", "filters": {"host": "WEB-SRV-01"}}
    )
    assert res_b.status_code == 200
    assert res_b.json()["success"] is True

    # Mode C: CSQL
    res_c = client.post(
        "/api/v1/search/query",
        headers=headers,
        json={"mode": "CSQL", "query": 'search severity="critical" | head 10'}
    )
    assert res_c.status_code == 200
    assert res_c.json()["success"] is True

def test_multi_tenant_isolation(admin_token, tenant2_token):
    # Admin (ORG-CYBERSHARK) queries connectors
    headers_t1 = {"Authorization": f"Bearer {admin_token}"}
    res_t1 = client.get("/api/v1/connectors", headers=headers_t1)
    assert res_t1.status_code == 200
    t1_conns = res_t1.json()
    assert all(c.get("orgId") == "ORG-CYBERSHARK" for c in t1_conns)

    # Tenant 2 (ORG-TENANT2) queries connectors
    headers_t2 = {"Authorization": f"Bearer {tenant2_token}"}
    res_t2 = client.get("/api/v1/connectors", headers=headers_t2)
    assert res_t2.status_code == 200
    t2_conns = res_t2.json()
    # Tenant 2 must only see Tenant 2 connectors
    assert all(c.get("orgId") == "ORG-TENANT2" for c in t2_conns)

def test_security_posture_endpoint(admin_token):
    headers = {"Authorization": f"Bearer {admin_token}"}
    res = client.get("/api/v1/posture", headers=headers)
    assert res.status_code == 200
    data = res.json()
    assert data["success"] is True
    assert "keyIndicators" in data
    assert "notablesByUrgency" in data
    assert "mitreCoverage" in data

def test_investigations_lifecycle(admin_token):
    headers = {"Authorization": f"Bearer {admin_token}"}
    
    # 1. List
    res_list = client.get("/api/v1/investigations", headers=headers)
    assert res_list.status_code == 200
    
    # 2. Create
    res_create = client.post(
        "/api/v1/investigations",
        headers=headers,
        json={"title": "Test Lateral Movement Workspace", "priority": "HIGH", "incidentIds": ["INC-2026-0881"]}
    )
    assert res_create.status_code == 200
    inv = res_create.json()
    inv_id = inv["id"]

    # 3. Add Note
    res_note = client.post(
        f"/api/v1/investigations/{inv_id}/notes",
        headers=headers,
        json={"note": "Verified containment gate active."}
    )
    assert res_note.status_code == 200

    # 4. Export Package
    res_export = client.post(f"/api/v1/investigations/{inv_id}/export-package", headers=headers)
    assert res_export.status_code == 200
    assert "cryptographicIntegritySeal" in res_export.json()

def test_detection_engine_self_learning(admin_token):
    headers = {"Authorization": f"Bearer {admin_token}"}
    
    # Submit Feedback
    res_fb = client.post(
        "/api/v1/detections/feedback",
        headers=headers,
        json={"ruleId": "DET-001", "feedbackType": "FALSE_POSITIVE", "comment": "Admin script"}
    )
    assert res_fb.status_code == 200
    fb = res_fb.json()

    # Proposals listing
    res_prop = client.get("/api/v1/detection-engine/proposals", headers=headers)
    assert res_prop.status_code == 200

    # Run Backtest
    res_bt = client.post(f"/api/v1/detection-engine/proposals/{fb['id']}/backtest", headers=headers)
    assert res_bt.status_code == 200
    assert res_bt.json()["status"] == "BACKTEST_COMPLETED"

def test_system_health_endpoint(admin_token):
    headers = {"Authorization": f"Bearer {admin_token}"}
    res = client.get("/api/v1/system-health/overview", headers=headers)
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "HEALTHY"
    assert "pipeline" in data
    assert "components" in data
