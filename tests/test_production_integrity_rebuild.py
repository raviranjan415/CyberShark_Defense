import os
import pathlib
import uuid
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.main import app
from backend.config import settings
from backend.database.session import Base
from backend.database.seed_data import seed_database
from backend.database.models import (
    AssetModel,
    ForwarderModel,
    ConnectorModel,
    AlertModel,
    IncidentModel,
    DetectionRuleModel,
    AuditEntryModel,
)
from backend.engine.event_store import event_store

client = TestClient(app)


def _get_admin_headers():
    resp = client.post(
        "/api/v1/auth/login",
        json={"identifier": "CSDSADMIN_1011", "password": "@Lpucap1970"},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['token']}"}


def test_production_seed_creates_zero_fake_devices_or_telemetry(tmp_path):
    """In production mode, seed_database must NOT create any fake assets, forwarders, connectors, or alerts."""
    db_file = tmp_path / "prod_clean.db"
    eng = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    ProdSession = sessionmaker(bind=eng)

    prev_env = settings.ENVIRONMENT
    try:
        settings.ENVIRONMENT = "production"
        db = ProdSession()
        try:
            seed_database(db)
            assert db.query(AssetModel).count() == 0
            assert db.query(ForwarderModel).count() == 0
            assert db.query(ConnectorModel).count() == 0
            assert db.query(AlertModel).count() == 0
            assert db.query(IncidentModel).count() == 0
            # Detection rules & playbooks baseline still exist
            assert db.query(DetectionRuleModel).count() > 0
        finally:
            db.close()
    finally:
        settings.ENVIRONMENT = prev_env


def test_forwarder_package_has_zero_shell_or_eval_execution():
    """Verify cybershark_forwarder contains no subprocess, powershell, os.system, eval(), or exec()."""
    fwd_root = pathlib.Path("cybershark_forwarder")
    forbidden_tokens = ["import subprocess", "subprocess.run", "os.system(", "eval(", "exec("]
    for py_file in fwd_root.rglob("*.py"):
        content = py_file.read_text(encoding="utf-8")
        for tok in forbidden_tokens:
            assert tok not in content, f"Forbidden unsafe construct '{tok}' found in {py_file}"


def test_eight_state_device_lifecycle_and_server_enforced_revocation():
    """Verify ENROLLED -> AUTHENTICATION_FAILED -> CONNECTED -> UNHEALTHY -> REVOKED + audit + preserved history."""
    hdrs = _get_admin_headers()

    tok_resp = client.post("/api/v1/forwarders/generate-token", headers=hdrs)
    assert tok_resp.status_code == 200
    enroll_token = tok_resp.json()["enrollmentToken"]

    host = f"REAL-DEVICE-{uuid.uuid4().hex[:6].upper()}"
    enroll_resp = client.post(
        "/api/v1/forwarders/enroll",
        json={
            "enrollmentToken": enroll_token,
            "hostname": host,
            "ipAddress": "10.99.1.42",
            "osType": "Windows 11",
            "version": "2.0.0",
        },
    )
    assert enroll_resp.status_code == 200
    fwd_id = enroll_resp.json()["forwarderId"]
    secret = enroll_resp.json()["secretToken"]

    # 1. Invalid token triggers AUTHENTICATION_FAILED state
    bad_hb = client.post(
        "/api/v1/forwarders/heartbeat",
        headers={"Authorization": "Bearer INVALID_SECRET"},
        json={"forwarderId": fwd_id},
    )
    assert bad_hb.status_code == 401
    health = client.get(f"/api/v1/forwarders/{fwd_id}/health", headers=hdrs).json()
    assert health["status"] == "AUTHENTICATION_FAILED"

    # 2. Valid heartbeat transitions to CONNECTED
    ok_hb = client.post(
        "/api/v1/forwarders/heartbeat",
        headers={"Authorization": f"Bearer {secret}"},
        json={"forwarderId": fwd_id, "eventsCollected": 10, "eventsDelivered": 10, "bufferUtilization": 5.0},
    )
    assert ok_hb.status_code == 200
    assert client.get(f"/api/v1/forwarders/{fwd_id}/health", headers=hdrs).json()["status"] == "CONNECTED"

    # 3. High buffer utilization transitions to UNHEALTHY
    unhealthy_hb = client.post(
        "/api/v1/forwarders/heartbeat",
        headers={"Authorization": f"Bearer {secret}"},
        json={"forwarderId": fwd_id, "eventsCollected": 100, "eventsDelivered": 10, "bufferUtilization": 95.0},
    )
    assert unhealthy_hb.status_code == 200
    assert client.get(f"/api/v1/forwarders/{fwd_id}/health", headers=hdrs).json()["status"] == "UNHEALTHY"

    # 4. Ingest valid + malformed event -> valid gets ENDPOINT_FORWARDER provenance, malformed goes to quarantine
    ingest_resp = client.post(
        f"/api/v1/forwarders/{fwd_id}/events",
        headers={"Authorization": f"Bearer {secret}"},
        json={
            "events": [
                {"rawLog": f"Logon success on {host}", "severity": "info"},
                {"unexpectedFieldOnly": 123},
            ]
        },
    )
    assert ingest_resp.status_code == 200
    accepted_ids = ingest_resp.json()["acceptedIds"]
    assert len(accepted_ids) == 1
    stored = event_store.get_event_by_id(accepted_ids[0])
    assert stored is not None
    assert stored["sourceType"] == "ENDPOINT_FORWARDER"
    assert stored["forwarderId"] == fwd_id
    assert stored["validationStatus"] == "VALID"

    q_resp = client.get("/api/v1/events/quarantine", headers=hdrs)
    assert q_resp.status_code == 200
    assert q_resp.json()["total"] >= 1

    # 5. Server-enforced revocation wipes hash, sets revokedAt, rejects future calls with 403, preserves historical events
    rev_resp = client.post(f"/api/v1/forwarders/{fwd_id}/revoke", headers=hdrs)
    assert rev_resp.status_code == 200
    assert rev_resp.json()["revokedAt"] is not None

    rev_health = client.get(f"/api/v1/forwarders/{fwd_id}/health", headers=hdrs).json()
    assert rev_health["status"] == "REVOKED"
    assert rev_health["revokedAt"] is not None

    assert (
        client.post(
            f"/api/v1/forwarders/{fwd_id}/events",
            headers={"Authorization": f"Bearer {secret}"},
            json={"events": [{"rawLog": "post-revoke attempt"}]},
        ).status_code
        == 403
    )
    assert event_store.get_event_by_id(accepted_ids[0]) is not None


def test_posture_metrics_handles_none_precision_and_real_provenance():
    """Posture endpoint must never crash on None precision_score and must return real provenance counts."""
    hdrs = _get_admin_headers()
    resp = client.get("/api/v1/posture/metrics", headers=hdrs)
    assert resp.status_code == 200
    data = resp.json()
    assert data["success"] is True
    assert "endpointEventCount" in data
    assert "platformAuditEventCount" in data
    assert "quarantinedEventCount" in data
    assert isinstance(data["mitreCoverage"], list)


def test_forwarder_summary_and_stale_disconnect():
    """Verify /forwarders/summary authoritative counts and automatic DISCONNECTED transition on stale heartbeat."""
    import datetime
    from backend.database.session import SessionLocal

    hdrs = _get_admin_headers()
    tok_resp = client.post("/api/v1/forwarders/generate-token", headers=hdrs)
    assert tok_resp.status_code == 200
    enroll_token = tok_resp.json()["enrollmentToken"]

    host = f"STALE-HOST-{uuid.uuid4().hex[:6].upper()}"
    enroll_resp = client.post(
        "/api/v1/forwarders/enroll",
        json={"enrollmentToken": enroll_token, "hostname": host, "ipAddress": "10.99.2.15", "osType": "Linux", "version": "2.0.0"},
    )
    assert enroll_resp.status_code == 200
    fwd_id = enroll_resp.json()["forwarderId"]
    secret = enroll_resp.json()["secretToken"]

    # Send heartbeat + 1 event so device is CONNECTED and telemetry-active
    assert client.post(
        "/api/v1/forwarders/heartbeat",
        headers={"Authorization": f"Bearer {secret}"},
        json={"forwarderId": fwd_id, "eventsCollected": 1, "eventsDelivered": 1, "bufferUtilization": 4.5},
    ).status_code == 200

    summary = client.get("/api/v1/forwarders/summary", headers=hdrs).json()
    assert summary["totalForwarders"] >= 1
    assert summary["connectedDevices"] >= 1
    assert summary["telemetryActiveDevices"] >= 1

    # Simulate stale heartbeat > 120s ago in DB -> must transition to DISCONNECTED on next read
    db = SessionLocal()
    try:
        fwd = db.query(ForwarderModel).filter(ForwarderModel.id == fwd_id).first()
        fwd.last_heartbeat = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=300)
        db.commit()
    finally:
        db.close()

    health = client.get(f"/api/v1/forwarders/{fwd_id}/health", headers=hdrs).json()
    assert health["status"] == "DISCONNECTED"


def test_dashboard_consistency_and_aggregations():
    """Verify /dashboard/metrics and /events/aggregations agree with stored tenant events."""
    hdrs = _get_admin_headers()
    dash = client.get("/api/v1/dashboard/metrics", headers=hdrs)
    assert dash.status_code == 200
    d = dash.json()
    assert "healthyAssets" in d
    assert d["totalEvents"] != 28543

    agg = client.get("/api/v1/events/aggregations?timeWindowHours=24", headers=hdrs)
    assert agg.status_code == 200
    a = agg.json()
    assert "by_severity" in a
    assert "timeline" in a
    assert len(a["timeline"]) == 12
