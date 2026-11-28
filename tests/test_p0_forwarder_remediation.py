import datetime
import json
import uuid
from fastapi.testclient import TestClient

from backend.main import app
from backend.database.session import SessionLocal
from backend.database.models import ForwarderModel
from cybershark_forwarder.config import ForwarderConfig
from cybershark_forwarder.client import ForwarderHTTPClient
from cybershark_forwarder.buffer import DiskBoundedQueue

client = TestClient(app)


def _admin_headers():
    r = client.post("/api/v1/auth/login", json={"identifier": "CSDSADMIN_1011", "password": "@Lpucap1970"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_p0_full_lifecycle_buffering_revocation_and_reenrollment(tmp_path):
    """
    Tests Sections 3, 4, 5, 9, 10, 13, 14:
    Enroll -> Heartbeat (CONNECTED) -> Telemetry (TELEMETRY_ACTIVE) -> Monotonic Counter ->
    Heartbeat Timeout (DISCONNECTED) -> Reconnect -> Suspend/Unsuspend -> Revoke ->
    Re-enroll with fresh token EVEN WITH stale revoked forwarder_state.json on disk!
    """
    hdrs = _admin_headers()
    host = f"WIN11-P0-{uuid.uuid4().hex[:6].upper()}"
    state_file = tmp_path / "buffer" / "forwarder_state.json"
    buf_dir = tmp_path / "buffer"

    # 1. Generate fresh one-time token & enroll via ForwarderHTTPClient
    t1 = client.post("/api/v1/forwarders/generate-token", headers=hdrs).json()["enrollmentToken"]
    enr = client.post(
        "/api/v1/forwarders/enroll",
        json={"enrollmentToken": t1, "hostname": host, "ipAddress": "10.77.0.5", "osType": "Windows 11", "version": "2.0.0"},
    )
    assert enr.status_code == 200
    fwd_id = enr.json()["forwarderId"]
    sec1 = enr.json()["secretToken"]
    assert enr.json()["config"]["heartbeatIntervalSeconds"] == 30

    # Save state_file simulating agent disk persistence
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps({"forwarder_id": fwd_id, "secret_token": sec1, "hostname": host}), encoding="utf-8")

    # 2. Authenticated heartbeat -> CONNECTED (not TELEMETRY_ACTIVE yet)
    hb1 = client.post(
        "/api/v1/forwarders/heartbeat",
        headers={"Authorization": f"Bearer {sec1}"},
        json={"forwarderId": fwd_id, "eventsCollected": 0, "eventsDelivered": 0, "bufferUtilization": 0.0},
    )
    assert hb1.status_code == 200
    h1 = client.get(f"/api/v1/forwarders/{fwd_id}/health", headers=hdrs).json()
    assert h1["status"] == "CONNECTED"
    assert h1["lastAuthenticatedAt"] is not None

    # 3. Genuine event ingestion -> TELEMETRY_ACTIVE, monotonic eventsDelivered = 2
    ev_resp = client.post(
        f"/api/v1/forwarders/{fwd_id}/events",
        headers={"Authorization": f"Bearer {sec1}"},
        json={"events": [{"rawLog": f"WinEvent 4624 logon on {host}"}, {"rawLog": f"WinEvent 4688 proc on {host}"}]},
    )
    assert ev_resp.status_code == 200
    assert ev_resp.json()["persisted"] == 2
    h2 = client.get(f"/api/v1/forwarders/{fwd_id}/health", headers=hdrs).json()
    assert h2["status"] == "TELEMETRY_ACTIVE"
    assert h2["eventsDelivered"] == 2
    assert h2["lastEventIndexedAt"] is not None

    # 4. Subsequent heartbeat with eventsDelivered=0 must NEVER overwrite monotonic server counter (remains 2!)
    hb2 = client.post(
        "/api/v1/forwarders/heartbeat",
        headers={"Authorization": f"Bearer {sec1}"},
        json={"forwarderId": fwd_id, "eventsCollected": 0, "eventsDelivered": 0, "bufferUtilization": 0.0},
    )
    assert hb2.status_code == 200
    h3 = client.get(f"/api/v1/forwarders/{fwd_id}/health", headers=hdrs).json()
    assert h3["eventsDelivered"] == 2

    # 5. Self-status verification with agent Bearer token
    self_st = client.get(f"/api/v1/forwarders/{fwd_id}/self-status", headers={"Authorization": f"Bearer {sec1}"})
    assert self_st.status_code == 200
    assert self_st.json()["status"] == "TELEMETRY_ACTIVE"
    assert self_st.json()["eventsDelivered"] == 2

    # 6. Heartbeat timeout -> DISCONNECTED -> automatic reconnect with valid credential
    db = SessionLocal()
    try:
        row = db.query(ForwarderModel).filter(ForwarderModel.id == fwd_id).first()
        row.last_heartbeat = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=300)
        db.commit()
    finally:
        db.close()
    assert client.get(f"/api/v1/forwarders/{fwd_id}/health", headers=hdrs).json()["status"] == "DISCONNECTED"

    # Reconnect heartbeat restores TELEMETRY_ACTIVE
    assert client.post(
        "/api/v1/forwarders/heartbeat",
        headers={"Authorization": f"Bearer {sec1}"},
        json={"forwarderId": fwd_id},
    ).status_code == 200
    assert client.get(f"/api/v1/forwarders/{fwd_id}/health", headers=hdrs).json()["status"] == "TELEMETRY_ACTIVE"

    # 7. Suspend & Unsuspend
    assert client.post(f"/api/v1/forwarders/{fwd_id}/suspend", headers=hdrs).status_code == 200
    assert client.post(
        "/api/v1/forwarders/heartbeat",
        headers={"Authorization": f"Bearer {sec1}"},
        json={"forwarderId": fwd_id},
    ).status_code == 403
    assert client.post(f"/api/v1/forwarders/{fwd_id}/unsuspend", headers=hdrs).status_code == 200

    # 8. Local DiskBoundedQueue buffering during outage
    q = DiskBoundedQueue(buffer_dir=str(buf_dir), max_events=100)
    q.enqueue({"id": f"EVT-BUF-{uuid.uuid4().hex[:6]}", "rawLog": "buffered event during outage"})
    assert q.get_pending_count() == 1
    batch = q.get_batch(10)
    assert len(batch) == 1
    q.acknowledge_batch(1)
    assert q.get_pending_count() == 0

    # 9. Revoke agent -> old credential rejected with 403
    assert client.post(f"/api/v1/forwarders/{fwd_id}/revoke", headers=hdrs).status_code == 200
    assert client.get(f"/api/v1/forwarders/{fwd_id}/health", headers=hdrs).json()["status"] == "REVOKED"
    assert client.post(
        "/api/v1/forwarders/heartbeat",
        headers={"Authorization": f"Bearer {sec1}"},
        json={"forwarderId": fwd_id},
    ).status_code == 403

    # 10. CRITICAL: Re-enroll with fresh token EVEN WHEN stale revoked state_file exists on disk!
    t2 = client.post("/api/v1/forwarders/generate-token", headers=hdrs).json()["enrollmentToken"]
    cfg = ForwarderConfig(
        server_url="http://testserver",
        enrollment_token=t2,
        hostname=host,
        os_type="Windows 11",
        buffer_dir=str(buf_dir),
        state_file=str(state_file),
    )
    http_client = ForwarderHTTPClient(cfg)
    # Use FastAPI TestClient transport for in-process client test
    http_client.client = client
    assert http_client.enroll() is True
    assert cfg.forwarder_id == fwd_id  # Same endpoint identity reused, no duplicate row!
    assert cfg.secret_token != sec1    # Fresh credential issued!

    # New credential works for heartbeat & event ingestion
    assert http_client.send_heartbeat({"eventsCollected": 1, "bufferUtilization": 0.0}) is True
    assert http_client.send_events([{"rawLog": f"Post-reenroll WinEvent on {host}"}]) is True
    final_health = client.get(f"/api/v1/forwarders/{fwd_id}/health", headers=hdrs).json()
    assert final_health["status"] == "TELEMETRY_ACTIVE"
    assert final_health["eventsDelivered"] == 3
    assert final_health["revokedAt"] is None
