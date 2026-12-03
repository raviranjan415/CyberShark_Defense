import time
import datetime
import pytest
from fastapi.testclient import TestClient
from backend.main import app
from backend.config import settings
from backend.engine.event_store import event_store
from backend.engine.nl_search import nl_search_engine
from backend.engine.detection_engine import detection_engine
from cybershark_forwarder.config import ForwarderConfig
from cybershark_forwarder.buffer import DiskBoundedQueue
from cybershark_forwarder.client import ForwarderHTTPClient

client = TestClient(app)

def test_mandatory_end_to_end_acceptance(tmp_path):
    """
    Mandatory Acceptance Test specified in CyberShark Master Specification (Section 24).
    Validates complete pipeline: Enrollment -> Collection -> Buffer -> Transmission ->
    Receiver Acceptance -> Indexing -> Natural Language Grounded Search -> Detection Rule -> Recovery.
    """
    # 1. Enroll an authorized test endpoint
    fwd_config = ForwarderConfig(
        server_url="http://testserver",
        enrollment_token=settings.ENROLLMENT_TOKEN,
        hostname="E2E-TEST-WORKSTATION",
        buffer_dir=str(tmp_path / "e2e_buffer"),
        state_file=str(tmp_path / "e2e_state.json"),
    )
    
    enroll_resp = client.post("/api/v1/forwarders/enroll", json={
        "enrollmentToken": settings.ENROLLMENT_TOKEN,
        "hostname": fwd_config.hostname,
        "ipAddress": "10.10.4.88",
        "osType": "Windows 11 Enterprise",
        "version": "1.0.0",
    })
    assert enroll_resp.status_code == 200
    enroll_data = enroll_resp.json()
    assert enroll_data["success"] is True
    forwarder_id = enroll_data["forwarderId"]
    secret_token = enroll_data["secretToken"]

    # 2 & 3. Configure forwarder buffer & client
    fwd_config.forwarder_id = forwarder_id
    fwd_config.secret_token = secret_token
    buffer = DiskBoundedQueue(buffer_dir=fwd_config.buffer_dir, max_events=1000)

    # 4 & 5. Generate legitimate test security events and collect
    test_event_id = f"EVT-E2E-{int(time.time())}"
    now_ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    test_event = {
        "id": test_event_id,
        "timestamp": now_ts,
        "eventType": "Failed Login (Brute Force Anomaly)",
        "severity": "high",
        "source": "Windows",
        "user": "administrator",
        "host": fwd_config.hostname,
        "sourceIp": "198.51.100.77",
        "destinationIp": "10.10.4.88",
        "rawLog": f"EventID 4625 Logon Failure Computer={fwd_config.hostname} IpAddress=198.51.100.77",
    }
    enqueued = buffer.enqueue(test_event)
    assert enqueued is True
    assert buffer.get_pending_count() == 1

    # 6 & 7. Confirm secure transmission and receiver acceptance
    batch = buffer.get_batch(batch_size=10)
    assert len(batch) == 1
    
    ingest_resp = client.post(
        f"/api/v1/forwarders/{forwarder_id}/events",
        json={"events": batch},
        headers={"Authorization": f"Bearer {secret_token}"},
    )
    assert ingest_resp.status_code == 200
    ingest_data = ingest_resp.json()
    assert ingest_data["persisted"] == 1
    assert test_event_id in ingest_data["acceptedIds"]

    # Acknowledge buffer delivery
    buffer.acknowledge_batch(len(batch))
    assert buffer.get_pending_count() == 0

    # 8. Confirm event persistence in event store
    stored_event = event_store.get_event_by_id(test_event_id)
    assert stored_event is not None
    assert stored_event["host"] == fwd_config.hostname
    assert "hashSha256" in stored_event

    # 9 & 10. Search for the event using Natural Language
    nl_query = f"Show failed logins from {fwd_config.hostname}"
    search_result = nl_search_engine.parse_and_execute(nl_query)
    assert search_result["totalCount"] >= 1
    assert test_event_id in search_result["evidenceGroundingIds"]
    matched_item = next(r for r in search_result["results"] if r["id"] == test_event_id)
    # Central normalizer keeps a single isolated 4625 failure at 'low'; multi-event burst escalates to 'high'
    assert matched_item["severity"] == "low"

    # 11 & 12. Run multi-event brute-force correlation and verify escalated 'high' alert generation
    for i in range(5):
        detection_engine.process_event({**test_event, "id": f"{test_event_id}-BF-{i}"})

    from backend.database.models import AlertModel
    from backend.database.session import SessionLocal
    db = SessionLocal()
    try:
        bf_alerts = (
            db.query(AlertModel)
            .filter(AlertModel.asset_hostname == fwd_config.hostname)
            .all()
        )
        assert any(a.severity == "high" and "Brute Force" in a.title for a in bf_alerts)
    finally:
        db.close()

    # 13 & 14. Test offline buffer interruption and recovery
    offline_event_1 = {"id": f"EVT-OFFLINE-1-{int(time.time())}", "eventType": "Process Creation"}
    offline_event_2 = {"id": f"EVT-OFFLINE-2-{int(time.time())}", "eventType": "Process Creation"}
    buffer.enqueue(offline_event_1)
    buffer.enqueue(offline_event_2)
    assert buffer.get_pending_count() == 2

    # Simulate reconnection and batch flush
    recovery_batch = buffer.get_batch(batch_size=10)
    assert len(recovery_batch) == 2
    recovery_resp = client.post(
        f"/api/v1/forwarders/{forwarder_id}/events",
        json={"events": recovery_batch},
        headers={"Authorization": f"Bearer {secret_token}"},
    )
    assert recovery_resp.status_code == 200
    buffer.acknowledge_batch(len(recovery_batch))
    assert buffer.get_pending_count() == 0

    # 15. Confirm zero hallucination on non-existent query
    empty_result = nl_search_engine.parse_and_execute("Show unrecorded activity on phantom-host-000")
    assert empty_result["totalCount"] == 0
    assert len(empty_result["results"]) == 0
