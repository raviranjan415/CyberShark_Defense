import pytest
from fastapi.testclient import TestClient
from backend.main import app
from backend.config import settings

client = TestClient(app)

def test_health_endpoint():
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"

def test_forwarder_enrollment_success():
    payload = {
        "enrollmentToken": settings.ENROLLMENT_TOKEN,
        "hostname": "TEST-ENDPOINT-01",
        "ipAddress": "10.10.4.99",
        "osType": "Windows 11",
        "version": "1.0.0",
    }
    resp = client.post("/api/v1/forwarders/enroll", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["success"] is True
    assert "forwarderId" in data
    assert "secretToken" in data

def test_forwarder_enrollment_invalid_token():
    payload = {
        "enrollmentToken": "WRONG_TOKEN",
        "hostname": "TEST-ENDPOINT-01",
        "ipAddress": "10.10.4.99",
        "osType": "Windows 11",
    }
    resp = client.post("/api/v1/forwarders/enroll", json=payload)
    assert resp.status_code == 403

def test_batch_event_ingestion():
    # First enroll
    enroll_resp = client.post("/api/v1/forwarders/enroll", json={
        "enrollmentToken": settings.ENROLLMENT_TOKEN,
        "hostname": "INGEST-HOST-01",
        "ipAddress": "10.10.4.150",
        "osType": "Ubuntu 22.04",
    })
    fwd_id = enroll_resp.json()["forwarderId"]
    secret_token = enroll_resp.json()["secretToken"]

    # Send batch with mandatory Bearer token
    events = [
        {
            "id": "EVT-TEST-001",
            "eventType": "SSH Authentication Failure",
            "severity": "medium",
            "user": "root",
            "sourceIp": "198.51.100.55",
            "host": "INGEST-HOST-01",
            "rawLog": "sshd: Failed password for root from 198.51.100.55",
        }
    ]
    # Negative check: unauthenticated batch must be rejected 401
    unauth_resp = client.post(f"/api/v1/forwarders/{fwd_id}/events", json={"events": events})
    assert unauth_resp.status_code == 401

    resp = client.post(
        f"/api/v1/forwarders/{fwd_id}/events",
        json={"events": events},
        headers={"Authorization": f"Bearer {secret_token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["persisted"] == 1
    assert "EVT-TEST-001" in data["acceptedIds"]
