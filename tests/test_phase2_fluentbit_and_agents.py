import pathlib
from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)


def _admin_headers():
    r = client.post("/api/v1/auth/login", json={"identifier": "CSDSADMIN_1011", "password": "@Lpucap1970"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_phase2_fluentbit_configs_and_installers():
    fb_linux = pathlib.Path("agent/fluent-bit/fluent-bit.conf").read_text(encoding="utf-8")
    assert "URI               /api/v1/ingest" in fb_linux
    assert "tls.verify        On" in fb_linux
    assert "storage.type      filesystem" in fb_linux

    fb_win = pathlib.Path("agent/fluent-bit/windows-input.conf").read_text(encoding="utf-8")
    assert "Name          winlog" in fb_win
    assert "Channels      Security,System,Application" in fb_win
    assert "tls.verify    On" in fb_win

    parsers = pathlib.Path("agent/fluent-bit/parsers.conf").read_text(encoding="utf-8")
    assert "syslog-rfc3164" in parsers
    assert "syslog-rfc5424" in parsers
    assert "json_ecs" in parsers

    lin_sh = pathlib.Path("agent/linux/install.sh").read_text(encoding="utf-8")
    assert "sha256sum" in lin_sh
    assert "| bash" not in lin_sh

    win_ps1 = pathlib.Path("agent/windows/install.ps1").read_text(encoding="utf-8")
    assert "Invoke-WebRequest" in win_ps1
    assert "| iex" not in win_ps1


def test_phase2_agents_api_lifecycle_and_revocation():
    hdrs = _admin_headers()

    tok = client.post("/api/v1/forwarders/generate-token", headers=hdrs)
    assert tok.status_code == 200
    enroll_tok = tok.json()["enrollmentToken"]

    # Enroll via /api/v1/agents/enroll
    enr = client.post(
        "/api/v1/agents/enroll",
        json={"enrollmentToken": enroll_tok, "hostname": "P2-AGENT-WIN", "ipAddress": "10.60.1.20", "osType": "Windows"},
    )
    assert enr.status_code == 200
    agent_id = enr.json()["forwarderId"]
    secret = enr.json()["secretToken"]
    agent_hdrs = {"Authorization": f"Bearer {secret}"}

    # List via /api/v1/agents
    agents = client.get("/api/v1/agents", headers=hdrs).json()
    assert any(a["id"] == agent_id for a in agents)

    # Heartbeat via /api/v1/agents/{agent_id}/heartbeat
    hb = client.post(
        f"/api/v1/agents/{agent_id}/heartbeat",
        headers=agent_hdrs,
        json={"forwarderId": agent_id, "eventsCollected": 5, "eventsDelivered": 5, "bufferUtilization": 1.0},
    )
    assert hb.status_code == 200

    # Revoke via /api/v1/agents/{agent_id}/revoke
    rev = client.post(f"/api/v1/agents/{agent_id}/revoke", headers=hdrs)
    assert rev.status_code == 200
    assert rev.json()["status"] == "revoked"

    # Subsequent ingest & heartbeat rejected
    assert client.post(
        f"/api/v1/agents/{agent_id}/heartbeat",
        headers=agent_hdrs,
        json={"forwarderId": agent_id},
    ).status_code == 403
    assert client.post(
        "/api/v1/ingest",
        headers=agent_hdrs,
        json={"raw_message": "blocked"},
    ).status_code in (401, 403)
