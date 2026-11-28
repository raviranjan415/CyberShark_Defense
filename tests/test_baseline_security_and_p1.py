import os
import time
import pytest
from fastapi.testclient import TestClient
from backend.main import app
from backend.database.session import SessionLocal
from backend.database.seed_data import seed_database
from backend.api.routers.auth import _compute_totp
from backend.engine.detection_engine import detection_engine
from cybershark_forwarder.collectors.fim_collector import FileIntegrityCollector

client = TestClient(app)


def _login(identifier: str, password: str = "@Lpucap1970", mfa_code: str | None = None):
    payload = {"identifier": identifier, "password": password}
    if mfa_code:
        payload["mfaCode"] = mfa_code
    resp = client.post("/api/v1/auth/login", json=payload)
    return resp


def _admin_headers():
    r = _login("CSDSADMIN_1011")
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _tenant2_headers():
    r = _login("CSDS_TENANT2_USER")
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _l1_headers():
    r = _login("CSDSL1_1014")
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_p0_unauthenticated_endpoints_rejected():
    db = SessionLocal()
    seed_database(db)
    db.close()

    protected_gets = [
        "/api/v1/soar/actions",
        "/api/v1/soar/playbooks",
        "/api/v1/policies",
        "/api/v1/events",
        "/api/v1/events/stats",
        "/api/v1/incidents",
        "/api/v1/evidence",
        "/api/v1/evidence/graph",
        "/api/v1/audit",
        "/api/v1/audit/verify",
        "/api/v1/assets",
        "/api/v1/vulnerabilities",
        "/api/v1/threats",
        "/api/v1/dfir/adapters",
        "/api/v1/search/fields",
    ]
    for path in protected_gets:
        r = client.get(path)
        assert r.status_code == 401, f"Expected 401 for unauthenticated GET {path}, got {r.status_code}"

    protected_posts = [
        ("/api/v1/soar/actions/ACT-1/approve", {}),
        ("/api/v1/soar/actions/ACT-1/reject", {}),
        ("/api/v1/soar/actions/ACT-1/rollback", {}),
        ("/api/v1/events/ingest", {"eventType": "test"}),
        ("/api/v1/ai/investigate", {"query": "test"}),
        ("/api/v1/forwarders/FWD-1/revoke", {}),
        ("/api/v1/forwarders/heartbeat", {"forwarderId": "FWD-1"}),
    ]
    for path, body in protected_posts:
        r = client.post(path, json=body)
        assert r.status_code == 401, f"Expected 401 for unauthenticated POST {path}, got {r.status_code}"


def test_p0_websocket_requires_jwt_auth():
    # Unauthenticated WS must be rejected
    with pytest.raises(Exception):
        with client.websocket_connect("/ws"):
            pass

    # Authenticated WS must connect cleanly
    token = _login("CSDSADMIN_1011").json()["token"]
    with client.websocket_connect(f"/ws?token={token}") as ws:
        ws.send_text("ping")


def test_p0_zero_cross_tenant_fallback_leak():
    t2_headers = _tenant2_headers()
    for path in [
        "/api/v1/connectors",
        "/api/v1/alerts",
        "/api/v1/detection-engine/rules",
        "/api/v1/forwarders",
        "/api/v1/threats",
        "/api/v1/vulnerabilities",
    ]:
        r = client.get(path, headers=t2_headers)
        assert r.status_code == 200, f"{path} failed: {r.text}"
        # Tenant 2 must NEVER receive ORG-CYBERSHARK records via fallback
        items = r.json()
        assert all(item.get("orgId") == "ORG-TENANT2" for item in items), (
            f"Cross-tenant fallback leak on {path}: {items}"
        )


def test_p1_connector_real_probe_and_ssrf_guard():
    headers = _admin_headers()

    # SSRF metadata IP must be blocked
    ssrf_resp = client.post(
        "/api/v1/connectors/test-connection",
        headers=headers,
        json={"type": "HTTP", "category": "Cloud", "config": {"url": "http://169.254.169.254/latest/meta-data"}},
    )
    assert ssrf_resp.status_code == 400

    # Unreachable closed port must honestly report reachable=False
    unreachable = client.post(
        "/api/v1/connectors/test-connection",
        headers=headers,
        json={"type": "SYSLOG", "category": "Network", "config": {"host": "127.0.0.1", "port": 59999}},
    )
    assert unreachable.status_code == 200
    assert unreachable.json()["reachable"] is False
    assert unreachable.json()["probeMode"] == "LIVE_NETWORK_PROBE"


def test_p1_threat_intel_db_stix_import_and_detection():
    headers = _admin_headers()
    ioc_ip = "203.0.113.99"
    stix_bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "indicator",
                "name": "STIX C2 Node",
                "pattern": f"[ipv4-addr:value = '{ioc_ip}']",
                "confidence": 95,
                "labels": ["c2", "apt"],
            }
        ],
    }
    imp = client.post("/api/v1/threats/import-stix", headers=headers, json=stix_bundle)
    assert imp.status_code == 200, imp.text
    assert imp.json()["importedCount"] == 1

    # Verify Threat Intel list returns DB item
    threats_resp = client.get("/api/v1/threats", headers=headers)
    assert threats_resp.status_code == 200
    assert any(t["indicator"] == ioc_ip for t in threats_resp.json())

    # Feed event matching newly imported IOC to DetectionEngine
    detection_engine.process_event({
        "id": "EVT-STIX-TEST-01",
        "orgId": "ORG-CYBERSHARK",
        "sourceIp": ioc_ip,
        "host": "WEB-SRV-01",
        "eventType": "Outbound Connection",
    })
    alerts = client.get("/api/v1/alerts", headers=headers).json()
    assert any(ioc_ip in a["title"] or ioc_ip in a["description"] for a in alerts)


def test_p1_search_fields_cancel_and_export_rbac():
    l1_hdrs = _l1_headers()
    admin_hdrs = _admin_headers()

    fields_resp = client.get("/api/v1/search/fields", headers=l1_hdrs)
    assert fields_resp.status_code == 200
    assert len(fields_resp.json()["fields"]) >= 5

    cancel_resp = client.post("/api/v1/search/cancel?queryId=Q-123", headers=l1_hdrs)
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["cancelled"] is True

    # L1 does not have EXPORT_EVENTS -> 403
    export_l1 = client.get("/api/v1/search/export?query=search%20*", headers=l1_hdrs)
    assert export_l1.status_code == 403

    # Admin has EXPORT_EVENTS -> 200
    export_admin = client.get("/api/v1/search/export?query=search%20*", headers=admin_hdrs)
    assert export_admin.status_code == 200


def test_p1_totp_mfa_lifecycle():
    l1_hdrs = _l1_headers()
    setup_resp = client.post("/api/v1/auth/mfa/setup", headers=l1_hdrs)
    assert setup_resp.status_code == 200
    secret = setup_resp.json()["secret"]

    valid_code = _compute_totp(secret, int(time.time() // 30))
    enable_resp = client.post("/api/v1/auth/mfa/enable", headers=l1_hdrs, json={"code": valid_code})
    assert enable_resp.status_code == 200
    assert enable_resp.json()["mfaEnabled"] is True

    # Login without MFA code must be rejected
    fail_login = _login("CSDSL1_1014")
    assert fail_login.status_code == 401

    # Login with valid TOTP code must succeed
    ok_login = _login("CSDSL1_1014", mfa_code=valid_code)
    assert ok_login.status_code == 200

    # Cleanly disable MFA so other tests aren't affected
    dis_resp = client.post("/api/v1/auth/mfa/disable", headers=l1_hdrs, json={"code": valid_code})
    assert dis_resp.status_code == 200
    assert dis_resp.json()["mfaEnabled"] is False


def test_p1_fim_collector_detects_create_modify_delete(tmp_path):
    watch_dir = tmp_path / "fim_watch"
    watch_dir.mkdir()
    target_file = watch_dir / "config.ini"
    target_file.write_text("mode=secure\n", encoding="utf-8")

    fim = FileIntegrityCollector([str(watch_dir)], hostname="FIM-HOST-01")
    assert fim.collect() == []  # Initial baseline snapshot

    # Create
    new_file = watch_dir / "backdoor.sh"
    new_file.write_text("echo pwn\n", encoding="utf-8")
    ev_create = fim.collect()
    assert any(e["eventType"] == "FILE_CREATED" for e in ev_create)

    # Modify
    target_file.write_text("mode=insecure\n", encoding="utf-8")
    ev_mod = fim.collect()
    assert any(e["eventType"] == "FILE_MODIFIED" for e in ev_mod)

    # Delete
    os.remove(new_file)
    ev_del = fim.collect()
    assert any(e["eventType"] == "FILE_DELETED" for e in ev_del)


def test_p1_system_backup_and_restore():
    admin_hdrs = _admin_headers()
    l1_hdrs = _l1_headers()

    # Non-admin cannot trigger backup
    assert client.post("/api/v1/system-health/backup", headers=l1_hdrs).status_code == 403

    bkp = client.post("/api/v1/system-health/backup", headers=admin_hdrs)
    assert bkp.status_code == 200
    backup_id = bkp.json()["backupId"]
    assert "cybershark.db" in bkp.json()["files"]

    rst = client.post("/api/v1/system-health/restore", headers=admin_hdrs, json={"backupId": backup_id})
    assert rst.status_code == 200
    assert rst.json()["restored"] is True
