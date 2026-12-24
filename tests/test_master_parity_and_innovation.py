import uuid
from fastapi.testclient import TestClient
from backend.main import app

client = TestClient(app)


def _admin_headers():
    r = client.post("/api/v1/auth/login", json={"identifier": "CSDSADMIN_1011", "password": "@Lpucap1970"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_api_keys_hec_and_syslog_ingestion():
    hdrs = _admin_headers()

    # 1. Create scoped API Key
    key_resp = client.post(
        "/api/v1/auth/api-keys",
        headers=hdrs,
        json={"name": "HEC Prod Collector", "scopes": ["INGEST_EVENTS"], "expiresInDays": 30},
    )
    assert key_resp.status_code == 201, key_resp.text
    raw_key = key_resp.json()["apiKey"]
    key_id = key_resp.json()["id"]

    # 2. Ingest via HEC with X-API-Key
    unique_tag = f"HEC-{uuid.uuid4().hex[:6]}"
    hec_resp = client.post(
        "/api/v1/ingest/hec",
        headers={"X-API-Key": raw_key},
        json={"events": [{"eventType": "Process Creation", "host": "APP-01", "rawLog": f"cmd.exe {unique_tag}"}]},
    )
    assert hec_resp.status_code == 200, hec_resp.text
    assert hec_resp.json()["ingested"] == 1

    # 3. Ingest RFC 5424 & RFC 3164 Syslog lines (timestamps are generated, never hard-coded)
    import datetime as _dt
    _now = _dt.datetime.now(_dt.timezone.utc)
    syslog_resp = client.post(
        "/api/v1/ingest/syslog",
        headers={"X-API-Key": raw_key},
        json={
            "lines": [
                f"<34>1 {_now:%Y-%m-%dT%H:%M:%SZ} fw-edge-01 sshd 1234 ID47 - Failed password for {unique_tag}",
                f"<13>{_now:%b} {_now.day:>2} {_now:%H:%M:%S} web-02 nginx: GET /admin {unique_tag}",
            ]
        },
    )
    assert syslog_resp.status_code == 200, syslog_resp.text
    assert syslog_resp.json()["parsedCount"] == 2

    # 4. Verify searchable via CSQL
    search_resp = client.post(
        "/api/v1/search/execute",
        headers=hdrs,
        json={"mode": "CSQL", "query": f"search {unique_tag}"},
    )
    assert search_resp.status_code == 200
    assert search_resp.json()["count"] == 3

    # 5. Revoke API Key -> subsequent HEC call must fail 401
    del_resp = client.delete(f"/api/v1/auth/api-keys/{key_id}", headers=hdrs)
    assert del_resp.status_code == 200
    assert client.post("/api/v1/ingest/hec", headers={"X-API-Key": raw_key}, json={"events": [{"rawLog": "x"}]}).status_code == 401


def test_search_history_and_scheduled_alerts():
    hdrs = _admin_headers()
    tag = f"SCH-{uuid.uuid4().hex[:6]}"
    client.post(
        "/api/v1/events/ingest",
        headers=hdrs,
        json={"eventType": "Suspicious Activity", "host": "DESKTOP-001", "rawLog": tag},
    )
    # Run search to record history
    client.post("/api/v1/search/execute", headers=hdrs, json={"mode": "CSQL", "query": f"search {tag}"})
    hist = client.get("/api/v1/search/history", headers=hdrs)
    assert hist.status_code == 200
    assert any(tag in h["query"] for h in hist.json())

    # Create scheduled search with alertOnMatch=True and run scheduler
    sav = client.post(
        "/api/v1/search/saved",
        headers=hdrs,
        json={"title": f"Alert {tag}", "query": f"search {tag}", "alertOnMatch": True},
    )
    assert sav.status_code == 200
    sched = client.post("/api/v1/search/run-scheduled", headers=hdrs)
    assert sched.status_code == 200
    assert len(sched.json()["alertsTriggered"]) >= 1


def test_rba_entity_risk_ueba_and_asset_sca():
    hdrs = _admin_headers()

    # UEBA: same user authenticates from two distinct IPs
    ueba_user = f"ueba_user_{uuid.uuid4().hex[:5]}"
    client.post(
        "/api/v1/events/ingest",
        headers=hdrs,
        json={"eventType": "User Login Success", "user": ueba_user, "sourceIp": "10.10.1.5", "host": "DESKTOP-001"},
    )
    client.post(
        "/api/v1/events/ingest",
        headers=hdrs,
        json={"eventType": "User Login Success", "user": ueba_user, "sourceIp": "198.51.100.88", "host": "DESKTOP-001"},
    )
    ueba = client.post("/api/v1/detection-engine/ueba/analyze", headers=hdrs)
    assert ueba.status_code == 200
    assert ueba.json()["anomaliesDetected"] >= 1

    # RBA Entity Risk
    rba = client.get("/api/v1/detection-engine/entity-risk", headers=hdrs)
    assert rba.status_code == 200
    assert "entities" in rba.json()

    # Asset SCA
    assets = client.get("/api/v1/assets", headers=hdrs).json()
    assert len(assets) >= 1
    sca = client.post(f"/api/v1/assets/{assets[0]['id']}/sca", headers=hdrs)
    assert sca.status_code == 200
    assert "complianceScore" in sca.json()


def test_incident_grouping_playbook_execution_and_retention():
    hdrs = _admin_headers()

    # Incident Grouping
    alerts = client.get("/api/v1/alerts", headers=hdrs).json()
    assert len(alerts) >= 1
    grp = client.post(
        "/api/v1/incidents/group-alerts",
        headers=hdrs,
        json={"alertIds": [alerts[0]["id"]], "title": "Grouped Correlation Incident"},
    )
    assert grp.status_code == 200
    inc_id = grp.json()["id"]

    # Custom Playbook Designer & Execution
    pb = client.post(
        "/api/v1/soar/playbooks",
        headers=hdrs,
        json={
            "name": "Automated Triage & Note",
            "steps": [{"actionType": "LOG_NOTE"}, {"actionType": "ENRICH_IOC"}],
        },
    )
    assert pb.status_code == 201
    pb_exec = client.post(
        f"/api/v1/soar/playbooks/{pb.json()['id']}/execute",
        headers=hdrs,
        json={"incidentId": inc_id, "targetEntity": "DESKTOP-001"},
    )
    assert pb_exec.status_code == 200
    assert pb_exec.json()["stepsExecuted"] == 2

    # Autonomous Evidence Intelligence: Forensic Orchestration & Response Plan
    fo = client.post(f"/api/v1/orchestrator/forensics/{inc_id}", headers=hdrs)
    assert fo.status_code == 200
    rp = client.post(f"/api/v1/orchestrator/response-plan/{inc_id}", headers=hdrs)
    assert rp.status_code == 200
    assert len(rp.json()["recommendedActions"]) >= 2

    # Data Retention & Archiving
    ret = client.post("/api/v1/system-health/retention/enforce", headers=hdrs, json={"retentionDays": 365})
    assert ret.status_code == 200
    assert "archiveSha256" in ret.json()
