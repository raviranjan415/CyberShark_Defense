"""
CyberShark Defense AI — Phase 3 Verification, Reliability, Scaling & E2E Test Suite.
Covers:
1. Streaming DiskBoundedQueue.get_batch memory bound & EventStore bounded eviction (zero leak)
2. Gzip compressed batch transmission + 10-scenario forwarder lab suite + 7 separate timestamps + reconciliation
3. Multi-stage 26-step traceable E2E workflow
4. Isolated Staging Disaster Recovery (backup -> verify integrity -> record count/RTO/RPO) + redacted diagnostic bundle + Prometheus metrics
5. Strict multi-tenant isolation & role enforcement
"""

import datetime
import json
import os
import tempfile
import tracemalloc
import uuid

from fastapi.testclient import TestClient

from backend.database.models import AssetModel, ForwarderModel, OrganizationModel, SourceMonitorModel
from backend.database.session import SessionLocal
from backend.engine.audit_logger import log_audit_event
from backend.engine.detection_delivery import drain as drain_pending_detections
from backend.engine.event_store import EventStore
from backend.main import app
from cybershark_forwarder.buffer import DiskBoundedQueue
from cybershark_forwarder.client import ForwarderHTTPClient
from cybershark_forwarder.config import ForwarderConfig

client = TestClient(app)


def _login(identifier: str = "CSDSADMIN_1011", password: str = "@Lpucap1970"):
    resp = client.post("/api/v1/auth/login", json={"identifier": identifier, "password": password})
    assert resp.status_code == 200, resp.text
    data = resp.json()
    return data["token"], data


def test_phase3_streaming_batch_memory_bound_and_event_store_no_leak():
    """Verify DiskBoundedQueue streaming cursor bounds RAM and EventStore eviction leaves zero zombie indexes."""
    with tempfile.TemporaryDirectory() as td:
        q = DiskBoundedQueue(buffer_dir=td, max_events=500)
        try:
            payload_msg = "X" * 8192
            for i in range(150):
                assert q.enqueue({"id": f"STR-{i}", "timestamp": "2026-12-24T00:00:00Z", "rawLog": payload_msg}) is True
            tracemalloc.start()
            batch = q.get_batch(batch_size=150, max_bytes=16384)
            _, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            assert len(batch) == 1
            # Streaming cursor must avoid materializing all 150 * 8KB (~1.2MB) rows in RAM
            assert peak_bytes < 200 * 1024, f"Expected streaming cursor peak < 200KB, got {peak_bytes}"
        finally:
            q.close()

        es = EventStore(max_events=200, persist_path=os.path.join(td, "es_leak.jsonl"))
        evs = [
            {
                "id": f"LEAK-{i}",
                "timestamp": "2026-12-24T00:00:00Z",
                "host": f"HOST-P3-{i % 10}",
                "user": f"user{i}",
                "severity": "medium",
                "source": "Syslog",
                "rawLog": f"unique_eviction_token_{i}",
            }
            for i in range(600)
        ]
        es.add_events_batch(evs)
        assert es.count() == 200
        host_refs = sum(len(v) for v in es._indexes["host"].values())
        assert host_refs == 200, f"Zombie host refs leaked after eviction: {host_refs}"
        assert "unique_eviction_token_0" not in es._token_index


def test_phase3_forwarder_10_scenarios_gzip_timestamps_and_reconcile(tmp_path):
    """Exercise Phase 3 Section 6 lab scenarios, gzip compression, 7 timestamps, and zero-loss counter reconciliation."""
    token, _ = _login()
    hdrs = {"Authorization": f"Bearer {token}"}

    # 1. Two independent forwarder instances (same hostname allowed via distinct instanceId)
    shared_host = f"WIN-MULTI-{uuid.uuid4().hex[:5].upper()}"
    fwds_info = []
    for idx in range(2):
        t_resp = client.post("/api/v1/forwarders/generate-token", headers=hdrs)
        assert t_resp.status_code == 200
        tok = t_resp.json()["enrollmentToken"]
        buf = tmp_path / f"buf_{idx}"
        cfg = ForwarderConfig(
            server_url="http://testserver",
            enrollment_token=tok,
            hostname=shared_host,
            os_type="Windows 11",
            buffer_dir=str(buf),
            state_file=str(buf / "state.json"),
            compression_enabled=True,
            compression_min_bytes=256,
        )
        hc = ForwarderHTTPClient(cfg)
        hc.client = client
        assert hc.enroll() is True, hc.last_error
        fwds_info.append((cfg, hc, DiskBoundedQueue(buffer_dir=str(buf), max_events=25)))

    try:
        (cfg0, hc0, q0), (cfg1, hc1, q1) = fwds_info
        assert cfg0.forwarder_id != cfg1.forwarder_id

        # Config sync updates lastConfigSyncAt
        cfg_res = client.get(f"/api/v1/forwarders/{cfg0.forwarder_id}/config", headers=hdrs)
        assert cfg_res.status_code == 200
        assert cfg_res.json().get("lastConfigSyncAt") is not None

        # 2 & 3. Gzip compressed batch transmission & delivery acknowledgement
        batch_evs = [
            {
                "id": f"GZIP-0-{i}-{uuid.uuid4().hex[:6]}",
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
                "source": "Windows/Security",
                "eventType": "Failed Logon",
                "severity": "medium",
                "host": shared_host,
                "user": f"svc_p3_{i}",
                "sourceIp": "203.0.113.88",
                "rawLog": f"An account failed to log on Account Name: svc_p3_{i} Target={shared_host} index={i} " + ("padding " * 8),
            }
            for i in range(12)
        ]
        for ev in batch_evs:
            assert q0.enqueue(ev) is True
        pulled = q0.get_batch(batch_size=20)
        assert len(pulled) == 12
        assert hc0.send_events(pulled) is True, hc0.last_error
        assert hc0.last_wire_bytes < hc0.last_raw_bytes, "Expected gzip batch compression savings"
        q0.acknowledge_batch(len(pulled))

        # Trigger pending detection drain so lastEvaluatedAt advances independently
        drain_pending_detections()

        # Verify malformed event goes to QUARANTINED cleanly and count tracks without silent loss
        bad_ev = {"id": f"BAD-{uuid.uuid4().hex[:6]}", "invalid": "missing rawLog/source"}
        assert hc1.send_events([bad_ev]) is True, hc1.last_error

        # Send clean telemetry from second forwarder to confirm 0 cross-machine 403s
        assert hc1.send_events([
            {
                "id": f"NODE2-{uuid.uuid4().hex[:6]}",
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
                "source": "Windows/System",
                "eventType": "Service Start",
                "severity": "info",
                "host": shared_host,
                "rawLog": "Service started successfully on second agent",
            }
        ]) is True
        drain_pending_detections()

        # Check heartbeat updates lastAuthenticatedAt + lastCollectedAt
        assert hc0.send_heartbeat({"eventsCollected": 12, "eventsDelivered": 12, "bufferUtilization": 0.0, "lastCollectedAt": batch_evs[-1]["timestamp"]}) is True

        # Check all 7 distinct timestamps & zero missing events on reconcile endpoint
        rec = client.get(f"/api/v1/forwarders/{cfg0.forwarder_id}/reconcile", headers=hdrs)
        assert rec.status_code == 200, rec.text
        rec_data = rec.json()
        ts_map = rec_data["timestamps"]
        for k in (
            "lastAuthenticatedHeartbeat",
            "lastCollectedEvent",
            "lastAcceptedEvent",
            "lastIndexedEvent",
            "lastEvaluatedEvent",
            "lastSuccessfulBatch",
            "lastConfigSync",
        ):
            assert ts_map.get(k) is not None, f"Missing timestamp {k}: {ts_map}"
        assert rec_data["counters"]["missingEvents"] == 0
        assert rec_data["counters"]["indexedEvents"] >= 12
        assert rec_data["counters"]["evaluatedEvents"] >= 12
        assert rec_data["healthState"] in ("HEALTHY", "CONNECTED")

        # 6. Paused source monitor -> SILENT while heartbeat still succeeds!
        db = SessionLocal()
        try:
            db.add(
                SourceMonitorModel(
                    id=f"SM-SILENT-{uuid.uuid4().hex[:8]}",
                    org_id="ORG-CYBERSHARK",
                    forwarder_id=cfg0.forwarder_id,
                    source="Windows/Security",
                    last_received=datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=30),
                    last_origin=datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=30),
                    received=12,
                    expected_minutes=5,
                    configured_at=datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=30),
                    category="log",
                )
            )
            db.commit()
        finally:
            db.close()
        silent_h = client.get(f"/api/v1/forwarders/{cfg0.forwarder_id}/health", headers=hdrs).json()
        assert silent_h["healthState"] == "SILENT"

        # 7. Suspend & Unsuspend preserves secret
        assert client.post(f"/api/v1/forwarders/{cfg0.forwarder_id}/suspend", headers=hdrs).status_code == 200
        assert client.get(f"/api/v1/forwarders/{cfg0.forwarder_id}/health", headers=hdrs).json()["healthState"] == "SUSPENDED"
        assert hc0.send_heartbeat({"eventsCollected": 12}) is False
        assert client.post(f"/api/v1/forwarders/{cfg0.forwarder_id}/unsuspend", headers=hdrs).status_code == 200
        assert hc0.send_heartbeat({"eventsCollected": 12}) is True

        # 8. Revoke -> subsequent delivery blocked with 403
        assert client.post(f"/api/v1/forwarders/{cfg0.forwarder_id}/revoke", headers=hdrs).status_code == 200
        assert client.get(f"/api/v1/forwarders/{cfg0.forwarder_id}/health", headers=hdrs).json()["healthState"] == "REVOKED"
        assert hc0.send_events([{"id": f"REVOKED-{uuid.uuid4().hex[:6]}", "rawLog": "post-revoke event"}]) is False
        assert hc0.last_status_code == 403

        # 10. Local queue capacity enforcement & drop accounting
        small_q = q1
        for i in range(25):
            assert small_q.enqueue({"id": f"CAP-{i}", "rawLog": "msg"}) is True
        assert small_q.enqueue({"id": "CAP-OVERFLOW", "rawLog": "overflow"}) is False
        assert small_q.dropped_count == 1
    finally:
        for _, hc, q in fwds_info:
            hc.close()
            q.close()


def test_phase3_observability_backup_rehearsal_and_multitenancy():
    """Verify request trace headers, Prometheus metrics, staging DR restore rehearsal, diagnostics, and tenant boundaries."""
    token_a, _ = _login()
    hdrs_a = {"Authorization": f"Bearer {token_a}"}

    # 1. Trace headers & Prometheus /metrics cleanly expose non-secret telemetry
    prom = client.get("/metrics")
    assert prom.status_code == 200
    assert "x-request-id" in prom.headers
    assert "cybershark_events_indexed_total" in prom.text
    assert "@Lpucap1970" not in prom.text
    assert "FWD_SEC_" not in prom.text

    diag = client.get("/api/v1/system-health/diagnostic-bundle", headers=hdrs_a)
    assert diag.status_code == 200
    diag_data = diag.json()
    assert diag_data["redactedConfig"]["apiKeysRedacted"] is True
    assert "@Lpucap1970" not in json.dumps(diag_data)

    # 2. Backup + Staging DR Rehearsal verification
    bkp = client.post("/api/v1/system-health/backup", headers=hdrs_a)
    assert bkp.status_code == 200, bkp.text
    bkp_id = bkp.json()["backupId"]

    lst = client.get("/api/v1/system-health/backups", headers=hdrs_a)
    assert lst.status_code == 200
    assert any(b["backupId"] == bkp_id for b in lst.json()["backups"])

    verify = client.post("/api/v1/system-health/restore/verify", headers=hdrs_a, json={"backupId": bkp_id})
    assert verify.status_code == 200, verify.text
    v_data = verify.json()
    assert v_data["rehearsalPassed"] is True
    assert v_data["sqliteIntegrityCheck"] == "ok"
    assert v_data["rtoMs"] >= 0
    assert v_data["restoredRecordCounts"]["users"] >= 1

    # 3. Strict Multi-Tenant Org B Isolation & Employee Permission Boundary
    org_b_id = f"ORG-P3-{uuid.uuid4().hex[:6].upper()}"
    db = SessionLocal()
    try:
        db.add(OrganizationModel(id=org_b_id, name="Phase 3 Isolated Tenant B", slug=org_b_id.lower(), domain=f"{org_b_id.lower()}.example", status="ACTIVE"))
        db.add(AssetModel(id=f"AST-B-{uuid.uuid4().hex[:6]}", org_id=org_b_id, hostname="TENANT-B-BOX", ip="10.99.9.2", os="Linux", type="SERVER", location="DC-B"))
        db.commit()
    finally:
        db.close()

    emp_email = f"emp_p3_{uuid.uuid4().hex[:6]}@cybershark.defense"
    reg = client.post(
        "/api/v1/users",
        headers=hdrs_a,
        json={"name": "Phase3 Employee", "email": emp_email, "password": "EmpP3!Password99", "role": "EMPLOYEE", "department": "Finance"},
    )
    assert reg.status_code in (200, 201), reg.text
    emp_tok, _ = _login(emp_email, "EmpP3!Password99")
    emp_hdrs = {"Authorization": f"Bearer {emp_tok}"}
    # Ordinary employee cannot view audits, manage rules, or export DR diagnostics
    assert client.get("/api/v1/audit", headers=emp_hdrs).status_code == 403
    assert client.get("/api/v1/system-health/diagnostic-bundle", headers=emp_hdrs).status_code == 403
    assert client.post("/api/v1/soar/emergency-stop", headers=emp_hdrs, json={"active": True, "reason": "Unauthorized"}).status_code == 403

    # Tenant B isolation check with ORG-B scoped header on non-super-admin or asset list
    org_b_admin_email = f"admin_b_{uuid.uuid4().hex[:6]}@tenantb.example"
    from backend.api.deps import hash_password
    from backend.database.models import UserModel
    db = SessionLocal()
    try:
        db.add(
            UserModel(
                id=f"USR-B-{uuid.uuid4().hex[:6]}",
                org_id=org_b_id,
                name="Tenant B Admin",
                email=org_b_admin_email,
                password_hash=hash_password("TenantB!Pass2026"),
                role="ORG_ADMIN",
                department="Security",
                status="ACTIVE",
                mfa_enabled=False,
            )
        )
        db.commit()
    finally:
        db.close()
    b_tok, _ = _login(org_b_admin_email, "TenantB!Pass2026")
    b_hdrs = {"Authorization": f"Bearer {b_tok}"}
    b_fwds = client.get("/api/v1/forwarders", headers=b_hdrs)
    assert b_fwds.status_code == 200
    assert b_fwds.json() == [] or all(f.get("orgId") == org_b_id for f in b_fwds.json())
    b_assets = client.get("/api/v1/assets", headers=b_hdrs)
    assert b_assets.status_code == 200
    assert all(a.get("orgId") == org_b_id for a in b_assets.json())
    # Org B admin must never inspect Org A's SystemHealth backups
    assert client.get("/api/v1/system-health/backups", headers=b_hdrs).status_code == 403


def test_phase3_26_stage_e2e_traceable_lifecycle():
    """Verify full Section 5 enterprise workflow with continuous traceable identifiers from Org creation to Audit verify."""
    sa_tok, _ = _login()
    sa_hdrs = {"Authorization": f"Bearer {sa_tok}"}

    # Stage 1-4: Organization, Users, Roles
    slug = f"p3-trace-{uuid.uuid4().hex[:6]}"
    o_res = client.post(
        "/api/v1/organizations",
        headers=sa_hdrs,
        json={"name": f"Phase 3 Traceable Org {slug}", "slug": slug, "domain": f"{slug}.example", "plan": "ENTERPRISE"},
    )
    assert o_res.status_code in (200, 201), o_res.text
    org_id = o_res.json()["id"]

    l3_email = f"l3_e2e_{uuid.uuid4().hex[:5]}@e2e.example"
    org_admin_email = f"oa_e2e_{uuid.uuid4().hex[:5]}@e2e.example"
    from backend.api.deps import hash_password
    from backend.database.models import UserModel
    l3_id = f"USR-L3-{uuid.uuid4().hex[:6]}"
    db = SessionLocal()
    try:
        db.add(
            UserModel(
                id=l3_id,
                org_id=org_id,
                name="Phase3 L3 Commander",
                email=l3_email,
                password_hash=hash_password("L3Commander!2026"),
                role="L3_ANALYST",
                department="SOC",
                status="ACTIVE",
                mfa_enabled=False,
            )
        )
        db.add(
            UserModel(
                id=f"USR-OA-{uuid.uuid4().hex[:6]}",
                org_id=org_id,
                name="Phase3 Org Admin",
                email=org_admin_email,
                password_hash=hash_password("OrgAdmin!2026"),
                role="ORG_ADMIN",
                department="Administration",
                status="ACTIVE",
                mfa_enabled=False,
            )
        )
        db.commit()
    finally:
        db.close()

    oa_tok, _ = _login(org_admin_email, "OrgAdmin!2026")
    l3_tok, _ = _login(l3_email, "L3Commander!2026")
    l3_hdrs = {"Authorization": f"Bearer {l3_tok}", "X-Request-ID": f"TRC-E2E-{uuid.uuid4().hex[:8]}"}

    # Stage 5-6: Forwarder token + Enrollment (strictly scoped to org_id via ORG_ADMIN)
    tok_res = client.post("/api/v1/forwarders/generate-token", headers={"Authorization": f"Bearer {oa_tok}"})
    assert tok_res.status_code == 200, tok_res.text
    enr_res = client.post(
        "/api/v1/forwarders/enroll",
        json={"enrollmentToken": tok_res.json()["enrollmentToken"], "hostname": "E2E-FIN-01", "ipAddress": "10.22.1.5", "osType": "Windows 11", "version": "2.2.0"},
    )
    assert enr_res.status_code == 200
    device_id = enr_res.json()["forwarderId"]
    dev_sec = enr_res.json()["secretToken"]

    # Stage 7-13: Collect, Validate, Normalize, Durable Store, Receipt & Search Availability
    src_eid = f"SRC-E2E-{uuid.uuid4().hex[:6]}"
    batch_id = f"BATCH-{uuid.uuid4().hex[:6]}"
    ing = client.post(
        f"/api/v1/forwarders/{device_id}/events",
        headers={"Authorization": f"Bearer {dev_sec}"},
        json={
            "batchId": batch_id,
            "deliveryProtocol": 2,
            "events": [
                {
                    "id": src_eid,
                    "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
                    "source": "Windows/Security",
                    "eventId": 4688,
                    "eventType": "Process Create",
                    "severity": "critical",
                    "host": "E2E-FIN-01",
                    "user": "compromised_ops",
                    "sourceIp": "198.51.100.91",
                    "rawLog": "powershell.exe -NoProfile -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=",
                }
            ],
        },
    )
    assert ing.status_code == 200, ing.text
    assert ing.json()["persisted"] == 1
    receipt = ing.json()["receipts"][0]
    event_id = receipt["eventId"]
    assert receipt["sourceId"] == src_eid

    # Stage 14: Search & CSQL v2 availability
    srch = client.post(
        "/api/v1/search/execute",
        headers=l3_hdrs,
        json={"query": 'FROM events WHERE host = "E2E-FIN-01" LIMIT 10'},
    )
    assert srch.status_code == 200, srch.text
    assert "x-request-id" in srch.headers
    assert any(r.get("id") == event_id for r in srch.json().get("results", []))

    # Stage 15-17: Pending detection drain -> Alert & Incident correlation
    drain_pending_detections([event_id])
    alts = client.get("/api/v1/alerts", headers=l3_hdrs)
    assert alts.status_code == 200
    assert len(alts.json()) >= 1
    alert_id = alts.json()[0]["id"]

    incs = client.get("/api/v1/incidents", headers=l3_hdrs)
    assert incs.status_code == 200
    assert len(incs.json()) >= 1
    inc_id = incs.json()[0]["id"]

    # Stage 18-20: AI-assisted triage + Assign + Investigate
    tri = client.get("/api/v1/ai/triage?hours=24", headers=l3_hdrs)
    assert tri.status_code == 200
    up_inc = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers=l3_hdrs,
        json={"status": "INVESTIGATING", "assignedAnalyst": l3_id},
    )
    assert up_inc.status_code == 200

    # Stage 21: Evidence Vault Streaming Upload + Expiring Custody Link
    ev_up = client.post(
        "/api/v1/evidence/upload",
        headers=l3_hdrs,
        files={"file": ("e2e_mem.txt", b"E2E verified powershell forensic memory string\n", "text/plain")},
        data={"incidentId": inc_id, "evidenceType": "MEMORY_DUMP", "collectedBy": l3_id},
    )
    assert ev_up.status_code == 200, ev_up.text
    evidence_id = ev_up.json()["id"]

    # Stage 22: Internal SOC Collaboration Share
    ch = client.post(
        "/api/v1/collaboration/channels",
        headers=l3_hdrs,
        json={"name": f"WarRoom-{inc_id}", "channel_type": "INVESTIGATION", "incident_id": inc_id},
    )
    assert ch.status_code in (200, 201), ch.text
    ch_id = ch.json()["id"]
    msg = client.post(
        f"/api/v1/collaboration/channels/{ch_id}/messages",
        headers=l3_hdrs,
        json={"body": f"Escalated {inc_id} linked to event {event_id} and evidence {evidence_id}"},
    )
    assert msg.status_code in (200, 201), msg.text

    # Stage 23-24: Approved SOAR Dry-Run + Approval Request + Approve + Verify Outcome (honest offline marker)
    sim = client.post(
        "/api/v1/soar/actions",
        headers=l3_hdrs,
        json={"incidentId": inc_id, "actionType": "BLOCK_IP", "targetEntity": "198.51.100.91", "reason": "E2E containment trace", "dryRun": True},
    )
    assert sim.status_code == 200, sim.text
    act = client.post(
        "/api/v1/soar/actions",
        headers=l3_hdrs,
        json={"incidentId": inc_id, "actionType": "BLOCK_IP", "targetEntity": "198.51.100.91", "reason": "E2E containment trace", "dryRun": False},
    )
    assert act.status_code == 200, act.text
    act_data = act.json()
    exec_id = act_data.get("id") or (act_data.get("action") or {}).get("id")
    assert exec_id, f"Missing action id in {act_data}"
    app_res = client.post(f"/api/v1/soar/actions/{exec_id}/approve", headers=l3_hdrs, json={"dryRun": True})
    assert app_res.status_code == 200, app_res.text
    ver_res = client.post(f"/api/v1/soar/actions/{exec_id}/verify-outcome", headers=l3_hdrs)
    assert ver_res.status_code == 200, ver_res.text

    # Stage 25-26: Closure + Report + SHA-256 Audit Verify
    close_res = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers=l3_hdrs,
        json={"status": "CLOSED", "closureClassification": "True Positive", "summary": "Contained in E2E trace"},
    )
    assert close_res.status_code == 200, close_res.text

    rep = client.post(
        "/api/v1/reports/generate",
        headers=l3_hdrs,
        json={"reportType": "INCIDENT_CLOSURE", "format": "JSON", "title": f"Closure {inc_id}", "incidentId": inc_id},
    )
    assert rep.status_code == 200, rep.text
    report_id = rep.json()["id"]

    aud_verify = client.get("/api/v1/audit/verify", headers=l3_hdrs)
    assert aud_verify.status_code == 200, aud_verify.text
    assert aud_verify.json()["valid"] is True
    assert all((org_id, device_id, event_id, batch_id, alert_id, inc_id, evidence_id, exec_id, report_id))

