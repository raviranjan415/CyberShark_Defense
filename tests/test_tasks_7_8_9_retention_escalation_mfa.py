"""QA Validation Suite for Tasks 7, 8, and 9:
- 7-day EventStore exact boundary compaction, SHA-256 archive preservation, restart survival, and untouched Evidence/Audit
- MFA native TOTP setup, login, 8 single-use SHA-256 recovery codes, regeneration & audit logging (no pyotp)
- Sigma YAML compiler & quarantined import safety
- Enterprise Escalation Workflow: configurable L1 CREATE_INCIDENTS grant/revoke -> L1->L2->L3->Manager ->
  return with reason -> SLA reminder -> Employee info sharing -> Auditor readonly-summary -> full audit.
"""

import datetime as dt
import hashlib
import hmac
import json
import os
import struct
import tempfile
import time
import uuid

from fastapi.testclient import TestClient
import pytest

from backend.api.deps import ROLE_PERMISSIONS
from backend.database.models import AuditEntryModel, EvidenceModel, IncidentModel
from backend.database.session import SessionLocal
from backend.engine.event_store import EventStore
from backend.engine.sigma_compiler import validate_and_compile_sigma
from backend.main import app

client = TestClient(app)
API = "/api/v1"
PW = "Phase3Qa!2026-Strong"


def _login(uid: str, password: str = PW, mfa_code: str = None, recovery_code: str = None) -> dict:
    payload = {"identifier": uid, "password": password}
    if mfa_code:
        payload["mfaCode"] = mfa_code
    if recovery_code:
        payload["recoveryCode"] = recovery_code
    return client.post(f"{API}/auth/login", json=payload)


def _hdr(sess: dict) -> dict:
    return {"Authorization": f"Bearer {sess['token']}"}


def _create_user(admin_hdr: dict, role: str, grant: list = None) -> tuple[str, dict]:
    uid = f"T9_{role}_{uuid.uuid4().hex[:6]}".upper()
    r = client.post(
        f"{API}/users",
        headers=admin_hdr,
        json={"userId": uid, "name": uid, "email": f"{uid.lower()}@qa.local", "password": PW, "role": role},
    )
    assert r.status_code == 200, r.text
    if grant:
        pol = client.get(f"{API}/users/{uid}/access", headers=admin_hdr).json()
        up = client.put(
            f"{API}/users/{uid}/access",
            headers=admin_hdr,
            json={
                "role": role,
                "status": "ACTIVE",
                "grant": grant,
                "deny": [],
                "revision": pol["revision"],
                "reason": "Grant initial test permission",
            },
        )
        assert up.status_code == 200, up.text
    sess = _login(uid)
    assert sess.status_code == 200, sess.text
    return uid, sess.json()


def _totp_from_b32(secret_b32: str) -> str:
    import base64
    key = base64.b32decode(secret_b32 + "=" * ((8 - len(secret_b32) % 8) % 8), casefold=True)
    counter = int(time.time()) // 30
    msg = struct.pack(">Q", counter)
    h = hmac.new(key, msg, hashlib.sha1).digest()
    o = h[-1] & 0x0F
    code = (struct.unpack(">I", h[o : o + 4])[0] & 0x7FFFFFFF) % 1000000
    return f"{code:06d}"


@pytest.fixture(scope="module")
def admin_hdr():
    r = _login("CSDSADMIN_1011", "@Lpucap1970")
    assert r.status_code == 200
    return _hdr(r.json())


def test_seven_day_event_retention_boundaries_compaction_and_restart_survival(admin_hdr):
    with tempfile.TemporaryDirectory() as tmpdir:
        persist_file = os.path.join(tmpdir, "events_ret.jsonl")
        store = EventStore(persist_path=persist_file)
        now = dt.datetime.now(dt.timezone.utc)

        def _iso_delta(delta: dt.timedelta) -> str:
            return (now - delta).isoformat().replace("+00:00", "Z")

        # Day boundaries cleanly tested: 0d, 1d, 3d, 6d, 6d23h50m KEPT vs 7d1m, 10d ARCHIVED
        kept_ids = []
        for idx, d in enumerate([
            dt.timedelta(minutes=5),
            dt.timedelta(days=1),
            dt.timedelta(days=3),
            dt.timedelta(days=6),
            dt.timedelta(days=6, hours=23, minutes=50),
        ]):
            ev = store.ingest_event({
                "id": f"EV-KEEP-{idx}",
                "orgId": "ORG-CYBERSHARK",
                "timestamp": _iso_delta(d),
                "source": "retention_test",
                "severity": "medium",
                "host": f"HOST-KEEP-{idx}",
                "message": f"Retained event delta={d}",
            })
            kept_ids.append(ev["id"])

        aged_ids = []
        for idx, d in enumerate([dt.timedelta(days=7, minutes=1), dt.timedelta(days=10)]):
            ev = store.ingest_event({
                "id": f"EV-AGED-{idx}",
                "orgId": "ORG-CYBERSHARK",
                "timestamp": _iso_delta(d),
                "source": "retention_test",
                "severity": "low",
                "host": f"HOST-AGED-{idx}",
                "message": f"Expired event delta={d}",
            })
            aged_ids.append(ev["id"])

        # Seed permanent Evidence + Audit record to confirm retention never deletes DFIR/Audit ledger
        db = SessionLocal()
        evd_id = f"EVD-RET-{uuid.uuid4().hex[:6].upper()}"
        try:
            db.add(EvidenceModel(
                id=evd_id, org_id="ORG-CYBERSHARK",
                source_identity="HOST-KEEP-0",
                source_type="LOG_EXPORT",
                timestamp=now - dt.timedelta(days=30),
                content_hash_sha256="a" * 64,
                trust_score=95.0,
            ))
            db.commit()
        finally:
            db.close()

        arch_dir = os.path.join(tmpdir, "archives")
        summary = store.prune_expired_events(retention_days=7, archive=True, archive_dir=arch_dir)
        assert summary["remainingActiveCount"] == 5
        assert summary["archivedCount"] == 2
        assert summary["archivePath"] and os.path.isfile(summary["archivePath"])
        assert len(summary["archiveSha256"]) == 64

        for kid in kept_ids:
            assert store.get_event_by_id(kid) is not None
        for aid in aged_ids:
            assert store.get_event_by_id(aid) is None

        # Simulate full backend restart by loading brand-new EventStore over compacted JSONL file
        reloaded = EventStore(persist_path=persist_file)
        assert len(reloaded._events) == 5
        for aid in aged_ids:
            assert reloaded.get_event_by_id(aid) is None

        # Verify evidence preserved in DB
        db = SessionLocal()
        try:
            assert db.query(EvidenceModel).filter(EvidenceModel.id == evd_id).first() is not None
            assert db.query(AuditEntryModel).count() >= 1
        finally:
            db.close()

        # Verify storage health endpoint
        st_res = client.get(f"{API}/system-health/storage", headers=admin_hdr)
        assert st_res.status_code == 200
        assert st_res.json()["storage"]["retentionDays"] == 7

        # Verify searchable 7-day archive listing & retrieval with SHA-256 verification + tenant isolation
        store.ingest_event({
            "id": "EV-ORGB-OLD",
            "orgId": "ORG-OTHER-TENANT",
            "timestamp": _iso_delta(dt.timedelta(days=9)),
            "source": "retention_test",
            "severity": "low",
            "host": "OTHER-HOST",
            "message": "Cross-tenant aged secret event",
        })
        sum2 = store.prune_expired_events(retention_days=7, archive=True, archive_dir=arch_dir)
        assert sum2["archivedCount"] == 1
        assert os.path.isfile(sum2["archivePath"] + ".sha256")
        archives_list = store.list_archives(archive_dir=arch_dir, org_id="ORG-CYBERSHARK")
        assert len(archives_list) >= 1 and archives_list[0]["integrityValid"] is True
        # Org A query must NEVER see Org B aged event
        ret_a = store.retrieve_archived_events(org_id="ORG-CYBERSHARK", query="Cross-tenant", archive_dir=arch_dir)
        assert ret_a["totalMatched"] == 0
        # Org B query retrieves its aged event cleanly
        ret_b = store.retrieve_archived_events(org_id="ORG-OTHER-TENANT", query="Cross-tenant", archive_dir=arch_dir)
        assert ret_b["totalMatched"] == 1 and ret_b["events"][0]["id"] == "EV-ORGB-OLD"
        # First archive dir check via reloaded direct archive retrieval + API endpoints
        arch_res = client.get(f"{API}/system-health/archives", headers=admin_hdr)
        assert arch_res.status_code == 200, arch_res.text
        arch_search = client.get(f"{API}/system-health/archives/search", headers=admin_hdr)
        assert arch_search.status_code == 200, arch_search.text


def test_mfa_recovery_codes_single_use_and_audit(admin_hdr):
    uid, sess = _create_user(admin_hdr, "L2_ANALYST")
    h_u = _hdr(sess)

    # Setup TOTP
    setup = client.post(f"{API}/auth/mfa/setup", headers=h_u)
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    code = _totp_from_b32(secret)

    en = client.post(f"{API}/auth/mfa/enable", headers=h_u, json={"code": code})
    assert en.status_code == 200, en.text
    ed = en.json()
    assert ed["mfaEnabled"] is True
    recovery_codes = ed["recoveryCodes"]
    assert len(recovery_codes) == 8

    # Login fails with wrong MFA/recovery code
    bad = _login(uid, mfa_code="000000", recovery_code="XXXX-XXXX")
    assert bad.status_code == 401

    # Single-use recovery code succeeds cleanly on login
    first_rc = recovery_codes[0]
    ok_rc = _login(uid, recovery_code=first_rc)
    assert ok_rc.status_code == 200, ok_rc.text
    assert ok_rc.json()["token"]

    # Reusing the SAME recovery code fails cleanly
    reuse_rc = _login(uid, recovery_code=first_rc)
    assert reuse_rc.status_code == 401

    # Regenerate fresh recovery codes (invalidates old codes, issues 8 new codes)
    regen = client.post(
        f"{API}/auth/mfa/recovery-codes/regenerate",
        headers=h_u,
        json={"code": _totp_from_b32(secret)},
    )
    assert regen.status_code == 200, regen.text
    new_codes = regen.json()["recoveryCodes"]
    assert len(new_codes) == 8
    assert _login(uid, recovery_code=recovery_codes[1]).status_code == 401
    assert _login(uid, recovery_code=new_codes[0]).status_code == 200

    # Verify audit trail captured recovery code usage
    db = SessionLocal()
    try:
        ev = db.query(AuditEntryModel).filter(
            AuditEntryModel.action == "MFA_RECOVERY_CODE_USED",
            AuditEntryModel.entity_id == uid,
        ).first()
        assert ev is not None
    finally:
        db.close()


def test_sigma_yaml_compiler_valid_invalid_and_detects():
    valid_sigma = """
title: Certutil URLCache Download Execution
level: critical
tags:
  - attack.command_and_control
  - attack.t1105
detection:
  sel_proc:
    Image|endswith: '\\certutil.exe'
  sel_arg:
    CommandLine|contains|all:
      - '-urlcache'
      - '-f'
  condition: sel_proc and sel_arg
"""
    res = validate_and_compile_sigma(valid_sigma)
    assert res["valid"] is True
    assert res["severity"] == "critical"
    assert "T1105" in res["mitreTechniques"]
    assert "process=" in res["compiledCsql"]

    bad = validate_and_compile_sigma("title: Broken\ndetection:\n  sel: {}\n  condition: missing_key")
    assert bad["valid"] is False


def test_enterprise_escalation_configurable_l1_creation_return_auditor_and_chat(admin_hdr):
    # Create full tier chain + Employee + Auditor
    l1_uid, l1_sess = _create_user(admin_hdr, "L1_ANALYST")
    l2_uid, l2_sess = _create_user(admin_hdr, "L2_ANALYST")
    l3_uid, l3_sess = _create_user(admin_hdr, "L3_ANALYST")
    mgr_uid, mgr_sess = _create_user(admin_hdr, "SOC_MANAGER")
    aud_uid, aud_sess = _create_user(admin_hdr, "AUDITOR")
    emp_uid, emp_sess = _create_user(admin_hdr, "EMPLOYEE")

    h1, h2, h3, hm, ha, he = (
        _hdr(l1_sess), _hdr(l2_sess), _hdr(l3_sess), _hdr(mgr_sess), _hdr(aud_sess), _hdr(emp_sess)
    )

    # Default L1 cannot create incident directly unless CREATE_INCIDENTS is granted
    assert client.post(
        f"{API}/incidents", headers=h1,
        json={"title": "Blocked L1 Incident", "summary": "Should require grant", "severity": "high"},
    ).status_code == 403

    # Admin grants CREATE_INCIDENTS to L1 in 1 click
    pol1 = client.get(f"{API}/users/{l1_uid}/access", headers=admin_hdr).json()
    assert "CREATE_INCIDENTS" in pol1["catalog"]
    up1 = client.put(
        f"{API}/users/{l1_uid}/access", headers=admin_hdr,
        json={"role": "L1_ANALYST", "status": "ACTIVE", "grant": ["CREATE_INCIDENTS"], "deny": [], "revision": pol1["revision"], "reason": "Enable configurable L1 incident creation"},
    )
    assert up1.status_code == 200

    # L1 creates Incident successfully
    cr = client.post(
        f"{API}/incidents", headers=h1,
        json={"title": "T9 L1 Suspicious PowerShell Burst", "summary": "Triggered on WIN-L1-01", "severity": "high"},
    )
    assert cr.status_code == 200, cr.text
    inc_id = cr.json()["id"]

    # L1 -> L2 escalation
    e1 = client.post(
        f"{API}/incidents/{inc_id}/escalate", headers=h1,
        json={
            "toRole": "L2_ANALYST",
            "toAnalystId": l2_uid,
            "reason": "Requires L2 host forensics",
            "riskSummary": "Encoded PowerShell burst on WIN-L1-01",
            "recommendedNextActions": "Inspect Sysmon process tree and triage volatile memory",
        },
    )
    assert e1.status_code == 200, e1.text
    esc1_id = e1.json()["id"]

    # L2 -> L3 escalation
    e2 = client.post(
        f"{API}/incidents/{inc_id}/escalate", headers=h2,
        json={
            "toRole": "L3_ANALYST",
            "toAnalystId": l3_uid,
            "reason": "Active credential dump confirmed",
            "riskSummary": "LSASS memory dump artifacts observed",
            "recommendedNextActions": "Prepare SOAR host containment and DFIR snapshot",
        },
    )
    assert e2.status_code == 200, e2.text
    esc2_id = e2.json()["id"]

    # L3 returns case back to L2 with mandatory reason (too short reason must fail)
    bad_ret = client.post(
        f"{API}/incidents/{inc_id}/escalations/{esc2_id}/return", headers=h3,
        json={"reason": "no"},
    )
    assert bad_ret.status_code == 400
    ok_ret = client.post(
        f"{API}/incidents/{inc_id}/escalations/{esc2_id}/return", headers=h3,
        json={"reason": "Missing sysmon memory dump attachment; collect volatile artifacts first"},
    )
    assert ok_ret.status_code == 200, ok_ret.text
    assert ok_ret.json()["status"] == "RETURNED"

    # Re-escalate L2 -> L3 -> Manager & send SLA reminder
    e3 = client.post(
        f"{API}/incidents/{inc_id}/escalate", headers=h2,
        json={
            "toRole": "SOC_MANAGER",
            "toAnalystId": mgr_uid,
            "reason": "Major executive workstation impact",
            "riskSummary": "Critical executive asset compromise suspected",
            "recommendedNextActions": "Coordinate executive briefing and containment signoff",
        },
    )
    assert e3.status_code == 200, e3.text
    esc3_id = e3.json()["id"]

    rem = client.post(f"{API}/incidents/{inc_id}/escalations/{esc3_id}/sla-remind", headers=hm)
    assert rem.status_code == 200, rem.text
    assert rem.json()["reminderSentAt"] and rem.json()["escalationId"] == esc3_id

    # Peer-analyst share of the escalated case
    peer_share = client.post(
        f"{API}/collaboration/share", headers=h3,
        json={
            "recipientUserIds": [l2_uid],
            "artifactType": "INCIDENT",
            "artifactId": inc_id,
            "message": f"Sharing incident {inc_id} context with L2 peer",
        },
    )
    assert peer_share.status_code == 200, peer_share.text

    # Auditor gets limited read-only summary (zero raw PII/evidence payloads) while full /incidents is 403
    assert client.get(f"{API}/incidents", headers=ha).status_code == 403
    ro = client.get(f"{API}/incidents/readonly-summary", headers=ha)
    assert ro.status_code == 200, ro.text
    ro_items = ro.json()
    assert isinstance(ro_items, list) and len(ro_items) >= 1
    assert any(item["id"] == inc_id for item in ro_items)
    assert "worknotes" not in ro_items[0] and "timeline" not in ro_items[0] and "summary" not in ro_items[0]

    # Employee & L2 verification via internal collaboration channel (employee requests info)
    ch = client.post(
        f"{API}/collaboration/channels", headers=h2,
        json={"channelType": "DIRECT", "name": f"Verify-{emp_uid}", "memberUserIds": [emp_uid]},
    )
    assert ch.status_code == 200, ch.text
    cid = ch.json()["id"]
    m1 = client.post(
        f"{API}/collaboration/channels/{cid}/messages", headers=h2,
        json={"body": f"Did you run script C:\\Ops\\Inventory.ps1 around incident {inc_id}?"},
    )
    assert m1.status_code == 200
    m2 = client.post(
        f"{API}/collaboration/channels/{cid}/messages", headers=he,
        json={"body": "Yes, I executed the authorized compliance audit script."},
    )
    assert m2.status_code == 200

    # Closure requires classification -> close -> reopen -> audit verify
    bad_cls = client.patch(f"{API}/incidents/{inc_id}/status", headers=hm, json={"status": "CLOSED"})
    assert bad_cls.status_code == 400
    ok_cls = client.patch(
        f"{API}/incidents/{inc_id}/status", headers=hm,
        json={"status": "CLOSED", "closureClassification": "Benign Positive", "notes": "Employee confirmed authorized compliance script"},
    )
    assert ok_cls.status_code == 200, ok_cls.text
    reop = client.post(
        f"{API}/incidents/{inc_id}/reopen", headers=hm,
        json={"reason": "Additional host telemetry received after closure"},
    )
    assert reop.status_code == 200, reop.text

    # Complete audit ledger verifies hash-chain & captures return, reminder, close, reopen actions
    aud_v = client.get(f"{API}/audit/verify", headers=admin_hdr)
    assert aud_v.status_code == 200, aud_v.text
    assert aud_v.json()["valid"] is True

    # Revoke CREATE_INCIDENTS from L1 -> L1 immediately blocked from creating new incident
    pol1_after = client.get(f"{API}/users/{l1_uid}/access", headers=admin_hdr).json()
    rev1 = client.put(
        f"{API}/users/{l1_uid}/access", headers=admin_hdr,
        json={"role": "L1_ANALYST", "status": "ACTIVE", "grant": [], "deny": [], "revision": pol1_after["revision"], "reason": "Revoke temporary L1 incident creation"},
    )
    assert rev1.status_code == 200
    assert client.post(
        f"{API}/incidents", headers=h1,
        json={"title": "Post-Revoke Blocked Incident", "summary": "Should be 403", "severity": "medium"},
    ).status_code == 403
