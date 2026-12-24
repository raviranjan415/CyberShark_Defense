"""
Stage 7 Detection Precision/Recall Benchmark & Pipeline Traceability Suite:
1. Quantitative False-Positive / False-Negative (FP/FN) evaluation across labeled attack
   and benign baselines fed directly through CyberShark's normalizer, ingestion pipeline,
   central detection engine, and live incident correlation engine (`recall == 1.0`, `FPR == 0.0`).
2. Malformed raw log quarantine verification (`parsed_ok=False` + `parse_error`, DLQ routing).
3. Full end-to-end Pipeline Traceability verifying `event_id` & `upload_batch_id` survival
   across file upload -> normalizer -> EventStore -> CSQL -> Detection Alert -> Incident ->
   Attack Graph -> SHA-256 hash-chained audit ledger.
"""

import json
import uuid
import datetime
from unittest.mock import AsyncMock

from fastapi.testclient import TestClient

from backend.api.deps import hash_password
from backend.database.models import (
    AlertModel,
    AssetModel,
    AuditEntryModel,
    ForwarderModel,
    IncidentModel,
    OrganizationModel,
    UserModel,
    WatchlistEntryModel,
    WatchlistModel,
)
from backend.database.seed_data import seed_database
from backend.database.session import SessionLocal
from backend.engine.csql_engine import csql_engine
from backend.engine.detection_engine import detection_engine
from backend.engine.event_store import event_store
from backend.engine.normalizer import extract_upload_records, normalize_event
from backend.infrastructure.opensearch import opensearch_service
from backend.infrastructure.wazuh_client import wazuh_client
from backend.main import app


client = TestClient(app)


def _setup_stage7_fpfn_tenant(tag: str):
    org_id = f"ORG-S7FP-{tag}"
    l2_id = f"USR-S7FP-L2-{tag}"
    l3_id = f"USR-S7FP-L3-{tag}"
    l2_email = f"l2_{tag.lower()}@s7fp.local"
    l3_email = f"l3_{tag.lower()}@s7fp.local"
    pwd = "Stage7!BenchmarkPassword99"
    asset_id = f"AST-S7FP-{tag}"
    agent_id = f"7{tag[:3]}" if tag[:3].isdigit() else "701"
    hostname = f"FIN-DC-{tag}"
    host_ip = "10.70.10.20"

    db = SessionLocal()
    try:
        seed_database(db)
        if not db.query(OrganizationModel).filter(OrganizationModel.id == org_id).first():
            db.add(
                OrganizationModel(
                    id=org_id,
                    name=f"Stage7 Benchmark Org {tag}",
                    slug=f"s7fp-{tag.lower()}",
                    domain=f"s7fp-{tag.lower()}.local",
                    plan="ENTERPRISE",
                    status="ACTIVE",
                )
            )
        for uid, name, email, role, perms in [
            (
                l2_id,
                f"Benchmark L2 {tag}",
                l2_email,
                "L2_ANALYST",
                [
                    "VIEW_ALERTS", "VIEW_LOGS", "VIEW_EVENTS", "SEARCH",
                    "INVESTIGATE_INCIDENTS", "MANAGE_CONNECTORS", "MANAGE_RULES",
                    "VIEW_AUDIT", "GENERATE_REPORTS",
                ],
            ),
            (
                l3_id,
                f"Benchmark L3 {tag}",
                l3_email,
                "L3_ANALYST",
                [
                    "VIEW_ALERTS", "VIEW_LOGS", "VIEW_EVENTS", "SEARCH",
                    "INVESTIGATE_INCIDENTS", "MANAGE_CONNECTORS", "MANAGE_RULES",
                    "SOAR_APPROVE_ACTION", "VIEW_AUDIT", "GENERATE_REPORTS",
                ],
            ),
        ]:
            if not db.query(UserModel).filter(UserModel.id == uid).first():
                db.add(
                    UserModel(
                        id=uid,
                        org_id=org_id,
                        name=name,
                        email=email,
                        password_hash=hash_password(pwd),
                        role=role,
                        department="SOC",
                        status="ACTIVE",
                        permissions=json.dumps(perms),
                    )
                )

        if not db.query(AssetModel).filter(AssetModel.id == asset_id).first():
            db.add(
                AssetModel(
                    id=asset_id,
                    org_id=org_id,
                    hostname=hostname,
                    ip=host_ip,
                    os="Windows Server 2022",
                    type="SERVER",
                    location="Core-DC",
                    risk_score=70,
                    evidence_trust_score=95,
                    status="ONLINE",
                )
            )
        if not db.query(ForwarderModel).filter(ForwarderModel.id == agent_id).first():
            db.add(
                ForwarderModel(
                    id=agent_id,
                    org_id=org_id,
                    hostname=hostname,
                    ip_address=host_ip,
                    os_type="WINDOWS",
                    version="2.0.0",
                    auth_token_hash=f"hash-{agent_id}",
                    status="TELEMETRY_ACTIVE",
                    assigned_asset_id=asset_id,
                )
            )
        db.commit()
    finally:
        db.close()

    r2 = client.post("/api/v1/auth/login", json={"identifier": l2_email, "password": pwd})
    assert r2.status_code == 200, r2.text
    r3 = client.post("/api/v1/auth/login", json={"identifier": l3_email, "password": pwd})
    assert r3.status_code == 200, r3.text

    return {
        "org_id": org_id,
        "l2_headers": {"Authorization": f"Bearer {r2.json()['token']}"},
        "l3_headers": {"Authorization": f"Bearer {r3.json()['token']}"},
        "asset_id": asset_id,
        "agent_id": agent_id,
        "hostname": hostname,
        "host_ip": host_ip,
    }


def _alerts_for_host(org_id: str, hostname: str):
    db = SessionLocal()
    try:
        return (
            db.query(AlertModel)
            .filter(AlertModel.org_id == org_id, AlertModel.asset_hostname == hostname)
            .all()
        )
    finally:
        db.close()


def test_stage7_fp_fn_detection_precision_recall_benchmark(monkeypatch):
    """
    Validate 5 True-Attack scenarios (0 False Negatives, recall == 1.0) and
    4 Benign/Malformed Noise scenarios (0 False Positives, FPR == 0.0).
    """
    tag = uuid.uuid4().hex[:6].upper()
    ctx = _setup_stage7_fpfn_tenant(tag)
    org_id = ctx["org_id"]
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")

    tp = 0
    fn = 0
    fp = 0
    tn = 0

    # ==========================================================================
    # TRUE-ATTACK CORPUS (5 scenarios — MUST DETECT, 0 FALSE NEGATIVES)
    # ==========================================================================

    # Attack 1: Brute-Force Sequence (5x Windows 4625 followed by 1x 4624)
    bf_host = f"BF-HOST-{tag}"
    bf_user = f"bf_admin_{tag.lower()}"
    bf_ip = f"198.51.100.{10 + (int(tag[:2], 16) % 200)}"
    for idx in range(5):
        ev = normalize_event(
            {
                "event_id": f"EVT-BF-FAIL-{idx}-{tag}",
                "timestamp": now_iso,
                "host": bf_host,
                "user": bf_user,
                "src_ip": bf_ip,
                "source": "Windows/Security",
                "rawLog": f"EventID=4625 Logon Failure Account={bf_user} IpAddress={bf_ip}",
            },
            org_id=org_id,
        )
        assert ev["severity"] == "low"
        detection_engine.process_event(ev)

    ev_ok = normalize_event(
        {
            "event_id": f"EVT-BF-OK-{tag}",
            "timestamp": now_iso,
            "host": bf_host,
            "user": bf_user,
            "src_ip": bf_ip,
            "source": "Windows/Security",
            "rawLog": f"EventID=4624 An account was successfully logged on TargetUserName={bf_user} IpAddress={bf_ip}",
        },
        org_id=org_id,
    )
    detection_engine.process_event(ev_ok)
    bf_alerts = _alerts_for_host(org_id, bf_host)
    if any("Brute Force" in a.title or "Sequence Match" in a.title for a in bf_alerts):
        tp += 1
    else:
        fn += 1

    # Attack 2: Encoded PowerShell Execution (EventID 4688, untrusted parent winword.exe)
    ps_host = f"PS-HOST-{tag}"
    ps_ev = normalize_event(
        {
            "event_id": f"EVT-PS-{tag}",
            "timestamp": now_iso,
            "host": ps_host,
            "user": "j.smith",
            "eventId": 4688,
            "parentProcess": "winword.exe",
            "process_name": "powershell.exe",
            "process_cmd": "powershell.exe -NoP -NonI -W Hidden -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA=",
            "source": "Windows/Security",
            "rawLog": "EventID=4688 NewProcessName=powershell.exe CommandLine=powershell.exe -enc JABzAD0A",
        },
        org_id=org_id,
    )
    detection_engine.process_event(ps_ev)
    if any(a.technique_id == "T1059.001" for a in _alerts_for_host(org_id, ps_host)):
        tp += 1
    else:
        fn += 1

    # Attack 3: Unauthorized FIM Tampering on Critical System Binary/Config Path
    fim_host = f"FIM-HOST-{tag}"
    fim_ev = normalize_event(
        {
            "event_id": f"EVT-FIM-{tag}",
            "timestamp": now_iso,
            "host": fim_host,
            "user": "www-data",
            "source": "CyberShark FIM",
            "syscheck": {
                "path": "/etc/passwd",
                "event": "modified",
                "sha256_after": "ab" * 32,
            },
            "rawLog": "Integrity checksum changed for '/etc/passwd' (modified)",
        },
        org_id=org_id,
    )
    assert fim_ev["category"] == "file"
    assert fim_ev["file_path"] == "/etc/passwd"
    detection_engine.process_event(fim_ev)
    if any(a.technique_id in ("T1098", "T1565.001") for a in _alerts_for_host(org_id, fim_host)):
        tp += 1
    else:
        fn += 1

    # Attack 4: High-Severity Alert Burst (rule.level >= 8) targeting Asset with Live CVEs
    live_alerts_burst = [
        {
            "event_id": f"EVT-BURST-1-{tag}",
            "timestamp": now_iso,
            "agent": {"id": ctx["agent_id"], "name": ctx["hostname"], "ip": ctx["host_ip"]},
            "agent_id": ctx["agent_id"],
            "hostname": ctx["hostname"],
            "host_ip": ctx["host_ip"],
            "rule": {"id": "92011", "level": 10, "description": "Credential dumping behavior detected", "mitre": {"id": ["T1003.001"], "tactic": ["Credential Access"]}},
            "rule_level": 10,
            "severity": "high",
            "data": {"srcip": "203.0.113.99", "dstip": ctx["host_ip"], "dstuser": "svc_sql"},
        },
        {
            "event_id": f"EVT-BURST-2-{tag}",
            "timestamp": now_iso,
            "agent": {"id": ctx["agent_id"], "name": ctx["hostname"], "ip": ctx["host_ip"]},
            "agent_id": ctx["agent_id"],
            "hostname": ctx["hostname"],
            "host_ip": ctx["host_ip"],
            "rule": {"id": "92055", "level": 13, "description": "Remote service creation after credential dump", "mitre": {"id": ["T1021.002"], "tactic": ["Lateral Movement"]}},
            "rule_level": 13,
            "severity": "critical",
            "data": {"srcip": "203.0.113.99", "dstip": ctx["host_ip"], "dstuser": "svc_sql"},
        },
    ]
    monkeypatch.setattr(opensearch_service, "search_wazuh_alerts", lambda **kw: {"events": live_alerts_burst, "total": 2})
    monkeypatch.setattr(
        opensearch_service,
        "search_wazuh_vulnerabilities",
        lambda **kw: {
            "vulnerabilities": [
                {"vulnerability": {"id": "CVE-2026-4401", "severity": "Critical", "score": 9.8}, "package": {"name": "openssh"}},
                {"vulnerability": {"id": "CVE-2026-4402", "severity": "High", "score": 8.4}, "package": {"name": "openssl"}},
            ],
            "total": 2,
        },
    )
    corr_res = client.post(
        "/api/v1/incidents/correlate-live",
        headers=ctx["l3_headers"],
        json={"windowMinutes": 60, "minRuleLevel": 8},
    )
    assert corr_res.status_code == 200, corr_res.text
    corr_j = corr_res.json()
    if (
        corr_j["correlatedClusters"] == 1
        and len(corr_j["createdIncidents"]) == 1
        and corr_j["createdIncidents"][0]["riskScore"] >= 80.0
        and corr_j["createdIncidents"][0]["cveExposureCount"] == 2
    ):
        tp += 1
    else:
        fn += 1

    # Attack 5: Watchlist IOC IP Match at Ingest Time
    wl_host = f"WL-HOST-{tag}"
    malicious_ioc_ip = "203.0.113.245"
    wl_resp = client.post(
        "/api/v1/watchlists",
        headers=ctx["l3_headers"],
        json={"name": f"C2 Watchlist {tag}", "category": "malicious_ips", "description": "Stage 7 IOC test"},
    )
    assert wl_resp.status_code == 200, wl_resp.text
    wl_id = wl_resp.json()["id"]
    ent_resp = client.post(
        f"/api/v1/watchlists/{wl_id}/entries",
        headers=ctx["l3_headers"],
        json={"value": malicious_ioc_ip, "severity": "critical", "label": "Known C2 Node"},
    )
    assert ent_resp.status_code == 200, ent_resp.text

    wl_commit = client.post(
        "/api/v1/ingest/upload/commit",
        headers=ctx["l3_headers"],
        json={
            "filename": f"ioc_{tag}.jsonl",
            "fileFormat": "jsonl",
            "sourcetype": "FIREWALL",
            "content": json.dumps({
                "event_id": f"EVT-WL-{tag}",
                "timestamp": now_iso,
                "host": wl_host,
                "user": "net_svc",
                "src_ip": malicious_ioc_ip,
                "dst_ip": ctx["host_ip"],
                "message": f"Outbound firewall connection matched C2 IP {malicious_ioc_ip}",
            }),
        },
    )
    assert wl_commit.status_code == 200, wl_commit.text
    assert wl_commit.json()["ingested_count"] == 1
    if any("Watchlist IOC" in a.title for a in _alerts_for_host(org_id, wl_host)):
        tp += 1
    else:
        fn += 1

    # ==========================================================================
    # BENIGN NOISE & MALFORMED CORPUS (4 scenarios — MUST NOT FALSE-ALERT, FP == 0)
    # ==========================================================================

    # Benign 1: Single routine normal logon (4624) from internal host
    ok_host = f"OK-LOGIN-{tag}"
    ok_ev = normalize_event(
        {
            "event_id": f"EVT-OK-{tag}",
            "timestamp": now_iso,
            "host": ok_host,
            "user": "corp_alice",
            "src_ip": "10.10.2.50",
            "source": "Windows/Security",
            "rawLog": f"EventID=4624 An account was successfully logged on TargetUserName=corp_alice Computer={ok_host} IpAddress=10.10.2.50",
        },
        org_id=org_id,
    )
    detection_engine.process_event(ok_ev)
    if len(_alerts_for_host(org_id, ok_host)) == 0:
        tn += 1
    else:
        fp += 1

    # Benign 2: Single isolated password typo (1x 4625) below brute-force threshold -> stays 'low', 0 alerts
    typo_host = f"TYPO-HOST-{tag}"
    typo_ev = normalize_event(
        {
            "event_id": f"EVT-TYPO-{tag}",
            "timestamp": now_iso,
            "host": typo_host,
            "user": f"typo_user_{tag.lower()}",
            "src_ip": "10.10.2.99",
            "source": "Windows/Security",
            "rawLog": f"EventID=4625 Logon Failure TargetUserName=typo_user_{tag.lower()} IpAddress=10.10.2.99",
        },
        org_id=org_id,
    )
    assert typo_ev["severity"] == "low"
    detection_engine.process_event(typo_ev)
    db = SessionLocal()
    try:
        bf_incidents = (
            db.query(IncidentModel)
            .filter(IncidentModel.org_id == org_id, IncidentModel.grouping_key == f"typo_user_{tag.lower()}")
            .all()
        )
    finally:
        db.close()
    if len(_alerts_for_host(org_id, typo_host)) == 0 and len(bf_incidents) == 0:
        tn += 1
    else:
        fp += 1

    # Benign 3: Benign maintenance script & normal HTTP 200 traffic + benign temp log read
    maint_host = f"MAINT-HOST-{tag}"
    for b_idx, b_raw in enumerate([
        {
            "event_id": f"EVT-MAINT-1-{tag}",
            "timestamp": now_iso,
            "host": maint_host,
            "user": "sccm_svc",
            "eventType": "Process Execution",
            "rawLog": "powershell.exe -NoProfile -Command Get-WinEvent -LogName Application",
        },
        {
            "event_id": f"EVT-MAINT-2-{tag}",
            "timestamp": now_iso,
            "host": maint_host,
            "src_ip": "10.10.5.12",
            "rawLog": '10.10.5.12 - alice [03/Dec/2026:10:00:00 +0000] "GET /api/v1/health HTTP/1.1" 200 512',
        },
        {
            "event_id": f"EVT-MAINT-3-{tag}",
            "timestamp": now_iso,
            "host": maint_host,
            "source": "CyberShark FIM",
            "file_path": "/tmp/cybershark_healthcheck.tmp",
            "action": "read",
            "rawLog": "Routine read of /tmp/cybershark_healthcheck.tmp",
        },
    ]):
        b_ev = normalize_event(b_raw, org_id=org_id)
        detection_engine.process_event(b_ev)
    if len(_alerts_for_host(org_id, maint_host)) == 0:
        tn += 1
    else:
        fp += 1

    # Benign 4: Malformed raw log line -> routes cleanly to DLQ (parsed_ok=False + parse_error), 0 false detections
    mal_upload = client.post(
        "/api/v1/ingest/upload/commit",
        headers=ctx["l3_headers"],
        json={
            "filename": f"corrupt_{tag}.jsonl",
            "fileFormat": "jsonl",
            "sourcetype": "RAW_TEST",
            "content": "{corrupt_not_json_line_missing_braces\n",
        },
    )
    assert mal_upload.status_code == 200, mal_upload.text
    mal_j = mal_upload.json()
    assert mal_j["dlq_count"] == 1
    assert mal_j["ingested_count"] == 0

    parsed_fmt, parsed_recs = extract_upload_records("corrupt.jsonl", b"{not_json_at_all\n", file_format="jsonl")
    assert parsed_fmt == "jsonl"
    norm_bad = normalize_event(parsed_recs[0], org_id=org_id)
    assert norm_bad["parsed_ok"] is False
    assert bool(norm_bad.get("parse_error")) is True

    dlq_res = client.get("/api/v1/ingest/dlq", headers=ctx["l3_headers"])
    assert dlq_res.status_code == 200
    assert len(dlq_res.json().get("items", [])) >= 1
    if len(_alerts_for_host(org_id, "unknown")) == 0:
        tn += 1
    else:
        fp += 1

    # Quantitative Benchmark Assertions
    recall = tp / (tp + fn)
    precision = tp / (tp + fp)
    false_positive_rate = fp / (fp + tn)
    assert tp == 5 and fn == 0
    assert fp == 0 and tn == 4
    assert recall == 1.0
    assert precision == 1.0
    assert false_positive_rate == 0.0


def test_stage7_end_to_end_pipeline_traceability(monkeypatch):
    """
    Prove `event_id` & `upload_batch_id` survive intact from:
    Upload Commit -> Normalizer -> EventStore -> CSQL Search -> Detection Alert ->
    Correlated Incident -> Attack Graph -> Hash-Chained Audit Ledger.
    """
    tag = uuid.uuid4().hex[:6].upper()
    ctx = _setup_stage7_fpfn_tenant(tag)
    trace_host = f"TRACE-SRV-{tag}"
    trace_event_id = f"EVT-TRACE-{tag}"
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")

    # 1. File Upload Commit
    upload_resp = client.post(
        "/api/v1/ingest/upload/commit",
        headers=ctx["l3_headers"],
        json={
            "filename": f"trace_{tag}.jsonl",
            "fileFormat": "jsonl",
            "sourcetype": "WINDOWS_EVENT",
            "sourceName": "Stage7 Traceability Upload",
            "content": json.dumps({
                "event_id": trace_event_id,
                "timestamp": now_iso,
                "host": trace_host,
                "user": "t.operator",
                "eventId": 4688,
                "parentProcess": "winword.exe",
                "process_name": "powershell.exe",
                "process_cmd": "powershell.exe -NoProfile -enc VAByAGEAYwBlAFQAZQBzAHQA",
                "source": "Windows/Security",
                "rawLog": f"EventID=4688 Computer={trace_host} NewProcessName=powershell.exe -enc VAByAGEAYwBlAFQAZQBzAHQA",
            }),
        },
    )
    assert upload_resp.status_code == 200, upload_resp.text
    u_j = upload_resp.json()
    batch_id = u_j["upload_batch_id"]
    assert u_j["ingested_count"] == 1
    assert trace_event_id in u_j["acceptedIds"]

    # 2. Verify EventStore persistence retains exact event_id & upload_batch_id
    stored = event_store.get_event_by_id(trace_event_id)
    assert stored is not None
    assert stored["id"] == trace_event_id
    assert stored["upload_batch_id"] == batch_id

    # 3. Verify CSQL query with batch_id resolves exact event_id
    csql_res = client.post(
        "/api/v1/search/query",
        headers=ctx["l3_headers"],
        json={"mode": "CSQL", "query": f'search batch_id="{batch_id}" AND host="{trace_host}"'},
    )
    assert csql_res.status_code == 200, csql_res.text
    c_j = csql_res.json()
    assert c_j["success"] is True
    assert c_j["count"] == 1
    assert c_j["results"][0]["event_id"] == trace_event_id

    # 4. Verify Detection Alert & Correlated Incident carry exact trace_event_id
    db = SessionLocal()
    try:
        alerts = (
            db.query(AlertModel)
            .filter(AlertModel.org_id == ctx["org_id"], AlertModel.asset_hostname == trace_host)
            .all()
        )
        assert len(alerts) >= 1
        assert any(trace_event_id in json.loads(a.evidence_ids or "[]") for a in alerts)

        inc = (
            db.query(IncidentModel)
            .filter(IncidentModel.org_id == ctx["org_id"])
            .order_by(IncidentModel.created_at.desc())
            .first()
        )
        assert inc is not None
        assert trace_event_id in json.loads(inc.evidence_ids or "[]")
        inc_id = inc.id
    finally:
        db.close()

    # 5. Verify Attack Graph renders traced incident & host entities
    monkeypatch.setattr(opensearch_service, "search_wazuh_alerts", lambda **kw: {"events": [], "total": 0})
    monkeypatch.setattr(opensearch_service, "search_wazuh_vulnerabilities", lambda **kw: {"vulnerabilities": [], "total": 0})
    monkeypatch.setattr(wazuh_client, "get_syscheck_files", AsyncMock(return_value={"data": {"affected_items": []}}))

    g_res = client.get(f"/api/v1/dfir/graph?caseId={inc_id}", headers=ctx["l3_headers"])
    assert g_res.status_code == 200, g_res.text
    g_j = g_res.json()
    node_ids = {n["id"] for n in g_j["nodes"]}
    assert inc_id in node_ids
    assert f"host:{trace_host}" in node_ids
    assert any(trace_host.lower() in n["label"].lower() for n in g_j["nodes"])

    # 6. Verify SHA-256 Hash-Chained Audit Ledger integrity + upload audit trace
    audit_res = client.get("/api/v1/audit/verify", headers=ctx["l3_headers"])
    assert audit_res.status_code == 200, audit_res.text
    assert audit_res.json()["valid"] is True

    db = SessionLocal()
    try:
        audit_actions = {
            row.action
            for row in db.query(AuditEntryModel)
            .filter(AuditEntryModel.org_id == ctx["org_id"], AuditEntryModel.entity_id == batch_id)
            .all()
        }
        assert "FILE_UPLOAD_INGESTED" in audit_actions
    finally:
        db.close()
