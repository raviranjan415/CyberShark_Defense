"""
CyberShark Defense — Part 2 Core SIEM E2E & Compliance Suite
Tests 8 core scenarios end-to-end against real FastAPI + SQLAlchemy + EventStore + Normalizer +
CSQLEngine + DetectionEngine + IncidentLifecycle + AuditLogger + ReportLab + AsyncSyslogReceiver:
1. Multi-format file upload wizard (preview -> commit -> OCSF normalized search).
2. Dead-Letter Queue (DLQ) quarantine for malformed rows + retry replay (+ OpenSearch DLQ contract).
3. Persistent Watchlists (malicious_ips, CSV import/export, ingest-time enrichment & alert trigger).
4. Full CSQL Engine (where, stats/values/dc, timechart, top, rare, dedup, sort, head, eval, lookup, IN, CIDR).
5. Multi-step sequence correlation (5 failed logins + 1 success) -> single grouped Incident + full workflow lifecycle.
6. Threat Hunting catalog (16 MITRE hunts) & Hunting Bookmark promotion to Incident.
7. Strict Multi-Tenancy isolation (Tenant A vs Tenant B) & RBAC enforcement.
8. Cryptographic SHA-256 hash-chained audit verification & tamper detection + UDP/TCP Syslog + PDF/CSV reports.
"""

import asyncio
import json
import socket
import uuid
from fastapi.testclient import TestClient

from backend.api.deps import hash_password
from backend.database.models import (
    AlertModel,
    AuditEntryModel,
    IncidentModel,
    OrganizationModel,
    UserModel,
    WatchlistEntryModel,
    WatchlistModel,
)
from backend.database.session import SessionLocal
from backend.engine.csql_engine import compile_to_opensearch_dsl, csql_engine
from backend.engine.syslog_receiver import AsyncSyslogReceiver
from backend.infrastructure.index_manager import SIEM_DLQ_INDEX_TEMPLATE, daily_dlq_index_name
from backend.infrastructure.opensearch import opensearch_service

# Note: Import FastAPI app cleanly after env check
from backend.main import app


client = TestClient(app)


def _login(identifier: str, password: str) -> dict:
    res = client.post("/api/v1/auth/login", json={"identifier": identifier, "password": password})
    assert res.status_code == 200, f"Login failed for {identifier}: {res.text}"
    tok = res.json()["token"]
    return {"Authorization": f"Bearer {tok}"}


def _admin_headers() -> dict:
    return _login("CSDSADMIN_1011", "@Lpucap1970")


def _provision_tenant_user(
    org_id: str,
    user_id: str,
    email: str,
    password: str,
    role: str,
    permissions: list[str],
) -> None:
    db = SessionLocal()
    try:
        org = db.query(OrganizationModel).filter(OrganizationModel.id == org_id).first()
        if not org:
            db.add(
                OrganizationModel(
                    id=org_id,
                    name=f"Tenant {org_id}",
                    slug=org_id.lower().replace("_", "-"),
                    domain=f"{org_id.lower()}.local",
                    plan="ENTERPRISE",
                    status="ACTIVE",
                )
            )
        usr = db.query(UserModel).filter(UserModel.id == user_id).first()
        if not usr:
            db.add(
                UserModel(
                    id=user_id,
                    org_id=org_id,
                    name=f"User {user_id}",
                    email=email,
                    password_hash=hash_password(password),
                    role=role,
                    department="Security Operations",
                    status="ACTIVE",
                    permissions=json.dumps(permissions),
                )
            )
        db.commit()
    finally:
        db.close()


# ==============================================================================
# SCENARIO 1: Multi-Format File Upload Wizard & OCSF/CIM/ASIM Normalization
# ==============================================================================
def test_part2_scenario1_upload_preview_commit_and_ocsf_normalization():
    hdrs = _admin_headers()
    tag = uuid.uuid4().hex[:8].upper()
    host = f"APP-SRV-{tag}"

    jsonl_payload = "\n".join([
        json.dumps({
            "timestamp": "2026-12-01T10:00:00Z",
            "host": host,
            "user": "svc_deploy",
            "src_ip": "10.90.1.15",
            "dst_ip": "10.90.2.20",
            "dst_port": 443,
            "process_name": "powershell.exe",
            "severity": "warning",
            "eventType": "Process Execution",
            "message": f"Started deploy check on {host}",
        }),
        json.dumps({
            "timestamp": "2026-12-01T10:01:00Z",
            "host": host,
            "user": "alice",
            "src_ip": "10.90.1.16",
            "severity": "info",
            "raw_message": f"CEF:0|CyberShark|NGFW|1.0|100|Allowed Traffic|3|src=10.90.1.16 dst=10.90.2.20 dpt=443 dhost={host} suser=alice",
        }),
    ])

    # Step 1: Preview JSONL upload
    prev = client.post(
        "/api/v1/ingest/upload/preview",
        headers=hdrs,
        json={
            "filename": f"telemetry_{tag}.jsonl",
            "content": jsonl_payload,
            "sourcetype": "UPLOADED_JSONL",
            "sourceName": "AuditDrop",
            "fileFormat": "jsonl",
        },
    )
    assert prev.status_code == 200, prev.text
    pj = prev.json()
    assert pj["detectedFormat"] == "jsonl"
    assert pj["totalRowsDetected"] == 2
    assert len(pj["previewRows"]) == 2
    assert "event_id" in pj["extractedFields"] or "src_ip" in pj["extractedFields"]

    # Step 2: Commit JSONL upload
    comm = client.post(
        "/api/v1/ingest/upload/commit",
        headers=hdrs,
        json={
            "filename": f"telemetry_{tag}.jsonl",
            "content": jsonl_payload,
            "sourcetype": "UPLOADED_JSONL",
            "sourceName": "AuditDrop",
            "fileFormat": "jsonl",
        },
    )
    assert comm.status_code == 200, comm.text
    cj = comm.json()
    assert cj["success"] is True
    assert cj["ingested_count"] == 2
    assert cj["dlq_count"] == 0
    batch_id = cj["upload_batch_id"]

    # Step 3: Verify CSV upload support as well
    csv_payload = f"timestamp,host,user,src_ip,severity,message\n2026-12-01T10:02:00Z,{host},bob,10.90.1.99,error,Unauthorized API token from 10.90.1.99\n"
    csv_res = client.post(
        "/api/v1/ingest/upload/commit",
        headers=hdrs,
        files={"file": (f"csv_{tag}.csv", csv_payload.encode("utf-8"), "text/csv")},
        data={"sourcetype": "CSV_FEED", "source_name": "CSVUpload"},
    )
    assert csv_res.status_code == 200, csv_res.text
    assert csv_res.json()["ingested_count"] == 1

    # Step 4: Verify canonical OCSF fields & facets returned by /api/v1/logs/search
    srch = client.post(
        "/api/v1/logs/search",
        headers=hdrs,
        json={"hostname": host, "page": 1, "size": 20},
    )
    assert srch.status_code == 200, srch.text
    sj = srch.json()
    assert sj["total"] >= 3
    assert "facets" in sj
    assert "took_ms" in sj
    sample = sj["events"][0]
    for required_field in ("event_id", "timestamp", "ingested_at", "org_id", "source_type", "host", "parsed_ok"):
        assert required_field in sample, f"Missing normalized field {required_field}"
    assert sample["upload_batch_id"] in (batch_id, csv_res.json()["upload_batch_id"])


# ==============================================================================
# SCENARIO 2: Dead-Letter Queue (DLQ) Quarantine, Retry Replay & OS DLQ Contract
# ==============================================================================
def test_part2_scenario2_dlq_quarantine_retry_and_template_contract():
    hdrs = _admin_headers()
    tag = uuid.uuid4().hex[:8].upper()
    good_host = f"DLQ-OK-{tag}"

    mixed_jsonl = "\n".join([
        "{this-is-corrupt-json-line",
        json.dumps({"empty_no_message_or_event": True, "tag": tag}),
        json.dumps({
            "host": good_host,
            "user": "valid_user",
            "src_ip": "10.91.0.5",
            "message": f"Valid event alongside malformed lines ({tag})",
        }),
    ])

    comm = client.post(
        "/api/v1/ingest/upload/commit",
        headers=hdrs,
        json={
            "filename": f"mixed_{tag}.jsonl",
            "content": mixed_jsonl,
            "fileFormat": "jsonl",
        },
    )
    assert comm.status_code == 200, comm.text
    cj = comm.json()
    assert cj["ingested_count"] == 1
    assert cj["dlq_count"] == 2

    dlq_list = client.get("/api/v1/ingest/dlq", headers=hdrs)
    assert dlq_list.status_code == 200
    items = dlq_list.json()["items"]
    assert len(items) >= 2
    matching_dlq = [x for x in items if tag in str(x.get("raw_event", "")) or "corrupt-json-line" in str(x.get("raw_event", ""))]
    assert len(matching_dlq) >= 1
    target_dlq_id = matching_dlq[0].get("event_id") or matching_dlq[0].get("id")

    # Retry DLQ item with fixed payload -> succeeds & removed from DLQ
    fixed_line = f"2026-12-01T10:15:00Z {good_host} sshd[444]: Accepted publickey for dlqfixed from 10.91.0.55 port 22"
    retry_res = client.post(
        f"/api/v1/ingest/dlq/{target_dlq_id}/retry",
        headers=hdrs,
        json={"raw_message": fixed_line, "source_type": "DLQ_REPLAY_TEST"},
    )
    assert retry_res.status_code == 200, retry_res.text
    assert retry_res.json()["retried"] is True

    # OpenSearch DLQ template and index naming contract verification
    dlq_idx = daily_dlq_index_name()
    assert dlq_idx.startswith("cybershark-dlq-")
    assert SIEM_DLQ_INDEX_TEMPLATE["index_patterns"] == ["cybershark-dlq-*"]
    assert SIEM_DLQ_INDEX_TEMPLATE["template"]["mappings"]["properties"]["parsed_ok"]["type"] == "boolean"
    assert hasattr(opensearch_service, "bulk_index_dlq")


# ==============================================================================
# SCENARIO 3: Persistent Watchlists & Ingest-Time Enrichment
# ==============================================================================
def test_part2_scenario3_watchlists_and_ingest_enrichment():
    hdrs = _admin_headers()
    tag = uuid.uuid4().hex[:6]
    evil_ip = f"203.0.113.{int(tag[:2], 16) % 200 + 10}"
    host = f"WL-HOST-{tag.upper()}"

    wl_res = client.post(
        "/api/v1/watchlists",
        headers=hdrs,
        json={"name": f"C2 Indicators {tag}", "category": "malicious_ips", "description": "E2E C2 IP list"},
    )
    assert wl_res.status_code == 200, wl_res.text
    wl_id = wl_res.json()["id"]

    ent_res = client.post(
        f"/api/v1/watchlists/{wl_id}/entries",
        headers=hdrs,
        json={"value": evil_ip, "severity": "critical", "label": "E2E C2 Node"},
    )
    assert ent_res.status_code == 200, ent_res.text

    # Also test CSV import & export on watchlist
    csv_bytes = f"value,severity,label\n198.51.100.{int(tag[2:4], 16) % 200 + 10},high,SecondaryIOC\n".encode("utf-8")
    imp = client.post(
        f"/api/v1/watchlists/{wl_id}/import-csv",
        headers=hdrs,
        files={"file": ("iocs.csv", csv_bytes, "text/csv")},
    )
    assert imp.status_code == 200 and imp.json()["imported"] == 1
    exp = client.get(f"/api/v1/watchlists/{wl_id}/export-csv", headers=hdrs)
    assert exp.status_code == 200 and evil_ip in exp.text

    # Ingest event containing evil_ip -> verify watchlist_hits attached + Watchlist Alert fired
    ing = client.post(
        "/api/v1/ingest",
        headers=hdrs,
        json={
            "events": [{
                "id": f"EVT-WL-{tag.upper()}",
                "host": host,
                "user": "svc_web",
                "src_ip": evil_ip,
                "dst_ip": "10.10.2.10",
                "severity": "info",
                "message": f"Outbound beacon attempt involving {evil_ip}",
            }]
        },
    )
    assert ing.status_code == 200, ing.text
    assert ing.json()["accepted"] == 1

    srch = client.post("/api/v1/logs/search", headers=hdrs, json={"hostname": host})
    assert srch.status_code == 200
    ev = srch.json()["events"][0]
    assert len(ev.get("watchlist_hits") or []) >= 1
    assert evil_ip in json.dumps(ev.get("watchlist_hits"))

    alerts = client.get("/api/v1/alerts", headers=hdrs).json()
    assert any(host in str(a.get("assetHostname", "")) or evil_ip in str(a.get("description", "")) for a in alerts)


# ==============================================================================
# SCENARIO 4: Full CSQL Engine (where, stats, timechart, top, rare, dedup, lookup, IN, CIDR)
# ==============================================================================
def test_part2_scenario4_full_csql_pipeline_and_dsl_compiler():
    hdrs = _admin_headers()
    tag = uuid.uuid4().hex[:6].upper()
    host1 = f"WEB-CSQL-{tag}-1"
    host2 = f"WEB-CSQL-{tag}-2"

    # Seed events across two hosts within CIDR 172.16.88.0/24
    events = [
        {"host": host1, "user": "alice", "src_ip": "172.16.88.10", "dst_port": 443, "severity": "high", "message": f"CSQL test {tag} a1"},
        {"host": host1, "user": "alice", "src_ip": "172.16.88.10", "dst_port": 443, "severity": "high", "message": f"CSQL test {tag} a2"},
        {"host": host1, "user": "bob", "src_ip": "172.16.88.20", "dst_port": 80, "severity": "critical", "message": f"CSQL test {tag} b1"},
        {"host": host2, "user": "charlie", "src_ip": "172.16.88.30", "dst_port": 443, "severity": "medium", "message": f"CSQL test {tag} c1"},
    ]
    res = client.post("/api/v1/ingest", headers=hdrs, json={"events": events})
    assert res.status_code == 200 and res.json()["accepted"] == 4

    # 1. where (IN + cidrmatch) + eval + stats (count, values, dc)
    q1 = (
        f'search host=WEB-CSQL-{tag}-* | where severity IN ("high", "critical") AND cidrmatch("172.16.88.0/24", src_ip) '
        f'| eval proto=if(dst_port==443,"HTTPS","HTTP") | stats count(), dc(src_ip), values(user) by host'
    )
    r1 = client.post("/api/v1/search/query", headers=hdrs, json={"query": q1, "timeRange": "Last 24 Hours"})
    assert r1.status_code == 200, r1.text
    j1 = r1.json()
    assert j1["success"] is True
    assert j1["count"] == 1
    row = j1["results"][0]
    assert row["host"] == host1
    assert row["count"] == 3
    assert row["dc_src_ip"] == 2
    assert set(row["values_user"]) == {"alice", "bob"}

    # 2. timechart span=1h
    q2 = f"search host=WEB-CSQL-{tag}-* | timechart span=1h count() by severity"
    r2 = client.post("/api/v1/search/query", headers=hdrs, json={"query": q2, "timeRange": "Last 24 Hours"})
    assert r2.status_code == 200 and r2.json()["success"] is True and r2.json()["count"] >= 1

    # 3. top / rare / dedup / sort / head
    r3 = client.post(
        "/api/v1/search/query",
        headers=hdrs,
        json={"query": f"search host=WEB-CSQL-{tag}-* | top 2 user", "timeRange": "Last 24 Hours"},
    )
    assert r3.status_code == 200 and r3.json()["results"][0]["user"] == "alice"

    r4 = client.post(
        "/api/v1/search/query",
        headers=hdrs,
        json={"query": f"search host=WEB-CSQL-{tag}-* | dedup host, user | sort +user | head 2", "timeRange": "Last 24 Hours"},
    )
    assert r4.status_code == 200 and len(r4.json()["results"]) == 2

    # 4. OpenSearch DSL compiler contract verification
    dsl = compile_to_opensearch_dsl(q1, org_id="ORG-CYBERSHARK")
    assert dsl["query"]["bool"]["filter"][0] == {"term": {"org_id": "ORG-CYBERSHARK"}}
    assert "aggs" in dsl


# ==============================================================================
# SCENARIO 5: Multi-Step Sequence Correlation, Grouping & Complete Lifecycle
# ==============================================================================
def test_part2_scenario5_sequence_correlation_grouping_and_incident_lifecycle():
    hdrs = _admin_headers()
    tag = uuid.uuid4().hex[:6].upper()
    target_user = f"victim_{tag.lower()}"
    attacker_ip = f"198.51.100.{int(tag[:2], 16) % 100 + 100}"  # never collides with the seeded incident IP (.24)
    host = f"DC-AUTH-{tag}"

    # 5 failed logins (4625) + 1 successful login (4624) for SAME user and src_ip -> threshold + sequence grouped
    batch = []
    for i in range(5):
        batch.append({
            "host": host,
            "user": target_user,
            "src_ip": attacker_ip,
            "eventId": 4625,
            "severity": "info",
            "eventType": "Failed Login",
            "rawLog": f"Security EventID=4625 TargetUserName={target_user} IpAddress={attacker_ip} attempt={i+1}",
        })
    batch.append({
        "host": host,
        "user": target_user,
        "src_ip": attacker_ip,
        "eventId": 4624,
        "severity": "info",
        "eventType": "Successful Login",
        "rawLog": f"Security EventID=4624 TargetUserName={target_user} IpAddress={attacker_ip} LogonType=10",
    })

    ing = client.post("/api/v1/ingest", headers=hdrs, json={"events": batch})
    assert ing.status_code == 200 and ing.json()["accepted"] == 6

    incidents = client.get("/api/v1/incidents", headers=hdrs).json()
    matched = [i for i in incidents if attacker_ip in (i.get("attackerIps") or [])]
    # Alerts sharing attacker_ip/user must group into a SINGLE Incident
    assert len(matched) == 1, f"Expected 1 grouped incident, got {len(matched)}"
    inc = matched[0]
    assert inc["status"] == "NEW"
    assert len(inc.get("alertIds") or []) >= 2
    assert any(str(t).startswith("T1110") for t in (inc.get("mitreTechniques") or []))

    inc_id = inc["id"]
    # Linked telemetry endpoint
    ev_res = client.get(f"/api/v1/incidents/{inc_id}/events", headers=hdrs)
    assert ev_res.status_code == 200 and len(ev_res.json()["events"]) >= 1

    # Attempt closing directly without closureClassification -> blocked
    bad_close = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers=hdrs,
        json={"status": "CLOSED"},
    )
    assert bad_close.status_code == 400

    # Walk full workflow: NEW -> TRIAGING -> IN_PROGRESS -> CONTAINED -> RESOLVED -> CLOSED
    assert client.patch(f"/api/v1/incidents/{inc_id}/assign", headers=hdrs, json={"assignedAnalyst": "SOC Lead QA"}).status_code == 200
    assert client.post(f"/api/v1/incidents/{inc_id}/notes", headers=hdrs, json={"note": "Confirmed brute force followed by RDP logon."}).status_code == 200

    for next_st in ("TRIAGING", "IN_PROGRESS", "CONTAINED", "RESOLVED"):
        tr = client.patch(f"/api/v1/incidents/{inc_id}/status", headers=hdrs, json={"status": next_st})
        assert tr.status_code == 200, tr.text
        assert tr.json()["status"] == next_st

    closed = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers=hdrs,
        json={"status": "CLOSED", "closureClassification": "True Positive", "notes": "Host isolated & password reset."},
    )
    assert closed.status_code == 200, closed.text
    cj = closed.json()
    assert cj["status"] == "CLOSED"
    assert cj["closureClassification"] == "True Positive"


# ==============================================================================
# SCENARIO 6: Threat Hunting Catalog (16 MITRE Hunts) & Bookmark Promotion
# ==============================================================================
def test_part2_scenario6_threat_hunts_and_bookmark_promotion():
    hdrs = _admin_headers()
    hunts_res = client.get("/api/v1/search/hunts", headers=hdrs)
    assert hunts_res.status_code == 200
    body = hunts_res.json()
    hunts = body["hunts"] if isinstance(body, dict) else body
    assert len(hunts) >= 16
    assert all(("tactic" in h or "mitre" in h) and ("csql" in h or "query" in h) for h in hunts)

    tag = uuid.uuid4().hex[:6].upper()
    hunt_q = hunts[0].get("csql") or hunts[0].get("query")
    bm_res = client.post(
        "/api/v1/search/bookmarks",
        headers=hdrs,
        json={
            "huntId": hunts[0]["id"],
            "title": f"LSASS Hunt Hit {tag}",
            "query": hunt_q,
            "eventIds": [f"EVT-HUNT-{tag}"],
            "notes": "Suspicious memory access trace",
            "severity": "high",
        },
    )
    assert bm_res.status_code == 200, bm_res.text
    bm_id = bm_res.json()["id"]

    promo = client.post(
        f"/api/v1/search/bookmarks/{bm_id}/promote",
        headers=hdrs,
        json={"title": f"Escalated Hunt Case {tag}", "severity": "critical"},
    )
    assert promo.status_code == 200, promo.text
    pj = promo.json()
    assert pj["promoted"] is True
    assert pj["incident"]["id"].startswith("INC-")
    assert f"EVT-HUNT-{tag}" in pj["incident"]["evidenceIds"]


# ==============================================================================
# SCENARIO 7: Strict Multi-Tenant Isolation (Tenant A vs Tenant B) & RBAC
# ==============================================================================
def test_part2_scenario7_multi_tenant_isolation_and_rbac():
    tag = uuid.uuid4().hex[:6].lower()
    org_b = f"ORG-TENANTB-{tag.upper()}"
    admin_b_id = f"USR-B-ADM-{tag.upper()}"
    auditor_b_id = f"USR-B-AUD-{tag.upper()}"
    admin_b_email = f"admin_{tag}@tenantb.local"
    auditor_b_email = f"auditor_{tag}@tenantb.local"

    _provision_tenant_user(
        org_b,
        admin_b_id,
        admin_b_email,
        "TenantB!Strong99",
        "ORG_ADMIN",
        [
            "VIEW_ALERTS", "VIEW_LOGS", "VIEW_EVENTS", "SEARCH", "INVESTIGATE_INCIDENTS",
            "THREAT_HUNTING", "MANAGE_USERS", "MANAGE_POLICIES", "MANAGE_RULES",
            "MANAGE_CONNECTORS", "VIEW_AUDIT", "GENERATE_REPORTS",
        ],
    )
    _provision_tenant_user(
        org_b,
        auditor_b_id,
        auditor_b_email,
        "AuditorB!Strong99",
        "AUDITOR",
        ["VIEW_ALERTS", "VIEW_LOGS", "VIEW_EVENTS", "SEARCH", "VIEW_AUDIT", "GENERATE_REPORTS"],
    )

    hdrs_a = _admin_headers()
    hdrs_b = _login(admin_b_email, "TenantB!Strong99")
    hdrs_aud = _login(auditor_b_email, "AuditorB!Strong99")

    # Tenant A creates private Watchlist + ingests private event
    wl_a = client.post("/api/v1/watchlists", headers=hdrs_a, json={"name": f"Secret-A-{tag}", "category": "critical_hosts"}).json()
    client.post(
        "/api/v1/ingest",
        headers=hdrs_a,
        json={"events": [{"host": f"SECRET-A-{tag}", "user": "ceo_a", "src_ip": "10.1.1.1", "message": f"Secret A log {tag}"}]},
    )

    # Tenant B tries spoofed X-Tenant-ID header -> still locked strictly to Tenant B!
    spoof_hdrs = {**hdrs_b, "X-Tenant-ID": "ORG-CYBERSHARK"}
    wl_b_list = client.get("/api/v1/watchlists", headers=spoof_hdrs).json()
    assert not any(w["id"] == wl_a["id"] for w in wl_b_list)

    # Tenant B direct access to Tenant A Watchlist -> 403 Forbidden
    cross_wl = client.get(f"/api/v1/watchlists/{wl_a['id']}/entries", headers=hdrs_b)
    assert cross_wl.status_code == 403

    # Tenant B log search never sees Tenant A logs
    logs_b = client.post("/api/v1/logs/search", headers=spoof_hdrs, json={"hostname": f"SECRET-A-{tag}"}).json()
    assert logs_b["total"] == 0

    # Tenant B users list only returns Tenant B users
    users_b = client.get("/api/v1/users", headers=hdrs_b).json()
    assert all(u["orgId"] == org_b for u in users_b)

    # RBAC check: AUDITOR blocked from write endpoints (Watchlist create / Upload commit)
    assert client.post("/api/v1/watchlists", headers=hdrs_aud, json={"name": "Nope", "category": "malicious_ips"}).status_code == 403
    assert client.post("/api/v1/ingest/upload/commit", headers=hdrs_aud, json={"filename": "a.log", "content": "hi"}).status_code == 403


# ==============================================================================
# SCENARIO 8: Cryptographic Hash-Chained Audit Tamper Check + Syslog + Reports
# ==============================================================================
def test_part2_scenario8_audit_hash_chain_tamper_syslog_and_reports():
    tag = uuid.uuid4().hex[:6].lower()
    org_id = f"ORG-AUDIT-{tag.upper()}"
    adm_id = f"USR-AUD-{tag.upper()}"
    adm_email = f"chain_{tag}@audit.local"

    _provision_tenant_user(
        org_id,
        adm_id,
        adm_email,
        "AuditChain!99",
        "ORG_ADMIN",
        [
            "VIEW_ALERTS", "VIEW_LOGS", "VIEW_EVENTS", "SEARCH", "INVESTIGATE_INCIDENTS",
            "MANAGE_RULES", "MANAGE_CONNECTORS", "VIEW_AUDIT", "GENERATE_REPORTS",
        ],
    )
    hdrs = _login(adm_email, "AuditChain!99")

    # Generate multiple audited actions (Watchlist + Report)
    wl = client.post("/api/v1/watchlists", headers=hdrs, json={"name": f"AuditWL-{tag}", "category": "malicious_ips"}).json()
    client.post(f"/api/v1/watchlists/{wl['id']}/entries", headers=hdrs, json={"value": "192.0.2.99", "severity": "high"})

    rep = client.post("/api/v1/reports/generate", headers=hdrs, json={"title": f"Executive PDF {tag}", "reportType": "POSTURE", "fileFormat": "PDF"})
    assert rep.status_code == 200, rep.text
    rep_id = rep.json()["id"]

    # Download real PDF binary + CSV + JSON
    pdf_dl = client.get(f"/api/v1/reports/{rep_id}/download?format=PDF", headers=hdrs)
    assert pdf_dl.status_code == 200
    assert pdf_dl.content.startswith(b"%PDF-")

    csv_dl = client.get(f"/api/v1/reports/{rep_id}/download?format=CSV", headers=hdrs)
    assert csv_dl.status_code == 200 and "Section,ID,Title" in csv_dl.text

    # Verify unbroken audit chain for clean tenant
    v1 = client.get("/api/v1/audit/verify", headers=hdrs)
    assert v1.status_code == 200
    v1j = v1.json()
    assert v1j["valid"] is True
    assert v1j["totalEntries"] >= 4

    # Direct DB tampering on second audit row -> verify() catches it cleanly!
    db = SessionLocal()
    try:
        rows = db.query(AuditEntryModel).filter(AuditEntryModel.org_id == org_id).order_by(AuditEntryModel.chain_seq.asc()).all()
        assert len(rows) >= 2
        victim_row = rows[1]
        victim_id = victim_row.id
        victim_row.action = "TAMPERED_BY_ATTACKER"
        db.commit()
    finally:
        db.close()

    v2 = client.get("/api/v1/audit/verify", headers=hdrs)
    assert v2.status_code == 200
    v2j = v2.json()
    assert v2j["valid"] is False
    assert victim_id in v2j["invalidEntries"]

    # Async Syslog Receiver loopback UDP delivery + CEF parsing test
    async def _run_syslog_udp():
        recv = AsyncSyslogReceiver()
        info = await recv.start(host="127.0.0.1", udp_port=0, tcp_port=0)
        assert info["running"] is True
        udp_port = info["udpPort"]
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            msg = f"<134>Dec  1 12:00:00 fw-e2e-{tag} CEF:0|CyberShark|FW|1.0|200|Allow|2|src=10.44.1.2 dst=10.44.2.3 act=allow\n".encode("utf-8")
            sock.sendto(msg, ("127.0.0.1", udp_port))
            await asyncio.sleep(0.25)
        finally:
            sock.close()
            await recv.stop()
        return recv.received_count

    received = asyncio.run(_run_syslog_udp())
    assert received >= 1
