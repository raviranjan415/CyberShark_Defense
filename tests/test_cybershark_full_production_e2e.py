"""
Stage 7 Master Production Certification Suite:
- Section A (`test_stage7_full_production_soc_certification_e2e`):
  Chains one cohesive 10-step enterprise SOC workflow spanning Stages 1 through 6B
  (with HTTP fixtures for CyberShark Engine / Indexer APIs).
- Section B (`test_stage7_live_engine_and_indexer_connectivity`):
  Marked `@pytest.mark.live_engine`; probes live CyberShark Engine (:55000) and
  Indexer (:9200), cleanly skipping via `pytest.skip(...)` when offline, and executing
  full non-mocked verification when live hosts/containers are online.
"""

import json
import uuid
import datetime
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.api.deps import hash_password
from backend.config import settings
from backend.database.models import (
    AssetModel,
    ForwarderModel,
    OrganizationModel,
    UserModel,
)
from backend.database.seed_data import seed_database
from backend.database.session import SessionLocal
from backend.infrastructure.opensearch import opensearch_service
from backend.infrastructure.wazuh_client import wazuh_client
from backend.main import app


client = TestClient(app)


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "live_engine: tests requiring live CyberShark Engine (:55000) and Indexer (:9200)",
    )


def _setup_full_e2e_orgs(tag: str):
    org_a = f"ORG-S7E2E-A-{tag}"
    org_b = f"ORG-S7E2E-B-{tag}"
    pwd = "Stage7!EnterprisePassword99"
    agent_id = f"8{tag[:3]}" if tag[:3].isdigit() else "801"
    asset_id = f"AST-S7E2E-{tag}"
    hostname = f"CORP-APP-{tag}"
    host_ip = "10.80.20.40"

    users = [
        (f"USR-S7E2E-L1-{tag}", org_a, f"E2E L1 {tag}", f"e2e_l1_{tag.lower()}@cybershark.local", "L1_ANALYST", ["VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS"]),
        (f"USR-S7E2E-L2-{tag}", org_a, f"E2E L2 {tag}", f"e2e_l2_{tag.lower()}@cybershark.local", "L2_ANALYST", ["VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "INVESTIGATE_INCIDENTS", "MANAGE_CONNECTORS", "SOAR_EXECUTE_ACTION", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS", "VIEW_AUDIT"]),
        (f"USR-S7E2E-L3-{tag}", org_a, f"E2E L3 {tag}", f"e2e_l3_{tag.lower()}@cybershark.local", "L3_ANALYST", ["VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "INVESTIGATE_INCIDENTS", "ASSIGN_INCIDENTS", "MANAGE_CONNECTORS", "SOAR_EXECUTE_ACTION", "SOAR_APPROVE_ACTION", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS", "VIEW_AUDIT", "VIEW_PROVENANCE"]),
        (f"USR-S7E2E-B3-{tag}", org_b, f"OrgB Lead {tag}", f"e2e_b3_{tag.lower()}@othercorp.local", "L3_ANALYST", ["VIEW_ALERTS", "VIEW_LOGS", "INVESTIGATE_INCIDENTS", "SEARCH", "VIEW_EVENTS", "VIEW_AUDIT"]),
    ]

    db = SessionLocal()
    try:
        seed_database(db)
        for oid, oname, slug in [
            (org_a, f"CyberShark E2E Org A {tag}", f"s7e2e-a-{tag.lower()}"),
            (org_b, f"CyberShark E2E Org B {tag}", f"s7e2e-b-{tag.lower()}"),
        ]:
            if not db.query(OrganizationModel).filter(OrganizationModel.id == oid).first():
                db.add(OrganizationModel(id=oid, name=oname, slug=slug, domain=f"{slug}.local", plan="ENTERPRISE", status="ACTIVE"))

        for uid, oid, name, email, role, perms in users:
            if not db.query(UserModel).filter(UserModel.id == uid).first():
                db.add(
                    UserModel(
                        id=uid,
                        org_id=oid,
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
                    org_id=org_a,
                    hostname=hostname,
                    ip=host_ip,
                    os="Ubuntu 22.04 LTS",
                    type="SERVER",
                    location="Prod-Cluster",
                    risk_score=78,
                    evidence_trust_score=97,
                    status="ONLINE",
                )
            )
        if not db.query(ForwarderModel).filter(ForwarderModel.id == agent_id).first():
            db.add(
                ForwarderModel(
                    id=agent_id,
                    org_id=org_a,
                    hostname=hostname,
                    ip_address=host_ip,
                    os_type="LINUX",
                    version="4.14.1",
                    auth_token_hash=f"hash-{agent_id}",
                    status="TELEMETRY_ACTIVE",
                    assigned_asset_id=asset_id,
                )
            )
        db.commit()
    finally:
        db.close()

    return {
        "org_a": org_a,
        "org_b": org_b,
        "pwd": pwd,
        "agent_id": agent_id,
        "asset_id": asset_id,
        "hostname": hostname,
        "host_ip": host_ip,
        "l1_id": users[0][0],
        "l1_email": users[0][3],
        "l2_id": users[1][0],
        "l2_email": users[1][3],
        "l3_id": users[2][0],
        "l3_email": users[2][3],
        "orgb_email": users[3][3],
    }


def _mock_engine_and_indexer(monkeypatch, ctx):
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    live_alerts = [
        {
            "event_id": f"EVT-LIVE-BRUTE-{ctx['agent_id']}",
            "timestamp": now_iso,
            "@timestamp": now_iso,
            "agent": {"id": ctx["agent_id"], "name": ctx["hostname"], "ip": ctx["host_ip"]},
            "agent_id": ctx["agent_id"],
            "hostname": ctx["hostname"],
            "host_ip": ctx["host_ip"],
            "rule": {"id": "5760", "level": 10, "description": "Multiple SSH failed logins", "mitre": {"id": ["T1110.001"], "tactic": ["Credential Access"]}},
            "rule_level": 10,
            "severity": "high",
            "data": {"srcip": "198.51.100.88", "dstip": ctx["host_ip"], "dstuser": "deploy_svc"},
            "src_ip": "198.51.100.88",
            "dst_ip": ctx["host_ip"],
            "user": "deploy_svc",
        },
        {
            "event_id": f"EVT-LIVE-EXEC-{ctx['agent_id']}",
            "timestamp": now_iso,
            "@timestamp": now_iso,
            "agent": {"id": ctx["agent_id"], "name": ctx["hostname"], "ip": ctx["host_ip"]},
            "agent_id": ctx["agent_id"],
            "hostname": ctx["hostname"],
            "host_ip": ctx["host_ip"],
            "rule": {"id": "92201", "level": 13, "description": "Encoded reverse shell spawned", "mitre": {"id": ["T1059.004"], "tactic": ["Execution"]}},
            "rule_level": 13,
            "severity": "critical",
            "data": {"srcip": "198.51.100.88", "dstip": ctx["host_ip"], "dstuser": "deploy_svc"},
            "src_ip": "198.51.100.88",
            "dst_ip": ctx["host_ip"],
            "user": "deploy_svc",
            "process_name": "/usr/bin/bash",
            "file_path": "/etc/cron.d/implant",
        },
    ]
    live_cves = [
        {"vulnerability": {"id": "CVE-2026-8801", "severity": "Critical", "score": {"base": 9.8}}, "package": {"name": "openssh-server", "version": "8.9p1"}, "agent": {"id": ctx["agent_id"], "name": ctx["hostname"]}},
        {"vulnerability": {"id": "CVE-2026-8802", "severity": "High", "score": {"base": 8.2}}, "package": {"name": "openssl", "version": "3.0.2"}, "agent": {"id": ctx["agent_id"], "name": ctx["hostname"]}},
    ]

    monkeypatch.setattr(opensearch_service, "search_wazuh_alerts", lambda **kw: {"events": live_alerts, "total": len(live_alerts)})
    monkeypatch.setattr(opensearch_service, "search_wazuh_vulnerabilities", lambda **kw: {"vulnerabilities": live_cves, "total": len(live_cves)})

    monkeypatch.setattr(wazuh_client, "get_agent_os", AsyncMock(return_value={"data": {"affected_items": [{"os": {"name": "Ubuntu", "version": "22.04"}}]}}))
    monkeypatch.setattr(wazuh_client, "get_agent_hardware", AsyncMock(return_value={"data": {"affected_items": [{"cpu": {"cores": 8}, "ram": {"total": 16384}}]}}))
    monkeypatch.setattr(wazuh_client, "get_agent_packages", AsyncMock(return_value={"data": {"affected_items": [{"name": "openssh-server", "version": "8.9p1"}, {"name": "openssl", "version": "3.0.2"}]}}))
    monkeypatch.setattr(wazuh_client, "get_agent_ports", AsyncMock(return_value={"data": {"affected_items": [{"local": {"ip": "0.0.0.0", "port": 22}, "protocol": "tcp", "process": "sshd", "state": "listening"}]}}))
    monkeypatch.setattr(wazuh_client, "get_agent_processes", AsyncMock(return_value={"data": {"affected_items": [{"pid": 1412, "name": "sshd"}]}}))
    monkeypatch.setattr(wazuh_client, "get_agent_netiface", AsyncMock(return_value={"data": {"affected_items": [{"name": "eth0"}]}}))
    monkeypatch.setattr(wazuh_client, "get_agent_netaddr", AsyncMock(return_value={"data": {"affected_items": [{"ip": ctx["host_ip"]}]}}))
    monkeypatch.setattr(wazuh_client, "get_agent_hotfixes", AsyncMock(return_value={"data": {"affected_items": []}}))
    monkeypatch.setattr(
        wazuh_client,
        "get_syscheck_files",
        AsyncMock(return_value={"data": {"affected_items": [{"file": "/etc/cron.d/implant", "sha256": "deadbeef" * 8, "md5": "0123456789abcdef", "size": 256, "uname": "root", "mtime": now_iso}]}}),
    )
    monkeypatch.setattr(
        wazuh_client,
        "get_sca_policies",
        AsyncMock(return_value={"data": {"affected_items": [{"policy_id": "cis_ubuntu22-04", "name": "CIS Ubuntu Linux 22.04 LTS Benchmark", "score": 84, "pass": 168, "fail": 32, "invalid": 0, "total_checks": 200}]}}),
    )
    ar_mock = AsyncMock(return_value={"data": {"affected_items": [ctx["agent_id"]], "total_affected_items": 1}})
    restart_mock = AsyncMock(return_value={"data": {"affected_items": [ctx["agent_id"]], "total_affected_items": 1}})
    fim_scan_mock = AsyncMock(return_value={"data": {"affected_items": [ctx["agent_id"]], "total_affected_items": 1}})
    monkeypatch.setattr(wazuh_client, "run_active_response", ar_mock)
    monkeypatch.setattr(wazuh_client, "restart_agent", restart_mock)
    monkeypatch.setattr(wazuh_client, "run_syscheck_scan", fim_scan_mock)
    return {"ar": ar_mock, "restart": restart_mock, "fim_scan": fim_scan_mock}


# ==============================================================================
# SECTION A: COMPLETE FULL-STACK E2E CERTIFICATION (STAGES 1 - 6B)
# ==============================================================================

def test_stage7_full_production_soc_certification_e2e(monkeypatch):
    tag = uuid.uuid4().hex[:6].upper()
    ctx = _setup_full_e2e_orgs(tag)
    soar_mocks = _mock_engine_and_indexer(monkeypatch, ctx)

    # 1. Auth Login + Silent Refresh Rotation
    l1_login = client.post("/api/v1/auth/login", json={"identifier": ctx["l1_email"], "password": ctx["pwd"]})
    l2_login = client.post("/api/v1/auth/login", json={"identifier": ctx["l2_email"], "password": ctx["pwd"]})
    l3_login = client.post("/api/v1/auth/login", json={"identifier": ctx["l3_email"], "password": ctx["pwd"]})
    b3_login = client.post("/api/v1/auth/login", json={"identifier": ctx["orgb_email"], "password": ctx["pwd"]})
    assert l1_login.status_code == 200
    assert l2_login.status_code == 200
    assert l3_login.status_code == 200
    assert b3_login.status_code == 200

    refresh_tok = l2_login.json()["refreshToken"]
    rot_res = client.post("/api/v1/auth/refresh", json={"refreshToken": refresh_tok})
    assert rot_res.status_code == 200, rot_res.text
    rot_data = rot_res.json()
    assert rot_data["token"] != l2_login.json()["token"] or rot_data["refreshToken"] != refresh_tok

    l1_headers = {"Authorization": f"Bearer {l1_login.json()['token']}"}
    l2_headers = {"Authorization": f"Bearer {rot_data['token']}"}
    l3_headers = {"Authorization": f"Bearer {l3_login.json()['token']}"}
    orgb_headers = {"Authorization": f"Bearer {b3_login.json()['token']}"}

    me_check = client.get("/api/v1/auth/me", headers=l2_headers)
    assert me_check.status_code == 200

    # 2. Interactive File Upload (/preview -> /commit) + Live Telemetry Ingest
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    upload_lines = "\n".join([
        json.dumps({"event_id": f"EVT-UPL-1-{tag}", "timestamp": now_iso, "host": ctx["hostname"], "user": "deploy_svc", "src_ip": "198.51.100.88", "severity": "high", "rawLog": f"EventID=4625 Failed login deploy_svc Computer={ctx['hostname']} IpAddress=198.51.100.88"}),
        json.dumps({"event_id": f"EVT-UPL-2-{tag}", "timestamp": now_iso, "host": ctx["hostname"], "user": "deploy_svc", "src_ip": "198.51.100.88", "severity": "critical", "eventId": 4688, "process_name": "powershell.exe", "process_cmd": "powershell.exe -enc SQBFAFgA", "rawLog": f"EventID=4688 Computer={ctx['hostname']} powershell.exe -enc SQBFAFgA"}),
        json.dumps({"event_id": f"EVT-UPL-3-{tag}", "timestamp": now_iso, "host": ctx["hostname"], "user": "ops_audit", "src_ip": "10.80.20.99", "severity": "info", "rawLog": f"EventID=4624 Routine logon Computer={ctx['hostname']}"}),
    ])
    prev_res = client.post(
        "/api/v1/ingest/upload/preview",
        headers=l2_headers,
        json={"filename": f"soc_case_{tag}.jsonl", "fileFormat": "jsonl", "sourcetype": "WINDOWS_EVENT", "content": upload_lines},
    )
    assert prev_res.status_code == 200, prev_res.text
    assert prev_res.json()["totalRowsDetected"] == 3

    commit_res = client.post(
        "/api/v1/ingest/upload/commit",
        headers=l2_headers,
        json={"filename": f"soc_case_{tag}.jsonl", "fileFormat": "jsonl", "sourcetype": "WINDOWS_EVENT", "content": upload_lines},
    )
    assert commit_res.status_code == 200, commit_res.text
    batch_id = commit_res.json()["upload_batch_id"]
    assert commit_res.json()["ingested_count"] == 3

    # 3. CSQL Search (where, stats, timechart, top, dedup, batch_id) + Grounded AI NL-to-CSQL
    for csql_q in [
        f'search batch_id="{batch_id}" | where host="{ctx["hostname"]}"',
        f'search batch_id="{batch_id}" | stats count by host',
        f'search batch_id="{batch_id}" | timechart span=5m count by severity',
        f'search batch_id="{batch_id}" | top 5 src_ip',
        f'search batch_id="{batch_id}" | dedup user',
    ]:
        csql_res = client.post("/api/v1/search/query", headers=l2_headers, json={"mode": "CSQL", "query": csql_q})
        assert csql_res.status_code == 200, f"CSQL failed ({csql_q}): {csql_res.text}"
        assert csql_res.json()["success"] is True

    nl_res = client.post(
        "/api/v1/search/query",
        headers=l2_headers,
        json={"mode": "NATURAL_LANGUAGE", "query": f"Show failed logins on {ctx['hostname']} for {batch_id}"},
    )
    assert nl_res.status_code == 200, nl_res.text
    nl_j = nl_res.json()
    assert nl_j["csqlValid"] is True
    assert nl_j["generatedCsql"].startswith("search ")

    # 4. Live Syscollector Inventory, FIM, CIS Posture & Live CVEs (0 brand leaks)
    inv_ep = client.get(f"/api/v1/assets/{ctx['asset_id']}/inventory", headers=l2_headers)
    fim_ep = client.get(f"/api/v1/assets/{ctx['asset_id']}/fim", headers=l2_headers)
    sca_ep = client.get(f"/api/v1/posture/sca/{ctx['agent_id']}", headers=l2_headers)
    cve_ep = client.get(f"/api/v1/vulnerabilities/live?agentId={ctx['agent_id']}", headers=l2_headers)

    for ep_res, name in [(inv_ep, "inventory"), (fim_ep, "fim"), (sca_ep, "sca"), (cve_ep, "cve")]:
        assert ep_res.status_code == 200, f"{name} failed: {ep_res.text}"
        assert "wazuh" not in ep_res.text.lower(), f"Brand leak in {name}: {ep_res.text}"

    assert inv_ep.json()["engine_connected"] is True
    assert fim_ep.json()["engine_connected"] is True and len(fim_ep.json()["records"]) == 1
    assert sca_ep.json()["engine_connected"] is True and len(sca_ep.json()["policies"]) == 1
    assert cve_ep.json()["indexer_connected"] is True and len(cve_ep.json()["vulnerabilities"]) == 2

    # 5. Live Alert Correlation -> Dynamic Risk Score -> Attack Graph -> Expand
    corr_res = client.post("/api/v1/incidents/correlate-live", headers=l3_headers, json={"windowMinutes": 60, "minRuleLevel": 7})
    assert corr_res.status_code == 200, corr_res.text
    corr_j = corr_res.json()
    assert corr_j["synced"] is True
    assert len(corr_j["createdIncidents"]) == 1
    inc = corr_j["createdIncidents"][0]
    inc_id = inc["id"]
    assert inc["riskScore"] >= 80.0
    assert inc["cveExposureCount"] == 2

    graph_res = client.get(f"/api/v1/dfir/graph?caseId={inc_id}", headers=l3_headers)
    assert graph_res.status_code == 200, graph_res.text
    graph_j = graph_res.json()
    assert graph_j["engine_connected"] is True and graph_j["indexer_connected"] is True
    assert "wazuh" not in graph_res.text.lower()
    assert len(graph_j["timeline"]) >= 2
    assert all(n.get("csql_pivot_query", "").startswith("search ") for n in graph_j["nodes"])

    exp_res = client.post("/api/v1/dfir/graph/expand", headers=l3_headers, json={"entityType": "host", "entityValue": ctx["hostname"]})
    assert exp_res.status_code == 200, exp_res.text
    assert exp_res.json()["indexer_connected"] is True

    # 6. DFIR FIM & Inventory Snapshot Capture + SHA-256 Chain of Custody Verify
    cap_fim = client.post("/api/v1/evidence/capture/fim", headers=l3_headers, json={"assetId": ctx["asset_id"], "caseId": inc_id})
    cap_inv = client.post("/api/v1/evidence/capture/inventory", headers=l3_headers, json={"assetId": ctx["asset_id"], "caseId": inc_id})
    assert cap_fim.status_code == 200 and cap_fim.json()["captured"] is True
    assert cap_inv.status_code == 200 and cap_inv.json()["captured"] is True
    ev_fim_id = cap_fim.json()["evidence"]["id"]
    assert len(cap_fim.json()["evidence"]["contentHashSha256"]) == 64

    custody = client.get(f"/api/v1/evidence/{ev_fim_id}/custody", headers=l3_headers)
    assert custody.status_code == 200 and len(custody.json()["chainOfCustody"]) >= 1
    verify_ev = client.post(f"/api/v1/evidence/{ev_fim_id}/verify", headers=l3_headers, json={})
    assert verify_ev.status_code == 200 and verify_ev.json()["integrity_valid"] is True

    # 7. Level-Gated Per-Investigation AI Inventory Report (L1 403 -> L2 allow -> MD/JSON/PDF export)
    inv_create = client.post(
        "/api/v1/investigations",
        headers=l2_headers,
        json={"title": f"E2E Compromise Investigation {tag}", "priority": "CRITICAL", "incidentIds": [inc_id]},
    )
    assert inv_create.status_code == 200, inv_create.text
    inv_id = inv_create.json()["id"]

    req_rep = client.post(
        f"/api/v1/investigations/{inv_id}/inventory-reports/request",
        headers=l1_headers,
        json={"requiredLevel": "L2_ANALYST", "historyWindowDays": 30, "allowNow": False},
    )
    assert req_rep.status_code == 200, req_rep.text
    rep_id = req_rep.json()["id"]
    assert req_rep.json()["status"] == "PENDING_ALLOWANCE"

    l1_allow = client.post(
        f"/api/v1/investigations/{inv_id}/inventory-reports/{rep_id}/allow",
        headers=l1_headers,
        json={"allowanceNote": "Unauthorized self-allow attempt"},
    )
    assert l1_allow.status_code == 403

    l2_allow = client.post(
        f"/api/v1/investigations/{inv_id}/inventory-reports/{rep_id}/allow",
        headers=l2_headers,
        json={"allowanceNote": "L2 approved AI inventory & history report"},
    )
    assert l2_allow.status_code == 200, l2_allow.text
    rep_gen = l2_allow.json()
    assert rep_gen["status"] == "GENERATED"
    assert len(rep_gen["reportSha256"]) == 64

    exp_pdf = client.get(f"/api/v1/investigations/{inv_id}/inventory-reports/{rep_id}/export?format=pdf", headers=l2_headers)
    exp_json = client.get(f"/api/v1/investigations/{inv_id}/inventory-reports/{rep_id}/export?format=json", headers=l2_headers)
    exp_md = client.get(f"/api/v1/investigations/{inv_id}/inventory-reports/{rep_id}/export?format=md", headers=l2_headers)
    assert exp_pdf.status_code == 200 and exp_pdf.content.startswith(b"%PDF-1.4")
    assert exp_json.status_code == 200 and exp_json.json()["reportSha256"] == rep_gen["reportSha256"]
    assert exp_md.status_code == 200
    assert "wazuh" not in exp_pdf.content.decode("latin1", errors="ignore").lower()
    assert "wazuh" not in exp_json.text.lower()
    assert "wazuh" not in exp_md.text.lower()

    # 8. Internal SOC Chat & Secure Sharing + Multi-Tenant Cross-Org 403 Isolation
    war_res = client.post(
        "/api/v1/collaboration/channels",
        headers=l2_headers,
        json={"channelType": "INVESTIGATION", "investigationId": inv_id, "incidentId": inc_id, "name": f"{inv_id} War Room"},
    )
    assert war_res.status_code == 200, war_res.text
    war_id = war_res.json()["id"]

    share_res = client.post(
        "/api/v1/collaboration/share",
        headers=l2_headers,
        json={
            "artifactType": "INVESTIGATION_REPORT",
            "artifactId": rep_id,
            "recipientUserIds": [ctx["l3_id"]],
            "channelIds": [war_id],
            "note": "Review generated endpoint inventory & correlation report.",
            "payload": {"investigationId": inv_id, "requiredLevel": "L2_ANALYST", "reportSha256": rep_gen["reportSha256"]},
        },
    )
    assert share_res.status_code == 200 and share_res.json()["shared"] is True

    l3_unread = client.get("/api/v1/collaboration/unread", headers=l3_headers)
    assert l3_unread.status_code == 200 and l3_unread.json()["totalUnread"] >= 1

    war_msgs = client.get(f"/api/v1/collaboration/channels/{war_id}/messages", headers=l3_headers)
    assert war_msgs.status_code == 200
    assert any(m.get("sharedArtifactId") == rep_id for m in war_msgs.json()["messages"])

    assert client.get(f"/api/v1/investigations/{inv_id}/inventory-reports", headers=orgb_headers).status_code == 403
    assert client.get(f"/api/v1/collaboration/channels/{war_id}/messages", headers=orgb_headers).status_code == 403
    assert client.post(
        "/api/v1/collaboration/share",
        headers=orgb_headers,
        json={"artifactType": "INVESTIGATION_REPORT", "artifactId": rep_id, "channelIds": [war_id]},
    ).status_code == 403

    # 9. Human-Gated SOAR: Dry-Run -> L3 Approval -> Active Response Dispatch -> Incident Linkage
    dry_res = client.post(
        "/api/v1/soar/actions",
        headers=l2_headers,
        json={"incidentId": inc_id, "actionType": "BLOCK_IP", "targetEntity": "198.51.100.88", "targetType": "IP", "agentId": ctx["agent_id"], "dryRun": True},
    )
    assert dry_res.status_code == 200 and dry_res.json()["dryRun"] is True
    assert soar_mocks["ar"].call_count == 0

    q_block = client.post(
        "/api/v1/soar/actions",
        headers=l2_headers,
        json={"incidentId": inc_id, "actionType": "BLOCK_IP", "targetEntity": "198.51.100.88", "targetType": "IP", "agentId": ctx["agent_id"]},
    ).json()
    q_restart = client.post(
        "/api/v1/soar/actions",
        headers=l2_headers,
        json={"incidentId": inc_id, "actionType": "RESTART_AGENT", "targetEntity": ctx["hostname"], "agentId": ctx["agent_id"]},
    ).json()
    q_fim = client.post(
        "/api/v1/soar/actions",
        headers=l2_headers,
        json={"incidentId": inc_id, "actionType": "RUN_FIM_SCAN", "targetEntity": ctx["hostname"], "agentId": ctx["agent_id"]},
    ).json()

    assert client.post(f"/api/v1/soar/actions/{q_block['id']}/approve", headers=l2_headers, json={}).status_code == 403
    app_block = client.post(f"/api/v1/soar/actions/{q_block['id']}/approve", headers=l3_headers, json={})
    app_restart = client.post(f"/api/v1/soar/actions/{q_restart['id']}/approve", headers=l3_headers, json={})
    app_fim = client.post(f"/api/v1/soar/actions/{q_fim['id']}/approve", headers=l3_headers, json={})

    assert app_block.status_code == 200 and app_block.json()["approvalStatus"] == "EXECUTED"
    assert app_restart.status_code == 200 and app_restart.json()["approvalStatus"] == "EXECUTED"
    assert app_fim.status_code == 200 and app_fim.json()["approvalStatus"] == "EXECUTED"
    soar_mocks["ar"].assert_awaited_once()
    soar_mocks["restart"].assert_awaited_once()
    soar_mocks["fim_scan"].assert_awaited_once()

    inc_final = client.get(f"/api/v1/incidents/{inc_id}", headers=l3_headers).json()
    assert inc_final["soarActionId"] in (q_block["id"], q_restart["id"], q_fim["id"])

    # 10. Cryptographic Hash-Chained Audit Verification
    audit_res = client.get("/api/v1/audit/verify", headers=l3_headers)
    assert audit_res.status_code == 200, audit_res.text
    audit_j = audit_res.json()
    assert audit_j["valid"] is True
    assert audit_j["tampered_entry_ids"] == []
    assert audit_j["checked_count"] >= 10


# ==============================================================================
# SECTION B: LIVE CYBERSHARK ENGINE & INDEXER CONNECTIVITY CERTIFICATION
# ==============================================================================

def _probe_live_engine_and_indexer():
    api_url = (settings.WAZUH_API_URL or "").strip()
    idx_url = (settings.WAZUH_INDEXER_URL or "").strip()
    if not api_url or not idx_url:
        return False, "WAZUH_API_URL or WAZUH_INDEXER_URL not configured"
    try:
        with httpx.Client(verify=False, timeout=2.5) as probe:
            r_api = probe.get(api_url)
            r_idx = probe.get(idx_url)
            if r_api.status_code < 500 and r_idx.status_code < 500:
                return True, f"Engine={api_url} ({r_api.status_code}), Indexer={idx_url} ({r_idx.status_code})"
    except Exception as exc:
        return False, str(exc)
    return False, f"Engine ({api_url}) or Indexer ({idx_url}) unreachable"


@pytest.mark.live_engine
def test_stage7_live_engine_and_indexer_connectivity():
    """
    Non-mocked live connectivity certification against CyberShark Engine (:55000)
    and Indexer (:9200). Cleanly skips with runbook reference when offline.
    """
    ok, diag = _probe_live_engine_and_indexer()
    if not ok:
        pytest.skip(
            f"Live CyberShark Engine/Indexer not reachable at "
            f"{settings.WAZUH_API_URL} / {settings.WAZUH_INDEXER_URL} ({diag}) "
            f"— see docs/LIVE_DEPLOYMENT_AND_VERIFICATION_RUNBOOK.md"
        )

    from backend.api.deps import create_access_token

    db = SessionLocal()
    try:
        admin = db.query(UserModel).filter(UserModel.id == "CSDSADMIN_1011").first()
        assert admin is not None
        token = create_access_token({"sub": admin.id, "role": admin.role, "org_id": admin.org_id})
    finally:
        db.close()

    headers = {"Authorization": f"Bearer {token}"}

    health = client.get("/api/v1/system-health/overview", headers=headers)
    assert health.status_code == 200
    assert "wazuh" not in health.text.lower()

    eng_ov = client.get("/api/v1/forwarders/engine/overview", headers=headers)
    assert eng_ov.status_code == 200
    assert eng_ov.json().get("engine_connected") is True
    assert "wazuh" not in eng_ov.text.lower()

    assets_res = client.get("/api/v1/assets", headers=headers)
    assert assets_res.status_code == 200

    vulns_res = client.get("/api/v1/vulnerabilities/live", headers=headers)
    assert vulns_res.status_code == 200
    assert vulns_res.json().get("indexer_connected") is True
    assert "wazuh" not in vulns_res.text.lower()

    tag = uuid.uuid4().hex[:6].upper()
    up_res = client.post(
        "/api/v1/ingest/upload/commit",
        headers=headers,
        json={
            "filename": f"live_cert_{tag}.jsonl",
            "fileFormat": "jsonl",
            "sourcetype": "LIVE_CERTIFICATION",
            "content": json.dumps({
                "event_id": f"EVT-LIVE-CERT-{tag}",
                "host": f"LIVE-CERT-{tag}",
                "user": "live_cert_user",
                "severity": "medium",
                "message": "Live Stage 7 production certification probe",
            }),
        },
    )
    assert up_res.status_code == 200
    bid = up_res.json()["upload_batch_id"]

    search_res = client.post(
        "/api/v1/search/query",
        headers=headers,
        json={"mode": "CSQL", "query": f'search batch_id="{bid}"'},
    )
    assert search_res.status_code == 200
    assert search_res.json()["count"] >= 1
