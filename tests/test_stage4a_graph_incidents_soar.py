"""
Stage 4A Integration & Contract Tests:
1. Dynamic Attack Graph (typed entities, edges, csql_pivot_query, timeline, neighbor expand)
2. Live Alert Correlation (rule.level >= 7 sliding window grouping, dynamic risk score, closure enforcement)
3. DFIR Live FIM & Inventory Snapshot Capture + SHA-256 Chain of Custody + CyberShark DFIR Report
4. SOAR Dry-Run, Approval Gate Enforcement, Live Active Response Dispatch & Incident Linkage
5. SHA-256 Hash-Chained Audit Verification & Tamper Detection
6. Honest Offline Diagnostics (`engine_connected: false`, `indexer_connected: false`) & Zero Brand Leakage
"""

import json
import uuid
import pytest
from unittest.mock import AsyncMock, MagicMock
from fastapi.testclient import TestClient

from backend.api.deps import hash_password
from backend.database.models import (
    AssetModel,
    AuditEntryModel,
    ForwarderModel,
    IncidentModel,
    OrganizationModel,
    UserModel,
)
from backend.database.seed_data import seed_database
from backend.database.session import SessionLocal
from backend.engine.incident_lifecycle import compute_dynamic_risk_score
from backend.infrastructure.opensearch import opensearch_service
from backend.infrastructure.wazuh_client import WazuhAPIError, wazuh_client
from backend.main import app


client = TestClient(app)


def _setup_tenant(tag: str):
    org_id = f"ORG-S4A-{tag}"
    l2_id = f"USR-S4A-L2-{tag}"
    l3_id = f"USR-S4A-L3-{tag}"
    l2_email = f"l2_{tag.lower()}@s4a.local"
    l3_email = f"l3_{tag.lower()}@s4a.local"
    pwd = "Stage4A!Password99"

    asset_id = f"AST-S4A-{tag}"
    agent_id = f"40{tag[:4]}" if tag[:4].isdigit() else "401"
    hostname = f"FIN-SRV-{tag}"
    host_ip = "10.40.10.25"

    db = SessionLocal()
    try:
        seed_database(db)
        if not db.query(OrganizationModel).filter(OrganizationModel.id == org_id).first():
            db.add(
                OrganizationModel(
                    id=org_id,
                    name=f"Stage4A Tenant {tag}",
                    slug=f"s4a-{tag.lower()}",
                    domain=f"s4a-{tag.lower()}.local",
                    plan="ENTERPRISE",
                    status="ACTIVE",
                )
            )
        if not db.query(UserModel).filter(UserModel.id == l2_id).first():
            db.add(
                UserModel(
                    id=l2_id,
                    org_id=org_id,
                    name=f"L2 Analyst {tag}",
                    email=l2_email,
                    password_hash=hash_password(pwd),
                    role="L2_ANALYST",
                    department="SOC",
                    status="ACTIVE",
                    permissions=json.dumps([
                        "VIEW_ALERTS", "VIEW_LOGS", "VIEW_EVENTS", "SEARCH",
                        "INVESTIGATE_INCIDENTS", "SOAR_EXECUTE_ACTION",
                        "VIEW_AUDIT", "GENERATE_REPORTS",
                    ]),
                )
            )
        if not db.query(UserModel).filter(UserModel.id == l3_id).first():
            db.add(
                UserModel(
                    id=l3_id,
                    org_id=org_id,
                    name=f"L3 Lead {tag}",
                    email=l3_email,
                    password_hash=hash_password(pwd),
                    role="L3_ANALYST",
                    department="SOC",
                    status="ACTIVE",
                    permissions=json.dumps([
                        "VIEW_ALERTS", "VIEW_LOGS", "VIEW_EVENTS", "SEARCH",
                        "INVESTIGATE_INCIDENTS", "ASSIGN_INCIDENTS", "SOAR_EXECUTE_ACTION",
                        "SOAR_APPROVE_ACTION", "VIEW_AUDIT", "VIEW_PROVENANCE", "GENERATE_REPORTS",
                    ]),
                )
            )
        if not db.query(AssetModel).filter(AssetModel.id == asset_id).first():
            db.add(
                AssetModel(
                    id=asset_id,
                    org_id=org_id,
                    hostname=hostname,
                    ip=host_ip,
                    os="Ubuntu 22.04 LTS",
                    type="SERVER",
                    location="Datacenter",
                    risk_score=85,
                    evidence_trust_score=96,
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
                    os_type="LINUX",
                    version="4.7.0",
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


def _fixture_alerts(ctx):
    return [
        {
            "event_id": f"EVT-BRUTE-{ctx['agent_id']}",
            "timestamp": "2026-12-03T08:10:00Z",
            "@timestamp": "2026-12-03T08:10:00Z",
            "agent": {"id": ctx["agent_id"], "name": ctx["hostname"], "ip": ctx["host_ip"]},
            "agent_id": ctx["agent_id"],
            "hostname": ctx["hostname"],
            "host_ip": ctx["host_ip"],
            "rule": {"id": "5760", "level": 10, "description": "Multiple SSH authentication failures", "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]}},
            "rule_id": "5760",
            "rule_level": 10,
            "severity": "high",
            "data": {"srcip": "185.220.101.44", "dstip": ctx["host_ip"], "dstuser": "svc_finance"},
            "src_ip": "185.220.101.44",
            "dst_ip": ctx["host_ip"],
            "user": "svc_finance",
        },
        {
            "event_id": f"EVT-EXEC-{ctx['agent_id']}",
            "timestamp": "2026-12-03T08:18:00Z",
            "@timestamp": "2026-12-03T08:18:00Z",
            "agent": {"id": ctx["agent_id"], "name": ctx["hostname"], "ip": ctx["host_ip"]},
            "agent_id": ctx["agent_id"],
            "hostname": ctx["hostname"],
            "host_ip": ctx["host_ip"],
            "rule": {"id": "92201", "level": 13, "description": "Suspicious curl payload executed via bash", "mitre": {"id": ["T1059.004"], "tactic": ["Execution"]}},
            "rule_id": "92201",
            "rule_level": 13,
            "severity": "critical",
            "data": {"srcip": "185.220.101.44", "dstip": ctx["host_ip"], "dstuser": "svc_finance", "win": {"eventdata": {"image": "/usr/bin/bash"}}},
            "src_ip": "185.220.101.44",
            "dst_ip": ctx["host_ip"],
            "user": "svc_finance",
            "process_name": "/usr/bin/bash",
            "file_path": "/etc/cron.d/backdoor",
        },
        {
            "event_id": f"EVT-LOW-{ctx['agent_id']}",
            "timestamp": "2026-12-03T08:19:00Z",
            "agent": {"id": ctx["agent_id"], "name": ctx["hostname"]},
            "rule": {"id": "1002", "level": 3, "description": "Benign cron informational syslog"},
            "rule_level": 3,
            "severity": "low",
            "user": "root",
        },
    ]


def test_stage4a_live_correlation_risk_scoring_and_closure(monkeypatch):
    tag = "9101"
    ctx = _setup_tenant(tag)
    alerts = _fixture_alerts(ctx)

    monkeypatch.setattr(opensearch_service, "search_wazuh_alerts", lambda **kw: {"events": alerts, "total": len(alerts)})
    monkeypatch.setattr(
        opensearch_service,
        "search_wazuh_vulnerabilities",
        lambda **kw: {
            "vulnerabilities": [
                {"vulnerability": {"id": "CVE-2026-1001", "severity": "Critical", "score": 9.8}, "package": {"name": "openssl"}},
                {"vulnerability": {"id": "CVE-2026-1002", "severity": "High", "score": 8.1}, "package": {"name": "openssh-server"}},
                {"vulnerability": {"id": "CVE-2026-1003", "severity": "High", "score": 7.5}, "package": {"name": "bash"}},
            ],
            "total": 3,
        },
    )

    # First live correlation sync -> merges 2 alerts >= level 7 into ONE incident (skips level 3 noise)
    res1 = client.post("/api/v1/incidents/correlate-live", headers=ctx["l3_headers"], json={"windowMinutes": 60, "minRuleLevel": 7})
    assert res1.status_code == 200, res1.text
    body = res1.json()
    assert body["synced"] is True
    assert body["indexer_connected"] is True
    assert body["qualifiedAlerts"] == 2
    assert body["correlatedClusters"] == 1
    assert len(body["createdIncidents"]) == 1

    inc = body["createdIncidents"][0]
    inc_id = inc["id"]
    assert f"EVT-BRUTE-{ctx['agent_id']}" in inc["evidenceIds"]
    assert f"EVT-EXEC-{ctx['agent_id']}" in inc["evidenceIds"]
    assert f"EVT-LOW-{ctx['agent_id']}" not in inc["evidenceIds"]
    assert "T1110" in inc["mitreTechniques"]
    assert "T1059.004" in inc["mitreTechniques"]
    assert inc["cveExposureCount"] == 3
    assert inc["riskScore"] >= 80.0
    assert "wazuh" not in res1.text.lower()

    # Verify risk score formula scales with CVE exposure
    low_cve_score = compute_dynamic_risk_score([{"severity": "high", "level": 8}], cve_count=0)
    high_cve_score = compute_dynamic_risk_score([{"severity": "high", "level": 8}], cve_count=5)
    assert high_cve_score > low_cve_score

    # Re-running correlate-live updates the existing unified incident instead of duplicating
    res2 = client.post("/api/v1/incidents/correlate-live", headers=ctx["l3_headers"], json={"windowMinutes": 60, "minRuleLevel": 7})
    assert res2.status_code == 200
    assert len(res2.json()["createdIncidents"]) == 0
    assert len(res2.json()["updatedIncidents"]) == 1
    assert res2.json()["updatedIncidents"][0]["id"] == inc_id

    # Mandatory closure classification enforcement
    bad_close = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers=ctx["l3_headers"],
        json={"status": "CLOSED", "notes": "Missing classification"},
    )
    assert bad_close.status_code == 400

    good_close = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers=ctx["l3_headers"],
        json={"status": "CLOSED", "closureClassification": "True Positive", "notes": "Validated breach"},
    )
    assert good_close.status_code == 200, good_close.text
    assert good_close.json()["status"] == "CLOSED"
    assert good_close.json()["closureClassification"] == "True Positive"


def test_stage4a_dynamic_attack_graph_and_neighbor_expansion(monkeypatch):
    tag = "9102"
    ctx = _setup_tenant(tag)
    alerts = _fixture_alerts(ctx)[:2]

    # Seed incident + mock live alerts, CVEs, FIM, and Syscollector engine endpoints
    inc_resp = client.post(
        "/api/v1/incidents",
        headers=ctx["l3_headers"],
        json={
            "title": f"Compromise on {ctx['hostname']}",
            "severity": "CRITICAL",
            "summary": "Live graph correlation test",
            "affectedAssetIds": [ctx["asset_id"]],
            "attackerIps": ["185.220.101.44"],
            "mitreTechniques": ["T1059.004"],
        },
    )
    assert inc_resp.status_code == 200
    inc_id = inc_resp.json()["id"]

    monkeypatch.setattr(opensearch_service, "search_wazuh_alerts", lambda **kw: {"events": alerts, "total": len(alerts)})
    monkeypatch.setattr(
        opensearch_service,
        "search_wazuh_vulnerabilities",
        lambda **kw: {"vulnerabilities": [{"vulnerability": {"id": "CVE-2026-9999", "severity": "Critical", "score": 9.8}, "package": {"name": "sudo"}}], "total": 1},
    )
    monkeypatch.setattr(
        wazuh_client,
        "get_syscheck_files",
        AsyncMock(return_value={"data": {"affected_items": [{"file": "/etc/passwd", "sha256": "deadbeef" * 8, "md5": "abcd1234", "uname": "root", "mtime": "2026-12-03T08:15:00Z"}]}}),
    )
    monkeypatch.setattr(wazuh_client, "get_agent_os", AsyncMock(return_value={"data": {"affected_items": [{"os": {"name": "Ubuntu"}}]}}))
    monkeypatch.setattr(wazuh_client, "get_agent_hardware", AsyncMock(return_value={"data": {"affected_items": [{"cpu": {"cores": 4}}]}}))
    monkeypatch.setattr(wazuh_client, "get_agent_packages", AsyncMock(return_value={"data": {"affected_items": [{"name": "openssl", "version": "3.0.2"}]}}))
    monkeypatch.setattr(wazuh_client, "get_agent_ports", AsyncMock(return_value={"data": {"affected_items": []}}))
    monkeypatch.setattr(wazuh_client, "get_agent_processes", AsyncMock(return_value={"data": {"affected_items": [{"pid": 2222, "name": "sshd"}]}}))
    monkeypatch.setattr(wazuh_client, "get_agent_netiface", AsyncMock(return_value={"data": {"affected_items": []}}))
    monkeypatch.setattr(wazuh_client, "get_agent_netaddr", AsyncMock(return_value={"data": {"affected_items": []}}))
    monkeypatch.setattr(wazuh_client, "get_agent_hotfixes", AsyncMock(return_value={"data": {"affected_items": []}}))

    g_resp = client.get(f"/api/v1/dfir/graph?caseId={inc_id}&severity=high", headers=ctx["l3_headers"])
    assert g_resp.status_code == 200, g_resp.text
    g = g_resp.json()
    assert g["engine_connected"] is True
    assert g["indexer_connected"] is True
    assert "wazuh" not in g_resp.text.lower()

    node_types = {n["type"] for n in g["nodes"]}
    for expected_type in ("incident", "host", "user", "src_ip", "dst_ip", "process", "file", "cve", "mitre"):
        assert expected_type in node_types, f"Missing node type {expected_type} in {node_types}"

    for node in g["nodes"]:
        assert node.get("csql_pivot_query", "").startswith("search "), f"Missing CSQL pivot on {node}"

    edge_rels = {e["relationship"] for e in g["edges"]}
    for expected_rel in ("authenticated_from", "executed", "modified_file", "vulnerable_to", "triggered"):
        assert expected_rel in edge_rels, f"Missing edge relationship {expected_rel} in {edge_rels}"

    assert len(g["timeline"]) >= 4

    # Neighbor expansion (POST and GET)
    exp_post = client.post(
        "/api/v1/dfir/graph/expand",
        headers=ctx["l3_headers"],
        json={"entityType": "host", "entityValue": ctx["hostname"]},
    )
    assert exp_post.status_code == 200, exp_post.text
    ep = exp_post.json()
    assert ep["indexer_connected"] is True
    assert any(n["type"] == "cve" for n in ep["nodes"])

    exp_get = client.get(
        f"/api/v1/dfir/graph/expand?entityType=src_ip&entityValue=185.220.101.44",
        headers=ctx["l3_headers"],
    )
    assert exp_get.status_code == 200


def test_stage4a_dfir_capture_custody_and_soar_active_response_and_audit(monkeypatch):
    tag = "9103"
    ctx = _setup_tenant(tag)

    inc_resp = client.post(
        "/api/v1/incidents",
        headers=ctx["l3_headers"],
        json={
            "title": f"Ransomware Triage {ctx['hostname']}",
            "severity": "CRITICAL",
            "summary": "FIM & Inventory capture plus SOAR dispatch",
            "affectedAssetIds": [ctx["asset_id"]],
            "attackerIps": ["203.0.113.55"],
            "mitreTechniques": ["T1486"],
        },
    )
    assert inc_resp.status_code == 200
    inc_id = inc_resp.json()["id"]

    # Mock live FIM & Syscollector endpoints
    monkeypatch.setattr(
        wazuh_client,
        "get_syscheck_files",
        AsyncMock(return_value={"data": {"affected_items": [{"file": "/var/www/html/shell.php", "sha256": "a" * 64, "md5": "b" * 32, "size": 1024, "uname": "www-data"}]}}),
    )
    monkeypatch.setattr(wazuh_client, "get_agent_os", AsyncMock(return_value={"data": {"affected_items": [{"os": {"name": "Ubuntu", "version": "22.04"}}]}}))
    monkeypatch.setattr(wazuh_client, "get_agent_hardware", AsyncMock(return_value={"data": {"affected_items": [{"ram": {"total": 8192}}]}}))
    monkeypatch.setattr(wazuh_client, "get_agent_packages", AsyncMock(return_value={"data": {"affected_items": [{"name": "nginx", "version": "1.24"}]}}))
    monkeypatch.setattr(wazuh_client, "get_agent_ports", AsyncMock(return_value={"data": {"affected_items": [{"local": {"port": 443}, "protocol": "tcp"}]}}))
    monkeypatch.setattr(wazuh_client, "get_agent_processes", AsyncMock(return_value={"data": {"affected_items": [{"pid": 900, "name": "nginx"}]}}))
    monkeypatch.setattr(wazuh_client, "get_agent_netiface", AsyncMock(return_value={"data": {"affected_items": []}}))
    monkeypatch.setattr(wazuh_client, "get_agent_netaddr", AsyncMock(return_value={"data": {"affected_items": []}}))
    monkeypatch.setattr(wazuh_client, "get_agent_hotfixes", AsyncMock(return_value={"data": {"affected_items": []}}))

    # 1. Capture FIM snapshot onto incident
    fim_cap = client.post(
        "/api/v1/evidence/capture/fim",
        headers=ctx["l3_headers"],
        json={"assetId": ctx["asset_id"], "caseId": inc_id},
    )
    assert fim_cap.status_code == 200, fim_cap.text
    fim_j = fim_cap.json()
    assert fim_j["captured"] is True
    assert fim_j["engine_connected"] is True
    assert fim_j["fileCount"] == 1
    ev_fim_id = fim_j["evidence"]["id"]
    assert len(fim_j["evidence"]["contentHashSha256"]) == 64

    # 2. Capture Inventory snapshot onto incident
    inv_cap = client.post(
        "/api/v1/evidence/capture/inventory",
        headers=ctx["l3_headers"],
        json={"assetId": ctx["asset_id"], "caseId": inc_id},
    )
    assert inv_cap.status_code == 200, inv_cap.text
    assert inv_cap.json()["captured"] is True
    ev_inv_id = inv_cap.json()["evidence"]["id"]

    # Confirm incident now links both evidence snapshots
    inc_after_cap = client.get(f"/api/v1/incidents/{inc_id}", headers=ctx["l3_headers"]).json()
    assert ev_fim_id in inc_after_cap["evidenceIds"]
    assert ev_inv_id in inc_after_cap["evidenceIds"]

    # 3. Custody transfer + canonical SHA-256 verify (valid & tampered)
    xfer = client.post(
        f"/api/v1/evidence/{ev_fim_id}/transfer",
        headers=ctx["l3_headers"],
        json={"previousCustodian": "CyberShark Vault", "newCustodian": "DFIR Forensic Lab", "notes": "Chain transfer"},
    )
    assert xfer.status_code == 200

    custody = client.get(f"/api/v1/evidence/{ev_fim_id}/custody", headers=ctx["l3_headers"]).json()
    assert len(custody["chainOfCustody"]) >= 2
    assert any(c["action"] == "CUSTODY_TRANSFER" for c in custody["chainOfCustody"])

    verify_ok = client.post(f"/api/v1/evidence/{ev_fim_id}/verify", headers=ctx["l3_headers"], json={}).json()
    assert verify_ok["integrity_valid"] is True
    assert len(verify_ok["provenanceChain"]) >= 3

    verify_bad = client.post(
        f"/api/v1/evidence/{ev_fim_id}/verify",
        headers=ctx["l3_headers"],
        json={"currentPayload": {"tampered": True}},
    ).json()
    assert verify_bad["integrity_valid"] is False

    # 4. Generate CyberShark-branded 22-section DFIR report
    rep = client.post(
        "/api/v1/dfir/reports",
        headers=ctx["l3_headers"],
        json={"caseId": inc_id, "investigationObjective": "Verify FIM compromise"},
    )
    assert rep.status_code == 200, rep.text
    md_resp = client.get(f"/api/v1/dfir/reports/{rep.json()['id']}/export/markdown", headers=ctx["l3_headers"])
    assert md_resp.status_code == 200
    assert "# CYBERSHARK DEFENSE AI" in md_resp.json()["markdown"]
    assert "wazuh" not in md_resp.text.lower()

    # 5. SOAR Dry-Run + Approval Gate + Active Response Dispatch
    ar_mock = AsyncMock(return_value={"data": {"affected_items": [ctx["agent_id"]], "total_affected_items": 1}})
    restart_mock = AsyncMock(return_value={"data": {"affected_items": [ctx["agent_id"]], "total_affected_items": 1}})
    fim_scan_mock = AsyncMock(return_value={"data": {"affected_items": [ctx["agent_id"]], "total_affected_items": 1}})

    monkeypatch.setattr(wazuh_client, "run_active_response", ar_mock)
    monkeypatch.setattr(wazuh_client, "restart_agent", restart_mock)
    monkeypatch.setattr(wazuh_client, "run_syscheck_scan", fim_scan_mock)

    # Dry-run never invokes engine
    dry = client.post(
        "/api/v1/soar/actions",
        headers=ctx["l2_headers"],
        json={
            "incidentId": inc_id,
            "actionType": "BLOCK_IP",
            "targetEntity": "203.0.113.55",
            "targetType": "IP",
            "agentId": ctx["agent_id"],
            "dryRun": True,
        },
    )
    assert dry.status_code == 200, dry.text
    dry_j = dry.json()
    assert dry_j["dryRun"] is True
    assert dry_j["command"] == "firewall-drop"
    assert dry_j["arguments"] == ["203.0.113.55"]
    assert dry_j["expectedRollback"]["command"] == "firewall-drop"
    assert ar_mock.call_count == 0

    # Queue BLOCK_IP, RESTART_AGENT, RUN_FIM_SCAN -> strictly PENDING_APPROVAL
    q_block = client.post(
        "/api/v1/soar/actions",
        headers=ctx["l2_headers"],
        json={"incidentId": inc_id, "actionType": "BLOCK_IP", "targetEntity": "203.0.113.55", "targetType": "IP", "agentId": ctx["agent_id"]},
    ).json()
    assert q_block["approvalStatus"] == "PENDING_APPROVAL"
    assert ar_mock.call_count == 0

    # L2 cannot self-approve
    l2_deny = client.post(f"/api/v1/soar/actions/{q_block['id']}/approve", headers=ctx["l2_headers"], json={})
    assert l2_deny.status_code == 403
    assert ar_mock.call_count == 0

    # L3 approves BLOCK_IP -> dispatches firewall-drop Active Response
    app_block = client.post(f"/api/v1/soar/actions/{q_block['id']}/approve", headers=ctx["l3_headers"], json={})
    assert app_block.status_code == 200, app_block.text
    ab_j = app_block.json()
    assert ab_j["approvalStatus"] == "EXECUTED"
    assert ab_j["engine_connected"] is True
    assert ab_j["activeResponse"]["command"] == "firewall-drop"
    ar_mock.assert_awaited_once_with([ctx["agent_id"]], command="firewall-drop", arguments=["203.0.113.55"])

    # Queue & Approve RESTART_AGENT
    q_restart = client.post(
        "/api/v1/soar/actions",
        headers=ctx["l2_headers"],
        json={"incidentId": inc_id, "actionType": "RESTART_AGENT", "targetEntity": ctx["hostname"], "agentId": ctx["agent_id"]},
    ).json()
    app_restart = client.post(f"/api/v1/soar/actions/{q_restart['id']}/approve", headers=ctx["l3_headers"], json={})
    assert app_restart.status_code == 200
    assert app_restart.json()["engine_connected"] is True
    restart_mock.assert_awaited_once_with(ctx["agent_id"])

    # Queue & Approve RUN_FIM_SCAN
    q_fim = client.post(
        "/api/v1/soar/actions",
        headers=ctx["l2_headers"],
        json={"incidentId": inc_id, "actionType": "RUN_FIM_SCAN", "targetEntity": ctx["hostname"], "agentId": ctx["agent_id"]},
    ).json()
    app_fim = client.post(f"/api/v1/soar/actions/{q_fim['id']}/approve", headers=ctx["l3_headers"], json={})
    assert app_fim.status_code == 200
    assert app_fim.json()["engine_connected"] is True
    fim_scan_mock.assert_awaited_once_with([ctx["agent_id"]])

    # Incident updated with SOAR linkage
    inc_final = client.get(f"/api/v1/incidents/{inc_id}", headers=ctx["l3_headers"]).json()
    assert inc_final["soarActionId"] in (q_block["id"], q_restart["id"], q_fim["id"])

    # 6. Hash-Chained Audit Verification & Tamper Detection
    audit_ok = client.get("/api/v1/audit/verify", headers=ctx["l3_headers"]).json()
    assert audit_ok["valid"] is True
    assert audit_ok["checked_count"] >= 8
    assert audit_ok["tampered_entry_ids"] == []

    # Tamper directly in DB -> detected immediately
    db = SessionLocal()
    try:
        rows = (
            db.query(AuditEntryModel)
            .filter(AuditEntryModel.org_id == ctx["org_id"])
            .order_by(AuditEntryModel.chain_seq.asc())
            .all()
        )
        assert len(rows) >= 3
        victim = rows[2]
        victim_id = victim.id
        victim.action = "MALICIOUS_TAMPERED_ENTRY"
        db.commit()
    finally:
        db.close()

    audit_bad = client.get("/api/v1/audit/verify", headers=ctx["l3_headers"]).json()
    assert audit_bad["valid"] is False
    assert victim_id in audit_bad["tampered_entry_ids"]


def test_stage4a_offline_diagnostics_and_brand_hygiene(monkeypatch):
    tag = "9104"
    ctx = _setup_tenant(tag)

    def _raise_indexer(**kw):
        raise RuntimeError("wazuh-indexer port 9200 connection refused")

    async def _raise_engine(*args, **kwargs):
        raise WazuhAPIError("wazuh_api_user failed against wazuh-wui port 55000", status_code=503)

    monkeypatch.setattr(opensearch_service, "search_wazuh_alerts", _raise_indexer)
    monkeypatch.setattr(wazuh_client, "get_syscheck_files", _raise_engine)
    monkeypatch.setattr(wazuh_client, "health_check", _raise_engine)
    monkeypatch.setattr(wazuh_client, "run_active_response", _raise_engine)

    corr_off = client.post("/api/v1/incidents/correlate-live", headers=ctx["l3_headers"], json={})
    assert corr_off.status_code == 200
    assert corr_off.json()["indexer_connected"] is False
    assert "CyberShark" in (corr_off.json()["indexer_error"] or "")
    assert "wazuh" not in corr_off.text.lower()

    graph_off = client.get("/api/v1/dfir/graph", headers=ctx["l3_headers"])
    assert graph_off.status_code == 200
    assert graph_off.json()["indexer_connected"] is False
    assert "wazuh" not in graph_off.text.lower()

    fim_off = client.post("/api/v1/evidence/capture/fim", headers=ctx["l3_headers"], json={"assetId": ctx["asset_id"]})
    assert fim_off.status_code == 200
    assert fim_off.json()["captured"] is False
    assert fim_off.json()["engine_connected"] is False
    assert "cybershark" in (fim_off.json()["engine_error"] or "").lower()
    assert "wazuh" not in fim_off.text.lower()

    inc = client.post(
        "/api/v1/incidents",
        headers=ctx["l3_headers"],
        json={"title": "Offline SOAR Test", "severity": "HIGH", "summary": "Test offline AR"},
    ).json()
    q_act = client.post(
        "/api/v1/soar/actions",
        headers=ctx["l3_headers"],
        json={"incidentId": inc["id"], "actionType": "BLOCK_IP", "targetEntity": "198.51.100.77", "targetType": "IP", "agentId": ctx["agent_id"]},
    ).json()
    app_off = client.post(f"/api/v1/soar/actions/{q_act['id']}/approve", headers=ctx["l3_headers"], json={})
    assert app_off.status_code == 200
    assert app_off.json()["engine_connected"] is False
    assert "cybershark" in (app_off.json()["engine_error"] or "").lower()
    assert "wazuh" not in app_off.text.lower()
