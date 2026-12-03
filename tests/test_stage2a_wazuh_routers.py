"""
Stage 2A Verification Suite — CyberShark Backend Router Wiring & Pluggable Inventory Contracts
Tests all Stage 2A modules with realistic Wazuh Engine (:55000) and Indexer (:9200)
JSON fixtures strictly inside `tests/`, verifying:
1. Pluggable `backend/inventory/` registry + Syscollector live collection
2. Live Forwarders & Agents endpoints, actions, groups & onboarding commands
3. Assets inventory + dynamic criticality + FIM records & on-demand scan
4. Live Vulnerabilities (`wazuh-states-vulnerabilities-*`)
5. Live CIS SCA policies & detailed checks
6. Interactive Upload Preview & Commit indexing to `cybershark-uploads-*` (.json, .csv, .log, .cef, .evtx)
7. Detection Engine live rules, decoders, CDB lists, Logtest & live MITRE matrix
8. System Health + Compliance Reports (PCI-DSS, GDPR, HIPAA, NIST 800-53, TSC, ISO 27001) & PDF/CSV/JSON branding
9. Honest offline degradation & zero "Wazuh" brand leakage across user-facing JSON/report payloads
"""

import asyncio
import json
import uuid
from unittest.mock import MagicMock, patch
import httpx
from fastapi.testclient import TestClient

from backend.config import settings
from backend.infrastructure.opensearch import opensearch_service
from backend.infrastructure.wazuh_client import wazuh_client
from backend.inventory import InventoryProvider, InventoryRegistry, inventory_registry
from backend.main import app


client = TestClient(app)


def _admin_headers() -> dict:
    r = client.post("/api/v1/auth/login", json={"identifier": "CSDSADMIN_1011", "password": "@Lpucap1970"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _make_wazuh_fixture_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        p = request.url.path
        if p == "/security/user/authenticate":
            return httpx.Response(200, json={"data": {"token": "jwt-stage2a-test"}})
        if p == "/manager/info":
            return httpx.Response(200, json={"data": {"affected_items": [{"version": "v4.14.1", "type": "manager"}]}, "error": 0})
        if p == "/manager/status":
            return httpx.Response(200, json={"data": {"affected_items": [{"wazuh-analysisd": "running", "wazuh-remoted": "running", "wazuh-execd": "running", "wazuh-db": "running"}]}, "error": 0})
        if p == "/manager/stats":
            return httpx.Response(200, json={"data": {"affected_items": [{"hour": 12, "events": 450, "alerts": [{"sigid": 5710, "level": 5, "times": 3}]}]}, "error": 0})
        if p == "/agents" and request.method == "GET":
            return httpx.Response(200, json={"data": {"affected_items": [
                {"id": "001", "name": "WIN11-FIN-01", "ip": "10.30.1.11", "status": "active", "version": "Wazuh v4.14.1", "os": {"name": "Microsoft Windows 11", "version": "23H2"}, "group": ["default", "workstations"], "lastKeepAlive": "2026-12-01T12:00:00Z"},
                {"id": "002", "name": "LINUX-DB-01", "ip": "10.30.1.22", "status": "disconnected", "version": "Wazuh v4.14.1", "os": {"name": "Ubuntu", "version": "22.04 LTS"}, "group": ["servers"], "lastKeepAlive": "2026-12-01T10:00:00Z"},
                {"id": "003", "name": "NEW-NODE-03", "ip": "any", "status": "never_connected", "group": ["default"]},
            ], "total_affected_items": 3}, "error": 0})
        if p == "/groups":
            return httpx.Response(200, json={"data": {"affected_items": [{"name": "default", "count": 2}, {"name": "servers", "count": 1}]}, "error": 0})
        if p == "/agents/001/restart" and request.method == "PUT":
            return httpx.Response(200, json={"data": {"affected_items": ["001"]}, "error": 0})
        if p.startswith("/agents/001/group/"):
            return httpx.Response(200, json={"data": {"affected_items": ["001"]}, "error": 0})
        if p == "/agents" and request.method == "DELETE":
            return httpx.Response(200, json={"data": {"affected_items": ["003"]}, "error": 0})
        if p == "/syscollector/001/os":
            return httpx.Response(200, json={"data": {"affected_items": [{"os": {"name": "Microsoft Windows 11", "version": "10.0.22631"}, "architecture": "x86_64", "hostname": "WIN11-FIN-01"}]}, "error": 0})
        if p == "/syscollector/001/hardware":
            return httpx.Response(200, json={"data": {"affected_items": [{"cpu": {"cores": 8, "name": "Intel Core i7"}, "ram": {"total": 33554432, "free": 12000000}}]}, "error": 0})
        if p == "/syscollector/001/packages":
            return httpx.Response(200, json={"data": {"affected_items": [{"name": "OpenSSL", "version": "3.0.2", "vendor": "OpenSSL Project"}]}, "error": 0})
        if p == "/syscollector/001/ports":
            return httpx.Response(200, json={"data": {"affected_items": [{"protocol": "tcp", "local": {"ip": "0.0.0.0", "port": 3389}, "state": "listening", "process": "svchost.exe"}]}, "error": 0})
        if p == "/syscollector/001/processes":
            return httpx.Response(200, json={"data": {"affected_items": [{"pid": 4120, "name": "powershell.exe", "state": "R"}]}, "error": 0})
        if p == "/syscollector/001/netiface":
            return httpx.Response(200, json={"data": {"affected_items": [{"name": "Ethernet0", "mac": "00:11:22:33:44:55", "state": "up"}]}, "error": 0})
        if p == "/syscollector/001/netaddr":
            return httpx.Response(200, json={"data": {"affected_items": [{"iface": "Ethernet0", "address": "10.30.1.11", "proto": "ipv4"}]}, "error": 0})
        if p == "/syscollector/001/hotfixes":
            return httpx.Response(200, json={"data": {"affected_items": [{"hotfix": "KB5034123"}]}, "error": 0})
        if p == "/syscheck/001":
            return httpx.Response(200, json={"data": {"affected_items": [{"file": "C:\\Windows\\System32\\drivers\\etc\\hosts", "type": "file", "size": 912, "sha256": "b" * 64, "md5": "c" * 32, "uname": "SYSTEM", "mtime": "2026-12-01T11:55:00Z"}], "total_affected_items": 1}, "error": 0})
        if p == "/syscheck" and request.method == "PUT":
            return httpx.Response(200, json={"data": {"affected_items": ["001"]}, "error": 0})
        if p == "/sca/001":
            return httpx.Response(200, json={"data": {"affected_items": [{"policy_id": "cis_win11", "name": "CIS Microsoft Windows 11 Benchmark", "description": "Wazuh CIS check policy", "score": 82, "pass": 41, "fail": 9, "invalid": 0, "total_checks": 50}]}, "error": 0})
        if p == "/sca/001/checks/cis_win11":
            return httpx.Response(200, json={"data": {"affected_items": [{"id": 1001, "title": "Ensure Password History Enforced", "rationale": "Wazuh recommends 24 passwords.", "remediation": "Configure Group Policy", "result": "failed", "compliance": [{"cis": ["1.1.1"]}]}], "total_affected_items": 1}, "error": 0})
        if p == "/rules":
            return httpx.Response(200, json={"data": {"affected_items": [{"id": 5710, "description": "Wazuh sshd authentication failure", "level": 5, "groups": ["syslog", "sshd"], "mitre": {"id": ["T1110"]}, "pci_dss": ["10.2.4"], "filename": "0095-sshd_rules.xml", "status": "enabled"}], "total_affected_items": 1}, "error": 0})
        if p == "/decoders":
            return httpx.Response(200, json={"data": {"affected_items": [{"name": "sshd", "filename": "0310-ssh_decoders.xml", "position": 0, "status": "enabled"}], "total_affected_items": 1}, "error": 0})
        if p == "/lists":
            return httpx.Response(200, json={"data": {"affected_items": [{"relative_dirname": "etc/lists", "filename": "malicious-ips"}], "total_affected_items": 1}, "error": 0})
        if p == "/logtest" and request.method == "PUT":
            return httpx.Response(200, json={"data": {"token": "lt-tok-1", "alert": True, "output": {"decoder": {"name": "sshd"}, "rule": {"id": "5710", "level": 5, "description": "Attempt to login using a non-existent user", "groups": ["sshd"]}, "data": {"srcip": "198.51.100.44", "srcuser": "ghost"}}}, "error": 0})
        if p == "/mitre/tactics":
            return httpx.Response(200, json={"data": {"affected_items": [{"id": "TA0006", "name": "Credential Access", "external_id": "TA0006"}]}, "error": 0})
        if p == "/mitre/techniques":
            return httpx.Response(200, json={"data": {"affected_items": [{"id": "attack-pattern--1", "external_id": "T1110", "name": "Brute Force", "tactics": ["Credential Access"]}]}, "error": 0})
        return httpx.Response(404, json={"detail": f"Unhandled fixture route {p}"})

    return httpx.MockTransport(handler)


def _attach_fixtures():
    mock_os = MagicMock()
    mock_os.ping.return_value = True
    mock_os.cluster.health.return_value = {"status": "green", "cluster_name": "wazuh-cluster", "number_of_nodes": 1}
    mock_os.cat.indices.return_value = [
        {"index": "cybershark-logs-2026.12.01", "docs.count": "15"},
        {"index": "cybershark-uploads-2026.12.01", "docs.count": "6"},
        {"index": "wazuh-alerts-4.x-2026.12.01", "docs.count": "80"},
        {"index": "wazuh-states-vulnerabilities-wazuh", "docs.count": "4"},
    ]

    def _os_search(*args, **kwargs):
        idx = str(kwargs.get("index") or "")
        body = kwargs.get("body") or {}
        if "wazuh-states-vulnerabilities" in idx:
            return {
                "hits": {
                    "total": {"value": 1},
                    "hits": [{
                        "_source": {
                            "agent": {"id": "001", "name": "WIN11-FIN-01"},
                            "package": {"name": "openssl", "version": "3.0.2", "fixed_version": "3.0.13"},
                            "vulnerability": {"id": "CVE-2024-9999", "severity": "Critical", "score": {"base": 9.8}, "title": "Critical TLS Buffer Overflow", "description": "Wazuh vulnerability scan detected unpatched OpenSSL"},
                        }
                    }],
                }
            }
        if "aggs" in body and "pci_dss" in (body.get("aggs") or {}):
            return {
                "hits": {"total": {"value": 0}, "hits": []},
                "aggregations": {
                    "pci_dss": {"buckets": [{"key": "10.2.4", "doc_count": 7}]},
                    "gdpr": {"buckets": [{"key": "IV_35.7.d", "doc_count": 5}]},
                    "hipaa": {"buckets": [{"key": "164.312.b", "doc_count": 3}]},
                    "nist_800_53": {"buckets": [{"key": "AU.6", "doc_count": 9}]},
                    "tsc": {"buckets": [{"key": "CC7.2", "doc_count": 4}]},
                    "iso_27001": {"buckets": [{"key": "A.12.4.1", "doc_count": 6}]},
                },
            }
        return {
            "hits": {"total": {"value": 1}, "hits": []},
            "aggregations": {"by_mitre": {"buckets": [{"key": "T1110", "doc_count": 12}]}},
        }

    mock_os.search.side_effect = _os_search
    return mock_os


def test_stage2a_pluggable_inventory_registry_and_custom_provider():
    class CustomEDRInventoryProvider(InventoryProvider):
        module_id = "custom-kernel-edr"
        display_name = "Custom Kernel Telemetry Inventory"
        description = "Proprietary kernel module inventory extension."
        capabilities = ("drivers", "ebpf_hooks")

        async def collect_agent_inventory(self, agent_id: str) -> dict:
            return {"moduleId": self.module_id, "agentId": agent_id, "drivers": ["csdrv.sys"], "engine_connected": True}

    reg = InventoryRegistry()
    reg.register(CustomEDRInventoryProvider())
    descs = reg.list_descriptors()
    assert len(descs) == 1 and descs[0]["moduleId"] == "custom-kernel-edr"
    out = asyncio.run(reg.collect_all("001"))
    assert out["custom-kernel-edr"]["drivers"] == ["csdrv.sys"]
    assert inventory_registry.get("core-endpoint-hygiene") is not None


def test_stage2a_live_routers_contracts_and_zero_wazuh_brand_leaks():
    hdrs = _admin_headers()
    prev_pw = settings.WAZUH_API_PASSWORD
    prev_url = settings.WAZUH_INDEXER_URL
    prev_os = settings.OPENSEARCH_ENABLED
    prev_client = wazuh_client._client
    prev_transport = wazuh_client._transport
    prev_tok = wazuh_client._token
    prev_os_client = opensearch_service._client

    try:
        settings.WAZUH_API_PASSWORD = "TestSecretPassword"
        settings.WAZUH_INDEXER_URL = "https://127.0.0.1:9200"
        settings.OPENSEARCH_ENABLED = True
        wazuh_client._token = None
        wazuh_client._client = None
        wazuh_client._transport = _make_wazuh_fixture_transport()
        opensearch_service._client = _attach_fixtures()

        # 1. Forwarders & Agents live overview, summary, actions, onboarding commands
        ov = client.get("/api/v1/forwarders/engine/overview", headers=hdrs)
        assert ov.status_code == 200
        ovj = ov.json()
        assert ovj["engine_connected"] is True
        assert ovj["summary"]["active"] == 1
        assert ovj["summary"]["disconnected"] == 1
        assert ovj["summary"]["never_connected"] == 1
        assert "wazuh" not in json.dumps(ovj).lower()

        ag_sum = client.get("/api/v1/agents/summary", headers=hdrs)
        assert ag_sum.status_code == 200 and ag_sum.json()["active"] == 1

        onb = client.get("/api/v1/agents/onboarding/commands?group=servers&agentName=EDGE-01", headers=hdrs)
        assert onb.status_code == 200
        onbj = onb.json()
        assert "CyberShark Forwarder" in onbj["windowsPowershell"]
        assert "CYBERSHARK_MANAGER" in onbj["linuxBash"]
        assert "wazuh" not in json.dumps(onbj).lower()

        assert client.post("/api/v1/agents/001/restart", headers=hdrs).json()["restarted"] is True
        assert client.put("/api/v1/agents/001/group/servers", headers=hdrs).json()["assigned"] is True
        assert client.get("/api/v1/agents/groups", headers=hdrs).json()["groups"][0]["name"] == "default"

        # 2. Assets Inventory extension hook + Syscollector + FIM
        mods = client.get("/api/v1/assets/inventory/modules", headers=hdrs)
        assert mods.status_code == 200 and mods.json()["modules"][0]["moduleId"] == "core-endpoint-hygiene"

        inv = client.get("/api/v1/assets/001/inventory", headers=hdrs)
        assert inv.status_code == 200
        invj = inv.json()
        assert invj["engine_connected"] is True
        assert invj["inventory"]["hardware"]["cpu"]["cores"] == 8
        assert invj["inventory"]["packages"][0]["name"] == "OpenSSL"
        assert invj["inventory"]["ports"][0]["local"]["port"] == 3389
        assert invj["inventory"]["processes"][0]["name"] == "powershell.exe"
        assert invj["inventory"]["hotfixes"][0]["hotfix"] == "KB5034123"
        assert invj["computedRiskScore"] >= 25

        fim = client.get("/api/v1/assets/001/fim", headers=hdrs)
        assert fim.status_code == 200 and len(fim.json()["records"]) == 1
        fim_scan = client.post("/api/v1/assets/001/fim/scan", headers=hdrs)
        assert fim_scan.status_code == 200 and fim_scan.json()["triggered"] is True

        # 3. Live Vulnerabilities from wazuh-states-vulnerabilities-*
        vul = client.get("/api/v1/vulnerabilities/live/query?agentId=001&severity=critical", headers=hdrs)
        assert vul.status_code == 200
        vulj = vul.json()
        assert vulj["indexer_connected"] is True
        assert vulj["vulnerabilities"][0]["cveId"] == "CVE-2024-9999"
        assert vulj["vulnerabilities"][0]["cvssScore"] == 9.8
        assert vulj["vulnerabilities"][0]["fixVersion"] == "3.0.13"
        assert "wazuh" not in json.dumps(vulj).lower()

        # 4. CIS SCA Posture
        sca_pol = client.get("/api/v1/posture/sca/001", headers=hdrs)
        assert sca_pol.status_code == 200 and sca_pol.json()["policies"][0]["score"] == 82
        assert "wazuh" not in json.dumps(sca_pol.json()).lower()

        sca_chk = client.get("/api/v1/posture/sca/001/checks/cis_win11?result=failed", headers=hdrs)
        assert sca_chk.status_code == 200 and sca_chk.json()["checks"][0]["id"] == 1001
        assert "wazuh" not in json.dumps(sca_chk.json()).lower()

        # 5. Live Rules, Decoders, CDB Lists & Logtest
        rules_res = client.get("/api/v1/detection-engine/engine/rules", headers=hdrs)
        assert rules_res.status_code == 200 and "wazuh" not in json.dumps(rules_res.json()).lower()
        assert client.get("/api/v1/detection-engine/engine/decoders", headers=hdrs).json()["decoders"][0]["name"] == "sshd"
        assert client.get("/api/v1/detection-engine/engine/lists", headers=hdrs).json()["lists"][0]["filename"] == "malicious-ips"

        lt = client.post("/api/v1/detection-engine/logtest", headers=hdrs, json={"event": "sshd failed login"})
        assert lt.status_code == 200 and lt.json()["alert"] is True and lt.json()["rule"]["id"] == "5710"

        # 6. MITRE Live Matrix
        mx = client.get("/api/v1/mitre/live-matrix", headers=hdrs)
        assert mx.status_code == 200
        mxj = mx.json()
        assert mxj["engine_connected"] is True and mxj["hitCounts"]["T1110"] >= 12
        assert "wazuh" not in json.dumps(mxj).lower()

        # 7. System Health & Compliance Reports (JSON, CSV, PDF)
        sh = client.get("/api/v1/system-health", headers=hdrs)
        assert sh.status_code == 200
        shj = sh.json()
        assert shj["components"]["cybersharkEngine"]["engine_connected"] is True
        assert "CyberShark Analysis Engine" in shj["components"]["cybersharkEngine"]["daemons"]
        assert shj["components"]["cybersharkIndexer"]["uploadDocs"] == 6
        assert shj["components"]["cybersharkIndexer"]["engineAlertDocs"] == 80
        assert "wazuh" not in json.dumps(shj).lower()

        comp = client.get("/api/v1/reports/compliance", headers=hdrs)
        assert comp.status_code == 200
        compj = comp.json()
        assert compj["frameworks"]["pci_dss"]["alertHits"] == 7
        assert compj["frameworks"]["hipaa"]["alertHits"] == 3
        assert "wazuh" not in json.dumps(compj).lower()

        rep = client.post("/api/v1/reports/generate", headers=hdrs, json={"title": "Compliance Verification", "reportType": "COMPLIANCE", "fileFormat": "PDF"})
        assert rep.status_code == 200
        rep_id = rep.json()["id"]
        pdf_res = client.get(f"/api/v1/reports/{rep_id}/download?format=PDF", headers=hdrs)
        assert pdf_res.status_code == 200 and pdf_res.content.startswith(b"%PDF-")
        csv_res = client.get(f"/api/v1/reports/{rep_id}/download?format=CSV", headers=hdrs)
        assert csv_res.status_code == 200 and "CyberShark Defense — Security Operations Report" in csv_res.text

        # 8. File Upload Preview (no indexing) + Commit (bulk_index_uploads -> cybershark-uploads-*)
        tag = uuid.uuid4().hex[:6]
        with patch.object(opensearch_service, "bulk_index_uploads", return_value=(2, [])) as mock_bulk_up:
            prev_up = client.post(
                "/api/v1/ingest/upload/preview",
                headers=hdrs,
                json={"filename": f"up_{tag}.csv", "content": "host,user,src_ip,message\nH1,u1,10.0.0.1,Login OK\nH2,u2,10.0.0.2,Login Fail\n", "fileFormat": "csv"},
            )
            assert prev_up.status_code == 200 and prev_up.json()["totalRowsDetected"] == 2
            assert mock_bulk_up.call_count == 0

            com_up = client.post(
                "/api/v1/ingest/upload/commit",
                headers=hdrs,
                json={"filename": f"up_{tag}.csv", "content": f"host,user,src_ip,message\nH1_{tag},u1,10.0.0.1,OK {tag}\nH2_{tag},u2,10.0.0.2,Fail {tag}\n", "fileFormat": "csv"},
            )
            assert com_up.status_code == 200
            cj = com_up.json()
            assert cj["ingested_count"] == 2
            assert cj["failed_count"] == 0
            assert cj["upload_batch_id"].startswith("UPL-")
            assert mock_bulk_up.call_count == 1

            # Also verify .log, .json, .cef & .evtx upload preview cleanly
            log_prev = client.post(
                "/api/v1/ingest/upload/preview",
                headers=hdrs,
                json={"filename": "auth.log", "content": "Dec  1 12:00:00 web01 sshd[100]: Failed password for root from 198.51.100.9 port 22\n", "fileFormat": "log"},
            )
            assert log_prev.status_code == 200 and log_prev.json()["totalRowsDetected"] == 1

            json_prev = client.post(
                "/api/v1/ingest/upload/preview",
                headers=hdrs,
                json={"filename": "events.json", "content": json.dumps([{"host": "APP-1", "message": "Service started", "severity": "info"}]), "fileFormat": "json"},
            )
            assert json_prev.status_code == 200 and json_prev.json()["totalRowsDetected"] == 1

            cef_prev = client.post(
                "/api/v1/ingest/upload/preview",
                headers=hdrs,
                json={"filename": "fw.cef", "content": "CEF:0|CyberShark|FW|1.0|100|Permit|2|src=10.1.1.1 dst=10.2.2.2\n", "fileFormat": "cef"},
            )
            assert cef_prev.status_code == 200 and cef_prev.json()["totalRowsDetected"] == 1

            evtx_bytes = b"ElfFile\x00" + (b"\x00" * 64)
            evtx_prev = client.post(
                "/api/v1/ingest/upload/preview",
                headers=hdrs,
                files={"file": ("sample.evtx", evtx_bytes, "application/octet-stream")},
            )
            assert evtx_prev.status_code == 200 and evtx_prev.json()["detectedFormat"] == "evtx"
    finally:
        asyncio.run(wazuh_client.close())
        settings.WAZUH_API_PASSWORD = prev_pw
        settings.WAZUH_INDEXER_URL = prev_url
        settings.OPENSEARCH_ENABLED = prev_os
        wazuh_client._client = prev_client
        wazuh_client._transport = prev_transport
        wazuh_client._token = prev_tok
        opensearch_service._client = prev_os_client


def test_stage2a_offline_diagnostics_when_engine_unreachable():
    hdrs = _admin_headers()
    prev_pw = settings.WAZUH_API_PASSWORD
    prev_url = settings.WAZUH_INDEXER_URL
    prev_os = settings.OPENSEARCH_ENABLED
    try:
        settings.WAZUH_API_PASSWORD = ""
        settings.WAZUH_INDEXER_URL = ""
        settings.OPENSEARCH_ENABLED = False
        wazuh_client._token = None
        wazuh_client._client = None

        ov = client.get("/api/v1/forwarders/engine/overview", headers=hdrs).json()
        assert ov["engine_connected"] is False
        assert ov["agents"] == []
        assert "wazuh" not in json.dumps(ov).lower()

        inv = client.get("/api/v1/assets/001/inventory", headers=hdrs).json()
        assert inv["engine_connected"] is False
        assert inv["engine_error"]

        vul = client.get("/api/v1/vulnerabilities/live/query", headers=hdrs).json()
        assert vul["indexer_connected"] is False
        assert vul["vulnerabilities"] == []

        sh = client.get("/api/v1/system-health", headers=hdrs).json()
        assert sh["components"]["cybersharkEngine"]["engine_connected"] is False
        assert "wazuh" not in json.dumps(sh).lower()
    finally:
        settings.WAZUH_API_PASSWORD = prev_pw
        settings.WAZUH_INDEXER_URL = prev_url
        settings.OPENSEARCH_ENABLED = prev_os
