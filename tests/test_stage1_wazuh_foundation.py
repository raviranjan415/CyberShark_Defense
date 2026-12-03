"""
Stage 1 Verification Suite — Wazuh Engine & Indexer Foundation Contracts
Validates config, Docker Compose / setup scripts, async WazuhClient (JWT auth,
silent 401 re-auth, retries, caching, and all Wazuh Manager endpoint wrappers),
and OpenSearch / IndexManager Wazuh Indexer & upload index integration.
All Wazuh/OpenSearch HTTP test fixtures live strictly in this test module.
"""

import asyncio
import datetime
import json
from pathlib import Path
from unittest.mock import MagicMock, patch
import httpx
import pytest

from backend.config import Settings, settings
from backend.infrastructure.index_manager import (
    SIEM_UPLOADS_INDEX_TEMPLATE,
    UNIFIED_SEARCH_INDEX_PATTERN,
    UPLOADS_INDEX_PATTERN,
    WAZUH_ALERTS_PATTERN,
    WAZUH_ARCHIVES_PATTERN,
    WAZUH_VULNERABILITIES_PATTERN,
    daily_uploads_index_name,
    ensure_opensearch_indices,
)
from backend.infrastructure.opensearch import OpenSearchService
from backend.infrastructure.wazuh_client import WazuhAPIError, WazuhClient


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_stage1_config_and_env_template_preserve_auth_and_add_wazuh():
    s = Settings()
    assert s.ACCESS_TOKEN_EXPIRE_MINUTES == 30
    assert s.REFRESH_TOKEN_EXPIRE_DAYS == 7
    assert hasattr(s, "WAZUH_API_URL")
    assert hasattr(s, "WAZUH_API_USER")
    assert hasattr(s, "WAZUH_API_PASSWORD")
    assert hasattr(s, "WAZUH_INDEXER_URL")
    assert hasattr(s, "WAZUH_INDEXER_USER")
    assert hasattr(s, "WAZUH_INDEXER_PASSWORD")
    assert hasattr(s, "WAZUH_VERIFY_SSL")

    # Resolver falls back to OPENSEARCH_* when WAZUH_INDEXER_URL is empty
    s_default = Settings(WAZUH_INDEXER_URL="", OPENSEARCH_URL="http://127.0.0.1:9200")
    assert s_default.resolved_indexer_url == "http://127.0.0.1:9200"

    # Resolver switches to WAZUH_INDEXER_* when WAZUH_INDEXER_URL is configured
    s_wazuh = Settings(
        WAZUH_INDEXER_URL="https://wazuh-indexer:9200",
        WAZUH_INDEXER_USER="admin",
        WAZUH_INDEXER_PASSWORD="SecretPassword",
        WAZUH_VERIFY_SSL=False,
    )
    assert s_wazuh.resolved_indexer_url == "https://wazuh-indexer:9200"
    assert s_wazuh.resolved_indexer_user == "admin"
    assert s_wazuh.resolved_indexer_password == "SecretPassword"
    assert s_wazuh.resolved_indexer_verify_ssl is False

    env_example = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    for key in (
        "WAZUH_API_URL",
        "WAZUH_API_USER",
        "WAZUH_API_PASSWORD",
        "WAZUH_INDEXER_URL",
        "WAZUH_INDEXER_USER",
        "WAZUH_INDEXER_PASSWORD",
        "WAZUH_VERIFY_SSL",
        "OPENSEARCH_ENABLED",
        "REDIS_ENABLED",
    ):
        assert key in env_example


def test_stage1_docker_compose_and_setup_scripts_integrity():
    compose = (PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    for expected in (
        "postgres:",
        "opensearch:",
        "redis:",
        "backend:",
        "wazuh-indexer:",
        "wazuh-manager:",
        "profiles: [\"wazuh\"]",
        "WAZUH_API_URL",
        "WAZUH_INDEXER_URL",
        "55000:55000",
        "cybershark-net",
    ):
        assert expected in compose

    sh_script = (PROJECT_ROOT / "scripts" / "setup_cybershark_engine.sh").read_text(encoding="utf-8")
    ps1_script = (PROJECT_ROOT / "scripts" / "setup_cybershark_engine.ps1").read_text(encoding="utf-8")
    for body in (sh_script, ps1_script):
        assert "wazuh/wazuh-docker" in body
        assert "generate-indexer-certs.yml" in body
        assert "jsonout_output" in body
        assert "logall_json" in body
        assert "cybershark-net" in body
        assert "wazuh.manager" in body
        assert "wazuh.indexer" in body


def test_stage1_wazuh_client_auth_401_retry_cache_and_all_modules():
    calls = []
    auth_count = {"n": 0}
    agent_calls = {"n": 0}
    transient_calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        calls.append((request.method, path, dict(request.url.params), request.headers.get("Authorization")))

        if path == "/security/user/authenticate":
            auth_count["n"] += 1
            assert request.headers.get("Authorization", "").startswith("Basic ")
            return httpx.Response(200, json={"data": {"token": f"jwt-token-{auth_count['n']}"}})

        if path == "/agents" and request.method == "GET":
            agent_calls["n"] += 1
            # Simulate expired JWT on first call -> triggers silent 401 re-auth
            if agent_calls["n"] == 1:
                return httpx.Response(401, json={"detail": "Invalid or expired JWT"})
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": [{"id": "001", "name": "WIN-ENDPT-01", "ip": "10.10.1.50", "status": "active"}],
                        "total_affected_items": 1,
                    },
                    "error": 0,
                },
            )

        if path == "/manager/status":
            transient_calls["n"] += 1
            if transient_calls["n"] == 1:
                return httpx.Response(503, json={"detail": "Manager daemon restarting"})
            return httpx.Response(200, json={"data": {"affected_items": [{"wazuh-analysisd": "running"}]}, "error": 0})

        if path == "/manager/info":
            return httpx.Response(200, json={"data": {"affected_items": [{"version": "v4.14.1", "type": "manager"}]}, "error": 0})

        if path == "/active-response":
            body = json.loads(request.content.decode("utf-8"))
            assert body["command"] == "firewall-drop"
            return httpx.Response(200, json={"data": {"affected_items": ["001"]}, "error": 0})

        if path == "/logtest":
            body = json.loads(request.content.decode("utf-8"))
            assert "sshd" in body["event"]
            return httpx.Response(200, json={"data": {"output": {"rule": {"id": "5710", "level": 5}}}, "error": 0})

        return httpx.Response(200, json={"data": {"affected_items": [{"ok": True, "path": path}], "total_affected_items": 1}, "error": 0})

    transport = httpx.MockTransport(handler)

    async def _run():
        wc = WazuhClient(
            base_url="https://127.0.0.1:55000",
            username="wazuh-wui",
            password="SecretPassword",
            verify_ssl=False,
            transport=transport,
        )
        try:
            # 1. Silent 401 refresh: first /agents returns 401 -> re-auth -> second succeeds with jwt-token-2
            ag = await wc.list_agents(status="active")
            assert ag["data"]["affected_items"][0]["id"] == "001"
            assert auth_count["n"] == 2

            # 2. Transient 503 retry recovery
            st = await wc.get_manager_status()
            assert st["data"]["affected_items"][0]["wazuh-analysisd"] == "running"
            assert transient_calls["n"] == 2

            # 3. Cached GET endpoint hits server only once across duplicate reads
            await wc.get_manager_info()
            await wc.get_manager_info()
            info_hits = [c for c in calls if c[1] == "/manager/info"]
            assert len(info_hits) == 1

            # 4. Exercise all required Wazuh Manager module wrappers
            await wc.get_agent("001")
            await wc.add_agent("NEW-HOST", ip="10.0.0.5")
            await wc.restart_agent("001")
            await wc.list_groups()
            await wc.get_group_agents("default")
            await wc.assign_agent_to_group("001", "prod")
            await wc.get_agent_os("001")
            await wc.get_agent_hardware("001")
            await wc.get_agent_packages("001")
            await wc.get_agent_ports("001")
            await wc.get_agent_processes("001")
            await wc.get_agent_netiface("001")
            await wc.get_agent_netaddr("001")
            await wc.get_agent_netproto("001")
            await wc.get_agent_hotfixes("001")
            await wc.get_syscheck_files("001")
            await wc.run_syscheck_scan(["001"])
            await wc.get_sca_policies("001")
            await wc.get_sca_checks("001", "cis_win11")
            await wc.list_rules(group="sshd")
            await wc.list_decoders()
            await wc.list_cdb_lists()
            await wc.get_cdb_list_file("malicious-ips")
            lt = await wc.run_logtest("Dec  1 10:00:00 h1 sshd[123]: Failed password for root from 198.51.100.1")
            assert lt["data"]["output"]["rule"]["id"] == "5710"
            await wc.get_mitre_tactics()
            await wc.get_mitre_techniques()
            await wc.run_active_response(["001"], "firewall-drop", arguments=["-", "198.51.100.1"])
            await wc.get_manager_stats()
            await wc.get_manager_logs()
            await wc.get_cluster_status()
            await wc.get_security_info()
            hc = await wc.health_check()
            assert hc["connected"] is True

            # 5. Missing credentials fails explicitly with WazuhAPIError
            wc_no_creds = WazuhClient(base_url="https://127.0.0.1:55000", username="", password="")
            with pytest.raises(WazuhAPIError):
                await wc_no_creds.list_agents()
            await wc_no_creds.close()
        finally:
            await wc.close()

    asyncio.run(_run())


def test_stage1_index_manager_and_opensearch_wazuh_indexer_support():
    assert daily_uploads_index_name(datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)) == "cybershark-uploads-2026.12.01"
    assert UPLOADS_INDEX_PATTERN == "cybershark-uploads-*"
    assert WAZUH_ALERTS_PATTERN == "wazuh-alerts-*"
    assert WAZUH_ARCHIVES_PATTERN == "wazuh-archives-*"
    assert WAZUH_VULNERABILITIES_PATTERN == "wazuh-states-vulnerabilities-*"
    assert "wazuh-alerts-*" in UNIFIED_SEARCH_INDEX_PATTERN
    assert "cybershark-uploads-*" in UNIFIED_SEARCH_INDEX_PATTERN
    assert SIEM_UPLOADS_INDEX_TEMPLATE["index_patterns"] == ["cybershark-uploads-*"]

    mock_os = MagicMock()
    mock_os.indices.exists.return_value = False
    applied = ensure_opensearch_indices(mock_os)
    assert applied["cybershark-uploads-template"] == "applied"
    assert applied["cybershark-logs-template"] == "applied"
    assert applied["cybershark-dlq-template"] == "applied"

    # Wazuh alert document normalization preserves nested Wazuh fields & populates unified fields
    raw_wazuh_alert = {
        "id": "1733000001.10293",
        "@timestamp": "2026-12-01T12:00:00Z",
        "agent": {"id": "003", "name": "CORP-WIN-01", "ip": "10.20.1.14"},
        "rule": {"id": "60122", "level": 12, "description": "Windows LSASS Memory Dump Attempt", "mitre": {"id": ["T1003.001"], "tactic": ["Credential Access"]}},
        "data": {"srcip": "198.51.100.77", "win": {"eventdata": {"targetUserName": "svc_sql", "image": "C:\\Temp\\dump.exe"}}},
        "syscheck": {"path": "C:\\Windows\\Temp\\lsass.dmp", "sha256_after": "a" * 64},
        "full_log": "Sysmon Event 10 process access",
    }
    norm = OpenSearchService._normalize_hit(raw_wazuh_alert)
    assert norm["host"] == "CORP-WIN-01"
    assert norm["agent_id"] == "003"
    assert norm["severity"] == "critical"
    assert norm["src_ip"] == "198.51.100.77"
    assert norm["user"] == "svc_sql"
    assert norm["process_name"] == "C:\\Temp\\dump.exe"
    assert norm["file_path"] == "C:\\Windows\\Temp\\lsass.dmp"
    assert norm["mitre"] == ["T1003.001"]

    # Query & cluster stats against Wazuh Indexer URL & Upload indices
    mock_os.ping.return_value = True
    mock_os.cluster.health.return_value = {"status": "green", "cluster_name": "wazuh-cluster", "number_of_nodes": 1}
    mock_os.cat.indices.return_value = [
        {"index": "cybershark-logs-2026.12.01", "docs.count": "12"},
        {"index": "cybershark-uploads-2026.12.01", "docs.count": "8"},
        {"index": "cybershark-dlq-2026.12.01", "docs.count": "2"},
        {"index": "wazuh-alerts-4.x-2026.12.01", "docs.count": "140"},
        {"index": "wazuh-states-vulnerabilities-wazuh", "docs.count": "25"},
    ]
    mock_os.search.return_value = {
        "hits": {"total": {"value": 1}, "hits": [{"_source": raw_wazuh_alert}]},
        "aggregations": {"timeline": {"buckets": []}},
    }

    svc = OpenSearchService()
    prev_url = settings.WAZUH_INDEXER_URL
    prev_os_en = settings.OPENSEARCH_ENABLED
    try:
        settings.WAZUH_INDEXER_URL = "https://127.0.0.1:9200"
        settings.OPENSEARCH_ENABLED = True
        svc._client = mock_os

        stats = svc.get_cluster_and_index_stats()
        assert stats["connected"] is True
        assert stats["logDocs"] == 12
        assert stats["uploadDocs"] == 8
        assert stats["dlqDocs"] == 2
        assert stats["wazuhAlertDocs"] == 140
        assert stats["wazuhVulnDocs"] == 25

        res_wazuh = svc.search_wazuh_alerts(org_id="ORG-CYBERSHARK", page=1, size=10)
        assert res_wazuh["indexPattern"] == "wazuh-alerts-*"
        assert res_wazuh["events"][0]["severity"] == "critical"

        # Secondary tenant search does NOT include untagged wazuh-alerts wildcard filter
        svc.search_wazuh_alerts(org_id="ORG-SECONDARY")
        last_body = mock_os.search.call_args.kwargs["body"]
        assert last_body["query"]["bool"]["filter"][0] == {"term": {"org_id": "ORG-SECONDARY"}}

        with patch("backend.infrastructure.opensearch.helpers.bulk", return_value=(1, [])):
            up_ok, up_err = svc.bulk_index_uploads([{"event_id": "UPL-1", "@timestamp": "2026-12-01T12:00:00Z"}])
            assert up_ok == 1 and up_err == []
    finally:
        settings.WAZUH_INDEXER_URL = prev_url
        settings.OPENSEARCH_ENABLED = prev_os_en
