import datetime
import uuid
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

from backend.main import app
from backend.config import settings
from backend.infrastructure.index_manager import daily_logs_index_name, SIEM_LOGS_INDEX_TEMPLATE
from backend.infrastructure.opensearch import OpenSearchService
from backend.infrastructure.redis import RedisService

client = TestClient(app)


def _admin_headers():
    r = client.post("/api/v1/auth/login", json={"identifier": "CSDSADMIN_1011", "password": "@Lpucap1970"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_phase1_health_and_readiness_endpoints():
    h = client.get("/api/v1/health")
    assert h.status_code == 200
    assert h.json()["status"] == "healthy"

    r = client.get("/api/v1/ready")
    assert r.status_code == 200
    body = r.json()
    assert body["database"] == "connected"
    assert "opensearch" in body
    assert "redis" in body
    # When disabled locally, must honestly report connected=False
    assert body["opensearch"]["connected"] is False
    assert body["redis"]["connected"] is False


def test_phase1_opensearch_index_template_and_mocked_bulk_search():
    idx = daily_logs_index_name(datetime.datetime(2026, 11, 28, tzinfo=datetime.timezone.utc))
    assert idx == "cybershark-logs-2026.11.28"
    props = SIEM_LOGS_INDEX_TEMPLATE["template"]["mappings"]["properties"]
    assert props["source_ip"]["type"] == "ip"
    assert props["@timestamp"]["type"] == "date"
    assert props["event_id"]["type"] == "keyword"

    mock_client = MagicMock()
    mock_client.ping.return_value = True
    mock_client.cluster.health.return_value = {"status": "green", "cluster_name": "cybershark-siem-cluster"}
    mock_client.search.return_value = {
        "hits": {"total": {"value": 1}, "hits": [{"_source": {"event_id": "EVT-OS-1", "org_id": "ORG-CYBERSHARK"}}]},
        "aggregations": {"timeline": {"buckets": [{"key_as_string": "2026-11-28T00:00:00Z", "doc_count": 1}]}},
    }

    svc = OpenSearchService()
    prev_os = settings.OPENSEARCH_ENABLED
    try:
        settings.OPENSEARCH_ENABLED = True
        svc._client = mock_client
        assert svc.health_check()["connected"] is True

        with patch("backend.infrastructure.opensearch.helpers.bulk", return_value=(1, [])):
            ok, errs = svc.bulk_index_events([{"event_id": "EVT-OS-1", "@timestamp": "2026-11-28T01:00:00Z"}])
            assert ok == 1
            assert errs == []

        res = svc.search_logs(org_id="ORG-CYBERSHARK", query="source_ip:10.1.1.5 failed")
        assert res["total"] == 1
        assert res["events"][0]["event_id"] == "EVT-OS-1"
    finally:
        settings.OPENSEARCH_ENABLED = prev_os


def test_phase1_redis_dedup_ratelimit_and_lock_with_mocked_client():
    mock_redis = MagicMock()
    mock_redis.ping.return_value = True
    mock_redis.set.side_effect = [True, False, True]
    mock_redis.incr.side_effect = [1, 1001]

    rd = RedisService()
    prev_rd = settings.REDIS_ENABLED
    try:
        settings.REDIS_ENABLED = True
        rd._client = mock_redis
        assert rd.health_check()["connected"] is True
        assert rd.is_duplicate_event("ORG-1", "EVT-1") is False
        assert rd.is_duplicate_event("ORG-1", "EVT-1") is True
        assert rd.acquire_scheduler_lock("sigma-eval") is True
        assert rd.check_rate_limit("agent-1", max_requests=1000) is True
        assert rd.check_rate_limit("agent-1", max_requests=1000) is False
    finally:
        settings.REDIS_ENABLED = prev_rd


def test_phase1_ingest_and_logs_search_e2e():
    hdrs = _admin_headers()

    # Unauthenticated ingest rejected
    assert client.post("/api/v1/ingest", json={"raw_message": "unauth"}).status_code == 401

    # Enroll genuine test agent
    tok_resp = client.post("/api/v1/forwarders/generate-token", headers=hdrs).json()
    enroll = client.post(
        "/api/v1/forwarders/enroll",
        json={"enrollmentToken": tok_resp["enrollmentToken"], "hostname": "P1-AGENT-01", "ipAddress": "10.50.0.10", "osType": "Linux"},
    )
    assert enroll.status_code == 200
    agent_id = enroll.json()["forwarderId"]
    agent_secret = enroll.json()["secretToken"]
    agent_hdrs = {"Authorization": f"Bearer {agent_secret}"}

    ev_id = f"EVT-P1-{uuid.uuid4().hex[:8].upper()}"
    unique_ip = f"198.51.100.{int(uuid.uuid4().hex[:2], 16) % 200 + 20}"

    # Ingest valid + invalid + duplicate batch
    ing1 = client.post(
        "/api/v1/ingest",
        headers=agent_hdrs,
        json={
            "events": [
                {
                    "event_id": ev_id,
                    "source_ip": unique_ip,
                    "severity": "high",
                    "user": "ops_admin",
                    "raw_message": f"Failed SSH login from {unique_ip}",
                },
                {"invalidOnly": 123},
            ]
        },
    )
    assert ing1.status_code == 200, ing1.text
    b1 = ing1.json()
    assert b1["accepted"] == 1
    assert b1["rejected"] == 1
    assert b1["failed"] == 0
    assert b1["acceptedIds"] == [ev_id]

    # Duplicate submission detected
    ing_dup = client.post(
        "/api/v1/ingest",
        headers=agent_hdrs,
        json={"event_id": ev_id, "raw_message": f"Failed SSH login from {unique_ip}"},
    )
    assert ing_dup.status_code == 200
    assert ing_dup.json()["duplicate"] == 1
    assert ing_dup.json()["accepted"] == 0

    # Search via POST /api/v1/logs/search using key:value syntax
    srch = client.post(
        "/api/v1/logs/search",
        headers=hdrs,
        json={"query": f"source_ip:{unique_ip}", "severity": "high"},
    )
    assert srch.status_code == 200, srch.text
    sdata = srch.json()
    assert sdata["total"] >= 1
    assert any(e["id"] == ev_id for e in sdata["events"])

    # Revoke agent -> subsequent /api/v1/ingest must be rejected (401/403)
    assert client.post(f"/api/v1/forwarders/{agent_id}/revoke", headers=hdrs).status_code == 200
    ing_rev = client.post(
        "/api/v1/ingest",
        headers=agent_hdrs,
        json={"raw_message": "after revoke"},
    )
    assert ing_rev.status_code in (401, 403)
