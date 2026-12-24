import datetime
import json
import os
import threading
import time
import uuid
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

from backend.main import app
from backend.config import settings
from backend.api.deps import create_access_token, create_refresh_token
from backend.infrastructure.index_manager import LOGS_INDEX_PATTERN, daily_logs_index_name
from backend.infrastructure.opensearch import opensearch_service
from backend.infrastructure.redis import redis_service
from cybershark_forwarder.buffer import DiskBoundedQueue
from cybershark_forwarder.client import ForwarderHTTPClient
from cybershark_forwarder.config import ForwarderConfig
from cybershark_forwarder.forwarder import CyberSharkForwarder
from cybershark_forwarder.collectors.base import BaseCollector

client = TestClient(app)


def test_part1_jwt_expiry_silent_refresh_rotation_and_ws_heartbeat():
    # Verify sensible default TTLs (30m access, 7d refresh)
    assert settings.ACCESS_TOKEN_EXPIRE_MINUTES == 30
    assert settings.REFRESH_TOKEN_EXPIRE_DAYS == 7

    # 1. Login issues BOTH access token + refresh token
    login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "CSDSADMIN_1011", "password": "@Lpucap1970"},
    )
    assert login.status_code == 200, login.text
    body = login.json()
    assert body.get("accessToken")
    assert body.get("refreshToken")
    sess_id = body["sessionId"]
    user = body["user"]

    # Refresh token must NOT be accepted directly as API Bearer access token
    assert (
        client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {body['refreshToken']}"}).status_code
        == 401
    )

    # 2. Expired access token fails cleanly -> refresh token succeeds & rotates credentials
    expired_access = create_access_token(
        {"sub": user["id"], "email": user["email"], "role": user["role"], "org_id": user["orgId"], "sid": sess_id},
        expires_delta=datetime.timedelta(seconds=-10),
    )
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired_access}"}).status_code == 401

    ref_resp = client.post("/api/v1/auth/refresh", json={"refreshToken": body["refreshToken"]})
    assert ref_resp.status_code == 200, ref_resp.text
    ref_data = ref_resp.json()
    new_access = ref_data["accessToken"]
    new_refresh = ref_data["refreshToken"]
    assert new_access != expired_access
    assert new_refresh != body["refreshToken"]

    # New access token authorizes /auth/me without user logout
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {new_access}"})
    assert me.status_code == 200
    assert me.json()["id"] == user["id"]

    # Reusing rotated (revoked) old refresh token MUST fail
    replay = client.post("/api/v1/auth/refresh", json={"refreshToken": body["refreshToken"]})
    assert replay.status_code == 401

    # 3. WebSocket connects with fresh access token and answers ping -> pong heartbeat
    with client.websocket_connect(f"/ws?token={new_access}") as ws:
        ws.send_text(json.dumps({"type": "ping"}))
        pong = json.loads(ws.receive_text())
        assert pong["type"] == "pong"


def test_part1_canonical_ingest_opensearch_redis_no_silent_fallback(tmp_path):
    hdrs = {
        "Authorization": f"Bearer {client.post('/api/v1/auth/login', json={'identifier': 'CSDSADMIN_1011', 'password': '@Lpucap1970'}).json()['token']}"
    }
    key_resp = client.post(
        "/api/v1/auth/api-keys",
        headers=hdrs,
        json={"name": "Part1 OpenSearch Ingest Key", "scopes": ["INGEST_EVENTS"]},
    )
    assert key_resp.status_code == 201
    api_key = key_resp.json()["apiKey"]

    indexed_docs = []
    mock_os_client = MagicMock()

    def fake_search(index, body, ignore_unavailable=True):
        assert index == LOGS_INDEX_PATTERN == "cybershark-logs-*"
        return {
            "hits": {"total": {"value": len(indexed_docs)}, "hits": [{"_source": d} for d in indexed_docs]},
            "aggregations": {"timeline": {"buckets": []}},
        }

    mock_os_client.search.side_effect = fake_search

    def fake_bulk(client_obj, actions, **kwargs):
        for act in actions:
            assert act["_index"].startswith("cybershark-logs-")
            indexed_docs.append(act["_source"])
        return len(actions), []

    mock_redis = MagicMock()
    mock_redis.set.return_value = True
    mock_redis.incr.return_value = 1
    mock_redis.xadd.return_value = "1732890000000-0"

    prev_os = settings.OPENSEARCH_ENABLED
    prev_rd = settings.REDIS_ENABLED
    prev_os_client = opensearch_service._client
    prev_rd_client = redis_service._client
    try:
        settings.OPENSEARCH_ENABLED = True
        settings.REDIS_ENABLED = True
        opensearch_service._client = mock_os_client
        redis_service._client = mock_redis

        ev_id = f"EVT-P1OS-{uuid.uuid4().hex[:8].upper()}"
        persist_before = (
            os.path.getsize("./data/test_events.jsonl") if os.path.exists("./data/test_events.jsonl") else 0
        )

        with patch("backend.infrastructure.opensearch.helpers.bulk", side_effect=fake_bulk):
            ing = client.post(
                "/api/v1/ingest",
                headers={"X-API-Key": api_key},
                json={
                    "events": [
                        {
                            "event_id": ev_id,
                            "hostname": "OS-TEST-HOST",
                            "severity": "high",
                            "source_ip": "198.51.100.44",
                            "raw_message": f"Part1 live log event {ev_id}",
                        }
                    ]
                },
            )
            assert ing.status_code == 200, ing.text
            assert ing.json()["accepted"] == 1
            assert len(indexed_docs) == 1
            assert indexed_docs[0]["event_id"] == ev_id

        # Assert NO silent fallback write to JSONL file occurred while OPENSEARCH_ENABLED=True
        persist_after = (
            os.path.getsize("./data/test_events.jsonl") if os.path.exists("./data/test_events.jsonl") else 0
        )
        assert persist_after == persist_before
        assert mock_redis.xadd.called

        # Verify logs.py, events.py, and search.py ALL read from same OpenSearch `cybershark-logs-*`
        logs_res = client.post("/api/v1/logs/search", headers=hdrs, json={"query": ev_id})
        assert logs_res.status_code == 200
        assert logs_res.json()["backend"] == "opensearch"
        assert logs_res.json()["indexPattern"] == "cybershark-logs-*"
        assert logs_res.json()["total"] == 1

        events_res = client.get("/api/v1/events", headers=hdrs)
        assert events_res.status_code == 200
        assert events_res.json()["backend"] == "opensearch"
        assert any(e["id"] == ev_id for e in events_res.json()["events"])

        csql_res = client.post(
            "/api/v1/search/query",
            headers=hdrs,
            json={"mode": "CSQL", "query": f'search event_id="{ev_id}"', "timeRange": "All Time"},
        )
        assert csql_res.status_code == 200
        assert csql_res.json()["count"] == 1

        # Verify OpenSearch failure returns HTTP 503 loudly instead of falling back silently
        with patch("backend.infrastructure.opensearch.helpers.bulk", side_effect=RuntimeError("OpenSearch cluster down")):
            fail_ing = client.post(
                "/api/v1/ingest",
                headers={"X-API-Key": api_key},
                json={"raw_message": "must return 503 when opensearch unreachable"},
            )
            assert fail_ing.status_code == 503
            assert "opensearch" in fail_ing.json()["detail"].lower()
    finally:
        settings.OPENSEARCH_ENABLED = prev_os
        settings.REDIS_ENABLED = prev_rd
        opensearch_service._client = prev_os_client
        redis_service._client = prev_rd_client


def test_part1_forwarder_decoupled_heartbeat_sqlite_buffer_and_reconnect_flush(tmp_path):
    hdrs = {
        "Authorization": f"Bearer {client.post('/api/v1/auth/login', json={'identifier': 'CSDSADMIN_1011', 'password': '@Lpucap1970'}).json()['token']}"
    }
    tok = client.post("/api/v1/forwarders/generate-token", headers=hdrs).json()["enrollmentToken"]
    buf_dir = tmp_path / "fwd_buf"
    state_file = buf_dir / "forwarder_state.json"

    class StaticCollector(BaseCollector):
        def __init__(self):
            self.collection_errors = {}
            self.sent_batches = 0

        def start(self):
            pass

        def stop(self):
            pass

        def get_collector_status(self):
            return {"status": "active", "activeChannels": ["Security", "System"]}

        def collect(self):
            self.sent_batches += 1
            if self.sent_batches <= 3:
                return [{"id": f"EVT-SQL-{uuid.uuid4().hex[:8].upper()}", "rawLog": f"Forwarder batch {self.sent_batches}", "severity": "medium"}]
            return []

    cfg = ForwarderConfig(
        server_url="http://testserver",
        enrollment_token=tok,
        hostname=f"PART1-HOST-{uuid.uuid4().hex[:6].upper()}",
        os_type="Windows 11",
        buffer_dir=str(buf_dir),
        state_file=str(state_file),
        flush_interval_seconds=0.1,
        heartbeat_interval_seconds=0.15,
    )
    fwd = CyberSharkForwarder(cfg)
    fwd.collectors = [StaticCollector()]
    fwd.client.client = client

    # 1. Verify SQLite WAL buffer persists queued events during outage & flushes on reconnect
    q = fwd.buffer
    assert os.path.exists(q.db_path) and q.db_path.endswith("forwarder_buffer.db")

    # Simulate outage: send_events returns False -> events stay buffered in SQLite
    outage_ev_1 = {"id": f"EVT-OUT1-{uuid.uuid4().hex[:6].upper()}", "rawLog": "Outage event 1", "severity": "high"}
    outage_ev_2 = {"id": f"EVT-OUT2-{uuid.uuid4().hex[:6].upper()}", "rawLog": "Outage event 2", "severity": "low"}
    assert q.enqueue(outage_ev_1) is True
    assert q.enqueue(outage_ev_2) is True
    assert q.get_pending_count() == 2

    # Start forwarder (dedicated heartbeat thread + reconnect batch flush)
    t = threading.Thread(target=fwd.start, kwargs={"run_once": False}, daemon=True)
    t.start()

    deadline = time.time() + 5.0
    while time.time() < deadline:
        if q.get_pending_count() == 0 and fwd.last_heartbeat > 0:
            break
        time.sleep(0.1)

    assert q.get_pending_count() == 0, "Buffered SQLite events must flush completely after reconnect"
    assert fwd._heartbeat_thread is not None and fwd._heartbeat_thread.is_alive()
    assert fwd.last_heartbeat > 0

    fwd.stop()
    t.join(timeout=3.0)

    # Confirm server recorded heartbeat diagnostics & ingested buffered events into logs search
    health = client.get(f"/api/v1/forwarders/{cfg.forwarder_id}/health", headers=hdrs).json()
    assert health["status"] in ("CONNECTED", "TELEMETRY_ACTIVE")
    assert health["eventsCollected"] >= 2
    assert health["eventsDelivered"] >= 2
    assert isinstance(health.get("collectorStatus"), dict)

    srch = client.post("/api/v1/logs/search", headers=hdrs, json={"query": outage_ev_1["id"]})
    assert srch.status_code == 200
    from backend.engine.forwarder_delivery import scoped_id
    expected = scoped_id("ORG-CYBERSHARK", cfg.forwarder_id, outage_ev_1["id"])
    assert any(e["id"] == expected and e["sourceEventId"] == outage_ev_1["id"]
               and e["forwarderId"] == cfg.forwarder_id for e in srch.json()["events"])
