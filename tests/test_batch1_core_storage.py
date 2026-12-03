from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

from backend.main import app
from backend.config import settings
from backend.infrastructure.postgres import postgres_health_check
from backend.infrastructure.opensearch import opensearch_service, daily_logs_index_name
from backend.infrastructure.redis import RedisService

client = TestClient(app)


def test_batch1_postgres_health_and_ready_endpoint():
    pg = postgres_health_check()
    assert pg["connected"] is True
    assert pg["status"] == "healthy"

    # Simulated DB failure reports degraded honestly
    with patch("backend.infrastructure.postgres.engine.connect", side_effect=RuntimeError("db down")):
        pg_err = postgres_health_check()
        assert pg_err["connected"] is False
        assert pg_err["status"] == "error"

    r = client.get("/api/v1/ready")
    assert r.status_code == 200
    body = r.json()
    assert body["postgres"]["connected"] is True
    assert "opensearch" in body
    assert "redis" in body


def test_batch1_redis_streams_bus_publish_consume_ack():
    mock_redis = MagicMock()
    mock_redis.ping.return_value = True
    mock_redis.xadd.return_value = "1732800000000-0"
    mock_redis.xgroup_create.return_value = True
    mock_redis.xreadgroup.return_value = [
        ("cybershark:stream:events", [("1732800000000-0", {"data": '{"event_id": "EVT-STR-1"}'})])
    ]
    mock_redis.xack.return_value = 1

    bus = RedisService()
    prev = settings.REDIS_ENABLED
    try:
        settings.REDIS_ENABLED = True
        bus._client = mock_redis
        assert bus.health_check()["connected"] is True
        assert bus.ensure_consumer_group(bus.STREAM_EVENTS, "detectors") is True
        msg_id = bus.publish_stream_event(bus.STREAM_EVENTS, {"event_id": "EVT-STR-1"})
        assert msg_id == "1732800000000-0"
        msgs = bus.consume_stream_group(bus.STREAM_EVENTS, "detectors", "worker-1")
        assert len(msgs) == 1
        assert msgs[0]["payload"]["event_id"] == "EVT-STR-1"
        assert bus.ack_stream_event(bus.STREAM_EVENTS, "detectors", msg_id) is True
    finally:
        settings.REDIS_ENABLED = prev


def test_batch1_core_opensearch_exports():
    assert opensearch_service is not None
    assert daily_logs_index_name().startswith("cybershark-logs-")
