"""
CyberShark Core Redis & Redis Streams Event Bus.
Provides asynchronous/worker stream publishing, consumer groups, ACKs,
deduplication, rate limiting, and distributed scheduler locks.
Redis is never treated as the permanent source of truth for security events.
"""

import json
import logging
from typing import Any, Dict, List, Optional

from backend.infrastructure.redis import RedisService, redis_service

logger = logging.getLogger("cybershark.redis_bus")


class RedisEventBus(RedisService):
    STREAM_EVENTS = "cybershark:stream:events"
    STREAM_ALERTS = "cybershark:stream:alerts"

    def publish_stream_event(self, stream: str, payload: Dict[str, Any], maxlen: int = 100000) -> Optional[str]:
        """Publish an event dict to a Redis Stream (XADD) with bounded maxlen."""
        client = self.get_client()
        if not client:
            return None
        try:
            msg_id = client.xadd(
                stream,
                {"data": json.dumps(payload)},
                maxlen=maxlen,
                approximate=True,
            )
            return str(msg_id)
        except Exception as exc:
            logger.warning("Redis XADD failed on %s: %s", stream, exc)
            return None

    def ensure_consumer_group(self, stream: str, group: str) -> bool:
        client = self.get_client()
        if not client:
            return False
        try:
            client.xgroup_create(stream, group, id="0", mkstream=True)
            return True
        except Exception as exc:
            if "BUSYGROUP" in str(exc):
                return True
            logger.warning("Redis XGROUP CREATE failed on %s/%s: %s", stream, group, exc)
            return False

    def consume_stream_group(
        self,
        stream: str,
        group: str,
        consumer: str,
        count: int = 50,
        block_ms: int = 1000,
    ) -> List[Dict[str, Any]]:
        """Read unacknowledged messages from a Redis Stream consumer group."""
        client = self.get_client()
        if not client:
            return []
        try:
            rows = client.xreadgroup(group, consumer, {stream: ">"}, count=count, block=block_ms)
            items: List[Dict[str, Any]] = []
            for _stream_name, entries in rows or []:
                for msg_id, fields in entries:
                    raw = fields.get("data", "{}")
                    items.append({"stream_id": msg_id, "payload": json.loads(raw)})
            return items
        except Exception as exc:
            logger.warning("Redis XREADGROUP failed on %s/%s: %s", stream, group, exc)
            return []

    def ack_stream_event(self, stream: str, group: str, msg_id: str) -> bool:
        client = self.get_client()
        if not client:
            return False
        try:
            return bool(client.xack(stream, group, msg_id))
        except Exception as exc:
            logger.warning("Redis XACK failed on %s/%s: %s", stream, group, exc)
            return False


redis_bus = RedisEventBus()
