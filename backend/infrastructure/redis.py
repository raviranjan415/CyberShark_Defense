"""
Canonical Redis Service for CyberShark Defense.
Single authoritative Redis connection providing deduplication, rate limiting,
scheduler locks, and Redis Streams event fan-out (`cybershark:stream:events`).
Redis is never used as permanent storage for security events.
"""

import json
import logging
from typing import Any, Dict, List, Optional
import redis

from backend.config import settings

logger = logging.getLogger("cybershark.redis")


class RedisService:
    STREAM_EVENTS = "cybershark:stream:events"
    STREAM_ALERTS = "cybershark:stream:alerts"

    def __init__(self):
        self._client: Optional[redis.Redis] = None

    def get_client(self) -> Optional[redis.Redis]:
        if not settings.REDIS_ENABLED:
            return None
        if self._client is None:
            self._client = redis.from_url(
                settings.REDIS_URL,
                password=settings.REDIS_PASSWORD or None,
                decode_responses=True,
                socket_timeout=3,
                socket_connect_timeout=3,
                max_connections=32,
            )
        return self._client

    def health_check(self) -> Dict[str, Any]:
        if not settings.REDIS_ENABLED:
            return {"enabled": False, "connected": False, "status": "disabled"}
        try:
            client = self.get_client()
            if client and client.ping():
                return {"enabled": True, "connected": True, "status": "healthy"}
            return {"enabled": True, "connected": False, "status": "unreachable"}
        except Exception as exc:
            logger.error("Redis health check failed: %s", exc)
            return {"enabled": True, "connected": False, "status": "error", "error": str(exc)}

    def is_duplicate_event(self, org_id: str, event_id: str, ttl_seconds: int = 86400) -> bool:
        """Returns True if event_id was already seen for org_id within ttl_seconds."""
        client = self.get_client()
        if not client:
            return False
        try:
            key = f"cybershark:dedup:{org_id}:{event_id}"
            was_set = client.set(key, "1", nx=True, ex=ttl_seconds)
            return not bool(was_set)
        except Exception as exc:
            logger.error("Redis dedup check failed: %s", exc)
            return False

    def is_duplicate_content_hash(self, org_id: str, content_hash: str, ttl_seconds: int = 60) -> bool:
        """Short-window deduplication check for identical log payload retries without hiding audit counts."""
        client = self.get_client()
        if not client or not content_hash:
            return False
        try:
            key = f"cybershark:dedup:hash:{org_id}:{content_hash}"
            was_set = client.set(key, "1", nx=True, ex=ttl_seconds)
            return not bool(was_set)
        except Exception as exc:
            logger.error("Redis content-hash dedup check failed: %s", exc)
            return False

    def get_stream_lag_stats(self) -> Dict[str, Any]:
        """Inspect Redis Stream queue length and consumer group lag when Redis is enabled."""
        client = self.get_client()
        if not client:
            return {"enabled": False, "eventsStreamLength": 0, "alertsStreamLength": 0, "pendingLag": 0}
        try:
            ev_len = int(client.xlen(self.STREAM_EVENTS) or 0)
            al_len = int(client.xlen(self.STREAM_ALERTS) or 0)
            pending_lag = 0
            try:
                groups = client.xinfo_groups(self.STREAM_EVENTS) or []
                pending_lag = sum(int(g.get("lag") or g.get("pending") or 0) for g in groups)
            except Exception:
                pending_lag = 0
            return {
                "enabled": True,
                "eventsStreamLength": ev_len,
                "alertsStreamLength": al_len,
                "pendingLag": pending_lag,
            }
        except Exception as exc:
            logger.error("Redis stream stats failed: %s", exc)
            return {"enabled": True, "eventsStreamLength": 0, "alertsStreamLength": 0, "pendingLag": 0, "error": str(exc)}

    def check_rate_limit(self, key_id: str, max_requests: int = 1000, window_seconds: int = 60) -> bool:
        """Returns True if allowed, False if rate limit exceeded."""
        client = self.get_client()
        if not client:
            return True
        try:
            key = f"cybershark:ratelimit:{key_id}"
            count = client.incr(key)
            if count == 1:
                client.expire(key, window_seconds)
            return count <= max_requests
        except Exception as exc:
            logger.error("Redis rate limit check failed: %s", exc)
            return True

    def acquire_scheduler_lock(self, lock_name: str, ttl_seconds: int = 25) -> bool:
        """Distributed lock preventing duplicate scheduled rule execution across workers."""
        client = self.get_client()
        if not client:
            return True
        try:
            return bool(client.set(f"cybershark:lock:{lock_name}", "1", nx=True, ex=ttl_seconds))
        except Exception as exc:
            logger.error("Redis scheduler lock failed: %s", exc)
            return False

    def publish_stream_event(self, stream: str, payload: Dict[str, Any], maxlen: int = 100000) -> Optional[str]:
        """Publish a normalized event envelope to a Redis Stream (XADD)."""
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
            logger.error("Redis XADD failed on %s: %s", stream, exc)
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
            logger.error("Redis XGROUP CREATE failed on %s/%s: %s", stream, group, exc)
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
            logger.error("Redis XREADGROUP failed on %s/%s: %s", stream, group, exc)
            return []

    def ack_stream_event(self, stream: str, group: str, msg_id: str) -> bool:
        client = self.get_client()
        if not client:
            return False
        try:
            return bool(client.xack(stream, group, msg_id))
        except Exception as exc:
            logger.error("Redis XACK failed on %s/%s: %s", stream, group, exc)
            return False


redis_service = RedisService()
