"""
Redis Service for Correlation State, Rate Limiting, Deduplication, and Distributed Scheduler Locks.
Redis is never used as permanent storage for security events.
"""

import logging
from typing import Any, Dict, Optional
import redis

from backend.config import settings

logger = logging.getLogger("cybershark.redis")


class RedisService:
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
            logger.warning("Redis health check failed: %s", exc)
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
            logger.warning("Redis dedup check failed: %s", exc)
            return False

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
            logger.warning("Redis rate limit check failed: %s", exc)
            return True

    def acquire_scheduler_lock(self, lock_name: str, ttl_seconds: int = 25) -> bool:
        """Distributed lock preventing duplicate scheduled rule execution across workers."""
        client = self.get_client()
        if not client:
            return True
        try:
            return bool(client.set(f"cybershark:lock:{lock_name}", "1", nx=True, ex=ttl_seconds))
        except Exception as exc:
            logger.warning("Redis scheduler lock failed: %s", exc)
            return False


redis_service = RedisService()
