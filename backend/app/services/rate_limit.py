"""Fixed-window rate limiter for the login endpoint (Redis)."""

import logging
from typing import Protocol

from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.core.config import get_settings
from app.services.queue import get_redis

logger = logging.getLogger(__name__)


class RateLimiter(Protocol):
    async def allow(self, key: str) -> bool: ...


class RedisRateLimiter:
    def __init__(self, redis: Redis, limit: int, window_s: int = 60) -> None:
        self._redis = redis
        self._limit = limit
        self._window = window_s

    async def allow(self, key: str) -> bool:
        try:
            count = await self._redis.incr(f"ratelimit:{key}")
            if count == 1:
                await self._redis.expire(f"ratelimit:{key}", self._window)
        except RedisError:
            # Fail open: availability of login over strict limiting; logged for alerting.
            logger.warning("rate limiter unavailable, allowing request")
            return True
        return int(count) <= self._limit


def get_login_rate_limiter() -> RateLimiter:
    return RedisRateLimiter(get_redis(), get_settings().login_rate_limit_per_minute)
