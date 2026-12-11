"""Job queue (ARQ on Redis) and shared Redis client."""

import uuid
from typing import Protocol

from arq import create_pool
from arq.connections import ArqRedis, RedisSettings
from redis.asyncio import Redis

from app.core.config import get_settings

_pool: ArqRedis | None = None
_redis: "Redis | None" = None


class JobQueue(Protocol):
    async def enqueue_scan(self, scan_id: uuid.UUID) -> None: ...


class ArqJobQueue:
    def __init__(self, pool: ArqRedis) -> None:
        self._pool = pool

    async def enqueue_scan(self, scan_id: uuid.UUID) -> None:
        await self._pool.enqueue_job("run_scan", str(scan_id), _job_id=f"scan:{scan_id}")


def redis_settings() -> RedisSettings:
    return RedisSettings.from_dsn(get_settings().redis_url)


async def get_queue() -> JobQueue:
    global _pool
    if _pool is None:
        _pool = await create_pool(redis_settings())
    return ArqJobQueue(_pool)


def get_redis() -> "Redis":
    global _redis
    if _redis is None:
        _redis = Redis.from_url(get_settings().redis_url, decode_responses=True)
    return _redis


async def close_connections() -> None:
    global _pool, _redis
    if _pool is not None:
        await _pool.aclose()
        _pool = None
    if _redis is not None:
        await _redis.aclose()
        _redis = None
