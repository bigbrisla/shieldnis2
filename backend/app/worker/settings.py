"""ARQ worker: `arq app.worker.settings.WorkerSettings`."""

import logging
import uuid
from typing import Any, ClassVar

from app.db.session import SessionLocal
from app.services.queue import redis_settings
from app.services.scan_service import execute_scan

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


async def run_scan(ctx: dict[str, Any], scan_id: str) -> None:
    await execute_scan(uuid.UUID(scan_id), SessionLocal)


class WorkerSettings:
    functions: ClassVar[list[Any]] = [run_scan]
    redis_settings = redis_settings()
    max_jobs = 4
    job_timeout = 600
    max_tries = 1
