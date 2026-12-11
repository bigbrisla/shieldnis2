"""Shared fixtures. API tests use a dedicated `<db>_test` PostgreSQL database."""

import asyncio
import os
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field

# Must run before any `app` import: settings and engine read the environment.
_base_url = os.environ.get(
    "DATABASE_URL", "postgresql+asyncpg://postgres:postgres@localhost/shieldnis2"
)
TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL") or _base_url.rsplit("/", 1)[0] + "/" + (
    _base_url.rsplit("/", 1)[1] + "_test"
)
os.environ["DATABASE_URL"] = TEST_DATABASE_URL
os.environ["ENV"] = "test"
os.environ.setdefault("JWT_SECRET", "test-secret-" + "x" * 32)

import asyncpg  # noqa: E402
import httpx  # noqa: E402
import pytest  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.ext.asyncio import create_async_engine  # noqa: E402
from sqlalchemy.pool import NullPool  # noqa: E402

from app.core.security import hash_password  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Domain, Organization, Partner, User  # noqa: E402
from app.models.enums import Role  # noqa: E402
from app.services.queue import get_queue  # noqa: E402
from app.services.rate_limit import get_login_rate_limiter  # noqa: E402

PASSWORD = "Sup3r-Secret-Pass!"
_PASSWORD_HASH = hash_password(PASSWORD)


def _db_available() -> bool:
    async def probe() -> bool:
        dsn = TEST_DATABASE_URL.replace("+asyncpg", "")
        admin_dsn = dsn.rsplit("/", 1)[0] + "/postgres"
        db_name = dsn.rsplit("/", 1)[1]
        try:
            conn = await asyncpg.connect(admin_dsn, timeout=3)
        except (OSError, asyncpg.PostgresError):
            return False
        try:
            exists = await conn.fetchval("SELECT 1 FROM pg_database WHERE datname=$1", db_name)
            if not exists:
                await conn.execute(f'CREATE DATABASE "{db_name}"')
        finally:
            await conn.close()
        return True

    return asyncio.run(probe())


@pytest.fixture(scope="session")
def database() -> str:
    if not _db_available():
        pytest.skip("PostgreSQL non disponibile: eseguire i test API via docker compose")

    async def create_schema() -> None:
        engine = create_async_engine(TEST_DATABASE_URL, poolclass=NullPool)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)
            await conn.run_sync(Base.metadata.create_all)
        await engine.dispose()

    asyncio.run(create_schema())
    return TEST_DATABASE_URL


@pytest.fixture
async def clean_db(database: str) -> None:
    tables = ", ".join(t.name for t in Base.metadata.sorted_tables)
    async with SessionLocal() as db:
        await db.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
        await db.commit()


@dataclass
class FakeQueue:
    jobs: list[uuid.UUID] = field(default_factory=list)

    async def enqueue_scan(self, scan_id: uuid.UUID) -> None:
        self.jobs.append(scan_id)


class AllowAll:
    async def allow(self, key: str) -> bool:
        return True


@pytest.fixture
def fake_queue() -> FakeQueue:
    return FakeQueue()


@pytest.fixture
async def client(clean_db: None, fake_queue: FakeQueue) -> AsyncIterator[httpx.AsyncClient]:
    app.dependency_overrides[get_queue] = lambda: fake_queue
    app.dependency_overrides[get_login_rate_limiter] = lambda: AllowAll()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()


@dataclass
class Tenant:
    partner: Partner
    org: Organization
    domain: Domain
    admin: User
    analyst: User
    readonly: User


async def make_tenant(slug: str) -> Tenant:
    async with SessionLocal() as db:
        partner = Partner(name=f"MSP {slug}", slug=slug)
        db.add(partner)
        await db.flush()
        org = Organization(partner_id=partner.id, name=f"PMI {slug}", nis2_entity_type="important")
        db.add(org)
        await db.flush()
        domain = Domain(
            organization_id=org.id, hostname=f"{slug}.example.com", verification_token="tok"
        )
        users = [
            User(partner_id=partner.id, email=f"{r}@{slug}.it", password_hash=_PASSWORD_HASH,
                 full_name=r, role=r, organization_id=org.id if r == Role.CLIENT_READONLY else None)
            for r in (Role.MSP_ADMIN, Role.ANALYST, Role.CLIENT_READONLY)
        ]  # fmt: skip
        db.add(domain)
        db.add_all(users)
        await db.commit()
        return Tenant(partner, org, domain, *users)


async def login(client: httpx.AsyncClient, email: str) -> dict[str, str]:
    resp = await client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}
