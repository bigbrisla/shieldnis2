"""Scan lifecycle: creation, execution (worker side) and persistence of results."""

import logging
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload

from app.core.config import get_settings
from app.models import Asset, Domain, Finding, Organization, Scan, User
from app.models.enums import ScanStatus
from app.scanner.base import (
    USER_AGENT,
    FindingDraft,
    PluginResult,
    ScanContext,
    ScanOptions,
    ScanPlugin,
    get_plugins,
    run_plugins,
)
from app.scanner.dns_client import DnsClient, SystemDnsClient
from app.scanner.netguard import TargetError, resolve_public_ips
from app.services.nis2_catalog import materialize
from app.services.scoring import compute_score, severity_counts

logger = logging.getLogger(__name__)


class ScanAlreadyRunningError(Exception):
    pass


async def create_scan(db: AsyncSession, org: Organization, domain: Domain, user: User) -> Scan:
    settings = get_settings()
    stale_before = datetime.now(UTC) - timedelta(minutes=settings.scan_stale_after_minutes)
    active = await db.scalar(
        select(Scan.id).where(
            Scan.domain_id == domain.id,
            Scan.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]),
            Scan.created_at > stale_before,
        )
    )
    if active is not None:
        raise ScanAlreadyRunningError(str(active))
    scan = Scan(
        organization_id=org.id,
        domain_id=domain.id,
        domain=domain,
        triggered_by=user.id,
        status=ScanStatus.QUEUED,
        progress=0,
        severity_counts={},
    )
    db.add(scan)
    await db.flush()
    return scan


def scan_options() -> ScanOptions:
    s = get_settings()
    return ScanOptions(
        port_timeout_s=s.scan_port_timeout_s,
        http_timeout_s=s.scan_http_timeout_s,
        plugin_timeout_s=s.scan_plugin_timeout_s,
        require_domain_verification=s.scan_require_domain_verification,
    )


def build_findings(scan: Scan, drafts: Sequence[FindingDraft]) -> list[Finding]:
    """Materialize findings for the scan and set its score and severity counts."""
    materialized = [materialize(d) for d in drafts]
    findings = [
        Finding(
            scan_id=scan.id,
            plugin=m.plugin,
            check_id=m.check_id,
            title=m.title,
            severity=m.severity.value,
            nis2_article=m.nis2_article,
            nis2_article_title=m.nis2_article_title,
            business_impact=m.business_impact,
            remediation_steps=m.remediation_steps,
            evidence=m.evidence,
            asset=m.asset[:300],
        )
        for m in materialized
    ]
    severities = [m.severity for m in materialized]
    scan.score = compute_score(severities)
    scan.severity_counts = severity_counts(severities)
    return findings


async def upsert_assets(db: AsyncSession, scan: Scan, result: PluginResult) -> None:
    if not result.assets:
        return
    now = datetime.now(UTC)
    rows = [
        {
            "organization_id": scan.organization_id,
            "domain_id": scan.domain_id,
            "kind": a.kind.value,
            "value": a.value[:300],
            "first_seen": now,
            "last_seen": now,
        }
        for a in {(a.kind, a.value): a for a in result.assets}.values()
    ]
    stmt = pg_insert(Asset).values(rows)
    stmt = stmt.on_conflict_do_update(
        constraint="uq_assets_domain_kind_value", set_={"last_seen": stmt.excluded.last_seen}
    )
    await db.execute(stmt)


async def execute_scan(
    scan_id: uuid.UUID,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    plugins: Sequence[ScanPlugin] | None = None,
    dns: DnsClient | None = None,
    http: httpx.AsyncClient | None = None,
) -> None:
    """Run a queued scan end-to-end. Never raises: failures are stored on the scan."""
    async with session_factory() as db:
        scan = await db.scalar(
            select(Scan).where(Scan.id == scan_id).options(selectinload(Scan.domain))
        )
        if scan is None or scan.status != ScanStatus.QUEUED:
            logger.warning("scan %s not found or not queued, skipping", scan_id)
            return
        scan.status = ScanStatus.RUNNING
        scan.started_at = datetime.now(UTC)
        scan.progress = 5
        await db.commit()

        options = scan_options()
        dns_client = dns or SystemDnsClient.from_settings()
        own_http = http is None
        client = http or httpx.AsyncClient(
            timeout=options.http_timeout_s,
            headers={"User-Agent": USER_AGENT},
            verify=False,  # noqa: S501 - the TLS plugin evaluates certificates itself
        )
        try:
            ips = await resolve_public_ips(scan.domain.hostname, dns_client)
            ctx = ScanContext(
                hostname=scan.domain.hostname,
                target_ips=ips,
                domain_verified=scan.domain.verified,
                dns=dns_client,
                http=client,
                options=options,
            )

            running: Scan = scan

            async def on_progress(done: int, total: int) -> None:
                running.progress = 5 + int(90 * done / total)
                await db.commit()

            result = await run_plugins(ctx, plugins or get_plugins(), on_progress)
            db.add_all(build_findings(scan, result.findings))
            await upsert_assets(db, scan, result)
            scan.status = ScanStatus.COMPLETED
        except TargetError as exc:
            scan.status = ScanStatus.FAILED
            scan.error = str(exc)
        except Exception:
            logger.exception("scan %s failed", scan_id)
            await db.rollback()
            scan = await db.get_one(Scan, scan_id)
            scan.status = ScanStatus.FAILED
            scan.error = "Errore interno durante la scansione"
        finally:
            if own_http:
                await client.aclose()
        scan.progress = 100
        scan.finished_at = datetime.now(UTC)
        await db.commit()
        logger.info("scan %s finished with status %s", scan_id, scan.status)
