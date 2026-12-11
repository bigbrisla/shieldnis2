"""Idempotent demo data: `python -m app.seed`.

Runs only with ENV=development and DEMO_ADMIN_PASSWORD set. Demo scans are built
from synthetic findings (no network access) and are flagged with evidence.demo=true.
Demo domains are IANA example domains and stay *unverified*: a live scan from the UI
runs only the passive checks on them, never the port check.
"""

import asyncio
import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.core.config import get_settings
from app.core.security import hash_password
from app.db.session import SessionLocal
from app.models import Domain, Organization, Partner, Scan, User
from app.models.enums import EntityType, Role, ScanStatus
from app.scanner.base import FindingDraft
from app.services.domain_service import new_verification_token
from app.services.scan_service import build_findings

logger = logging.getLogger("seed")

PARTNER_SLUG = "demo-msp"
ADMIN_EMAIL = "admin@demo-msp.it"


def _drafts(host: str, check_ids: list[str], plugin_of: dict[str, str]) -> list[FindingDraft]:
    return [
        FindingDraft(
            check_id=cid,
            asset=f"{host}:3389" if cid == "EXPOSURE.PORT.RDP" else
                  f"{host}:21" if cid == "EXPOSURE.PORT.FTP" else host,
            evidence={"demo": True},
            plugin=plugin_of[cid.split(".")[0]],
        )
        for cid in check_ids
    ]  # fmt: skip


PLUGIN_OF = {"EMAIL": "email_security", "TLS": "tls_cert", "HTTP": "http_headers",
             "EXPOSURE": "exposure"}  # fmt: skip

# Oldest -> newest: the posture improves over time to make the history chart meaningful.
DEMO_SCANS: list[tuple[int, list[str]]] = [
    (75, [
        "EMAIL.SPF.MISSING", "EMAIL.DMARC.MISSING", "EMAIL.DKIM.NOT_FOUND",
        "TLS.PROTOCOL.TLS10", "TLS.PROTOCOL.TLS11", "TLS.CERT.EXPIRES_30D", "TLS.HTTP.NO_REDIRECT",
        "HTTP.HSTS.MISSING", "HTTP.CSP.MISSING", "HTTP.XFO.MISSING", "HTTP.XCTO.MISSING",
        "HTTP.REFERRER.MISSING", "EXPOSURE.PORT.RDP", "EXPOSURE.PORT.FTP",
    ]),
    (40, [
        "EMAIL.DMARC.POLICY_NONE", "EMAIL.DKIM.NOT_FOUND", "TLS.PROTOCOL.TLS11",
        "HTTP.HSTS.MISSING", "HTTP.CSP.MISSING", "HTTP.XFO.MISSING", "HTTP.REFERRER.MISSING",
        "EXPOSURE.PORT.RDP", "EXPOSURE.PORT.FTP", "EXPOSURE.SUBDOMAINS.DISCOVERED",
    ]),
    (3, [
        "EMAIL.DMARC.POLICY_NONE", "EMAIL.SPF.SOFTFAIL", "EMAIL.DKIM.NOT_FOUND",
        "TLS.PROTOCOL.TLS11", "HTTP.CSP.MISSING", "HTTP.REFERRER.MISSING",
        "HTTP.SERVER.VERSION_DISCLOSED", "EXPOSURE.PORT.FTP",
        "EXPOSURE.SUBDOMAINS.DISCOVERED", "EXPOSURE.SUBDOMAINS.SENSITIVE",
    ]),
]  # fmt: skip


async def seed() -> None:
    settings = get_settings()
    if not settings.is_dev:
        logger.info("seed skipped: ENV=%s", settings.env)
        return
    if not settings.demo_admin_password:
        logger.warning("seed skipped: DEMO_ADMIN_PASSWORD not set")
        return

    async with SessionLocal() as db:
        if await db.scalar(select(Partner).where(Partner.slug == PARTNER_SLUG)):
            logger.info("seed: demo data already present")
            return

        pwd = hash_password(settings.demo_admin_password)
        partner = Partner(name="Demo MSP S.r.l.", slug=PARTNER_SLUG)
        db.add(partner)
        await db.flush()

        rossi = Organization(
            partner_id=partner.id, name="Officine Rossi S.r.l.", vat_number="IT01234567890",
            sector="Manifattura", nis2_entity_type=EntityType.IMPORTANT,
        )  # fmt: skip
        bianchi = Organization(
            partner_id=partner.id, name="Studio Bianchi Commercialisti", vat_number="IT09876543210",
            sector="Servizi professionali", nis2_entity_type=EntityType.IMPORTANT,
        )  # fmt: skip
        db.add_all([rossi, bianchi])
        await db.flush()

        rossi_domain = Domain(
            organization_id=rossi.id, hostname="example.com",
            verification_token=new_verification_token(),
        )  # fmt: skip
        bianchi_domain = Domain(
            organization_id=bianchi.id, hostname="example.org",
            verification_token=new_verification_token(),
        )  # fmt: skip
        db.add_all([rossi_domain, bianchi_domain])

        db.add_all(
            [
                User(partner_id=partner.id, email=ADMIN_EMAIL, password_hash=pwd,
                     full_name="Admin Demo MSP", role=Role.MSP_ADMIN),
                User(partner_id=partner.id, email="analista@demo-msp.it", password_hash=pwd,
                     full_name="Analista Demo", role=Role.ANALYST),
                User(partner_id=partner.id, organization_id=rossi.id,
                     email="titolare@officine-rossi.it", password_hash=pwd,
                     full_name="Mario Rossi", role=Role.CLIENT_READONLY),
            ]
        )  # fmt: skip
        await db.flush()

        now = datetime.now(UTC)
        for days_ago, check_ids in DEMO_SCANS:
            finished = now - timedelta(days=days_ago)
            scan = Scan(
                organization_id=rossi.id, domain_id=rossi_domain.id, domain=rossi_domain,
                status=ScanStatus.COMPLETED, progress=100, severity_counts={},
                created_at=finished - timedelta(minutes=2),
                started_at=finished - timedelta(minutes=2), finished_at=finished,
            )  # fmt: skip
            db.add(scan)
            await db.flush()
            db.add_all(build_findings(scan, _drafts(rossi_domain.hostname, check_ids, PLUGIN_OF)))

        await db.commit()
        logger.info("seed: demo data created (login %s)", ADMIN_EMAIL)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(seed())
