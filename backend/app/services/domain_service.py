"""Domain ownership verification through a DNS TXT record."""

import secrets
from datetime import UTC, datetime

from app.models import Domain
from app.scanner.dns_client import DnsClient


def new_verification_token() -> str:
    return secrets.token_urlsafe(24)


async def verify_domain(domain: Domain, dns: DnsClient) -> bool:
    records = await dns.txt(domain.hostname)
    expected = domain.verification_record
    if any(r.strip() == expected for r in records):
        domain.verified = True
        domain.verified_at = datetime.now(UTC)
        return True
    return False
