"""Passive subdomain discovery (Certificate Transparency) and TCP exposure check.

The port check is connect-only (no payload, no banner grabbing) and runs only on
verified domains unless SCAN_REQUIRE_DOMAIN_VERIFICATION is disabled.
"""

import asyncio
import logging

import httpx

from app.models.enums import AssetKind
from app.scanner.base import (
    DiscoveredAsset,
    FindingDraft,
    PluginResult,
    ScanContext,
    ScanPlugin,
    register,
)

logger = logging.getLogger(__name__)

CRITICAL_PORTS: dict[int, str] = {
    21: "EXPOSURE.PORT.FTP",
    22: "EXPOSURE.PORT.SSH",
    23: "EXPOSURE.PORT.TELNET",
    25: "EXPOSURE.PORT.SMTP",
    445: "EXPOSURE.PORT.SMB",
    3389: "EXPOSURE.PORT.RDP",
    5432: "EXPOSURE.PORT.POSTGRES",
    6379: "EXPOSURE.PORT.REDIS",
    27017: "EXPOSURE.PORT.MONGODB",
}
SENSITIVE_KEYWORDS = (
    "dev", "test", "staging", "stage", "uat", "admin", "vpn", "old", "backup",
    "beta", "intranet", "jenkins", "gitlab", "phpmyadmin", "webmail", "remote",
)  # fmt: skip
MAX_SUBDOMAINS = 500
CRT_SH_URL = "https://crt.sh/"


def parse_crtsh(payload: object, host: str) -> list[str]:
    names: set[str] = set()
    if not isinstance(payload, list):
        return []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        for raw in str(entry.get("name_value", "")).splitlines():
            name = raw.strip().lower().removeprefix("*.").rstrip(".")
            if name and name != host and name.endswith(f".{host}") and " " not in name:
                names.add(name)
    return sorted(names)[:MAX_SUBDOMAINS]


def sensitive_subdomains(subdomains: list[str], host: str) -> list[str]:
    hits = []
    for sub in subdomains:
        labels = sub.removesuffix(f".{host}").replace("-", ".").split(".")
        if any(label in SENSITIVE_KEYWORDS for label in labels):
            hits.append(sub)
    return hits


def evaluate_open_ports(open_ports: list[int], ip: str, host: str) -> list[FindingDraft]:
    return [
        FindingDraft(CRITICAL_PORTS[p], f"{host}:{p}", {"ip": ip, "port": p})
        for p in sorted(open_ports)
        if p in CRITICAL_PORTS
    ]


async def is_port_open(ip: str, port: int, timeout: float) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
    except (OSError, TimeoutError):
        return False
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), timeout=1)
    except (OSError, TimeoutError):
        pass
    return True


async def fetch_ct_subdomains(client: httpx.AsyncClient, host: str) -> list[str]:
    resp = await client.get(CRT_SH_URL, params={"q": f"%.{host}", "output": "json"}, timeout=25.0)
    resp.raise_for_status()
    return parse_crtsh(resp.json(), host)


@register
class ExposurePlugin(ScanPlugin):
    name = "exposure"
    timeout_s = 120.0

    async def run(self, ctx: ScanContext) -> PluginResult:
        host = ctx.hostname
        result = PluginResult()

        # 1. Certificate Transparency (graceful fallback)
        try:
            subdomains = await fetch_ct_subdomains(ctx.http, host)
        except (httpx.HTTPError, ValueError) as exc:
            logger.info("crt.sh unavailable for %s: %s", host, exc)
            result.findings.append(
                FindingDraft("EXPOSURE.CT.UNAVAILABLE", host, {"error": type(exc).__name__})
            )
        else:
            result.assets.extend(DiscoveredAsset(AssetKind.SUBDOMAIN, s) for s in subdomains)
            if subdomains:
                result.findings.append(
                    FindingDraft(
                        "EXPOSURE.SUBDOMAINS.DISCOVERED",
                        host,
                        {"count": len(subdomains), "sample": subdomains[:20]},
                    )
                )
            sensitive = sensitive_subdomains(subdomains, host)
            if sensitive:
                result.findings.append(
                    FindingDraft(
                        "EXPOSURE.SUBDOMAINS.SENSITIVE", host, {"subdomains": sensitive[:30]}
                    )
                )

        # 2. TCP connect check on critical ports
        if ctx.options.require_domain_verification and not ctx.domain_verified:
            result.findings.append(FindingDraft("EXPOSURE.PORTS.SKIPPED_UNVERIFIED", host))
            return result

        ip = ctx.target_ips[0]
        semaphore = asyncio.Semaphore(5)

        async def probe(port: int) -> int | None:
            async with semaphore:
                return port if await is_port_open(ip, port, ctx.options.port_timeout_s) else None

        probed = await asyncio.gather(*(probe(p) for p in CRITICAL_PORTS))
        open_ports = [p for p in probed if p is not None]
        result.assets.extend(DiscoveredAsset(AssetKind.OPEN_PORT, f"{ip}:{p}") for p in open_ports)
        result.findings.extend(evaluate_open_ports(open_ports, ip, host))
        return result
