"""SPF, DMARC and DKIM audit (DNS only, fully passive)."""

import asyncio
import re
from dataclasses import dataclass

from app.scanner.base import FindingDraft, PluginResult, ScanContext, ScanPlugin, register
from app.scanner.dns_client import DnsClient, DnsError

DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim",
    "s1", "s2", "smtp", "mx", "email", "zoho", "mandrill", "everlytickey1",
)  # fmt: skip

_SPF_LOOKUP_RE = re.compile(r"^[+\-~?]?(include:|a\b|a:|a/|mx\b|mx:|mx/|ptr|exists:|redirect=)")


def analyze_spf(records: list[str], host: str) -> list[FindingDraft]:
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf:
        return [FindingDraft("EMAIL.SPF.MISSING", host)]
    if len(spf) > 1:
        return [FindingDraft("EMAIL.SPF.MULTIPLE", host, {"records": spf})]
    record = spf[0]
    terms = record.lower().split()[1:]
    findings: list[FindingDraft] = []
    evidence = {"record": record}
    all_terms = [t for t in terms if t.lstrip("+-~?") == "all"]
    has_redirect = any(t.startswith("redirect=") for t in terms)
    if not all_terms:
        if not has_redirect:
            findings.append(FindingDraft("EMAIL.SPF.NO_ALL", host, evidence))
    else:
        qualifier = all_terms[-1][0] if all_terms[-1][0] in "+-~?" else "+"
        if qualifier == "+":
            findings.append(FindingDraft("EMAIL.SPF.PASS_ALL", host, evidence))
        elif qualifier == "?":
            findings.append(FindingDraft("EMAIL.SPF.NEUTRAL_ALL", host, evidence))
        elif qualifier == "~":
            findings.append(FindingDraft("EMAIL.SPF.SOFTFAIL", host, evidence))
    lookups = sum(1 for t in terms if _SPF_LOOKUP_RE.match(t))
    if lookups > 10:
        findings.append(
            FindingDraft("EMAIL.SPF.TOO_MANY_LOOKUPS", host, {**evidence, "lookups": lookups})
        )
    return findings


def parse_dmarc(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" in part:
            key, _, value = part.partition("=")
            tags[key.strip().lower()] = value.strip()
    return tags


def analyze_dmarc(records: list[str], host: str) -> list[FindingDraft]:
    asset = f"_dmarc.{host}"
    dmarc = [r for r in records if r.replace(" ", "").lower().startswith("v=dmarc1")]
    if not dmarc:
        return [FindingDraft("EMAIL.DMARC.MISSING", asset)]
    if len(dmarc) > 1:
        return [FindingDraft("EMAIL.DMARC.INVALID", asset, {"records": dmarc})]
    record = dmarc[0]
    tags = parse_dmarc(record)
    evidence = {"record": record}
    policy = tags.get("p", "").lower()
    findings: list[FindingDraft] = []
    if policy not in {"none", "quarantine", "reject"}:
        return [FindingDraft("EMAIL.DMARC.INVALID", asset, evidence)]
    if policy == "none":
        findings.append(FindingDraft("EMAIL.DMARC.POLICY_NONE", asset, evidence))
    elif policy == "quarantine":
        findings.append(FindingDraft("EMAIL.DMARC.POLICY_QUARANTINE", asset, evidence))
    if "rua" not in tags:
        findings.append(FindingDraft("EMAIL.DMARC.NO_RUA", asset, evidence))
    pct = tags.get("pct", "100")
    if policy != "none" and pct.isdigit() and int(pct) < 100:
        findings.append(FindingDraft("EMAIL.DMARC.PARTIAL_PCT", asset, {**evidence, "pct": pct}))
    return findings


@dataclass
class DkimProbe:
    found: list[str]
    dns_errors: int


async def find_dkim_selectors(dns: DnsClient, host: str, concurrency: int = 4) -> DkimProbe:
    """Probe common selectors with bounded concurrency; a single DNS error is not fatal."""
    semaphore = asyncio.Semaphore(concurrency)
    errors = 0

    async def probe(selector: str) -> str | None:
        nonlocal errors
        async with semaphore:
            try:
                records = await dns.txt(f"{selector}._domainkey.{host}")
            except DnsError:
                errors += 1
                return None
        return selector if any("p=" in r.lower() for r in records) else None

    results = await asyncio.gather(*(probe(s) for s in DKIM_SELECTORS))
    return DkimProbe(found=[s for s in results if s], dns_errors=errors)


@register
class EmailSecurityPlugin(ScanPlugin):
    name = "email_security"

    async def run(self, ctx: ScanContext) -> PluginResult:
        host = ctx.hostname
        root_txt, dmarc_txt, mx = await asyncio.gather(
            ctx.dns.txt(host), ctx.dns.txt(f"_dmarc.{host}"), ctx.dns.mx(host)
        )
        findings = analyze_spf(root_txt, host) + analyze_dmarc(dmarc_txt, host)
        if not mx:
            findings.append(FindingDraft("EMAIL.MX.NONE", host))
        else:
            dkim = await find_dkim_selectors(ctx.dns, host)
            if dkim.dns_errors == len(DKIM_SELECTORS):
                raise DnsError(f"DKIM lookup non riuscito per {host}")
            if not dkim.found:
                evidence: dict[str, object] = {"selectors_checked": list(DKIM_SELECTORS), "mx": mx}
                if dkim.dns_errors:
                    evidence["dns_errors"] = dkim.dns_errors
                findings.append(FindingDraft("EMAIL.DKIM.NOT_FOUND", host, evidence))
        return PluginResult(findings=findings)
