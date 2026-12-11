"""HTTP security headers audit on the HTTPS home page."""

import re
from collections.abc import Mapping

import httpx

from app.scanner.base import FindingDraft, PluginResult, ScanContext, ScanPlugin, register

HSTS_MIN_MAX_AGE = 15_552_000  # 180 days
_VERSION_RE = re.compile(r"\d+\.\d+")


def evaluate_headers(headers: Mapping[str, str], asset: str) -> list[FindingDraft]:
    h = {k.lower(): v for k, v in headers.items()}
    findings: list[FindingDraft] = []

    hsts = h.get("strict-transport-security")
    if not hsts:
        findings.append(FindingDraft("HTTP.HSTS.MISSING", asset))
    else:
        match = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.IGNORECASE)
        max_age = int(match.group(1)) if match else 0
        if max_age < HSTS_MIN_MAX_AGE:
            findings.append(
                FindingDraft("HTTP.HSTS.SHORT_MAX_AGE", asset, {"header": hsts, "max_age": max_age})
            )

    csp = h.get("content-security-policy")
    if not csp:
        findings.append(FindingDraft("HTTP.CSP.MISSING", asset))

    if "x-frame-options" not in h and not (csp and "frame-ancestors" in csp.lower()):
        findings.append(FindingDraft("HTTP.XFO.MISSING", asset))

    if h.get("x-content-type-options", "").strip().lower() != "nosniff":
        findings.append(
            FindingDraft("HTTP.XCTO.MISSING", asset, {"value": h.get("x-content-type-options")})
        )

    if "referrer-policy" not in h:
        findings.append(FindingDraft("HTTP.REFERRER.MISSING", asset))

    for header in ("server", "x-powered-by"):
        value = h.get(header)
        if value and _VERSION_RE.search(value):
            findings.append(FindingDraft("HTTP.SERVER.VERSION_DISCLOSED", asset, {header: value}))
            break
    return findings


@register
class HttpHeadersPlugin(ScanPlugin):
    name = "http_headers"

    async def run(self, ctx: ScanContext) -> PluginResult:
        url = f"https://{ctx.hostname}/"
        try:
            resp = await ctx.http.get(url, follow_redirects=True)
        except httpx.HTTPError as exc:
            return PluginResult(
                findings=[FindingDraft("HTTP.UNREACHABLE", url, {"error": type(exc).__name__})]
            )
        findings = evaluate_headers(resp.headers, str(resp.url))
        for f in findings:
            f.evidence.setdefault("status_code", resp.status_code)
        return PluginResult(findings=findings)
