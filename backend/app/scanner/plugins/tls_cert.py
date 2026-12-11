"""Certificate validity, legacy TLS protocols and HTTP -> HTTPS redirect."""

import asyncio
import ssl
from datetime import UTC, datetime
from typing import Any

import httpx
from cryptography import x509

from app.scanner.base import FindingDraft, PluginResult, ScanContext, ScanPlugin, register

# OpenSSL X509 verify codes
_EXPIRED = 10
_SELF_SIGNED = {18, 19}
_HOSTNAME_MISMATCH = 62


def evaluate_expiry(
    not_after: datetime, host: str, now: datetime | None = None
) -> list[FindingDraft]:
    now = now or datetime.now(UTC)
    days_left = (not_after - now).days
    evidence = {"not_after": not_after.isoformat(), "days_left": days_left}
    if not_after <= now:
        return [FindingDraft("TLS.CERT.EXPIRED", host, evidence)]
    if days_left <= 14:
        return [FindingDraft("TLS.CERT.EXPIRES_14D", host, evidence)]
    if days_left <= 30:
        return [FindingDraft("TLS.CERT.EXPIRES_30D", host, evidence)]
    return []


def classify_verify_error(err: ssl.SSLCertVerificationError, host: str) -> FindingDraft | None:
    evidence = {"verify_code": err.verify_code, "message": err.verify_message}
    if err.verify_code == _EXPIRED:
        return None  # already reported by evaluate_expiry
    if err.verify_code == _HOSTNAME_MISMATCH:
        return FindingDraft("TLS.CERT.HOSTNAME_MISMATCH", host, evidence)
    return FindingDraft(
        "TLS.CERT.UNTRUSTED", host, {**evidence, "self_signed": err.verify_code in _SELF_SIGNED}
    )


def evaluate_protocols(
    legacy: dict[str, bool], negotiated: str | None, host: str
) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    if legacy.get("TLSv1"):
        findings.append(FindingDraft("TLS.PROTOCOL.TLS10", host, {"protocol": "TLSv1.0"}))
    if legacy.get("TLSv1.1"):
        findings.append(FindingDraft("TLS.PROTOCOL.TLS11", host, {"protocol": "TLSv1.1"}))
    if negotiated and negotiated not in {"TLSv1.2", "TLSv1.3"}:
        findings.append(FindingDraft("TLS.PROTOCOL.NO_TLS12", host, {"negotiated": negotiated}))
    return findings


async def _handshake(
    ip: str, host: str, ctx: ssl.SSLContext, timeout: float
) -> tuple[bytes | None, str | None]:
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(ip, 443, ssl=ctx, server_hostname=host), timeout=timeout
    )
    try:
        ssl_obj = writer.get_extra_info("ssl_object")
        der = ssl_obj.getpeercert(binary_form=True) if ssl_obj else None
        version = ssl_obj.version() if ssl_obj else None
        return der, version
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=2)
        except (TimeoutError, OSError, ssl.SSLError):
            pass


def _unverified_context(version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if version is not None:
        ctx.minimum_version = version
        ctx.maximum_version = version
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
    return ctx


async def _probe_legacy(ip: str, host: str, timeout: float) -> dict[str, bool]:
    result: dict[str, bool] = {}
    for label, version in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            _, negotiated = await _handshake(ip, host, _unverified_context(version), timeout)
            result[label] = negotiated == label
        except (OSError, ssl.SSLError, TimeoutError, ValueError):
            result[label] = False
    return result


async def check_http_redirect(client: httpx.AsyncClient, host: str) -> FindingDraft | None:
    url = f"http://{host}/"
    chain: list[str] = []
    for _ in range(5):
        try:
            resp = await client.get(url, follow_redirects=False)
        except httpx.HTTPError:
            return None  # port 80 closed/unreachable: nothing served in clear text
        chain.append(f"{resp.status_code} {url}")
        location = resp.headers.get("location")
        if resp.is_redirect and location:
            url = str(resp.url.join(location))
            if url.startswith("https://"):
                return None
            continue
        break
    return FindingDraft("TLS.HTTP.NO_REDIRECT", host, {"chain": chain})


@register
class TlsCertificatePlugin(ScanPlugin):
    name = "tls_cert"

    async def run(self, ctx: ScanContext) -> PluginResult:
        host = ctx.hostname
        ip = ctx.target_ips[0]
        timeout = ctx.options.http_timeout_s
        findings: list[FindingDraft] = []

        try:
            der, negotiated = await _handshake(ip, host, _unverified_context(), timeout)
        except (OSError, ssl.SSLError, TimeoutError) as exc:
            findings.append(
                FindingDraft("TLS.HTTPS.UNAVAILABLE", host, {"error": type(exc).__name__})
            )
            redirect = await check_http_redirect(ctx.http, host)
            return PluginResult(findings=findings + ([redirect] if redirect else []))

        evidence: dict[str, Any] = {"negotiated": negotiated}
        if der:
            cert = x509.load_der_x509_certificate(der)
            findings.extend(evaluate_expiry(cert.not_valid_after_utc, host))
            evidence["issuer"] = cert.issuer.rfc4514_string()

        try:
            await _handshake(ip, host, ssl.create_default_context(), timeout)
        except ssl.SSLCertVerificationError as err:
            verify_finding = classify_verify_error(err, host)
            if verify_finding:
                verify_finding.evidence.update(evidence)
                findings.append(verify_finding)
        except (OSError, ssl.SSLError, TimeoutError):
            pass  # handshake failure unrelated to the certificate: covered by protocol checks

        legacy = await _probe_legacy(ip, host, timeout)
        findings.extend(evaluate_protocols(legacy, negotiated, host))

        redirect = await check_http_redirect(ctx.http, host)
        if redirect:
            findings.append(redirect)
        return PluginResult(findings=findings)
