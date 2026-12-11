from datetime import UTC, datetime, timedelta

import httpx
import respx

from app.scanner.base import ScanContext, ScanOptions
from app.scanner.plugins.exposure import (
    ExposurePlugin,
    evaluate_open_ports,
    parse_crtsh,
    sensitive_subdomains,
)
from app.scanner.plugins.http_headers import HttpHeadersPlugin, evaluate_headers
from app.scanner.plugins.tls_cert import check_http_redirect, evaluate_expiry, evaluate_protocols
from tests.fakes import FakeDns

H = "azienda.it"
SECURE_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Server": "nginx",
}


def ids(findings: list) -> set[str]:  # type: ignore[type-arg]
    return {f.check_id for f in findings}


def ctx(client: httpx.AsyncClient, verified: bool = True) -> ScanContext:
    return ScanContext(hostname=H, target_ips=["127.0.0.1"], domain_verified=verified,
                       dns=FakeDns(), http=client, options=ScanOptions(port_timeout_s=0.2))  # fmt: skip


# ---- HTTP headers
def test_secure_headers_produce_no_findings() -> None:
    assert evaluate_headers(SECURE_HEADERS, H) == []


def test_missing_headers() -> None:
    found = ids(evaluate_headers({"Server": "Apache/2.4.41 (Ubuntu)"}, H))
    assert found == {"HTTP.HSTS.MISSING", "HTTP.CSP.MISSING", "HTTP.XFO.MISSING",
                     "HTTP.XCTO.MISSING", "HTTP.REFERRER.MISSING",
                     "HTTP.SERVER.VERSION_DISCLOSED"}  # fmt: skip


def test_short_hsts_and_xfo_via_header() -> None:
    headers = {**SECURE_HEADERS, "Strict-Transport-Security": "max-age=300",
               "Content-Security-Policy": "default-src 'self'", "X-Frame-Options": "DENY"}  # fmt: skip
    assert ids(evaluate_headers(headers, H)) == {"HTTP.HSTS.SHORT_MAX_AGE"}


@respx.mock
async def test_http_headers_plugin_follows_redirects() -> None:
    respx.get(f"https://{H}/").mock(
        return_value=httpx.Response(301, headers={"Location": f"https://www.{H}/"})
    )
    respx.get(f"https://www.{H}/").mock(return_value=httpx.Response(200, headers=SECURE_HEADERS))
    async with httpx.AsyncClient() as client:
        result = await HttpHeadersPlugin().run(ctx(client))
    assert result.findings == []


@respx.mock
async def test_http_headers_plugin_unreachable() -> None:
    respx.get(f"https://{H}/").mock(side_effect=httpx.ConnectError("refused"))
    async with httpx.AsyncClient() as client:
        result = await HttpHeadersPlugin().run(ctx(client))
    assert ids(result.findings) == {"HTTP.UNREACHABLE"}


# ---- TLS
def test_expiry_thresholds() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    assert ids(evaluate_expiry(now - timedelta(days=1), H, now)) == {"TLS.CERT.EXPIRED"}
    assert ids(evaluate_expiry(now + timedelta(days=10), H, now)) == {"TLS.CERT.EXPIRES_14D"}
    assert ids(evaluate_expiry(now + timedelta(days=25), H, now)) == {"TLS.CERT.EXPIRES_30D"}
    assert evaluate_expiry(now + timedelta(days=90), H, now) == []


def test_protocol_evaluation() -> None:
    assert ids(evaluate_protocols({"TLSv1": True, "TLSv1.1": True}, "TLSv1.3", H)) == {
        "TLS.PROTOCOL.TLS10",
        "TLS.PROTOCOL.TLS11",
    }
    assert evaluate_protocols({"TLSv1": False, "TLSv1.1": False}, "TLSv1.2", H) == []
    assert ids(evaluate_protocols({}, "TLSv1", H)) == {"TLS.PROTOCOL.NO_TLS12"}


@respx.mock
async def test_http_redirect_to_https_ok() -> None:
    respx.get(f"http://{H}/").mock(
        return_value=httpx.Response(301, headers={"Location": f"https://{H}/"})
    )
    async with httpx.AsyncClient() as client:
        assert await check_http_redirect(client, H) is None


@respx.mock
async def test_http_without_redirect() -> None:
    respx.get(f"http://{H}/").mock(return_value=httpx.Response(200))
    async with httpx.AsyncClient() as client:
        finding = await check_http_redirect(client, H)
    assert finding is not None and finding.check_id == "TLS.HTTP.NO_REDIRECT"


# ---- Exposure
def test_parse_crtsh() -> None:
    payload = [
        {"name_value": "*.azienda.it\nwww.azienda.it"},
        {"name_value": "vpn.azienda.it"},
        {"name_value": "azienda.it"},
        {"name_value": "evil-azienda.it"},
        {"name_value": "WWW.AZIENDA.IT."},
    ]
    assert parse_crtsh(payload, H) == ["vpn.azienda.it", "www.azienda.it"]
    assert parse_crtsh({"error": "x"}, H) == []


def test_sensitive_subdomains() -> None:
    subs = ["www.azienda.it", "dev-portal.azienda.it", "vpn.azienda.it", "devices.azienda.it"]
    assert sensitive_subdomains(subs, H) == ["dev-portal.azienda.it", "vpn.azienda.it"]


def test_evaluate_open_ports() -> None:
    found = evaluate_open_ports([3389, 443, 23], "1.2.3.4", H)
    assert [f.check_id for f in found] == ["EXPOSURE.PORT.TELNET", "EXPOSURE.PORT.RDP"]


@respx.mock
async def test_exposure_ct_fallback_and_unverified_skip() -> None:
    respx.get("https://crt.sh/").mock(side_effect=httpx.ReadTimeout("slow"))
    async with httpx.AsyncClient() as client:
        result = await ExposurePlugin().run(ctx(client, verified=False))
    assert ids(result.findings) == {"EXPOSURE.CT.UNAVAILABLE", "EXPOSURE.PORTS.SKIPPED_UNVERIFIED"}


@respx.mock
async def test_exposure_detects_open_port_on_localhost() -> None:
    import asyncio

    server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    respx.get("https://crt.sh/").mock(
        return_value=httpx.Response(200, json=[{"name_value": "staging.azienda.it"}])
    )
    from app.scanner.plugins import exposure

    original = dict(exposure.CRITICAL_PORTS)
    exposure.CRITICAL_PORTS.clear()
    exposure.CRITICAL_PORTS[port] = "EXPOSURE.PORT.RDP"
    try:
        async with httpx.AsyncClient() as client:
            result = await ExposurePlugin().run(ctx(client))
    finally:
        exposure.CRITICAL_PORTS.clear()
        exposure.CRITICAL_PORTS.update(original)
        server.close()
    assert ids(result.findings) == {
        "EXPOSURE.SUBDOMAINS.DISCOVERED",
        "EXPOSURE.SUBDOMAINS.SENSITIVE",
        "EXPOSURE.PORT.RDP",
    }
    assert {a.value for a in result.assets} == {"staging.azienda.it", f"127.0.0.1:{port}"}
