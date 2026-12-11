import pytest

from app.scanner.base import ScanContext
from app.scanner.plugins.email_security import (
    EmailSecurityPlugin,
    analyze_dmarc,
    analyze_spf,
)
from tests.fakes import FakeDns

H = "azienda.it"


def ids(findings: list) -> set[str]:  # type: ignore[type-arg]
    return {f.check_id for f in findings}


@pytest.mark.parametrize(
    ("records", "expected"),
    [
        ([], {"EMAIL.SPF.MISSING"}),
        (["google-site-verification=abc"], {"EMAIL.SPF.MISSING"}),
        (["v=spf1 -all", "v=spf1 ~all"], {"EMAIL.SPF.MULTIPLE"}),
        (["v=spf1 include:_spf.google.com -all"], set()),
        (["v=spf1 include:_spf.google.com ~all"], {"EMAIL.SPF.SOFTFAIL"}),
        (["v=spf1 +all"], {"EMAIL.SPF.PASS_ALL"}),
        (["v=spf1 a mx all"], {"EMAIL.SPF.PASS_ALL"}),
        (["v=spf1 ?all"], {"EMAIL.SPF.NEUTRAL_ALL"}),
        (["v=spf1 include:x.com"], {"EMAIL.SPF.NO_ALL"}),
        (["v=spf1 redirect=_spf.x.com"], set()),
        (
            ["v=spf1 " + " ".join(f"include:s{i}.com" for i in range(11)) + " -all"],
            {"EMAIL.SPF.TOO_MANY_LOOKUPS"},
        ),
    ],
)
def test_analyze_spf(records: list[str], expected: set[str]) -> None:
    assert ids(analyze_spf(records, H)) == expected


@pytest.mark.parametrize(
    ("records", "expected"),
    [
        ([], {"EMAIL.DMARC.MISSING"}),
        (["v=DMARC1; p=none; rua=mailto:d@azienda.it"], {"EMAIL.DMARC.POLICY_NONE"}),
        (["v=DMARC1; p=none"], {"EMAIL.DMARC.POLICY_NONE", "EMAIL.DMARC.NO_RUA"}),
        (["v=DMARC1; p=quarantine; rua=mailto:d@azienda.it"], {"EMAIL.DMARC.POLICY_QUARANTINE"}),
        (["v=DMARC1; p=reject; rua=mailto:d@azienda.it"], set()),
        (["v=DMARC1; p=reject; pct=50; rua=mailto:d@a.it"], {"EMAIL.DMARC.PARTIAL_PCT"}),
        (["v=DMARC1; p=bogus"], {"EMAIL.DMARC.INVALID"}),
        (["v=DMARC1; p=reject", "v=DMARC1; p=none"], {"EMAIL.DMARC.INVALID"}),
    ],
)
def test_analyze_dmarc(records: list[str], expected: set[str]) -> None:
    assert ids(analyze_dmarc(records, H)) == expected


async def _run(dns: FakeDns, http_client) -> set[str]:  # type: ignore[no-untyped-def]
    ctx = ScanContext(hostname=H, target_ips=["93.184.216.34"], domain_verified=True,
                      dns=dns, http=http_client)  # fmt: skip
    return ids((await EmailSecurityPlugin().run(ctx)).findings)


async def test_plugin_well_configured_domain() -> None:
    import httpx

    dns = FakeDns(
        txt_records={
            H: ["v=spf1 include:spf.protection.outlook.com -all"],
            f"_dmarc.{H}": ["v=DMARC1; p=reject; rua=mailto:dmarc@azienda.it"],
            f"selector1._domainkey.{H}": ["v=DKIM1; k=rsa; p=MIIBIjAN"],
        },
        mx_records={H: ["azienda-it.mail.protection.outlook.com"]},
    )
    async with httpx.AsyncClient() as client:
        assert await _run(dns, client) == set()


async def test_plugin_unprotected_domain() -> None:
    import httpx

    dns = FakeDns(mx_records={H: ["mx.azienda.it"]})
    async with httpx.AsyncClient() as client:
        assert await _run(dns, client) == {
            "EMAIL.SPF.MISSING",
            "EMAIL.DMARC.MISSING",
            "EMAIL.DKIM.NOT_FOUND",
        }


async def test_dkim_single_dns_error_is_tolerated() -> None:
    import httpx

    from app.scanner.dns_client import DnsError

    class FlakyDns(FakeDns):
        async def txt(self, name: str) -> list[str]:
            if name.startswith("default._domainkey"):
                raise DnsError("timeout")
            return await super().txt(name)

    dns = FlakyDns(
        txt_records={H: ["v=spf1 -all"], f"_dmarc.{H}": ["v=DMARC1; p=reject; rua=mailto:x@a.it"]},
        mx_records={H: ["mx.azienda.it"]},
    )
    async with httpx.AsyncClient() as client:
        assert await _run(dns, client) == {"EMAIL.DKIM.NOT_FOUND"}
