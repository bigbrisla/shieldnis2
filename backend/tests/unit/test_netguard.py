import pytest

from app.scanner.netguard import TargetError, is_public_ip, normalize_hostname, resolve_public_ips
from tests.fakes import FakeDns


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("Azienda-Esempio.IT", "azienda-esempio.it"), ("www.example.com.", "www.example.com"),
     ("città.it", "xn--citt-3na.it")],
)  # fmt: skip
def test_normalize_valid(raw: str, expected: str) -> None:
    assert normalize_hostname(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["", "localhost", "https://example.com", "example.com/path", "example.com:8080",
     "10.0.0.1", "::1", "-bad.example.com", "user@example.com", "a" * 64 + ".com", "example.123"],
)  # fmt: skip
def test_normalize_rejects(raw: str) -> None:
    with pytest.raises(TargetError):
        normalize_hostname(raw)


@pytest.mark.parametrize(
    ("ip", "public"),
    [("93.184.216.34", True), ("2606:2800:220:1::", True), ("10.1.2.3", False),
     ("192.168.1.1", False), ("127.0.0.1", False), ("169.254.169.254", False),
     ("100.64.0.1", False), ("0.0.0.0", False), ("224.0.0.1", False), ("fd00::1", False),
     ("::ffff:127.0.0.1", False), ("not-an-ip", False)],
)  # fmt: skip
def test_is_public_ip(ip: str, public: bool) -> None:
    assert is_public_ip(ip) is public


async def test_resolve_blocks_private_targets() -> None:
    dns = FakeDns(ips={"evil.example.com": ["93.184.216.34", "169.254.169.254"]})
    with pytest.raises(TargetError, match="non pubblici"):
        await resolve_public_ips("evil.example.com", dns)


async def test_resolve_requires_records() -> None:
    with pytest.raises(TargetError, match="non risolve"):
        await resolve_public_ips("missing.example.com", FakeDns())


async def test_resolve_ok() -> None:
    dns = FakeDns(ips={"ok.example.com": ["93.184.216.34"]})
    assert await resolve_public_ips("ok.example.com", dns) == ["93.184.216.34"]
