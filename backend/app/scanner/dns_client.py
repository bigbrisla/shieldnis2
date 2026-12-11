"""Thin async DNS facade so plugins can be tested with an in-memory fake."""

from typing import Protocol

import dns.asyncresolver
import dns.exception
import dns.rdata
import dns.resolver


class DnsError(Exception):
    """DNS infrastructure failure (timeout, SERVFAIL): NOT the same as 'no record'."""


class DnsClient(Protocol):
    async def txt(self, name: str) -> list[str]: ...
    async def mx(self, name: str) -> list[str]: ...
    async def resolve_ips(self, name: str) -> list[str]: ...


class SystemDnsClient:
    """dnspython resolver with automatic UDP -> TCP fallback.

    Some networks (corporate firewalls, VPNs) drop outbound DNS over UDP while
    allowing TCP/53: after the first UDP timeout the client switches to TCP for
    the remainder of its life (one client per scan).
    """

    def __init__(
        self,
        nameservers: list[str] | None = None,
        timeout_s: float = 2.0,
        udp_lifetime_s: float = 4.0,
        tcp_lifetime_s: float = 8.0,
    ) -> None:
        self._resolver = dns.asyncresolver.Resolver(configure=not nameservers)
        if nameservers:
            self._resolver.nameservers = nameservers
        self._resolver.timeout = timeout_s
        self._udp_lifetime = udp_lifetime_s
        self._tcp_lifetime = tcp_lifetime_s
        self._use_tcp = False

    @classmethod
    def from_settings(cls) -> "SystemDnsClient":
        from app.core.config import get_settings

        return cls(nameservers=get_settings().dns_nameservers or None)

    async def _resolve(self, name: str, rdtype: str, tcp: bool) -> list[dns.rdata.Rdata]:
        lifetime = self._tcp_lifetime if tcp else self._udp_lifetime
        try:
            answer = await self._resolver.resolve(name, rdtype, tcp=tcp, lifetime=lifetime)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        return list(answer)

    async def _query(self, name: str, rdtype: str) -> list[dns.rdata.Rdata]:
        try:
            if not self._use_tcp:
                try:
                    return await self._resolve(name, rdtype, tcp=False)
                except dns.exception.Timeout:
                    self._use_tcp = True
            return await self._resolve(name, rdtype, tcp=True)
        except (dns.exception.Timeout, dns.resolver.NoNameservers) as exc:
            raise DnsError(f"Errore DNS su {name} ({rdtype}): {exc}") from exc

    async def txt(self, name: str) -> list[str]:
        records = await self._query(name, "TXT")
        return [
            b"".join(r.strings).decode("utf-8", errors="replace")  # type: ignore[attr-defined]
            for r in records
        ]

    async def mx(self, name: str) -> list[str]:
        """Mail exchangers; a "null MX" (RFC 7505, exchange ".") yields an empty list."""
        records = await self._query(name, "MX")
        hosts = [str(r.exchange).rstrip(".") for r in records]  # type: ignore[attr-defined]
        return [h for h in hosts if h]

    async def resolve_ips(self, name: str) -> list[str]:
        ips: list[str] = []
        for rdtype in ("A", "AAAA"):
            ips.extend(r.to_text() for r in await self._query(name, rdtype))
        return ips
