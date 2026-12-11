"""Target validation and anti-SSRF guard.

The scanner only ever targets public, fully-qualified hostnames that resolve
exclusively to globally routable IP addresses.
"""

import ipaddress
import re
from typing import Protocol

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class TargetError(ValueError):
    """The target is not a valid or allowed scan target."""


class Resolver(Protocol):
    async def resolve_ips(self, name: str) -> list[str]: ...


def normalize_hostname(value: str) -> str:
    """Return a lowercase ASCII (IDNA) hostname or raise TargetError."""
    host = value.strip().lower().rstrip(".")
    if not host or any(ch in host for ch in "/:@ \\?#"):
        raise TargetError("Inserire solo il nome di dominio (es. azienda.it), senza schema o path")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise TargetError("Gli indirizzi IP non sono ammessi: inserire un nome di dominio")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise TargetError("Nome di dominio non valido") from exc
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or not all(_LABEL_RE.match(lbl) for lbl in labels):
        raise TargetError("Nome di dominio non valido")
    if labels[-1].isdigit():
        raise TargetError("Nome di dominio non valido")
    return host


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_unspecified)


async def resolve_public_ips(hostname: str, resolver: Resolver) -> list[str]:
    """Resolve the hostname and ensure every address is publicly routable."""
    ips = await resolver.resolve_ips(hostname)
    if not ips:
        raise TargetError(f"Il dominio {hostname} non risolve su alcun indirizzo IP")
    blocked = [ip for ip in ips if not is_public_ip(ip)]
    if blocked:
        raise TargetError(
            f"Il dominio {hostname} risolve su indirizzi non pubblici ({', '.join(blocked)}): "
            "scansione non consentita"
        )
    return ips
