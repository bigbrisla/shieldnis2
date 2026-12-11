"""Plugin contract, registry and runner for the scan engine.

A plugin emits `FindingDraft`s identified by a `check_id`; the NIS2 catalog
(`app.services.nis2_catalog`) turns them into user-facing findings. New engines
(e.g. nuclei, subfinder wrappers) are added by registering a new plugin class.
"""

import asyncio
import logging
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar

import httpx

from app.models.enums import AssetKind
from app.scanner.dns_client import DnsClient

logger = logging.getLogger(__name__)

USER_AGENT = "ShieldNIS2-Scanner/0.1 (+non-intrusive NIS2 readiness check)"


@dataclass
class FindingDraft:
    check_id: str
    asset: str
    evidence: dict[str, Any] = field(default_factory=dict)
    plugin: str = ""


@dataclass
class DiscoveredAsset:
    kind: AssetKind
    value: str


@dataclass
class PluginResult:
    findings: list[FindingDraft] = field(default_factory=list)
    assets: list[DiscoveredAsset] = field(default_factory=list)


@dataclass
class ScanOptions:
    port_timeout_s: float = 3.0
    http_timeout_s: float = 10.0
    plugin_timeout_s: float = 90.0
    require_domain_verification: bool = True


@dataclass
class ScanContext:
    hostname: str
    target_ips: list[str]
    domain_verified: bool
    dns: DnsClient
    http: httpx.AsyncClient
    options: ScanOptions = field(default_factory=ScanOptions)


class ScanPlugin(ABC):
    name: ClassVar[str]
    timeout_s: ClassVar[float | None] = None  # None -> ScanOptions.plugin_timeout_s

    @abstractmethod
    async def run(self, ctx: ScanContext) -> PluginResult: ...


_REGISTRY: dict[str, type[ScanPlugin]] = {}


def register[P: type[ScanPlugin]](cls: P) -> P:
    _REGISTRY[cls.name] = cls
    return cls


def get_plugins() -> list[ScanPlugin]:
    import app.scanner.plugins  # noqa: F401  (populates the registry)

    return [cls() for cls in _REGISTRY.values()]


ProgressCallback = Callable[[int, int], Awaitable[None]]


async def _run_one(plugin: ScanPlugin, ctx: ScanContext) -> tuple[ScanPlugin, PluginResult]:
    timeout = plugin.timeout_s or ctx.options.plugin_timeout_s
    try:
        result = await asyncio.wait_for(plugin.run(ctx), timeout=timeout)
    except TimeoutError:
        logger.warning("plugin %s timed out after %ss", plugin.name, timeout)
        result = _incomplete(ctx, plugin, f"timeout dopo {timeout:.0f}s")
    except Exception as exc:
        logger.exception("plugin %s failed", plugin.name)
        result = _incomplete(ctx, plugin, type(exc).__name__)
    for finding in result.findings:
        finding.plugin = finding.plugin or plugin.name
    return plugin, result


def _incomplete(ctx: ScanContext, plugin: ScanPlugin, reason: str) -> PluginResult:
    return PluginResult(
        findings=[
            FindingDraft(
                check_id="SCAN.PLUGIN.INCOMPLETE",
                asset=ctx.hostname,
                evidence={"plugin": plugin.name, "reason": reason},
            )
        ]
    )


async def run_plugins(
    ctx: ScanContext,
    plugins: Sequence[ScanPlugin],
    on_progress: ProgressCallback | None = None,
) -> PluginResult:
    """Run all plugins concurrently; a failing plugin never aborts the scan."""
    combined = PluginResult()
    tasks = [asyncio.create_task(_run_one(p, ctx)) for p in plugins]
    for done, next_result in enumerate(asyncio.as_completed(tasks), start=1):
        _, result = await next_result
        combined.findings.extend(result.findings)
        combined.assets.extend(result.assets)
        if on_progress is not None:
            await on_progress(done, len(tasks))
    return combined
