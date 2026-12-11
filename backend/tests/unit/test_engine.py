import asyncio
import re
from datetime import UTC, datetime
from pathlib import Path

import httpx

from app.models.enums import Severity
from app.scanner.base import (
    FindingDraft,
    PluginResult,
    ScanContext,
    ScanOptions,
    ScanPlugin,
    run_plugins,
)
from app.services.nis2_catalog import CATALOG, NIS2_ARTICLES, materialize
from app.services.report_pdf import ReportData, ReportFinding, build_report_pdf
from tests.fakes import FakeDns

PLUGIN_DIR = Path(__file__).resolve().parents[2] / "app" / "scanner"


class OkPlugin(ScanPlugin):
    name = "ok"

    async def run(self, ctx: ScanContext) -> PluginResult:
        return PluginResult(findings=[FindingDraft("HTTP.CSP.MISSING", ctx.hostname)])


class SlowPlugin(ScanPlugin):
    name = "slow"
    timeout_s = 0.05

    async def run(self, ctx: ScanContext) -> PluginResult:
        await asyncio.sleep(5)
        return PluginResult()


class BrokenPlugin(ScanPlugin):
    name = "broken"

    async def run(self, ctx: ScanContext) -> PluginResult:
        raise RuntimeError("boom")


async def test_runner_isolates_plugin_failures() -> None:
    progress: list[tuple[int, int]] = []

    async def on_progress(done: int, total: int) -> None:
        progress.append((done, total))

    async with httpx.AsyncClient() as client:
        ctx = ScanContext("azienda.it", ["93.184.216.34"], True, FakeDns(), client, ScanOptions())
        result = await run_plugins(ctx, [OkPlugin(), SlowPlugin(), BrokenPlugin()], on_progress)

    by_plugin = {f.plugin: f for f in result.findings}
    assert by_plugin["ok"].check_id == "HTTP.CSP.MISSING"
    assert by_plugin["slow"].check_id == "SCAN.PLUGIN.INCOMPLETE"
    assert by_plugin["broken"].evidence["reason"] == "RuntimeError"
    assert progress[-1] == (3, 3)


def test_every_emitted_check_id_is_catalogued() -> None:
    pattern = re.compile(r'"((?:EMAIL|TLS|HTTP|EXPOSURE|SCAN)\.[A-Z0-9_.]+)"')
    emitted = {m for p in PLUGIN_DIR.rglob("*.py") for m in pattern.findall(p.read_text())}
    assert emitted, "no check ids found"
    assert emitted - CATALOG.keys() == set()


def test_catalog_entries_are_complete() -> None:
    for check_id, entry in CATALOG.items():
        assert entry.article in NIS2_ARTICLES, check_id
        assert entry.business_impact and entry.remediation_steps, check_id


def test_materialize_unknown_check_is_info() -> None:
    m = materialize(FindingDraft("UNKNOWN.CHECK", "x"))
    assert m.severity is Severity.INFO


def test_report_pdf_is_generated() -> None:
    findings = [materialize(FindingDraft(c, "azienda.it")) for c in
                ("EXPOSURE.PORT.RDP", "EMAIL.DMARC.MISSING", "HTTP.CSP.MISSING", "EMAIL.MX.NONE")]  # fmt: skip
    data = ReportData(
        organization_name="Officine <Rossi> & C.", partner_name="Demo MSP", hostname="azienda.it",
        scan_date=datetime.now(UTC), score=31,
        severity_counts={"critical": 1, "high": 1, "medium": 1, "low": 0, "info": 1},
        findings=[ReportFinding(f.title, f.severity, f.nis2_article, f.nis2_article_title,
                                f.business_impact, f.remediation_steps, f.asset) for f in findings],
    )  # fmt: skip
    pdf = build_report_pdf(data)
    assert pdf.startswith(b"%PDF") and len(pdf) > 3000
