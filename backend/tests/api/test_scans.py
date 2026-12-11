import httpx

from app.db.session import SessionLocal
from app.models.enums import ScanStatus
from app.scanner.base import FindingDraft, PluginResult, ScanContext, ScanPlugin
from app.services.scan_service import execute_scan
from tests.conftest import FakeQueue, login, make_tenant
from tests.fakes import FakeDns


class StubPlugin(ScanPlugin):
    name = "stub"

    async def run(self, ctx: ScanContext) -> PluginResult:
        return PluginResult(
            findings=[
                FindingDraft("EXPOSURE.PORT.RDP", f"{ctx.hostname}:3389"),
                FindingDraft("EMAIL.DMARC.POLICY_NONE", ctx.hostname),
                FindingDraft("HTTP.CSP.MISSING", ctx.hostname),
                FindingDraft("EXPOSURE.SUBDOMAINS.DISCOVERED", ctx.hostname),
            ]
        )


async def _start(client: httpx.AsyncClient, headers: dict[str, str], t) -> httpx.Response:  # type: ignore[no-untyped-def]
    return await client.post(
        f"/api/v1/organizations/{t.org.id}/scans",
        headers=headers,
        json={"domain_id": str(t.domain.id)},
    )


async def test_full_scan_lifecycle(client: httpx.AsyncClient, fake_queue: FakeQueue) -> None:
    t = await make_tenant("acme")
    headers = await login(client, "analyst@acme.it")

    resp = await _start(client, headers, t)
    assert resp.status_code == 202, resp.text
    scan = resp.json()
    assert scan["status"] == "queued" and scan["hostname"] == "acme.example.com"
    assert [str(j) for j in fake_queue.jobs] == [scan["id"]]

    # Second scan on the same domain while the first is queued -> 409
    assert (await _start(client, headers, t)).status_code == 409

    # Worker side, with stubbed network
    dns = FakeDns(ips={"acme.example.com": ["93.184.216.34"]})
    await execute_scan(fake_queue.jobs[0], SessionLocal, plugins=[StubPlugin()], dns=dns)

    done = (await client.get(f"/api/v1/scans/{scan['id']}", headers=headers)).json()
    assert done["status"] == ScanStatus.COMPLETED
    assert done["progress"] == 100
    assert done["score"] == 49  # critical cap
    assert done["severity_counts"] == {"critical": 1, "high": 0, "medium": 2, "low": 0, "info": 1}

    findings = (await client.get(f"/api/v1/scans/{scan['id']}/findings", headers=headers)).json()
    assert [f["severity"] for f in findings] == ["critical", "medium", "medium", "info"]
    assert findings[0]["nis2_article"] == "Art. 21.2.i" and findings[0]["remediation_steps"]

    filtered = await client.get(
        f"/api/v1/scans/{scan['id']}/findings", headers=headers,
        params={"severity": ["medium"], "q": "dmarc"},
    )  # fmt: skip
    assert [f["check_id"] for f in filtered.json()] == ["EMAIL.DMARC.POLICY_NONE"]

    pdf = await client.get(f"/api/v1/scans/{scan['id']}/report.pdf", headers=headers)
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF")

    dash = (await client.get(f"/api/v1/organizations/{t.org.id}/dashboard", headers=headers)).json()
    assert dash["latest_scan"]["id"] == scan["id"]
    assert len(dash["history"]) == 1
    assert dash["findings_by_article"]["Art. 21.2.i"] == 1


async def test_scan_fails_on_private_target(
    client: httpx.AsyncClient, fake_queue: FakeQueue
) -> None:
    t = await make_tenant("acme")
    headers = await login(client, "analyst@acme.it")
    scan_id = (await _start(client, headers, t)).json()["id"]
    dns = FakeDns(ips={"acme.example.com": ["10.0.0.5"]})
    await execute_scan(fake_queue.jobs[0], SessionLocal, plugins=[StubPlugin()], dns=dns)

    scan = (await client.get(f"/api/v1/scans/{scan_id}", headers=headers)).json()
    assert scan["status"] == "failed" and "non pubblici" in scan["error"]
    assert (
        await client.get(f"/api/v1/scans/{scan_id}/report.pdf", headers=headers)
    ).status_code == 409


async def test_domain_validation(client: httpx.AsyncClient) -> None:
    t = await make_tenant("acme")
    headers = await login(client, "analyst@acme.it")
    url = f"/api/v1/organizations/{t.org.id}/domains"
    for bad in ("http://x.it/a", "192.168.1.1", "localhost"):
        assert (await client.post(url, headers=headers, json={"hostname": bad})).status_code == 422
    ok = await client.post(url, headers=headers, json={"hostname": "Nuovo-Dominio.IT"})
    assert ok.status_code == 201
    body = ok.json()
    assert body["hostname"] == "nuovo-dominio.it" and not body["verified"]
    assert body["verification_record"].startswith("shieldnis2-verify=")
    assert (
        await client.post(url, headers=headers, json={"hostname": "nuovo-dominio.it"})
    ).status_code == 409
