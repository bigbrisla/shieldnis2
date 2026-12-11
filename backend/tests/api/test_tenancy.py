import httpx

from tests.conftest import login, make_tenant


async def test_partner_sees_only_own_organizations(client: httpx.AsyncClient) -> None:
    a = await make_tenant("alpha")
    b = await make_tenant("beta")
    headers = await login(client, "msp_admin@alpha.it")

    orgs = (await client.get("/api/v1/organizations", headers=headers)).json()
    assert [o["id"] for o in orgs] == [str(a.org.id)]

    for path in (
        f"/api/v1/organizations/{b.org.id}",
        f"/api/v1/organizations/{b.org.id}/dashboard",
        f"/api/v1/organizations/{b.org.id}/domains",
        f"/api/v1/organizations/{b.org.id}/scans",
    ):
        assert (await client.get(path, headers=headers)).status_code == 404, path  # fmt: skip


async def test_cannot_scan_other_tenant_domain(client: httpx.AsyncClient) -> None:
    a = await make_tenant("alpha")
    b = await make_tenant("beta")
    headers = await login(client, "analyst@alpha.it")
    # Own org id + foreign domain id must not work either.
    resp = await client.post(
        f"/api/v1/organizations/{a.org.id}/scans",
        headers=headers,
        json={"domain_id": str(b.domain.id)},
    )
    assert resp.status_code == 404


async def test_readonly_client_scope_and_permissions(client: httpx.AsyncClient) -> None:
    a = await make_tenant("alpha")
    headers = await login(client, "client_readonly@alpha.it")

    assert (
        await client.get(f"/api/v1/organizations/{a.org.id}/dashboard", headers=headers)
    ).status_code == 200
    resp = await client.post(
        f"/api/v1/organizations/{a.org.id}/scans",
        headers=headers,
        json={"domain_id": str(a.domain.id)},
    )
    assert resp.status_code == 403
    resp = await client.post("/api/v1/organizations", headers=headers, json={"name": "Hack"})
    assert resp.status_code == 403


async def test_readonly_client_cannot_see_sibling_org(client: httpx.AsyncClient) -> None:
    from app.db.session import SessionLocal
    from app.models import Organization

    a = await make_tenant("alpha")
    async with SessionLocal() as db:
        sibling = Organization(
            partner_id=a.partner.id, name="Sibling", nis2_entity_type="important"
        )
        db.add(sibling)
        await db.commit()
    headers = await login(client, "client_readonly@alpha.it")
    orgs = (await client.get("/api/v1/organizations", headers=headers)).json()
    assert [o["id"] for o in orgs] == [str(a.org.id)]
    assert (
        await client.get(f"/api/v1/organizations/{sibling.id}", headers=headers)
    ).status_code == 404


async def test_analyst_cannot_create_organization(client: httpx.AsyncClient) -> None:
    await make_tenant("alpha")
    headers = await login(client, "analyst@alpha.it")
    assert (
        await client.post("/api/v1/organizations", headers=headers, json={"name": "X srl"})
    ).status_code == 403
    admin = await login(client, "msp_admin@alpha.it")
    created = await client.post("/api/v1/organizations", headers=admin, json={"name": "Nuova PMI"})
    assert created.status_code == 201
