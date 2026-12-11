import httpx
import pyotp

from tests.conftest import PASSWORD, login, make_tenant

NEW_PASSWORD = "nuova password molto sicura"


async def _create(client: httpx.AsyncClient, headers: dict[str, str], **payload) -> httpx.Response:  # type: ignore[no-untyped-def]
    return await client.post("/api/v1/users", headers=headers, json=payload)


async def test_admin_creates_user_with_forced_password_change(client: httpx.AsyncClient) -> None:
    t = await make_tenant("acme")
    admin = await login(client, "msp_admin@acme.it")

    resp = await _create(client, admin, email="Nuovo.Cliente@ACME.it", full_name="Nuovo Cliente",
                         role="client_readonly", organization_id=str(t.org.id))  # fmt: skip
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["user"]["email"] == "nuovo.cliente@acme.it"
    assert body["user"]["must_change_password"] is True
    temp = body["temporary_password"]
    assert len(temp) >= 12

    # Temporary password works, but only /me and /auth/password are reachable.
    tokens = (await client.post("/api/v1/auth/login",
              json={"email": "nuovo.cliente@acme.it", "password": temp})).json()  # fmt: skip
    h = {"Authorization": f"Bearer {tokens['access_token']}"}
    assert (await client.get("/api/v1/me", headers=h)).json()["must_change_password"] is True
    blocked = await client.get("/api/v1/organizations", headers=h)
    assert blocked.status_code == 403 and blocked.json()["detail"] == "password_change_required"

    weak = await client.post("/api/v1/auth/password", headers=h,
                             json={"current_password": temp, "new_password": "corta"})  # fmt: skip
    assert weak.status_code == 422
    wrong = await client.post("/api/v1/auth/password", headers=h,
                              json={"current_password": "x", "new_password": NEW_PASSWORD})  # fmt: skip
    assert wrong.status_code == 400

    changed = await client.post("/api/v1/auth/password", headers=h,
                                json={"current_password": temp, "new_password": NEW_PASSWORD})  # fmt: skip
    assert changed.status_code == 200
    h2 = {"Authorization": f"Bearer {changed.json()['access_token']}"}
    orgs = await client.get("/api/v1/organizations", headers=h2)
    assert [o["id"] for o in orgs.json()] == [str(t.org.id)]
    # Old refresh token was revoked by the password change.
    assert (await client.post("/api/v1/auth/refresh",
            json={"refresh_token": tokens["refresh_token"]})).status_code == 401  # fmt: skip


async def test_only_msp_admin_manages_users(client: httpx.AsyncClient) -> None:
    await make_tenant("acme")
    for email in ("analyst@acme.it", "client_readonly@acme.it"):
        h = await login(client, email)
        assert (await client.get("/api/v1/users", headers=h)).status_code == 403
        resp = await _create(client, h, email="x@acme.it", full_name="X Y", role="analyst")
        assert resp.status_code == 403


async def test_user_list_is_partner_scoped(client: httpx.AsyncClient) -> None:
    a = await make_tenant("alpha")
    b = await make_tenant("beta")
    admin = await login(client, "msp_admin@alpha.it")
    users = (await client.get("/api/v1/users", headers=admin)).json()
    assert {u["email"] for u in users} == {"msp_admin@alpha.it", "analyst@alpha.it",
                                           "client_readonly@alpha.it"}  # fmt: skip
    # Foreign user and foreign organization are invisible (404).
    assert (await client.patch(f"/api/v1/users/{b.analyst.id}", headers=admin,
            json={"full_name": "Hack"})).status_code == 404  # fmt: skip
    assert (await client.post(f"/api/v1/users/{b.analyst.id}/reset-password",
            headers=admin)).status_code == 404  # fmt: skip
    resp = await _create(client, admin, email="c@alpha.it", full_name="C D",
                         role="client_readonly", organization_id=str(b.org.id))  # fmt: skip
    assert resp.status_code == 404
    filtered = await client.get(
        "/api/v1/users", headers=admin, params={"organization_id": str(a.org.id)}
    )
    assert [u["email"] for u in filtered.json()] == ["client_readonly@alpha.it"]


async def test_create_validation(client: httpx.AsyncClient) -> None:
    t = await make_tenant("acme")
    admin = await login(client, "msp_admin@acme.it")
    assert (
        await _create(client, admin, email="not-an-email", full_name="A B", role="analyst")
    ).status_code == 422
    assert (
        await _create(client, admin, email="r@acme.it", full_name="A B", role="superuser")
    ).status_code == 422
    assert (
        await _create(client, admin, email="r@acme.it", full_name="A B", role="client_readonly")
    ).status_code == 422
    dup = await _create(client, admin, email="ANALYST@acme.it", full_name="Dup", role="analyst")
    assert dup.status_code == 409
    # Staff users are never bound to an organization, even if one is sent.
    staff = await _create(client, admin, email="staff@acme.it", full_name="Staff",
                          role="analyst", organization_id=str(t.org.id))  # fmt: skip
    assert staff.status_code == 201 and staff.json()["user"]["organization_id"] is None


async def test_deactivation_revokes_access_immediately(client: httpx.AsyncClient) -> None:
    t = await make_tenant("acme")
    admin = await login(client, "msp_admin@acme.it")
    analyst_resp = await client.post("/api/v1/auth/login",
                                     json={"email": "analyst@acme.it", "password": PASSWORD})  # fmt: skip
    analyst_tokens = analyst_resp.json()
    analyst = {"Authorization": f"Bearer {analyst_tokens['access_token']}"}
    assert (await client.get("/api/v1/me", headers=analyst)).status_code == 200

    resp = await client.patch(
        f"/api/v1/users/{t.analyst.id}", headers=admin, json={"is_active": False}
    )
    assert resp.status_code == 200 and resp.json()["is_active"] is False
    assert (await client.get("/api/v1/me", headers=analyst)).status_code == 401
    assert (await client.post("/api/v1/auth/refresh",
            json={"refresh_token": analyst_tokens["refresh_token"]})).status_code == 401  # fmt: skip
    assert (await client.post("/api/v1/auth/login",
            json={"email": "analyst@acme.it", "password": PASSWORD})).status_code == 401  # fmt: skip

    # Reactivation restores login.
    await client.patch(f"/api/v1/users/{t.analyst.id}", headers=admin, json={"is_active": True})
    assert (await client.post("/api/v1/auth/login",
            json={"email": "analyst@acme.it", "password": PASSWORD})).status_code == 200  # fmt: skip


async def test_role_changes_and_admin_safeguards(client: httpx.AsyncClient) -> None:
    t = await make_tenant("acme")
    admin = await login(client, "msp_admin@acme.it")

    # Self-protection
    for change in ({"role": "analyst"}, {"is_active": False}):
        resp = await client.patch(f"/api/v1/users/{t.admin.id}", headers=admin, json=change)
        assert resp.status_code == 409
    # Self name change is fine
    assert (await client.patch(f"/api/v1/users/{t.admin.id}", headers=admin,
            json={"full_name": "Capo"})).json()["full_name"] == "Capo"  # fmt: skip

    # Demote readonly->analyst clears the organization; analyst->readonly requires one.
    promoted = await client.patch(
        f"/api/v1/users/{t.readonly.id}", headers=admin, json={"role": "analyst"}
    )
    assert promoted.status_code == 200 and promoted.json()["organization_id"] is None
    no_org = await client.patch(
        f"/api/v1/users/{t.readonly.id}", headers=admin, json={"role": "client_readonly"}
    )
    assert no_org.status_code == 409
    back = await client.patch(f"/api/v1/users/{t.readonly.id}", headers=admin,
                              json={"role": "client_readonly", "organization_id": str(t.org.id)})  # fmt: skip
    assert back.status_code == 200 and back.json()["organization_id"] == str(t.org.id)

    # Second admin can demote the first; the last remaining admin is protected.
    await client.patch(f"/api/v1/users/{t.analyst.id}", headers=admin, json={"role": "msp_admin"})
    second = await login(client, "analyst@acme.it")
    assert (await client.patch(f"/api/v1/users/{t.admin.id}", headers=second,
            json={"role": "analyst"})).status_code == 200  # fmt: skip
    # The first admin's token now lacks the role server-side.
    assert (await client.get("/api/v1/users", headers=admin)).status_code == 403


async def test_reset_password_and_2fa(client: httpx.AsyncClient) -> None:
    t = await make_tenant("acme")
    admin = await login(client, "msp_admin@acme.it")
    analyst = await login(client, "analyst@acme.it")

    # Analyst enables 2FA
    secret = (await client.post("/api/v1/auth/totp/enroll", headers=analyst)).json()["secret"]
    await client.post(
        "/api/v1/auth/totp/verify", headers=analyst, json={"code": pyotp.TOTP(secret).now()}
    )

    reset = await client.post(f"/api/v1/users/{t.analyst.id}/reset-2fa", headers=admin)
    assert reset.status_code == 200 and reset.json()["totp_enabled"] is False
    assert (await client.post("/api/v1/auth/login",
            json={"email": "analyst@acme.it", "password": PASSWORD})).status_code == 200  # fmt: skip

    pw = await client.post(f"/api/v1/users/{t.analyst.id}/reset-password", headers=admin)
    assert pw.status_code == 200 and pw.json()["user"]["must_change_password"] is True
    assert (await client.post("/api/v1/auth/login",
            json={"email": "analyst@acme.it", "password": PASSWORD})).status_code == 401  # fmt: skip
    temp_login = await client.post("/api/v1/auth/login",
                                   json={"email": "analyst@acme.it", "password": pw.json()["temporary_password"]})  # fmt: skip
    assert temp_login.status_code == 200

    own = await client.post(f"/api/v1/users/{t.admin.id}/reset-password", headers=admin)
    assert own.status_code == 409


async def test_totp_disable_requires_password_and_code(client: httpx.AsyncClient) -> None:
    await make_tenant("acme")
    h = await login(client, "analyst@acme.it")
    secret = (await client.post("/api/v1/auth/totp/enroll", headers=h)).json()["secret"]
    await client.post(
        "/api/v1/auth/totp/verify", headers=h, json={"code": pyotp.TOTP(secret).now()}
    )
    bad = await client.post("/api/v1/auth/totp/disable", headers=h,
                            json={"password": "sbagliata", "code": pyotp.TOTP(secret).now()})  # fmt: skip
    assert bad.status_code == 400
    ok = await client.post("/api/v1/auth/totp/disable", headers=h,
                           json={"password": PASSWORD, "code": pyotp.TOTP(secret).now()})  # fmt: skip
    assert ok.status_code == 204
    assert (await client.get("/api/v1/me", headers=h)).json()["totp_enabled"] is False
