import httpx

from tests.conftest import PASSWORD, login, make_tenant


async def test_login_and_me(client: httpx.AsyncClient) -> None:
    t = await make_tenant("acme")
    headers = await login(client, "MSP_ADMIN@acme.it")  # case-insensitive email
    resp = await client.get("/api/v1/me", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["email"] == t.admin.email and body["role"] == "msp_admin"
    assert "password_hash" not in body and "totp_secret" not in body


async def test_login_wrong_password_and_unknown_user(client: httpx.AsyncClient) -> None:
    await make_tenant("acme")
    for email, pwd in (("msp_admin@acme.it", "nope"), ("ghost@acme.it", PASSWORD)):
        resp = await client.post("/api/v1/auth/login", json={"email": email, "password": pwd})
        assert resp.status_code == 401
        assert resp.json()["detail"] == "Credenziali non valide"


async def test_protected_endpoint_requires_token(client: httpx.AsyncClient) -> None:
    assert (await client.get("/api/v1/me")).status_code == 401
    bad = {"Authorization": "Bearer not-a-jwt"}
    assert (await client.get("/api/v1/me", headers=bad)).status_code == 401


async def test_refresh_rotation_and_reuse_detection(client: httpx.AsyncClient) -> None:
    await make_tenant("acme")
    resp = await client.post(
        "/api/v1/auth/login", json={"email": "analyst@acme.it", "password": PASSWORD}
    )
    first = resp.json()["refresh_token"]

    rotated = await client.post("/api/v1/auth/refresh", json={"refresh_token": first})
    assert rotated.status_code == 200
    second = rotated.json()["refresh_token"]
    assert second != first

    # Reusing the rotated token revokes the whole family, including `second`.
    assert (
        await client.post("/api/v1/auth/refresh", json={"refresh_token": first})
    ).status_code == 401
    assert (
        await client.post("/api/v1/auth/refresh", json={"refresh_token": second})
    ).status_code == 401


async def test_access_token_cannot_be_used_as_refresh(client: httpx.AsyncClient) -> None:
    await make_tenant("acme")
    headers = await login(client, "analyst@acme.it")
    access = headers["Authorization"].split()[1]
    resp = await client.post("/api/v1/auth/refresh", json={"refresh_token": access})
    assert resp.status_code == 401


async def test_logout_revokes_refresh(client: httpx.AsyncClient) -> None:
    await make_tenant("acme")
    resp = await client.post(
        "/api/v1/auth/login", json={"email": "analyst@acme.it", "password": PASSWORD}
    )
    token = resp.json()["refresh_token"]
    assert (
        await client.post("/api/v1/auth/logout", json={"refresh_token": token})
    ).status_code == 204
    assert (
        await client.post("/api/v1/auth/refresh", json={"refresh_token": token})
    ).status_code == 401


async def test_totp_flow(client: httpx.AsyncClient) -> None:
    import pyotp

    await make_tenant("acme")
    headers = await login(client, "analyst@acme.it")
    enroll = await client.post("/api/v1/auth/totp/enroll", headers=headers)
    secret = enroll.json()["secret"]
    assert enroll.json()["otpauth_uri"].startswith("otpauth://totp/ShieldNIS2")
    code = pyotp.TOTP(secret).now()
    assert (await client.post("/api/v1/auth/totp/verify", headers=headers,
                              json={"code": code})).status_code == 204  # fmt: skip

    no_otp = await client.post(
        "/api/v1/auth/login", json={"email": "analyst@acme.it", "password": PASSWORD}
    )
    assert no_otp.status_code == 401 and no_otp.json()["detail"] == "otp_required"
    with_otp = await client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@acme.it", "password": PASSWORD, "otp": pyotp.TOTP(secret).now()},
    )
    assert with_otp.status_code == 200


async def test_login_rate_limited(client: httpx.AsyncClient) -> None:
    from app.main import app
    from app.services.rate_limit import get_login_rate_limiter

    class Deny:
        async def allow(self, key: str) -> bool:
            return False

    app.dependency_overrides[get_login_rate_limiter] = lambda: Deny()
    resp = await client.post("/api/v1/auth/login", json={"email": "a@b.it", "password": "x"})
    assert resp.status_code == 429
