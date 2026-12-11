import uuid

import pyotp
import pytest

from app.core.security import (
    TokenError,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
    verify_totp,
)


def test_password_hash_roundtrip() -> None:
    h = hash_password("DemoPass123!")
    assert h.startswith("$argon2id$")
    assert verify_password("DemoPass123!", h)
    assert not verify_password("wrong", h)
    assert not verify_password("DemoPass123!", None)
    assert not verify_password("x", "not-a-hash")


def test_access_token_roundtrip() -> None:
    uid = uuid.uuid4()
    claims = decode_token(create_access_token(uid, "analyst"), "access")
    assert claims["sub"] == str(uid) and claims["role"] == "analyst"


def test_token_type_is_enforced() -> None:
    refresh = create_refresh_token(uuid.uuid4())
    with pytest.raises(TokenError):
        decode_token(refresh.token, "access")
    assert decode_token(refresh.token, "refresh")["jti"] == refresh.jti


def test_tampered_token_rejected() -> None:
    token = create_access_token(uuid.uuid4(), "msp_admin")
    with pytest.raises(TokenError):
        decode_token(token[:-2] + ("aa" if token[-2:] != "aa" else "bb"), "access")


def test_totp() -> None:
    secret = pyotp.random_base32()
    assert verify_totp(secret, pyotp.TOTP(secret).now())
    assert not verify_totp(secret, "000000") or pyotp.TOTP(secret).now() == "000000"
    assert not verify_totp(None, "123456")


def test_settings_errors_do_not_leak_secrets() -> None:
    from pydantic import ValidationError

    from app.core.config import Settings

    with pytest.raises(ValidationError) as exc:
        Settings(env="production", jwt_secret="dev-only-super-secret-value-123456789",
                 database_url="postgresql+asyncpg://u:change-me-pw@db/x")  # fmt: skip
    assert "dev-only-super-secret" not in str(exc.value)
    assert "change-me-pw" not in str(exc.value)


@pytest.mark.parametrize(
    ("password", "ok"),
    [("corto", False), ("aaaaaaaaaaaaaaa", False), ("Password1234", False),
     ("mario.rossi-2026!", False), ("cavallo batteria graffetta", True),
     ("Tr0ub4dor&3-xyz", True), ("x" * 129, False)],
)  # fmt: skip
def test_password_policy(password: str, ok: bool) -> None:
    from app.core.security import WeakPasswordError, check_password_policy

    if ok:
        check_password_policy(password, "mario.rossi@azienda.it")
    else:
        with pytest.raises(WeakPasswordError):
            check_password_policy(password, "mario.rossi@azienda.it")


def test_temporary_password_satisfies_policy() -> None:
    from app.core.security import check_password_policy, generate_temporary_password

    for _ in range(50):
        check_password_policy(generate_temporary_password(), "utente@azienda.it")
