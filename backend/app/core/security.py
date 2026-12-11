"""Password hashing (Argon2id), JWT access/refresh tokens and TOTP helpers."""

import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.core.config import get_settings

TokenType = Literal["access", "refresh"]

_hasher = PasswordHasher()
# Used to keep login timing constant when the user does not exist.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


class TokenError(Exception):
    pass


PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128
_COMMON_PASSWORDS = frozenset(
    {
        "password1234", "passwordpassword", "123456789012", "qwertyuiopas", "amministratore",
        "password123!", "Password1234", "changeme1234", "welcome12345", "iloveyou1234",
    }
)  # fmt: skip


class WeakPasswordError(ValueError):
    pass


def check_password_policy(password: str, email: str | None = None) -> None:
    """NIST SP 800-63B style: length over composition rules, block trivial values."""
    if len(password) < PASSWORD_MIN_LENGTH:
        raise WeakPasswordError(
            f"La password deve contenere almeno {PASSWORD_MIN_LENGTH} caratteri"
        )
    if len(password) > PASSWORD_MAX_LENGTH:
        raise WeakPasswordError(f"La password non può superare {PASSWORD_MAX_LENGTH} caratteri")
    lowered = password.lower()
    if len(set(lowered)) < 4 or lowered in {p.lower() for p in _COMMON_PASSWORDS}:
        raise WeakPasswordError("La password è troppo semplice o molto diffusa")
    if email:
        local = email.split("@", 1)[0].lower()
        if len(local) >= 4 and local in lowered:
            raise WeakPasswordError("La password non può contenere il nome utente dell'email")


def generate_temporary_password() -> str:
    """One-time password shown once to the admin; the user must change it at first login."""
    return secrets.token_urlsafe(12)


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


@dataclass(frozen=True)
class IssuedRefreshToken:
    token: str
    jti: str
    expires_at: datetime


def _encode(claims: dict[str, Any]) -> str:
    settings = get_settings()
    return jwt.encode(claims, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def create_access_token(user_id: uuid.UUID, role: str) -> str:
    settings = get_settings()
    now = datetime.now(UTC)
    return _encode(
        {
            "sub": str(user_id),
            "role": role,
            "type": "access",
            "iat": now,
            "exp": now + timedelta(minutes=settings.access_token_ttl_minutes),
        }
    )


def create_refresh_token(user_id: uuid.UUID) -> IssuedRefreshToken:
    settings = get_settings()
    now = datetime.now(UTC)
    expires_at = now + timedelta(days=settings.refresh_token_ttl_days)
    jti = secrets.token_hex(16)
    token = _encode(
        {"sub": str(user_id), "type": "refresh", "jti": jti, "iat": now, "exp": expires_at}
    )
    return IssuedRefreshToken(token=token, jti=jti, expires_at=expires_at)


def decode_token(token: str, expected_type: TokenType) -> dict[str, Any]:
    settings = get_settings()
    try:
        claims: dict[str, Any] = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "exp", "type"]},
        )
    except jwt.PyJWTError as exc:
        raise TokenError("Token non valido o scaduto") from exc
    if claims.get("type") != expected_type:
        raise TokenError("Tipo di token non valido")
    return claims


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def totp_provisioning_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name="ShieldNIS2")


def verify_totp(secret: str | None, code: str | None) -> bool:
    if not secret or not code:
        return False
    return pyotp.TOTP(secret).verify(code.strip(), valid_window=1)
