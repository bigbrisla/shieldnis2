from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select, update

from app.core.config import get_settings
from app.core.deps import AuthenticatedUser, CurrentUser, DbSession
from app.core.security import (
    TokenError,
    WeakPasswordError,
    check_password_policy,
    create_access_token,
    create_refresh_token,
    decode_token,
    generate_totp_secret,
    hash_password,
    password_needs_rehash,
    totp_provisioning_uri,
    verify_password,
    verify_totp,
)
from app.models import RefreshToken, User
from app.schemas.auth import (
    LoginRequest,
    PasswordChangeRequest,
    RefreshRequest,
    TokenPair,
    TotpDisableRequest,
    TotpEnrollResponse,
    TotpVerifyRequest,
)
from app.services.audit import record_event
from app.services.rate_limit import RateLimiter, get_login_rate_limiter
from app.services.user_service import revoke_refresh_tokens

router = APIRouter(prefix="/auth", tags=["auth"])

_INVALID = HTTPException(status.HTTP_401_UNAUTHORIZED, "Credenziali non valide")


async def _issue_tokens(db: DbSession, user: User) -> TokenPair:
    refresh = create_refresh_token(user.id)
    db.add(RefreshToken(user_id=user.id, jti=refresh.jti, expires_at=refresh.expires_at))
    await db.commit()
    return TokenPair(
        access_token=create_access_token(user.id, user.role),
        refresh_token=refresh.token,
        expires_in=get_settings().access_token_ttl_minutes * 60,
    )


@router.post("/login", response_model=TokenPair)
async def login(
    payload: LoginRequest,
    request: Request,
    db: DbSession,
    limiter: Annotated[RateLimiter, Depends(get_login_rate_limiter)],
) -> TokenPair:
    email = payload.email.strip().lower()
    client_ip = request.client.host if request.client else "unknown"
    if not await limiter.allow(f"login:{client_ip}") or not await limiter.allow(f"login:{email}"):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS, "Troppi tentativi, riprovare tra poco"
        )

    user = await db.scalar(select(User).where(User.email == email))
    if not verify_password(payload.password, user.password_hash if user else None):
        raise _INVALID
    assert user is not None
    if not user.is_active:
        raise _INVALID
    if user.totp_enabled:
        if not payload.otp:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "otp_required")
        if not verify_totp(user.totp_secret, payload.otp):
            raise _INVALID

    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)
    user.last_login_at = datetime.now(UTC)
    record_event(db, "auth.login", user_id=user.id, ip=client_ip)
    return await _issue_tokens(db, user)


@router.post("/refresh", response_model=TokenPair)
async def refresh(payload: RefreshRequest, db: DbSession) -> TokenPair:
    try:
        claims = decode_token(payload.refresh_token, "refresh")
    except TokenError as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token non valido") from exc

    stored = await db.scalar(select(RefreshToken).where(RefreshToken.jti == claims.get("jti")))
    if stored is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token non valido")
    now = datetime.now(UTC)
    if stored.revoked_at is not None:
        # Reuse of a rotated token: assume theft, revoke the whole token family.
        await db.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == stored.user_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        record_event(db, "auth.refresh_reuse_detected", user_id=stored.user_id)
        await db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token non valido")
    if stored.expires_at <= now:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token scaduto")

    user = await db.get(User, stored.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Utente non attivo")
    stored.revoked_at = now
    return await _issue_tokens(db, user)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(payload: RefreshRequest, db: DbSession) -> Response:
    try:
        claims = decode_token(payload.refresh_token, "refresh")
    except TokenError:
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    await db.execute(
        update(RefreshToken)
        .where(RefreshToken.jti == claims.get("jti"), RefreshToken.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
    )
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/totp/enroll", response_model=TotpEnrollResponse)
async def totp_enroll(user: CurrentUser, db: DbSession) -> TotpEnrollResponse:
    if user.totp_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "2FA già attiva")
    secret = generate_totp_secret()
    user.totp_secret = secret
    await db.commit()
    return TotpEnrollResponse(secret=secret, otpauth_uri=totp_provisioning_uri(secret, user.email))


@router.post("/totp/verify", status_code=status.HTTP_204_NO_CONTENT)
async def totp_verify(payload: TotpVerifyRequest, user: CurrentUser, db: DbSession) -> Response:
    if not verify_totp(user.totp_secret, payload.code):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Codice non valido")
    user.totp_enabled = True
    record_event(db, "auth.totp_enabled", user_id=user.id)
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/password", response_model=TokenPair)
async def change_password(
    payload: PasswordChangeRequest,
    user: AuthenticatedUser,
    db: DbSession,
    limiter: Annotated[RateLimiter, Depends(get_login_rate_limiter)],
) -> TokenPair:
    """Change own password (also completes the forced change of a temporary password).

    All existing sessions are revoked and a fresh token pair is returned.
    """
    if not await limiter.allow(f"password:{user.id}"):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS, "Troppi tentativi, riprovare tra poco"
        )
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Password attuale non corretta")
    if payload.new_password == payload.current_password:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "La nuova password deve essere diversa"
        )
    try:
        check_password_policy(payload.new_password, user.email)
    except WeakPasswordError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc

    user.password_hash = hash_password(payload.new_password)
    user.must_change_password = False
    await revoke_refresh_tokens(db, user.id)
    record_event(db, "auth.password_changed", user_id=user.id)
    return await _issue_tokens(db, user)


@router.post("/totp/disable", status_code=status.HTTP_204_NO_CONTENT)
async def totp_disable(payload: TotpDisableRequest, user: CurrentUser, db: DbSession) -> Response:
    if not user.totp_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "2FA non attiva")
    if not verify_password(payload.password, user.password_hash) or not verify_totp(
        user.totp_secret, payload.code
    ):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Password o codice non validi")
    user.totp_enabled = False
    user.totp_secret = None
    record_event(db, "auth.totp_disabled", user_id=user.id)
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
