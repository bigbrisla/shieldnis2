"""User lifecycle rules (creation, role changes, deactivation, credential resets)."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import generate_temporary_password, hash_password
from app.models import RefreshToken, User
from app.models.enums import Role


class UserRuleError(Exception):
    """A business rule forbids the requested change (mapped to HTTP 409)."""


def check_role_scope(role: str, organization_id: uuid.UUID | None) -> None:
    if role == Role.CLIENT_READONLY and organization_id is None:
        raise UserRuleError("Un utente cliente deve essere associato a un'organizzazione")


async def revoke_refresh_tokens(db: AsyncSession, user_id: uuid.UUID) -> None:
    await db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
    )


async def _other_active_admins(db: AsyncSession, user: User) -> int:
    count = await db.scalar(
        select(func.count(User.id)).where(
            User.partner_id == user.partner_id,
            User.role == Role.MSP_ADMIN,
            User.is_active.is_(True),
            User.id != user.id,
        )
    )
    return int(count or 0)


def set_temporary_password(user: User) -> str:
    password = generate_temporary_password()
    user.password_hash = hash_password(password)
    user.must_change_password = True
    return password


async def apply_update(
    db: AsyncSession,
    actor: User,
    target: User,
    *,
    full_name: str | None,
    role: str | None,
    organization_id: uuid.UUID | None,
    organization_id_set: bool,
    is_active: bool | None,
) -> list[str]:
    """Validate and apply a partial update. Returns the list of changed fields."""
    new_role = role or target.role
    new_org = organization_id if organization_id_set else target.organization_id
    if new_role != Role.CLIENT_READONLY:
        new_org = None  # staff users are partner-wide, never bound to one organization
    new_active = target.is_active if is_active is None else is_active

    if target.id == actor.id and (new_role != target.role or not new_active):
        raise UserRuleError("Non puoi modificare il tuo ruolo né disattivare il tuo account")
    check_role_scope(new_role, new_org)
    loses_admin = (
        target.role == Role.MSP_ADMIN
        and target.is_active
        and (new_role != Role.MSP_ADMIN or not new_active)
    )
    if loses_admin and await _other_active_admins(db, target) == 0:
        raise UserRuleError("Deve restare almeno un amministratore MSP attivo")

    changed: list[str] = []
    if full_name is not None and full_name.strip() != target.full_name:
        target.full_name = full_name.strip()
        changed.append("full_name")
    if new_role != target.role:
        target.role = new_role
        changed.append("role")
    if new_org != target.organization_id:
        target.organization_id = new_org
        changed.append("organization_id")
    if new_active != target.is_active:
        target.is_active = new_active
        changed.append("is_active")
        if not new_active:
            await revoke_refresh_tokens(db, target.id)
    return changed
