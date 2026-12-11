"""User management (msp_admin only, scoped to the caller's partner)."""

import uuid
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.core.deps import IsMspAdmin, Scope
from app.models import User
from app.models.enums import Role
from app.schemas.user import UserCreate, UserOut, UserUpdate, UserWithTemporaryPassword
from app.services.audit import record_event
from app.services.user_service import (
    UserRuleError,
    apply_update,
    check_role_scope,
    revoke_refresh_tokens,
    set_temporary_password,
)

router = APIRouter(prefix="/users", tags=["users"])


def _conflict(exc: UserRuleError) -> HTTPException:
    return HTTPException(status.HTTP_409_CONFLICT, str(exc))


@router.get("", response_model=list[UserOut])
async def list_users(
    admin: IsMspAdmin,
    scope: Scope,
    organization_id: Annotated[uuid.UUID | None, Query()] = None,
) -> list[User]:
    stmt = select(User).where(User.partner_id == admin.partner_id)
    if organization_id is not None:
        org = await scope.get_organization(organization_id)
        stmt = stmt.where(User.organization_id == org.id)
    result = await scope.db.scalars(stmt.order_by(User.is_active.desc(), User.full_name))
    return list(result)


@router.post("", response_model=UserWithTemporaryPassword, status_code=status.HTTP_201_CREATED)
async def create_user(
    payload: UserCreate, admin: IsMspAdmin, scope: Scope
) -> UserWithTemporaryPassword:
    org_id = payload.organization_id if payload.role == Role.CLIENT_READONLY.value else None
    try:
        check_role_scope(payload.role, org_id)
    except UserRuleError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    if org_id is not None:
        await scope.get_organization(org_id)  # 404 if outside the partner

    user = User(
        partner_id=admin.partner_id,
        organization_id=org_id,
        email=payload.email,
        full_name=payload.full_name,
        role=payload.role,
        password_hash="",
    )
    temporary_password = set_temporary_password(user)
    scope.db.add(user)
    try:
        await scope.db.flush()
    except IntegrityError as exc:
        await scope.db.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Esiste già un utente con questa email"
        ) from exc
    record_event(
        scope.db, "user.created", user_id=admin.id, organization_id=org_id,
        target_user_id=str(user.id), role=user.role,
    )  # fmt: skip
    await scope.db.commit()
    return UserWithTemporaryPassword(
        user=UserOut.model_validate(user), temporary_password=temporary_password
    )


@router.patch("/{user_id}", response_model=UserOut)
async def update_user(
    user_id: uuid.UUID, payload: UserUpdate, admin: IsMspAdmin, scope: Scope
) -> User:
    target = await scope.get_managed_user(user_id)
    org_set = "organization_id" in payload.model_fields_set
    if org_set and payload.organization_id is not None:
        await scope.get_organization(payload.organization_id)
    try:
        changed = await apply_update(
            scope.db, admin, target,
            full_name=payload.full_name, role=payload.role,
            organization_id=payload.organization_id, organization_id_set=org_set,
            is_active=payload.is_active,
        )  # fmt: skip
    except UserRuleError as exc:
        raise _conflict(exc) from exc
    if changed:
        record_event(
            scope.db, "user.updated", user_id=admin.id, organization_id=target.organization_id,
            target_user_id=str(target.id), fields=changed,
        )  # fmt: skip
        await scope.db.commit()
        await scope.db.refresh(target)
    return target


@router.post("/{user_id}/reset-password", response_model=UserWithTemporaryPassword)
async def reset_password(
    user_id: uuid.UUID, admin: IsMspAdmin, scope: Scope
) -> UserWithTemporaryPassword:
    target = await scope.get_managed_user(user_id)
    if target.id == admin.id:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Per la tua password usa la pagina Il mio account"
        )
    temporary_password = set_temporary_password(target)
    await revoke_refresh_tokens(scope.db, target.id)
    record_event(scope.db, "user.password_reset", user_id=admin.id, target_user_id=str(target.id))
    await scope.db.commit()
    await scope.db.refresh(target)
    return UserWithTemporaryPassword(
        user=UserOut.model_validate(target), temporary_password=temporary_password
    )


@router.post("/{user_id}/reset-2fa", response_model=UserOut)
async def reset_2fa(user_id: uuid.UUID, admin: IsMspAdmin, scope: Scope) -> User:
    target = await scope.get_managed_user(user_id)
    target.totp_enabled = False
    target.totp_secret = None
    await revoke_refresh_tokens(scope.db, target.id)
    record_event(scope.db, "user.2fa_reset", user_id=admin.id, target_user_id=str(target.id))
    await scope.db.commit()
    await scope.db.refresh(target)
    return target
