"""Authentication, RBAC and tenant-scoping dependencies.

Every data access goes through `TenantScope`: resources outside the caller's tenant
are reported as 404 so that their existence is never disclosed.
"""

import uuid
from collections.abc import Callable, Coroutine
from typing import Annotated, Any

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import ColumnElement, Select, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.security import TokenError, decode_token
from app.db.session import get_db
from app.models import Domain, Organization, Scan, User
from app.models.enums import Role

_bearer = HTTPBearer(auto_error=False)

DbSession = Annotated[AsyncSession, Depends(get_db)]


def _unauthorized(detail: str = "Autenticazione richiesta") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


async def get_authenticated_user(
    db: DbSession,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> User:
    if credentials is None:
        raise _unauthorized()
    try:
        claims = decode_token(credentials.credentials, "access")
        user_id = uuid.UUID(claims["sub"])
    except (TokenError, ValueError) as exc:
        raise _unauthorized("Token non valido o scaduto") from exc
    user = await db.get(User, user_id)
    if user is None or not user.is_active:
        raise _unauthorized()
    return user


AuthenticatedUser = Annotated[User, Depends(get_authenticated_user)]


async def get_current_user(user: AuthenticatedUser) -> User:
    """Authenticated user who is allowed to use the application.

    Users with a temporary password can only reach /me and /auth/password.
    """
    if user.must_change_password:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "password_change_required")
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_roles(*roles: Role) -> Callable[[User], Coroutine[Any, Any, User]]:
    allowed = {r.value for r in roles}

    async def _checker(user: CurrentUser) -> User:
        if user.role not in allowed:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Permessi insufficienti")
        return user

    return _checker


def not_found(what: str = "Risorsa") -> HTTPException:
    return HTTPException(status.HTTP_404_NOT_FOUND, f"{what} non trovata")


class TenantScope:
    def __init__(self, db: AsyncSession, user: User) -> None:
        self.db = db
        self.user = user

    def org_condition(self) -> ColumnElement[bool]:
        if self.user.role == Role.CLIENT_READONLY:
            return Organization.id == self.user.organization_id
        return Organization.partner_id == self.user.partner_id

    def organizations(self) -> Select[tuple[Organization]]:
        return select(Organization).where(self.org_condition())

    async def get_organization(self, org_id: uuid.UUID) -> Organization:
        org = await self.db.scalar(self.organizations().where(Organization.id == org_id))
        if org is None:
            raise not_found("Organizzazione")
        return org

    async def get_domain(self, domain_id: uuid.UUID) -> Domain:
        stmt = (
            select(Domain)
            .join(Organization, Domain.organization_id == Organization.id)
            .where(Domain.id == domain_id, self.org_condition())
        )
        domain = await self.db.scalar(stmt)
        if domain is None:
            raise not_found("Dominio")
        return domain

    async def get_managed_user(self, user_id: uuid.UUID) -> User:
        """A user of the caller's partner (user management is partner-wide)."""
        user = await self.db.scalar(
            select(User).where(User.id == user_id, User.partner_id == self.user.partner_id)
        )
        if user is None:
            raise not_found("Utente")
        return user

    async def get_scan(self, scan_id: uuid.UUID) -> Scan:
        stmt = (
            select(Scan)
            .join(Organization, Scan.organization_id == Organization.id)
            .where(Scan.id == scan_id, self.org_condition())
            .options(selectinload(Scan.domain))
        )
        scan = await self.db.scalar(stmt)
        if scan is None:
            raise not_found("Scansione")
        return scan


async def get_scope(db: DbSession, user: CurrentUser) -> TenantScope:
    return TenantScope(db, user)


Scope = Annotated[TenantScope, Depends(get_scope)]
CanScan = Annotated[User, Depends(require_roles(Role.MSP_ADMIN, Role.ANALYST))]
IsMspAdmin = Annotated[User, Depends(require_roles(Role.MSP_ADMIN))]
