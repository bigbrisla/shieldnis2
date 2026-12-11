import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, EmailStr, Field, field_validator

from app.schemas.common import ORMModel

RoleLiteral = Literal["msp_admin", "analyst", "client_readonly"]


class UserOut(ORMModel):
    id: uuid.UUID
    email: str
    full_name: str
    role: str
    partner_id: uuid.UUID
    organization_id: uuid.UUID | None
    is_active: bool
    totp_enabled: bool
    must_change_password: bool
    last_login_at: datetime | None
    created_at: datetime


class UserCreate(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=200)
    role: RoleLiteral
    organization_id: uuid.UUID | None = None

    @field_validator("email")
    @classmethod
    def _lower(cls, value: str) -> str:
        return value.strip().lower()

    @field_validator("full_name")
    @classmethod
    def _strip(cls, value: str) -> str:
        return value.strip()


class UserUpdate(BaseModel):
    """Partial update: omitted fields are left unchanged."""

    full_name: str | None = Field(default=None, min_length=2, max_length=200)
    role: RoleLiteral | None = None
    organization_id: uuid.UUID | None = None
    is_active: bool | None = None


class UserWithTemporaryPassword(BaseModel):
    user: UserOut
    temporary_password: str
