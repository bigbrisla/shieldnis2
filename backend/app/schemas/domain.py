import uuid
from datetime import datetime

from pydantic import BaseModel, Field, field_validator

from app.scanner.netguard import TargetError, normalize_hostname
from app.schemas.common import ORMModel


class DomainCreate(BaseModel):
    hostname: str = Field(min_length=3, max_length=253)

    @field_validator("hostname")
    @classmethod
    def _normalize(cls, value: str) -> str:
        try:
            return normalize_hostname(value)
        except TargetError as exc:
            raise ValueError(str(exc)) from exc


class DomainOut(ORMModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    hostname: str
    verified: bool
    verified_at: datetime | None
    verification_record: str
    created_at: datetime


class DomainVerifyResult(BaseModel):
    verified: bool
    expected_record: str
