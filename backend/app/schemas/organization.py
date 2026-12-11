import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.common import ORMModel


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    vat_number: str | None = Field(default=None, max_length=32)
    sector: str | None = Field(default=None, max_length=100)
    nis2_entity_type: Literal["essential", "important", "out_of_scope"] = "important"


class OrganizationOut(ORMModel):
    id: uuid.UUID
    name: str
    vat_number: str | None
    sector: str | None
    nis2_entity_type: str
    created_at: datetime
