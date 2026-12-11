import uuid
from typing import Any

from sqlalchemy import ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPkMixin


class AuditEvent(UUIDPkMixin, TimestampMixin, Base):
    __tablename__ = "audit_events"

    user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    organization_id: Mapped[uuid.UUID | None]
    action: Mapped[str] = mapped_column(String(80))
    # "metadata" is reserved by SQLAlchemy declarative.
    details: Mapped[dict[str, Any]] = mapped_column(default=dict)
