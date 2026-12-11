import uuid
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPkMixin, check_in
from app.models.enums import EntityType, values

if TYPE_CHECKING:
    from app.models.domain import Domain
    from app.models.partner import Partner


class Organization(UUIDPkMixin, TimestampMixin, Base):
    """A client SME (PMI) owned by a partner."""

    __tablename__ = "organizations"
    __table_args__ = (
        CheckConstraint(check_in("nis2_entity_type", values(EntityType)), name="entity_type"),
    )

    partner_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("partners.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(200))
    vat_number: Mapped[str | None] = mapped_column(String(32))
    sector: Mapped[str | None] = mapped_column(String(100))
    nis2_entity_type: Mapped[str] = mapped_column(String(20), default=EntityType.IMPORTANT)

    partner: Mapped["Partner"] = relationship(back_populates="organizations")
    domains: Mapped[list["Domain"]] = relationship(
        back_populates="organization", cascade="all, delete-orphan", passive_deletes=True
    )
