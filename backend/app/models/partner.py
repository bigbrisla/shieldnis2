from typing import TYPE_CHECKING

from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPkMixin

if TYPE_CHECKING:
    from app.models.organization import Organization


class Partner(UUIDPkMixin, TimestampMixin, Base):
    """An MSP / cybersecurity consultancy that manages several client organizations."""

    __tablename__ = "partners"

    name: Mapped[str] = mapped_column(String(200))
    slug: Mapped[str] = mapped_column(String(100), unique=True)

    organizations: Mapped[list["Organization"]] = relationship(back_populates="partner")
