import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPkMixin, check_in
from app.models.domain import Domain
from app.models.enums import AssetKind, ScanStatus, Severity, values


class Scan(UUIDPkMixin, TimestampMixin, Base):
    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint(check_in("status", values(ScanStatus)), name="status"),
        CheckConstraint("progress BETWEEN 0 AND 100", name="progress"),
        Index("ix_scans_org_created", "organization_id", "created_at"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE")
    )
    domain_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("domains.id", ondelete="CASCADE"), index=True
    )
    triggered_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    status: Mapped[str] = mapped_column(String(20), default=ScanStatus.QUEUED)
    progress: Mapped[int] = mapped_column(default=0)
    score: Mapped[int | None]
    severity_counts: Mapped[dict[str, Any]] = mapped_column(default=dict)
    error: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]

    domain: Mapped[Domain] = relationship(lazy="joined")
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )

    @property
    def hostname(self) -> str:
        return self.domain.hostname


class Finding(UUIDPkMixin, TimestampMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint(check_in("severity", values(Severity)), name="severity"),
        Index("ix_findings_scan_severity", "scan_id", "severity"),
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    plugin: Mapped[str] = mapped_column(String(50))
    check_id: Mapped[str] = mapped_column(String(80))
    title: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(10))
    nis2_article: Mapped[str] = mapped_column(String(20))
    nis2_article_title: Mapped[str] = mapped_column(String(255))
    business_impact: Mapped[str] = mapped_column(Text)
    remediation_steps: Mapped[list[str]] = mapped_column(default=list)
    evidence: Mapped[dict[str, Any]] = mapped_column(default=dict)
    asset: Mapped[str] = mapped_column(String(300))

    scan: Mapped[Scan] = relationship(back_populates="findings")


class Asset(UUIDPkMixin, TimestampMixin, Base):
    __tablename__ = "assets"
    __table_args__ = (
        CheckConstraint(check_in("kind", values(AssetKind)), name="kind"),
        UniqueConstraint("domain_id", "kind", "value", name="uq_assets_domain_kind_value"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), index=True
    )
    domain_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(20))
    value: Mapped[str] = mapped_column(String(300))
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
