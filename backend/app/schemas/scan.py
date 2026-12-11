import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel

from app.schemas.common import ORMModel


class ScanCreate(BaseModel):
    domain_id: uuid.UUID


class ScanOut(ORMModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    domain_id: uuid.UUID
    hostname: str
    status: str
    progress: int
    score: int | None
    severity_counts: dict[str, int]
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class FindingOut(ORMModel):
    id: uuid.UUID
    plugin: str
    check_id: str
    title: str
    severity: str
    nis2_article: str
    nis2_article_title: str
    business_impact: str
    remediation_steps: list[str]
    evidence: dict[str, Any]
    asset: str


class HistoryPoint(BaseModel):
    scan_id: uuid.UUID
    finished_at: datetime
    score: int
    hostname: str


class DashboardOut(BaseModel):
    organization_id: uuid.UUID
    organization_name: str
    latest_scan: ScanOut | None
    history: list[HistoryPoint]
    domains_total: int
    domains_verified: int
    subdomains_discovered: int
    open_ports: int
    findings_by_article: dict[str, int]
