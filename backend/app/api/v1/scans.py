import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import case, or_, select

from app.core.deps import CanScan, Scope
from app.models import Finding, Partner, Scan
from app.models.enums import SEVERITY_ORDER, ScanStatus, Severity
from app.schemas.scan import FindingOut, ScanCreate, ScanOut
from app.services.audit import record_event
from app.services.queue import JobQueue, get_queue
from app.services.report_pdf import ReportData, ReportFinding, build_report_pdf
from app.services.scan_service import ScanAlreadyRunningError, create_scan

router = APIRouter(tags=["scans"])

_SEVERITY_RANK = case(
    {s.value: i for i, s in enumerate(SEVERITY_ORDER)}, value=Finding.severity, else_=99
)


@router.post(
    "/organizations/{org_id}/scans", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED
)
async def start_scan(
    org_id: uuid.UUID,
    payload: ScanCreate,
    user: CanScan,
    scope: Scope,
    queue: Annotated[JobQueue, Depends(get_queue)],
) -> Scan:
    org = await scope.get_organization(org_id)
    domain = await scope.get_domain(payload.domain_id)
    if domain.organization_id != org.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Dominio non trovato")
    try:
        scan = await create_scan(scope.db, org, domain, user)
    except ScanAlreadyRunningError as exc:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Una scansione è già in corso per questo dominio"
        ) from exc
    record_event(
        scope.db, "scan.started", user_id=user.id, organization_id=org.id,
        scan_id=str(scan.id), hostname=domain.hostname,
    )  # fmt: skip
    await scope.db.commit()
    await queue.enqueue_scan(scan.id)
    return scan


@router.get("/organizations/{org_id}/scans", response_model=list[ScanOut])
async def list_scans(
    org_id: uuid.UUID, scope: Scope, limit: Annotated[int, Query(ge=1, le=100)] = 30
) -> list[Scan]:
    org = await scope.get_organization(org_id)
    result = await scope.db.scalars(
        select(Scan)
        .where(Scan.organization_id == org.id)
        .order_by(Scan.created_at.desc())
        .limit(limit)
    )
    return list(result)


@router.get("/scans/{scan_id}", response_model=ScanOut)
async def get_scan(scan_id: uuid.UUID, scope: Scope) -> Scan:
    return await scope.get_scan(scan_id)


@router.get("/scans/{scan_id}/findings", response_model=list[FindingOut])
async def list_findings(
    scan_id: uuid.UUID,
    scope: Scope,
    severity: Annotated[list[Severity] | None, Query()] = None,
    article: str | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
) -> list[Finding]:
    scan = await scope.get_scan(scan_id)
    stmt = select(Finding).where(Finding.scan_id == scan.id)
    if severity:
        stmt = stmt.where(Finding.severity.in_([s.value for s in severity]))
    if article:
        stmt = stmt.where(Finding.nis2_article == article)
    if q:
        pattern = f"%{q.replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(
            or_(
                Finding.title.ilike(pattern),
                Finding.asset.ilike(pattern),
                Finding.check_id.ilike(pattern),
            )
        )
    result = await scope.db.scalars(stmt.order_by(_SEVERITY_RANK, Finding.title))
    return list(result)


@router.get("/scans/{scan_id}/report.pdf", response_class=Response)
async def download_report(scan_id: uuid.UUID, scope: Scope) -> Response:
    scan = await scope.get_scan(scan_id)
    if scan.status != ScanStatus.COMPLETED or scan.finished_at is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "La scansione non è ancora completata")
    org = await scope.get_organization(scan.organization_id)
    partner = await scope.db.get_one(Partner, org.partner_id)
    findings = await scope.db.scalars(
        select(Finding).where(Finding.scan_id == scan.id).order_by(_SEVERITY_RANK)
    )
    data = ReportData(
        organization_name=org.name,
        partner_name=partner.name,
        hostname=scan.hostname,
        scan_date=scan.finished_at,
        score=scan.score or 0,
        severity_counts=scan.severity_counts,
        findings=[
            ReportFinding(
                title=f.title,
                severity=Severity(f.severity),
                nis2_article=f.nis2_article,
                nis2_article_title=f.nis2_article_title,
                business_impact=f.business_impact,
                remediation_steps=f.remediation_steps,
                asset=f.asset,
            )
            for f in findings
        ],
    )
    pdf = await run_in_threadpool(build_report_pdf, data)
    filename = f"shieldnis2-{scan.hostname}-{scan.finished_at:%Y%m%d}.pdf"
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
