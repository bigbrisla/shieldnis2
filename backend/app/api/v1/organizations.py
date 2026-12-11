import uuid

from fastapi import APIRouter, status
from sqlalchemy import func, select

from app.core.deps import AuthenticatedUser, IsMspAdmin, Scope
from app.models import Asset, Domain, Finding, Organization, Scan
from app.models.enums import AssetKind, ScanStatus, Severity
from app.schemas.organization import OrganizationCreate, OrganizationOut
from app.schemas.scan import DashboardOut, HistoryPoint, ScanOut
from app.schemas.user import UserOut
from app.services.audit import record_event

router = APIRouter(tags=["organizations"])


@router.get("/me", response_model=UserOut)
async def me(user: AuthenticatedUser) -> UserOut:
    return UserOut.model_validate(user)


@router.get("/organizations", response_model=list[OrganizationOut])
async def list_organizations(scope: Scope) -> list[Organization]:
    result = await scope.db.scalars(scope.organizations().order_by(Organization.name))
    return list(result)


@router.post("/organizations", response_model=OrganizationOut, status_code=status.HTTP_201_CREATED)
async def create_organization(
    payload: OrganizationCreate, user: IsMspAdmin, scope: Scope
) -> Organization:
    org = Organization(partner_id=user.partner_id, **payload.model_dump())
    scope.db.add(org)
    await scope.db.flush()
    record_event(scope.db, "organization.created", user_id=user.id, organization_id=org.id)
    await scope.db.commit()
    return org


@router.get("/organizations/{org_id}", response_model=OrganizationOut)
async def get_organization(org_id: uuid.UUID, scope: Scope) -> Organization:
    return await scope.get_organization(org_id)


@router.get("/organizations/{org_id}/dashboard", response_model=DashboardOut)
async def dashboard(org_id: uuid.UUID, scope: Scope) -> DashboardOut:
    org = await scope.get_organization(org_id)
    db = scope.db

    latest = await db.scalar(
        select(Scan)
        .where(Scan.organization_id == org.id, Scan.status == ScanStatus.COMPLETED)
        .order_by(Scan.finished_at.desc())
        .limit(1)
    )
    history_rows = await db.scalars(
        select(Scan)
        .where(Scan.organization_id == org.id, Scan.status == ScanStatus.COMPLETED)
        .order_by(Scan.finished_at.desc())
        .limit(30)
    )
    history = [
        HistoryPoint(
            scan_id=s.id, finished_at=s.finished_at, score=s.score or 0, hostname=s.hostname
        )
        for s in reversed(list(history_rows))
        if s.finished_at is not None
    ]

    domain_stats = (
        await db.execute(
            select(func.count(Domain.id), func.count(Domain.id).filter(Domain.verified)).where(
                Domain.organization_id == org.id
            )
        )
    ).one()
    asset_counts = dict(
        (
            await db.execute(
                select(Asset.kind, func.count(Asset.id))
                .where(Asset.organization_id == org.id)
                .group_by(Asset.kind)
            )
        )
        .tuples()
        .all()
    )

    by_article: dict[str, int] = {}
    if latest is not None:
        rows = await db.execute(
            select(Finding.nis2_article, func.count(Finding.id))
            .where(Finding.scan_id == latest.id, Finding.severity != Severity.INFO)
            .group_by(Finding.nis2_article)
            .order_by(Finding.nis2_article)
        )
        by_article = dict(rows.tuples().all())

    return DashboardOut(
        organization_id=org.id,
        organization_name=org.name,
        latest_scan=ScanOut.model_validate(latest) if latest else None,
        history=history,
        domains_total=domain_stats[0],
        domains_verified=domain_stats[1],
        subdomains_discovered=asset_counts.get(AssetKind.SUBDOMAIN, 0),
        open_ports=asset_counts.get(AssetKind.OPEN_PORT, 0),
        findings_by_article=by_article,
    )
