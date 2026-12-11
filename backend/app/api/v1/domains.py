import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.core.deps import CanScan, Scope
from app.models import Domain
from app.scanner.dns_client import DnsError, SystemDnsClient
from app.schemas.domain import DomainCreate, DomainOut, DomainVerifyResult
from app.services.audit import record_event
from app.services.domain_service import new_verification_token, verify_domain

router = APIRouter(tags=["domains"])


@router.get("/organizations/{org_id}/domains", response_model=list[DomainOut])
async def list_domains(org_id: uuid.UUID, scope: Scope) -> list[Domain]:
    org = await scope.get_organization(org_id)
    result = await scope.db.scalars(
        select(Domain).where(Domain.organization_id == org.id).order_by(Domain.hostname)
    )
    return list(result)


@router.post(
    "/organizations/{org_id}/domains",
    response_model=DomainOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_domain(
    org_id: uuid.UUID, payload: DomainCreate, user: CanScan, scope: Scope
) -> Domain:
    org = await scope.get_organization(org_id)
    domain = Domain(
        organization_id=org.id,
        hostname=payload.hostname,
        verified=False,
        verification_token=new_verification_token(),
    )
    scope.db.add(domain)
    try:
        await scope.db.flush()
    except IntegrityError as exc:
        await scope.db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Dominio già presente") from exc
    record_event(
        scope.db, "domain.created", user_id=user.id, organization_id=org.id,
        hostname=domain.hostname,
    )  # fmt: skip
    await scope.db.commit()
    return domain


@router.post("/domains/{domain_id}/verify", response_model=DomainVerifyResult)
async def verify(domain_id: uuid.UUID, user: CanScan, scope: Scope) -> DomainVerifyResult:
    domain = await scope.get_domain(domain_id)
    if not domain.verified:
        try:
            ok = await verify_domain(domain, SystemDnsClient.from_settings())
        except DnsError as exc:
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE, "Verifica DNS momentaneamente non disponibile"
            ) from exc
        if ok:
            record_event(
                scope.db, "domain.verified", user_id=user.id,
                organization_id=domain.organization_id, hostname=domain.hostname,
            )  # fmt: skip
            await scope.db.commit()
    return DomainVerifyResult(verified=domain.verified, expected_record=domain.verification_record)
