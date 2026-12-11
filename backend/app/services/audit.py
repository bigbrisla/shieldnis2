import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditEvent


def record_event(
    db: AsyncSession,
    action: str,
    *,
    user_id: uuid.UUID | None = None,
    organization_id: uuid.UUID | None = None,
    **details: Any,
) -> None:
    db.add(
        AuditEvent(user_id=user_id, organization_id=organization_id, action=action, details=details)
    )
