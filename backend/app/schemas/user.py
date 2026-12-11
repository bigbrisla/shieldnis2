import uuid
from datetime import datetime

from app.schemas.common import ORMModel


class UserOut(ORMModel):
    id: uuid.UUID
    email: str
    full_name: str
    role: str
    partner_id: uuid.UUID
    organization_id: uuid.UUID | None
    totp_enabled: bool
    last_login_at: datetime | None
