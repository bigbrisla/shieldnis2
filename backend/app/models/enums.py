from enum import StrEnum


class Role(StrEnum):
    MSP_ADMIN = "msp_admin"
    ANALYST = "analyst"
    CLIENT_READONLY = "client_readonly"


class EntityType(StrEnum):
    ESSENTIAL = "essential"
    IMPORTANT = "important"
    OUT_OF_SCOPE = "out_of_scope"


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER.index(self)


SEVERITY_ORDER: list[Severity] = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]


class AssetKind(StrEnum):
    SUBDOMAIN = "subdomain"
    OPEN_PORT = "open_port"


def values(enum: type[StrEnum]) -> list[str]:
    return [member.value for member in enum]
