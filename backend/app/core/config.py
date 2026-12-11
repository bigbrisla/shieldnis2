"""Application settings. Every secret comes from the environment, never from code."""

from functools import lru_cache
from typing import Literal

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_INSECURE_MARKERS = ("change-me", "dev-only", "replace")


class Settings(BaseSettings):
    # hide_input_in_errors: a validation failure must never print secrets into the logs.
    model_config = SettingsConfigDict(
        env_file=".env", extra="ignore", case_sensitive=False, hide_input_in_errors=True
    )

    env: Literal["development", "test", "production"] = "development"

    database_url: str
    redis_url: str = "redis://redis:6379/0"

    jwt_secret: str
    jwt_algorithm: str = "HS256"
    access_token_ttl_minutes: int = 15
    refresh_token_ttl_days: int = 7

    frontend_origin: str = "http://localhost:5173"
    login_rate_limit_per_minute: int = 10

    scan_require_domain_verification: bool = True
    scan_port_timeout_s: float = 3.0
    scan_http_timeout_s: float = 10.0
    scan_plugin_timeout_s: float = 90.0
    scan_stale_after_minutes: int = 15
    # Comma-separated resolvers for the scanner; empty -> system resolver.
    scan_dns_nameservers: str = ""

    demo_admin_password: str | None = None

    @model_validator(mode="after")
    def _validate_secrets(self) -> "Settings":
        if len(self.jwt_secret) < 16:
            raise ValueError("JWT_SECRET troppo corto (minimo 16 caratteri, 32 in production)")
        if self.env == "production":
            if len(self.jwt_secret) < 32:
                raise ValueError("JWT_SECRET deve avere almeno 32 caratteri in production")
            for value in (self.jwt_secret, self.database_url):
                if any(marker in value for marker in _INSECURE_MARKERS):
                    raise ValueError("Rilevati valori di esempio da .env.example in production")
        return self

    @property
    def dns_nameservers(self) -> list[str]:
        return [ns.strip() for ns in self.scan_dns_nameservers.split(",") if ns.strip()]

    @property
    def is_dev(self) -> bool:
        return self.env == "development"


@lru_cache
def get_settings() -> Settings:
    return Settings()
