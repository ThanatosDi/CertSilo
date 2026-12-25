"""Application settings loaded from environment variables (prefix ``CERTSILO_``)."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class DatabaseSettings(BaseSettings):
    """Only what the ``alembic`` CLI needs, so it runs without CERTSILO_ENCRYPTION_KEY."""

    model_config = SettingsConfigDict(env_prefix="CERTSILO_", env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://certsilo:certsilo@localhost:5432/certsilo"


class Settings(DatabaseSettings):
    # Required. Any string; it is stretched with Argon2id at startup.
    # No default on purpose: the app must refuse to start without it.
    encryption_key: SecretStr = Field(min_length=16)

    redis_url: str = "redis://localhost:6379/0"

    # Login sessions (HttpOnly cookie). Idle timeout: each request extends the session.
    session_ttl_hours: int = 12
    # Keep True in production (HTTPS). Set False only for plain-HTTP access other than localhost.
    cookie_secure: bool = True
    # Login throttling: max failed logins within the window, per username + IP and per IP.
    # The first and the last value also limit wrong current passwords in "change password".
    login_max_failures: int = 5
    login_max_failures_per_ip: int = 20
    login_failure_window_minutes: int = 15
    # Older audit rows are deleted daily. 0 keeps them forever.
    audit_retention_days: int = Field(default=180, ge=0)

    # Built Vue SPA (frontend/dist). Served by FastAPI at "/" when set and it contains
    # index.html. Leave unset in local dev, where Vite serves the frontend.
    static_dir: Path | None = None

    # lego
    lego_bin: str = "lego"
    lego_path: Path = Path("/data/lego")
    # Includes the random delay of up to 8 minutes before a renewal that is due.
    lego_timeout_seconds: int = 1200

    # Proton Pass CLI. Not bundled: download the Linux build yourself and mount it into
    # the container at this absolute path.
    proton_pass_bin: Path = Path("/usr/local/bin/pass-cli")
    # Parent dir of the short-lived per-call session dirs (+ the lock file).
    proton_pass_home: Path = Path("/data/proton-pass")

    # Certificates issued / renewed in parallel (Celery worker processes). Used by certsilo.serve.
    worker_concurrency: int = Field(default=2, ge=1)

    # Renewal scan (Celery Beat)
    renew_scan_hour: int = 3
    renew_before_days: int = 30

    @field_validator("proton_pass_bin")
    @classmethod
    def _absolute_bin(cls, v: Path) -> Path:
        if not v.is_absolute():
            raise ValueError("must be an absolute path, e.g. /usr/local/bin/pass-cli")
        return v


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
