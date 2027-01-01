"""Application settings loaded from environment variables (prefix ``CERTSILO_``).

A value can also come from a Docker secret, ``/run/secrets/certsilo_<setting>``; an environment
variable with the same name wins, even an empty one.
"""

import json
from functools import lru_cache
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from sqlalchemy import make_url

from certsilo.url_guard import parse_allowed

SECRETS_DIR = Path("/run/secrets")


def _with_password(url: str, password: SecretStr | None) -> str:
    if password is None:
        return url
    # Encodes special characters. For Redis too: its URLs have the same form.
    parsed = make_url(url)
    # Without a user name (usual for Redis), SQLAlchemy would leave out the password too.
    parsed = parsed.set(username=parsed.username or "", password=password.get_secret_value())
    return parsed.render_as_string(hide_password=False)


class DatabaseSettings(BaseSettings):
    """Only what the ``alembic`` CLI needs, so it runs without CERTSILO_ENCRYPTION_KEY."""

    model_config = SettingsConfigDict(
        env_prefix="CERTSILO_",
        env_file=".env",
        extra="ignore",
        # A missing directory would cause a warning.
        secrets_dir=SECRETS_DIR if SECRETS_DIR.is_dir() else None,
    )

    database_url: str = "postgresql+psycopg://certsilo:certsilo@localhost:5432/certsilo"
    # Put into database_url, so that the URL itself does not have to contain it.
    database_password: SecretStr | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def _database_password(self):
        self.database_url = _with_password(self.database_url, self.database_password)
        return self


class Settings(DatabaseSettings):
    # Required. Any string; it is stretched with Argon2id at startup.
    # No default on purpose: the app must refuse to start without it.
    encryption_key: SecretStr = Field(min_length=16)

    redis_url: str = "redis://localhost:6379/0"
    # Put into redis_url, like database_password.
    redis_password: SecretStr | None = Field(default=None, min_length=1)

    # Login sessions (HttpOnly cookie). Idle timeout: each request extends the session.
    session_ttl_hours: int = 12
    # Keep True in production (HTTPS). Set False only for plain-HTTP access other than localhost.
    cookie_secure: bool = True
    # Where users open CertSilo, e.g. https://certsilo.example.com. Needed for passkeys, which
    # are bound to its host name: after changing that, users have to add them again.
    public_url: str | None = None
    # Reverse proxies whose X-Forwarded-For / X-Forwarded-Proto are believed: IP addresses and
    # CIDR ranges, separated by commas. Without it, all users behind a proxy share its address in
    # the login throttling and the audit log.
    forwarded_allow_ips: str | None = None
    # Login throttling: max failed logins within the window, per username + IP and per IP.
    # The first and the last value also limit wrong passwords and codes, per user, when a
    # logged-in user changes how to sign in.
    login_max_failures: int = 5
    login_max_failures_per_ip: int = 20
    login_failure_window_minutes: int = 15
    # Older audit rows are deleted daily. 0 keeps them forever.
    audit_retention_days: int = Field(default=180, ge=0)

    # Internal servers that may be contacted (custom CA, self-hosted Bitwarden, notifications):
    # host names, IP addresses and CIDR ranges, separated by commas or as a JSON list.
    outbound_allow_hosts: Annotated[list[str], NoDecode] = []
    # Hosts to which certificates may be sent over SSH, in the same format. Empty: none. Separate,
    # because the one above allows all public addresses.
    ssh_allow_hosts: Annotated[list[str], NoDecode] = []

    # /docs, /redoc and /openapi.json: the structure of the API, readable without a login.
    enable_docs: bool = False

    # Built Vue SPA (frontend/dist). Served by FastAPI at "/" when set and it contains
    # index.html. Leave unset in local dev, where Vite serves the frontend.
    static_dir: Path | None = None
    # Written when the image is built (scripts/version.sh).
    version_file: Path = Path("/app/VERSION")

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

    @model_validator(mode="after")
    def _redis_password(self):
        self.redis_url = _with_password(self.redis_url, self.redis_password)
        return self

    @field_validator("public_url")
    @classmethod
    def _origin(cls, v: str | None) -> str | None:
        """Normalised to what browsers send as the origin."""
        if not v or not v.strip():
            return None
        url = urlsplit(v.strip())
        host = (url.hostname or "").encode("idna").decode()
        if url.path not in ("", "/") or url.query or url.fragment or "@" in url.netloc:
            raise ValueError(
                "must be only scheme, host and port, e.g. https://certsilo.example.com"
            )
        if url.scheme != "https" and not (url.scheme == "http" and host == "localhost"):
            raise ValueError("must start with https:// (http:// only for localhost)")
        try:
            ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("must have a host name: passkeys do not work with IP addresses")
        if not host:
            raise ValueError("must have a host name")
        default_port = 443 if url.scheme == "https" else 80
        port = f":{url.port}" if url.port not in (None, default_port) else ""
        return f"{url.scheme}://{host}{port}"

    @field_validator("outbound_allow_hosts", "ssh_allow_hosts", mode="before")
    @classmethod
    def _allowed_hosts(cls, v: str | list[str]) -> list[str]:
        if isinstance(v, str):
            v = json.loads(v) if v.lstrip().startswith(("[", "{")) else v.split(",")
        if not isinstance(v, list) or not all(isinstance(entry, str) for entry in v):
            raise ValueError("must be host names separated by commas, or a JSON list of them")
        return [parse_allowed(entry) for entry in v if entry.strip()]

    @field_validator("forwarded_allow_ips")
    @classmethod
    def _proxies(cls, v: str | None) -> str | None:
        """Checked here because uvicorn silently ignores entries that it cannot parse."""
        if not v or not v.strip():
            return None
        entries = [entry.strip() for entry in v.split(",")]
        for entry in entries:
            try:
                # Strict, like uvicorn: 172.18.0.1/16 is refused, 172.18.0.0/16 is not.
                everyone = "/" in entry and ip_network(entry).prefixlen == 0
                if "/" not in entry:
                    ip_address(entry)
            except ValueError:
                everyone = entry == "*"
                if not everyone:
                    raise ValueError(
                        f"{entry!r} is not an IP address or CIDR range, e.g. 172.18.0.0/16"
                    ) from None
            if everyone:
                raise ValueError(
                    f"{entry} would let anyone fake their address and avoid the login throttling; "
                    "list only your proxies"
                )
        return ",".join(entries)

    @field_validator("proton_pass_bin")
    @classmethod
    def _absolute_bin(cls, v: Path) -> Path:
        if not v.is_absolute():
            raise ValueError("must be an absolute path, e.g. /usr/local/bin/pass-cli")
        return v


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
