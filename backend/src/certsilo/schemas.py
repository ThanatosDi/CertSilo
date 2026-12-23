"""API schemas. Responses never include secret values or ciphertext."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# --- Secret managers ---------------------------------------------------------


class SecretManagerType(BaseModel):
    type: str
    display_name: str
    ref_example: str
    available: bool
    credentials_schema: dict[str, Any]


class SecretManagerCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    type: str
    credentials: dict[str, Any]


class SecretManagerUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    enabled: bool | None = None
    credentials: dict[str, Any] | None = None  # replace all credentials


class SecretManagerOut(ORM):
    id: uuid.UUID
    name: str
    type: str
    enabled: bool
    last_checked_at: datetime | None
    last_status: str | None


# --- DNS providers -----------------------------------------------------------


class LegoEnvVarOut(ORM):
    name: str
    description: str


class LegoProviderOut(ORM):
    code: str = Field(examples=["route53"])
    name: str = Field(examples=["Amazon Route 53"])
    #: env vars for authentication; which ones are needed depends on the provider
    credentials: list[LegoEnvVarOut]
    #: optional settings such as timeouts and TTL
    options: list[LegoEnvVarOut]


class DnsProviderCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    lego_provider: str = Field(min_length=1, max_length=50, examples=["cloudflare"])
    #: None => fernet (values encrypted into DB); otherwise an external secret manager id
    secret_manager_id: uuid.UUID | None = None
    #: lego env var -> plain value (fernet) or ref (external manager)
    fields: dict[str, str] = Field(min_length=1, examples=[{"CF_DNS_API_TOKEN": "op://..."}])


class DnsFieldOut(BaseModel):
    kind: Literal["ciphertext", "ref"]
    ref: str | None = None


class DnsProviderOut(ORM):
    id: uuid.UUID
    name: str
    lego_provider: str
    secret_manager_id: uuid.UUID | None
    fields: dict[str, DnsFieldOut]

    @classmethod
    def from_model(cls, m) -> "DnsProviderOut":
        return cls(
            id=m.id,
            name=m.name,
            lego_provider=m.lego_provider,
            secret_manager_id=m.secret_manager_id,
            fields={
                env: DnsFieldOut(kind="ref", ref=v["ref"])
                if "ref" in v
                else DnsFieldOut(kind="ciphertext")
                for env, v in m.fields.items()
            },
        )


# --- ACME accounts / certificates ---------------------------------------------


class AcmeAccountCreate(BaseModel):
    email: EmailStr
    server: str = "letsencrypt"
    eab_kid: str | None = None
    eab_hmac: str | None = None


class AcmeAccountOut(ORM):
    id: uuid.UUID
    email: str
    server: str
    eab_kid: str | None


class CertificateCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9._*-]+$")
    domains: list[str] = Field(min_length=1)
    key_type: str = "EC384"
    acme_account_id: uuid.UUID
    dns_provider_id: uuid.UUID


class CertificateOut(ORM):
    id: uuid.UUID
    name: str
    domains: list[str]
    key_type: str
    acme_account_id: uuid.UUID
    dns_provider_id: uuid.UUID
    status: str
    not_after: datetime | None
    last_run_at: datetime | None
    last_error: str | None


# --- Auth ----------------------------------------------------------------------


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=1024)


class UserOut(ORM):
    id: uuid.UUID
    username: str
    last_login_at: datetime | None


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=12, max_length=1024)


# --- Audit log -------------------------------------------------------------------


class AuditLogOut(ORM):
    id: uuid.UUID
    created_at: datetime
    actor_id: uuid.UUID | None
    actor: str
    action: str
    target_type: str | None
    target_id: str | None
    success: bool
    ip: str | None
    detail: dict[str, Any]


class AuditLogPage(BaseModel):
    items: list[AuditLogOut]
    total: int


# --- System overview ---------------------------------------------------------------


class SystemComponent(BaseModel):
    id: str
    name: str
    # missing: no such binary. error: it exists but its version could not be read.
    status: Literal["ok", "missing", "error"]
    version: str | None


class SystemOverview(BaseModel):
    components: list[SystemComponent]
