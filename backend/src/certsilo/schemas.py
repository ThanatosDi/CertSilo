"""API schemas. Responses never include secret values or ciphertext.

Except a new two-factor secret, new recovery codes and new deploy tokens, shown once.
"""

import re
import uuid
from datetime import UTC, date, datetime
from ipaddress import ip_network
from typing import Annotated, Any, Literal, Self

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    SecretStr,
    StringConstraints,
    model_validator,
)

from certsilo.deploy_ssh import parse_host_key
from certsilo.models import Role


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
    expires_on: date | None = None


class SecretManagerTest(BaseModel):
    type: str
    credentials: dict[str, Any]
    manager_id: uuid.UUID | None = None
    """Existing manager being edited: omitted settings, or everything if ``credentials`` is
    empty, come from its stored credentials."""


class SecretManagerTestOut(BaseModel):
    ok: bool
    error: str | None = None
    connected: bool
    """False: this type only checks the format, so ``ok`` does not prove access."""


class SecretManagerUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    enabled: bool | None = None
    credentials: dict[str, Any] | None = None
    """Replaces the credentials. Secrets are required; omitted other settings are kept."""
    expires_on: date | None = None
    """``null`` removes it. If omitted, it is kept, unless ``credentials`` are replaced: the date
    belonged to the old ones."""


class SecretManagerOut(ORM):
    id: uuid.UUID
    name: str
    type: str
    enabled: bool
    expires_on: date | None
    last_checked_at: datetime | None
    last_status: str | None


# --- Notifications -----------------------------------------------------------

NotificationEvent = Literal[
    "certificate.issued",
    "certificate.failed",
    "secret_manager.expiring",
    "deploy.stale",
    "deploy.token_changed",
    "deploy.token_expiring",
    "deploy.target_changed",
]
NotificationEvents = Annotated[
    list[NotificationEvent], Field(min_length=1), AfterValidator(lambda v: sorted(set(v)))
]
AppriseUrl = Annotated[
    SecretStr,
    Field(min_length=1, max_length=4000),
    AfterValidator(lambda v: SecretStr(v.get_secret_value().strip())),
]
ChannelName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


class NotificationChannelCreate(BaseModel):
    name: ChannelName
    url: AppriseUrl
    events: NotificationEvents
    enabled: bool = True


class NotificationChannelUpdate(BaseModel):
    """Omitted fields are kept."""

    name: ChannelName | None = None
    url: AppriseUrl | None = None
    events: NotificationEvents | None = None
    enabled: bool | None = None


class NotificationChannelTest(BaseModel):
    url: AppriseUrl | None = None
    channel_id: uuid.UUID | None = None

    @model_validator(mode="after")
    def _one_required(self) -> Self:
        if self.url is None and self.channel_id is None:
            raise ValueError("url or channel_id is required")
        return self


class NotificationChannelTestOut(BaseModel):
    ok: bool
    error: str | None
    service: str


class NotificationChannelOut(ORM):
    id: uuid.UUID
    name: str
    service: str
    events: list[NotificationEvent]
    enabled: bool
    last_sent_at: datetime | None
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


class DnsProviderUpdate(BaseModel):
    """The storage location and the lego provider cannot change; create a new one instead."""

    name: str = Field(min_length=1, max_length=100)
    #: The complete new set of fields. null keeps the stored value of an existing field.
    fields: dict[str, str | None] = Field(min_length=1)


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
    def from_model(cls, m, *, show_refs: bool = True) -> "DnsProviderOut":
        return cls(
            id=m.id,
            name=m.name,
            lego_provider=m.lego_provider,
            secret_manager_id=m.secret_manager_id,
            fields={
                env: DnsFieldOut(kind="ref", ref=v["ref"] if show_refs else None)
                if "ref" in v
                else DnsFieldOut(kind="ciphertext")
                for env, v in m.fields.items()
            },
        )


# --- ACME accounts / certificates ---------------------------------------------


class AcmeAccountCreate(BaseModel):
    email: EmailStr
    #: lego shortcode (letsencrypt, zerossl, ...) or an https directory URL
    server: str = Field(
        default="letsencrypt", max_length=255, pattern=r"^(https://\S+|[a-z][a-z0-9-]*)$"
    )
    eab_kid: str | None = Field(default=None, max_length=255)
    eab_hmac: str | None = None

    @model_validator(mode="after")
    def _eab_pair(self) -> Self:
        if bool(self.eab_kid) != bool(self.eab_hmac):
            raise ValueError("eab_kid and eab_hmac must be set together")
        return self


class AcmeAccountOut(ORM):
    id: uuid.UUID
    email: str
    server: str
    eab_kid: str | None


# Supported by lego --key-type.
KeyType = Literal[
    "EC256",
    "EC384",
    "RSA2048",
    "RSA3072",
    "RSA4096",
    "RSA8192",
    "MLDSA44",
    "MLDSA65",
    "MLDSA87",
]
_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN_RE = re.compile(rf"(\*\.)?({_LABEL}\.)+{_LABEL}")


def _check_domains(v: list[str]) -> list[str]:
    domains = list(dict.fromkeys(d.strip().lower() for d in v))
    for d in domains:
        if len(d) > 253 or not _DOMAIN_RE.fullmatch(d):
            raise ValueError(f"invalid domain {d!r} (use punycode for non-ASCII names)")
    return domains


Domains = Annotated[list[str], Field(min_length=1, max_length=100), AfterValidator(_check_domains)]


class CertificateCreate(BaseModel):
    #: Used as a file name by lego, so no "*" and no leading "." or "-".
    name: str = Field(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9_][A-Za-z0-9._-]*$")
    domains: Domains
    key_type: KeyType = "EC384"
    acme_account_id: uuid.UUID
    dns_provider_id: uuid.UUID
    #: Only test with the staging CA; issue later with POST /certificates/{id}/renew.
    dry_run: bool = False


class CertificateUpdate(BaseModel):
    """Fields left out (or null) are not changed."""

    domains: Domains | None = None
    key_type: KeyType | None = None
    acme_account_id: uuid.UUID | None = None
    dns_provider_id: uuid.UUID | None = None


#: RFC 5280 codes of the reasons Let's Encrypt accepts from subscribers.
REVOCATION_REASONS = {
    "unspecified": 0,
    "key_compromise": 1,
    "superseded": 4,
    "cessation_of_operation": 5,
}


class CertificateRevoke(BaseModel):
    reason: Literal["unspecified", "key_compromise", "superseded", "cessation_of_operation"] = (
        "unspecified"
    )


class CertificateOut(ORM):
    id: uuid.UUID
    name: str
    domains: list[str]
    key_type: str
    acme_account_id: uuid.UUID
    #: None: the DNS provider was deleted, so the certificate cannot be renewed
    dns_provider_id: uuid.UUID | None
    status: str
    not_after: datetime | None
    last_run_at: datetime | None
    last_error: str | None
    dry_run_status: Literal["pending", "passed", "failed"] | None
    dry_run_at: datetime | None
    dry_run_error: str | None
    deploy_total: int
    """Hosts that can download the certificate."""
    deploy_current: int
    """Those of them that use the current one."""


# --- Auth ----------------------------------------------------------------------


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=1024)
    code: str | None = Field(default=None, max_length=64)
    """TOTP or recovery code, if the user has two-factor authentication."""


class UserOut(ORM):
    id: uuid.UUID
    username: str
    role: Role
    last_login_at: datetime | None
    two_factor_enabled: bool


class PasswordConfirmation(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)


class TwoFactorCode(BaseModel):
    code: str = Field(min_length=1, max_length=64)


class TwoFactorConfirmation(PasswordConfirmation, TwoFactorCode):
    pass


class TwoFactorOut(BaseModel):
    enabled: bool
    enabled_at: datetime | None
    recovery_codes_left: int


class TwoFactorSetupOut(BaseModel):
    secret: str
    """Base32, for typing it into the authenticator app."""
    uri: str
    """``otpauth://`` URI for the QR code; contains the secret."""


class RecoveryCodesOut(BaseModel):
    recovery_codes: list[str]


class PasskeyConfigOut(BaseModel):
    origin: str | None
    """Where passkeys work, e.g. ``https://certsilo.example.com``; None: not available."""


class PasskeyOut(ORM):
    id: uuid.UUID
    name: str
    created_at: datetime
    last_used_at: datetime | None


class IdentityConfirmation(PasswordConfirmation):
    code: str | None = Field(default=None, max_length=64)
    """TOTP or recovery code; required if the user has two-factor authentication."""


class PasswordChange(IdentityConfirmation):
    new_password: str = Field(min_length=12, max_length=1024)


class PasskeyLogin(BaseModel):
    credential: dict[str, Any]
    """JSON of the ``PublicKeyCredential`` from the browser."""


class PasskeyCreate(PasskeyLogin):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


# --- Users -------------------------------------------------------------------


class ManagedUserOut(UserOut):
    is_active: bool
    passkey_count: int = 0
    created_at: datetime


class UserPasswordReset(IdentityConfirmation):
    new_password: str = Field(min_length=12, max_length=1024)


class UserCreate(UserPasswordReset):
    username: str = Field(max_length=100, pattern=r"^[A-Za-z0-9][A-Za-z0-9._@+-]*$")
    role: Role


class UserRoleUpdate(IdentityConfirmation):
    role: Role


class UserActiveUpdate(IdentityConfirmation):
    active: bool


# --- Deploy tokens -------------------------------------------------------------


def _future(value: datetime | None) -> datetime | None:
    if value is not None and value <= datetime.now(UTC):
        raise ValueError("must be in the future")
    return value


#: Lowercase, because the audit log is searched for lowercase actors.
DeployTokenName = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, to_lower=True, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$"
    ),
]
#: Addresses or CIDR ranges of the host, e.g. 192.0.2.10 or 10.0.0.0/24. Empty: any address.
AllowedCidrs = Annotated[
    list[Annotated[str, AfterValidator(lambda v: str(ip_network(v.strip())))]],
    Field(max_length=50),
    AfterValidator(lambda v: list(dict.fromkeys(v))),
]
TokenExpiry = Annotated[AwareDatetime | None, AfterValidator(_future)]


class DeployTokenCreate(IdentityConfirmation):
    certificate_id: uuid.UUID
    name: DeployTokenName
    allowed_cidrs: AllowedCidrs = []
    expires_at: TokenExpiry = None


class DeployTokenUpdate(IdentityConfirmation):
    """Omitted fields are kept."""

    # Not nullable; the defaults only stand for "omitted".
    name: DeployTokenName = ""
    allowed_cidrs: AllowedCidrs = []
    expires_at: TokenExpiry = None
    """``null`` removes it."""


class DeployTokenOut(ORM):
    id: uuid.UUID
    certificate_id: uuid.UUID | None
    """``null``: the certificate was deleted."""
    name: str
    allowed_cidrs: list[str]
    expires_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime
    last_seen_at: datetime | None
    state: Literal["waiting", "current", "outdated", "expired", "revoked"]
    """``waiting``: the host has not reported a certificate yet."""


class DeployTokenSettings(BaseModel):
    proxy_configured: bool
    """False: behind a reverse proxy, every host has the address of the proxy."""


class DeployTokenCreated(DeployTokenOut):
    token: str
    """Shown only once."""


# --- Deploy targets (SSH) --------------------------------------------------------

#: Host name or IP address, without port.
TargetHost = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        to_lower=True,
        max_length=253,
        pattern=r"^[A-Za-z0-9_:][A-Za-z0-9_.:-]*$",
    ),
]
TargetPort = Annotated[int, Field(ge=1, le=65535)]


def _not_root(value: str) -> str:
    if value == "root":
        raise ValueError("must be an account of its own, not root")
    return value


TargetUser = Annotated[
    str,
    StringConstraints(strip_whitespace=True, max_length=32, pattern=r"^[a-z_][a-z0-9_.-]*$"),
    AfterValidator(_not_root),
]
HostKey = Annotated[str, Field(max_length=4096), AfterValidator(parse_host_key)]


class DeployTargetCreate(IdentityConfirmation):
    certificate_id: uuid.UUID
    name: DeployTokenName
    host: TargetHost
    port: TargetPort = 22
    username: TargetUser = "certsilo-pull"
    host_key: HostKey
    """Public key of the SSH server, e.g. from ``/etc/ssh/ssh_host_ed25519_key.pub``."""


class DeployTargetUpdate(IdentityConfirmation):
    """Omitted fields are kept."""

    # Not nullable; the defaults only stand for "omitted".
    name: DeployTokenName = ""
    host: TargetHost = ""
    port: TargetPort = 22
    username: TargetUser = ""
    host_key: HostKey = ""
    enable: bool = False
    """Enable it again. To disable it, use ``/disable``."""


class DeployTargetOut(ORM):
    id: uuid.UUID
    certificate_id: uuid.UUID
    name: str
    host: str
    port: int
    username: str
    host_key: str
    host_key_fingerprint: str
    authorized_keys: str
    """The line that the account on the host needs. Not secret."""
    created_at: datetime
    last_run_at: datetime | None
    last_seen_at: datetime | None
    last_error: str | None
    state: Literal["waiting", "current", "outdated", "disabled"]


class DeployTargetSettings(BaseModel):
    allow_hosts: list[str]
    """CERTSILO_SSH_ALLOW_HOSTS. Empty: targets cannot be created."""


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


class AppVersion(BaseModel):
    version: str | None
    """None: not running from an image."""


class SystemOverview(BaseModel):
    components: list[SystemComponent]
