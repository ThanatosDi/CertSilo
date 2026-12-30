"""Database models.

Encrypted columns hold ``certsilo.crypto`` ciphertext bound to ``table:id:field``.
Primary keys are client-side UUIDs so the context is known before INSERT.
"""

from __future__ import annotations

import base64
import enum
import hashlib
import uuid
from datetime import UTC, date, datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Date,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SystemSetting(Base):
    """Key/value store: ``kdf`` (install salt + Argon2 params), ``key_check``, ``general``."""

    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON)


class SecretManager(TimestampMixin, Base):
    """An external secret manager configured from the Web UI (1Password, GCP, ...)."""

    __tablename__ = "secret_managers"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    type: Mapped[str] = mapped_column(String(50))
    # JSON of the backend's Credentials model, encrypted; context secret_managers:{id}:credentials
    credentials_ciphertext: Mapped[str] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(default=True)
    # When the credentials stop working, entered by the user: a PAT cannot read its own expiry.
    expires_on: Mapped[date | None] = mapped_column(Date)
    # Last reminder sent for ``expires_on``: one of ``EXPIRY_REMINDER_DAYS``.
    expiry_notified_days: Mapped[int | None]
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_status: Mapped[str | None] = mapped_column(Text)


class DnsProvider(TimestampMixin, Base):
    """lego DNS provider + where its credentials live.

    ``fields`` maps a lego env var name to either
    ``{"ciphertext": "..."}`` (fernet, context dns_providers:{id}:{ENV}) or
    ``{"ref": "op://..."}`` (external secret manager).
    """

    __tablename__ = "dns_providers"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    lego_provider: Mapped[str] = mapped_column(String(50))  # e.g. "cloudflare"
    # NULL => fernet (stored in DB). RESTRICT: a manager in use cannot be deleted.
    secret_manager_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("secret_managers.id", ondelete="RESTRICT")
    )
    fields: Mapped[dict] = mapped_column(JSON, default=dict)

    secret_manager: Mapped[SecretManager | None] = relationship()


class AcmeAccount(TimestampMixin, Base):
    __tablename__ = "acme_accounts"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(255))
    # lego server shortcode (letsencrypt, letsencrypt-staging, zerossl, ...) or directory URL
    server: Mapped[str] = mapped_column(String(255), default="letsencrypt")
    eab_kid: Mapped[str | None] = mapped_column(String(255))
    eab_hmac_ciphertext: Mapped[str | None] = mapped_column(Text)


class CertificateStatus(enum.StrEnum):
    DRAFT = "draft"  # created for a dry run, never issued; the renewal scan skips it
    PENDING = "pending"
    VALID = "valid"
    FAILED = "failed"
    REVOKED = "revoked"  # its files are deleted; not issued again unless requested


class Certificate(TimestampMixin, Base):
    __tablename__ = "certificates"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), unique=True)  # lego --cert.name
    domains: Mapped[list[str]] = mapped_column(JSON)
    key_type: Mapped[str] = mapped_column(String(20), default="EC384")
    acme_account_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("acme_accounts.id"))
    # None: the DNS provider was deleted; the certificate can no longer be renewed.
    dns_provider_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("dns_providers.id"))
    status: Mapped[CertificateStatus] = mapped_column(
        Enum(CertificateStatus, native_enum=False), default=CertificateStatus.PENDING
    )
    not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Of the certificate in use: SHA-256 of its DER form, lowercase hex. None: there is none.
    fingerprint: Mapped[str | None] = mapped_column(String(64))
    issued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)

    # Last dry run (staging CA, result discarded): pending / passed / failed.
    dry_run_status: Mapped[str | None] = mapped_column(String(10))
    dry_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    dry_run_error: Mapped[str | None] = mapped_column(Text)

    acme_account: Mapped[AcmeAccount] = relationship()
    dns_provider: Mapped[DnsProvider | None] = relationship()
    deploy_tokens: Mapped[list[DeployToken]] = relationship(
        back_populates="certificate", lazy="selectin", passive_deletes=True
    )
    deploy_targets: Mapped[list[DeployTarget]] = relationship(
        back_populates="certificate",
        lazy="selectin",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    @property
    def deploy_total(self) -> int:
        """Hosts that can download it or to which it is sent."""
        inactive = ("revoked", "expired", "disabled")
        return sum(t.state not in inactive for t in (*self.deploy_tokens, *self.deploy_targets))

    @property
    def deploy_current(self) -> int:
        """Those of them that use the current certificate."""
        return sum(t.state == "current" for t in (*self.deploy_tokens, *self.deploy_targets))


class DeployToken(Base):
    """Lets one host download one certificate and its private key (``certsilo.deploy_tokens``)."""

    __tablename__ = "deploy_tokens"
    __table_args__ = (
        # The name can be used again after revoking, e.g. to replace a token.
        Index(
            "uq_deploy_tokens_certificate_id_name",
            "certificate_id",
            "name",
            unique=True,
            postgresql_where=text("revoked_at IS NULL"),
            sqlite_where=text("revoked_at IS NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    # None: the certificate was deleted. Only possible once the token is revoked.
    certificate_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("certificates.id", ondelete="SET NULL"), index=True
    )
    name: Mapped[str] = mapped_column(String(64))  # of the host; lowercase
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)  # SHA-256
    allowed_cidrs: Mapped[list[str]] = mapped_column(JSON, default=list)  # empty: from anywhere
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Of the certificate that the host uses, as it says; see Certificate.fingerprint.
    reported_fingerprint: Mapped[str | None] = mapped_column(String(64))
    # Fingerprint of the certificate about which the users were told that the host lacks it.
    stale_notified: Mapped[str | None] = mapped_column(String(64))
    # Last reminder sent for expires_at, see EXPIRY_REMINDER_DAYS.
    expiry_notified_days: Mapped[int | None]

    certificate: Mapped[Certificate | None] = relationship(back_populates="deploy_tokens")

    @property
    def state(self) -> str:
        if self.revoked_at is not None:
            return "revoked"
        if self.expires_at is not None:
            expires = self.expires_at
            if expires.tzinfo is None:  # SQLite
                expires = expires.replace(tzinfo=UTC)
            if expires <= datetime.now(UTC):
                return "expired"
        return _host_state(self)


class DeployTarget(TimestampMixin, Base):
    """A host to which one certificate is sent over SSH (``certsilo.deploy_targets``)."""

    __tablename__ = "deploy_targets"
    __table_args__ = (
        UniqueConstraint("certificate_id", "name", name="uq_deploy_targets_certificate_id_name"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    certificate_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("certificates.id", ondelete="CASCADE")
    )
    name: Mapped[str] = mapped_column(String(64))  # of the host; lowercase
    host: Mapped[str] = mapped_column(String(253))
    port: Mapped[int]
    username: Mapped[str] = mapped_column(String(32))
    host_key: Mapped[str] = mapped_column(Text)  # "type base64", entered by the administrator
    public_key: Mapped[str] = mapped_column(Text)
    private_key_ciphertext: Mapped[str] = mapped_column(Text)
    enabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # None: disabled
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # it answered
    last_error: Mapped[str | None] = mapped_column(Text)
    # Like those of DeployToken.
    reported_fingerprint: Mapped[str | None] = mapped_column(String(64))
    stale_notified: Mapped[str | None] = mapped_column(String(64))

    certificate: Mapped[Certificate] = relationship(back_populates="deploy_targets")

    @property
    def state(self) -> str:
        return _host_state(self) if self.enabled_at is not None else "disabled"

    @property
    def host_key_fingerprint(self) -> str:
        """As shown by ``ssh-keygen -l``."""
        digest = hashlib.sha256(base64.b64decode(self.host_key.split()[1])).digest()
        return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")

    @property
    def authorized_keys(self) -> str:
        """The line for the host: the key can only start this program."""
        conf = f"/etc/certsilo-pull/{self.certificate.name}.conf"
        command = f"/usr/local/bin/certsilo-pull receive {conf}"
        return f'restrict,command="{command}" {self.public_key} certsilo'


def _host_state(host: DeployToken | DeployTarget) -> str:
    if host.reported_fingerprint is None:
        return "waiting"  # has not applied any certificate yet
    current = host.certificate and host.certificate.fingerprint == host.reported_fingerprint
    return "current" if current else "outdated"


class NotificationChannel(TimestampMixin, Base):
    """Where to send notifications: one Apprise URL, which contains the credentials."""

    __tablename__ = "notification_channels"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    service: Mapped[str] = mapped_column(String(100))  # shown instead of the URL
    # Encrypted; context notification_channels:{id}:url
    url_ciphertext: Mapped[str] = mapped_column(Text)
    events: Mapped[list[str]] = mapped_column(JSON)  # certsilo.notifications.Event values
    enabled: Mapped[bool] = mapped_column(default=True)
    last_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_status: Mapped[str | None] = mapped_column(Text)


# --- Auth ----------------------------------------------------------------------


class Role(enum.StrEnum):
    """Each one may do everything that the ones after it may."""

    ADMIN = "admin"
    OPERATOR = "operator"  # certificates and ACME accounts
    VIEWER = "viewer"  # read only

    def includes(self, other: Role) -> bool:
        order = list(Role)
        return order.index(self) <= order.index(other)


class User(TimestampMixin, Base):
    """A Web UI / API user. The first one is created with the ``certsilo user`` CLI."""

    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    username: Mapped[str] = mapped_column(String(100), unique=True)  # stored lowercase
    password_hash: Mapped[str] = mapped_column(String(255))  # Argon2id (argon2-cffi)
    # A ``Role``. No default, so that none is given by accident.
    role: Mapped[str] = mapped_column(String(20))
    is_active: Mapped[bool] = mapped_column(default=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Encrypted; context users:{id}:totp_secret. Set but not in effect while totp_enabled_at
    # is NULL (setup not finished).
    totp_secret_ciphertext: Mapped[str | None] = mapped_column(Text)
    totp_enabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Time step of the last accepted code, so that no code works twice.
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)

    @property
    def two_factor_enabled(self) -> bool:
        return self.totp_enabled_at is not None


class RecoveryCode(Base):
    """Replaces a TOTP code once, e.g. if the phone is lost; deleted when used."""

    __tablename__ = "recovery_codes"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    code_hash: Mapped[str] = mapped_column(String(64))  # SHA-256


class Passkey(Base):
    """A WebAuthn credential, to sign in without a password. Holds no secret."""

    __tablename__ = "passkeys"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(100))
    credential_id: Mapped[bytes] = mapped_column(LargeBinary, unique=True)
    public_key: Mapped[bytes] = mapped_column(LargeBinary)  # COSE
    # Stays 0 for passkeys that are synchronised between devices.
    sign_count: Mapped[int] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    user: Mapped[User] = relationship()


class UsedPasskeyChallenge(Base):
    """Kept until the challenge expires, so that no response is accepted twice."""

    __tablename__ = "used_passkey_challenges"

    challenge_hash: Mapped[str] = mapped_column(String(64), primary_key=True)  # SHA-256
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class UserSession(Base):
    """Server-side login session. The cookie holds a random token; only its SHA-256 is stored."""

    __tablename__ = "user_sessions"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ip: Mapped[str | None] = mapped_column(String(45))
    user_agent: Mapped[str | None] = mapped_column(String(255))

    user: Mapped[User] = relationship()


# --- Audit log -------------------------------------------------------------------


class AuditLog(Base):
    """Record of who did what, deleted after ``audit_retention_days``.

    ``detail`` must never contain secret values.
    """

    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_created_at", "created_at"),
        Index("ix_audit_logs_target", "target_type", "target_id"),
        # Login throttling: recent failures per username / per IP.
        Index("ix_audit_logs_action_actor", "action", "actor"),
        Index("ix_audit_logs_action_ip", "action", "ip"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    # Python-side default: PostgreSQL now() is the transaction start, identical for every row
    # written in one transaction, which would make ordering ambiguous.
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), server_default=func.now()
    )
    # NULL for system / CLI actions and failed logins; kept when the user is deleted.
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    # Username snapshot, "system" (worker) or "cli"; the attempted username for failed logins.
    actor: Mapped[str] = mapped_column(String(100))
    action: Mapped[str] = mapped_column(String(64))  # e.g. certificate.create
    target_type: Mapped[str | None] = mapped_column(String(64))
    target_id: Mapped[str | None] = mapped_column(String(64))
    success: Mapped[bool] = mapped_column(default=True)
    ip: Mapped[str | None] = mapped_column(String(45))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
