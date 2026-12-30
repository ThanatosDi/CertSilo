"""Tokens with which a host downloads one certificate and its private key.

- Like sessions: 32 random bytes, of which the database only has the SHA-256. A prefix makes
  them recognisable, e.g. for secret scanners.
- Revoking is final and keeps the row, so that further use of the token is noticed.
- Refused requests are recorded once per token, reason and hour: a host retries forever.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import timedelta
from ipaddress import IPv6Address, ip_address, ip_network

from cryptography import x509
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from certsilo.audit import Auditor
from certsilo.auth import as_utc, now
from certsilo.config import Settings
from certsilo.issued import issuing_account
from certsilo.lego.runner import certificate_file, fingerprint
from certsilo.models import AuditLog, Certificate, CertificateStatus, DeployToken

PREFIX = "certsilo_deploy_"
TARGET = "deploy_token"
DOWNLOAD_ACTION = "deploy_token.download"
_TOKEN = re.compile(re.escape(PREFIX) + r"[A-Za-z0-9_-]{43}")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")

_REFUSAL_INTERVAL = timedelta(hours=1)
# Write last_seen_at at most this often, unless the reported certificate has changed.
_SEEN_INTERVAL = timedelta(minutes=5)

# lego writes the certificate before its key, and neither atomically.
READ_ATTEMPTS = 5
READ_INTERVAL_SECONDS = 0.3


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def generate() -> tuple[str, str]:
    """The token, to show once, and the hash to store."""
    token = PREFIX + secrets.token_urlsafe(32)
    return token, _hash(token)


def find(session: Session, token: str) -> DeployToken | None:
    """Also returns revoked and expired ones, see ``refusal``."""
    if not _TOKEN.fullmatch(token):
        return None
    return session.scalar(select(DeployToken).where(DeployToken.token_hash == _hash(token)))


def has_unrevoked(session: Session, certificate_id: uuid.UUID) -> bool:
    """Expired ones count: they can be extended."""
    return (
        session.scalar(
            select(DeployToken.id)
            .where(DeployToken.certificate_id == certificate_id, DeployToken.revoked_at.is_(None))
            .limit(1)
        )
        is not None
    )


def _ip_allowed(token: DeployToken, ip: str | None) -> bool:
    if not token.allowed_cidrs:
        return True
    try:
        address = ip_address(ip or "")
    except ValueError:
        return False
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return any(address in ip_network(cidr) for cidr in token.allowed_cidrs)


def refusal(token: DeployToken, ip: str | None) -> str | None:
    """Why the token must not be used; None if it may."""
    if token.revoked_at is not None:
        return "revoked"
    if token.expires_at is not None and as_utc(token.expires_at) <= now():
        return "expired"
    if not _ip_allowed(token, ip):
        return "address not allowed"
    return None


def auditor(session: Session, token: DeployToken, ip: str | None) -> Auditor:
    # User names have no colon, so this cannot be taken for one.
    return Auditor(session=session, actor_name=f"deploy:{token.name}", ip=ip)


def record_refusal(session: Session, token: DeployToken, ip: str | None, reason: str) -> None:
    recent = select(AuditLog.id).where(
        AuditLog.target_type == TARGET,
        AuditLog.target_id == str(token.id),
        AuditLog.action == DOWNLOAD_ACTION,
        AuditLog.success.is_(False),
        AuditLog.detail["reason"].as_string() == reason,
        AuditLog.created_at >= now() - _REFUSAL_INTERVAL,
    )
    if session.scalar(recent.limit(1)) is None:
        auditor(session, token, ip).record(
            DOWNLOAD_ACTION,
            target_type=TARGET,
            target_id=token.id,
            success=False,
            detail={"reason": reason},
        )
        session.commit()


def parse_if_none_match(header: str | None) -> str | None:
    """The fingerprint of the certificate that the host uses; None if it sent no valid one."""
    for entry in (header or "").split(","):
        value = entry.strip().removeprefix("W/").strip('"').lower()
        if _FINGERPRINT.fullmatch(value):
            return value
    return None


def record_seen(session: Session, token: DeployToken, reported: str | None) -> None:
    current = now()
    changed = reported is not None and reported != token.reported_fingerprint
    if changed:
        token.reported_fingerprint = reported
    if (
        changed
        or token.last_seen_at is None
        or current - as_utc(token.last_seen_at) >= _SEEN_INTERVAL
    ):
        token.last_seen_at = current
        session.commit()


@dataclass(frozen=True)
class Bundle:
    fingerprint: str
    pem: bytes  # certificate chain, then the private key


class NotIssuedError(Exception):
    pass


class FilesNotReadyError(Exception):
    """Certificate and key do not belong together, or cannot be read."""


def _read_bundle(settings: Settings, account_id: uuid.UUID, name: str) -> Bundle | None:
    file = certificate_file(settings, str(account_id), name)
    try:
        chain = file.read_bytes()
        key_pem = file.with_name(f"{name}.key").read_bytes()
        cert = x509.load_pem_x509_certificate(chain)
        key = load_pem_private_key(key_pem, None)
    except (OSError, ValueError, TypeError):  # TypeError: the key has a password
        return None
    form = (Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    if cert.public_key().public_bytes(*form) != key.public_key().public_bytes(*form):
        return None
    return Bundle(fingerprint(cert), chain.rstrip() + b"\n" + key_pem.rstrip() + b"\n")


def load_bundle(session: Session, settings: Settings, cert: Certificate) -> Bundle:
    """The certificate in use, also while a new one is pending or has failed.

    Never takes the issuance lock: a renewal that starts meanwhile would be skipped.
    """
    for attempt in range(READ_ATTEMPTS):
        if attempt:
            time.sleep(READ_INTERVAL_SECONDS)
        session.refresh(cert)
        account = None
        if cert.status != CertificateStatus.REVOKED:  # its files may still be there
            account = issuing_account(session, settings, cert)
        session.commit()  # no open transaction while reading and waiting
        if account is None:
            raise NotIssuedError
        if bundle := _read_bundle(settings, account.id, cert.name):
            return bundle
    raise FilesNotReadyError
