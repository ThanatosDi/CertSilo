"""Celery tasks. Task args are IDs only — never secrets (they sit in Redis)."""

import logging
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import or_, select

from certsilo.audit import SYSTEM, Auditor
from certsilo.config import get_settings
from certsilo.crypto import context_for, get_cipher
from certsilo.db import SessionLocal
from certsilo.lego.runner import LegoRunRequest, certificate_file, read_not_after, run_lego
from certsilo.models import Certificate, CertificateStatus
from certsilo.secrets.base import SecretBackendError
from certsilo.secrets.resolver import resolve_dns_env
from certsilo.worker.celery_app import celery_app

log = logging.getLogger(__name__)

ISSUE_ACTION = "certificate.issue"


def _audit_issue(session, cert: Certificate, force: bool, error: str | None = None) -> None:
    detail = {"name": cert.name, "domains": cert.domains, "force": force}
    if error:
        detail["error"] = error[:500]
    Auditor(session=session, actor_name=SYSTEM).record(
        ISSUE_ACTION,
        target_type="certificate",
        target_id=cert.id,
        success=error is None,
        detail=detail,
    )


@celery_app.task(name="certsilo.worker.tasks.obtain_certificate")
def obtain_certificate(certificate_id: str, force: bool = False) -> str:
    """Issue or renew one certificate (lego v5 ``run`` handles both)."""
    settings = get_settings()
    cipher = get_cipher()

    with SessionLocal() as session:
        cert = session.get(Certificate, uuid.UUID(certificate_id))
        if cert is None:
            return "missing"
        account = cert.acme_account
        cert.last_run_at = datetime.now(UTC)
        try:
            dns_env = resolve_dns_env(cipher, cert.dns_provider)
        except SecretBackendError as exc:
            cert.status, cert.last_error = CertificateStatus.FAILED, f"secret: {exc}"
            _audit_issue(session, cert, force, cert.last_error)
            session.commit()
            return "failed"

        eab_hmac = (
            cipher.decrypt(
                account.eab_hmac_ciphertext,
                context_for("acme_accounts", account.id, "eab_hmac"),
            )
            if account.eab_hmac_ciphertext
            else None
        )
        req = LegoRunRequest(
            account_id=str(account.id),
            email=account.email,
            server=account.server,
            cert_name=cert.name,
            domains=cert.domains,
            dns_provider=cert.dns_provider.lego_provider,
            key_type=cert.key_type,
            eab_kid=account.eab_kid,
            renew_force=force,
        )
        result = run_lego(settings, req, dns_env, eab_hmac)
        del dns_env, eab_hmac

        if not result.ok:
            cert.status = CertificateStatus.FAILED
            cert.last_error = result.error_summary()
            _audit_issue(session, cert, force, cert.last_error)
            session.commit()
            # TODO: notify (email / Slack / webhook)
            return "failed"

        cert.not_after = read_not_after(certificate_file(settings, req.account_id, cert.name))
        cert.status, cert.last_error = CertificateStatus.VALID, None
        _audit_issue(session, cert, force)
        session.commit()
        return "ok"


@celery_app.task(name="certsilo.worker.tasks.scan_renewals")
def scan_renewals() -> int:
    settings = get_settings()
    due = datetime.now(UTC) + timedelta(days=settings.renew_before_days)
    with SessionLocal() as session:
        ids = session.scalars(
            select(Certificate.id).where(
                or_(
                    Certificate.not_after.is_(None),
                    Certificate.not_after <= due,
                    Certificate.status == CertificateStatus.FAILED,
                ),
            )
        ).all()
    for cert_id in ids:
        obtain_certificate.delay(str(cert_id))
    log.info("scan_renewals queued %d certificates", len(ids))
    return len(ids)
