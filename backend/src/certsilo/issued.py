"""The certificates on disk that are in use, as opposed to what the database asks for."""

import logging

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from certsilo.config import Settings
from certsilo.lego.runner import certificate_file, read_certificate
from certsilo.models import AcmeAccount, Certificate, CertificateStatus

log = logging.getLogger(__name__)


def issuing_account(session: Session, settings: Settings, cert: Certificate) -> AcmeAccount | None:
    """The account the certificate on disk was issued with; None if there is no certificate."""
    # Another one than cert.acme_account if that was changed and the reissue has not succeeded.
    others = session.scalars(select(AcmeAccount).where(AcmeAccount.id != cert.acme_account_id))
    for account in (cert.acme_account, *others):
        if certificate_file(settings, str(account.id), cert.name).exists():
            return account
    return None


def record_missing_fingerprints(session: Session, settings: Settings) -> None:
    """For certificates issued before ``fingerprint`` and ``issued_at`` existed.

    Not part of the migration, which only knows the database. Call it before the worker starts.
    """
    certificates = session.scalars(
        select(Certificate).where(
            Certificate.fingerprint.is_(None),
            Certificate.not_after.is_not(None),
            # Its files may still be there, if they could not be deleted.
            Certificate.status != CertificateStatus.REVOKED,
        )
    ).all()
    for cert in certificates:
        account = issuing_account(session, settings, cert)
        if account is None:
            log.warning("the files of certificate %r are missing", cert.name)
            continue
        try:
            issued = read_certificate(certificate_file(settings, str(account.id), cert.name))
        except (OSError, ValueError) as exc:
            log.warning("could not read the file of certificate %r: %s", cert.name, exc)
            continue
        session.execute(
            update(Certificate)
            .where(Certificate.id == cert.id, Certificate.fingerprint.is_(None))
            .values(
                fingerprint=issued.fingerprint,
                issued_at=issued.not_before,
                # Unchanged: it tells how long a pending issuance has been running.
                updated_at=Certificate.updated_at,
            )
        )
    session.commit()
