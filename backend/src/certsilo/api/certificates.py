import logging
import shutil
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from certsilo.api.deps import AuditDep, CipherDep, CurrentUser, SessionDep, SettingsDep
from certsilo.config import Settings
from certsilo.crypto import context_for
from certsilo.deploy_targets import has_enabled
from certsilo.deploy_tokens import has_unrevoked
from certsilo.issued import issuing_account
from certsilo.lego.runner import (
    CA_SHORTCODES,
    account_path,
    certificate_file,
    check_ca,
    colliding_names,
    remove_certificate_files_everywhere,
    revoke_with_lego,
)
from certsilo.models import AcmeAccount, Certificate, CertificateStatus, DnsProvider, Role
from certsilo.schemas import (
    REVOCATION_REASONS,
    AcmeAccountCreate,
    AcmeAccountOut,
    CertificateCreate,
    CertificateOut,
    CertificateRevoke,
    CertificateUpdate,
)
from certsilo.url_guard import BlockedUrlError
from certsilo.worker.lock import issuance_lock
from certsilo.worker.tasks import PROVIDER_DELETED, dry_run_certificate, obtain_certificate

log = logging.getLogger(__name__)
router = APIRouter(tags=["certificates"])

ISSUING = "issuance is in progress; try again when it has finished"
HAS_DEPLOY_TOKENS = "hosts can still download this certificate; revoke its deploy tokens first"
HAS_DEPLOY_TARGETS = "this certificate is sent to hosts over SSH; disable its SSH targets first"
DOMAINS_ADMIN_ONLY = (
    "only administrators can change the domains while the certificate has deploy tokens"
)
NOT_QUEUED = "could not queue the issuance; it is retried by the daily scan"


def _check_ca(settings: Settings, server: str) -> None:
    try:
        check_ca(settings, server)
    except BlockedUrlError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"ACME server: {exc}") from exc


@router.get("/acme-accounts", response_model=list[AcmeAccountOut])
def list_accounts(session: SessionDep):
    return session.scalars(select(AcmeAccount).order_by(AcmeAccount.email)).all()


@router.post("/acme-accounts", response_model=AcmeAccountOut, status_code=201)
def create_account(
    body: AcmeAccountCreate,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    """Only administrators may use another CA than the known ones: this server connects to it."""
    if body.server not in CA_SHORTCODES:
        if "://" not in body.server:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "unknown CA")
        if not Role(user.role).includes(Role.ADMIN):
            raise HTTPException(
                status.HTTP_403_FORBIDDEN, "only administrators can use a custom CA"
            )
        _check_ca(settings, body.server)
    account_id = uuid.uuid4()
    account = AcmeAccount(
        id=account_id,
        email=body.email,
        server=body.server,
        eab_kid=body.eab_kid,
        eab_hmac_ciphertext=cipher.encrypt(
            body.eab_hmac, context_for("acme_accounts", account_id, "eab_hmac")
        )
        if body.eab_hmac
        else None,
    )
    session.add(account)
    audit.record(
        "acme_account.create",
        target_type="acme_account",
        target_id=account_id,
        detail={"email": body.email, "server": body.server, "eab": bool(body.eab_kid)},
    )
    session.commit()
    return account


@router.delete("/acme-accounts/{account_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_account(
    account_id: uuid.UUID, session: SessionDep, settings: SettingsDep, audit: AuditDep
):
    """Forget the account and delete its key. The account at the CA is not deactivated."""
    account = session.get(AcmeAccount, account_id)
    if account is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "ACME account not found")
    if session.scalar(select(Certificate.id).where(Certificate.acme_account_id == account_id)):
        raise HTTPException(status.HTTP_409_CONFLICT, "ACME account is used by certificates")
    # Certificates moved to another account keep their files here until they are reissued.
    for name in session.scalars(select(Certificate.name)):
        if certificate_file(settings, str(account_id), name).exists():
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"the current files of certificate {name!r} belong to this ACME account "
                "until it has been reissued with its new one",
            )
    session.delete(account)
    audit.record(
        "acme_account.delete",
        target_type="acme_account",
        target_id=account_id,
        detail={"email": account.email, "server": account.server},
    )
    session.commit()
    # Only now: if the commit failed, the account would still exist, but without its key.
    directory = account_path(settings, str(account_id))
    try:
        if directory.exists():
            shutil.rmtree(directory)
    except OSError:
        log.warning("could not delete the files of ACME account %s", account_id, exc_info=True)


@router.get("/certificates", response_model=list[CertificateOut])
def list_certificates(session: SessionDep):
    return session.scalars(select(Certificate).order_by(Certificate.name)).all()


@router.post("/certificates", response_model=CertificateOut, status_code=201)
def create_certificate(
    body: CertificateCreate, session: SessionDep, settings: SettingsDep, audit: AuditDep
):
    if session.scalar(select(Certificate.id).where(Certificate.name == body.name)):
        raise HTTPException(
            status.HTTP_409_CONFLICT, f"a certificate named {body.name!r} already exists"
        )
    other = session.scalar(
        select(Certificate.name).where(Certificate.name.in_(colliding_names(body.name))).limit(1)
    )
    if other:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"the files of {body.name!r} would overwrite those of the certificate {other!r}",
        )
    if session.get(AcmeAccount, body.acme_account_id) is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "unknown ACME account")
    if session.get(DnsProvider, body.dns_provider_id) is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "unknown DNS provider")
    cert = Certificate(id=uuid.uuid4(), **body.model_dump(exclude={"dry_run"}))
    if body.dry_run:
        cert.status, cert.dry_run_status = CertificateStatus.DRAFT, "pending"
    session.add(cert)
    audit.record(
        "certificate.create",
        target_type="certificate",
        target_id=cert.id,
        detail={"name": cert.name, "domains": cert.domains, "dry_run": body.dry_run},
    )
    session.flush()  # the name is ours now, so any files are left from a deleted certificate
    _remove_old_files(settings, cert)
    session.commit()
    (dry_run_certificate if body.dry_run else obtain_certificate).delay(str(cert.id))
    return cert


def _remove_old_files(settings: Settings, cert: Certificate) -> None:
    """Any that revoking or deleting could not remove: lego would take them for the current ones."""
    try:
        remove_certificate_files_everywhere(settings, cert.name)
    except OSError as exc:
        log.exception("could not delete the old files of certificate %r", cert.name)
        raise HTTPException(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            f"the files of the previous certificate could not be deleted: {exc.strerror}",
        ) from exc


def _is_running(cert: Certificate, settings: Settings) -> bool:
    """A task is probably working on it. Time-limited, in case the task was lost."""
    if CertificateStatus.PENDING not in (cert.status, cert.dry_run_status):
        return False
    since = cert.updated_at
    if since.tzinfo is None:  # SQLite
        since = since.replace(tzinfo=UTC)
    return datetime.now(UTC) - since < timedelta(seconds=settings.lego_timeout_seconds + 60)


def _locked_row(session: SessionDep, cert_id: uuid.UUID) -> Certificate:
    """Until the commit, no deploy token can be created for it."""
    cert = session.get(Certificate, cert_id, with_for_update=True, populate_existing=True)
    if cert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "certificate not found")
    return cert


@router.patch("/certificates/{cert_id}", response_model=CertificateOut)
def update_certificate(
    cert_id: uuid.UUID,
    body: CertificateUpdate,
    session: SessionDep,
    user: CurrentUser,
    settings: SettingsDep,
    audit: AuditDep,
):
    """Change the settings of a certificate; its name is fixed.

    New domains, key type or ACME account need a new certificate, which is requested at once
    (not for a draft or a revoked one). The current one stays in place until that succeeds.
    A new DNS provider alone takes effect at the next issuance or renewal.
    Only administrators may change the domains while hosts can download the certificate.
    """
    # Held until the commit: a running issuance would otherwise finish with the old settings
    # and report them as valid.
    with issuance_lock(session.get_bind(), cert_id) as locked:
        cert = _locked_row(session, cert_id)
        if not locked or _is_running(cert, settings):
            raise HTTPException(status.HTTP_409_CONFLICT, ISSUING)

        changes: dict[str, object] = {}
        reissue = False
        if body.domains is not None and body.domains != cert.domains:
            reissue = set(body.domains) != set(cert.domains)
            if (
                reissue
                and not Role(user.role).includes(Role.ADMIN)
                and (has_unrevoked(session, cert_id) or has_enabled(session, cert_id))
            ):
                raise HTTPException(status.HTTP_403_FORBIDDEN, DOMAINS_ADMIN_ONLY)
            cert.domains = changes["domains"] = body.domains
        if body.key_type is not None and body.key_type != cert.key_type:
            reissue = True
            cert.key_type = changes["key_type"] = body.key_type
        if body.acme_account_id is not None and body.acme_account_id != cert.acme_account_id:
            account = session.get(AcmeAccount, body.acme_account_id)
            if account is None:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "unknown ACME account")
            reissue = True
            cert.acme_account_id = account.id
            changes["acme_account"] = {"email": account.email, "server": account.server}
        if body.dns_provider_id is not None and body.dns_provider_id != cert.dns_provider_id:
            provider = session.get(DnsProvider, body.dns_provider_id)
            if provider is None:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "unknown DNS provider")
            cert.dns_provider_id = provider.id
            changes["dns_provider"] = provider.name
        if not changes:
            return cert

        reissue = reissue and cert.status not in (
            CertificateStatus.DRAFT,
            CertificateStatus.REVOKED,
        )
        if reissue:
            if cert.dns_provider_id is None:
                raise HTTPException(status.HTTP_409_CONFLICT, PROVIDER_DELETED)
            cert.status, cert.last_error = CertificateStatus.PENDING, None
        # That result was for the previous settings.
        cert.dry_run_status = cert.dry_run_at = cert.dry_run_error = None
        audit.record(
            "certificate.update",
            target_type="certificate",
            target_id=cert_id,
            detail={"name": cert.name, **changes, "reissue": reissue},
        )
        session.commit()
    if reissue:  # after the lock is released, or the task could be skipped
        _queue_issuance(session, cert)
    return cert


def _queue_issuance(session: SessionDep, cert: Certificate, *, force: bool = False) -> str | None:
    """The task id; None if it could not be queued, which is saved as a failed issuance."""
    try:
        return obtain_certificate.delay(str(cert.id), force=force).id
    except Exception:  # Celery raises different types, depending on what is unreachable
        # The daily scan retries failed certificates, but not pending ones.
        log.exception("could not queue the issuance of certificate %s", cert.id)
        cert.status, cert.last_error = CertificateStatus.FAILED, NOT_QUEUED
        session.commit()
        return None


@router.delete("/certificates/{cert_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_certificate(
    cert_id: uuid.UUID, session: SessionDep, settings: SettingsDep, audit: AuditDep
):
    """Delete the certificate and its private key from CertSilo. It is not revoked."""
    # A renewal keeps the status of the certificate, so only the lock shows that one is running.
    with issuance_lock(session.get_bind(), cert_id) as locked:
        cert = _locked_row(session, cert_id)
        if not locked or _is_running(cert, settings):
            raise HTTPException(status.HTTP_409_CONFLICT, ISSUING)
        if has_unrevoked(session, cert_id):
            raise HTTPException(status.HTTP_409_CONFLICT, HAS_DEPLOY_TOKENS)
        if has_enabled(session, cert_id):
            raise HTTPException(status.HTTP_409_CONFLICT, HAS_DEPLOY_TARGETS)
        name = cert.name
        session.delete(cert)
        audit.record(
            "certificate.delete",
            target_type="certificate",
            target_id=cert_id,
            detail={"name": name, "domains": cert.domains},
        )
        session.commit()
        # Only now: if the commit failed, the certificate would still exist, but without its key.
        # Files that remain are deleted when a certificate with the same name is created.
        try:
            remove_certificate_files_everywhere(settings, name)
        except OSError:
            log.warning("could not delete the files of certificate %r", name, exc_info=True)


@router.post("/certificates/{cert_id}/revoke", response_model=CertificateOut)
def revoke_certificate(
    cert_id: uuid.UUID,
    body: CertificateRevoke,
    session: SessionDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    """Revoke the current certificate at its CA and delete it and its private key.

    It is not renewed any more, until it is requested again with /renew. If the files cannot be
    deleted, ``last_error`` says so and ``not_after`` is kept; revoking again retries that.
    """
    with issuance_lock(session.get_bind(), cert_id) as locked:
        cert = session.get(Certificate, cert_id)
        if cert is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "certificate not found")
        if not locked or (cert.status == CertificateStatus.PENDING and _is_running(cert, settings)):
            raise HTTPException(status.HTTP_409_CONFLICT, ISSUING)
        account = issuing_account(session, settings, cert)
        if account is None:
            raise HTTPException(status.HTTP_409_CONFLICT, "there is no issued certificate")
        _check_ca(settings, account.server)  # it may be older than this check
        session.commit()  # no open transaction while waiting for the CA

        result = revoke_with_lego(
            settings,
            str(account.id),
            account.email,
            account.server,
            cert.name,
            REVOCATION_REASONS[body.reason],
        )
        detail = {"name": cert.name, "domains": cert.domains, "reason": body.reason}
        error = None if result.ok else result.error_summary()
        if error:
            detail["error"] = error[:500]
        audit.record(
            "certificate.revoke",
            target_type="certificate",
            target_id=cert_id,
            success=error is None,
            detail=detail,
        )
        if error:
            session.commit()
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"not revoked: {error}")
        name = cert.name
        exists = select(Certificate.id).where(Certificate.id == cert_id)
        if session.scalar(exists):
            cert.status, cert.last_error = CertificateStatus.REVOKED, None
            cert.fingerprint = cert.issued_at = None
        # Saved before the files are deleted: the revocation is final, even if that fails.
        session.commit()
        error = None
        try:
            remove_certificate_files_everywhere(settings, name)
        except OSError as exc:
            log.exception("could not delete the files of revoked certificate %s", cert_id)
            error = f"revoked, but its files could not be deleted: {exc.strerror}"
        if session.scalar(exists):
            cert.last_error = error
            if error is None:
                cert.not_after = None
        session.commit()
    return cert


def _renewable(session: SessionDep, cert_id: uuid.UUID) -> Certificate:
    cert = session.get(Certificate, cert_id)
    if cert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "certificate not found")
    if cert.dns_provider_id is None:
        raise HTTPException(status.HTTP_409_CONFLICT, PROVIDER_DELETED)
    return cert


@router.post("/certificates/{cert_id}/dry-run", status_code=status.HTTP_202_ACCEPTED)
def dry_run(cert_id: uuid.UUID, session: SessionDep, settings: SettingsDep, audit: AuditDep):
    """Test the DNS-01 flow against the Let's Encrypt staging CA. The result is discarded."""
    cert = _renewable(session, cert_id)
    _start(session, settings, cert)
    cert.dry_run_status, cert.dry_run_error = "pending", None
    audit.record(
        "certificate.dry_run_request",
        target_type="certificate",
        target_id=cert_id,
        detail={"name": cert.name},
    )
    session.commit()
    return {"task_id": dry_run_certificate.delay(str(cert_id)).id}


def _start(session: SessionDep, settings: Settings, cert: Certificate) -> None:
    """Refuse if a task is working on it. Until the commit, simultaneous requests wait here."""
    session.refresh(cert, with_for_update=True)
    if _is_running(cert, settings):
        raise HTTPException(status.HTTP_409_CONFLICT, ISSUING)
    # Even if the status does not change, e.g. because the previous task was lost.
    cert.updated_at = datetime.now(UTC)


def _reset_revoked(session: SessionDep, settings: Settings, cert: Certificate) -> None:
    """Make a revoked certificate ready to be issued again."""
    # The revocation may still be deleting files; the new task would be skipped meanwhile.
    with issuance_lock(session.get_bind(), cert.id) as locked:
        if not locked:
            raise HTTPException(
                status.HTTP_409_CONFLICT, "the certificate is being revoked or issued; try again"
            )
        session.refresh(cert)
        if cert.status != CertificateStatus.REVOKED:  # requested again by someone else
            return
        _remove_old_files(settings, cert)
        cert.status, cert.not_after, cert.last_error = CertificateStatus.PENDING, None, None
        session.commit()


@router.post("/certificates/{cert_id}/renew", status_code=status.HTTP_202_ACCEPTED)
def renew_certificate(
    cert_id: uuid.UUID,
    session: SessionDep,
    settings: SettingsDep,
    audit: AuditDep,
    force: bool = False,
):
    cert = _renewable(session, cert_id)
    if cert.status == CertificateStatus.REVOKED:
        _reset_revoked(session, settings, cert)
    else:
        _start(session, settings, cert)
        cert.status = CertificateStatus.PENDING  # not_after stays: the current one is still used
        session.commit()  # before the task starts, so it cannot overwrite the task's result
    task_id = _queue_issuance(session, cert, force=force)
    audit.record(
        "certificate.renew_request",
        target_type="certificate",
        target_id=cert_id,
        success=task_id is not None,
        detail={"force": force, "task_id": task_id},
    )
    session.commit()
    if task_id is None:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, NOT_QUEUED)
    return {"task_id": task_id}
