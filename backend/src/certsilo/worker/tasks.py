"""Celery tasks. Task args never contain secrets (they sit in Redis)."""

import logging
import tempfile
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import delete, or_, select, update

from certsilo import deploy_targets
from certsilo.audit import SYSTEM, Auditor
from certsilo.auth import as_utc
from certsilo.config import get_settings
from certsilo.crypto import DecryptionError, context_for, get_cipher
from certsilo.db import SessionLocal
from certsilo.general_settings import load_general_settings
from certsilo.lego.providers import InvalidProviderConfig, ProviderListError, check_config
from certsilo.lego.runner import (
    LegoRunRequest,
    certificate_file,
    check_ca,
    issued_key_type,
    read_certificate,
    remove_certificate_files,
    remove_certificate_files_everywhere,
    run_lego,
)
from certsilo.models import (
    AuditLog,
    Certificate,
    CertificateStatus,
    DeployTarget,
    DeployToken,
    DnsProvider,
    NotificationChannel,
    SecretManager,
)
from certsilo.notifications import (
    FAILURES,
    Event,
    InvalidNotificationUrl,
    NotificationError,
    certificate_message,
    decrypt_url,
    expiry_message,
    expiry_reminder,
    send,
    stale_message,
    target_changed_message,
    token_changed_message,
    token_expiry_date,
    token_expiry_message,
)
from certsilo.secrets.base import SecretBackendError
from certsilo.secrets.registry import get_backend_class
from certsilo.secrets.resolver import resolve_dns_env
from certsilo.url_guard import BlockedUrlError
from certsilo.worker.celery_app import celery_app
from certsilo.worker.lock import issuance_lock

log = logging.getLogger(__name__)

ISSUE_ACTION = "certificate.issue"
DRY_RUN_SERVER = "letsencrypt-staging"
NOTIFY_MAX_RETRIES = 3
# Hosts look for a new certificate every hour.
STALE_AFTER = timedelta(hours=24)
# So that they do not pile up while no worker is free: they are queued again every hour.
SYNC_EXPIRES_SECONDS = 3000
PROVIDER_DELETED = "the DNS provider of this certificate was deleted"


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


def _notify(session, event: Event, cert_id: uuid.UUID) -> None:
    """Queue one task per channel. Call after commit; must not affect the issuance result."""
    try:
        cert = session.get(Certificate, cert_id)
        if cert is None:  # deleted meanwhile
            return
        # Written now: the certificate may have changed by the time of a retry.
        title, body = certificate_message(event, cert, load_general_settings(session))
        _queue(session, event, title, body)
    except Exception:
        log.exception("could not prepare notifications for certificate %s", cert_id)


def _queue(session, event: Event, title: str, body: str) -> int:
    """One task per subscribed channel. Returns how many were queued."""
    channels = session.scalars(
        select(NotificationChannel).where(NotificationChannel.enabled.is_(True))
    ).all()
    queued = 0
    for channel_id in [str(channel.id) for channel in channels if event in channel.events]:
        try:
            send_notification.delay(channel_id, event.value, title, body)
            queued += 1
        except Exception:
            log.exception("could not queue notification %r, channel %s", title, channel_id)
    return queued


def _exists(session, cert_id: uuid.UUID) -> bool:
    return session.scalar(select(Certificate.id).where(Certificate.id == cert_id)) is not None


def _dns_env(settings, cipher, provider: DnsProvider) -> dict[str, str]:
    # Checked by the API too; repeated for rows stored before that check existed.
    check_config(settings.lego_bin, provider.lego_provider, provider.fields)
    return resolve_dns_env(cipher, provider)


@celery_app.task(name="certsilo.worker.tasks.obtain_certificate")
def obtain_certificate(certificate_id: str, force: bool = False) -> str:
    """Issue or renew one certificate (lego v5 ``run`` handles both).

    Skipped, without touching the certificate, while another task is issuing it, or if it was
    revoked and not requested again.
    """
    settings = get_settings()
    cipher = get_cipher()
    cert_id = uuid.UUID(certificate_id)

    with SessionLocal() as session, issuance_lock(session.get_bind(), cert_id) as locked:
        if not locked:
            log.info("certificate %s is already being issued; skipped", cert_id)
            return "skipped"
        cert = session.get(Certificate, cert_id)
        if cert is None:
            return "missing"
        if cert.status == CertificateStatus.REVOKED:  # revoked while the task was queued
            return "skipped"
        account = cert.acme_account
        cert.last_run_at = datetime.now(UTC)
        # Commit now: otherwise the row stays locked while lego runs (minutes).
        session.commit()

        if cert.dns_provider is None:  # deleted while the task was queued
            cert.status, cert.last_error = CertificateStatus.FAILED, PROVIDER_DELETED
            _audit_issue(session, cert, force, cert.last_error)
            session.commit()
            _notify(session, Event.CERTIFICATE_FAILED, cert_id)
            return "failed"

        try:
            check_ca(settings, account.server)
            dns_env = _dns_env(settings, cipher, cert.dns_provider)
        except (
            BlockedUrlError,
            InvalidProviderConfig,
            ProviderListError,
            SecretBackendError,
        ) as exc:
            prefix = "DNS provider"
            if isinstance(exc, BlockedUrlError):
                prefix = "ACME server"
            elif isinstance(exc, SecretBackendError):
                prefix = "secret"
            cert.status, cert.last_error = CertificateStatus.FAILED, f"{prefix}: {exc}"
            _audit_issue(session, cert, force, cert.last_error)
            session.commit()
            _notify(session, Event.CERTIFICATE_FAILED, cert_id)
            return "failed"

        eab_hmac = (
            cipher.decrypt(
                account.eab_hmac_ciphertext,
                context_for("acme_accounts", account.id, "eab_hmac"),
            )
            if account.eab_hmac_ciphertext
            else None
        )
        # lego notices changed domains, and has no certificate yet for a changed account, but
        # ignores a changed key type until the renewal is due.
        old_key_type = issued_key_type(settings, str(account.id), cert.name)
        key_type_changed = old_key_type is not None and old_key_type != cert.key_type
        req = LegoRunRequest(
            account_id=str(account.id),
            email=account.email,
            server=account.server,
            cert_name=cert.name,
            domains=cert.domains,
            dns_provider=cert.dns_provider.lego_provider,
            key_type=cert.key_type,
            eab_kid=account.eab_kid,
            renew_force=force or key_type_changed,
        )
        result = run_lego(settings, req, dns_env, eab_hmac)
        del dns_env, eab_hmac

        if not _exists(session, cert.id):  # deleted meanwhile: do not leave its key behind
            remove_certificate_files(settings, req.account_id, req.cert_name)
            return "missing"

        if not result.ok:
            cert.status = CertificateStatus.FAILED
            cert.last_error = result.error_summary()
            _audit_issue(session, cert, force, cert.last_error)
            session.commit()
            _notify(session, Event.CERTIFICATE_FAILED, cert_id)
            return "failed"

        issued = read_certificate(certificate_file(settings, req.account_id, cert.name))
        # lego also succeeds when a renewal was not due yet.
        is_new = issued.fingerprint != cert.fingerprint
        if is_new:
            cert.fingerprint, cert.issued_at = issued.fingerprint, datetime.now(UTC)
        cert.not_after = issued.not_after
        cert.status, cert.last_error = CertificateStatus.VALID, None
        _audit_issue(session, cert, force)
        session.commit()
        try:  # only now: until here they were the current certificate
            remove_certificate_files_everywhere(settings, cert.name, except_account=req.account_id)
        except OSError:
            log.exception("could not remove the previous files of certificate %s", cert_id)
        if is_new:
            _notify(session, Event.CERTIFICATE_ISSUED, cert_id)
            try:
                _queue_targets(session, DeployTarget.certificate_id == cert_id)
            except Exception:  # tried again within the hour
                log.exception("could not send certificate %s to its hosts", cert_id)
        return "ok"


@celery_app.task(name="certsilo.worker.tasks.dry_run_certificate")
def dry_run_certificate(certificate_id: str) -> str:
    """Run the full DNS-01 flow against the staging CA and discard the certificate.

    Only the ``dry_run_*`` columns change. Always uses Let's Encrypt staging, whatever CA the
    certificate uses: it tests the domains and DNS credentials, not the CA account.
    """
    settings = get_settings()
    cipher = get_cipher()

    with SessionLocal() as session:
        cert = session.get(Certificate, uuid.UUID(certificate_id))
        if cert is None:
            return "missing"

        error = None
        if cert.dns_provider is None:
            error = PROVIDER_DELETED
        else:
            try:
                dns_env = _dns_env(settings, cipher, cert.dns_provider)
            except (InvalidProviderConfig, ProviderListError, SecretBackendError) as exc:
                prefix = "secret" if isinstance(exc, SecretBackendError) else "DNS provider"
                error = f"{prefix}: {exc}"
            else:
                req = LegoRunRequest(
                    account_id="dry-run",
                    email=cert.acme_account.email,
                    server=DRY_RUN_SERVER,
                    cert_name=cert.name,
                    domains=cert.domains,
                    dns_provider=cert.dns_provider.lego_provider,
                    key_type=cert.key_type,
                )
                # Throwaway dir = new staging account each time, so the CA has no earlier
                # authorization to reuse and really checks DNS. Real files are not touched.
                with tempfile.TemporaryDirectory(prefix="certsilo-dry-run-") as tmp:
                    result = run_lego(
                        settings.model_copy(update={"lego_path": Path(tmp)}), req, dns_env
                    )
                del dns_env
                if not result.ok:
                    error = result.error_summary()

        if not _exists(session, cert.id):  # deleted meanwhile
            return "missing"
        cert.dry_run_at = datetime.now(UTC)
        cert.dry_run_status, cert.dry_run_error = ("failed" if error else "passed"), error
        detail = {"name": cert.name, "domains": cert.domains}
        if error:
            detail["error"] = error[:500]
        Auditor(session=session, actor_name=SYSTEM).record(
            "certificate.dry_run",
            target_type="certificate",
            target_id=cert.id,
            success=error is None,
            detail=detail,
        )
        session.commit()
        return "failed" if error else "ok"


@celery_app.task(
    name="certsilo.worker.tasks.send_notification", bind=True, max_retries=NOTIFY_MAX_RETRIES
)
def send_notification(self, channel_id: str, event: str, title: str, body: str) -> str:
    with SessionLocal() as session:
        channel = session.get(NotificationChannel, uuid.UUID(channel_id))
        if channel is None or not channel.enabled:  # changed while queued
            return "skipped"
        error, temporary = None, False
        try:
            url = decrypt_url(get_cipher(), channel)
            session.commit()  # no open transaction while waiting for the service
            send(url, title, body, failure=event in FAILURES)
        except NotificationError as exc:
            error, temporary = str(exc), True
        except (InvalidNotificationUrl, DecryptionError) as exc:
            error = str(exc)

        # Not through the object: the channel may have been deleted while sending.
        session.execute(
            update(NotificationChannel)
            .where(NotificationChannel.id == uuid.UUID(channel_id))
            .values(
                last_status=f"error: {error}" if error else "ok", last_sent_at=datetime.now(UTC)
            )
        )
        session.commit()
    if error is None:
        return "ok"
    log.warning("notification channel %s failed: %s", channel_id, error)
    if temporary and self.request.retries < NOTIFY_MAX_RETRIES:
        raise self.retry(countdown=60 * 2**self.request.retries)
    return "failed"


@celery_app.task(name="certsilo.worker.tasks.scan_renewals")
def scan_renewals() -> int:
    settings = get_settings()
    due = datetime.now(UTC) + timedelta(days=settings.renew_before_days)
    with SessionLocal() as session:
        ids = session.scalars(
            select(Certificate.id).where(
                Certificate.status.not_in([CertificateStatus.DRAFT, CertificateStatus.REVOKED]),
                Certificate.dns_provider_id.is_not(None),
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


def _type_name(type_: str) -> str:
    try:
        return get_backend_class(type_).display_name
    except ValueError:  # no longer supported
        return type_


@celery_app.task(name="certsilo.worker.tasks.remind_expiring_secret_managers")
def remind_expiring_secret_managers() -> int:
    """Notify once per reminder. One missed while the worker was down is sent at the next run."""
    reminded = 0
    with SessionLocal() as session:
        general = load_general_settings(session)
        today = datetime.now(general.tzinfo).date()
        managers = session.scalars(
            select(SecretManager).where(
                SecretManager.enabled.is_(True), SecretManager.expires_on.is_not(None)
            )
        ).all()
        for manager in managers:
            days, last = expiry_reminder(manager.expires_on, today), manager.expiry_notified_days
            if days is None or (last is not None and days >= last):
                continue
            title, body = expiry_message(manager, _type_name(manager.type), today, general)
            if not _queue(session, Event.SECRET_MANAGER_EXPIRING, title, body):
                continue  # nobody was told: try again tomorrow
            # Not if the date was changed meanwhile: that one needs its own reminders.
            session.execute(
                update(SecretManager)
                .where(
                    SecretManager.id == manager.id, SecretManager.expires_on == manager.expires_on
                )
                .values(expiry_notified_days=days)
            )
            session.commit()
            reminded += 1
    return reminded


def notify_token_changed(token_id: uuid.UUID, actor: str, *, created: bool) -> None:
    """Called by the API after its response was sent: without Redis, queueing takes long to fail."""
    try:
        with SessionLocal() as session:
            token = session.get(DeployToken, token_id)
            if token is None or token.certificate is None:  # certificate deleted meanwhile
                return
            general = load_general_settings(session)
            title, body = token_changed_message(token, actor, general, created=created)
            _queue(session, Event.DEPLOY_TOKEN_CHANGED, title, body)
    except Exception:
        log.exception("could not prepare notifications for deploy token %s", token_id)


def notify_target_changed(target_id: uuid.UUID, actor: str, *, created: bool) -> None:
    """Like ``notify_token_changed``."""
    try:
        with SessionLocal() as session:
            target = session.get(DeployTarget, target_id)
            if target is None:
                return
            general = load_general_settings(session)
            title, body = target_changed_message(target, actor, general, created=created)
            _queue(session, Event.DEPLOY_TARGET_CHANGED, title, body)
    except Exception:
        log.exception("could not prepare notifications for deploy target %s", target_id)


def _queue_targets(session, *where) -> int:
    ids = session.scalars(
        select(DeployTarget.id)
        .join(DeployTarget.certificate)
        .where(DeployTarget.enabled_at.is_not(None), Certificate.fingerprint.is_not(None), *where)
    ).all()
    session.commit()
    for target_id in ids:
        sync_target.apply_async((str(target_id),), expires=SYNC_EXPIRES_SECONDS)
    return len(ids)


@celery_app.task(name="certsilo.worker.tasks.sync_targets")
def sync_targets() -> int:
    """Every hour, also for hosts that have the current one: they may have gone back."""
    with SessionLocal() as session:
        return _queue_targets(session)


@celery_app.task(name="certsilo.worker.tasks.sync_target")
def sync_target(target_id: str) -> str:
    with SessionLocal() as session:
        return deploy_targets.sync(session, get_settings(), get_cipher(), uuid.UUID(target_id))


@celery_app.task(name="certsilo.worker.tasks.remind_expiring_deploy_tokens")
def remind_expiring_deploy_tokens() -> int:
    """Like ``remind_expiring_secret_managers``."""
    reminded = 0
    with SessionLocal() as session:
        general = load_general_settings(session)
        today = datetime.now(general.tzinfo).date()
        tokens = session.scalars(
            select(DeployToken)
            .join(DeployToken.certificate)
            .where(DeployToken.revoked_at.is_(None), DeployToken.expires_at.is_not(None))
        ).all()
        for token in tokens:
            days = expiry_reminder(token_expiry_date(token, general), today)
            last = token.expiry_notified_days
            if days is None or (last is not None and days >= last):
                continue
            title, body = token_expiry_message(token, today, general)
            if not _queue(session, Event.DEPLOY_TOKEN_EXPIRING, title, body):
                continue  # nobody was told: try again tomorrow
            # Not if it was extended meanwhile: the new date needs its own reminders.
            session.execute(
                update(DeployToken)
                .where(DeployToken.id == token.id, DeployToken.expires_at == token.expires_at)
                .values(expiry_notified_days=days),
                execution_options={"synchronize_session": False},
            )
            session.commit()
            reminded += 1
    return reminded


@celery_app.task(name="certsilo.worker.tasks.find_stale_hosts")
def find_stale_hosts() -> int:
    """Notify once per certificate and host that does not use it a day after it was issued.

    Also finds hosts that did download it but could not apply it, and new ones that never did.
    """
    now = datetime.now(UTC)
    stale: dict[uuid.UUID, list[DeployToken | DeployTarget]] = {}
    with SessionLocal() as session:
        tokens = session.scalars(
            select(DeployToken)
            .join(DeployToken.certificate)
            .where(DeployToken.revoked_at.is_(None), Certificate.fingerprint.is_not(None))
            .order_by(DeployToken.name)
        ).all()
        targets = session.scalars(
            select(DeployTarget)
            .join(DeployTarget.certificate)
            .where(DeployTarget.enabled_at.is_not(None), Certificate.fingerprint.is_not(None))
            .order_by(DeployTarget.name)
        ).all()
        active = [
            (token, token.created_at)
            for token in tokens
            if token.expires_at is None or as_utc(token.expires_at) > now
        ]
        for host, since in active + [(target, target.enabled_at) for target in targets]:
            cert = host.certificate
            if host.reported_fingerprint == cert.fingerprint:
                host.stale_notified = None  # in case it goes back to an older one
                continue
            since = max(as_utc(cert.issued_at), as_utc(since))
            if now - since >= STALE_AFTER and host.stale_notified != cert.fingerprint:
                stale.setdefault(cert.id, []).append(host)
        session.commit()
        general = load_general_settings(session)
        for hosts in stale.values():
            title, body = stale_message(hosts[0].certificate, hosts, general)
            if _queue(session, Event.DEPLOY_STALE, title, body):  # otherwise try again
                for host in hosts:
                    host.stale_notified = host.certificate.fingerprint
                session.commit()
    return sum(map(len, stale.values()))


@celery_app.task(name="certsilo.worker.tasks.purge_audit_logs")
def purge_audit_logs() -> int:
    days = get_settings().audit_retention_days
    if not days:
        return 0
    with SessionLocal() as session:
        deleted = session.execute(
            delete(AuditLog).where(AuditLog.created_at < datetime.now(UTC) - timedelta(days=days))
        ).rowcount
        if deleted:
            Auditor(session=session, actor_name=SYSTEM).record(
                "audit.purge", detail={"deleted": deleted, "retention_days": days}
            )
        session.commit()
    log.info("purge_audit_logs deleted %d rows", deleted)
    return deleted
