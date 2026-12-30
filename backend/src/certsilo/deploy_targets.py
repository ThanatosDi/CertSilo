"""Hosts to which CertSilo sends one certificate and its private key (``certsilo.deploy_ssh``)."""

from __future__ import annotations

import uuid

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from certsilo import deploy_ssh
from certsilo.audit import SYSTEM, Auditor
from certsilo.auth import now
from certsilo.config import Settings
from certsilo.crypto import Cipher, DecryptionError, context_for
from certsilo.deploy_tokens import FilesNotReadyError, NotIssuedError, load_bundle
from certsilo.models import DeployTarget
from certsilo.url_guard import BlockedUrlError, resolve_listed_host

TARGET = "deploy_target"
DEPLOY_ACTION = "deploy_target.deploy"


def key_context(target_id: uuid.UUID) -> str:
    return context_for("deploy_targets", target_id, "private_key")


def has_enabled(session: Session, certificate_id: uuid.UUID) -> bool:
    return (
        session.scalar(
            select(DeployTarget.id)
            .where(
                DeployTarget.certificate_id == certificate_id,
                DeployTarget.enabled_at.is_not(None),
            )
            .limit(1)
        )
        is not None
    )


def sync(session: Session, settings: Settings, cipher: Cipher, target_id: uuid.UUID) -> str:
    """Ask the host which certificate it uses, and send the current one if that is another."""
    target = session.get(DeployTarget, target_id)
    if target is None or target.enabled_at is None:
        return "skipped"
    name, certificate = target.name, target.certificate.name
    connection = {k: getattr(target, k) for k in ("host", "port", "username", "host_key")}
    encrypted_key, previous_error = target.private_key_ciphertext, target.last_error

    error, reported, changed = None, None, False
    try:
        bundle = load_bundle(session, settings, target.certificate)  # ends the transaction
        host = deploy_ssh.Host(
            address=str(resolve_listed_host(connection["host"], settings.ssh_allow_hosts)),
            port=connection["port"],
            username=connection["username"],
            host_key=connection["host_key"],
            private_key=cipher.decrypt(encrypted_key, key_context(target_id)),
        )
        result = deploy_ssh.deploy(host, bundle.fingerprint, bundle.pem)
        reported, changed = result.reported, result.changed
    except NotIssuedError:
        return "skipped"
    except FilesNotReadyError:
        error = "the certificate is being replaced; it will be tried again"
    except deploy_ssh.SshError as exc:
        error, reported = str(exc), exc.reported
    except (BlockedUrlError, DecryptionError) as exc:
        error = str(exc)

    values = {"last_run_at": now(), "last_error": error}
    if reported is not None:
        values |= {"reported_fingerprint": reported or None, "last_seen_at": now()}
    # Not if it was deleted or now leads to another host.
    saved = session.execute(
        update(DeployTarget)
        .where(
            DeployTarget.id == target_id,
            *(getattr(DeployTarget, k) == v for k, v in connection.items()),
        )
        .values(**values),
        execution_options={"synchronize_session": False},
    ).rowcount
    # Every certificate that was sent, and errors when they start or change: it is tried hourly.
    if changed or (saved and error and error != previous_error):
        detail = {"name": name, "certificate": certificate, "host": connection["host"]}
        detail |= {"error": error} if error else {"fingerprint": reported}
        Auditor(session=session, actor_name=SYSTEM).record(
            DEPLOY_ACTION,
            target_type=TARGET,
            target_id=target_id,
            success=error is None,
            detail=detail,
        )
    session.commit()
    if error:
        return "failed"
    return "deployed" if changed else "current"
