"""Management of the hosts to which CertSilo sends certificates over SSH, for administrators.

Creating, changing or enabling one gives a host access to a private key, so that needs the
password and a two-factor code. Disabling and deleting do not.
"""

import logging
import uuid

from fastapi import APIRouter, BackgroundTasks, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from certsilo import auth, deploy_ssh, deploy_targets
from certsilo.api.deploy_tokens import authorize
from certsilo.api.deps import AuditDep, CipherDep, CurrentUser, SessionDep, SettingsDep
from certsilo.config import Settings
from certsilo.models import Certificate, DeployTarget
from certsilo.schemas import (
    DeployTargetCreate,
    DeployTargetOut,
    DeployTargetSettings,
    DeployTargetUpdate,
)
from certsilo.url_guard import BlockedUrlError, resolve_listed_host
from certsilo.worker.tasks import SYNC_EXPIRES_SECONDS, notify_target_changed, sync_target

log = logging.getLogger(__name__)

router = APIRouter(prefix="/deploy-targets", tags=["deploy-targets"])

NAME_TAKEN = "this certificate already has a target with this name"
CONNECTION = ("host", "port", "username", "host_key")


def _detail(target: DeployTarget, certificate: Certificate) -> dict:
    return {
        "name": target.name,
        "certificate": certificate.name,
        "destination": f"{target.username}@{target.host}:{target.port}",
        "host_key": target.host_key_fingerprint,
        "enabled": target.enabled_at is not None,
    }


def _locked(session: Session, target_id: uuid.UUID) -> DeployTarget:
    target = session.get(DeployTarget, target_id, with_for_update=True, populate_existing=True)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "target not found")
    return target


def _check_host(settings: Settings, host: str) -> None:
    try:
        resolve_listed_host(host, settings.ssh_allow_hosts)
    except BlockedUrlError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"host: {exc}") from exc


@router.get("", response_model=list[DeployTargetOut])
def list_targets(session: SessionDep):
    return session.scalars(
        select(DeployTarget).order_by(DeployTarget.name, DeployTarget.created_at)
    ).all()


@router.get("/settings", response_model=DeployTargetSettings)
def get_settings(settings: SettingsDep):
    return DeployTargetSettings(allow_hosts=settings.ssh_allow_hosts)


@router.post("", response_model=DeployTargetOut, status_code=status.HTTP_201_CREATED)
def create_target(
    body: DeployTargetCreate,
    background: BackgroundTasks,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    """Creates a key pair. The host must accept the public one, see ``authorized_keys``."""
    _check_host(settings, body.host)  # may be slow, so before anything is locked
    cert = session.get(
        Certificate, body.certificate_id, with_for_update=True, populate_existing=True
    )
    if cert is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "unknown certificate")
    authorize(session, user, cipher, settings, audit, auth.DEPLOY_TARGET_CREATE, body)
    target_id = uuid.uuid4()
    private_key, public_key = deploy_ssh.generate_key()
    target = DeployTarget(
        id=target_id,
        certificate_id=cert.id,
        name=body.name,
        host=body.host,
        port=body.port,
        username=body.username,
        host_key=body.host_key,
        public_key=public_key,
        private_key_ciphertext=cipher.encrypt(private_key, deploy_targets.key_context(target_id)),
        enabled_at=auth.now(),
    )
    try:
        with session.begin_nested():
            session.add(target)
    except IntegrityError as exc:
        session.commit()  # the code is used up
        raise HTTPException(status.HTTP_409_CONFLICT, NAME_TAKEN) from exc
    audit.record(
        auth.DEPLOY_TARGET_CREATE,
        target_type=deploy_targets.TARGET,
        target_id=target.id,
        detail=_detail(target, cert),
    )
    session.commit()
    background.add_task(notify_target_changed, target.id, user.username, created=True)
    return target


@router.patch("/{target_id}", response_model=DeployTargetOut)
def update_target(
    target_id: uuid.UUID,
    body: DeployTargetUpdate,
    background: BackgroundTasks,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    """The key pair stays the same. To replace it, delete the target and create a new one."""
    if "host" in body.model_fields_set:
        _check_host(settings, body.host)
    target = _locked(session, target_id)
    authorize(session, user, cipher, settings, audit, auth.DEPLOY_TARGET_UPDATE, body)
    changes = {
        field: getattr(body, field)
        for field in body.model_fields_set & {"name", *CONNECTION}
        if getattr(body, field) != getattr(target, field)
    }
    if body.enable and target.enabled_at is None:
        changes["enabled_at"] = auth.now()
    if changes.keys() & {*CONNECTION}:  # what is known is about the previous host
        changes |= dict.fromkeys(
            ("reported_fingerprint", "stale_notified", "last_seen_at", "last_run_at", "last_error")
        )
    try:
        with session.begin_nested():
            for field, value in changes.items():
                setattr(target, field, value)
    except IntegrityError as exc:
        session.commit()  # the code is used up
        raise HTTPException(status.HTTP_409_CONFLICT, NAME_TAKEN) from exc
    audit.record(
        auth.DEPLOY_TARGET_UPDATE,
        target_type=deploy_targets.TARGET,
        target_id=target.id,
        detail=_detail(target, target.certificate),
    )
    session.commit()
    background.add_task(notify_target_changed, target.id, user.username, created=False)
    return target


@router.post("/{target_id}/disable", response_model=DeployTargetOut)
def disable_target(target_id: uuid.UUID, session: SessionDep, audit: AuditDep):
    """The host keeps the certificate it has."""
    target = _locked(session, target_id)
    if target.enabled_at is not None:
        target.enabled_at = None
        audit.record(
            "deploy_target.disable",
            target_type=deploy_targets.TARGET,
            target_id=target.id,
            detail=_detail(target, target.certificate),
        )
    session.commit()
    return target


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_target(target_id: uuid.UUID, session: SessionDep, audit: AuditDep):
    target = _locked(session, target_id)
    audit.record(
        "deploy_target.delete",
        target_type=deploy_targets.TARGET,
        target_id=target.id,
        detail=_detail(target, target.certificate),
    )
    session.delete(target)
    session.commit()


@router.post("/{target_id}/sync", status_code=status.HTTP_202_ACCEPTED)
def sync_now(target_id: uuid.UUID, session: SessionDep) -> None:
    """Runs in the background; ``last_run_at`` changes when it has finished."""
    target = session.get(DeployTarget, target_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "target not found")
    if target.enabled_at is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "the target is disabled")
    if target.certificate.fingerprint is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "the certificate has not been issued yet")
    session.commit()
    sync_target.apply_async((str(target_id),), expires=SYNC_EXPIRES_SECONDS)
