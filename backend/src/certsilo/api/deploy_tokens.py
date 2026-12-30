"""Management of the tokens with which hosts download certificates, for administrators.

A token gives access to a private key, so creating or changing one needs the password and a
two-factor code. Revoking does not: in an emergency it must be quick.
"""

import uuid

from fastapi import APIRouter, BackgroundTasks, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from certsilo import auth, deploy_tokens
from certsilo.api import confirm
from certsilo.api.deps import AuditDep, CipherDep, CurrentUser, SessionDep, SettingsDep
from certsilo.audit import Auditor
from certsilo.config import Settings
from certsilo.crypto import Cipher
from certsilo.models import Certificate, DeployToken, Role, User
from certsilo.schemas import (
    DeployTokenCreate,
    DeployTokenCreated,
    DeployTokenOut,
    DeployTokenSettings,
    DeployTokenUpdate,
    IdentityConfirmation,
)
from certsilo.worker.tasks import notify_token_changed

router = APIRouter(prefix="/deploy-tokens", tags=["deploy-tokens"])

REVOKE_ACTION = "deploy_token.revoke"
NAME_TAKEN = "this certificate already has a token with this name"


def _authorize(
    session: Session,
    user: User,
    cipher: Cipher,
    settings: Settings,
    audit: Auditor,
    action: str,
    body: IdentityConfirmation,
) -> None:
    """Lock the certificate or token before calling this: the other routes, which write their
    audit row last, lock in that order too."""
    confirm.lock(session, user)
    if user.role != Role.ADMIN or not user.is_active:  # changed since the request started
        raise HTTPException(status.HTTP_403_FORBIDDEN, "not allowed for your role")
    if not user.two_factor_enabled:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "turn on two-factor authentication for your account first"
        )
    confirm.identity(session, user, cipher, settings, audit, action, body)


def _detail(token: DeployToken, certificate: Certificate | None) -> dict:
    return {
        "name": token.name,
        "certificate": certificate.name if certificate else None,
        "allowed_cidrs": token.allowed_cidrs,
        "expires_at": auth.as_utc(token.expires_at).isoformat() if token.expires_at else None,
    }


def _locked(session: Session, token_id: uuid.UUID) -> DeployToken:
    token = session.get(DeployToken, token_id, with_for_update=True, populate_existing=True)
    if token is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "token not found")
    return token


@router.get("", response_model=list[DeployTokenOut])
def list_tokens(session: SessionDep, certificate_id: uuid.UUID | None = None):
    """Includes revoked ones, also those of deleted certificates."""
    stmt = select(DeployToken).order_by(DeployToken.name, DeployToken.created_at)
    if certificate_id:
        stmt = stmt.where(DeployToken.certificate_id == certificate_id)
    return session.scalars(stmt).all()


@router.get("/settings", response_model=DeployTokenSettings)
def get_settings(settings: SettingsDep):
    return DeployTokenSettings(proxy_configured=settings.forwarded_allow_ips is not None)


@router.post("", response_model=DeployTokenCreated, status_code=status.HTTP_201_CREATED)
def create_token(
    body: DeployTokenCreate,
    background: BackgroundTasks,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    """The response is the only one that contains the token."""
    # Locked, so that it is not deleted, and its domains are not changed, at the same time.
    cert = session.get(
        Certificate, body.certificate_id, with_for_update=True, populate_existing=True
    )
    if cert is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "unknown certificate")
    _authorize(session, user, cipher, settings, audit, auth.DEPLOY_TOKEN_CREATE, body)
    value, token_hash = deploy_tokens.generate()
    token = DeployToken(
        id=uuid.uuid4(),
        certificate_id=cert.id,
        name=body.name,
        token_hash=token_hash,
        allowed_cidrs=body.allowed_cidrs,
        expires_at=body.expires_at,
    )
    _save(session, token)
    audit.record(
        auth.DEPLOY_TOKEN_CREATE,
        target_type=deploy_tokens.TARGET,
        target_id=token.id,
        detail=_detail(token, cert),
    )
    session.commit()
    background.add_task(notify_token_changed, token.id, user.username, created=True)
    return DeployTokenCreated(**DeployTokenOut.model_validate(token).model_dump(), token=value)


def _save(session: Session, token: DeployToken) -> None:
    try:
        with session.begin_nested():
            session.add(token)
    except IntegrityError as exc:
        session.commit()  # the code is used up
        raise HTTPException(status.HTTP_409_CONFLICT, NAME_TAKEN) from exc


@router.patch("/{token_id}", response_model=DeployTokenOut)
def update_token(
    token_id: uuid.UUID,
    body: DeployTokenUpdate,
    background: BackgroundTasks,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    token = _locked(session, token_id)
    if token.revoked_at is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "the token is revoked")
    _authorize(session, user, cipher, settings, audit, auth.DEPLOY_TOKEN_UPDATE, body)
    try:
        with session.begin_nested():
            for field in body.model_fields_set & {"name", "allowed_cidrs", "expires_at"}:
                setattr(token, field, getattr(body, field))
            if "expires_at" in body.model_fields_set:
                token.expiry_notified_days = None  # the new date needs its own reminders
    except IntegrityError as exc:
        session.commit()  # the code is used up
        raise HTTPException(status.HTTP_409_CONFLICT, NAME_TAKEN) from exc
    audit.record(
        auth.DEPLOY_TOKEN_UPDATE,
        target_type=deploy_tokens.TARGET,
        target_id=token.id,
        detail=_detail(token, token.certificate),
    )
    session.commit()
    background.add_task(notify_token_changed, token.id, user.username, created=False)
    return token


@router.post("/{token_id}/revoke", response_model=DeployTokenOut)
def revoke_token(token_id: uuid.UUID, session: SessionDep, audit: AuditDep):
    """Final. The host keeps the certificate it has."""
    token = _locked(session, token_id)
    if token.revoked_at is None:
        token.revoked_at = auth.now()
        audit.record(
            REVOKE_ACTION,
            target_type=deploy_tokens.TARGET,
            target_id=token.id,
            detail=_detail(token, token.certificate),
        )
        session.commit()
    return token
