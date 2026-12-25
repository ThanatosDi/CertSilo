"""Passkeys of the logged-in user, and signing in with one."""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status

from certsilo import auth, passkeys
from certsilo.api import confirm
from certsilo.api.auth import CODE_REQUIRED, THROTTLED_LOGIN, start_session
from certsilo.api.deps import (
    AuditDep,
    CipherDep,
    CurrentUser,
    SessionDep,
    SessionToken,
    SettingsDep,
    client_ip,
)
from certsilo.audit import Auditor
from certsilo.models import Passkey, User
from certsilo.schemas import (
    PasskeyConfigOut,
    PasskeyConfirmation,
    PasskeyCreate,
    PasskeyLogin,
    PasskeyOut,
    UserOut,
)

router = APIRouter(prefix="/auth/passkeys", tags=["auth"])

COOKIE_PATH = "/api/auth/passkeys"
INVALID_PASSKEY = "the passkey was not accepted"


def _origin(settings: SettingsDep) -> str:
    if settings.public_url is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "passkeys need CERTSILO_PUBLIC_URL to be set")
    return settings.public_url


OriginDep = Annotated[str, Depends(_origin)]
Challenge = Annotated[str | None, Cookie(alias=passkeys.CHALLENGE_COOKIE, include_in_schema=False)]


def _set_challenge(response: Response, sealed: str, settings) -> None:
    response.set_cookie(
        passkeys.CHALLENGE_COOKIE,
        sealed,
        max_age=int(passkeys.CHALLENGE_TTL.total_seconds()),
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path=COOKIE_PATH,
    )


@router.get("/config", response_model=PasskeyConfigOut)
def get_config(settings: SettingsDep):
    """Public, for the login page: browsers only offer passkeys on this origin."""
    return PasskeyConfigOut(origin=settings.public_url)


@router.post("/login/options")
def login_options(
    response: Response, cipher: CipherDep, settings: SettingsDep, origin: OriginDep
) -> dict[str, Any]:
    options, sealed = passkeys.begin_login(cipher, origin)
    _set_challenge(response, sealed, settings)
    return options


@router.post("/login", response_model=UserOut)
def login(
    body: PasskeyLogin,
    request: Request,
    response: Response,
    session: SessionDep,
    settings: SettingsDep,
    cipher: CipherDep,
    origin: OriginDep,
    challenge: Challenge = None,
):
    """Sign in with a passkey alone. The user was verified by the authenticator."""
    auditor = Auditor(session=session, ip=client_ip(request))
    if auth.passkey_login_throttled(session, auditor, settings):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, THROTTLED_LOGIN)
    try:
        passkey = passkeys.finish_login(session, cipher, origin, challenge, body.credential)
    except passkeys.PasskeyError as exc:
        session.rollback()
        auditor.record(
            auth.LOGIN_ACTION,
            success=False,
            actor_name=auth.UNKNOWN_PASSKEY_USER,
            detail={"method": "passkey", "reason": str(exc)},
        )
        session.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, INVALID_PASSKEY) from exc
    user = passkey.user
    detail = {"method": "passkey", "passkey": passkey.name}
    start_session(session, user, auditor, settings, request, response, detail)
    response.delete_cookie(passkeys.CHALLENGE_COOKIE, path=COOKIE_PATH)
    return user


@router.get("", response_model=list[PasskeyOut])
def list_passkeys(session: SessionDep, user: CurrentUser):
    return passkeys.list_passkeys(session, user)


def _confirm(
    body: PasskeyConfirmation,
    session: SessionDep,
    user: User,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: Auditor,
    action: str,
) -> None:
    confirm.lock(session, user)
    confirm.check_throttle(session, user, audit, settings, action)
    confirm.check_password(session, user, audit, action, body.current_password)
    if user.two_factor_enabled:
        if not body.code:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, CODE_REQUIRED)
        confirm.check_code(session, user, cipher, audit, action, body.code)


@router.post("/options")
def registration_options(
    body: PasskeyConfirmation,
    response: Response,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
    origin: OriginDep,
) -> dict[str, Any]:
    """Start adding a passkey. Its challenge is only given out after the confirmation."""
    _confirm(body, session, user, cipher, settings, audit, auth.PASSKEY_ADD)
    options, sealed = passkeys.begin_registration(session, user, cipher, origin)
    session.commit()  # the code is used up
    _set_challenge(response, sealed, settings)
    return options


@router.post("", response_model=PasskeyOut, status_code=status.HTTP_201_CREATED)
def add_passkey(
    body: PasskeyCreate,
    response: Response,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    audit: AuditDep,
    origin: OriginDep,
    challenge: Challenge = None,
):
    try:
        passkey = passkeys.finish_registration(
            session, user, cipher, origin, challenge, body.credential, body.name
        )
    except passkeys.PasskeyError as exc:
        session.rollback()
        confirm.fail(session, user, audit, auth.PASSKEY_ADD, str(exc), INVALID_PASSKEY)
    audit.record(
        auth.PASSKEY_ADD, target_type="passkey", target_id=passkey.id, detail={"name": passkey.name}
    )
    session.commit()
    response.delete_cookie(passkeys.CHALLENGE_COOKIE, path=COOKIE_PATH)
    return passkey


@router.post("/{passkey_id}/delete", status_code=status.HTTP_204_NO_CONTENT)
def delete_passkey(
    passkey_id: uuid.UUID,
    body: PasskeyConfirmation,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
    token: SessionToken = None,
):
    """Signs out the other sessions too: whoever has a lost device may have used it already."""
    # Locked before the user, in the same order as when signing in: otherwise the two can deadlock.
    passkey = session.get(Passkey, passkey_id, with_for_update=True)
    if passkey is None or passkey.user_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "passkey not found")
    _confirm(body, session, user, cipher, settings, audit, auth.PASSKEY_DELETE)
    session.delete(passkey)
    auth.revoke_user_sessions(session, user, keep_token=token)
    audit.record(
        auth.PASSKEY_DELETE,
        target_type="passkey",
        target_id=passkey.id,
        detail={"name": passkey.name},
    )
    session.commit()
