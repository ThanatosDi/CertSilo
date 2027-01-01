from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from certsilo import auth, two_factor
from certsilo.api import confirm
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
from certsilo.config import Settings
from certsilo.models import User
from certsilo.schemas import LoginRequest, PasswordChange, UserOut

router = APIRouter(prefix="/auth", tags=["auth"])

INVALID_LOGIN = "invalid username or password"
INVALID_CODE = "invalid two-factor code"  # the frontend compares it
THROTTLED_LOGIN = "too many failed logins, try again later"


def _set_cookie(response: Response, token: str, secure: bool) -> None:
    # No max_age: a browser-session cookie; the server enforces both timeouts.
    response.set_cookie(
        auth.SESSION_COOKIE, token, httponly=True, secure=secure, samesite="strict", path="/"
    )


def start_session(
    session: Session,
    user: User,
    auditor: Auditor,
    settings: Settings,
    request: Request,
    response: Response,
    detail: dict,
) -> None:
    """Sign the user in: session, audit row, commit, cookie."""
    token = auth.create_session(
        session, user, settings, ip=auditor.ip, user_agent=request.headers.get("user-agent")
    )
    auditor.actor = user
    auditor.record(auth.LOGIN_ACTION, target_type="user", target_id=user.id, detail=detail)
    session.commit()
    _set_cookie(response, token, settings.cookie_secure)


@router.post("/login", response_model=UserOut)
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    session: SessionDep,
    settings: SettingsDep,
    cipher: CipherDep,
):
    """With two-factor authentication, ``code`` is required too: without it, the correct
    password is answered with 401 "two-factor code required".

    The password is checked without a database connection or lock, because that is slow and
    anyone can cause it. Whether it counts is decided afterwards, one login at a time.
    """
    attempted = auth.normalize_username(body.username)[:100]
    auditor = Auditor(session=session, ip=client_ip(request))

    if auth.login_throttled(session, attempted, auditor, settings):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, THROTTLED_LOGIN)

    user = auth.get_user_by_username(session, attempted)
    snapshot = auth.LoginSnapshot(user.id, user.password_hash) if user else None
    session.close()  # returns the connection; the session starts again below

    password_ok = auth.verify_password(snapshot, body.password)
    new_hash = auth.rehash(snapshot.password_hash, body.password) if password_ok else None

    # The locks end with the first commit: every path below commits once, as its last step.
    with auth.login_lock(session, auditor.ip, attempted):
        # Again, now including the logins that were checked at the same time. Even the correct
        # password is refused then, or simultaneous guesses would pass the limit.
        if auth.login_throttled(session, attempted, auditor, settings):
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, THROTTLED_LOGIN)

        user = session.get(User, snapshot.id) if password_ok else None
        # The user may have changed since the first query.
        if user is None or not user.is_active or user.password_hash != snapshot.password_hash:
            auditor.record(auth.LOGIN_ACTION, success=False, actor_name=attempted)
            session.commit()
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, INVALID_LOGIN)

        detail = {}
        if user.two_factor_enabled:
            if not body.code:  # not a failed attempt
                auth.record_password_ok(session, user, auditor)
                session.commit()
                raise HTTPException(status.HTTP_401_UNAUTHORIZED, confirm.CODE_REQUIRED)
            # Until the commit: simultaneous guesses from several IPs would otherwise all be
            # checked before the first failure is counted.
            session.refresh(user, with_for_update=True)
            if auth.login_code_throttled(session, user, auditor, settings):
                raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, THROTTLED_LOGIN)
            method = two_factor.use_code(session, user, cipher, body.code)
            if method is None:
                auditor.record(
                    auth.LOGIN_ACTION,
                    success=False,
                    actor_name=user.username,
                    detail={"reason": auth.WRONG_CODE},
                )
                session.commit()
                raise HTTPException(status.HTTP_401_UNAUTHORIZED, INVALID_CODE)
            detail = {"two_factor": method}

        if new_hash:
            user.password_hash = new_hash
        start_session(session, user, auditor, settings, request, response, detail)
    return user


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    response: Response,
    session: SessionDep,
    settings: SettingsDep,
    token: SessionToken = None,
):
    login_session = auth.resolve_session(session, token, settings)
    if login_session is not None:
        Auditor(session=session, actor=login_session.user, ip=client_ip(request)).record(
            "auth.logout", target_type="user", target_id=login_session.user_id
        )
    auth.revoke_session(session, token)
    session.commit()
    response.delete_cookie(
        auth.SESSION_COOKIE,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/",
    )


@router.get("/me", response_model=UserOut)
def me(user: CurrentUser):
    return user


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(
    body: PasswordChange,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    audit: AuditDep,
    settings: SettingsDep,
    token: SessionToken = None,
):
    confirm.identity(session, user, cipher, settings, audit, auth.PASSWORD_ACTION, body)
    try:
        user.password_hash = auth.hash_password(body.new_password)
    except auth.PasswordPolicyError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    # Sign out every other session; keep this one.
    auth.revoke_user_sessions(session, user, keep_token=token)
    audit.record(auth.PASSWORD_ACTION, target_type="user", target_id=user.id)
    session.commit()
