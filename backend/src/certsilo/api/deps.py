from collections.abc import Callable
from typing import Annotated

from fastapi import Cookie, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from certsilo.audit import Auditor
from certsilo.auth import SESSION_COOKIE, resolve_session
from certsilo.config import Settings, get_settings
from certsilo.crypto import Cipher, get_cipher
from certsilo.db import get_session
from certsilo.models import Role, User, UserSession

SessionDep = Annotated[Session, Depends(get_session)]
CipherDep = Annotated[Cipher, Depends(get_cipher)]
SettingsDep = Annotated[Settings, Depends(get_settings)]
# Cookie is not declared as an OpenAPI parameter on every route; read it from the request.
SessionToken = Annotated[str | None, Cookie(alias=SESSION_COOKIE, include_in_schema=False)]


def client_ip(request: Request) -> str | None:
    # Behind a proxy, run uvicorn with --proxy-headers so this is the real client.
    return request.client.host if request.client else None


def get_login_session(
    session: SessionDep, settings: SettingsDep, token: SessionToken = None
) -> UserSession:
    login = resolve_session(session, token, settings)
    if login is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")
    return login


LoginSessionDep = Annotated[UserSession, Depends(get_login_session)]


def require_user(login: LoginSessionDep) -> User:
    return login.user


CurrentUser = Annotated[User, Depends(require_user)]


def require_role(role: Role, *, read: Role | None = None) -> Callable[..., None]:
    """Dependency: at least ``role``, or ``read`` for requests that change nothing."""

    def check(request: Request, user: CurrentUser) -> None:
        needed = read if read and request.method in ("GET", "HEAD") else role
        if not Role(user.role).includes(needed):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "not allowed for your role")

    return check


def get_auditor(request: Request, session: SessionDep, user: CurrentUser) -> Auditor:
    return Auditor(session=session, actor=user, ip=client_ip(request))


AuditDep = Annotated[Auditor, Depends(get_auditor)]
