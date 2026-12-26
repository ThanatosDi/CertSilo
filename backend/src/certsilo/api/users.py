"""User management, for administrators.

Every change asks again for the password (and two-factor code) of the administrator, and is
refused for their own account: that one is changed on the account page. So the administrator who
makes a change always remains, and there is never none left.
"""

import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from certsilo import auth, passkeys, two_factor
from certsilo.api import confirm
from certsilo.api.deps import AuditDep, CipherDep, CurrentUser, SessionDep, SettingsDep
from certsilo.audit import Auditor
from certsilo.config import Settings
from certsilo.crypto import Cipher
from certsilo.models import Passkey, Role, User
from certsilo.schemas import (
    IdentityConfirmation,
    ManagedUserOut,
    UserActiveUpdate,
    UserCreate,
    UserPasswordReset,
    UserRoleUpdate,
)

router = APIRouter(prefix="/users", tags=["users"])


def _out(user: User, passkey_count: int) -> ManagedUserOut:
    out = ManagedUserOut.model_validate(user)
    out.passkey_count = passkey_count
    return out


def _passkey_count(session: Session, user: User) -> int:
    return len(passkeys.list_passkeys(session, user))


def _authorize(
    session: Session,
    user: User,
    body: IdentityConfirmation,
    cipher: Cipher,
    settings: Settings,
    audit: Auditor,
    action: str,
    target_id: uuid.UUID | None = None,
) -> User | None:
    """Confirm who is asking; return the user to change, locked until the commit."""
    if target_id == user.id:
        raise HTTPException(status.HTTP_409_CONFLICT, "your own account cannot be changed here")
    # All administrators, always in the same order: two who demote each other at the same time
    # wait for each other instead of both succeeding, and cannot deadlock.
    locked = session.scalars(
        select(User)
        .where(or_(User.role == Role.ADMIN, User.id == target_id))
        .order_by(User.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    if user not in locked or user.role != Role.ADMIN or not user.is_active:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "not allowed for your role")
    target = next((u for u in locked if u.id == target_id), None)
    if target_id is not None and target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "user not found")
    confirm.identity(session, user, cipher, settings, audit, action, body)
    return target


@router.get("", response_model=list[ManagedUserOut])
def list_users(session: SessionDep):
    counts = dict(
        session.execute(select(Passkey.user_id, func.count()).group_by(Passkey.user_id)).all()
    )
    users = session.scalars(select(User).order_by(User.username))
    return [_out(user, counts.get(user.id, 0)) for user in users]


@router.post("", response_model=ManagedUserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    body: UserCreate,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    _authorize(session, user, body, cipher, settings, audit, auth.USER_CREATE)
    try:
        with session.begin_nested():
            created = auth.create_user(session, body.username, body.new_password, body.role)
    except (ValueError, IntegrityError) as exc:
        session.commit()  # the code is used up
        message = "user already exists" if isinstance(exc, IntegrityError) else str(exc)
        raise HTTPException(status.HTTP_409_CONFLICT, message) from exc
    audit.record(
        auth.USER_CREATE,
        target_type="user",
        target_id=created.id,
        detail={"username": created.username, "role": created.role},
    )
    session.commit()
    return _out(created, 0)


@router.post("/{user_id}/role", response_model=ManagedUserOut)
def set_role(
    user_id: uuid.UUID,
    body: UserRoleUpdate,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    """Takes effect with the next request of that user."""
    target = _authorize(session, user, body, cipher, settings, audit, auth.USER_SET_ROLE, user_id)
    if target.role != body.role:
        audit.record(
            auth.USER_SET_ROLE,
            target_type="user",
            target_id=target.id,
            detail={"username": target.username, "role": body.role, "previous": target.role},
        )
        target.role = body.role
    session.commit()  # even if unchanged: the code is used up
    return _out(target, _passkey_count(session, target))


@router.post("/{user_id}/active", response_model=ManagedUserOut)
def set_active(
    user_id: uuid.UUID,
    body: UserActiveUpdate,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    """Enable the user, or disable and sign out."""
    action = auth.USER_ENABLE if body.active else auth.USER_DISABLE
    target = _authorize(session, user, body, cipher, settings, audit, action, user_id)
    target.is_active = body.active
    if not body.active:
        auth.revoke_user_sessions(session, target)
    audit.record(
        action, target_type="user", target_id=target.id, detail={"username": target.username}
    )
    session.commit()
    return _out(target, _passkey_count(session, target))


@router.post("/{user_id}/password", status_code=status.HTTP_204_NO_CONTENT)
def reset_password(
    user_id: uuid.UUID,
    body: UserPasswordReset,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    """Signs the user out. Two-factor authentication and passkeys stay."""
    target = _authorize(
        session, user, body, cipher, settings, audit, auth.USER_SET_PASSWORD, user_id
    )
    auth.set_password(session, target, body.new_password)
    audit.record(
        auth.USER_SET_PASSWORD,
        target_type="user",
        target_id=target.id,
        detail={"username": target.username},
    )
    session.commit()


@router.post("/{user_id}/disable-two-factor", status_code=status.HTTP_204_NO_CONTENT)
def disable_two_factor(
    user_id: uuid.UUID,
    body: IdentityConfirmation,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    """E.g. for a lost phone. Signs the user out."""
    target = _authorize(
        session, user, body, cipher, settings, audit, auth.USER_DISABLE_2FA, user_id
    )
    was_enabled = target.two_factor_enabled
    two_factor.disable(session, target)
    if was_enabled:
        auth.revoke_user_sessions(session, target)
    audit.record(
        auth.USER_DISABLE_2FA,
        target_type="user",
        target_id=target.id,
        detail={"username": target.username, "was_enabled": was_enabled},
    )
    session.commit()


@router.post("/{user_id}/delete-passkeys", status_code=status.HTTP_204_NO_CONTENT)
def delete_passkeys(
    user_id: uuid.UUID,
    body: IdentityConfirmation,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    """E.g. for a lost device. Signs the user out."""
    # Locked before the users, in the same order as when signing in: otherwise the two can deadlock.
    session.scalars(
        select(Passkey.id).where(Passkey.user_id == user_id).order_by(Passkey.id).with_for_update()
    ).all()
    target = _authorize(
        session, user, body, cipher, settings, audit, auth.USER_DELETE_PASSKEYS, user_id
    )
    count = passkeys.delete_all(session, target)
    auth.revoke_user_sessions(session, target)
    audit.record(
        auth.USER_DELETE_PASSKEYS,
        target_type="user",
        target_id=target.id,
        detail={"username": target.username, "count": count},
    )
    session.commit()
