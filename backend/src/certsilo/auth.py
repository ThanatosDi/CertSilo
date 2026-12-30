"""Users, passwords and server-side sessions.

- Passwords: Argon2id via argon2-cffi ``PasswordHasher``, only a few at a time: each one takes
  64 MiB, and anyone can cause them by trying to log in.
- Sessions: the cookie holds 32 random bytes (urlsafe); the DB stores only SHA-256 of it,
  so a DB leak does not leak usable sessions. Idle timeout, extended on use, but never past
  ``session_max_days`` (general settings) after the login.
- Login throttling counts recent failed ``auth.login`` audit rows per username + IP, and per IP.
  ``login_lock`` makes simultaneous logins count one after the other.
- Wrong passwords or codes when a logged-in user changes how to sign in are limited per user.
- Two-factor codes: see ``certsilo.two_factor``; their throttling is here.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
import uuid
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from threading import BoundedSemaphore, Lock

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy import ColumnElement, delete, func, select, text
from sqlalchemy.orm import Session

from certsilo.audit import Auditor
from certsilo.config import Settings
from certsilo.general_settings import load_general_settings
from certsilo.models import AuditLog, Role, User, UserSession

SESSION_COOKIE = "certsilo_session"
LOGIN_ACTION = "auth.login"
# Correct password, but no two-factor code yet: the first step of every login with one. If no
# login follows, someone else may know the password.
LOGIN_PASSWORD_OK_ACTION = "auth.login.password_ok"
PASSWORD_ACTION = "auth.password_change"
TWO_FACTOR_SETUP = "auth.two_factor_setup"
TWO_FACTOR_ENABLE = "auth.two_factor_enable"
TWO_FACTOR_DISABLE = "auth.two_factor_disable"
TWO_FACTOR_RECOVERY_CODES = "auth.two_factor_recovery_codes"
PASSKEY_ADD = "auth.passkey_add"
PASSKEY_DELETE = "auth.passkey_delete"
USER_CREATE = "user.create"
USER_SET_ROLE = "user.set_role"
USER_SET_PASSWORD = "user.set_password"
USER_ENABLE = "user.enable"
USER_DISABLE = "user.disable"
USER_DISABLE_2FA = "user.disable_2fa"
USER_DELETE_PASSKEYS = "user.delete_passkeys"
DEPLOY_TOKEN_CREATE = "deploy_token.create"
DEPLOY_TOKEN_UPDATE = "deploy_token.update"
DEPLOY_TARGET_CREATE = "deploy_target.create"
DEPLOY_TARGET_UPDATE = "deploy_target.update"
THROTTLED = "throttled"  # detail.reason of a refused attempt
WRONG_CODE = "wrong two-factor code"  # detail.reason
UNKNOWN_PASSKEY_USER = "(passkey)"  # actor of a failed login with a passkey
MIN_PASSWORD_LENGTH = 12
# Re-write expires_at at most this often per session.
_EXTEND_GRANULARITY = timedelta(minutes=5)

# One row per user + IP within this time.
_PASSWORD_OK_INTERVAL = timedelta(minutes=5)

_hasher = PasswordHasher()
_argon2_slots = BoundedSemaphore(4)
ARGON2_WAIT_SECONDS = 10.0
# For databases without advisory locks (SQLite in unit tests). A fixed number, because anyone can
# invent usernames.
_login_locks = [Lock() for _ in range(64)]

log = logging.getLogger(__name__)


class PasswordPolicyError(ValueError):
    pass


class AuthBusyError(Exception):
    """Too many passwords are being checked at the moment."""


def now() -> datetime:
    return datetime.now(UTC)


def as_utc(value: datetime) -> datetime:
    """SQLite returns naive datetimes; everything is stored in UTC."""
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def normalize_username(username: str) -> str:
    return username.strip().lower()


# --- passwords -------------------------------------------------------------------


def check_password_policy(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise PasswordPolicyError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")


@contextmanager
def _argon2_slot() -> Iterator[None]:
    """Around every Argon2 calculation. Not reentrant."""
    if not _argon2_slots.acquire(timeout=ARGON2_WAIT_SECONDS):
        # Not in the audit log: anyone could fill it this way.
        log.warning("refused a request: too many passwords are being checked at the same time")
        raise AuthBusyError
    try:
        yield
    finally:
        _argon2_slots.release()


def hash_password(password: str) -> str:
    check_password_policy(password)
    with _argon2_slot():
        return _hasher.hash(password)


@lru_cache
def dummy_hash() -> str:
    """Calculated when the API starts, so that no request has to."""
    with _argon2_slot():
        return _hasher.hash(secrets.token_urlsafe(16))


@dataclass(frozen=True)
class LoginSnapshot:
    """What checking a password needs, without the database session."""

    id: uuid.UUID
    password_hash: str


def verify_password(user: User | LoginSnapshot | None, password: str) -> bool:
    """Constant-ish time: an unknown user still costs one Argon2 verification."""
    password_hash = user.password_hash if user else dummy_hash()
    try:
        with _argon2_slot():
            _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False
    return user is not None


def rehash(password_hash: str, password: str) -> str | None:
    """A new hash of the (correct) password if the Argon2 parameters have changed."""
    if not _hasher.check_needs_rehash(password_hash):
        return None
    with _argon2_slot():
        return _hasher.hash(password)


# --- users -----------------------------------------------------------------------


def get_user_by_username(session: Session, username: str) -> User | None:
    return session.scalar(select(User).where(User.username == normalize_username(username)))


def create_user(session: Session, username: str, password: str, role: Role) -> User:
    name = normalize_username(username)
    if not name:
        raise ValueError("username must not be empty")
    if get_user_by_username(session, name):
        raise ValueError(f"user {name!r} already exists")
    user = User(username=name, password_hash=hash_password(password), role=role)
    session.add(user)
    session.flush()
    return user


def set_password(session: Session, user: User, password: str) -> None:
    """Change the password and sign the user out everywhere."""
    user.password_hash = hash_password(password)
    revoke_user_sessions(session, user)


# --- sessions --------------------------------------------------------------------


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _max_age(session: Session) -> timedelta:
    return timedelta(days=load_general_settings(session).session_max_days)


def create_session(
    session: Session,
    user: User,
    settings: Settings,
    *,
    ip: str | None = None,
    user_agent: str | None = None,
) -> str:
    """Create a session row and return the raw token for the cookie."""
    # Opportunistic cleanup; keeps the table small without a scheduled job.
    session.execute(delete(UserSession).where(UserSession.expires_at < now()))
    token = secrets.token_urlsafe(32)
    current = now()
    session.add(
        UserSession(
            token_hash=_token_hash(token),
            user_id=user.id,
            created_at=current,
            expires_at=current
            + min(timedelta(hours=settings.session_ttl_hours), _max_age(session)),
            ip=ip,
            user_agent=(user_agent or "")[:255] or None,
        )
    )
    user.last_login_at = current
    return token


def resolve_session(session: Session, token: str | None, settings: Settings) -> UserSession | None:
    """Return the live session for ``token`` (extending it), or None."""
    if not token:
        return None
    row = session.scalar(select(UserSession).where(UserSession.token_hash == _token_hash(token)))
    if row is None:
        return None
    current = now()
    # From created_at each time, so that a changed setting applies to existing sessions.
    deadline = as_utc(row.created_at) + _max_age(session)
    if min(as_utc(row.expires_at), deadline) <= current or not row.user.is_active:
        session.delete(row)
        session.commit()
        return None
    expires = min(current + timedelta(hours=settings.session_ttl_hours), deadline)
    if expires - as_utc(row.expires_at) > _EXTEND_GRANULARITY:
        row.expires_at = expires
        session.commit()
    return row


def delete_sessions_older_than(session: Session, days: int) -> None:
    session.execute(
        delete(UserSession).where(UserSession.created_at <= now() - timedelta(days=days)),
        # Not compared in Python: SQLite returned naive datetimes for the loaded rows.
        execution_options={"synchronize_session": False},
    )


def revoke_session(session: Session, token: str | None) -> None:
    if token:
        session.execute(delete(UserSession).where(UserSession.token_hash == _token_hash(token)))


def revoke_user_sessions(session: Session, user: User, *, keep_token: str | None = None) -> None:
    stmt = delete(UserSession).where(UserSession.user_id == user.id)
    if keep_token:
        stmt = stmt.where(UserSession.token_hash != _token_hash(keep_token))
    session.execute(stmt)


# --- throttling ------------------------------------------------------------------


@contextmanager
def login_lock(session: Session, ip: str | None, username: str) -> Iterator[None]:
    """One login at a time per IP and per username, from counting the failures to recording one.

    On PostgreSQL the locks end with the transaction. So inside: check, write, and commit exactly
    once, at the end. Always the IP first, so that two logins cannot wait for each other.
    """
    keys = (f"certsilo:login:ip:{ip or ''}", f"certsilo:login:user:{username}")
    if session.get_bind().dialect.name == "postgresql":
        for key in keys:
            session.execute(
                text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"), {"k": key}
            )
        yield
        return
    with ExitStack() as held:
        # Sorted and without duplicates: both keys may belong to the same lock.
        for index in sorted({hash(key) % len(_login_locks) for key in keys}):
            held.enter_context(_login_locks[index])
        yield


def _count_recent(
    session: Session, settings: Settings, *where: ColumnElement[bool], refused: bool = False
) -> int:
    """Failed attempts within the window: really checked ones, or the ``refused`` ones."""
    since = now() - timedelta(minutes=settings.login_failure_window_minutes)
    reason = AuditLog.detail["reason"].as_string()
    return session.scalar(
        select(func.count())
        .select_from(AuditLog)
        .where(
            AuditLog.success.is_(False),
            AuditLog.created_at >= since,
            reason == THROTTLED if refused else reason.is_distinct_from(THROTTLED),
            *where,
        )
    )


def _refuse(
    session: Session, auditor: Auditor, settings: Settings, action: str, actor: str, *where
) -> None:
    """Record a refusal, but only the first one per window: anyone can cause refusals, and
    a row for each would let them fill the database."""
    if not _count_recent(session, settings, *where, refused=True):
        auditor.record(action, success=False, actor_name=actor, detail={"reason": THROTTLED})
        session.commit()


def login_throttled(session: Session, username: str, auditor: Auditor, settings: Settings) -> bool:
    """Too many recent failures for this username from this IP, or from this IP in total.

    Never per username alone: anyone could then lock an account out by failing on purpose.
    Refused attempts do not count either, or retrying would extend the block forever.
    """
    actor = normalize_username(username)
    by_ip = (AuditLog.action == LOGIN_ACTION, AuditLog.ip == auditor.ip)  # None becomes IS NULL
    by_user = (*by_ip, AuditLog.actor == actor)
    # Per IP first: its refusals are recorded once whatever the username, so that inventing
    # usernames does not add rows.
    for where, limit in (
        (by_ip, settings.login_max_failures_per_ip),
        (by_user, settings.login_max_failures),
    ):
        if _count_recent(session, settings, *where) >= limit:
            _refuse(session, auditor, settings, LOGIN_ACTION, actor, *where)
            return True
    return False


def passkey_login_throttled(session: Session, auditor: Auditor, settings: Settings) -> bool:
    """Too many failed logins from this IP. Signatures cannot be guessed: this limits the audit
    rows and the work that anyone can cause."""
    where = (AuditLog.action == LOGIN_ACTION, AuditLog.ip == auditor.ip)
    if _count_recent(session, settings, *where) < settings.login_max_failures_per_ip:
        return False
    _refuse(session, auditor, settings, LOGIN_ACTION, UNKNOWN_PASSKEY_USER, *where)
    return True


def record_password_ok(session: Session, user: User, auditor: Auditor) -> None:
    """Does not count as a failure."""
    recorded = select(AuditLog.id).where(
        AuditLog.action == LOGIN_PASSWORD_OK_ACTION,
        AuditLog.actor == user.username,
        AuditLog.ip == auditor.ip,
        AuditLog.created_at >= now() - _PASSWORD_OK_INTERVAL,
    )
    if session.scalar(recorded.limit(1)) is None:
        auditor.record(
            LOGIN_PASSWORD_OK_ACTION,
            target_type="user",
            target_id=user.id,
            actor_name=user.username,
        )


def login_code_throttled(
    session: Session, user: User, auditor: Auditor, settings: Settings
) -> bool:
    """Too many wrong two-factor codes for this user, from any IP.

    Only checked after the correct password, so it cannot be used to lock out an account
    without knowing that. Without it, many IPs could together guess the 6 digits.
    """
    where = (AuditLog.action == LOGIN_ACTION, AuditLog.actor == user.username)
    wrong_code = AuditLog.detail["reason"].as_string() == WRONG_CODE
    if _count_recent(session, settings, *where, wrong_code) < settings.login_max_failures:
        return False
    _refuse(session, auditor, settings, LOGIN_ACTION, user.username, *where)
    return True


def sign_in_change_throttled(
    session: Session, user: User, auditor: Auditor, settings: Settings, action: str
) -> bool:
    """Too many wrong passwords or codes for this user when changing the password, two-factor
    authentication, passkeys, other users, deploy tokens or targets."""
    actions = (
        PASSWORD_ACTION,
        TWO_FACTOR_SETUP,
        TWO_FACTOR_ENABLE,
        TWO_FACTOR_DISABLE,
        TWO_FACTOR_RECOVERY_CODES,
        PASSKEY_ADD,
        PASSKEY_DELETE,
        USER_CREATE,
        USER_SET_ROLE,
        USER_SET_PASSWORD,
        USER_ENABLE,
        USER_DISABLE,
        USER_DISABLE_2FA,
        USER_DELETE_PASSKEYS,
        DEPLOY_TOKEN_CREATE,
        DEPLOY_TOKEN_UPDATE,
        DEPLOY_TARGET_CREATE,
        DEPLOY_TARGET_UPDATE,
    )
    where = (AuditLog.action.in_(actions), AuditLog.actor_id == user.id)
    if _count_recent(session, settings, *where) < settings.login_max_failures:
        return False
    _refuse(session, auditor, settings, action, user.username, *where)
    return True
