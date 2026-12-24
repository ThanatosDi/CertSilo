"""Users, passwords and server-side sessions.

- Passwords: Argon2id via argon2-cffi ``PasswordHasher``.
- Sessions: the cookie holds 32 random bytes (urlsafe); the DB stores only SHA-256 of it,
  so a DB leak does not leak usable sessions. Idle timeout, extended on use.
- Login throttling counts recent failed ``auth.login`` audit rows per username + IP, and per IP.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from functools import lru_cache

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from certsilo.config import Settings
from certsilo.models import AuditLog, User, UserSession

SESSION_COOKIE = "certsilo_session"
LOGIN_ACTION = "auth.login"
THROTTLED = "throttled"  # detail.reason of a refused attempt
MIN_PASSWORD_LENGTH = 12
# Re-write expires_at at most this often per session.
_EXTEND_GRANULARITY = timedelta(minutes=5)

_hasher = PasswordHasher()


class PasswordPolicyError(ValueError):
    pass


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


def hash_password(password: str) -> str:
    check_password_policy(password)
    return _hasher.hash(password)


@lru_cache
def _dummy_hash() -> str:
    return _hasher.hash(secrets.token_urlsafe(16))


def verify_password(user: User | None, password: str) -> bool:
    """Constant-ish time: an unknown user still costs one Argon2 verification."""
    try:
        _hasher.verify(user.password_hash if user else _dummy_hash(), password)
    except (VerificationError, InvalidHashError):
        return False
    return user is not None


def maybe_rehash(user: User, password: str) -> None:
    if _hasher.check_needs_rehash(user.password_hash):
        user.password_hash = _hasher.hash(password)


# --- users -----------------------------------------------------------------------


def get_user_by_username(session: Session, username: str) -> User | None:
    return session.scalar(select(User).where(User.username == normalize_username(username)))


def create_user(session: Session, username: str, password: str) -> User:
    name = normalize_username(username)
    if not name:
        raise ValueError("username must not be empty")
    if get_user_by_username(session, name):
        raise ValueError(f"user {name!r} already exists")
    user = User(username=name, password_hash=hash_password(password))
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
    session.add(
        UserSession(
            token_hash=_token_hash(token),
            user_id=user.id,
            expires_at=now() + timedelta(hours=settings.session_ttl_hours),
            ip=ip,
            user_agent=(user_agent or "")[:255] or None,
        )
    )
    user.last_login_at = now()
    return token


def resolve_session(session: Session, token: str | None, settings: Settings) -> UserSession | None:
    """Return the live session for ``token`` (extending it), or None."""
    if not token:
        return None
    row = session.scalar(select(UserSession).where(UserSession.token_hash == _token_hash(token)))
    if row is None:
        return None
    current = now()
    if as_utc(row.expires_at) <= current or not row.user.is_active:
        session.delete(row)
        session.commit()
        return None
    ttl = timedelta(hours=settings.session_ttl_hours)
    if as_utc(row.expires_at) - current < ttl - _EXTEND_GRANULARITY:
        row.expires_at = current + ttl
        session.commit()
    return row


def revoke_session(session: Session, token: str | None) -> None:
    if token:
        session.execute(delete(UserSession).where(UserSession.token_hash == _token_hash(token)))


def revoke_user_sessions(session: Session, user: User, *, keep_token: str | None = None) -> None:
    stmt = delete(UserSession).where(UserSession.user_id == user.id)
    if keep_token:
        stmt = stmt.where(UserSession.token_hash != _token_hash(keep_token))
    session.execute(stmt)


# --- throttling ------------------------------------------------------------------


def login_throttled(session: Session, username: str, ip: str | None, settings: Settings) -> bool:
    """Too many recent failures for this username from this IP, or from this IP in total.

    Never per username alone: anyone could then lock an account out by failing on purpose.
    Refused attempts do not count either, or retrying would extend the block forever.
    """
    since = now() - timedelta(minutes=settings.login_failure_window_minutes)
    failures = (
        select(func.count())
        .select_from(AuditLog)
        .where(
            AuditLog.action == LOGIN_ACTION,
            AuditLog.success.is_(False),
            AuditLog.created_at >= since,
            AuditLog.ip == ip,  # None becomes IS NULL
            AuditLog.detail["reason"].as_string().is_distinct_from(THROTTLED),
        )
    )
    if session.scalar(failures) >= settings.login_max_failures_per_ip:
        return True
    per_user = failures.where(AuditLog.actor == normalize_username(username))
    return session.scalar(per_user) >= settings.login_max_failures
