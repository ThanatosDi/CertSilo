"""Two-factor authentication: TOTP (RFC 6238, by PyOTP) and single-use recovery codes.

- The TOTP secret is encrypted, not hashed: checking a code needs it.
- Each code works once: the time step of the last accepted one is stored.
- Recovery codes are random (80 bits), so a plain SHA-256 is enough to store them.
"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
import unicodedata

import pyotp
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.orm import Session

from certsilo.auth import now
from certsilo.crypto import Cipher, context_for
from certsilo.models import RecoveryCode, User

ISSUER = "CertSilo"
# PyOTP's defaults are used on purpose (6 digits, 30 seconds, SHA-1): several authenticator
# apps ignore other values in the URI.

# Also accept the previous and the next code, for clocks that are slightly off.
DRIFT_STEPS = 1
RECOVERY_CODES = 10
RECOVERY_CODE_BYTES = 10


def _context(user: User) -> str:
    return context_for("users", user.id, "totp_secret")


def _normalize(code: str) -> str:
    # NFKC: input methods for Chinese or Japanese may produce full-width digits.
    return re.sub(r"[\s-]", "", unicodedata.normalize("NFKC", code)).upper()


def _hash(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def begin_setup(user: User, cipher: Cipher) -> tuple[str, str]:
    """Store a new secret, not in effect yet. Returns it (base32) and its otpauth URI."""
    secret = pyotp.random_base32()  # 160 bits
    user.totp_secret_ciphertext = cipher.encrypt(secret, _context(user))
    user.totp_last_step = None
    return secret, pyotp.TOTP(secret).provisioning_uri(user.username, issuer_name=ISSUER)


def use_totp(session: Session, user: User, cipher: Cipher, code: str) -> bool:
    """Whether the code is valid now. It is not accepted a second time."""
    code = _normalize(code)
    if user.totp_secret_ciphertext is None:
        return False
    totp = pyotp.TOTP(cipher.decrypt(user.totp_secret_ciphertext, _context(user)))
    try:
        step = totp.verify_and_get_timecode(code, valid_window=DRIFT_STEPS)
    except pyotp.OTPVerificationError:
        return False
    # One statement, so that of two simultaneous requests only one succeeds.
    result = session.execute(
        update(User)
        .where(User.id == user.id, or_(User.totp_last_step.is_(None), User.totp_last_step < step))
        .values(totp_last_step=step)
    )
    return result.rowcount == 1


def use_recovery_code(session: Session, user: User, code: str) -> bool:
    """Delete the recovery code; False if there is no such code."""
    result = session.execute(
        delete(RecoveryCode).where(
            RecoveryCode.user_id == user.id, RecoveryCode.code_hash == _hash(_normalize(code))
        )
    )
    return result.rowcount == 1


def use_code(session: Session, user: User, cipher: Cipher, code: str) -> str | None:
    """Use up a TOTP or recovery code. Returns which one it was; None if it is not valid."""
    if use_totp(session, user, cipher, code):
        return "totp"
    if use_recovery_code(session, user, code):
        return "recovery_code"
    return None


def enable(session: Session, user: User) -> list[str]:
    """Require a code at login from now on. Returns the recovery codes."""
    user.totp_enabled_at = now()
    return replace_recovery_codes(session, user)


def disable(session: Session, user: User) -> None:
    user.totp_secret_ciphertext = user.totp_enabled_at = user.totp_last_step = None
    session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))


def replace_recovery_codes(session: Session, user: User) -> list[str]:
    """Returns the new codes; only their hashes are stored."""
    session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    codes = [
        base64.b32encode(secrets.token_bytes(RECOVERY_CODE_BYTES)).decode()
        for _ in range(RECOVERY_CODES)
    ]
    session.add_all(RecoveryCode(user_id=user.id, code_hash=_hash(code)) for code in codes)
    return ["-".join(code[i : i + 4] for i in range(0, len(code), 4)) for code in codes]


def recovery_codes_left(session: Session, user: User) -> int:
    return session.scalar(
        select(func.count()).select_from(RecoveryCode).where(RecoveryCode.user_id == user.id)
    )
