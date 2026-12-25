"""Ask again for the password and the two-factor code: an open session alone must not be enough
to change how a user signs in."""

from typing import NoReturn

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from certsilo import auth, two_factor
from certsilo.audit import Auditor
from certsilo.config import Settings
from certsilo.crypto import Cipher
from certsilo.models import User

WRONG_CODE = "the code is incorrect or was already used"


def lock(session: Session, user: User) -> None:
    """Until the commit, so that simultaneous attempts are counted one after the other."""
    session.refresh(user, with_for_update=True)


def check_throttle(
    session: Session, user: User, audit: Auditor, settings: Settings, action: str
) -> None:
    if auth.sign_in_change_throttled(session, user, audit, settings, action):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS, "too many failed attempts, try again later"
        )


def fail(
    session: Session, user: User, audit: Auditor, action: str, reason: str, message: str
) -> NoReturn:
    audit.record(
        action, target_type="user", target_id=user.id, success=False, detail={"reason": reason}
    )
    session.commit()
    raise HTTPException(status.HTTP_400_BAD_REQUEST, message)


def check_password(
    session: Session, user: User, audit: Auditor, action: str, password: str
) -> None:
    if not auth.verify_password(user, password):
        reason = "wrong current password"
        fail(session, user, audit, action, reason, "current password is incorrect")


def check_code(
    session: Session, user: User, cipher: Cipher, audit: Auditor, action: str, code: str
) -> None:
    if two_factor.use_code(session, user, cipher, code) is None:
        fail(session, user, audit, action, auth.WRONG_CODE, WRONG_CODE)
