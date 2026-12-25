"""Two-factor authentication of the logged-in user."""

from fastapi import APIRouter, HTTPException, status

from certsilo import auth, two_factor
from certsilo.api.deps import (
    AuditDep,
    CipherDep,
    CurrentUser,
    SessionDep,
    SessionToken,
    SettingsDep,
)
from certsilo.audit import Auditor
from certsilo.models import User
from certsilo.schemas import (
    PasswordConfirmation,
    RecoveryCodesOut,
    TwoFactorCode,
    TwoFactorConfirmation,
    TwoFactorOut,
    TwoFactorSetupOut,
)

router = APIRouter(prefix="/auth/two-factor", tags=["auth"])

WRONG_CODE = "the code is incorrect or was already used"


def _lock(session: SessionDep, user: User, *, enabled: bool) -> None:
    """Until the commit, so that simultaneous requests do not mix their secrets or codes."""
    session.refresh(user, with_for_update=True)
    if user.two_factor_enabled != enabled:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "two-factor authentication is not enabled"
            if enabled
            else "two-factor authentication is already enabled",
        )


def _check_throttle(session: SessionDep, user: User, audit: Auditor, settings, action: str) -> None:
    if auth.two_factor_throttled(session, user, audit, settings, action):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS, "too many failed attempts, try again later"
        )


def _fail(session: SessionDep, user: User, audit: Auditor, action: str, reason: str, message: str):
    audit.record(
        action, target_type="user", target_id=user.id, success=False, detail={"reason": reason}
    )
    session.commit()
    raise HTTPException(status.HTTP_400_BAD_REQUEST, message)


def _check_password(
    session: SessionDep, user: User, audit: Auditor, action: str, password: str
) -> None:
    if not auth.verify_password(user, password):
        reason = "wrong current password"
        _fail(session, user, audit, action, reason, "current password is incorrect")


@router.get("", response_model=TwoFactorOut)
def get_two_factor(session: SessionDep, user: CurrentUser):
    return TwoFactorOut(
        enabled=user.two_factor_enabled,
        enabled_at=user.totp_enabled_at,
        recovery_codes_left=two_factor.recovery_codes_left(session, user),
    )


@router.post("/setup", response_model=TwoFactorSetupOut)
def set_up(
    body: PasswordConfirmation,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    """Create a secret for the authenticator app. Not in effect until /enable."""
    _lock(session, user, enabled=False)
    _check_throttle(session, user, audit, settings, auth.TWO_FACTOR_SETUP)
    _check_password(session, user, audit, auth.TWO_FACTOR_SETUP, body.current_password)
    secret, uri = two_factor.begin_setup(user, cipher)
    audit.record(auth.TWO_FACTOR_SETUP, target_type="user", target_id=user.id)
    session.commit()
    return TwoFactorSetupOut(secret=secret, uri=uri)


@router.post("/enable", response_model=RecoveryCodesOut)
def enable(
    body: TwoFactorCode,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
    token: SessionToken = None,
):
    """Turn it on, once a code proves that the app has the secret. Signs out other sessions."""
    _lock(session, user, enabled=False)
    if user.totp_secret_ciphertext is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "start the setup first")
    _check_throttle(session, user, audit, settings, auth.TWO_FACTOR_ENABLE)
    if not two_factor.use_totp(session, user, cipher, body.code):
        _fail(session, user, audit, auth.TWO_FACTOR_ENABLE, auth.WRONG_CODE, WRONG_CODE)
    codes = two_factor.enable(session, user)
    # They were started without a second factor.
    auth.revoke_user_sessions(session, user, keep_token=token)
    audit.record(auth.TWO_FACTOR_ENABLE, target_type="user", target_id=user.id)
    session.commit()
    return RecoveryCodesOut(recovery_codes=codes)


def _confirm(
    body: TwoFactorConfirmation,
    session: SessionDep,
    user: User,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: Auditor,
    action: str,
) -> None:
    """Both factors again: an open session alone must not weaken the protection."""
    _lock(session, user, enabled=True)
    _check_throttle(session, user, audit, settings, action)
    _check_password(session, user, audit, action, body.current_password)
    if two_factor.use_code(session, user, cipher, body.code) is None:
        _fail(session, user, audit, action, auth.WRONG_CODE, WRONG_CODE)


@router.post("/disable", status_code=status.HTTP_204_NO_CONTENT)
def disable(
    body: TwoFactorConfirmation,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    _confirm(body, session, user, cipher, settings, audit, auth.TWO_FACTOR_DISABLE)
    two_factor.disable(session, user)
    audit.record(auth.TWO_FACTOR_DISABLE, target_type="user", target_id=user.id)
    session.commit()


@router.post("/recovery-codes", response_model=RecoveryCodesOut)
def replace_recovery_codes(
    body: TwoFactorConfirmation,
    session: SessionDep,
    user: CurrentUser,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    """Create new recovery codes; the previous ones stop working."""
    _confirm(body, session, user, cipher, settings, audit, auth.TWO_FACTOR_RECOVERY_CODES)
    codes = two_factor.replace_recovery_codes(session, user)
    audit.record(auth.TWO_FACTOR_RECOVERY_CODES, target_type="user", target_id=user.id)
    session.commit()
    return RecoveryCodesOut(recovery_codes=codes)
