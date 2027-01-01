"""Two-factor authentication of the logged-in user."""

from fastapi import APIRouter, HTTPException, status

from certsilo import auth, two_factor
from certsilo.api import confirm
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


def _lock(session: SessionDep, user: User, *, enabled: bool) -> None:
    """Until the commit, so that simultaneous requests do not mix their secrets or codes."""
    confirm.lock(session, user)
    if user.two_factor_enabled != enabled:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "two-factor authentication is not enabled"
            if enabled
            else "two-factor authentication is already enabled",
        )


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
    confirm.check_throttle(session, user, audit, settings, auth.TWO_FACTOR_SETUP)
    confirm.check_password(session, user, audit, auth.TWO_FACTOR_SETUP, body.current_password)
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
    confirm.check_throttle(session, user, audit, settings, auth.TWO_FACTOR_ENABLE)
    if not two_factor.use_totp(session, user, cipher, body.code):
        action = auth.TWO_FACTOR_ENABLE
        confirm.fail(session, user, audit, action, auth.WRONG_CODE, confirm.WRONG_CODE)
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
    confirm.check_throttle(session, user, audit, settings, action)
    confirm.check_password(session, user, audit, action, body.current_password)
    confirm.check_code(session, user, cipher, audit, action, body.code)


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
