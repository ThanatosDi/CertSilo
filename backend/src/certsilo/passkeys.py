"""Passkeys (WebAuthn, by py_webauthn): sign in without username and password.

- They are discoverable (the authenticator knows the account) and need user verification (PIN or
  biometrics). That makes two factors, so no two-factor code is asked for.
- They are bound to the host name of ``CERTSILO_PUBLIC_URL``; without it they are not available.
- The challenge is kept in an encrypted cookie, so that anonymous requests store nothing. The
  hash of a challenge is stored once it was used, so that no response works twice.
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import bytes_to_base64url, generate_challenge, options_to_json
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from certsilo.auth import now
from certsilo.crypto import Cipher, CryptoError
from certsilo.models import Passkey, UsedPasskeyChallenge, User

logger = logging.getLogger(__name__)

RP_NAME = "CertSilo"
CHALLENGE_COOKIE = "certsilo_passkey"
CHALLENGE_TTL = timedelta(minutes=5)
_TIMEOUT_MS = int(CHALLENGE_TTL.total_seconds() * 1000)


class PasskeyError(Exception):
    """The response is not valid. The message is for the audit log, not for the client."""


def rp_id(origin: str) -> str:
    return urlsplit(origin).hostname or ""


# --- challenges ------------------------------------------------------------------


def _context(user: User | None) -> str:
    # A challenge to register is only valid for its user, and never to sign in.
    return f"passkey_challenge:register:{user.id}" if user else "passkey_challenge:login"


def _seal(cipher: Cipher, challenge: bytes, user: User | None) -> str:
    expires = int((now() + CHALLENGE_TTL).timestamp())
    data = json.dumps({"challenge": bytes_to_base64url(challenge), "expires": expires})
    return cipher.encrypt(data, _context(user))


def _open(cipher: Cipher, sealed: str | None, user: User | None) -> tuple[bytes, datetime]:
    try:
        data = json.loads(cipher.decrypt(sealed or "", _context(user)))
    except (CryptoError, ValueError) as exc:
        raise PasskeyError("no valid challenge") from exc
    expires = datetime.fromtimestamp(data["expires"], UTC)
    if expires <= now():
        raise PasskeyError("challenge expired")
    return base64url_to_bytes(data["challenge"]), expires


def _use_up(session: Session, challenge: bytes, expires: datetime) -> None:
    """Of two simultaneous requests with the same challenge, the unique key lets one through."""
    session.execute(delete(UsedPasskeyChallenge).where(UsedPasskeyChallenge.expires_at < now()))
    digest = hashlib.sha256(challenge).hexdigest()
    try:
        with session.begin_nested():
            session.add(UsedPasskeyChallenge(challenge_hash=digest, expires_at=expires))
    except IntegrityError as exc:
        raise PasskeyError("challenge already used") from exc


# --- registration ----------------------------------------------------------------


def list_passkeys(session: Session, user: User) -> list[Passkey]:
    return list(
        session.scalars(
            select(Passkey).where(Passkey.user_id == user.id).order_by(Passkey.created_at)
        )
    )


def begin_registration(
    session: Session, user: User, cipher: Cipher, origin: str
) -> tuple[dict[str, Any], str]:
    """The options for ``navigator.credentials.create()`` and the value of the cookie."""
    challenge = generate_challenge()
    options = generate_registration_options(
        rp_id=rp_id(origin),
        rp_name=RP_NAME,
        user_id=user.id.bytes,
        user_name=user.username,
        challenge=challenge,
        timeout=_TIMEOUT_MS,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=p.credential_id) for p in list_passkeys(session, user)
        ],
    )
    return json.loads(options_to_json(options)), _seal(cipher, challenge, user)


def finish_registration(
    session: Session,
    user: User,
    cipher: Cipher,
    origin: str,
    sealed: str | None,
    credential: dict[str, Any],
    name: str,
) -> Passkey:
    challenge, expires = _open(cipher, sealed, user)
    try:
        verified = verify_registration_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=rp_id(origin),
            expected_origin=origin,
            require_user_verification=True,
        )
    except Exception as exc:  # arbitrary input: whatever fails, it is not verified
        logger.info("passkey registration rejected: %s", exc)
        raise PasskeyError("verification failed") from exc
    _use_up(session, challenge, expires)
    passkey = Passkey(
        user_id=user.id,
        name=name,
        credential_id=verified.credential_id,
        public_key=verified.credential_public_key,
        sign_count=verified.sign_count,
    )
    try:
        with session.begin_nested():
            session.add(passkey)
    except IntegrityError as exc:
        raise PasskeyError("already registered") from exc
    return passkey


# --- login -----------------------------------------------------------------------


def begin_login(cipher: Cipher, origin: str) -> tuple[dict[str, Any], str]:
    """The options for ``navigator.credentials.get()`` and the value of the cookie."""
    challenge = generate_challenge()
    options = generate_authentication_options(
        rp_id=rp_id(origin),
        challenge=challenge,
        timeout=_TIMEOUT_MS,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    return json.loads(options_to_json(options)), _seal(cipher, challenge, None)


def finish_login(
    session: Session, cipher: Cipher, origin: str, sealed: str | None, credential: dict[str, Any]
) -> Passkey:
    """The passkey that signed the challenge; its user may sign in."""
    challenge, expires = _open(cipher, sealed, None)
    try:
        credential_id = base64url_to_bytes(credential["rawId"])
        user_handle = base64url_to_bytes(credential["response"]["userHandle"])
    except Exception as exc:
        raise PasskeyError("malformed response") from exc
    # Locked until the commit: the signature counter is compared and then updated.
    passkey = session.scalar(
        select(Passkey).where(Passkey.credential_id == credential_id).with_for_update()
    )
    if passkey is None:
        raise PasskeyError("unknown passkey")
    try:
        verified = verify_authentication_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=rp_id(origin),
            expected_origin=origin,
            credential_public_key=passkey.public_key,
            credential_current_sign_count=passkey.sign_count,
            require_user_verification=True,
        )
    except Exception as exc:
        logger.info("passkey login rejected: %s", exc)
        raise PasskeyError("verification failed") from exc
    if user_handle != passkey.user_id.bytes:
        raise PasskeyError("passkey of another user")
    if not passkey.user.is_active:
        raise PasskeyError("user is disabled")
    _use_up(session, challenge, expires)
    passkey.sign_count = verified.new_sign_count
    passkey.last_used_at = now()
    return passkey


def delete_all(session: Session, user: User) -> int:
    return session.execute(delete(Passkey).where(Passkey.user_id == user.id)).rowcount
