"""Startup: derive the root key and verify it matches the one the data was written with."""

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from certsilo.config import Settings
from certsilo.crypto import Cipher, DecryptionError, KdfParams, set_cipher
from certsilo.models import SystemSetting

KDF_KEY = "kdf"
KEY_CHECK_KEY = "key_check"
KEY_CHECK_CONTEXT = "system_settings:key_check:value"
KEY_CHECK_PLAINTEXT = "certsilo"


class EncryptionKeyMismatch(RuntimeError):
    pass


def _get_or_create(session: Session, key: str, value: dict) -> dict:
    # ON CONFLICT DO NOTHING: API and worker may start at the same time on a fresh install.
    session.execute(insert(SystemSetting).values(key=key, value=value).on_conflict_do_nothing())
    session.commit()
    return session.get(SystemSetting, key, populate_existing=True).value


def init_cipher(session: Session, settings: Settings) -> Cipher:
    params = KdfParams.from_json(_get_or_create(session, KDF_KEY, KdfParams.generate().to_json()))
    cipher = Cipher.from_passphrase(settings.encryption_key.get_secret_value(), params)

    check = _get_or_create(
        session,
        KEY_CHECK_KEY,
        {"ciphertext": cipher.encrypt(KEY_CHECK_PLAINTEXT, KEY_CHECK_CONTEXT)},
    )
    try:
        ok = cipher.decrypt(check["ciphertext"], KEY_CHECK_CONTEXT) == KEY_CHECK_PLAINTEXT
    except DecryptionError:
        ok = False
    if not ok:
        raise EncryptionKeyMismatch(
            "CERTSILO_ENCRYPTION_KEY does not match the key this database was initialised with"
        )

    set_cipher(cipher)
    return cipher
