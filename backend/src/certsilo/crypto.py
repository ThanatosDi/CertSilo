"""Field-level encryption.

Key hierarchy::

    CERTSILO_ENCRYPTION_KEY (any string)
      └─ Argon2id(install salt)                    -> root key (32 bytes, memory only)
           └─ HKDF-SHA256(per-record salt, info)   -> per-record Fernet key

``info`` is the record *context* (``table:row_id:field``), so a ciphertext only
decrypts in the row/column it was written for; copying it elsewhere fails.

Stored format::

    v1:<key_id>:<salt b64url>:<fernet token>
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from dataclasses import asdict, dataclass

from argon2.low_level import Type, hash_secret_raw
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FORMAT_VERSION = "v1"
RECORD_SALT_BYTES = 16
INSTALL_SALT_BYTES = 16


class CryptoError(Exception):
    pass


class DecryptionError(CryptoError):
    pass


@dataclass(frozen=True)
class KdfParams:
    """Argon2id parameters. Stored in DB next to the install salt so they can change later."""

    salt: bytes
    time_cost: int = 3
    memory_cost: int = 64 * 1024  # KiB -> 64 MiB
    parallelism: int = 4

    @classmethod
    def generate(cls) -> KdfParams:
        return cls(salt=os.urandom(INSTALL_SALT_BYTES))

    def to_json(self) -> dict:
        data = asdict(self)
        data["salt"] = _b64e(self.salt)
        return data

    @classmethod
    def from_json(cls, data: dict) -> KdfParams:
        return cls(**{**data, "salt": _b64d(data["salt"])})


def context_for(table: str, row_id: object, field: str) -> str:
    return f"{table}:{row_id}:{field}"


class Cipher:
    def __init__(self, root_key: bytes):
        if len(root_key) != 32:
            raise CryptoError("root key must be 32 bytes")
        self._root_key = root_key
        self.key_id = hmac.new(root_key, b"certsilo:key-id", hashlib.sha256).hexdigest()[:8]

    @classmethod
    def from_passphrase(cls, passphrase: str, params: KdfParams) -> Cipher:
        root = hash_secret_raw(
            secret=passphrase.encode(),
            salt=params.salt,
            time_cost=params.time_cost,
            memory_cost=params.memory_cost,
            parallelism=params.parallelism,
            hash_len=32,
            type=Type.ID,
        )
        return cls(root)

    def _fernet(self, salt: bytes, context: str) -> Fernet:
        key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=f"certsilo:{context}".encode(),
        ).derive(self._root_key)
        return Fernet(base64.urlsafe_b64encode(key))

    def encrypt(self, plaintext: str, context: str) -> str:
        salt = os.urandom(RECORD_SALT_BYTES)
        token = self._fernet(salt, context).encrypt(plaintext.encode()).decode()
        return f"{FORMAT_VERSION}:{self.key_id}:{_b64e(salt)}:{token}"

    def decrypt(self, blob: str, context: str) -> str:
        try:
            version, key_id, salt_b64, token = blob.split(":", 3)
        except ValueError as exc:
            raise DecryptionError("malformed ciphertext") from exc
        if version != FORMAT_VERSION:
            raise DecryptionError(f"unsupported ciphertext version {version!r}")
        if key_id != self.key_id:
            raise DecryptionError(
                f"ciphertext was written with key {key_id}, current key is {self.key_id}"
            )
        try:
            return self._fernet(_b64d(salt_b64), context).decrypt(token.encode()).decode()
        except InvalidToken as exc:
            raise DecryptionError("ciphertext does not match key or context") from exc


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ---------------------------------------------------------------------------
# Process-wide cipher, set once at startup by ``certsilo.bootstrap``.
# ---------------------------------------------------------------------------
_cipher: Cipher | None = None


def set_cipher(cipher: Cipher) -> None:
    global _cipher
    _cipher = cipher


def get_cipher() -> Cipher:
    if _cipher is None:
        raise CryptoError("cipher not initialised; call certsilo.bootstrap.init_cipher() first")
    return _cipher
