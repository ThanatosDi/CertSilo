"""Default backend: secret value encrypted with ``certsilo.crypto`` and stored in the DB."""

from certsilo.crypto import Cipher, context_for

TYPE = "fernet"


def encrypt_field(cipher: Cipher, table: str, row_id: object, field: str, value: str) -> dict:
    return {"ciphertext": cipher.encrypt(value, context_for(table, row_id, field))}


def decrypt_field(cipher: Cipher, table: str, row_id: object, field: str, stored: dict) -> str:
    return cipher.decrypt(stored["ciphertext"], context_for(table, row_id, field))
