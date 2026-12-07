import pytest

from certsilo.crypto import Cipher, DecryptionError, KdfParams, context_for

# Cheap Argon2 params to keep tests fast.
FAST = dict(time_cost=1, memory_cost=8, parallelism=1)


def make(passphrase: str = "correct horse battery staple", salt: bytes = b"s" * 16) -> Cipher:
    return Cipher.from_passphrase(passphrase, KdfParams(salt=salt, **FAST))


def test_roundtrip():
    c = make()
    ctx = context_for("dns_providers", "abc", "CF_DNS_API_TOKEN")
    blob = c.encrypt("secret-value", ctx)
    assert blob.startswith(f"v1:{c.key_id}:")
    assert c.decrypt(blob, ctx) == "secret-value"


def test_same_plaintext_different_ciphertext():
    c = make()
    assert c.encrypt("x", "t:1:f") != c.encrypt("x", "t:1:f")


def test_ciphertext_bound_to_context():
    c = make()
    blob = c.encrypt("x", context_for("dns_providers", "row-a", "TOKEN"))
    with pytest.raises(DecryptionError):
        c.decrypt(blob, context_for("dns_providers", "row-b", "TOKEN"))
    with pytest.raises(DecryptionError):
        c.decrypt(blob, context_for("dns_providers", "row-a", "OTHER"))


def test_wrong_passphrase_rejected():
    blob = make("key-one-1234567890").encrypt("x", "t:1:f")
    with pytest.raises(DecryptionError, match="written with key"):
        make("key-two-1234567890").decrypt(blob, "t:1:f")


def test_install_salt_changes_key():
    assert make(salt=b"a" * 16).key_id != make(salt=b"b" * 16).key_id


def test_tampered_ciphertext_rejected():
    c = make()
    blob = c.encrypt("x", "t:1:f")
    tampered = blob[:-4] + ("AAAA" if not blob.endswith("AAAA") else "BBBB")
    with pytest.raises(DecryptionError):
        c.decrypt(tampered, "t:1:f")


def test_kdf_params_json_roundtrip():
    p = KdfParams.generate()
    assert KdfParams.from_json(p.to_json()) == p
