import json
from types import SimpleNamespace

import pytest

from certsilo.secrets.base import InvalidSecretRef, SecretBackendError
from certsilo.secrets.registry import all_backend_classes, get_backend_class

PAT = "pst_" + "a" * 64 + "::" + "S2V5LWtleQ"


def test_all_providers_registered():
    types = {cls.type for cls in all_backend_classes()}
    assert types == {"proton_pass", "gcp_secret_manager", "onepassword", "bitwarden"}


def test_credentials_schema_marks_secrets_as_password():
    for cls in all_backend_classes():
        props = cls.Credentials.model_json_schema()["properties"]
        assert any(p.get("format") == "password" for p in props.values()), cls.type


CASES = {
    "proton_pass": (
        {"personal_access_token": PAT},
        ["pass://Infra/Cloudflare/api_token", "pass://My Vault/My Item/Sec.field"],
        ["pass://Infra/Cloudflare", "pass://Infra/Cloudflare/", "op://a/b/c", "pass://"],
    ),
    "gcp_secret_manager": (
        {"service_account_json": "{}"},
        ["projects/p/secrets/s/versions/latest", "projects/p/secrets/s/versions/3"],
        ["projects/p/secrets/s", "secrets/s/versions/1"],
    ),
    "onepassword": (
        {"service_account_token": "ops_x"},
        ["op://Infra/Cloudflare/credential", "op://v/i/section/field"],
        ["op://v/i", "pass://v/i/f", "v/i/f"],
    ),
    "bitwarden": (
        {"access_token": "0.x"},
        ["3f2a7c1e-0b9d-4c8e-9a51-6d2e8f4b7a10"],
        ["not-a-uuid", ""],
    ),
}


@pytest.mark.parametrize("type_", CASES)
def test_validate_ref(type_):
    creds, good, bad = CASES[type_]
    backend = get_backend_class(type_).from_dict(creds)
    assert backend.ref_example
    for ref in good:
        backend.validate_ref(ref)
    for ref in bad:
        with pytest.raises(InvalidSecretRef):
            backend.validate_ref(ref)


def _gcp(key: str):
    return get_backend_class("gcp_secret_manager").from_dict({"service_account_json": key})


def test_gcp_failures_are_logged_without_the_key(monkeypatch, caplog):
    pytest.importorskip("google.cloud.secretmanager")
    ref = "projects/p/secrets/s/versions/1"
    key = json.dumps({"private_key": "BEGIN\nSECRETLINE\nEND"})
    with pytest.raises(SecretBackendError, match=r"MalformedError \(see the container log\)$"):
        _gcp(key).resolve(ref)
    assert "missing fields" in caplog.text

    def access(name):
        raise PermissionError(f"403 denied for {name}, key SECRETLINE")

    backend = _gcp(key)
    client = SimpleNamespace(access_secret_version=access)
    monkeypatch.setattr(backend, "_client", lambda: client)
    with pytest.raises(SecretBackendError) as exc:
        backend.resolve(ref)
    assert "403" not in str(exc.value)
    assert f"403 denied for {ref}, key <hidden>" in caplog.text
    assert "SECRETLINE" not in caplog.text


@pytest.mark.parametrize(
    ("key", "message"), [("{", "not valid JSON"), ("[]", "not a JSON object"), ("1", "not a JSON")]
)
def test_gcp_key_must_be_a_json_object(key, message):
    pytest.importorskip("google.cloud.secretmanager")
    with pytest.raises(SecretBackendError, match=message):
        _gcp(key).health_check()


def test_gcp_binary_value_is_not_repeated(monkeypatch):
    payload = SimpleNamespace(payload=SimpleNamespace(data=b"\xffvalue"))
    backend = _gcp("{}")
    client = SimpleNamespace(access_secret_version=lambda name: payload)
    monkeypatch.setattr(backend, "_client", lambda: client)
    with pytest.raises(SecretBackendError, match="is not UTF-8 text"):
        backend.resolve("projects/p/secrets/s/versions/1")
