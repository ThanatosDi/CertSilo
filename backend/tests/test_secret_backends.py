import json
import sys
from types import SimpleNamespace

import pytest

from certsilo.secrets.base import InvalidSecretRef, SecretBackendError
from certsilo.secrets.registry import all_backend_classes, get_backend_class

PAT = "pst_" + "a" * 64 + "::" + "S2V5LWtleQ"


def test_token_with_a_line_break_is_refused():
    backend = get_backend_class("proton_pass")
    backend.from_dict({"personal_access_token": PAT})
    with pytest.raises(SecretBackendError):
        backend.from_dict({"personal_access_token": PAT + "\n"})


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
        ["projects/p/secrets/s", "secrets/s/versions/1", "projects/p/secrets/s/versions/1\n"],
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


def _bitwarden(monkeypatch, secrets=None, login=None):
    """With a fake SDK. ``secrets`` and ``login`` are called as in the SDK."""

    class Client:
        def __init__(self, _settings):
            pass

        def auth(self):
            return SimpleNamespace(login_access_token=login or (lambda _token: None))

        def secrets(self):
            return SimpleNamespace(get=secrets)

    sdk = SimpleNamespace(
        BitwardenClient=Client,
        DeviceType=SimpleNamespace(SDK="sdk"),
        client_settings_from_dict=lambda values: values,
    )
    monkeypatch.setitem(sys.modules, "bitwarden_sdk", sdk)
    credentials = {"access_token": "0.some-id.CLIENTSECRET:ENCRYPTIONKEY"}
    return get_backend_class("bitwarden").from_dict(credentials)


def _onepassword(monkeypatch, resolve=None, login=None):
    async def _authenticate(auth, **_kwargs):
        if login:
            login(auth)

        async def _resolve(ref):
            return resolve(ref)

        async def _list():
            raise PermissionError(f"no access with {auth}")

        return SimpleNamespace(
            secrets=SimpleNamespace(resolve=_resolve), vaults=SimpleNamespace(list=_list)
        )

    client = SimpleNamespace(Client=SimpleNamespace(authenticate=_authenticate))
    monkeypatch.setitem(sys.modules, "onepassword", SimpleNamespace(client=client))
    monkeypatch.setitem(sys.modules, "onepassword.client", client)
    return get_backend_class("onepassword").from_dict({"service_account_token": "ops_TOKEN"})


def _fail(*args, **_kwargs):
    raise ConnectionError(f"500 for {args}: CLIENTSECRET ENCRYPTIONKEY internal.example")


@pytest.mark.parametrize(
    ("make", "ref"),
    [
        (_bitwarden, "3f2a7c1e-0b9d-4c8e-9a51-6d2e8f4b7a10"),
        (_onepassword, "op://Infra/Cloudflare/credential"),
    ],
)
def test_failures_only_name_the_type(monkeypatch, caplog, make, ref):
    """The text of the SDK may hold addresses or parts of the token; it goes to the log."""
    message = r"ConnectionError \(see the container log\)$"
    with pytest.raises(SecretBackendError, match="login failed: " + message):
        make(monkeypatch, login=_fail).resolve(ref)
    with pytest.raises(SecretBackendError, match=f"cannot read .*{ref}: {message}"):
        make(monkeypatch, _fail).resolve(ref)
    assert "500 for" in caplog.text and "internal.example" in caplog.text
    assert "TOKEN" not in caplog.text
    if make is _bitwarden:
        assert "CLIENTSECRET" not in caplog.text and "ENCRYPTIONKEY" not in caplog.text


def test_onepassword_sdk_cannot_be_loaded(monkeypatch, caplog):
    backend = _onepassword(monkeypatch)
    monkeypatch.setitem(sys.modules, "onepassword.client", None)
    for call in (backend.health_check, lambda: backend.resolve("op://v/i/f")):
        with pytest.raises(SecretBackendError, match=r"^1Password: ModuleNotFoundError \(see"):
            call()


def test_onepassword_health_check(monkeypatch, caplog):
    with pytest.raises(SecretBackendError, match="cannot list the vaults: PermissionError"):
        _onepassword(monkeypatch).health_check()
    assert "no access with <hidden>" in caplog.text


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
