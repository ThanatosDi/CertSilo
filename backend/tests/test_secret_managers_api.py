import uuid
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel, SecretStr
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from certsilo.api import secret_managers
from certsilo.api.deps import get_auditor, require_user
from certsilo.audit import CLI, Auditor
from certsilo.config import Settings
from certsilo.crypto import Cipher, get_cipher
from certsilo.db import get_session
from certsilo.main import app
from certsilo.models import AuditLog, Base, SecretManager
from certsilo.secrets.base import SecretBackendError
from certsilo.secrets.providers import bitwarden
from certsilo.secrets.registry import get_backend_class
from certsilo.secrets.resolver import decrypt_credentials

PAT = "pst_" + "a" * 64 + "::" + "S2V5LWtleQ"
EU = {
    "api_url": "https://api.bitwarden.eu",
    "identity_url": "https://identity.bitwarden.eu",
}


@pytest.fixture
def ctx(monkeypatch):
    settings = Settings(
        encryption_key="x" * 16, outbound_allow_hosts=["api.bitwarden.eu", "identity.bitwarden.eu"]
    )
    monkeypatch.setattr(bitwarden, "get_settings", lambda: settings)
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    out = SimpleNamespace(session=session, cipher=Cipher(b"k" * 32))
    app.dependency_overrides.update(
        {
            get_session: lambda: session,
            get_cipher: lambda: out.cipher,
            require_user: lambda: SimpleNamespace(role="admin"),
            get_auditor: lambda: Auditor(session=session, actor_name=CLI),
        }
    )
    out.client = TestClient(app, raise_server_exceptions=False)
    yield out
    app.dependency_overrides.clear()
    session.close()


def _create(ctx, name="bw", type_="bitwarden", **credentials):
    body = {"name": name, "type": type_, "credentials": credentials}
    response = ctx.client.post("/api/secret-managers", json=body)
    assert response.status_code == 201, response.text
    return f"/api/secret-managers/{response.json()['id']}"


def _stored(ctx, url):
    manager = ctx.session.get(SecretManager, uuid.UUID(url.rsplit("/", 1)[1]))
    return decrypt_credentials(ctx.cipher, manager)


def test_replace_token(ctx):
    url = _create(ctx, "pp", "proton_pass", personal_access_token=PAT)
    new = PAT.replace("a", "b")
    response = ctx.client.patch(url, json={"credentials": {"personal_access_token": new}})
    assert response.status_code == 200
    assert new not in response.text
    assert _stored(ctx, url) == {"personal_access_token": new}
    log = ctx.session.scalars(
        select(AuditLog).where(AuditLog.action == "secret_manager.update")
    ).one()
    assert log.detail == {"name": "pp", "changed": ["credentials"]}


def test_optional_secrets_are_not_filled_in(ctx, monkeypatch):
    class Credentials(BaseModel):
        token: SecretStr
        extra: SecretStr | None = None
        url: str = ""

    backend = SimpleNamespace(Credentials=Credentials)
    stored = {"token": "a", "extra": "old", "url": "https://old"}
    monkeypatch.setattr(secret_managers, "get_backend_class", lambda _type: backend)
    monkeypatch.setattr(secret_managers, "decrypt_credentials", lambda *_args: stored)
    merged = secret_managers._with_stored_settings(None, SimpleNamespace(type="x"), {"token": "b"})
    assert merged == {"token": "b", "url": "https://old"}


@pytest.mark.parametrize("field", ["api_url", "identity_url"])
@pytest.mark.parametrize("url", ["https://127.0.0.1", "http://93.184.215.14", "file:///etc"])
def test_bitwarden_server_must_be_public(ctx, field, url):
    credentials = {"access_token": "secret-token", field: url}
    body = {"name": "bw", "type": "bitwarden", "credentials": credentials}
    response = ctx.client.post("/api/secret-managers", json=body)
    assert response.status_code == 422
    assert "secret-token" not in response.text
    # Also when it was stored before this check.
    with pytest.raises(SecretBackendError, match=field) as exc:
        get_backend_class("bitwarden").from_dict(credentials)
    assert "secret-token" not in str(exc.value)


def test_expiry_date(ctx):
    url = _create(ctx, "pp", "proton_pass", personal_access_token=PAT)
    manager = ctx.session.get(SecretManager, uuid.UUID(url.rsplit("/", 1)[1]))

    def _patch(**body):
        manager.expiry_notified_days = 7
        response = ctx.client.patch(url, json=body)
        assert response.status_code == 200, response.text
        log = ctx.session.scalars(
            select(AuditLog).where(AuditLog.action == "secret_manager.update")
        ).all()[-1]
        return response.json()["expires_on"], manager.expiry_notified_days, log.detail["changed"]

    credentials = {"personal_access_token": PAT}
    assert _patch(expires_on="2027-01-31") == ("2027-01-31", None, ["expires_on"])
    assert _patch(name="new") == ("2027-01-31", 7, ["name"])
    assert _patch(expires_on="2027-01-31") == ("2027-01-31", 7, [])
    assert _patch(credentials=credentials, expires_on="2028-01-31") == (
        "2028-01-31",
        None,
        ["credentials", "expires_on"],
    )
    # The date belonged to the replaced credentials.
    assert _patch(credentials=credentials) == (None, None, ["credentials", "expires_on"])
    _patch(expires_on="2027-01-31")
    assert _patch(expires_on=None) == (None, None, ["expires_on"])


def test_create_with_expiry_date(ctx):
    body = {"name": "pp", "type": "proton_pass", "credentials": {"personal_access_token": PAT}}
    response = ctx.client.post("/api/secret-managers", json={**body, "expires_on": "2027-01-31"})
    assert response.json()["expires_on"] == "2027-01-31"


def test_rename_and_disable_keep_credentials(ctx):
    url = _create(ctx, access_token="old", **EU)
    response = ctx.client.patch(url, json={"name": "new", "enabled": False})
    assert response.json()["name"] == "new"
    assert response.json()["enabled"] is False
    assert _stored(ctx, url) == {"access_token": "old", **EU}


def test_replacing_token_keeps_omitted_settings(ctx):
    url = _create(ctx, access_token="old", **EU)
    assert ctx.client.patch(url, json={"credentials": {"access_token": "new"}}).status_code == 200
    assert _stored(ctx, url) == {"access_token": "new", **EU}


def test_changing_url_requires_token(ctx):
    # Otherwise the stored token could be sent to another host.
    url = _create(ctx, access_token="old")
    body = {"credentials": {"api_url": "https://other.example"}}
    assert ctx.client.patch(url, json=body).status_code == 422
    assert _stored(ctx, url)["access_token"] == "old"


def test_replace_when_stored_credentials_are_unreadable(ctx):
    bitwarden = _create(ctx, access_token="old", **EU)
    proton = _create(ctx, "pp", "proton_pass", personal_access_token=PAT)
    ctx.cipher = Cipher(b"x" * 32)  # encryption key was changed
    # The stored URLs cannot be kept, so they must be given instead of silently reset.
    response = ctx.client.patch(bitwarden, json={"credentials": {"access_token": "new"}})
    assert response.status_code == 422
    assert "api_url, identity_url" in response.json()["detail"]
    full = {"access_token": "new", **EU}
    assert ctx.client.patch(bitwarden, json={"credentials": full}).status_code == 200
    body = {"credentials": {"personal_access_token": PAT}}
    assert ctx.client.patch(proton, json=body).status_code == 200


def test_duplicate_name(ctx):
    _create(ctx, "one", access_token="x")
    url = _create(ctx, "two", access_token="x")
    body = {"name": "one", "type": "bitwarden", "credentials": {"access_token": "x"}}
    assert ctx.client.post("/api/secret-managers", json=body).status_code == 409
    assert ctx.client.patch(url, json={"name": "one"}).status_code == 409
    assert ctx.client.patch(url, json={"name": "two"}).status_code == 200


def test_malformed_token_is_reported_without_its_value(ctx):
    url = _create(ctx, "pp", "proton_pass", personal_access_token=PAT)
    body = {"credentials": {"personal_access_token": "wrong-token"}}
    response = ctx.client.patch(url, json=body)
    assert response.status_code == 422
    assert "wrong-token" not in response.text
    assert response.json()["detail"][0]["loc"] == ["credentials", "personal_access_token"]


def _test_credentials(ctx, type_, **credentials):
    body = {"type": type_, "credentials": credentials}
    return ctx.client.post("/api/secret-managers/test", json=body)


def test_test_before_saving(ctx, monkeypatch):
    seen = []
    backend = get_backend_class("bitwarden")
    monkeypatch.setattr(backend, "is_available", lambda: True)
    monkeypatch.setattr(
        backend,
        "health_check",
        lambda self: seen.append(self.credentials.access_token.get_secret_value()),
    )
    response = _test_credentials(ctx, "bitwarden", access_token="secret-token")
    assert response.json() == {"ok": True, "error": None, "connected": True}
    assert seen == ["secret-token"]

    def _fail(self):
        raise SecretBackendError("login failed")

    monkeypatch.setattr(backend, "health_check", _fail)
    response = _test_credentials(ctx, "bitwarden", access_token="secret-token")
    assert response.json() == {"ok": False, "error": "login failed", "connected": True}

    assert ctx.session.scalars(select(SecretManager)).all() == []  # nothing is stored
    logs = ctx.session.scalars(select(AuditLog)).all()
    assert sorted(log.success for log in logs) == [False, True]
    assert all("secret-token" not in str(log.detail) for log in logs)


def test_test_before_saving_rejects_invalid_input(ctx):
    assert _test_credentials(ctx, "nope").status_code == 422
    assert _test_credentials(ctx, "bitwarden").status_code == 422
    response = _test_credentials(ctx, "proton_pass", personal_access_token="wrong-token")
    assert response.status_code == 422
    assert "wrong-token" not in response.text


@pytest.mark.parametrize("key", ["not json", "{}", "[]"])
def test_invalid_gcp_key_is_reported(ctx, key):
    pytest.importorskip("google.cloud.secretmanager")
    response = _test_credentials(ctx, "gcp_secret_manager", service_account_json=key)
    assert response.status_code == 200
    assert response.json()["ok"] is False
    assert response.json()["connected"] is False


def test_test_while_editing(ctx, monkeypatch):
    url = _create(ctx, access_token="old", **EU)
    manager_id = url.rsplit("/", 1)[1]
    ctx.client.patch(url, json={"enabled": False})  # can be tested before enabling it again
    seen = []

    def _check(self):
        c = self.credentials
        seen.append((c.access_token.get_secret_value(), c.api_url))
        if c.access_token.get_secret_value() == "bad":
            raise SecretBackendError("login failed")

    backend = get_backend_class("bitwarden")
    monkeypatch.setattr(backend, "is_available", lambda: True)
    monkeypatch.setattr(backend, "health_check", _check)

    def _test(type_="bitwarden", **credentials):
        body = {"type": type_, "credentials": credentials, "manager_id": manager_id}
        return ctx.client.post("/api/secret-managers/test", json=body)

    def _status():
        return ctx.client.get("/api/secret-managers").json()[0]["last_status"]

    # New token with the stored URLs; the saved manager is untouched.
    assert _test(access_token="bad").json()["ok"] is False
    assert _status() is None
    assert _stored(ctx, url)["access_token"] == "old"
    # Nothing entered: the stored credentials, and the result is kept.
    assert _test().json()["ok"] is True
    assert _status() == "ok"
    assert seen == [("bad", EU["api_url"]), ("old", EU["api_url"])]

    # The stored token is never sent to another host.
    assert _test(api_url="https://other.example").status_code == 422
    assert _test("onepassword").status_code == 422
    assert len(seen) == 2
    ctx.cipher = Cipher(b"x" * 32)
    assert _test().status_code == 422
    manager_id = str(uuid.uuid4())
    assert _test().status_code == 404
