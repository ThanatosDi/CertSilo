import uuid
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.event import listen
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from certsilo.api.certificates import _is_running
from certsilo.api.deps import get_auditor, require_user
from certsilo.audit import CLI, Auditor
from certsilo.config import get_settings
from certsilo.crypto import get_cipher
from certsilo.db import get_session
from certsilo.lego.providers import EnvVar, LegoProvider
from certsilo.lego.runner import LegoResult
from certsilo.main import app
from certsilo.models import (
    AcmeAccount,
    AuditLog,
    Base,
    Certificate,
    CertificateStatus,
    DnsProvider,
    SecretManager,
)
from certsilo.secrets.base import SecretBackendError

LEGO_PROVIDERS = (
    LegoProvider(
        "cloudflare",
        "Cloudflare",
        (EnvVar("CF_API_KEY", ""), EnvVar("CF_DNS_API_TOKEN", "")),
        (EnvVar("CLOUDFLARE_BASE_URL", ""), EnvVar("CLOUDFLARE_TTL", "")),
    ),
    LegoProvider("route53", "Amazon Route 53", (EnvVar("AWS_REGION", ""),)),
)


@pytest.fixture
def ctx(monkeypatch, tmp_path):
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    account = AcmeAccount(id=uuid.uuid4(), email="ops@example.com", server="letsencrypt")
    dns = DnsProvider(id=uuid.uuid4(), name="cf", lego_provider="cloudflare", fields={})
    session.add_all([account, dns])
    session.commit()
    monkeypatch.setattr("certsilo.lego.providers.list_providers", lambda _bin: LEGO_PROVIDERS)
    queued = []
    monkeypatch.setattr(
        "certsilo.api.certificates.obtain_certificate.delay",
        lambda *a, **k: queued.append(a) or SimpleNamespace(id="t"),
    )
    app.dependency_overrides.update(
        {
            get_session: lambda: session,
            get_settings: lambda: SimpleNamespace(
                lego_bin="lego",
                lego_path=tmp_path,
                lego_timeout_seconds=600,
                outbound_allow_hosts=["ca.example.com"],
            ),
            get_cipher: lambda: SimpleNamespace(encrypt=lambda value, _context: f"enc({value})"),
            require_user: lambda: SimpleNamespace(role="admin"),
            get_auditor: lambda: Auditor(session=session, actor_name=CLI),
        }
    )
    body = {
        "name": "example.com",
        "domains": ["example.com", "*.example.com"],
        "acme_account_id": str(account.id),
        "dns_provider_id": str(dns.id),
    }
    dry_runs = []
    monkeypatch.setattr(
        "certsilo.api.certificates.dry_run_certificate.delay",
        lambda *a: dry_runs.append(a) or SimpleNamespace(id="t"),
    )
    yield SimpleNamespace(
        client=TestClient(app),
        body=body,
        queued=queued,
        dry_runs=dry_runs,
        session=session,
        lego=tmp_path,
    )
    app.dependency_overrides.clear()
    session.close()
    engine.dispose()


def _create(ctx, **changes):
    return ctx.client.post("/api/certificates", json={**ctx.body, **changes})


def test_create_queues_issuance(ctx):
    response = _create(ctx, domains=["Example.com ", "*.example.com", "example.com"])
    assert response.status_code == 201
    cert = response.json()
    assert cert["domains"] == ["example.com", "*.example.com"]  # normalised, no duplicates
    assert (cert["status"], cert["key_type"]) == ("pending", "EC384")
    assert ctx.queued == [(cert["id"],)]


def test_duplicate_name_is_conflict(ctx):
    assert _create(ctx).status_code == 201
    assert _create(ctx).status_code == 409
    assert len(ctx.queued) == 1


@pytest.mark.parametrize("field", ["acme_account_id", "dns_provider_id"])
def test_unknown_reference(ctx, field):
    assert _create(ctx, **{field: str(uuid.uuid4())}).status_code == 422
    assert ctx.queued == []


@pytest.mark.parametrize(
    "changes",
    [
        {"domains": []},
        {"domains": ["localhost"]},
        {"domains": ["-bad.example.com"]},
        {"domains": ["a.*.example.com"]},
        {"domains": ["https://example.com"]},
        {"domains": ["例子.tw"]},
        {"domains": ["example.com\nx.com"]},
        {"key_type": "RSA1024"},
        {"name": "*.example.com"},
        {"name": "../x"},
        {"name": "--server"},
    ],
)
def test_invalid_input(ctx, changes):
    assert _create(ctx, **changes).status_code == 422
    assert ctx.queued == []


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({}, 201),
        ({"server": "https://ca.example.com/directory"}, 201),
        ({"server": "zerossl", "eab_kid": "kid", "eab_hmac": "secret"}, 201),
        ({"server": "http://ca.example.com/directory"}, 422),
        ({"server": "--tls-skip-verify"}, 422),
        ({"server": "unknown"}, 422),
        ({"server": "https://127.0.0.1/directory"}, 422),
        ({"server": "https://169.254.169.254/latest"}, 422),
        ({"server": "https://me@ca.example.com/directory"}, 422),
        ({"eab_kid": "kid"}, 422),
        ({"eab_hmac": "secret"}, 422),
    ],
)
def test_acme_account(ctx, changes, code):
    response = ctx.client.post("/api/acme-accounts", json={"email": "a@example.com", **changes})
    assert response.status_code == code


def test_custom_ca_needs_an_administrator(ctx):
    app.dependency_overrides[require_user] = lambda: SimpleNamespace(role="operator")
    for server, code in (("https://ca.example.com/directory", 403), ("zerossl", 201)):
        body = {"email": "a@example.com", "server": server}
        assert ctx.client.post("/api/acme-accounts", json=body).status_code == code


def _finish(ctx, cert, **values):
    """What the task does at the end."""
    row = ctx.session.get(Certificate, uuid.UUID(cert["id"]))
    for name, value in ({"status": CertificateStatus.VALID} | values).items():
        setattr(row, name, value)
    ctx.session.commit()
    return row


@pytest.mark.parametrize(("first", "second"), [("x", "x.issuer"), ("x.issuer", "x")])
def test_certificates_cannot_share_files(ctx, first, second):
    """x.issuer.crt would be the certificate of one and the issuer of the other."""
    assert _create(ctx, name=first).status_code == 201
    assert _create(ctx, name=second).status_code == 409
    assert _create(ctx, name="y.issuer").status_code == 201


def test_only_administrators_see_refs(ctx):
    row = ctx.session.scalars(select(DnsProvider)).one()
    row.fields = {"CF_API_KEY": {"ref": "op://Infra/Cloudflare/key"}}
    ctx.session.commit()
    for role, ref in (("admin", "op://Infra/Cloudflare/key"), ("operator", None), ("viewer", None)):
        app.dependency_overrides[require_user] = lambda role=role: SimpleNamespace(role=role)
        [provider] = ctx.client.get("/api/dns-providers").json()
        assert provider["fields"] == {"CF_API_KEY": {"kind": "ref", "ref": ref}}


def test_dry_run_first_then_issue(ctx):
    cert = _create(ctx, dry_run=True).json()
    assert (cert["status"], cert["dry_run_status"]) == ("draft", "pending")
    assert (ctx.dry_runs, ctx.queued) == ([(cert["id"],)], [])

    assert ctx.client.post(f"/api/certificates/{cert['id']}/renew").status_code == 409
    _finish(ctx, cert, status=CertificateStatus.DRAFT, dry_run_status="passed")
    assert ctx.client.post(f"/api/certificates/{cert['id']}/renew").status_code == 202
    assert ctx.queued == [(cert["id"],)]
    assert ctx.client.get("/api/certificates").json()[0]["status"] == "pending"


def test_dry_run_of_existing_certificate_keeps_its_status(ctx):
    cert = _create(ctx).json()
    url = f"/api/certificates/{cert['id']}/dry-run"
    assert ctx.client.post(url).status_code == 409  # being issued
    _finish(ctx, cert)
    assert ctx.client.post(url).status_code == 202
    [after] = ctx.client.get("/api/certificates").json()
    assert (after["status"], after["dry_run_status"]) == ("valid", "pending")
    assert ctx.client.post(url).status_code == 409
    assert len(ctx.dry_runs) == 1
    assert ctx.client.post(f"/api/certificates/{uuid.uuid4()}/dry-run").status_code == 404


def test_renew_only_once_at_a_time(ctx):
    cert = _create(ctx).json()
    url = f"/api/certificates/{cert['id']}/renew"
    assert ctx.client.post(url).status_code == 409  # being issued
    # Unchanged for a day: the time of the request must count, not the last change.
    old = datetime.now(UTC) - timedelta(days=1)
    not_after = datetime(2030, 1, 1, tzinfo=UTC)
    row = _finish(ctx, cert, not_after=not_after, updated_at=old)
    ctx.queued.clear()
    assert ctx.client.post(url).status_code == 202
    ctx.session.refresh(row)
    assert (row.status, row.not_after.year) == (CertificateStatus.PENDING, 2030)
    assert _is_running(row, SimpleNamespace(lego_timeout_seconds=600))
    assert ctx.client.post(url).status_code == 409
    assert len(ctx.queued) == 1

    # A lost task: also possible again if the status stays the same.
    _finish(ctx, cert, status=CertificateStatus.PENDING, updated_at=old)
    assert ctx.client.post(url).status_code == 202
    assert ctx.client.post(url).status_code == 409


def test_renewal_that_cannot_be_queued(ctx, monkeypatch):
    cert = _create(ctx).json()
    _finish(ctx, cert)

    def _fail(*_args, **_kwargs):
        raise ConnectionError("redis is down")

    monkeypatch.setattr("certsilo.api.certificates.obtain_certificate.delay", _fail)
    assert ctx.client.post(f"/api/certificates/{cert['id']}/renew").status_code == 503
    [after] = ctx.client.get("/api/certificates").json()
    assert after["status"] == "failed" and "could not queue" in after["last_error"]
    log = ctx.session.scalars(
        select(AuditLog).where(AuditLog.action == "certificate.renew_request")
    ).one()
    assert not log.success


def test_deleting_dns_provider_keeps_certificate_but_blocks_renewal(ctx):
    cert = _create(ctx).json()
    provider = ctx.body["dns_provider_id"]
    assert ctx.client.delete(f"/api/dns-providers/{provider}").status_code == 204
    [after] = ctx.client.get("/api/certificates").json()
    assert after["id"] == cert["id"] and after["dns_provider_id"] is None
    for action in ("renew", "dry-run"):
        assert ctx.client.post(f"/api/certificates/{cert['id']}/{action}").status_code == 409
    log = ctx.session.scalars(
        select(AuditLog).where(AuditLog.action == "dns_provider.delete")
    ).one()
    assert log.detail["certificates"] == ["example.com"]


def test_switch_dns_provider_restores_renewal(ctx):
    cert = _create(ctx, dry_run=True).json()
    ctx.client.delete(f"/api/dns-providers/{ctx.body['dns_provider_id']}")
    new = ctx.client.post(
        "/api/dns-providers",
        json={"name": "new", "lego_provider": "route53", "fields": {"AWS_REGION": "x"}},
    ).json()
    row = ctx.session.get(Certificate, uuid.UUID(cert["id"]))
    row.dry_run_status, row.dry_run_error = "failed", "old provider"
    ctx.session.commit()

    url = f"/api/certificates/{cert['id']}"
    assert ctx.client.patch(url, json={"dns_provider_id": str(uuid.uuid4())}).status_code == 422
    after = ctx.client.patch(url, json={"dns_provider_id": new["id"]}).json()
    assert after["dns_provider_id"] == new["id"]
    assert (after["dry_run_status"], after["dry_run_error"]) == (None, None)
    assert ctx.client.post(f"{url}/renew").status_code == 202


def test_delete_certificate_removes_only_its_files(ctx):
    cert = _create(ctx).json()
    url = f"/api/certificates/{cert['id']}"
    directory = ctx.lego / ctx.body["acme_account_id"] / "certificates"
    directory.mkdir(parents=True)
    for name in (
        "example.com.crt",
        "example.com.key",
        "example.com.issuer.crt",
        "example.com.json",
    ):
        (directory / name).touch()
    (directory / "example.com.tw.key").touch()

    assert ctx.client.delete(url).status_code == 409  # being issued
    row = ctx.session.get(Certificate, uuid.UUID(cert["id"]))
    row.status = CertificateStatus.VALID
    ctx.session.commit()
    assert ctx.client.delete(url).status_code == 204
    assert [f.name for f in directory.iterdir()] == ["example.com.tw.key"]
    assert ctx.client.get("/api/certificates").json() == []
    assert ctx.client.delete(url).status_code == 404
    assert _create(ctx).status_code == 201  # the name is free again


def test_delete_waits_for_a_running_renewal(ctx, monkeypatch):
    """Its status is still valid; only the lock shows it."""
    cert = _create(ctx).json()
    _finish(ctx, cert)
    monkeypatch.setattr(
        "certsilo.api.certificates.issuance_lock", lambda *_args: nullcontext(False)
    )
    assert ctx.client.delete(f"/api/certificates/{cert['id']}").status_code == 409
    assert len(ctx.client.get("/api/certificates").json()) == 1


def test_files_are_deleted_under_the_lock_after_the_commit(ctx, monkeypatch, caplog):
    cert = _create(ctx).json()
    _finish(ctx, cert)
    events = []

    @contextmanager
    def _lock(*_args):
        events.append("lock")
        yield True
        events.append("unlock")

    def _remove(*_args):
        events.append("files")
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr("certsilo.api.certificates.issuance_lock", _lock)
    monkeypatch.setattr("certsilo.api.certificates.remove_certificate_files_everywhere", _remove)
    listen(ctx.session, "after_commit", lambda _session: events.append("commit"))
    assert ctx.client.delete(f"/api/certificates/{cert['id']}").status_code == 204
    assert events == ["lock", "commit", "files", "unlock"]
    assert "could not delete the files" in caplog.text

    # Those files must not become part of a new certificate with the same name.
    assert _create(ctx).status_code == 500
    ctx.session.rollback()  # as at the end of a real request
    assert ctx.client.get("/api/certificates").json() == []


def test_new_certificate_does_not_take_over_old_files(ctx):
    directory = _write_files(ctx, ctx.body["acme_account_id"])
    assert _create(ctx).status_code == 201
    assert list(directory.iterdir()) == []


def test_account_files_are_deleted_after_the_commit(ctx, monkeypatch, caplog):
    account = ctx.body["acme_account_id"]
    (ctx.lego / account).mkdir()
    events = []

    def _fail(_path):
        events.append("files")
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr("certsilo.api.certificates.shutil.rmtree", _fail)
    listen(ctx.session, "after_commit", lambda _session: events.append("commit"))
    assert ctx.client.delete(f"/api/acme-accounts/{account}").status_code == 204
    assert events == ["commit", "files"]
    assert "could not delete the files" in caplog.text


def test_lost_task_does_not_block_deletion_forever(ctx):
    cert = _create(ctx).json()
    row = ctx.session.get(Certificate, uuid.UUID(cert["id"]))
    row.updated_at = datetime.now(UTC) - timedelta(hours=1)
    ctx.session.commit()
    assert ctx.client.delete(f"/api/certificates/{cert['id']}").status_code == 204


def test_delete_acme_account(ctx):
    account = ctx.body["acme_account_id"]
    url = f"/api/acme-accounts/{account}"
    cert = _create(ctx).json()
    (ctx.lego / account / "accounts").mkdir(parents=True)
    (ctx.lego / "other").mkdir()
    assert ctx.client.delete(url).status_code == 409
    ctx.session.delete(ctx.session.get(Certificate, uuid.UUID(cert["id"])))
    ctx.session.commit()
    assert ctx.client.delete(url).status_code == 204
    assert [d.name for d in ctx.lego.iterdir()] == ["other"]
    assert ctx.client.delete(url).status_code == 404


def test_edit_reads_only_changed_refs(ctx, monkeypatch):
    read = []

    class Backend:
        down = False

        def validate_ref(self, ref):
            pass

        def resolve_many(self, refs):
            if self.down:
                raise SecretBackendError("login failed")
            read.append(dict(refs))

    monkeypatch.setattr("certsilo.api.dns_providers.backend_for", lambda *_: Backend())
    manager = SecretManager(name="m", type="proton_pass", credentials_ciphertext="x")
    ctx.session.add(manager)
    ctx.session.commit()
    refs = {"CF_DNS_API_TOKEN": "pass://v/i/token", "CF_API_KEY": "pass://v/i/key"}
    body = {
        "name": "p",
        "lego_provider": "cloudflare",
        "secret_manager_id": str(manager.id),
        "fields": refs,
    }
    created = ctx.client.post("/api/dns-providers", json=body).json()
    assert read == [refs]
    url = f"/api/dns-providers/{created['id']}"

    def _edit(name, fields):
        return ctx.client.patch(url, json={"name": name, "fields": fields})

    monkeypatch.setattr(Backend, "down", True)
    assert _edit("renamed", refs).status_code == 200
    changed = refs | {"CF_API_KEY": "pass://v/i/new"}
    assert _edit("renamed", changed).status_code == 422
    monkeypatch.setattr(Backend, "down", False)
    response = _edit("renamed", changed)
    assert response.status_code == 200
    assert read[1:] == [{"CF_API_KEY": "pass://v/i/new"}]
    assert {env: f["ref"] for env, f in response.json()["fields"].items()} == changed
    logs = ctx.session.scalars(
        select(AuditLog).where(AuditLog.action == "dns_provider.update")
    ).all()
    assert sorted(log.detail["changed_fields"] for log in logs) == [[], ["CF_API_KEY"]]


def test_edit_dns_provider(ctx):
    body = {
        "name": "p",
        "lego_provider": "cloudflare",
        "fields": {"CF_API_KEY": "1", "CLOUDFLARE_TTL": "2"},
    }
    created = ctx.client.post("/api/dns-providers", json=body).json()
    assert ctx.client.post("/api/dns-providers", json=body).status_code == 409
    url = f"/api/dns-providers/{created['id']}"

    def _edit(name="p", **fields):
        return ctx.client.patch(url, json={"name": name, "fields": fields})

    assert _edit("cf", CF_API_KEY=None).status_code == 409  # name of another provider
    assert _edit(CF_DNS_API_TOKEN=None).status_code == 422  # nothing stored to keep
    response = _edit("renamed", CF_API_KEY=None, CF_DNS_API_TOKEN="3")
    assert response.status_code == 200
    assert "enc(" not in response.text
    row = ctx.session.get(DnsProvider, uuid.UUID(created["id"]))
    assert row.name == "renamed"
    assert row.fields == {
        "CF_API_KEY": {"ciphertext": "enc(1)"},
        "CF_DNS_API_TOKEN": {"ciphertext": "enc(3)"},
    }
    log = ctx.session.scalars(
        select(AuditLog).where(AuditLog.action == "dns_provider.update")
    ).one()
    assert log.detail["changed_fields"] == ["CF_DNS_API_TOKEN"]
    assert log.detail["removed_fields"] == ["CLOUDFLARE_TTL"]


@pytest.mark.parametrize(
    ("lego_provider", "env"),
    [
        ("exec", "EXEC_PATH"),
        ("nope", "X"),
        ("cloudflare", "LEGO_PRE_HOOK"),
        ("cloudflare", "PATH"),
        ("cloudflare", "HOME"),
        ("cloudflare", "CF_DNS_API_TOKEN_FILE"),
    ],
)
def test_dns_provider_allowlist(ctx, lego_provider, env):
    body = {"name": "p", "lego_provider": lego_provider, "fields": {env: "secret-value"}}
    response = ctx.client.post("/api/dns-providers", json=body)
    assert response.status_code == 422
    assert "secret-value" not in response.text
    # Nor can it be added to an existing provider.
    url = f"/api/dns-providers/{ctx.body['dns_provider_id']}"
    assert ctx.client.patch(url, json={"name": "cf", "fields": {env: "x"}}).status_code == 422


def test_redirecting_stored_credentials_requires_entering_them_again(ctx):
    body = {"name": "p", "lego_provider": "cloudflare", "fields": {"CF_DNS_API_TOKEN": "tok"}}
    url = f"/api/dns-providers/{ctx.client.post('/api/dns-providers', json=body).json()['id']}"

    def _edit(**fields):
        return ctx.client.patch(url, json={"name": "p", "fields": fields})

    other = "https://other.example"
    response = _edit(CF_DNS_API_TOKEN=None, CLOUDFLARE_BASE_URL=other)
    assert response.status_code == 422
    assert "CF_DNS_API_TOKEN" in response.json()["detail"]
    assert _edit(CF_DNS_API_TOKEN="tok", CLOUDFLARE_BASE_URL=other).status_code == 200
    # Harmless changes still keep stored values.
    kept = {"CF_DNS_API_TOKEN": None, "CLOUDFLARE_BASE_URL": None}
    assert _edit(**kept, CLOUDFLARE_TTL="300").status_code == 200


def _issued(ctx, **changes):
    """A certificate that has been issued, without the task that did it."""
    cert = _create(ctx).json()
    ctx.queued.clear()
    row = ctx.session.get(Certificate, uuid.UUID(cert["id"]))
    row.status = CertificateStatus.VALID
    for name, value in changes.items():
        setattr(row, name, value)
    ctx.session.commit()
    return row, f"/api/certificates/{cert['id']}"


def _account(ctx):
    body = {"email": "new@example.com", "server": "zerossl"}
    return ctx.client.post("/api/acme-accounts", json=body).json()["id"]


def test_edit_reissues(ctx):
    row, url = _issued(ctx, dry_run_status="passed", last_error="old")
    account = _account(ctx)
    body = {
        "domains": ["Example.com", "www.example.com"],
        "key_type": "RSA2048",
        "acme_account_id": account,
    }
    response = ctx.client.patch(url, json=body)
    assert response.status_code == 200
    after = response.json()
    assert after["domains"] == ["example.com", "www.example.com"]
    assert (after["key_type"], after["acme_account_id"]) == ("RSA2048", account)
    assert (after["status"], after["last_error"]) == ("pending", None)
    assert after["dry_run_status"] is None
    assert after["dns_provider_id"] == ctx.body["dns_provider_id"]  # left out: unchanged
    assert ctx.queued == [(str(row.id),)]
    log = ctx.session.scalars(select(AuditLog).where(AuditLog.action == "certificate.update")).one()
    assert log.detail == {
        "name": "example.com",
        "domains": ["example.com", "www.example.com"],
        "key_type": "RSA2048",
        "acme_account": {"email": "new@example.com", "server": "zerossl"},
        "reissue": True,
    }


@pytest.mark.parametrize("domains", [None, ["*.example.com", "example.com"]])
def test_edit_without_effect_on_the_certificate_does_not_reissue(ctx, domains):
    _, url = _issued(ctx)
    response = ctx.client.patch(url, json={"domains": domains, "key_type": "EC384"})
    assert (response.status_code, response.json()["status"]) == (200, "valid")
    assert ctx.queued == []


def test_edit_draft_does_not_issue(ctx):
    _, url = _issued(ctx, status=CertificateStatus.DRAFT)
    assert ctx.client.patch(url, json={"key_type": "EC256"}).json()["status"] == "draft"
    assert ctx.queued == []


@pytest.mark.parametrize(
    "body",
    [
        {"domains": []},
        {"domains": ["bad domain"]},
        {"key_type": "RSA1024"},
        {"acme_account_id": str(uuid.uuid4())},
    ],
)
def test_invalid_edit(ctx, body):
    _, url = _issued(ctx)
    assert ctx.client.patch(url, json=body).status_code == 422
    assert ctx.queued == []


def test_edit_needs_a_dns_provider_to_reissue(ctx):
    _, url = _issued(ctx, dns_provider_id=None)
    assert ctx.client.patch(url, json={"key_type": "EC256"}).status_code == 409
    ctx.session.rollback()
    body = {"key_type": "EC256", "dns_provider_id": ctx.body["dns_provider_id"]}
    assert ctx.client.patch(url, json=body).status_code == 200


def test_edit_refused_while_issuing(ctx, monkeypatch):
    _, url = _issued(ctx, status=CertificateStatus.PENDING)
    assert ctx.client.patch(url, json={"key_type": "EC256"}).status_code == 409

    # A scheduled renewal does not set the status, but holds the lock.
    _, url = _issued_again(ctx)

    @contextmanager
    def _taken(*_args):
        yield False

    monkeypatch.setattr("certsilo.api.certificates.issuance_lock", _taken)
    assert ctx.client.patch(url, json={"key_type": "EC256"}).status_code == 409
    assert ctx.queued == []


def _issued_again(ctx):
    ctx.body["name"] = "second.example.com"
    return _issued(ctx)


def test_files_under_the_previous_account(ctx):
    old = ctx.body["acme_account_id"]
    row, url = _issued(ctx)
    directory = ctx.lego / old / "certificates"
    directory.mkdir(parents=True)
    (directory / "example.com.crt").touch()
    (directory / "example.com.key").touch()
    assert ctx.client.patch(url, json={"acme_account_id": _account(ctx)}).status_code == 200

    # They are still the current certificate, so the account cannot go yet.
    response = ctx.client.delete(f"/api/acme-accounts/{old}")
    assert response.status_code == 409 and "example.com" in response.json()["detail"]

    row.status = CertificateStatus.FAILED
    ctx.session.commit()
    assert ctx.client.delete(url).status_code == 204
    assert list(directory.iterdir()) == []
    assert ctx.client.delete(f"/api/acme-accounts/{old}").status_code == 204


def test_edit_when_the_task_cannot_be_queued(ctx, monkeypatch):
    def _down(*_args):
        raise RuntimeError("redis is down")

    _, url = _issued(ctx)
    monkeypatch.setattr("certsilo.api.certificates.obtain_certificate.delay", _down)
    response = ctx.client.patch(url, json={"key_type": "EC256"})
    assert response.status_code == 200
    after = response.json()
    # Not pending: the daily scan would skip it.
    assert (after["status"], after["key_type"]) == ("failed", "EC256")
    assert "could not queue" in after["last_error"]


@pytest.fixture
def revoked(ctx, monkeypatch):
    """Calls of revoke_with_lego; ``result`` is what they return."""
    fake = SimpleNamespace(calls=[], result=LegoResult(0, "", ""))

    def _revoke(_settings, *args):
        fake.calls.append(args)
        return fake.result

    monkeypatch.setattr("certsilo.api.certificates.revoke_with_lego", _revoke)
    return fake


def _write_files(ctx, account):
    directory = ctx.lego / account / "certificates"
    directory.mkdir(parents=True)
    for suffix in ("crt", "key", "json"):
        (directory / f"example.com.{suffix}").touch()
    return directory


def test_revoke_then_issue_again(ctx, revoked):
    account = ctx.body["acme_account_id"]
    row, url = _issued(
        ctx,
        not_after=datetime(2030, 1, 1, tzinfo=UTC),
        fingerprint="ab" * 32,
        issued_at=datetime(2029, 10, 1, tzinfo=UTC),
        last_error="old",
    )
    directory = _write_files(ctx, account)
    response = ctx.client.post(f"{url}/revoke", json={"reason": "key_compromise"})
    assert response.status_code == 200
    after = response.json()
    assert (after["status"], after["not_after"], after["last_error"]) == ("revoked", None, None)
    ctx.session.refresh(row)
    assert (row.fingerprint, row.issued_at) == (None, None)
    assert revoked.calls == [(account, "ops@example.com", "letsencrypt", "example.com", 1)]
    assert list(directory.iterdir()) == []
    log = ctx.session.scalars(select(AuditLog).where(AuditLog.action == "certificate.revoke")).one()
    assert log.success and log.detail["reason"] == "key_compromise"

    assert ctx.client.post(f"{url}/revoke", json={}).status_code == 409  # nothing left
    # Editing only saves the settings; issuing is a separate request.
    assert ctx.client.patch(url, json={"key_type": "EC256"}).json()["status"] == "revoked"
    assert ctx.queued == []
    assert ctx.client.post(f"{url}/renew").status_code == 202
    assert ctx.queued == [(str(row.id),)]
    assert ctx.client.get("/api/certificates").json()[0]["status"] == "pending"


def test_revoked_but_files_not_deleted(ctx, revoked, monkeypatch):
    _, url = _issued(ctx, not_after=datetime(2030, 1, 1, tzinfo=UTC))
    directory = _write_files(ctx, ctx.body["acme_account_id"])

    def _fail(*_args):
        raise PermissionError(13, "Permission denied")

    with monkeypatch.context() as patch:
        patch.setattr("certsilo.api.certificates.remove_certificate_files_everywhere", _fail)
        response = ctx.client.post(f"{url}/revoke", json={})
        assert response.status_code == 200
        after = response.json()
        assert after["status"] == "revoked" and after["not_after"]
        assert "could not be deleted: Permission denied" in after["last_error"]
        log = ctx.session.scalars(
            select(AuditLog).where(AuditLog.action == "certificate.revoke")
        ).one()
        assert log.success
        # lego would take the revoked certificate for the current one.
        assert ctx.client.post(f"{url}/renew").status_code == 500
        assert ctx.queued == []
        assert ctx.client.get("/api/certificates").json()[0]["status"] == "revoked"

    after = ctx.client.post(f"{url}/revoke", json={}).json()  # retry
    assert (after["status"], after["not_after"], after["last_error"]) == ("revoked", None, None)
    assert list(directory.iterdir()) == []


def test_reissue_deletes_files_left_by_the_revocation(ctx):
    _, url = _issued(ctx, status=CertificateStatus.REVOKED, last_error="files left")
    directory = _write_files(ctx, ctx.body["acme_account_id"])
    assert ctx.client.post(f"{url}/renew").status_code == 202
    assert list(directory.iterdir()) == []
    assert ctx.client.get("/api/certificates").json()[0]["last_error"] is None


def test_reissue_waits_for_the_revocation_to_finish(ctx, monkeypatch):
    _, url = _issued(ctx, status=CertificateStatus.REVOKED)
    directory = _write_files(ctx, ctx.body["acme_account_id"])
    monkeypatch.setattr(
        "certsilo.api.certificates.issuance_lock", lambda *_args: nullcontext(False)
    )
    assert ctx.client.post(f"{url}/renew").status_code == 409
    assert ctx.queued == [] and len(list(directory.iterdir())) == 3
    assert ctx.client.get("/api/certificates").json()[0]["status"] == "revoked"


def test_failed_revocation_changes_nothing(ctx, revoked):
    _, url = _issued(ctx)
    directory = _write_files(ctx, ctx.body["acme_account_id"])
    revoked.result = LegoResult(1, "", "CA is down")
    response = ctx.client.post(f"{url}/revoke", json={})
    assert response.status_code == 502 and "CA is down" in response.json()["detail"]
    assert ctx.client.get("/api/certificates").json()[0]["status"] == "valid"
    assert len(list(directory.iterdir())) == 3
    log = ctx.session.scalars(select(AuditLog).where(AuditLog.action == "certificate.revoke")).one()
    assert (log.success, log.detail["error"]) == (False, "CA is down")


def test_revoke_uses_the_account_that_issued_it(ctx, revoked):
    old = ctx.body["acme_account_id"]
    row, url = _issued(ctx)
    _write_files(ctx, old)
    ctx.client.patch(url, json={"acme_account_id": _account(ctx)})
    assert ctx.client.post(f"{url}/revoke", json={}).status_code == 409  # being reissued
    row.status = CertificateStatus.FAILED
    ctx.session.commit()
    assert ctx.client.post(f"{url}/revoke", json={}).status_code == 200
    assert [call[0] for call in revoked.calls] == [old]


def test_revoke_refused(ctx, revoked):
    _, url = _issued(ctx)
    assert ctx.client.post(f"{url}/revoke", json={}).status_code == 409  # no files
    assert ctx.client.post(f"{url}/revoke", json={"reason": "x"}).status_code == 422
    missing = f"/api/certificates/{uuid.uuid4()}/revoke"
    assert ctx.client.post(missing, json={}).status_code == 404
    assert revoked.calls == []
