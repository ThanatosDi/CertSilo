import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from certsilo.api.deps import get_auditor, require_user
from certsilo.audit import CLI, Auditor
from certsilo.config import get_settings
from certsilo.crypto import get_cipher
from certsilo.db import get_session
from certsilo.lego.providers import EnvVar, LegoProvider
from certsilo.main import app
from certsilo.models import AcmeAccount, AuditLog, Base, Certificate, CertificateStatus, DnsProvider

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
                lego_bin="lego", lego_path=tmp_path, lego_timeout_seconds=600
            ),
            get_cipher: lambda: SimpleNamespace(encrypt=lambda value, _context: f"enc({value})"),
            require_user: lambda: SimpleNamespace(),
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
        ({"eab_kid": "kid"}, 422),
        ({"eab_hmac": "secret"}, 422),
    ],
)
def test_acme_account(ctx, changes, code):
    response = ctx.client.post("/api/acme-accounts", json={"email": "a@example.com", **changes})
    assert response.status_code == code


def test_dry_run_first_then_issue(ctx):
    cert = _create(ctx, dry_run=True).json()
    assert (cert["status"], cert["dry_run_status"]) == ("draft", "pending")
    assert (ctx.dry_runs, ctx.queued) == ([(cert["id"],)], [])

    assert ctx.client.post(f"/api/certificates/{cert['id']}/renew").status_code == 202
    assert ctx.queued == [(cert["id"],)]
    assert ctx.client.get("/api/certificates").json()[0]["status"] == "pending"


def test_dry_run_of_existing_certificate_keeps_its_status(ctx):
    cert = _create(ctx).json()
    assert ctx.client.post(f"/api/certificates/{cert['id']}/dry-run").status_code == 202
    [after] = ctx.client.get("/api/certificates").json()
    assert (after["status"], after["dry_run_status"]) == ("pending", "pending")
    assert ctx.client.post(f"/api/certificates/{uuid.uuid4()}/dry-run").status_code == 404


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
