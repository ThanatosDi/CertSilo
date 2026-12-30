# ruff: noqa: F811  (fixtures are imported)
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    load_pem_private_key,
)
from cryptography.x509.oid import NameOID
from sqlalchemy import update

# The fixtures are shared with the tests of the login.
from test_auth_api import (  # noqa: F401
    PASSWORD,
    SETTINGS,
    TestClient,
    audit_rows,
    client,
    clock,
    code_at,
    db,
    enable_2fa,
    fast_hasher,
    login,
    user,
)

from certsilo import auth, deploy_tokens
from certsilo.api.certificates import HAS_DEPLOY_TOKENS
from certsilo.lego.runner import certificate_file, fingerprint
from certsilo.main import app
from certsilo.models import (
    AcmeAccount,
    Certificate,
    CertificateStatus,
    DeployToken,
    DnsProvider,
    NotificationChannel,
    Role,
    User,
)
from certsilo.worker import tasks

TOKENS = "/api/deploy-tokens"
DOWNLOAD = "/api/deploy/certificate"
EXTERNAL = "198.51.100.7"


def key_pair(name="example.com", *, ip=None, days=90) -> SimpleNamespace:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    end = datetime.now(UTC) + timedelta(days=days)
    names = [x509.DNSName(name)] + ([x509.IPAddress(ip)] if ip else [])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(end - timedelta(days=100))
        .not_valid_after(end)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .sign(key, hashes.SHA256())
    )
    return SimpleNamespace(
        crt=cert.public_bytes(Encoding.PEM),
        key=key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption()),
        fingerprint=fingerprint(cert),
    )


@pytest.fixture
def ctx(client, db, user, clock, tmp_path, monkeypatch):
    """An administrator with two-factor authentication, and an issued certificate."""
    monkeypatch.setattr(SETTINGS, "lego_path", tmp_path)
    monkeypatch.setattr(deploy_tokens, "READ_INTERVAL_SECONDS", 0)
    secret, _ = enable_2fa(client, clock)
    with db() as s:
        accounts = [
            AcmeAccount(id=uuid.uuid4(), email=f"{n}@example.com", server="zerossl") for n in "ab"
        ]
        dns = DnsProvider(id=uuid.uuid4(), name="cf", lego_provider="cloudflare", fields={})
        s.add_all([*accounts, dns])
        s.flush()
        cert = Certificate(
            id=uuid.uuid4(),
            name="example.com",
            domains=["example.com"],
            acme_account_id=accounts[0].id,
            dns_provider_id=dns.id,
            status=CertificateStatus.VALID,
        )
        s.add(cert)
        s.commit()
    ctx = SimpleNamespace(client=client, db=db, cert_id=cert.id, accounts=accounts, sent=[])
    monkeypatch.setattr(tasks, "SessionLocal", db)
    monkeypatch.setattr(tasks.send_notification, "delay", lambda *args: ctx.sent.append(args))
    ctx.pair = key_pair()

    def confirm(**body):
        clock.now += 30
        return {"current_password": PASSWORD, "code": code_at(secret, clock.now), **body}

    def write(crt=None, key=None, account=0):
        file = certificate_file(SETTINGS, str(accounts[account].id), "example.com")
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(crt or ctx.pair.crt)
        file.with_suffix(".key").write_bytes(key or ctx.pair.key)
        return file

    def create(**body):
        body = {"certificate_id": str(cert.id), "name": "web-1", **body}
        return client.post(TOKENS, json=confirm(**body))

    def change(model=Certificate, **values):
        with db() as s:
            s.execute(update(model).values(**values))
            s.commit()

    def get(token, *, etag=None, address=EXTERNAL, **headers):
        headers = {"Authorization": f"Bearer {token}", **headers}
        if etag is not None:
            headers["If-None-Match"] = etag
        return TestClient(app, client=(address, 1234)).get(DOWNLOAD, headers=headers)

    ctx.confirm, ctx.write, ctx.create, ctx.change, ctx.get = confirm, write, create, change, get
    return ctx


def stored(ctx) -> DeployToken:
    with ctx.db() as s:
        return s.query(DeployToken).one()


# --- management ------------------------------------------------------------------


def test_create_shows_the_token_once(ctx):
    expires = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    r = ctx.create(
        name=" Web-1 ", allowed_cidrs=["10.0.0.0/24", "192.0.2.1", "192.0.2.1"], expires_at=expires
    )
    assert r.status_code == 201
    created = r.json()
    token = created.pop("token")
    assert token.startswith("certsilo_deploy_") and len(token) == 16 + 43
    assert created["name"] == "web-1"
    assert created["allowed_cidrs"] == ["10.0.0.0/24", "192.0.2.1/32"]

    [listed] = ctx.client.get(TOKENS, params={"certificate_id": str(ctx.cert_id)}).json()
    assert listed.keys() == created.keys() and listed["id"] == created["id"]
    assert ctx.client.get(TOKENS, params={"certificate_id": str(uuid.uuid4())}).json() == []
    assert stored(ctx).token_hash not in ctx.client.get(TOKENS).text
    [row] = audit_rows(ctx.db, auth.DEPLOY_TOKEN_CREATE)
    assert row.detail["certificate"] == "example.com" and token not in str(row.detail)


def test_name_is_unique_until_revoked(ctx):
    first = ctx.create().json()
    assert ctx.create(name="WEB-1").status_code == 409
    other = ctx.create(name="web-2").json()
    assert (
        ctx.client.patch(f"{TOKENS}/{other['id']}", json=ctx.confirm(name="web-1")).status_code
        == 409
    )
    assert ctx.client.post(f"{TOKENS}/{first['id']}/revoke").status_code == 200
    assert ctx.create().status_code == 201


@pytest.mark.parametrize(
    "body",
    [
        {"name": ""},
        {"name": "a b"},
        {"name": "a:b"},
        {"name": "a\n"},
        {"allowed_cidrs": ["10.0.0.1/24"]},
        {"allowed_cidrs": ["example.com"]},
        {"expires_at": "2020-01-01T00:00:00Z"},
        {"expires_at": "2099-01-01T00:00:00"},  # no time zone
        {"certificate_id": str(uuid.uuid4())},
    ],
)
def test_create_refuses(ctx, body):
    # "a\n" is stripped to a valid name.
    expected = 201 if body == {"name": "a\n"} else 422
    assert ctx.create(**body).status_code == expected


def test_changes_need_password_and_code(ctx):
    token_id = ctx.create().json()["id"]
    body = {"certificate_id": str(ctx.cert_id), "name": "web-2"}
    for call in (
        lambda b: ctx.client.post(TOKENS, json={**body, **b}),
        lambda b: ctx.client.patch(f"{TOKENS}/{token_id}", json={"name": "web-2", **b}),
    ):
        assert call({}).status_code == 422
        assert call({"current_password": PASSWORD}).status_code == 400
    for _ in range(SETTINGS.login_max_failures):
        assert ctx.client.post(TOKENS, json={**body, "current_password": "x"}).status_code == 400
    # The failures count for both actions.
    r = ctx.client.patch(f"{TOKENS}/{token_id}", json=ctx.confirm(name="web-2"))
    assert r.status_code == 429
    assert ctx.client.post(f"{TOKENS}/{token_id}/revoke").status_code == 200  # still possible


def test_two_factor_authentication_is_required(ctx):
    token_id = ctx.create().json()["id"]
    ctx.change(User, totp_enabled_at=None)
    assert ctx.create(name="web-2").status_code == 403
    assert ctx.client.patch(f"{TOKENS}/{token_id}", json=ctx.confirm()).status_code == 403
    assert ctx.client.post(f"{TOKENS}/{token_id}/revoke").status_code == 200


def test_update_keeps_omitted_fields(ctx):
    expires = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    created = ctx.create(allowed_cidrs=["10.0.0.0/24"], expires_at=expires).json()
    url = f"{TOKENS}/{created['id']}"
    after = ctx.client.patch(url, json=ctx.confirm(name="web-2")).json()
    assert (after["name"], after["allowed_cidrs"]) == ("web-2", ["10.0.0.0/24"])
    assert after["expires_at"]
    after = ctx.client.patch(url, json=ctx.confirm(allowed_cidrs=[], expires_at=None)).json()
    assert (after["name"], after["allowed_cidrs"], after["expires_at"]) == ("web-2", [], None)
    assert ctx.client.patch(url, json=ctx.confirm(name=None)).status_code == 422

    ctx.client.post(f"{url}/revoke")
    assert ctx.client.patch(url, json=ctx.confirm(name="web-3")).status_code == 409
    missing = f"{TOKENS}/{uuid.uuid4()}"
    assert ctx.client.patch(missing, json=ctx.confirm()).status_code == 404
    assert ctx.client.post(f"{missing}/revoke").status_code == 404


def test_certificate_with_tokens(ctx):
    """It cannot be deleted, and operators cannot extend what the token gives access to."""
    token = ctx.create().json()
    url = f"/api/certificates/{ctx.cert_id}"
    r = ctx.client.delete(url)
    assert (r.status_code, r.json()["detail"]) == (409, HAS_DEPLOY_TOKENS)

    with ctx.db() as s:
        auth.create_user(s, "operator", PASSWORD, Role.OPERATOR)
        s.commit()
    operator = TestClient(app)
    login(operator, "operator")
    domains = {"domains": ["example.com", "bank.example.com"]}
    assert operator.patch(url, json=domains).status_code == 403
    assert operator.patch(url, json={"key_type": "EC256"}).status_code == 200
    ctx.change(status=CertificateStatus.VALID)
    assert ctx.client.patch(url, json=domains).status_code == 200

    ctx.client.post(f"{TOKENS}/{token['id']}/revoke")
    ctx.change(status=CertificateStatus.VALID)
    assert operator.patch(url, json={"domains": ["example.com"]}).status_code == 200


# --- download --------------------------------------------------------------------


def test_download(ctx):
    ctx.write(crt=ctx.pair.crt + key_pair("Issuer").crt)
    token = ctx.create().json()["token"]
    r = ctx.get(token)
    assert r.status_code == 200
    assert r.headers["cache-control"] == "no-store, private"
    assert r.headers["etag"] == f'"{ctx.pair.fingerprint}"'
    chain = x509.load_pem_x509_certificates(r.content)
    assert len(chain) == 2 and fingerprint(chain[0]) == ctx.pair.fingerprint
    key = r.content[r.content.index(b"-----BEGIN EC PRIVATE KEY") :]
    assert load_pem_private_key(key, None).public_key() == chain[0].public_key()

    [row] = audit_rows(ctx.db, deploy_tokens.DOWNLOAD_ACTION)
    assert (row.actor, row.actor_id, row.ip, row.success) == ("deploy:web-1", None, EXTERNAL, True)
    assert row.detail == {"certificate": "example.com", "fingerprint": ctx.pair.fingerprint}


@pytest.mark.parametrize("form", ['"{}"', 'W/"{}"', "{}", '"other", "{}"'])
def test_not_modified(ctx, form):
    ctx.write()
    token = ctx.create().json()["token"]
    r = ctx.get(token, etag=form.format(ctx.pair.fingerprint))
    assert (r.status_code, r.content) == (304, b"")
    assert audit_rows(ctx.db, deploy_tokens.DOWNLOAD_ACTION) == []
    assert stored(ctx).reported_fingerprint == ctx.pair.fingerprint


def test_reported_fingerprint(ctx):
    ctx.write()
    token = ctx.create().json()["token"]
    assert ctx.get(token, etag=f'"{"ab" * 32}"').status_code == 200
    first = stored(ctx)
    assert first.reported_fingerprint == "ab" * 32 and first.last_seen_at
    # Nothing valid: keeps the last one. Seen again so soon: not written.
    for etag in (None, "*", '"abc"', '"' + "x" * 64 + '"'):
        assert ctx.get(token, etag=etag).status_code == 200
    assert stored(ctx).reported_fingerprint == "ab" * 32
    assert stored(ctx).last_seen_at == first.last_seen_at

    ctx.change(DeployToken, last_seen_at=datetime.now(UTC) - timedelta(minutes=6))
    ctx.get(token)
    assert stored(ctx).last_seen_at > first.last_seen_at


def test_states(ctx):
    ctx.write()
    ctx.change(fingerprint=ctx.pair.fingerprint)
    created = [ctx.create(name=name).json() for name in ("a", "b", "c", "d", "e")]
    assert {t["state"] for t in created} == {"waiting"}
    ctx.get(created[1]["token"], etag=f'"{ctx.pair.fingerprint}"')
    ctx.get(created[2]["token"], etag=f'"{"ab" * 32}"')
    ctx.client.post(f"{TOKENS}/{created[3]['id']}/revoke")
    with ctx.db() as s:
        s.get(DeployToken, uuid.UUID(created[4]["id"])).expires_at = datetime(2026, 1, 1)
        s.commit()
    states = {t["name"]: t["state"] for t in ctx.client.get(TOKENS).json()}
    assert states == {
        "a": "waiting",
        "b": "current",
        "c": "outdated",
        "d": "revoked",
        "e": "expired",
    }
    [cert] = ctx.client.get("/api/certificates").json()
    assert (cert["deploy_total"], cert["deploy_current"]) == (3, 1)


def test_settings(ctx, monkeypatch):
    assert ctx.client.get(f"{TOKENS}/settings").json() == {"proxy_configured": False}
    monkeypatch.setattr(SETTINGS, "forwarded_allow_ips", "172.18.0.1")
    assert ctx.client.get(f"{TOKENS}/settings").json() == {"proxy_configured": True}


def test_unknown_tokens(ctx):
    ctx.write()
    token = ctx.create().json()["token"]
    before = len(audit_rows(ctx.db))
    for value in ("", "x", token[:-1], token + "x", "certsilo_deploy_" + "A" * 43):
        assert ctx.get(value).status_code == 401
    assert ctx.get(token, Authorization=f"Basic {token}").status_code == 401
    # Neither the session of an administrator nor the query string.
    r = ctx.client.get(DOWNLOAD, params={"token": token})
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    assert len(audit_rows(ctx.db)) == before


@pytest.mark.parametrize(
    ("values", "status", "reason"),
    [
        ({"revoked_at": datetime(2026, 1, 1, tzinfo=UTC)}, 401, "revoked"),
        ({"expires_at": datetime(2026, 1, 1, tzinfo=UTC)}, 401, "expired"),
        ({"allowed_cidrs": ["10.0.0.0/24"]}, 403, "address not allowed"),
    ],
)
def test_refused_tokens_are_recorded_once(ctx, values, status, reason):
    ctx.write()
    token = ctx.create().json()["token"]
    ctx.change(DeployToken, **values)
    for _ in range(3):
        r = ctx.get(token, etag=f'"{"ab" * 32}"')
        assert r.status_code == status and reason in r.json()["detail"]
    [row] = audit_rows(ctx.db, deploy_tokens.DOWNLOAD_ACTION)
    assert not row.success and row.detail == {"reason": reason}
    assert (stored(ctx).last_seen_at, stored(ctx).reported_fingerprint) == (None, None)


def test_revoked_token_of_a_deleted_certificate(ctx):
    token = ctx.create().json()
    ctx.client.post(f"{TOKENS}/{token['id']}/revoke")
    assert ctx.client.delete(f"/api/certificates/{ctx.cert_id}").status_code == 204
    ctx.change(DeployToken, certificate_id=None)  # SQLite does not enforce ON DELETE here
    assert ctx.get(token["token"]).status_code == 401
    assert [r.success for r in audit_rows(ctx.db, deploy_tokens.DOWNLOAD_ACTION)] == [False]


@pytest.mark.parametrize(
    ("address", "status"),
    [
        ("10.0.0.9", 200),
        ("::ffff:10.0.0.9", 200),
        ("2001:db8::1", 200),
        ("10.0.1.9", 403),
        ("2001:db9::1", 403),
        ("not an address", 403),
    ],
)
def test_allowed_addresses(ctx, address, status):
    ctx.write()
    token = ctx.create(allowed_cidrs=["10.0.0.0/24", "2001:db8::/32"]).json()["token"]
    assert ctx.get(token, address=address).status_code == status


def test_https_is_required(ctx, monkeypatch):
    ctx.write()
    token = ctx.create().json()["token"]
    monkeypatch.setattr(SETTINGS, "cookie_secure", True)
    r = ctx.get(token)
    assert r.status_code == 403 and "CERTSILO_FORWARDED_ALLOW_IPS" in r.json()["detail"]
    https = TestClient(app, base_url="https://testserver")
    assert https.get(DOWNLOAD, headers={"Authorization": f"bearer {token}"}).status_code == 200


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        (CertificateStatus.VALID, 200),
        (CertificateStatus.PENDING, 200),
        (CertificateStatus.FAILED, 200),
        (CertificateStatus.REVOKED, 409),  # even if its files could not be deleted
    ],
)
def test_status_of_the_certificate(ctx, state, expected):
    ctx.write()
    token = ctx.create().json()["token"]
    ctx.change(status=state)
    assert ctx.get(token).status_code == expected


def test_not_issued(ctx):
    assert ctx.get(ctx.create().json()["token"]).status_code == 409


def test_files_of_the_previous_account(ctx):
    """In use until the certificate has been issued with the new account."""
    ctx.write(account=1)
    r = ctx.get(ctx.create().json()["token"])
    assert r.headers["etag"] == f'"{ctx.pair.fingerprint}"'


def test_waits_until_certificate_and_key_match(ctx, monkeypatch):
    token = ctx.create().json()["token"]
    new = key_pair()
    ctx.write(crt=new.crt)  # lego has not written the key yet
    r = ctx.get(token)
    assert r.status_code == 503 and r.headers["retry-after"]
    ctx.write(crt=b"-----BEGIN CERT", key=new.key)
    assert ctx.get(token).status_code == 503
    assert audit_rows(ctx.db, deploy_tokens.DOWNLOAD_ACTION) == []

    ctx.write(crt=new.crt)
    monkeypatch.setattr(deploy_tokens.time, "sleep", lambda _: ctx.write(new.crt, new.key))
    assert ctx.get(token).headers["etag"] == f'"{new.fingerprint}"'


def test_does_not_wait_for_the_issuance(ctx, monkeypatch):
    def _unreachable(*_args):
        raise AssertionError("a renewal that starts meanwhile would be skipped")

    ctx.write()
    token = ctx.create().json()["token"]
    monkeypatch.setattr("certsilo.worker.lock.issuance_lock", _unreachable)
    monkeypatch.setattr("certsilo.api.certificates.issuance_lock", _unreachable)
    assert ctx.get(token).status_code == 200


# --- notifications ---------------------------------------------------------------


def subscribe(ctx, event: str):
    with ctx.db() as s:
        for name, events in ((event, [event]), ("other", ["certificate.issued"])):
            s.add(NotificationChannel(name=name, service="x", url_ciphertext="x", events=events))
        s.commit()


def at(monkeypatch, when: datetime):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return when.astimezone(tz)

    monkeypatch.setattr(tasks, "datetime", Clock)


def test_changes_are_notified(ctx, monkeypatch):
    subscribe(ctx, "deploy.token_changed")
    created = ctx.create(allowed_cidrs=["10.0.0.0/24"]).json()
    [(_, event, title, body)] = ctx.sent
    assert event == "deploy.token_changed" and "已新增" in title and "web-1" in title
    assert "example.com" in body and "admin" in body and "10.0.0.0/24" in body
    assert created["token"] not in title + body

    url = f"{TOKENS}/{created['id']}"
    expires = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    ctx.client.patch(url, json=ctx.confirm(allowed_cidrs=[], expires_at=expires))
    assert "已修改" in ctx.sent[1][2] and expires[:10] in ctx.sent[1][3]
    ctx.client.patch(url, json={"current_password": "wrong"})
    ctx.client.post(f"{url}/revoke")
    assert len(ctx.sent) == 2

    def _down(*_args, **_kwargs):
        raise RuntimeError

    monkeypatch.setattr(tasks, "token_changed_message", _down)
    assert ctx.create().status_code == 201


def test_responses_do_not_wait_for_the_queue(ctx, monkeypatch):
    """Without Redis, queueing blocks for a long time before it fails."""
    subscribe(ctx, "deploy.token_changed")
    events = []
    monkeypatch.setattr(tasks.send_notification, "delay", lambda *_args: events.append("queued"))

    async def recorder(scope, receive, send):
        async def record(message):
            await send(message)
            if message["type"] == "http.response.body" and not message.get("more_body"):
                events.append("sent")

        await app(scope, receive, record)

    monkeypatch.setattr(ctx.client._transport, "app", recorder)
    created = ctx.create().json()
    assert events == ["sent", "queued"]
    ctx.client.patch(f"{TOKENS}/{created['id']}", json=ctx.confirm(name="web-2"))
    assert events == ["sent", "queued"] * 2


def test_stale_hosts(ctx, monkeypatch):
    subscribe(ctx, "deploy.stale")
    now = datetime.now(UTC)
    old, new = "aa" * 32, "bb" * 32
    ids = {name: ctx.create(name=name).json()["id"] for name in ("current", "old", "never", "gone")}
    ctx.client.post(f"{TOKENS}/{ids['gone']}/revoke")
    late = ctx.create(name="expired").json()["id"]

    def change(name, **values):
        with ctx.db() as s:
            s.execute(
                update(DeployToken)
                .where(DeployToken.id == uuid.UUID(ids.get(name, late)))
                .values(**values)
            )
            s.commit()

    change("expired", expires_at=now)
    change("current", reported_fingerprint=new)
    change("old", reported_fingerprint=old)
    assert tasks.find_stale_hosts() == 0  # no certificate
    ctx.change(fingerprint=new, issued_at=now - timedelta(days=5))
    at(monkeypatch, now + timedelta(hours=23))
    assert tasks.find_stale_hosts() == 0  # the tokens are new

    at(monkeypatch, now + timedelta(hours=25))
    assert tasks.find_stale_hosts() == 2
    [(_, event, title, body)] = ctx.sent
    assert event == "deploy.stale" and "example.com" in title and "never, old" in body
    assert tasks.find_stale_hosts() == 0  # only once

    change("old", reported_fingerprint=new)
    assert tasks.find_stale_hosts() == 0
    change("old", reported_fingerprint=old)  # went back
    assert tasks.find_stale_hosts() == 1
    ctx.change(fingerprint="cc" * 32, issued_at=now + timedelta(hours=25))
    assert tasks.find_stale_hosts() == 0
    at(monkeypatch, now + timedelta(hours=49))
    assert tasks.find_stale_hosts() == 3
    ctx.change(fingerprint=None, issued_at=None)  # revoked
    assert tasks.find_stale_hosts() == 0


def test_stale_hosts_without_a_channel(ctx, monkeypatch):
    now = datetime.now(UTC)
    ctx.create()
    ctx.change(fingerprint="aa" * 32, issued_at=now)
    at(monkeypatch, now + timedelta(days=2))
    tasks.find_stale_hosts()
    subscribe(ctx, "deploy.stale")
    tasks.find_stale_hosts()
    assert len(ctx.sent) == 1


def test_expiring_tokens(ctx, monkeypatch):
    subscribe(ctx, "deploy.token_expiring")
    expires = datetime.now(UTC) + timedelta(days=30)
    url = f"{TOKENS}/{ctx.create(expires_at=expires.isoformat()).json()['id']}"
    ctx.create(name="without-a-date")
    with ctx.db() as s:  # the API prevents this; must not stop the others
        orphan = DeployToken(name="orphan", token_hash="x", allowed_cidrs=[], expires_at=expires)
        s.add(orphan)
        s.commit()
    reminded = []
    for left in range(30, -3, -1):
        at(monkeypatch, expires - timedelta(days=left))
        if tasks.remind_expiring_deploy_tokens():
            reminded.append(left)
    assert reminded == [14, 7, 1, 0]
    assert "即將到期" in ctx.sent[0][2] and "剩餘天數：14" in ctx.sent[0][3]

    later = expires + timedelta(days=30)
    assert ctx.client.patch(url, json=ctx.confirm(expires_at=later.isoformat())).status_code == 200
    at(monkeypatch, later + timedelta(days=2))
    assert tasks.remind_expiring_deploy_tokens() == 1
    assert "已到期" in ctx.sent[-1][2]
    assert ctx.client.patch(url, json=ctx.confirm(name="renamed")).status_code == 200
    assert tasks.remind_expiring_deploy_tokens() == 0  # same date
    ctx.client.patch(url, json=ctx.confirm(expires_at=later.isoformat()))
    ctx.client.post(f"{url}/revoke")
    assert tasks.remind_expiring_deploy_tokens() == 0
