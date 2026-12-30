"""What SQLite cannot show: row locks, advisory locks and the migrations on PostgreSQL.

Skipped unless CERTSILO_TEST_POSTGRES_URL is set. Its user must be allowed to create databases:
the tests create new databases and drop them afterwards; existing ones are not touched.
"""

import os
import uuid
from collections import Counter
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from itertools import cycle
from threading import Barrier
from types import SimpleNamespace

import pyotp
import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from argon2 import PasswordHasher
from authenticator import Authenticator
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, func, inspect, make_url, select, text
from sqlalchemy.orm import Session, sessionmaker

from certsilo import auth
from certsilo.config import Settings, get_settings
from certsilo.crypto import Cipher, KdfParams, get_cipher
from certsilo.db import get_session
from certsilo.main import app
from certsilo.migrate import MIGRATIONS_DIR, upgrade_db
from certsilo.models import (
    AcmeAccount,
    AuditLog,
    Base,
    Certificate,
    CertificateStatus,
    DnsProvider,
    RecoveryCode,
    Role,
    User,
)
from certsilo.worker.lock import issuance_lock

SERVER_URL = os.environ.get("CERTSILO_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not SERVER_URL, reason="CERTSILO_TEST_POSTGRES_URL is not set")

PASSWORD = "correct horse battery"
ORIGIN = "https://certsilo.example.com"
PARALLEL = 12


@contextmanager
def new_database() -> Iterator[str]:
    name = f"certsilo_test_{uuid.uuid4().hex}"
    server = create_engine(SERVER_URL, isolation_level="AUTOCOMMIT")
    try:
        with server.connect() as conn:
            conn.execute(text(f"CREATE DATABASE {name}"))
        try:
            yield make_url(SERVER_URL).set(database=name).render_as_string(hide_password=False)
        finally:
            with server.connect() as conn:
                conn.execute(text(f"DROP DATABASE {name} WITH (FORCE)"))
    finally:
        server.dispose()


@pytest.fixture
def empty_url() -> Iterator[str]:
    with new_database() as url:
        yield url


@pytest.fixture(scope="module")
def engine() -> Iterator[Engine]:
    with new_database() as url:
        upgrade_db(url)
        engine = create_engine(url, pool_size=2 * PARALLEL)
        yield engine
        engine.dispose()


def at_once[T](call: Callable[[], T], times: int = PARALLEL) -> list[T]:
    """Call it in this many threads, started together."""
    barrier = Barrier(times)

    def run(_):
        barrier.wait(timeout=30)
        return call()

    with ThreadPoolExecutor(times) as pool:
        return list(pool.map(run, range(times)))


# --- migrations ------------------------------------------------------------------


def test_migrations_match_the_models_in_both_directions(empty_url, monkeypatch):
    monkeypatch.setenv("CERTSILO_DATABASE_URL", empty_url)
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    engine = create_engine(empty_url)
    try:
        for _ in range(2):  # the second time after a downgrade
            command.upgrade(cfg, "head")
            with engine.connect() as conn:
                context = MigrationContext.configure(conn, opts={"compare_server_default": True})
                assert compare_metadata(context, Base.metadata) == []
            command.downgrade(cfg, "base")
            schema = inspect(engine)
            assert schema.get_table_names() == ["alembic_version"]
            assert schema.get_enums() == []
    finally:
        engine.dispose()


def test_simultaneous_upgrades_wait_for_each_other(empty_url):
    at_once(lambda: upgrade_db(empty_url), times=4)  # raises if one of them fails
    engine = create_engine(empty_url)
    try:
        assert set(Base.metadata.tables) <= set(inspect(engine).get_table_names())
    finally:
        engine.dispose()


# --- issuance lock ---------------------------------------------------------------


def test_one_issuance_per_certificate(engine):
    certificate, other = uuid.uuid4(), uuid.uuid4()
    with issuance_lock(engine, certificate) as first:
        with (
            issuance_lock(engine, certificate) as second,
            issuance_lock(engine, other) as unrelated,
        ):
            assert (first, second, unrelated) == (True, False, True)
        # The refused attempt did not release it.
        with issuance_lock(engine, certificate) as third:
            assert third is False
    with issuance_lock(engine, certificate) as after:
        assert after is True


# --- simultaneous requests ---------------------------------------------------------


@pytest.fixture
def settings() -> Settings:
    """High limits, so that only the tests about them reach them."""
    return Settings(
        encryption_key="x" * 16,
        cookie_secure=False,
        public_url=ORIGIN,
        login_max_failures=1000,
        login_max_failures_per_ip=1000,
    )


@pytest.fixture
def db(engine, settings, monkeypatch) -> Iterator[sessionmaker[Session]]:
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    def _session():
        with factory() as s:
            yield s

    cipher = Cipher.from_passphrase(
        "x" * 16, KdfParams(salt=b"s" * 16, time_cost=1, memory_cost=8, parallelism=1)
    )
    monkeypatch.setattr(auth, "_hasher", PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))
    auth.dummy_hash.cache_clear()
    app.dependency_overrides[get_session] = _session
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_cipher] = lambda: cipher
    yield factory
    app.dependency_overrides.clear()
    with factory() as s:
        for table in reversed(Base.metadata.sorted_tables):
            s.execute(table.delete())
        s.commit()


@pytest.fixture
def client(db) -> TestClient:
    """Logged in."""
    with db() as s:
        auth.create_user(s, "admin", PASSWORD, Role.ADMIN)
        s.commit()
    client = TestClient(app)
    r = client.post("/api/auth/login", json={"username": "admin", "password": PASSWORD})
    assert r.status_code == 200
    return client


def post_at_once(path: str, body: dict, cookies: dict | None = None) -> Counter[int]:
    """The status codes of simultaneous requests, each from its own client."""
    return Counter(
        at_once(lambda: TestClient(app, cookies=cookies).post(path, json=body).status_code)
    )


def set_up_2fa(client: TestClient) -> pyotp.TOTP:
    r = client.post("/api/auth/two-factor/setup", json={"current_password": PASSWORD})
    assert r.status_code == 200
    return pyotp.TOTP(r.json()["secret"])


@pytest.fixture
def clock(monkeypatch):
    """A fixed time for codes, so that none expires during a test."""

    class Clock:
        now = 1_800_000_000

        def time(self):
            return self.now

    clock = Clock()
    monkeypatch.setattr("pyotp.totp.time", clock)
    return clock


def test_two_factor_is_enabled_once(client, db, clock):
    totp = set_up_2fa(client)
    codes = post_at_once(
        "/api/auth/two-factor/enable", {"code": totp.at(clock.now)}, dict(client.cookies)
    )
    assert codes == {200: 1, 409: PARALLEL - 1}
    with db() as s:
        assert s.scalar(select(func.count()).select_from(RecoveryCode)) == 10


@pytest.mark.parametrize("kind", ["totp", "recovery_code"])
def test_a_code_signs_in_once(client, clock, kind):
    totp = set_up_2fa(client)
    r = client.post("/api/auth/two-factor/enable", json={"code": totp.at(clock.now)})
    clock.now += 30
    code = totp.at(clock.now) if kind == "totp" else r.json()["recovery_codes"][0]
    body = {"username": "admin", "password": PASSWORD, "code": code}
    assert post_at_once("/api/auth/login", body) == {200: 1, 401: PARALLEL - 1}


def test_simultaneous_wrong_codes_do_not_pass_the_limit(client, db, clock, settings):
    totp = set_up_2fa(client)
    client.post("/api/auth/two-factor/enable", json={"code": totp.at(clock.now)})
    settings.login_max_failures = 3
    body = {"username": "admin", "password": PASSWORD, "code": "wrong"}
    assert post_at_once("/api/auth/login", body) == {401: 3, 429: PARALLEL - 3}
    with db() as s:
        reasons = s.scalars(select(AuditLog.detail).where(AuditLog.success.is_(False)))
        assert Counter(d["reason"] for d in reasons)[auth.WRONG_CODE] == 3


@pytest.mark.parametrize(
    ("limits", "usernames"),
    [((3, 1000), ["admin"]), ((1000, 3), [f"invented{i}" for i in range(PARALLEL)])],
)
def test_simultaneous_wrong_passwords_do_not_pass_the_limit(
    client, db, settings, limits, usernames
):
    settings.login_max_failures, settings.login_max_failures_per_ip = limits
    names = cycle(usernames)

    def attempt() -> int:
        body = {"username": next(names), "password": "wrong password!!"}
        return TestClient(app).post("/api/auth/login", json=body).status_code

    assert Counter(at_once(attempt)) == {401: 3, 429: PARALLEL - 3}
    with db() as s:
        failures = s.scalars(select(AuditLog.detail).where(AuditLog.success.is_(False))).all()
    # The refusals inside the lock are recorded once too.
    assert Counter(d.get("reason") for d in failures) == {None: 3, auth.THROTTLED: 1}


def test_logins_wait_for_argon2_without_a_connection(client, db, monkeypatch):
    """More logins than connections: waiting ones must not hold any."""
    small = create_engine(db.kw["bind"].url, pool_size=1, max_overflow=0, pool_timeout=5)
    checked = Barrier(4)
    verify = auth.verify_password

    def _verify(*args):
        checked.wait(timeout=5)  # all of them are here at the same time
        return verify(*args)

    def _session():
        with Session(small, expire_on_commit=False) as s:
            yield s

    monkeypatch.setattr(auth, "verify_password", _verify)
    app.dependency_overrides[get_session] = _session
    body = {"username": "admin", "password": PASSWORD}
    try:
        codes = at_once(
            lambda: TestClient(app).post("/api/auth/login", json=body).status_code, times=4
        )
    finally:
        small.dispose()
    assert codes == [200] * 4


def test_a_passkey_response_signs_in_once(client):
    passkeys = "/api/auth/passkeys"
    device = Authenticator(ORIGIN)
    r = client.post(f"{passkeys}/options", json={"current_password": PASSWORD})
    r = client.post(passkeys, json={"name": "Laptop", "credential": device.create(r.json())})
    assert r.status_code == 201

    browser = TestClient(app)
    options = browser.post(f"{passkeys}/login/options").json()
    body = {"credential": device.get(options)}
    codes = post_at_once(f"{passkeys}/login", body, dict(browser.cookies))
    assert codes == {200: 1, 401: PARALLEL - 1}


def test_wrong_passkeys_do_not_pass_the_limit(client, db, settings):
    settings.login_max_failures = 3
    body = {"name": "x", "credential": {"id": "nope"}}
    codes = post_at_once("/api/auth/passkeys", body, dict(client.cookies))
    assert codes == {400: 3, 429: PARALLEL - 3}


# --- certificates --------------------------------------------------------------------


def test_simultaneous_renewals_queue_one_task(client, db, monkeypatch):
    queued = []
    monkeypatch.setattr(
        "certsilo.api.certificates.obtain_certificate.delay",
        lambda *args, **_kwargs: queued.append(args) or SimpleNamespace(id="t"),
    )
    with db() as s:
        account = AcmeAccount(id=uuid.uuid4(), email="a@example.com", server="letsencrypt")
        provider = DnsProvider(id=uuid.uuid4(), name="cf", lego_provider="cloudflare", fields={})
        s.add_all([account, provider])
        s.flush()
        cert = Certificate(
            id=uuid.uuid4(),
            name="example.com",
            domains=["example.com"],
            key_type="EC384",
            acme_account_id=account.id,
            dns_provider_id=provider.id,
            status=CertificateStatus.VALID,
        )
        s.add(cert)
        s.commit()
        url = f"/api/certificates/{cert.id}"
    codes = post_at_once(f"{url}/renew", {}, dict(client.cookies))
    assert codes == {202: 1, 409: PARALLEL - 1}
    assert len(queued) == 1


def test_no_deploy_token_for_a_deleted_certificate(client, db, clock):
    totp = set_up_2fa(client)
    code = {"code": totp.at(clock.now)}
    assert client.post("/api/auth/two-factor/enable", json=code).status_code == 200
    with db() as s:
        account = AcmeAccount(id=uuid.uuid4(), email="a@example.com", server="letsencrypt")
        s.add(account)
        s.commit()
    for round_ in range(5):  # either request may be the first one
        with db() as s:
            cert = Certificate(
                id=uuid.uuid4(),
                name=f"{round_}.example.com",
                domains=["example.com"],
                acme_account_id=account.id,
                status=CertificateStatus.VALID,
            )
            s.add(cert)
            s.commit()
        clock.now += 30
        url = f"/api/certificates/{cert.id}"
        body = {
            "certificate_id": str(cert.id),
            "name": "web-1",
            "current_password": PASSWORD,
            "code": totp.at(clock.now),
        }
        calls = [
            lambda body=body: client.post("/api/deploy-tokens", json=body),
            lambda url=url: client.delete(url),
        ]
        results = at_once(lambda calls=calls: calls.pop()(), times=2)
        codes = sorted(r.status_code for r in results)
        assert codes in ([201, 409], [204, 422])
        if codes == [204, 422]:
            continue

        [token] = [r.json() for r in results if r.status_code == 201]
        assert client.post(f"/api/deploy-tokens/{token['id']}/revoke").status_code == 200
        assert client.delete(url).status_code == 204
        [kept] = [t for t in client.get("/api/deploy-tokens").json() if t["id"] == token["id"]]
        assert kept["certificate_id"] is None
        # Its use is still noticed, but only recorded once.
        headers = {"Authorization": f"Bearer {token['token']}"}
        for _ in range(2):
            assert client.get("/api/deploy/certificate", headers=headers).status_code == 401
        with db() as s:
            rows = s.scalars(select(AuditLog).where(AuditLog.target_id == token["id"])).all()
            assert [r.action for r in rows if not r.success] == ["deploy_token.download"]


# --- users -------------------------------------------------------------------------


def test_administrators_cannot_all_demote_each_other(client, db):
    """At the same time: one of them must be left."""
    with db() as s:
        auth.create_user(s, "second", PASSWORD, Role.ADMIN)
        s.commit()
        ids = {u.username: u.id for u in s.scalars(select(User))}
    other = TestClient(app)
    r = other.post("/api/auth/login", json={"username": "second", "password": PASSWORD})
    assert r.status_code == 200
    calls = [(client, ids["second"]), (other, ids["admin"])]

    def demote() -> int:
        caller, target = calls.pop()
        body = {"current_password": PASSWORD, "role": "viewer"}
        return caller.post(f"/api/users/{target}/role", json=body).status_code

    assert Counter(at_once(demote, times=2)) == {200: 1, 403: 1}
    with db() as s:
        assert len(s.scalars(select(User).where(User.role == Role.ADMIN)).all()) == 1


def test_existing_users_become_administrators_and_restricted_ones_lose_access(
    empty_url, monkeypatch
):
    monkeypatch.setenv("CERTSILO_DATABASE_URL", empty_url)
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    command.upgrade(cfg, "f6a8b0c2d4e5")
    engine = create_engine(empty_url)
    insert = (
        "INSERT INTO users (id, username, password_hash, is_active{}) VALUES (:id, :n, 'x', true{})"
    )
    try:
        with engine.begin() as conn:
            conn.execute(text(insert.format("", "")), {"id": uuid.uuid4(), "n": "old"})
        command.upgrade(cfg, "a7b9c1d3e5f6")
        with engine.begin() as conn:
            assert conn.scalar(text("SELECT role FROM users")) == "admin"
            values = {"id": uuid.uuid4(), "n": "new"}
            conn.execute(text(insert.format(", role", ", 'viewer'")), values)
        command.downgrade(cfg, "f6a8b0c2d4e5")
        with engine.connect() as conn:
            rows = conn.execute(text("SELECT username, is_active FROM users")).all()
            assert dict(map(tuple, rows)) == {"old": True, "new": False}
    finally:
        engine.dispose()


def test_existing_channels_get_expiry_reminders(empty_url, monkeypatch):
    monkeypatch.setenv("CERTSILO_DATABASE_URL", empty_url)
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    command.upgrade(cfg, "a7b9c1d3e5f6")
    engine = create_engine(empty_url)
    insert = text(
        "INSERT INTO notification_channels (id, name, service, url_ciphertext, events, enabled)"
        " VALUES (:id, :name, 'JSON', 'x', :events, true)"
    )

    def _channels():
        with engine.connect() as conn:
            rows = conn.execute(text("SELECT name, events, enabled FROM notification_channels"))
            return {name: (events, enabled) for name, events, enabled in rows}

    try:
        with engine.begin() as conn:
            events = '["certificate.failed"]'
            conn.execute(insert, {"id": uuid.uuid4(), "name": "old", "events": events})
        command.upgrade(cfg, "b8d0e2f4a6c7")
        assert _channels() == {"old": (["certificate.failed", "secret_manager.expiring"], True)}
        before = _channels()
        command.upgrade(cfg, "e1a3c5d7f9b0")
        assert _channels()["old"][0] == [
            *before["old"][0],
            "deploy.stale",
            "deploy.token_changed",
            "deploy.token_expiring",
        ]
        command.upgrade(cfg, "f2b4d6e8a0c1")
        assert _channels()["old"][0][-1] == "deploy.target_changed"
        command.downgrade(cfg, "b8d0e2f4a6c7")
        assert _channels() == before
        with engine.begin() as conn:
            events = '["secret_manager.expiring"]'
            conn.execute(insert, {"id": uuid.uuid4(), "name": "new", "events": events})
        command.downgrade(cfg, "a7b9c1d3e5f6")
        assert _channels() == {"old": (["certificate.failed"], True), "new": ([], False)}
    finally:
        engine.dispose()
