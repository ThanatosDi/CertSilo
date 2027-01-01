import json
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import BoundedSemaphore, Lock
from types import SimpleNamespace

import pyotp
import pytest
from argon2 import PasswordHasher
from authenticator import Authenticator
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine, select, update
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from certsilo import auth
from certsilo.config import Settings, get_settings
from certsilo.crypto import Cipher, KdfParams, get_cipher
from certsilo.db import get_session
from certsilo.general_settings import GeneralSettings, store_general_settings
from certsilo.lego.providers import EnvVar, LegoProvider
from certsilo.main import app
from certsilo.models import AuditLog, Base, Role, UsedPasskeyChallenge, User, UserSession

PASSWORD = "correct horse battery"
SETTINGS = Settings(encryption_key="x" * 16, cookie_secure=False, login_max_failures=3)


@pytest.fixture(autouse=True)
def fast_hasher(monkeypatch):
    monkeypatch.setattr(auth, "_hasher", PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))
    auth.dummy_hash.cache_clear()


@pytest.fixture
def db() -> Iterator[sessionmaker[Session]]:
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    yield factory
    engine.dispose()


@pytest.fixture
def client(db, monkeypatch) -> Iterator[TestClient]:
    def _session():
        with db() as s:
            yield s

    cipher = Cipher.from_passphrase(
        "x" * 16, KdfParams(salt=b"s" * 16, time_cost=1, memory_cost=8, parallelism=1)
    )
    app.dependency_overrides[get_session] = _session
    app.dependency_overrides[get_settings] = lambda: SETTINGS
    app.dependency_overrides[get_cipher] = lambda: cipher

    class _Task:
        id = "task-1"

    monkeypatch.setattr(
        "certsilo.api.certificates.obtain_certificate.delay", lambda *a, **k: _Task()
    )
    # No `with`: skip lifespan (it would migrate / connect to PostgreSQL).
    yield TestClient(app)
    app.dependency_overrides.clear()


@pytest.fixture
def user(db) -> User:
    with db() as s:
        u = auth.create_user(s, "Admin", PASSWORD, Role.ADMIN)
        s.commit()
        return u


def login(client: TestClient, username="admin", password=PASSWORD):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def audit_rows(db, action: str | None = None) -> list[AuditLog]:
    with db() as s:
        stmt = select(AuditLog).order_by(AuditLog.created_at)
        if action:
            stmt = stmt.where(AuditLog.action == action)
        return list(s.scalars(stmt))


# --- access control --------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/api/certificates",
        "/api/acme-accounts",
        "/api/dns-providers",
        "/api/secret-managers",
        "/api/secret-managers/types",
        "/api/audit-logs",
        "/api/notification-channels",
        "/api/auth/me",
    ],
)
def test_protected_routes_require_login(client, path):
    r = client.get(path)
    assert r.status_code == 401


def test_mutations_require_login(client):
    assert client.post("/api/acme-accounts", json={"email": "a@example.com"}).status_code == 401
    missing = "/api/secret-managers/00000000-0000-0000-0000-000000000000"
    assert client.delete(missing).status_code == 401


def test_health_is_public(client):
    assert client.get("/api/health").status_code == 200


# --- login / logout --------------------------------------------------------------


def test_login_sets_strict_httponly_cookie(client, user, db):
    r = login(client, username="  ADMIN ")  # case / whitespace insensitive
    assert r.status_code == 200
    assert r.json()["username"] == "admin"
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "max-age" not in cookie
    assert client.get("/api/auth/me").json()["username"] == "admin"
    assert client.get("/api/certificates").status_code == 200

    # Only the hash of the token is stored.
    token = client.cookies[auth.SESSION_COOKIE]
    with db() as s:
        stored = s.scalar(select(UserSession.token_hash))
    assert stored != token and len(stored) == 64

    [row] = audit_rows(db, auth.LOGIN_ACTION)
    assert row.success and row.actor == "admin" and row.actor_id == user.id


def test_cookie_secure_flag_follows_setting(client, user, monkeypatch):
    monkeypatch.setattr(SETTINGS, "cookie_secure", True)
    assert "secure" in login(client).headers["set-cookie"].lower()


def test_wrong_password_and_unknown_user_look_the_same(client, user, db):
    a = login(client, password="wrong password!!")
    b = login(client, username="nobody")
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()
    rows = audit_rows(db, auth.LOGIN_ACTION)
    assert [(r.actor, r.success, r.actor_id) for r in rows] == [
        ("admin", False, None),
        ("nobody", False, None),
    ]


def test_disabled_user_cannot_login(client, user, db):
    with db() as s:
        s.execute(update(User).values(is_active=False))
        s.commit()
    assert login(client).status_code == 401


def test_login_throttled_after_max_failures(client, user, db):
    for _ in range(SETTINGS.login_max_failures):
        assert login(client, password="wrong password!!").status_code == 401
    # Correct password is refused while throttled.
    r = login(client)
    assert r.status_code == 429
    assert audit_rows(db, auth.LOGIN_ACTION)[-1].detail == {"reason": "throttled"}


def test_password_is_checked_without_a_database_transaction(client, user, monkeypatch):
    sessions, verify = [], auth.verify_password
    throttled = auth.login_throttled

    def _throttled(session, *args):
        sessions.append(session)
        return throttled(session, *args)

    def _verify(*args):
        assert not sessions[0].in_transaction()
        return verify(*args)

    monkeypatch.setattr(auth, "login_throttled", _throttled)
    monkeypatch.setattr(auth, "verify_password", _verify)
    assert login(client).status_code == 200
    assert len(sessions) == 2  # the limit is checked before and after


@pytest.mark.parametrize(
    "change", [{"is_active": False}, {"password_hash": "another"}, {"id": uuid.uuid4()}]
)
def test_user_changed_while_the_password_was_checked(client, user, db, monkeypatch, change):
    verify = auth.verify_password

    def _verify(*args):
        result = verify(*args)
        with db() as s:
            s.execute(update(User).values(**change))
            s.commit()
        return result

    monkeypatch.setattr(auth, "verify_password", _verify)
    assert login(client).status_code == 401
    assert [r.success for r in audit_rows(db, auth.LOGIN_ACTION)] == [False]


def test_limit_reached_while_the_password_was_checked(client, user, db, monkeypatch):
    verify = auth.verify_password

    def _verify(*args):
        _fail(db, ip="testclient", count=SETTINGS.login_max_failures)
        return verify(*args)

    monkeypatch.setattr(auth, "verify_password", _verify)
    r = login(client)
    assert r.status_code == 429 and "set-cookie" not in r.headers


def test_busy_password_check_is_refused_and_not_audited(client, user, db, monkeypatch, caplog):
    login(client)
    rows = len(audit_rows(db))
    slots = BoundedSemaphore(1)
    slots.acquire()
    monkeypatch.setattr(auth, "_argon2_slots", slots)
    monkeypatch.setattr(auth, "ARGON2_WAIT_SECONDS", 0.01)
    assert login(client).status_code == 503
    assert login(client, username="nobody").status_code == 503
    body = {"current_password": PASSWORD, "new_password": "a brand new password"}
    assert client.post("/api/auth/password", json=body).status_code == 503
    assert len(audit_rows(db)) == rows
    assert "too many passwords" in caplog.text
    slots.release()
    assert login(client).status_code == 200


def test_few_passwords_are_checked_at_the_same_time(monkeypatch):
    running, most = 0, 0
    count = Lock()

    class Hasher:
        def verify(self, *_):
            nonlocal running, most
            with count:
                running += 1
                most = max(most, running)
            time.sleep(0.02)
            with count:
                running -= 1

    monkeypatch.setattr(auth, "_hasher", Hasher())
    snapshot = auth.LoginSnapshot(uuid.uuid4(), "x")
    with ThreadPoolExecutor(12) as pool:
        assert all(pool.map(lambda _: auth.verify_password(snapshot, "x"), range(12)))
    assert most == 4


def test_password_is_hashed_again_after_new_parameters(client, user, db, monkeypatch):
    monkeypatch.setattr(auth, "_hasher", PasswordHasher(time_cost=2, memory_cost=8, parallelism=1))
    assert login(client).status_code == 200
    with db() as s:
        assert "t=2" in s.get(User, user.id).password_hash
    assert login(client).status_code == 200


def test_login_locks_with_the_same_slot(monkeypatch, db):
    monkeypatch.setattr(auth, "_login_locks", [Lock()])
    with db() as s, auth.login_lock(s, "203.0.113.9", "admin"):
        assert auth._login_locks[0].locked()
    assert not auth._login_locks[0].locked()


def _fail(db, *, actor="admin", ip="203.0.113.9", count=1, detail=None):
    with db() as s:
        s.add_all(
            AuditLog(
                actor=actor, action=auth.LOGIN_ACTION, success=False, ip=ip, detail=detail or {}
            )
            for _ in range(count)
        )
        s.commit()


def test_failures_from_another_ip_do_not_lock_the_account(client, user, db):
    _fail(db, count=SETTINGS.login_max_failures_per_ip)
    assert login(client).status_code == 200


def test_refused_attempts_do_not_extend_the_block(client, user, db):
    _fail(db, ip="testclient", count=50, detail={"reason": auth.THROTTLED})
    assert login(client).status_code == 200


def test_ip_throttled_across_usernames(client, user, db):
    for i in range(SETTINGS.login_max_failures_per_ip):
        _fail(db, actor=f"user{i}", ip="testclient")
    assert login(client).status_code == 429


def _refusals(db, action=auth.LOGIN_ACTION):
    return [r for r in audit_rows(db, action) if r.detail.get("reason") == auth.THROTTLED]


def test_refusals_are_recorded_once_per_window(client, user, db):
    _fail(db, ip="testclient", count=SETTINGS.login_max_failures)
    for _ in range(4):
        assert login(client).status_code == 429
    assert len(_refusals(db)) == 1

    with db() as s:  # the recorded refusal is now older than the window
        old = auth.now() - timedelta(minutes=SETTINGS.login_failure_window_minutes + 1)
        s.execute(update(AuditLog).where(AuditLog.id == _refusals(db)[0].id).values(created_at=old))
        s.commit()
    assert login(client).status_code == 429
    assert len(_refusals(db)) == 2


def test_blocked_ip_cannot_add_rows_with_new_usernames(client, user, db):
    _fail(db, actor="x", ip="testclient", count=SETTINGS.login_max_failures_per_ip)
    for i in range(5):
        assert login(client, username=f"invented{i}").status_code == 429
    assert len(_refusals(db)) == 1


def test_logout_revokes_session(client, user, db):
    login(client)
    token = client.cookies[auth.SESSION_COOKIE]
    assert client.post("/api/auth/logout").status_code == 204
    # Even if the browser kept the cookie, the server-side session is gone.
    client.cookies.set(auth.SESSION_COOKIE, token)
    assert client.get("/api/auth/me").status_code == 401
    assert len(audit_rows(db, "auth.logout")) == 1


def test_expired_session_rejected(client, user, db):
    login(client)
    with db() as s:
        s.execute(update(UserSession).values(expires_at=auth.now() - timedelta(minutes=1)))
        s.commit()
    assert client.get("/api/auth/me").status_code == 401
    with db() as s:
        assert s.scalar(select(UserSession.id)) is None


def test_session_is_extended_on_use(client, user, db):
    login(client)
    soon = auth.now() + timedelta(minutes=30)
    with db() as s:
        s.execute(update(UserSession).values(expires_at=soon))
        s.commit()
    assert client.get("/api/auth/me").status_code == 200
    with db() as s:
        expires = auth.as_utc(s.scalar(select(UserSession.expires_at)))
    assert expires > soon + timedelta(hours=SETTINGS.session_ttl_hours - 1)


def _signed_in_ago(db, age: timedelta) -> None:
    """The session is this old and has just been used."""
    with db() as s:
        current = auth.now()
        s.execute(
            update(UserSession).values(
                created_at=current - age, expires_at=current + timedelta(hours=1)
            )
        )
        s.commit()


def _set_max_days(db, days: int) -> None:
    with db() as s:
        store_general_settings(s, GeneralSettings(session_max_days=days))
        s.commit()


def test_session_ends_at_its_maximum_age_even_if_used(client, user, db):
    login(client)
    _signed_in_ago(db, timedelta(days=7) - timedelta(minutes=1))
    assert client.get("/api/auth/me").status_code == 200
    _signed_in_ago(db, timedelta(days=7))
    assert client.get("/api/auth/me").status_code == 401
    with db() as s:
        assert s.scalar(select(UserSession.id)) is None


def test_session_is_not_extended_past_its_maximum_age(client, user, db):
    login(client)
    _signed_in_ago(db, timedelta(days=7) - timedelta(hours=2))
    assert client.get("/api/auth/me").status_code == 200
    with db() as s:
        row = s.scalar(select(UserSession))
    assert auth.as_utc(row.expires_at) == auth.as_utc(row.created_at) + timedelta(days=7)


def test_changed_maximum_age_applies_to_existing_sessions(client, user, db):
    login(client)
    _signed_in_ago(db, timedelta(days=10))
    _set_max_days(db, 30)
    assert client.get("/api/auth/me").status_code == 200
    _set_max_days(db, 3)
    assert client.get("/api/auth/me").status_code == 401


@pytest.mark.parametrize("days", [[3, 30], [30]])  # shortened and raised again; only raised
def test_raising_the_maximum_age_does_not_bring_sessions_back(client, user, db, days):
    login(client)
    old = client.cookies[auth.SESSION_COOKIE]
    _signed_in_ago(db, timedelta(days=5 if len(days) == 2 else 8))
    client.cookies.clear()
    login(client)
    for value in days:
        body = {"session_max_days": value}
        assert client.put("/api/settings/general", json=body).status_code == 200
    assert client.get("/api/auth/me").status_code == 200  # the new session
    client.cookies.set(auth.SESSION_COOKIE, old)
    assert client.get("/api/auth/me").status_code == 401


def test_shortening_the_maximum_age_ends_the_own_session(client, user, db):
    login(client)
    _signed_in_ago(db, timedelta(days=5))
    body = {"session_max_days": 3}
    assert client.put("/api/settings/general", json=body).json()["session_max_days"] == 3
    assert client.get("/api/auth/me").status_code == 401
    assert len(audit_rows(db, "settings.update")) == 1


def test_maximum_age_shorter_than_the_idle_timeout(user, db):
    _set_max_days(db, 1)
    settings = SETTINGS.model_copy(update={"session_ttl_hours": 48})
    with db() as s:
        auth.create_session(s, s.get(User, user.id), settings)
        s.commit()
        row = s.scalar(select(UserSession))
    assert auth.as_utc(row.expires_at) == auth.as_utc(row.created_at) + timedelta(days=1)


def test_disabling_user_ends_existing_sessions(client, user, db):
    login(client)
    with db() as s:
        s.execute(update(User).values(is_active=False))
        s.commit()
    assert client.get("/api/auth/me").status_code == 401


# --- password change ---------------------------------------------------------------


def test_change_password(client, user, db):
    other = TestClient(app)
    login(other)
    login(client)

    r = client.post(
        "/api/auth/password",
        json={"current_password": "wrong password!!", "new_password": "a brand new password"},
    )
    assert r.status_code == 400

    r = client.post(
        "/api/auth/password",
        json={"current_password": PASSWORD, "new_password": "a brand new password"},
    )
    assert r.status_code == 204
    assert client.get("/api/auth/me").status_code == 200  # this session survives
    assert other.get("/api/auth/me").status_code == 401  # others are signed out
    assert login(TestClient(app), password="a brand new password").status_code == 200
    assert [r.success for r in audit_rows(db, "auth.password_change")] == [False, True]


def test_change_password_throttled_after_wrong_passwords(client, user, db):
    login(client)

    def change(current):
        body = {"current_password": current, "new_password": "a brand new password"}
        return client.post("/api/auth/password", json=body).status_code

    for _ in range(SETTINGS.login_max_failures):
        assert change("wrong password!!") == 400
    # The correct password is refused too, and only the first refusal is recorded.
    assert [change(PASSWORD) for _ in range(3)] == [429] * 3
    assert len(_refusals(db, auth.PASSWORD_ACTION)) == 1
    # Neither the session nor login is affected.
    assert client.get("/api/auth/me").status_code == 200
    assert login(TestClient(app)).status_code == 200


def test_change_password_needs_the_two_factor_code(client, user, db, clock):
    secret, _ = enable_2fa(client, clock)
    assert client.get("/api/auth/me").json()["two_factor_enabled"] is True
    body = {"current_password": PASSWORD, "new_password": "a brand new password"}
    r = client.post("/api/auth/password", json=body)
    assert (r.status_code, r.json()["detail"]) == (400, "two-factor code required")
    r = client.post("/api/auth/password", json={**body, "code": "nope"})
    assert r.status_code == 400
    code = code_at(secret, clock.now)
    assert client.post("/api/auth/password", json={**body, "code": code}).status_code == 204
    assert client.get("/api/auth/me").status_code == 200
    # Counted together with the other changes that ask for both.
    for path in ("password", "two-factor/disable"):
        wrong = {**body, "current_password": "wrong password!!", "code": "1"}
        assert client.post(f"/api/auth/{path}", json=wrong).status_code == 400
    assert client.post("/api/auth/two-factor/disable", json=wrong).status_code == 429


def test_change_password_enforces_min_length(client, user):
    login(client)
    r = client.post(
        "/api/auth/password", json={"current_password": PASSWORD, "new_password": "short"}
    )
    assert r.status_code == 422


# --- audit log -----------------------------------------------------------------------


def test_mutations_are_audited_without_secrets(client, user, db, monkeypatch):
    cloudflare = LegoProvider("cloudflare", "Cloudflare", (EnvVar("CF_DNS_API_TOKEN", ""),))
    monkeypatch.setattr("certsilo.lego.providers.list_providers", lambda _bin: (cloudflare,))
    login(client)
    r = client.post(
        "/api/acme-accounts",
        json={"email": "ops@example.com", "eab_kid": "kid", "eab_hmac": "EAB-HMAC-SECRET"},
    )
    assert r.status_code == 201
    r = client.post(
        "/api/dns-providers",
        json={
            "name": "cf",
            "lego_provider": "cloudflare",
            "fields": {"CF_DNS_API_TOKEN": "DNS-TOKEN-SECRET"},
        },
    )
    assert r.status_code == 201

    [acme] = audit_rows(db, "acme_account.create")
    assert acme.actor == "admin" and acme.actor_id == user.id
    assert acme.detail == {"email": "ops@example.com", "server": "letsencrypt", "eab": True}
    [dns] = audit_rows(db, "dns_provider.create")
    assert dns.target_id == r.json()["id"]
    assert dns.detail["fields"] == ["CF_DNS_API_TOKEN"]

    dumped = json.dumps([row.detail for row in audit_rows(db)])
    assert "EAB-HMAC-SECRET" not in dumped and "DNS-TOKEN-SECRET" not in dumped


def test_list_audit_logs_filters_and_pages(client, user, db):
    login(client, password="wrong password!!")
    login(client)
    client.post("/api/acme-accounts", json={"email": "ops@example.com"})

    page = client.get("/api/audit-logs").json()
    assert page["total"] == 3
    assert page["items"][0]["action"] == "acme_account.create"  # newest first

    auth_only = client.get("/api/audit-logs", params={"action": "auth."}).json()
    assert {i["action"] for i in auth_only["items"]} == {"auth.login"}
    failed = client.get("/api/audit-logs", params={"success": False}).json()
    assert failed["total"] == 1

    first = client.get("/api/audit-logs", params={"limit": 1, "offset": 1}).json()
    assert first["total"] == 3 and len(first["items"]) == 1


# --- two-factor authentication ----------------------------------------------------------


@pytest.fixture
def clock(monkeypatch):
    """The time used for codes; ``clock.now += 30`` makes the next code valid."""
    fake = SimpleNamespace(now=1_800_000_000)
    monkeypatch.setattr("pyotp.totp.time", SimpleNamespace(time=lambda: fake.now))
    return fake


def code_at(secret: str, when: int) -> str:
    return pyotp.TOTP(secret).at(when)


def enable_2fa(client, clock) -> tuple[str, list[str]]:
    """Returns the secret and the recovery codes. Codes of the current time are used up."""
    login(client)
    r = client.post("/api/auth/two-factor/setup", json={"current_password": PASSWORD})
    secret = r.json()["secret"]
    r = client.post("/api/auth/two-factor/enable", json={"code": code_at(secret, clock.now)})
    assert r.status_code == 200
    clock.now += 30
    return secret, r.json()["recovery_codes"]


def login_2fa(code: str | None, password=PASSWORD):
    body = {"username": "admin", "password": password, "code": code}
    return TestClient(app).post("/api/auth/login", json=body)


def test_two_factor_setup(client, user, db, clock):
    other = TestClient(app)
    login(other)
    login(client)
    url = "/api/auth/two-factor"
    assert client.get(url).json() == {
        "enabled": False,
        "enabled_at": None,
        "recovery_codes_left": 0,
    }
    assert client.post(f"{url}/enable", json={"code": "123456"}).status_code == 409  # no setup
    assert client.post(f"{url}/setup", json={"current_password": "wrong"}).status_code == 400

    setup = client.post(f"{url}/setup", json={"current_password": PASSWORD}).json()
    secret = setup["secret"]
    assert setup["uri"].startswith("otpauth://totp/CertSilo:admin?")
    assert f"secret={secret}" in setup["uri"]
    with db() as s:
        assert secret not in s.scalar(select(User.totp_secret_ciphertext))
    # Not in effect yet.
    assert login(TestClient(app)).status_code == 200
    wrong = code_at(secret, clock.now + 3000)
    assert client.post(f"{url}/enable", json={"code": wrong}).status_code == 400

    codes = client.post(f"{url}/enable", json={"code": code_at(secret, clock.now)}).json()
    assert len(set(codes["recovery_codes"])) == 10
    status = client.get(url).json()  # this session survives
    assert status["enabled"] and status["recovery_codes_left"] == 10
    assert other.get("/api/auth/me").status_code == 401  # the others do not
    assert client.post(f"{url}/setup", json={"current_password": PASSWORD}).status_code == 409

    dumped = json.dumps([row.detail for row in audit_rows(db)])
    assert secret not in dumped and codes["recovery_codes"][0] not in dumped


def test_restarting_the_setup_replaces_the_secret(client, user, clock):
    login(client)
    body = {"current_password": PASSWORD}
    old, new = (
        client.post("/api/auth/two-factor/setup", json=body).json()["secret"] for _ in range(2)
    )
    url = "/api/auth/two-factor/enable"
    assert client.post(url, json={"code": code_at(old, clock.now)}).status_code == 400
    assert client.post(url, json={"code": code_at(new, clock.now)}).status_code == 200


@pytest.mark.parametrize("path", ["disable", "recovery-codes"])
def test_two_factor_changes_accept_a_recovery_code(client, user, clock, path):
    _, codes = enable_2fa(client, clock)
    body = {"current_password": PASSWORD, "code": codes[0]}
    assert client.post(f"/api/auth/two-factor/{path}", json=body).is_success


def test_login_locks_the_user_before_counting_wrong_codes(client, user, clock, monkeypatch):
    """SQLite ignores FOR UPDATE, so only the order is checked here."""
    enable_2fa(client, clock)
    steps = []
    refresh, throttled = Session.refresh, auth.login_code_throttled

    def _refresh(self, instance, *args, **kwargs):
        steps.append(("lock", kwargs.get("with_for_update")))
        return refresh(self, instance, *args, **kwargs)

    def _throttled(*args):
        steps.append("count")
        return throttled(*args)

    monkeypatch.setattr(Session, "refresh", _refresh)
    monkeypatch.setattr(auth, "login_code_throttled", _throttled)
    assert login_2fa("123").status_code == 401
    assert steps == [("lock", True), "count"]


def test_login_with_code(client, user, db, clock, monkeypatch):
    monkeypatch.setattr(SETTINGS, "login_max_failures", 10)
    secret, _ = enable_2fa(client, clock)
    r = login_2fa(None)
    assert (r.status_code, r.json()["detail"]) == (401, "two-factor code required")
    assert "set-cookie" not in r.headers
    # The wrong password looks the same with and without two-factor authentication.
    assert login_2fa(None, password="wrong password!!").json()["detail"] == (
        "invalid username or password"
    )
    r = login_2fa(code_at(secret, clock.now + 3000))
    assert (r.status_code, r.json()["detail"]) == (401, "invalid two-factor code")
    assert "set-cookie" not in r.headers

    code = code_at(secret, clock.now)
    assert login_2fa(f"{code[:3]} {code[3:]}").status_code == 200
    assert login_2fa(code).status_code == 401  # each code works once
    clock.now += 30
    assert login_2fa(code_at(secret, clock.now - 30)).status_code == 401  # the same one
    assert login_2fa(code_at(secret, clock.now + 30)).status_code == 200  # clock drift
    assert login_2fa(code_at(secret, clock.now)).status_code == 401  # older than the last one
    clock.now += 60
    full_width = code_at(secret, clock.now).translate({48 + i: 0xFF10 + i for i in range(10)})
    assert login_2fa(full_width).status_code == 200


def test_missing_code_is_not_a_failed_login(client, user, db, clock):
    secret, _ = enable_2fa(client, clock)
    for _ in range(SETTINGS.login_max_failures + 1):
        assert login_2fa(None).status_code == 401
    assert login_2fa(code_at(secret, clock.now)).status_code == 200


def test_password_without_code_is_audited_once(client, user, db, clock):
    enable_2fa(client, clock)
    for _ in range(3):
        assert login_2fa(None).status_code == 401
    [row] = audit_rows(db, auth.LOGIN_PASSWORD_OK_ACTION)
    assert (row.success, row.actor, row.target_id) == (True, "admin", str(user.id))
    with db() as s:
        old = auth.now() - timedelta(minutes=6)
        s.execute(update(AuditLog).where(AuditLog.id == row.id).values(created_at=old))
        s.commit()
    assert login_2fa(None).status_code == 401
    assert login_2fa(None, password="wrong password!!").status_code == 401
    assert len(audit_rows(db, auth.LOGIN_PASSWORD_OK_ACTION)) == 2


def test_login_with_recovery_code(client, user, db, clock):
    _, codes = enable_2fa(client, clock)
    assert login_2fa(codes[0].lower().replace("-", " ")).status_code == 200
    assert login_2fa(codes[0]).status_code == 401
    assert client.get("/api/auth/two-factor").json()["recovery_codes_left"] == 9
    details = [r.detail for r in audit_rows(db, auth.LOGIN_ACTION)]
    assert {"two_factor": "recovery_code"} in details


def test_wrong_codes_are_limited_across_ips(client, user, db, clock):
    secret, _ = enable_2fa(client, clock)
    count = SETTINGS.login_max_failures
    _fail(db, count=count, detail={"reason": auth.WRONG_CODE})  # from another IP
    assert login_2fa(code_at(secret, clock.now)).status_code == 429
    assert login_2fa(code_at(secret, clock.now)).status_code == 429
    assert len(_refusals(db)) == 1
    # Wrong passwords from other IPs still do not count (tested above for the login itself).


def test_login_does_not_reset_the_wrong_code_count(client, user, db, clock):
    """Otherwise each login of the user would give someone with the password more guesses."""
    secret, _ = enable_2fa(client, clock)
    _fail(db, count=SETTINGS.login_max_failures - 1, detail={"reason": auth.WRONG_CODE})
    assert login_2fa(code_at(secret, clock.now)).status_code == 200
    clock.now += 30
    assert login_2fa("nope").status_code == 401
    assert login_2fa(code_at(secret, clock.now)).status_code == 429


@pytest.mark.parametrize("path", ["disable", "recovery-codes"])
def test_two_factor_changes_need_both_factors(client, user, db, clock, path):
    secret, old = enable_2fa(client, clock)
    url = f"/api/auth/two-factor/{path}"
    code = code_at(secret, clock.now)
    body = {"current_password": "wrong password!!", "code": code}
    assert client.post(url, json=body).status_code == 400
    body = {"current_password": PASSWORD, "code": "000000x"}
    assert client.post(url, json=body).status_code == 400
    r = client.post(url, json={"current_password": PASSWORD, "code": code})
    clock.now += 30
    status = client.get("/api/auth/two-factor").json()
    if path == "disable":
        assert r.status_code == 204
        assert (status["enabled"], status["recovery_codes_left"]) == (False, 0)
        assert login_2fa(None).status_code == 200
        with db() as s:
            assert s.scalar(select(User.totp_secret_ciphertext)) is None
        assert client.post(url, json=body).status_code == 409
    else:
        assert status["recovery_codes_left"] == 10
        assert login_2fa(old[0]).status_code == 401
        assert login_2fa(r.json()["recovery_codes"][0]).status_code == 200


def test_two_factor_changes_are_throttled(client, user, db, clock):
    secret, _ = enable_2fa(client, clock)
    wrong = {"current_password": PASSWORD, "code": "nope"}
    for path in ("disable", "recovery-codes", "disable"):  # limited together
        assert client.post(f"/api/auth/two-factor/{path}", json=wrong).status_code == 400
    right = {"current_password": PASSWORD, "code": code_at(secret, clock.now)}
    assert client.post("/api/auth/two-factor/disable", json=right).status_code == 429
    assert client.get("/api/auth/me").status_code == 200


def test_two_factor_needs_login(client):
    assert client.get("/api/auth/two-factor").status_code == 401
    for path in ("setup", "enable", "disable", "recovery-codes"):
        body = {"current_password": PASSWORD, "code": "123456"}
        assert client.post(f"/api/auth/two-factor/{path}", json=body).status_code == 401


# --- passkeys -----------------------------------------------------------------------------

ORIGIN = "https://certsilo.example.com"
PASSKEYS = "/api/auth/passkeys"


@pytest.fixture
def public_url(monkeypatch):
    monkeypatch.setattr(SETTINGS, "public_url", ORIGIN)


def add_passkey(client, device: Authenticator | None = None, code=None) -> Authenticator:
    """``client`` must be logged in."""
    device = device or Authenticator(ORIGIN)
    r = client.post(f"{PASSKEYS}/options", json={"current_password": PASSWORD, "code": code})
    assert r.status_code == 200, r.text
    body = {"name": " Laptop ", "credential": device.create(r.json())}
    r = client.post(PASSKEYS, json=body)
    assert r.status_code == 201, r.text
    return device


def login_passkey(device: Authenticator, browser: TestClient | None = None):
    browser = browser or TestClient(app)
    options = browser.post(f"{PASSKEYS}/login/options").json()
    return browser.post(f"{PASSKEYS}/login", json={"credential": device.get(options)})


def reasons(db) -> list[str | None]:
    return [r.detail.get("reason") for r in audit_rows(db) if not r.success]


def test_passkey_login(client, user, db, public_url):
    login(client)
    device = add_passkey(client)
    (listed,) = client.get(PASSKEYS).json()
    assert (listed["name"], listed["last_used_at"]) == ("Laptop", None)

    browser = TestClient(app)
    r = login_passkey(device, browser)
    assert (r.status_code, r.json()["username"]) == (200, "admin")
    (deleted,) = [c for c in r.headers.get_list("set-cookie") if "passkey" in c.split("=")[0]]
    assert "max-age=0" in deleted.lower()
    for attribute in ("httponly", "samesite=strict", "path=/api/auth/passkeys"):
        assert attribute in deleted.lower()
    assert browser.get("/api/auth/me").status_code == 200
    assert client.get(PASSKEYS).json()[0]["last_used_at"] is not None
    row = audit_rows(db, auth.LOGIN_ACTION)[-1]
    assert (row.actor, row.detail) == ("admin", {"method": "passkey", "passkey": "Laptop"})


def test_passkey_options_require_a_verified_discoverable_credential(client, user, public_url):
    login(client)
    add_passkey(client)
    options = client.post(f"{PASSKEYS}/options", json={"current_password": PASSWORD}).json()
    selection = options["authenticatorSelection"]
    assert (selection["residentKey"], selection["userVerification"]) == ("required", "required")
    assert options["rp"]["id"] == "certsilo.example.com"
    assert len(options["excludeCredentials"]) == 1
    options = client.post(f"{PASSKEYS}/login/options").json()
    assert options["userVerification"] == "required"
    assert not options.get("allowCredentials")  # nothing about the existing users


def test_passkey_replaces_the_two_factor_code(client, user, clock, public_url):
    secret, _ = enable_2fa(client, clock)
    url = f"{PASSKEYS}/options"
    r = client.post(url, json={"current_password": PASSWORD})
    assert (r.status_code, r.json()["detail"]) == (400, "two-factor code required")
    r = client.post(url, json={"current_password": PASSWORD, "code": "nope"})
    assert r.status_code == 400
    device = add_passkey(client, code=code_at(secret, clock.now))
    assert login_passkey(device).status_code == 200


def test_passkey_response_works_once(client, user, db, public_url):
    login(client)
    device = add_passkey(client)
    browser = TestClient(app)
    r = browser.post(f"{PASSKEYS}/login/options")
    cookies = dict(browser.cookies)
    body = {"credential": device.get(r.json())}
    assert browser.post(f"{PASSKEYS}/login", json=body).status_code == 200
    # Someone who recorded everything, including the cookie.
    replay = TestClient(app, cookies={k: v for k, v in cookies.items() if "passkey" in k})
    assert replay.post(f"{PASSKEYS}/login", json=body).status_code == 401
    assert reasons(db) == ["challenge already used"]


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"origin": "https://certsilo.example.com.evil.test"}, "verification failed"),
        ({"verifies_user": False}, "verification failed"),
        ({"key": ec.generate_private_key(ec.SECP256R1())}, "verification failed"),
        ({"credential_id": b"x" * 32}, "unknown passkey"),
        ({"user_handle": "AAAA"}, "passkey of another user"),
        ({"user_handle": 5}, "malformed response"),
    ],
)
def test_passkey_login_rejects(client, user, db, public_url, change, reason):
    login(client)
    device = add_passkey(client)
    for name, value in change.items():
        setattr(device, name, value)
    r = login_passkey(device)
    assert (r.status_code, r.json()["detail"]) == (401, "the passkey was not accepted")
    assert "set-cookie" not in r.headers
    assert reasons(db) == [reason]


def test_passkey_login_needs_its_own_fresh_challenge(client, user, db, public_url, monkeypatch):
    login(client)
    device = add_passkey(client)
    browser = TestClient(app)
    options = browser.post(f"{PASSKEYS}/login/options").json()
    # Of another browser.
    r = TestClient(app).post(f"{PASSKEYS}/login", json={"credential": device.get(options)})
    assert r.status_code == 401
    # Given out for adding a passkey.
    r = client.post(f"{PASSKEYS}/options", json={"current_password": PASSWORD})
    credential = device.get({**r.json(), "rpId": "certsilo.example.com"})
    assert client.post(f"{PASSKEYS}/login", json={"credential": credential}).status_code == 401
    # Too old.
    later = auth.now() + timedelta(minutes=6)
    monkeypatch.setattr("certsilo.passkeys.now", lambda: later)
    r = browser.post(f"{PASSKEYS}/login", json={"credential": device.get(options)})
    assert r.status_code == 401
    assert reasons(db) == ["no valid challenge", "no valid challenge", "challenge expired"]


def test_rejected_passkeys_are_limited(client, user, db, public_url):
    login(client)
    body = {"name": "x", "credential": {"id": "nope"}}
    codes = [client.post(PASSKEYS, json=body).status_code for _ in range(5)]
    assert codes == [400] * 3 + [429] * 2
    assert (
        client.post(f"{PASSKEYS}/options", json={"current_password": PASSWORD}).status_code == 429
    )


def test_cloned_passkey_is_noticed(client, user, public_url):
    login(client)
    device = add_passkey(client, Authenticator(ORIGIN, counter=True))
    assert login_passkey(device).status_code == 200
    device.counter -= 1  # a copy that has not seen the last login
    assert login_passkey(device).status_code == 401


def test_disabled_user_cannot_use_passkey(client, user, db, public_url):
    login(client)
    device = add_passkey(client)
    with db() as s:
        s.execute(update(User).values(is_active=False))
        s.commit()
    assert login_passkey(device).status_code == 401
    assert reasons(db) == ["user is disabled"]


def test_failed_passkey_logins_are_throttled_per_ip(client, user, db, public_url, monkeypatch):
    monkeypatch.setattr(SETTINGS, "login_max_failures_per_ip", 2)
    login(client)
    device = add_passkey(client)
    stranger = Authenticator(ORIGIN)
    codes = [login_passkey(stranger).status_code for _ in range(4)]
    assert codes == [401, 401, 429, 429]
    assert login_passkey(device).status_code == 429
    assert len(_refusals(db)) == 1


def test_adding_a_passkey_needs_the_password(client, user, db, public_url):
    login(client)
    url = f"{PASSKEYS}/options"
    for _ in range(SETTINGS.login_max_failures):
        r = client.post(url, json={"current_password": "wrong password!!"})
        assert r.status_code == 400
        assert "set-cookie" not in r.headers
    assert client.post(url, json={"current_password": PASSWORD}).status_code == 429


def test_add_passkey_rejects(client, user, db, public_url):
    login(client)
    device = Authenticator(ORIGIN, verifies_user=False)
    options = client.post(f"{PASSKEYS}/options", json={"current_password": PASSWORD}).json()
    body = {"name": "x", "credential": device.create(options)}
    assert client.post(PASSKEYS, json=body).status_code == 400
    # The challenge belongs to the user who confirmed the password.
    with db() as s:
        auth.create_user(s, "bob", PASSWORD, Role.VIEWER)
        s.commit()
    login(client, "bob")
    body["credential"] = Authenticator(ORIGIN).create(options)
    assert client.post(PASSKEYS, json=body).status_code == 400
    assert client.get(PASSKEYS).json() == []
    assert reasons(db) == ["verification failed", "no valid challenge"]


def test_passkey_cannot_be_registered_twice(client, user, public_url):
    login(client)
    device = add_passkey(client)
    options = client.post(f"{PASSKEYS}/options", json={"current_password": PASSWORD}).json()
    body = {"name": "again", "credential": device.create(options)}
    assert client.post(PASSKEYS, json=body).status_code == 400
    assert [p["name"] for p in client.get(PASSKEYS).json()] == ["Laptop"]


def test_delete_passkey(client, user, db, public_url):
    login(client)
    device = add_passkey(client)
    url = f"{PASSKEYS}/{client.get(PASSKEYS).json()[0]['id']}/delete"
    assert client.post(url, json={"current_password": "wrong password!!"}).status_code == 400
    with db() as s:
        auth.create_user(s, "bob", PASSWORD, Role.VIEWER)
        s.commit()
    other = TestClient(app)
    login(other, "bob")
    assert other.post(url, json={"current_password": PASSWORD}).status_code == 404
    assert client.post(url, json={"current_password": PASSWORD}).status_code == 204
    assert client.get(PASSKEYS).json() == []
    assert login_passkey(device).status_code == 401


def test_deleting_a_passkey_signs_out_other_sessions(client, user, public_url):
    login(client)
    device = add_passkey(client)
    thief = TestClient(app)
    assert login_passkey(device, thief).status_code == 200
    url = f"{PASSKEYS}/{client.get(PASSKEYS).json()[0]['id']}/delete"
    assert client.post(url, json={"current_password": PASSWORD}).status_code == 204
    assert thief.get("/api/auth/me").status_code == 401
    assert client.get("/api/auth/me").status_code == 200


def test_passkey_changes_use_up_the_two_factor_code(client, user, clock, public_url):
    secret, _ = enable_2fa(client, clock)
    code = code_at(secret, clock.now)
    add_passkey(client, code=code)
    url = f"{PASSKEYS}/{client.get(PASSKEYS).json()[0]['id']}/delete"

    r = client.post(url, json={"current_password": PASSWORD})
    assert (r.status_code, r.json()["detail"]) == (400, "two-factor code required")
    for used_or_wrong in (code, "nope"):
        r = client.post(url, json={"current_password": PASSWORD, "code": used_or_wrong})
        assert r.status_code == 400
    assert len(client.get(PASSKEYS).json()) == 1

    clock.now += 30
    body = {"current_password": PASSWORD, "code": code_at(secret, clock.now)}
    assert client.post(url, json=body).status_code == 204


def test_passkey_and_two_factor_changes_share_the_limit(client, user, public_url):
    login(client)
    add_passkey(client)
    delete_url = f"{PASSKEYS}/{client.get(PASSKEYS).json()[0]['id']}/delete"
    urls = [delete_url, f"{PASSKEYS}/options", "/api/auth/two-factor/setup"]
    for i in range(SETTINGS.login_max_failures):
        r = client.post(urls[i % 3], json={"current_password": "wrong password!!"})
        assert r.status_code == 400
    for url in urls:
        assert client.post(url, json={"current_password": PASSWORD}).status_code == 429
    assert len(client.get(PASSKEYS).json()) == 1


def test_only_expired_challenges_are_forgotten(client, user, db, public_url, monkeypatch):
    def stored() -> set[str]:
        with db() as s:
            return set(s.scalars(select(UsedPasskeyChallenge.challenge_hash)))

    login(client)
    device = add_passkey(client)
    first = stored()
    assert len(first) == 1
    login_passkey(device)
    second = stored() - first
    assert first < stored()
    assert len(second) == 1
    later = auth.now() + timedelta(minutes=6)
    monkeypatch.setattr("certsilo.passkeys.now", lambda: later)
    login_passkey(device)
    assert len(stored()) == 1
    assert not stored() & (first | second)


def test_passkeys_need_a_public_url(client, user):
    login(client)
    assert client.get(f"{PASSKEYS}/config").json() == {"origin": None}
    assert client.post(f"{PASSKEYS}/login/options").status_code == 409
    r = client.post(f"{PASSKEYS}/options", json={"current_password": PASSWORD})
    assert r.status_code == 409


def test_passkey_settings_need_login(client, public_url):
    assert client.get(f"{PASSKEYS}/config").json() == {"origin": ORIGIN}
    assert client.get(PASSKEYS).status_code == 401
    assert client.post(f"{PASSKEYS}/options", json={}).status_code == 401
    assert client.post(PASSKEYS, json={}).status_code == 401
    assert client.post(f"{PASSKEYS}/{uuid.uuid4()}/delete", json={}).status_code == 401


@pytest.mark.parametrize(
    ("value", "origin"),
    [
        ("", None),
        ("https://CertSilo.example.com/", "https://certsilo.example.com"),
        ("https://certsilo.example.com:443", "https://certsilo.example.com"),
        ("https://certsilo.example.com:8443", "https://certsilo.example.com:8443"),
        ("https://bücher.example", "https://xn--bcher-kva.example"),
        ("http://localhost:8080", "http://localhost:8080"),
    ],
)
def test_public_url(value, origin):
    assert Settings(encryption_key="x" * 16, public_url=value).public_url == origin


@pytest.mark.parametrize(
    "value",
    [
        "certsilo.example.com",
        "http://certsilo.example.com",
        "https://192.0.2.1",
        "https://[2001:db8::1]",
        "https://certsilo.example.com/app",
        "https://user@certsilo.example.com",
        "https://",
        "https://certsilo.example.com:x",
    ],
)
def test_public_url_rejects(value):
    with pytest.raises(ValidationError):
        Settings(encryption_key="x" * 16, public_url=value)
