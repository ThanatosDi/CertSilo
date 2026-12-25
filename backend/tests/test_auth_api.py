import json
from collections.abc import Iterator
from datetime import timedelta

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, update
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from certsilo import auth
from certsilo.config import Settings, get_settings
from certsilo.crypto import Cipher, KdfParams, get_cipher
from certsilo.db import get_session
from certsilo.main import app
from certsilo.models import AuditLog, Base, User, UserSession

PASSWORD = "correct horse battery"
SETTINGS = Settings(encryption_key="x" * 16, cookie_secure=False, login_max_failures=3)


@pytest.fixture(autouse=True)
def fast_hasher(monkeypatch):
    monkeypatch.setattr(auth, "_hasher", PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))
    auth._dummy_hash.cache_clear()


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
        u = auth.create_user(s, "Admin", PASSWORD)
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


def test_change_password_enforces_min_length(client, user):
    login(client)
    r = client.post(
        "/api/auth/password", json={"current_password": PASSWORD, "new_password": "short"}
    )
    assert r.status_code == 422


# --- audit log -----------------------------------------------------------------------


def test_mutations_are_audited_without_secrets(client, user, db):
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
