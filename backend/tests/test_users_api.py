# ruff: noqa: F811  (fixtures are imported)
import re

import pytest
from sqlalchemy import select

# The fixtures are shared with the tests of the login.
from test_auth_api import (  # noqa: F401
    PASSWORD,
    TestClient,
    client,
    clock,
    code_at,
    db,
    enable_2fa,
    fast_hasher,
    login,
    user,
)

from certsilo import auth, two_factor
from certsilo.main import app
from certsilo.models import AuditLog, Passkey, Role, User, UserSession

NEW_PASSWORD = "a different password"
CONFIRM = {"current_password": PASSWORD}


@pytest.fixture
def bob(db, user) -> User:
    with db() as s:
        bob = auth.create_user(s, "bob", PASSWORD, Role.VIEWER)
        s.commit()
        return bob


def as_role(db, role: Role) -> TestClient:
    with db() as s:
        auth.create_user(s, role, PASSWORD, role)
        s.commit()
    client = TestClient(app)
    assert login(client, role).json()["role"] == role
    return client


def get_user(db, name: str) -> User:
    with db() as s:
        return auth.get_user_by_username(s, name)


# --- what each role may do -------------------------------------------------------

READABLE = {"certificates", "acme-accounts", "dns-providers", "settings", "system"}
OPERATOR_WRITES = {"certificates", "acme-accounts"}


def protected_routes() -> list[tuple[str, str]]:
    """Every method and path of the API, except those of the own login."""
    return [
        (method.upper(), re.sub(r"\{\w+\}", "00000000-0000-0000-0000-000000000000", path))
        for path, methods in app.openapi()["paths"].items()
        for method in methods
        # The last one needs a deploy token instead of a user.
        if path not in ("/api/health", "/api/deploy/certificate")
        and not path.startswith("/api/auth/")
    ]


def test_roles(client, db):
    """All routes, so that a new one without a rule is noticed."""
    clients = {role: as_role(db, role) for role in (Role.OPERATOR, Role.VIEWER)}
    routes = protected_routes()
    assert len(routes) > 30
    for method, path in routes:
        resource = path.split("/")[2]
        for role, caller in clients.items():
            allowed = (
                resource in READABLE
                if method == "GET"
                else role == Role.OPERATOR and resource in OPERATOR_WRITES
            )
            # Without a body: an allowed request fails too, but not with 403.
            status = caller.request(method, path).status_code
            assert (status != 403) == allowed, (role, method, path, status)
        assert TestClient(app).request(method, path).status_code == 401, (method, path)


def test_role_change_applies_to_open_sessions(client, user, bob):
    bobs = TestClient(app)
    login(bobs, "bob")
    assert bobs.get("/api/audit-logs").status_code == 403
    login(client)
    r = client.post(f"/api/users/{bob.id}/role", json={**CONFIRM, "role": "admin"})
    assert r.status_code == 200 and r.json()["role"] == "admin"
    assert bobs.get("/api/audit-logs").status_code == 200


# --- managing users --------------------------------------------------------------


def test_create_user(client, user, db):
    login(client)
    body = {**CONFIRM, "username": "Carol", "new_password": NEW_PASSWORD, "role": "operator"}
    r = client.post("/api/users", json=body)
    assert r.status_code == 201
    assert r.json()["username"] == "carol" and r.json()["role"] == "operator"
    assert login(TestClient(app), "carol", NEW_PASSWORD).status_code == 200

    assert client.post("/api/users", json=body).status_code == 409
    for change in ({"role": "root"}, {"username": "a b"}, {"new_password": "short"}):
        assert client.post("/api/users", json=body | change).status_code == 422

    names = [(u["username"], u["role"]) for u in client.get("/api/users").json()]
    assert names == [("admin", "admin"), ("carol", "operator")]
    with db() as s:
        [row] = s.scalars(select(AuditLog).where(AuditLog.action == auth.USER_CREATE))
        assert row.actor == "admin"
        assert row.detail == {"username": "carol", "role": "operator"}


def test_disable_and_enable(client, user, bob):
    bobs = TestClient(app)
    login(bobs, "bob")
    login(client)
    path = f"/api/users/{bob.id}/active"
    assert client.post(path, json={**CONFIRM, "active": False}).json()["is_active"] is False
    assert bobs.get("/api/auth/me").status_code == 401
    assert login(bobs, "bob").status_code == 401
    assert client.post(path, json={**CONFIRM, "active": True}).status_code == 200
    assert login(bobs, "bob").status_code == 200


def test_reset_sign_in(client, user, bob, db):
    with db() as s:
        target = s.get(User, bob.id)
        target.totp_secret_ciphertext = "x"
        target.totp_enabled_at = auth.now()
        s.add(Passkey(user_id=bob.id, name="k", credential_id=b"c", public_key=b"k", sign_count=0))
        s.commit()
    login(client)
    listed = next(u for u in client.get("/api/users").json() if u["username"] == "bob")
    assert listed["two_factor_enabled"] is True and listed["passkey_count"] == 1

    for path, extra in (
        ("password", {"new_password": NEW_PASSWORD}),
        ("disable-two-factor", {}),
        ("delete-passkeys", {}),
    ):
        with db() as s:
            auth.create_session(s, s.get(User, bob.id), auth.Settings(encryption_key="x" * 16))
            s.commit()
        r = client.post(f"/api/users/{bob.id}/{path}", json=CONFIRM | extra)
        assert r.status_code == 204
        with db() as s:
            assert not s.scalar(select(UserSession).where(UserSession.user_id == bob.id)), path

    changed = get_user(db, "bob")
    assert auth.verify_password(changed, NEW_PASSWORD) and not changed.two_factor_enabled
    with db() as s:
        assert two_factor.recovery_codes_left(s, changed) == 0
        assert s.scalar(select(Passkey.id)) is None


CHANGES = [
    ("role", {"role": "admin"}),
    ("active", {"active": False}),
    ("password", {"new_password": NEW_PASSWORD}),
    ("disable-two-factor", {}),
    ("delete-passkeys", {}),
]


@pytest.mark.parametrize(("path", "extra"), CHANGES)
def test_own_account_is_refused(client, user, db, path, extra):
    login(client)
    r = client.post(f"/api/users/{user.id}/{path}", json=CONFIRM | extra)
    assert r.status_code == 409
    assert auth.verify_password(get_user(db, "admin"), PASSWORD)


@pytest.mark.parametrize(("path", "extra"), CHANGES)
def test_changes_need_the_own_password(client, user, bob, db, path, extra):
    login(client)
    url = f"/api/users/{bob.id}/{path}"
    assert client.post(url, json=extra).status_code == 422
    wrong = {"current_password": "wrong password!!"} | extra
    assert [client.post(url, json=wrong).status_code for _ in range(4)] == [400] * 3 + [429]
    assert client.post(url, json=CONFIRM | extra).status_code == 429
    unchanged = get_user(db, "bob")
    assert unchanged.role == Role.VIEWER and unchanged.is_active
    assert auth.verify_password(unchanged, PASSWORD)


def test_changes_need_the_two_factor_code(client, user, bob, db, clock):
    secret, _ = enable_2fa(client, clock)
    url = f"/api/users/{bob.id}/role"
    body = {**CONFIRM, "role": "operator"}
    r = client.post(url, json=body)
    assert r.status_code == 400 and r.json()["detail"] == "two-factor code required"
    assert get_user(db, "bob").role == Role.VIEWER
    body["code"] = code_at(secret, clock.now)
    assert client.post(url, json=body).status_code == 200
    assert client.post(url, json=body).status_code == 400  # used up


def test_unknown_user(client, user):
    login(client)
    url = "/api/users/00000000-0000-0000-0000-000000000000/role"
    assert client.post(url, json={**CONFIRM, "role": "viewer"}).status_code == 404


def test_duplicate_name_uses_up_the_code(client, user, bob, clock):
    secret, _ = enable_2fa(client, clock)
    body = {**CONFIRM, "username": "bob", "new_password": NEW_PASSWORD, "role": "viewer"}
    body["code"] = code_at(secret, clock.now)
    assert client.post("/api/users", json=body).status_code == 409
    assert client.post("/api/users", json=body | {"username": "carol"}).status_code == 400


def test_name_taken_by_a_simultaneous_request(client, user, bob, clock, monkeypatch):
    """Only noticed by the database; the code is used up all the same."""
    secret, _ = enable_2fa(client, clock)
    monkeypatch.setattr(auth, "get_user_by_username", lambda *_: None)
    body = {**CONFIRM, "username": "bob", "new_password": NEW_PASSWORD, "role": "viewer"}
    body["code"] = code_at(secret, clock.now)
    assert client.post("/api/users", json=body).status_code == 409
    assert client.post("/api/users", json=body | {"username": "carol"}).status_code == 400
