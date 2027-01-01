import io

import pytest
from argon2 import PasswordHasher
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from certsilo import auth, cli, two_factor
from certsilo.models import AuditLog, Base, Passkey, User, UserSession


@pytest.fixture
def db(monkeypatch):
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(cli, "SessionLocal", factory)
    monkeypatch.setattr(cli, "upgrade_db", lambda _url: None)
    monkeypatch.setattr(auth, "_hasher", PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))
    yield factory
    engine.dispose()


def run(monkeypatch, *argv: str, stdin: str = "") -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    cli.main(list(argv))


def test_create_and_reset_password(db, monkeypatch):
    run(monkeypatch, "user", "create", "Alice", "--password-stdin", stdin="first password!!\n")
    with db() as s:
        user = s.scalar(select(User))
        assert user.username == "alice"
        assert auth.verify_password(user, "first password!!")
        auth.create_session(s, user, cli.get_settings())
        s.commit()

    run(
        monkeypatch, "user", "set-password", "alice", "--password-stdin", stdin="second password!\n"
    )
    with db() as s:
        user = s.scalar(select(User))
        assert auth.verify_password(user, "second password!")
        assert s.scalar(select(UserSession.id)) is None  # signed out everywhere
        actions = s.scalars(select(AuditLog.action).order_by(AuditLog.created_at)).all()
        assert actions == ["user.create", "user.set_password"]
        assert {r.actor for r in s.scalars(select(AuditLog))} == {"cli"}


def test_rejects_short_password(db, monkeypatch):
    with pytest.raises(SystemExit, match="at least"):
        run(monkeypatch, "user", "create", "bob", "--password-stdin", stdin="short\n")


def test_rejects_duplicate_user(db, monkeypatch):
    run(monkeypatch, "user", "create", "bob", "--password-stdin", stdin="long enough pass\n")
    with pytest.raises(SystemExit, match="already exists"):
        run(monkeypatch, "user", "create", "BOB", "--password-stdin", stdin="long enough pass\n")


def test_disable_signs_out(db, monkeypatch):
    run(monkeypatch, "user", "create", "bob", "--password-stdin", stdin="long enough pass\n")
    with db() as s:
        auth.create_session(s, s.scalar(select(User)), cli.get_settings())
        s.commit()
    run(monkeypatch, "user", "disable", "bob")
    with db() as s:
        assert s.scalar(select(User.is_active)) is False
        assert s.scalar(select(UserSession.id)) is None


def test_disable_2fa(db, monkeypatch):
    run(monkeypatch, "user", "create", "bob", "--password-stdin", stdin="long enough pass\n")
    with pytest.raises(SystemExit, match="does not use"):
        run(monkeypatch, "user", "disable-2fa", "bob")
    with db() as s:
        user = s.scalar(select(User))
        user.totp_secret_ciphertext = "x"
        two_factor.enable(s, user)
        auth.create_session(s, user, cli.get_settings())
        s.commit()
    run(monkeypatch, "user", "disable-2fa", "bob")
    with db() as s:
        user = s.scalar(select(User))
        assert not user.two_factor_enabled and user.totp_secret_ciphertext is None
        assert two_factor.recovery_codes_left(s, user) == 0
        assert s.scalar(select(UserSession.id)) is None
        assert s.scalars(select(AuditLog.action)).all()[-1] == "user.disable_2fa"


def test_disable_2fa_deletes_an_unfinished_setup(db, monkeypatch, capsys):
    run(monkeypatch, "user", "create", "bob", "--password-stdin", stdin="long enough pass\n")
    with db() as s:
        user = s.scalar(select(User))
        user.totp_secret_ciphertext = "x"
        auth.create_session(s, user, cli.get_settings())
        s.commit()
    run(monkeypatch, "user", "disable-2fa", "bob")
    assert "its unfinished setup was deleted" in capsys.readouterr().out
    with db() as s:
        assert s.scalar(select(User)).totp_secret_ciphertext is None
        assert s.scalar(select(UserSession.id)) is not None  # signing in did not change
        row = s.scalars(select(AuditLog).order_by(AuditLog.created_at)).all()[-1]
        assert (row.action, row.detail["was_enabled"]) == ("user.disable_2fa", False)
    with pytest.raises(SystemExit, match="does not use"):
        run(monkeypatch, "user", "disable-2fa", "bob")


def test_delete_passkeys(db, monkeypatch, capsys):
    run(monkeypatch, "user", "create", "bob", "--password-stdin", stdin="long enough pass\n")
    with pytest.raises(SystemExit, match="has no passkeys"):
        run(monkeypatch, "user", "delete-passkeys", "bob")
    with db() as s:
        user = s.scalar(select(User))
        s.add(Passkey(user_id=user.id, name="x", credential_id=b"1", public_key=b"2", sign_count=0))
        auth.create_session(s, user, cli.get_settings())
        s.commit()
    run(monkeypatch, "user", "set-password", "bob", "--password-stdin", stdin="another password\n")
    assert "1 passkey(s) can still sign in" in capsys.readouterr().out
    run(monkeypatch, "user", "delete-passkeys", "bob")
    with db() as s:
        assert s.scalar(select(Passkey.id)) is None
        assert s.scalar(select(UserSession.id)) is None
        row = s.scalars(select(AuditLog).order_by(AuditLog.created_at)).all()[-1]
        assert (row.action, row.detail["count"]) == ("user.delete_passkeys", 1)


def test_roles(db, monkeypatch, capsys):
    def role() -> str:
        with db() as s:
            return s.scalar(select(User.role).where(User.username == "bob"))

    create = ("user", "create", "bob", "--password-stdin")
    run(monkeypatch, *create, "--role", "viewer", stdin="long enough pass\n")
    assert role() == "viewer"
    run(monkeypatch, "user", "set-role", "bob", "operator")
    assert role() == "operator"
    with pytest.raises(SystemExit):
        run(monkeypatch, "user", "set-role", "bob", "root")
    with db() as s:
        row = s.scalar(select(AuditLog).where(AuditLog.action == "user.set_role"))
        assert row.detail == {"username": "bob", "role": "operator", "previous": "viewer"}
    capsys.readouterr()
    run(monkeypatch, "user", "list")
    assert "bob\toperator\tactive" in capsys.readouterr().out


def test_first_user_is_an_administrator_by_default(db, monkeypatch):
    run(monkeypatch, "user", "create", "admin", "--password-stdin", stdin="long enough pass\n")
    with db() as s:
        assert s.scalar(select(User.role)) == "admin"
