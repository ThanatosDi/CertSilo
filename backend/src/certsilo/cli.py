"""Admin CLI to manage users: see ``certsilo user --help``.

In Docker: ``docker compose exec certsilo certsilo user create admin``.
Passwords are read from a TTY prompt, or from stdin with ``--password-stdin``;
never from argv (it would show up in ``ps`` and shell history).
"""

from __future__ import annotations

import argparse
import getpass
import sys

from sqlalchemy import select

from certsilo import auth, passkeys, two_factor
from certsilo.audit import CLI, Auditor
from certsilo.config import get_settings
from certsilo.db import SessionLocal
from certsilo.migrate import upgrade_db
from certsilo.models import Role, User


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass("Password: ")
        if getpass.getpass("Repeat password: ") != password:
            raise SystemExit("error: passwords do not match")
    try:
        auth.check_password_policy(password)
    except auth.PasswordPolicyError as exc:
        raise SystemExit(f"error: {exc}") from exc
    return password


def _get_user(session, username: str) -> User:
    user = auth.get_user_by_username(session, username)
    if user is None:
        raise SystemExit(f"error: user {auth.normalize_username(username)!r} not found")
    return user


def cmd_create(args: argparse.Namespace) -> None:
    password = _read_password(args.password_stdin)
    with SessionLocal() as session:
        try:
            user = auth.create_user(session, args.username, password, Role(args.role))
        except ValueError as exc:
            raise SystemExit(f"error: {exc}") from exc
        Auditor(session=session, actor_name=CLI).record(
            auth.USER_CREATE,
            target_type="user",
            target_id=user.id,
            detail={"username": user.username, "role": user.role},
        )
        session.commit()
        print(f"created user {user.username!r} with role '{user.role}'")


def cmd_set_role(args: argparse.Namespace) -> None:
    with SessionLocal() as session:
        user = _get_user(session, args.username)
        previous, user.role = user.role, Role(args.role)
        Auditor(session=session, actor_name=CLI).record(
            auth.USER_SET_ROLE,
            target_type="user",
            target_id=user.id,
            detail={"username": user.username, "role": user.role, "previous": previous},
        )
        session.commit()
        print(f"user {user.username!r} now has role '{user.role}'")


def cmd_set_password(args: argparse.Namespace) -> None:
    password = _read_password(args.password_stdin)
    with SessionLocal() as session:
        user = _get_user(session, args.username)
        auth.set_password(session, user, password)
        Auditor(session=session, actor_name=CLI).record(
            auth.USER_SET_PASSWORD,
            target_type="user",
            target_id=user.id,
            detail={"username": user.username},
        )
        session.commit()
        print(f"password updated for {user.username!r}; all of its sessions were signed out")
        if count := len(passkeys.list_passkeys(session, user)):
            print(
                f"{count} passkey(s) can still sign in; if someone else had access, "
                f"also run: certsilo user delete-passkeys {user.username}"
            )


def cmd_disable_2fa(args: argparse.Namespace) -> None:
    with SessionLocal() as session:
        user = _get_user(session, args.username)
        # Until the commit: the user may be enabling it right now.
        session.refresh(user, with_for_update=True)
        enabled = user.two_factor_enabled
        if not enabled and user.totp_secret_ciphertext is None:
            raise SystemExit(f"error: {user.username!r} does not use two-factor authentication")
        two_factor.disable(session, user)
        if enabled:
            auth.revoke_user_sessions(session, user)
        Auditor(session=session, actor_name=CLI).record(
            auth.USER_DISABLE_2FA,
            target_type="user",
            target_id=user.id,
            detail={"username": user.username, "was_enabled": enabled},
        )
        session.commit()
        if enabled:
            print(
                f"two-factor authentication disabled for {user.username!r}; "
                "all of its sessions were signed out"
            )
        else:
            print(
                f"two-factor authentication was not enabled for {user.username!r}; "
                "its unfinished setup was deleted"
            )


def cmd_delete_passkeys(args: argparse.Namespace) -> None:
    with SessionLocal() as session:
        user = _get_user(session, args.username)
        count = passkeys.delete_all(session, user)
        if not count:
            raise SystemExit(f"error: {user.username!r} has no passkeys")
        auth.revoke_user_sessions(session, user)
        Auditor(session=session, actor_name=CLI).record(
            auth.USER_DELETE_PASSKEYS,
            target_type="user",
            target_id=user.id,
            detail={"username": user.username, "count": count},
        )
        session.commit()
        print(
            f"{count} passkey(s) of {user.username!r} deleted; all of its sessions were signed out"
        )


def _set_active(args: argparse.Namespace, active: bool) -> None:
    with SessionLocal() as session:
        user = _get_user(session, args.username)
        user.is_active = active
        if not active:
            auth.revoke_user_sessions(session, user)
        Auditor(session=session, actor_name=CLI).record(
            auth.USER_ENABLE if active else auth.USER_DISABLE,
            target_type="user",
            target_id=user.id,
            detail={"username": user.username},
        )
        session.commit()
        print(f"user {user.username!r} {'enabled' if active else 'disabled'}")


def cmd_list(_args: argparse.Namespace) -> None:
    with SessionLocal() as session:
        for user in session.scalars(select(User).order_by(User.username)):
            state = "active" if user.is_active else "disabled"
            last = user.last_login_at.isoformat() if user.last_login_at else "never"
            tfa = "on" if user.two_factor_enabled else "off"
            print(f"{user.username}\t{user.role}\t{state}\t2fa: {tfa}\tlast login: {last}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="certsilo", description="CertSilo admin CLI")
    groups = parser.add_subparsers(dest="group", required=True)

    user = groups.add_parser("user", help="manage Web UI users").add_subparsers(
        dest="command", required=True
    )
    for name, func, help_ in [
        ("create", cmd_create, "create a user"),
        ("set-password", cmd_set_password, "reset a user's password (signs it out)"),
    ]:
        p = user.add_parser(name, help=help_)
        p.add_argument("username")
        p.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
        p.set_defaults(func=func)
        if name == "create":
            p.add_argument("--role", choices=list(Role), default=Role.ADMIN, help="default: admin")

    p = user.add_parser("set-role", help="change what a user may do")
    p.add_argument("username")
    p.add_argument("role", choices=list(Role))
    p.set_defaults(func=cmd_set_role)

    p = user.add_parser(
        "disable-2fa", help="turn off two-factor authentication, e.g. for a lost phone"
    )
    p.add_argument("username")
    p.set_defaults(func=cmd_disable_2fa)

    p = user.add_parser("delete-passkeys", help="delete all passkeys, e.g. for a lost device")
    p.add_argument("username")
    p.set_defaults(func=cmd_delete_passkeys)

    p = user.add_parser("disable", help="disable a user and sign it out")
    p.add_argument("username")
    p.set_defaults(func=lambda a: _set_active(a, False))

    p = user.add_parser("enable", help="re-enable a user")
    p.add_argument("username")
    p.set_defaults(func=lambda a: _set_active(a, True))

    p = user.add_parser("list", help="list users")
    p.set_defaults(func=cmd_list)
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    # The users table may not exist yet if the API has never started.
    upgrade_db(get_settings().database_url)
    args.func(args)


if __name__ == "__main__":
    main()
