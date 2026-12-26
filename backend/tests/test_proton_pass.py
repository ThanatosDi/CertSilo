"""Proton Pass session cycle against a fake pass-cli."""

import os
import stat
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from certsilo.secrets.base import BackendUnavailable, SecretBackendError, SecretResolveError
from certsilo.secrets.providers import proton_pass
from certsilo.secrets.providers.proton_pass import ProtonPassBackend, ProtonPassCredentials

PAT = "pst_" + "a" * 64 + "::" + "S2V5LWtleQ"

# Logs every call (command, whether the PAT is in env, session dir, key provider).
# The child env is built from scratch, so the log path and the PAT are baked in.
FAKE_CLI = r"""#!/bin/sh
T=${PROTON_PASS_PERSONAL_ACCESS_TOKEN:+token}
echo "$1|$T|$PROTON_PASS_SESSION_DIR|$PROTON_PASS_KEY_PROVIDER" >> "@LOG@"
case "$1" in
  login)  [ "$PROTON_PASS_PERSONAL_ACCESS_TOKEN" = "@PAT@" ] || {
            echo "Caused by: This personal access token is invalid, expired or has been deleted." \
              >&2
            exit 1; }
          touch "$PROTON_PASS_SESSION_DIR/session" ;;
  item)   [ -f "$PROTON_PASS_SESSION_DIR/session" ] || exit 2
          case "$3" in
            pass://v/i/missing) echo "item 'secret-name' not found" >&2; exit 1 ;;
            *) echo "value-of-$3" ;;
          esac ;;
  info|logout) ;;
esac
"""


@pytest.fixture
def fake_cli(tmp_path, monkeypatch):
    cli = tmp_path / "pass-cli"
    log = tmp_path / "calls.log"
    home = tmp_path / "proton-home"
    cli.write_text(FAKE_CLI.replace("@LOG@", str(log)).replace("@PAT@", PAT))
    cli.chmod(cli.stat().st_mode | stat.S_IEXEC)
    monkeypatch.delenv("PROTON_PASS_KEY_PROVIDER", raising=False)
    monkeypatch.setattr(
        proton_pass,
        "get_settings",
        lambda: SimpleNamespace(proton_pass_bin=str(cli), proton_pass_home=home),
    )
    return SimpleNamespace(log=log, home=home)


def _calls(log):
    return [line.split("|") for line in log.read_text().splitlines()]


def test_token_format_is_checked():
    ProtonPassCredentials(personal_access_token=PAT)
    for bad in ["", "pst_short::key", "pst_" + "a" * 64, "pst_" + "a" * 64 + "::bad key"]:
        with pytest.raises(ValidationError):
            ProtonPassCredentials(personal_access_token=bad)


def test_resolve_runs_full_private_session(fake_cli):
    backend = ProtonPassBackend.from_dict({"personal_access_token": PAT})
    out = backend.resolve_many({"A": "pass://v/i/a", "B": "pass://v/i/b"})
    assert out == {"A": "value-of-pass://v/i/a", "B": "value-of-pass://v/i/b"}

    calls = _calls(fake_cli.log)
    assert [c[0] for c in calls] == ["login", "item", "item", "logout"]
    # PAT only reaches the login process
    assert [c[1] for c in calls] == ["token", "", "", ""]
    assert {c[2] for c in calls} == {calls[0][2]}  # one session dir for the batch
    assert {c[3] for c in calls} == {"fs"}
    # session state is gone afterwards
    assert not os.path.exists(calls[0][2])
    assert [p.name for p in fake_cli.home.iterdir()] == [".lock"]


def test_each_batch_gets_a_new_session(fake_cli):
    backend = ProtonPassBackend.from_dict({"personal_access_token": PAT})
    backend.health_check()
    backend.health_check()
    dirs = {c[2] for c in _calls(fake_cli.log)}
    assert len(dirs) == 2


def test_bad_token_reports_known_cause(fake_cli):
    other = "pst_" + "b" * 64 + "::" + "S2V5LWtleQ"
    backend = ProtonPassBackend.from_dict({"personal_access_token": other})
    with pytest.raises(SecretBackendError, match="invalid, expired or has been deleted"):
        backend.health_check()
    assert [c[0] for c in _calls(fake_cli.log)] == ["login"]  # not tried again
    assert [p.name for p in fake_cli.home.iterdir()] == [".lock"]


def test_unknown_login_failure_is_logged_without_the_token(fake_cli, monkeypatch, caplog):
    secret, key = PAT.split("::")
    failing = SimpleNamespace(
        returncode=1, stdout="", stderr=f"HTTP 429 for {PAT}, {secret} and {key}"
    )
    monkeypatch.setattr(proton_pass.subprocess, "run", lambda *_, **__: failing)
    backend = ProtonPassBackend.from_dict({"personal_access_token": PAT})
    with pytest.raises(SecretBackendError) as exc:
        backend.health_check()
    assert str(exc.value) == "pass-cli login failed: exit code 1 (see the container log)"
    assert "HTTP 429 for <hidden>, <hidden> and <hidden>" in caplog.text
    assert secret not in caplog.text
    assert key not in caplog.text


TIMED_OUT = "failed to authenticate: auth layer: error during transmission: timed out"
HANGS = 1000
NO_DNS = "failed to connect to host: error resolving destination: unknown error errno=None"


@pytest.fixture
def flaky(fake_cli, monkeypatch):
    """The first logins fail with ``errors``: (seconds, stderr). Slower than the timeout: killed."""
    errors, sleeps, clock = [], [], [0.0]
    run = proton_pass.subprocess.run

    def _run(command, **kwargs):
        if command[1] == "login" and errors:
            seconds, error = errors.pop(0)
            clock[0] += min(seconds, kwargs["timeout"])
            session_dir = kwargs["env"]["PROTON_PASS_SESSION_DIR"]
            with open(fake_cli.log, "a") as log:
                log.write(f"login|token|{session_dir}|fs\n")
            if seconds > kwargs["timeout"]:
                raise proton_pass.subprocess.TimeoutExpired(command, kwargs["timeout"])
            return SimpleNamespace(returncode=1, stdout="", stderr=error)
        return run(command, **kwargs)

    def _sleep(seconds):
        sleeps.append(seconds)
        clock[0] += seconds

    monkeypatch.setattr(proton_pass.subprocess, "run", _run)
    # Only for this module: subprocess sleeps too while it waits for a process.
    fake_time = SimpleNamespace(sleep=_sleep, monotonic=lambda: clock[0])
    monkeypatch.setattr(proton_pass, "time", fake_time)
    return SimpleNamespace(
        errors=errors, sleeps=sleeps, clock=clock, log=fake_cli.log, home=fake_cli.home
    )


@pytest.mark.parametrize(
    "errors", [[(17, TIMED_OUT)], [(1, NO_DNS), (17, TIMED_OUT)], [(HANGS, "")]]
)
def test_login_is_retried_when_proton_is_not_reached(flaky, errors):
    flaky.errors.extend(errors)
    backend = ProtonPassBackend.from_dict({"personal_access_token": PAT})
    assert backend.resolve("pass://v/i/a") == "value-of-pass://v/i/a"
    calls = _calls(flaky.log)
    assert [c[0] for c in calls] == ["login"] * (len(errors) + 1) + ["item", "logout"]
    assert len({c[2] for c in calls}) == len(errors) + 1  # a new directory for each attempt
    assert flaky.sleeps == [2, 5][: len(errors)]
    assert [p.name for p in flaky.home.iterdir()] == [".lock"]


@pytest.mark.parametrize(
    ("errors", "attempts", "seconds", "message"),
    [
        (
            [(3, TIMED_OUT)] * 5,
            3,
            16,
            "pass-cli login failed: could not connect to Proton (see the container log)",
        ),
        # The last attempt gets what is left of the 50 s.
        ([(17, TIMED_OUT)] * 5, 3, 50, "pass-cli login timed out after 9s"),
        ([(HANGS, "")] * 5, 2, 50, "pass-cli login timed out after 18s"),
        # Less than 5 s would be left after the wait.
        (
            [(29, TIMED_OUT), (10, TIMED_OUT), (1, TIMED_OUT)],
            2,
            41,
            "pass-cli login failed: could not connect to Proton (see the container log)",
        ),
        ([(1, "HTTP 429")] * 5, 1, 1, "pass-cli login failed: exit code 1 (see the container log)"),
    ],
)
def test_login_gives_up(flaky, errors, attempts, seconds, message):
    flaky.errors.extend(errors)
    backend = ProtonPassBackend.from_dict({"personal_access_token": PAT})
    with pytest.raises(SecretBackendError) as exc:
        backend.health_check()
    assert str(exc.value) == message
    assert [c[0] for c in _calls(flaky.log)] == ["login"] * attempts
    assert flaky.clock[0] == seconds
    assert [p.name for p in flaky.home.iterdir()] == [".lock"]


def test_waiting_for_the_lock_counts_as_login_time(flaky, monkeypatch):
    def _flock(*_):
        flaky.clock[0] += 50

    monkeypatch.setattr(proton_pass.fcntl, "flock", _flock)
    flaky.errors.extend([(3, TIMED_OUT)] * 5)
    backend = ProtonPassBackend.from_dict({"personal_access_token": PAT})
    with pytest.raises(SecretBackendError, match="could not connect to Proton"):
        backend.health_check()
    assert flaky.clock[0] == 53  # tried once, not again
    flaky.errors.clear()
    backend.health_check()


def test_unknown_stderr_is_not_echoed_and_session_still_closed(fake_cli, caplog):
    backend = ProtonPassBackend.from_dict({"personal_access_token": PAT})
    with pytest.raises(SecretResolveError) as exc:
        backend.resolve_many({"A": "pass://v/i/missing"})
    assert "secret-name" not in str(exc.value) + caplog.text
    assert [c[0] for c in _calls(fake_cli.log)] == ["login", "item", "logout"]


def test_session_is_removed_when_logout_cannot_run(fake_cli, monkeypatch):
    run = proton_pass.subprocess.run

    def _run(command, **kwargs):
        if command[1] == "logout":
            raise OSError("cannot fork")
        return run(command, **kwargs)

    monkeypatch.setattr(proton_pass.subprocess, "run", _run)
    with pytest.raises(OSError, match="cannot fork"):
        ProtonPassBackend.from_dict({"personal_access_token": PAT}).health_check()
    assert [p.name for p in fake_cli.home.iterdir()] == [".lock"]


def test_bin_must_be_absolute(monkeypatch):
    from certsilo.config import Settings

    monkeypatch.setenv("CERTSILO_ENCRYPTION_KEY", "x" * 16)
    assert Settings(proton_pass_bin="/opt/pass/pass-cli").proton_pass_bin.is_absolute()
    with pytest.raises(ValidationError, match="absolute"):
        Settings(proton_pass_bin="pass-cli")


def test_unavailable_when_not_mounted(tmp_path, monkeypatch):
    missing = tmp_path / "pass-cli"
    monkeypatch.setattr(
        proton_pass,
        "get_settings",
        lambda: SimpleNamespace(proton_pass_bin=missing, proton_pass_home=tmp_path / "h"),
    )
    assert not ProtonPassBackend.is_available()
    missing.write_text("#!/bin/sh\n")  # present but not executable
    assert not ProtonPassBackend.is_available()
    backend = ProtonPassBackend.from_dict({"personal_access_token": PAT})
    with pytest.raises(BackendUnavailable, match="CERTSILO_PROTON_PASS_BIN"):
        backend.health_check()
