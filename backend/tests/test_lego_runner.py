import json
import subprocess
import sys
from base64 import b64encode
from pathlib import Path
from urllib.parse import quote, quote_plus

import pytest

from certsilo.config import Settings
from certsilo.lego.runner import (
    LegoRunRequest,
    _run,
    build_command,
    build_env,
    protect_directory,
    revoke_with_lego,
    run_lego,
)

SETTINGS = Settings(encryption_key="x" * 16, lego_path=Path("/data/lego"))


def test_build_command_v5_syntax():
    req = LegoRunRequest(
        account_id="acc1",
        email="ops@example.com",
        server="letsencrypt",
        cert_name="example.com",
        domains=["example.com", "*.example.com"],
        dns_provider="cloudflare",
        eab_kid="kid123",
    )
    cmd = build_command(SETTINGS, req)
    assert cmd[:2] == ["lego", "run"]  # v5: options after the command, no `renew`
    assert cmd[cmd.index("--path") + 1] == "/data/lego/acc1"
    assert cmd.count("--domains") == 2
    assert cmd[cmd.index("--eab") : cmd.index("--eab") + 3] == ["--eab", "--eab.kid", "kid123"]
    assert "--force-cert-domains" in cmd  # or removed domains would stay
    assert "--renew-force" not in cmd

    req.renew_force = True
    assert build_command(SETTINGS, req)[-2:] == ["--renew-force", "--no-random-sleep"]


def test_secrets_only_in_env_and_env_is_clean(monkeypatch):
    monkeypatch.setenv("CERTSILO_ENCRYPTION_KEY", "must-not-leak")
    env = build_env({"CF_DNS_API_TOKEN": "tok"}, eab_hmac="hmac")
    assert env["CF_DNS_API_TOKEN"] == "tok"
    assert env["LEGO_EAB_HMAC"] == "hmac"
    assert not any(k.startswith("CERTSILO_") for k in env)


def test_dns_env_cannot_replace_path_or_home(monkeypatch):
    monkeypatch.setenv("PATH", "/usr/bin")
    monkeypatch.setenv("HOME", "/home/certsilo")
    env = build_env({"PATH": "/evil", "HOME": "/evil"})
    assert (env["PATH"], env["HOME"]) == ("/usr/bin", "/home/certsilo")


def test_error_summary_reads_v5_json_logs_from_stdout():
    from certsilo.lego.runner import LegoResult

    out = (
        '{"level":"INFO","msg":"Deactivating authorization."}\n'
        '{"level":"ERROR","msg":"Error","error":"obtain certificate: cloudflare: no zone"}\n'
    )
    assert LegoResult(1, out, "").error_summary() == "obtain certificate: cloudflare: no zone"
    assert LegoResult(1, "", "boom").error_summary() == "boom"
    assert LegoResult(2, "", "").error_summary() == "lego exited with code 2"


def test_directory_is_private(tmp_path, monkeypatch, caplog):
    settings = Settings(encryption_key="x" * 16, lego_path=tmp_path / "lego")
    protect_directory(settings)  # does not exist: nothing to do
    settings.lego_path.mkdir(mode=0o755)
    protect_directory(settings)
    assert settings.lego_path.stat().st_mode & 0o777 == 0o700

    def _fail(*_args):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(Path, "chmod", _fail)
    protect_directory(settings)
    assert "could not restrict" in caplog.text


def test_timeout_keeps_the_output():
    code = "import time; print('started', flush=True); time.sleep(30)"
    result = _run([sys.executable, "-c", code], build_env({}), timeout=2)
    assert not result.ok
    assert result.stdout.strip() == "started"
    assert "timed out" in result.error_summary()


def test_output_does_not_contain_the_secrets(monkeypatch, tmp_path):
    secret, hmac = 'p@ss/w "ord"+1', "EABHMAC-secret_value"
    long, short = "TOKEN-and-more", "TOKEN"
    text = "\n".join(
        [
            f"plain {secret}",
            f"query {quote(secret, safe='')} {quote_plus(secret)}",
            f"basic {b64encode(secret.encode()).decode()}",
            f"basic {b64encode(f'{long}:{secret}'.encode()).decode()}",
            json.dumps({"level": "ERROR", "error": f"login {secret} failed"}),
            f"hmac {hmac}, {long}, {short}, ttl 120",
        ]
    )
    monkeypatch.setattr(
        subprocess, "run", lambda c, **_: subprocess.CompletedProcess(c, 1, text, text)
    )
    req = LegoRunRequest("acc1", "a@example.com", "letsencrypt", "x", ["example.com"], "cloudflare")
    settings = Settings(encryption_key="x" * 16, lego_path=tmp_path)
    dns_env = {"PASSWORD": secret, "A": short, "B": long, "TTL": "120", "EMPTY": ""}
    result = run_lego(settings, req, dns_env, hmac)
    expected = [
        "plain ***",
        "query *** ***",
        "basic ***",
        "basic ***",
        '{"level": "ERROR", "error": "login *** failed"}',
        "hmac ***, ***, ***, ttl 120",
    ]
    assert result.stdout.replace("***==", "***").replace("***=", "***").splitlines() == expected
    assert result.stderr == result.stdout
    assert result.error_summary() == "login *** failed\nlogin *** failed"


@pytest.mark.parametrize(
    ("code", "stdout", "stderr", "ok"),
    [
        (0, "", "", True),
        (1, "urn:ietf:params:acme:error:alreadyRevoked :: Certificate already revoked", "", True),
        (1, "", "urn:ietf:params:acme:error:alreadyRevoked :: Certificate already revoked", True),
        (1, "urn:ietf:params:acme:error:unauthorized", "", False),
    ],
)
def test_revoke(monkeypatch, code, stdout, stderr, ok):
    commands = []

    def _fake(command, **_kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, code, stdout, stderr)

    monkeypatch.setattr(subprocess, "run", _fake)
    result = revoke_with_lego(SETTINGS, "acc1", "a@example.com", "letsencrypt", "example.com", 4)
    assert result.ok is ok
    [cmd] = commands
    assert cmd[:3] == ["lego", "certificates", "revoke"]
    assert "--keep" in cmd  # no archive with the private key
    assert cmd[cmd.index("--reason") + 1] == "4"
    assert cmd[cmd.index("--path") + 1] == "/data/lego/acc1"
