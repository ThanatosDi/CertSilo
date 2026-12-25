from pathlib import Path

from certsilo.config import Settings
from certsilo.lego.runner import LegoRunRequest, build_command, build_env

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
