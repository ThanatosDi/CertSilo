"""deploy/certsilo-pull.sh, against a fake CertSilo or as the forced command of its SSH key."""

import fcntl
import os
import shutil
import ssl
import stat
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_deploy import key_pair

SCRIPT = Path(__file__).parents[2] / "deploy" / "certsilo-pull.sh"
TOKEN = "certsilo_deploy_" + "A" * 43

pytestmark = pytest.mark.skipif(
    not SCRIPT.exists() or not all(map(shutil.which, ("curl", "openssl", "flock"))),
    reason="needs the whole repository, curl, openssl and flock",
)


@pytest.fixture(scope="module")
def tls(tmp_path_factory):
    pair = key_pair("localhost", ip=ip_address("127.0.0.1"))
    directory = tmp_path_factory.mktemp("tls")
    (directory / "crt").write_bytes(pair.crt)
    (directory / "key").write_bytes(pair.key)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / "crt", directory / "key")
    return SimpleNamespace(context=context, ca=directory / "crt")


@pytest.fixture
def host(tls, tmp_path):
    """A host that runs the script. ``answer`` is what CertSilo returns."""
    host = SimpleNamespace(answer=(500, b""), requests=[], dir=tmp_path / "state", settings={})

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            host.requests.append((self.path, dict(self.headers)))
            status, body = host.answer
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.socket = tls.context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    token = tmp_path / "token"
    token.write_text(TOKEN + "\n")
    # Notes which certificate is in place when it is called.
    reload = tmp_path / "reload"
    reload.write_text(
        '#!/bin/sh\nreadlink "$CERTSILO_DIR/current" >>"$CERTSILO_DIR/reloads"\n'
        '[ ! -e "$CERTSILO_DIR/broken" ]\n'
    )
    reload.chmod(0o755)

    def run(**settings):
        env = {
            "PATH": os.environ["PATH"],
            "CURL_CA_BUNDLE": str(tls.ca),
            "CERTSILO_URL": f"https://127.0.0.1:{server.server_port}/",
            "CERTSILO_TOKEN_FILE": str(token),
            "CERTSILO_DIR": str(host.dir),
            "CERTSILO_RELOAD": str(reload),
            **settings,
        }
        return subprocess.run(["sh", str(SCRIPT)], env=env, capture_output=True, text=True)

    def reloads():
        file = host.dir / "reloads"
        return [Path(line).name for line in file.read_text().splitlines()] if file.exists() else []

    host.run, host.reloads, host.token = run, reloads, token
    yield host
    server.shutdown()
    server.server_close()


def current(host) -> str | None:
    link = host.dir / "current"
    return Path(os.readlink(link)).name if link.is_symlink() else None


def kept(host) -> set[str]:
    return {p.name for p in (host.dir / "versions").iterdir()}


def test_apply_and_renew(host):
    pairs = [key_pair(), key_pair(), key_pair()]
    issuer = key_pair("Issuer")
    for i, pair in enumerate(pairs):
        host.answer = (200, pair.crt + issuer.crt + pair.key)
        result = host.run()
        assert result.returncode == 0, result.stderr
        assert TOKEN not in result.stderr + result.stdout
        assert current(host) == pair.fingerprint
        assert (host.dir / "current/fullchain.pem").read_bytes() == pair.crt + issuer.crt
        assert (host.dir / "current/privkey.pem").read_bytes() == pair.key
        path, headers = host.requests[-1]
        assert path == "/api/deploy/certificate"
        assert headers["Authorization"] == f"Bearer {TOKEN}"
        before = pairs[i - 1].fingerprint if i else ""
        assert headers["If-None-Match"] == f'"{before}"'
    assert host.reloads() == [p.fingerprint for p in pairs]
    assert kept(host) == {p.fingerprint for p in pairs[1:]}
    files = [p for p in host.dir.rglob("*.pem") if p.is_file()]
    assert files and {stat.S_IMODE(p.stat().st_mode) for p in files} == {0o600}

    host.answer = (304, b"")
    assert host.run().returncode == 0
    assert len(host.reloads()) == 3
    assert host.requests[-1][1]["If-None-Match"] == f'"{pairs[2].fingerprint}"'


@pytest.mark.parametrize("existing", [True, False])
def test_bad_answers_change_nothing(host, existing):
    good, other = key_pair(), key_pair()
    expired = key_pair(days=-1)
    if existing:
        host.answer = (200, good.crt + good.key)
        assert host.run().returncode == 0
    for answer in (
        (401, b'{"detail":"token refused"}'),
        (302, b""),
        (500, good.crt + good.key),
        (200, b""),
        (200, b"<html>"),
        (200, other.crt),
        (200, other.key),
        (200, other.crt + good.key),
        (200, other.crt[:200] + other.key),
        (200, expired.crt + expired.key),
        (200, other.crt + other.key + b"x" * 2_000_000),
    ):
        host.answer = answer
        result = host.run()
        assert result.returncode != 0 and result.stderr, answer
        assert current(host) == (good.fingerprint if existing else None)
    assert host.reloads() == [good.fingerprint] * existing


def test_domain(host):
    pair = key_pair("www.example.com")
    host.answer = (200, pair.crt + pair.key)
    result = host.run(CERTSILO_DOMAIN="other.example.com")
    assert result.returncode != 0 and "other.example.com" in result.stderr
    assert current(host) is None
    assert host.run(CERTSILO_DOMAIN="www.example.com").returncode == 0


def test_goes_back_if_the_reload_fails(host):
    old, new = key_pair(), key_pair()
    host.answer = (200, new.crt + new.key)
    host.dir.mkdir()
    (host.dir / "broken").touch()
    assert host.run().returncode != 0
    assert current(host) is None  # there is no previous one
    assert not kept(host)  # with the private key

    (host.dir / "broken").unlink()
    host.answer = (200, old.crt + old.key)
    assert host.run().returncode == 0
    (host.dir / "broken").touch()
    host.answer = (200, new.crt + new.key)
    for _ in range(2):  # tries again each time
        assert host.run().returncode != 0
        assert current(host) == old.fingerprint
        assert kept(host) == {old.fingerprint}
        assert host.requests[-1][1]["If-None-Match"] in ('"' + old.fingerprint + '"',)
    (host.dir / "broken").unlink()
    assert host.run().returncode == 0
    assert current(host) == new.fingerprint


def test_interrupted_before_the_reload(host):
    """It must not report a certificate that the service may not have loaded."""
    old, new = key_pair(), key_pair()
    for pair in (old, new):
        host.answer = (200, pair.crt + pair.key)
        assert host.run().returncode == 0
    (host.dir / "applied").write_text(old.fingerprint + "\n")
    assert host.run().returncode == 0
    assert host.requests[-1][1]["If-None-Match"] == f'"{old.fingerprint}"'
    assert current(host) == new.fingerprint
    assert host.reloads()[-1] == new.fingerprint and len(host.reloads()) == 3


def test_settings(host):
    assert "https://" in host.run(CERTSILO_URL="http://127.0.0.1").stderr
    host.token.write_text('x"\nurl = "https://example.com"\n')
    assert "must only contain the token" in host.run().stderr
    assert host.requests == []


# --- receive (SSH) ---------------------------------------------------------------


@pytest.fixture
def ssh(host, tmp_path):
    """Run it like sshd does for the forced command."""
    conf = tmp_path / "example.com.conf"
    reload = tmp_path / "reload"

    def run(request, data=b"", *, file=conf, **settings):
        settings = {"CERTSILO_DIR": host.dir, "CERTSILO_RELOAD": f"sh {reload}", **settings}
        conf.write_text("".join(f'{k}="{v}"\n' for k, v in settings.items()))
        env = {"PATH": os.environ["PATH"]}
        if request is not None:
            env["SSH_ORIGINAL_COMMAND"] = request
        command = ["sh", str(SCRIPT), "receive", str(file)]
        return subprocess.run(command, env=env, input=data, capture_output=True)

    return run


def test_receive(host, ssh):
    first, second = key_pair(), key_pair()
    result = ssh("check")
    assert (result.returncode, result.stdout) == (0, b"\n")
    for pair in (first, second):
        result = ssh("apply", pair.crt + pair.key)
        assert result.returncode == 0, result.stderr
        assert result.stdout.decode() == pair.fingerprint + "\n"
        assert current(host) == pair.fingerprint
        assert ssh("check").stdout.decode() == pair.fingerprint + "\n"
    assert host.reloads() == [first.fingerprint, second.fingerprint]
    assert host.requests == []


def test_only_one_at_a_time(host, ssh, tmp_path, monkeypatch):
    """With the options of BusyBox (Alpine): its flock cannot wait for a limited time."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    flock = bin_dir / "flock"
    flock.write_text(f'#!/bin/sh\n[ "$*" = "-n 9" ] && exec {shutil.which("flock")} "$@"\nexit 1\n')
    flock.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    host.dir.mkdir()
    with open(host.dir / "lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        started = time.monotonic()
        result = host.run()
        assert result.returncode != 0 and "already running" in result.stderr
        assert time.monotonic() - started < 10  # does not wait
        timer = threading.Timer(1.5, fcntl.flock, (lock, fcntl.LOCK_UN))
        timer.start()
        result = ssh("check")  # waits
        timer.join()
    assert result.returncode == 0, result.stderr

    flock.write_text("#!/bin/sh\nexit 127\n")
    started = time.monotonic()
    result = ssh("check")
    assert result.returncode != 0 and b"flock failed" in result.stderr
    assert time.monotonic() - started < 10


def test_receive_goes_back_if_the_reload_fails(host, ssh):
    old, new = key_pair(), key_pair()
    assert ssh("apply", old.crt + old.key).returncode == 0
    (host.dir / "broken").touch()
    result = ssh("apply", new.crt + new.key)
    assert result.returncode != 0 and result.stdout == b"" and b"reload failed" in result.stderr
    assert current(host) == old.fingerprint
    assert kept(host) == {old.fingerprint}
    assert ssh("check").stdout.decode() == old.fingerprint + "\n"


def test_receive_bad_data_changes_nothing(host, ssh):
    good, other, expired = key_pair(), key_pair(), key_pair(days=-1)
    assert ssh("apply", good.crt + good.key).returncode == 0
    for data in (
        b"",
        other.crt,
        other.crt + good.key,
        other.crt + other.key[:-30],  # the connection broke
        expired.crt + expired.key,
        other.crt + other.key + b"x" * 2_000_000,
    ):
        result = ssh("apply", data)
        assert result.returncode != 0 and result.stdout == b""
        assert current(host) == good.fingerprint
    result = ssh("apply", other.crt + other.key, CERTSILO_DOMAIN="other.example.org")
    assert result.returncode != 0 and current(host) == good.fingerprint


def test_receive_only_accepts_its_requests(host, ssh, tmp_path):
    marker = tmp_path / "marker"
    injected = (f"check; touch {marker}", f"$(touch {marker})", "check\n")
    for request in (None, "", "sh", "-c", *injected):
        result = ssh(request)
        assert result.returncode != 0 and result.stdout == b"", request
    assert not marker.exists() and not host.dir.exists()
    assert ssh("check", file="relative.conf").returncode != 0
    assert ssh("check", file=tmp_path / "missing").returncode != 0
