# ruff: noqa: F811  (fixtures are imported)
"""SSH deploy targets, against a real SSH server in this process."""

import asyncio
import threading
import uuid
from datetime import UTC, datetime, timedelta

import asyncssh
import pytest
from sqlalchemy import update
from test_auth_api import (  # noqa: F401
    PASSWORD,
    SETTINGS,
    audit_rows,
    client,
    clock,
    db,
    fast_hasher,
    login,
    user,
)
from test_deploy import at, ctx, key_pair, subscribe  # noqa: F401

from certsilo import auth, deploy_ssh, deploy_targets, url_guard
from certsilo.api.certificates import HAS_DEPLOY_TARGETS
from certsilo.crypto import get_cipher
from certsilo.models import DeployTarget, Role, User
from certsilo.url_guard import BlockedUrlError, resolve_listed_host
from certsilo.worker import tasks

TARGETS = "/api/deploy-targets"


class Host:
    """Behaves like ``certsilo-pull receive`` behind sshd."""

    def __init__(self):
        self.key = asyncssh.generate_private_key("ssh-ed25519")
        self.accepted = None  # public key; None: refuse all
        self.applied = ""
        self.requests, self.received = [], []
        self.answers = {}  # request -> (stdout, stderr, exit status), instead of the usual one
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()
        self.server = self.call(self._listen())
        self.port = self.server.get_port()

    def call(self, coroutine):
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop).result(10)

    @property
    def public_key(self):
        return self.key.export_public_key().decode().strip()

    async def _listen(self):
        host = self

        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                self.username = username
                return True

            def public_key_auth_supported(self):
                return True

            def validate_public_key(self, username, key):
                offered = key.export_public_key().decode().split()[:2]
                return username == "certsilo-pull" and offered == (host.accepted or "").split()[:2]

        return await asyncssh.listen(
            "127.0.0.1",
            0,
            server_factory=Server,
            server_host_keys=[self.key],
            process_factory=self._process,
            encoding=None,
        )

    async def _process(self, process):
        self.requests.append(process.command)
        if process.command in self.answers:
            out, err, code = self.answers[process.command]
            if code is None:  # hangs
                await asyncio.sleep(30)
            process.stdout.write(out)
            process.stderr.write(err)
            process.exit(code)
            return
        if process.command == "apply":
            data = await process.stdin.read()
            self.received.append(data)
            self.applied = self.next
        process.stdout.write(self.applied.encode() + b"\n")
        process.exit(0)

    def close(self):
        async def stop():
            self.server.close()

        self.call(stop())
        self.loop.call_soon_threadsafe(self.loop.stop)


@pytest.fixture
def ssh(ctx, monkeypatch):
    host = Host()
    monkeypatch.setattr(SETTINGS, "ssh_allow_hosts", ["127.0.0.1/32"])
    monkeypatch.setattr(tasks, "get_settings", lambda: SETTINGS)
    monkeypatch.setattr(tasks, "get_cipher", lambda: ctx.cipher)
    monkeypatch.setattr(tasks.sync_target, "apply_async", lambda args, **_: ctx.queued.append(args))
    ctx.queued = []
    from certsilo.main import app

    ctx.cipher = app.dependency_overrides.get(get_cipher, get_cipher)()

    def create(**body):
        body = {
            "certificate_id": str(ctx.cert_id),
            "name": "web-1",
            "host": "127.0.0.1",
            "port": host.port,
            "host_key": host.public_key,
            **body,
        }
        return ctx.client.post(TARGETS, json=ctx.confirm(**body))

    def issue(pair=None):
        pair = pair or ctx.pair
        ctx.write(pair.crt, pair.key)
        ctx.change(fingerprint=pair.fingerprint, issued_at=datetime.now(UTC))
        host.next = pair.fingerprint
        return pair

    def target() -> DeployTarget:
        with ctx.db() as s:
            return s.query(DeployTarget).one()

    ctx.host, ctx.create_target, ctx.issue, ctx.target = host, create, issue, target
    yield ctx
    host.close()


def accept(ssh, target: dict) -> str:
    ssh.host.accepted = target["authorized_keys"].split('" ')[1]
    return target["id"]


# --- deploying -------------------------------------------------------------------


def test_deploy_and_renew(ssh):
    target_id = accept(ssh, ssh.create_target().json())
    first = ssh.issue()
    assert tasks.sync_target(target_id) == "deployed"
    assert ssh.host.requests == ["check", "apply"]
    assert ssh.host.received == [first.crt + first.key]
    [listed] = ssh.client.get(TARGETS).json()
    assert listed["state"] == "current" and listed["last_error"] is None and listed["last_run_at"]

    assert tasks.sync_target(target_id) == "current"
    assert ssh.host.requests[2:] == ["check"]

    second = ssh.issue(key_pair())
    assert ssh.client.get(TARGETS).json()[0]["state"] == "outdated"
    assert tasks.sync_target(target_id) == "deployed"
    assert ssh.host.received[1] == second.crt + second.key

    ssh.host.applied = first.fingerprint  # somebody went back on the host
    assert tasks.sync_target(target_id) == "deployed"
    rows = audit_rows(ssh.db, deploy_targets.DEPLOY_ACTION)
    assert [r.success for r in rows] == [True] * 3
    assert "PRIVATE KEY" not in str([r.detail for r in rows])


def failure(ssh, target_id) -> str:
    assert tasks.sync_target(target_id) == "failed"
    return ssh.target().last_error


def test_another_host_key_is_refused(ssh):
    other = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    target_id = accept(ssh, ssh.create_target(host_key=other).json())
    ssh.issue()
    assert "host key" in failure(ssh, target_id)
    assert ssh.host.requests == []
    assert ssh.target().last_seen_at is None


def test_key_not_accepted(ssh):
    target_id = ssh.create_target().json()["id"]
    ssh.issue()
    assert "refused the user name or the key" in failure(ssh, target_id)
    failure(ssh, target_id)
    [row] = audit_rows(ssh.db, deploy_targets.DEPLOY_ACTION)  # not every hour
    assert not row.success and "refused" in row.detail["error"]


@pytest.mark.parametrize(
    ("request_", "answer", "message"),
    [
        ("check", (b"", b"sh: check: not found\n", 127), "not found"),
        ("check", (b"Welcome!\n", b"", 0), "forced command"),
        ("check", (b"x" * 100_000, b"", 0), "too much output"),
        ("check", (b"", b"", 1), "exit status 1"),
        ("apply", (b"", b"reload \x1b[31mfailed\n" + b"y" * 1000, 1), "y" * 100),
        ("apply", (b"ab" * 32 + b"\n", b"", 0), "another certificate"),
    ],
)
def test_failures(ssh, request_, answer, message):
    target_id = accept(ssh, ssh.create_target().json())
    ssh.issue()
    ssh.host.applied = "cd" * 32
    ssh.host.answers[request_] = answer
    error = failure(ssh, target_id)
    assert message in error and "\x1b" not in error and len(error) < 400
    expected = {"check": None, "apply": "cd" * 32}[request_]
    if answer[0].startswith(b"abab"):
        expected = "ab" * 32
    assert ssh.target().reported_fingerprint == expected


def test_private_key_in_the_output_is_not_stored(ssh):
    target_id = accept(ssh, ssh.create_target().json())
    pair = ssh.issue()
    ssh.host.answers["apply"] = (b"", b"bad input: " + pair.key, 1)
    error = failure(ssh, target_id)
    assert "omitted" in error and pair.key.decode().splitlines()[2] not in error


def test_timeouts_and_unreachable_hosts(ssh, monkeypatch):
    target_id = accept(ssh, ssh.create_target().json())
    ssh.issue()
    monkeypatch.setattr(deploy_ssh, "TOTAL_TIMEOUT_SECONDS", 1)
    ssh.host.answers["check"] = (b"", b"", None)
    assert "in time" in failure(ssh, target_id)
    ssh.change(DeployTarget, port=1)
    assert "cannot connect" in failure(ssh, target_id)


def test_the_allow_list_is_checked_for_every_connection(ssh, monkeypatch):
    target_id = accept(ssh, ssh.create_target().json())
    ssh.issue()
    monkeypatch.setattr(SETTINGS, "ssh_allow_hosts", ["10.0.0.0/8"])
    assert "not listed" in failure(ssh, target_id)
    monkeypatch.setattr(SETTINGS, "ssh_allow_hosts", [])
    assert "turned off" in failure(ssh, target_id)
    assert ssh.host.requests == []


def test_nothing_is_sent(ssh):
    target_id = accept(ssh, ssh.create_target().json())
    assert tasks.sync_target(target_id) == "skipped"  # not issued
    ssh.issue()
    ssh.change(status="REVOKED")
    assert tasks.sync_target(target_id) == "skipped"
    ssh.change(status="VALID")
    assert ssh.client.post(f"{TARGETS}/{target_id}/disable").json()["state"] == "disabled"
    assert tasks.sync_target(target_id) == "skipped"
    assert tasks.sync_target(str(uuid.uuid4())) == "skipped"
    assert ssh.host.requests == []


def test_changed_while_running(ssh, monkeypatch):
    """The result of the previous host does not count for the new one."""
    target_id = accept(ssh, ssh.create_target().json())
    ssh.issue()
    deploy = deploy_ssh.deploy

    def change_meanwhile(*args):
        result = deploy(*args)
        ssh.change(DeployTarget, host="192.0.2.1")
        return result

    monkeypatch.setattr(deploy_ssh, "deploy", change_meanwhile)
    tasks.sync_target(target_id)
    assert ssh.target().reported_fingerprint is None and ssh.target().last_run_at is None
    assert len(audit_rows(ssh.db, deploy_targets.DEPLOY_ACTION)) == 1  # it was sent


def test_queue(ssh):
    ids = [ssh.create_target(name=name).json()["id"] for name in ("a", "b", "c")]
    assert tasks.sync_targets() == 0
    ssh.issue()
    ssh.client.post(f"{TARGETS}/{ids[2]}/disable")
    assert tasks.sync_targets() == 2
    assert sorted(ssh.queued) == sorted((i,) for i in ids[:2])


# --- management ------------------------------------------------------------------


def test_create(ssh):
    r = ssh.create_target(name=" Web-1 ", host_key=f"{ssh.host.public_key} root@web-1")
    assert r.status_code == 201
    created = r.json()
    assert created["name"] == "web-1" and created["state"] == "waiting"
    assert created["host_key"] == " ".join(ssh.host.public_key.split()[:2])
    assert created["host_key_fingerprint"] == ssh.host.key.get_fingerprint()
    assert created["authorized_keys"].startswith(
        'restrict,command="/usr/local/bin/certsilo-pull receive '
        '/etc/certsilo-pull/example.com.conf" ssh-ed25519 '
    )
    stored = ssh.target()
    assert "PRIVATE" not in r.text and "PRIVATE" not in stored.private_key_ciphertext
    assert stored.private_key_ciphertext not in ssh.client.get(TARGETS).text
    [row] = audit_rows(ssh.db, auth.DEPLOY_TARGET_CREATE)
    assert row.detail["destination"] == f"certsilo-pull@127.0.0.1:{ssh.host.port}"
    assert ssh.create_target().status_code == 409
    other = ssh.create_target(name="web-2").json()
    assert other["authorized_keys"] != created["authorized_keys"]  # a key of its own


@pytest.mark.parametrize(
    "body",
    [
        {"username": "root"},
        {"username": "-oProxyCommand=x"},
        {"host": "-oProxyCommand=x"},
        {"host": "user@127.0.0.1"},
        {"host": "192.0.2.1"},
        {"port": 0},
        {"host_key": ""},
        {"host_key": "ssh-ed25519 AAAA"},
        {"host_key": "SHA256:abc"},
        {"certificate_id": str(uuid.uuid4())},
    ],
)
def test_create_refuses(ssh, body):
    assert ssh.create_target(**body).status_code == 422


def test_needs_the_setting(ssh, monkeypatch):
    assert ssh.client.get(f"{TARGETS}/settings").json() == {"allow_hosts": ["127.0.0.1/32"]}
    monkeypatch.setattr(SETTINGS, "ssh_allow_hosts", [])
    r = ssh.create_target()
    assert r.status_code == 422 and "CERTSILO_SSH_ALLOW_HOSTS" in r.json()["detail"]


def test_update(ssh, monkeypatch):
    target_id = accept(ssh, ssh.create_target().json())
    url = f"{TARGETS}/{target_id}"
    ssh.issue()
    tasks.sync_target(target_id)
    key = ssh.target().private_key_ciphertext

    renamed = ssh.client.patch(url, json=ssh.confirm(name="web-9")).json()
    assert renamed["name"] == "web-9" and renamed["state"] == "current"
    assert ssh.client.patch(url, json=ssh.confirm(host="192.0.2.1")).status_code == 422
    monkeypatch.setattr(SETTINGS, "ssh_allow_hosts", ["127.0.0.0/8"])
    moved = ssh.client.patch(url, json=ssh.confirm(host="127.0.0.2")).json()
    assert moved["state"] == "waiting" and moved["last_run_at"] is None
    assert ssh.target().private_key_ciphertext == key

    ssh.client.post(f"{url}/disable")
    assert ssh.client.patch(url, json=ssh.confirm(name="web-1")).json()["state"] == "disabled"
    assert ssh.client.patch(url, json=ssh.confirm(enable=True)).json()["state"] == "waiting"


def test_confirmation_is_needed(ssh):
    target_id = ssh.create_target().json()["id"]
    wrong = ssh.confirm(name="x") | {"current_password": "wrong"}
    assert ssh.client.patch(f"{TARGETS}/{target_id}", json=wrong).status_code == 400
    without_code = {"current_password": PASSWORD, "enable": True}
    assert ssh.client.patch(f"{TARGETS}/{target_id}", json=without_code).status_code == 400
    for _ in range(SETTINGS.login_max_failures):  # counted together with those of other settings
        ssh.client.patch(f"{TARGETS}/{target_id}", json=wrong)
    assert ssh.client.patch(f"{TARGETS}/{target_id}", json=ssh.confirm()).status_code == 429


def test_needs_two_factor_authentication_and_admin(ssh):
    target_id = ssh.create_target().json()["id"]
    ssh.change(User, totp_enabled_at=None)
    assert ssh.create_target(name="b").status_code == 403
    assert ssh.client.post(f"{TARGETS}/{target_id}/disable").status_code == 200
    ssh.change(User, role=Role.OPERATOR)
    assert ssh.client.get(TARGETS).status_code == 403
    assert ssh.client.delete(f"{TARGETS}/{target_id}").status_code == 403


def test_sync_now(ssh):
    url = f"{TARGETS}/{ssh.create_target().json()['id']}"
    assert ssh.client.post(f"{url}/sync").status_code == 409  # not issued
    ssh.issue()
    assert ssh.client.post(f"{url}/sync").status_code == 202
    assert len(ssh.queued) == 1
    ssh.client.post(f"{url}/disable")
    assert ssh.client.post(f"{url}/sync").status_code == 409
    assert ssh.client.delete(url).status_code == 204
    assert ssh.client.post(f"{url}/sync").status_code == 404


def test_certificate_with_targets(ssh):
    url = f"/api/certificates/{ssh.cert_id}"
    target_id = accept(ssh, ssh.create_target().json())
    ssh.issue()
    tasks.sync_target(target_id)
    cert = ssh.client.get("/api/certificates").json()[0]
    assert (cert["deploy_current"], cert["deploy_total"]) == (1, 1)
    r = ssh.client.delete(url)
    assert (r.status_code, r.json()["detail"]) == (409, HAS_DEPLOY_TARGETS)
    ssh.change(User, role=Role.OPERATOR)
    assert ssh.client.patch(url, json={"domains": ["example.org"]}).status_code == 403
    ssh.change(User, role=Role.ADMIN)

    ssh.client.post(f"{TARGETS}/{target_id}/disable")
    assert ssh.client.get("/api/certificates").json()[0]["deploy_total"] == 0
    assert ssh.client.delete(url).status_code == 204
    assert ssh.client.get(TARGETS).json() == []


# --- notifications ---------------------------------------------------------------


def test_changes_are_notified(ssh):
    subscribe(ssh, "deploy.target_changed")
    target_id = ssh.create_target().json()["id"]
    [(_, event, title, body)] = ssh.sent
    assert event == "deploy.target_changed" and "web-1" in title
    assert "certsilo-pull@127.0.0.1" in body and ssh.host.key.get_fingerprint() in body
    ssh.client.patch(f"{TARGETS}/{target_id}", json=ssh.confirm(name="web-2"))
    assert "已修改" in ssh.sent[1][2]


def test_stale(ssh, monkeypatch):
    subscribe(ssh, "deploy.stale")
    ssh.create(name="token-host")
    ssh.create_target()
    disabled = ssh.create_target(name="off").json()["id"]
    ssh.client.post(f"{TARGETS}/{disabled}/disable")
    ssh.issue()
    at(monkeypatch, datetime.now(UTC) + timedelta(hours=25))
    assert tasks.find_stale_hosts() == 2
    assert "token-host, web-1" in ssh.sent[0][3]
    assert tasks.find_stale_hosts() == 0
    # Enabled again: it has a day.
    with ssh.db() as s:
        s.execute(
            update(DeployTarget)
            .where(DeployTarget.name == "off")
            .values(enabled_at=datetime.now(UTC) + timedelta(hours=20))
        )
        s.commit()
    assert tasks.find_stale_hosts() == 0


# --- helpers ---------------------------------------------------------------------


def test_parse_host_key():
    for algorithm in ("ssh-ed25519", "ecdsa-sha2-nistp256"):
        line = asyncssh.generate_private_key(algorithm).export_public_key().decode().strip()
        key = " ".join(line.split()[:2])
        texts = (line, f"{key} a comment", f"[web-1]:2222 {key}", f"# web-1:22\nweb-1 {key}\n")
        for text in texts:
            assert deploy_ssh.parse_host_key(text) == key
        for text in (f"{key}\n{key}", f"@revoked web-1 {key}", f"@cert-authority * {key}", "a b c"):
            with pytest.raises(ValueError):
                deploy_ssh.parse_host_key(text)


def test_resolve_listed_host(monkeypatch):
    addresses = {"10.0.0.5", "203.0.113.9"}
    monkeypatch.setattr(
        url_guard, "_resolve", lambda _host: {url_guard.ip_address(a) for a in addresses}
    )
    for allowed, expected in (
        (["web-1"], "10.0.0.5"),
        (["203.0.113.0/24"], "203.0.113.9"),
        (["10.0.0.5/32"], "10.0.0.5"),
    ):
        assert str(resolve_listed_host("WEB-1.", allowed)) == expected
    for allowed in ([], ["web-2"], ["192.0.2.0/24"]):  # public addresses are not allowed either
        with pytest.raises(BlockedUrlError):
            resolve_listed_host("web-1", allowed)
