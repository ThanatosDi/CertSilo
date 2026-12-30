import base64
import json
import logging
import threading
import uuid
from datetime import UTC, date, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import ip_address
from types import SimpleNamespace

import apprise
import pytest
from celery.exceptions import Retry
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from certsilo import notifications, url_guard
from certsilo.api.deps import get_auditor, require_user
from certsilo.audit import CLI, Auditor
from certsilo.config import Settings
from certsilo.crypto import Cipher, get_cipher
from certsilo.db import get_session
from certsilo.general_settings import GeneralSettings, store_general_settings
from certsilo.lego.runner import IssuedCertificate, LegoResult
from certsilo.main import app
from certsilo.models import (
    AcmeAccount,
    AuditLog,
    Base,
    Certificate,
    CertificateStatus,
    DnsProvider,
    NotificationChannel,
    SecretManager,
)
from certsilo.worker import tasks

API = "/api/notification-channels"
FAILED, ISSUED = "certificate.failed", "certificate.issued"
EXPIRING = "secret_manager.expiring"


PUBLIC, PRIVATE = "93.184.215.14", "10.0.0.5"


def _allow(monkeypatch, *hosts):
    settings = Settings(encryption_key="x" * 16, outbound_allow_hosts=list(hosts))
    monkeypatch.setattr(notifications, "get_settings", lambda: settings)


@pytest.fixture(autouse=True)
def names(monkeypatch):
    """Host names that are looked up. No DNS: names with ``internal`` are private."""
    seen = []

    def _getaddrinfo(host, *_args, **_kwargs):
        seen.append(host)
        try:
            address = str(ip_address(host))
        except ValueError:
            address = PRIVATE if "internal" in host else PUBLIC
        return [(0, 0, 0, "", (address, 0))]

    monkeypatch.setattr(
        url_guard, "socket", SimpleNamespace(getaddrinfo=_getaddrinfo, SOCK_STREAM=1)
    )
    return seen


@pytest.fixture
def hook(monkeypatch):
    """A local webhook. ``json://`` in Apprise posts JSON to it."""
    _allow(monkeypatch, "127.0.0.1")
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append(json.loads(body))
            out.started.set()
            if out.wait:
                out.wait.wait(10)
            self.send_response(out.status)
            if out.location:
                self.send_header("Location", out.location)
            self.end_headers()

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"json://127.0.0.1:{server.server_port}/secret-path"
    out = SimpleNamespace(url=url, received=received, status=200, wait=None, location=None)
    out.started = threading.Event()
    yield out
    server.shutdown()
    server.server_close()


@pytest.fixture
def ctx(monkeypatch):
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = factory()
    cipher = Cipher(b"k" * 32)
    app.dependency_overrides.update(
        {
            get_session: lambda: session,
            get_cipher: lambda: cipher,
            require_user: lambda: SimpleNamespace(role="admin"),
            get_auditor: lambda: Auditor(session=session, actor_name=CLI),
        }
    )
    monkeypatch.setattr(tasks, "SessionLocal", factory)
    monkeypatch.setattr(tasks, "get_cipher", lambda: cipher)
    account = AcmeAccount(id=uuid.uuid4(), email="ops@example.com", server="letsencrypt")
    provider = DnsProvider(id=uuid.uuid4(), name="cf", lego_provider="cloudflare", fields={})
    cert = Certificate(
        id=uuid.uuid4(),
        name="example.com",
        domains=["example.com", "*.example.com"],
        key_type="EC384",
        acme_account_id=account.id,
        dns_provider_id=provider.id,
        status=CertificateStatus.FAILED,
        last_error="no such zone",
        not_after=datetime(2027, 1, 2, tzinfo=UTC),
    )
    session.add_all([account, provider, cert])
    session.commit()
    yield SimpleNamespace(
        client=TestClient(app), session=session, cipher=cipher, cert_id=cert.id, factory=factory
    )
    app.dependency_overrides.clear()
    session.close()


def _create(ctx, url, name="hook", events=(FAILED,), **values):
    body = {"name": name, "url": url, "events": list(events), **values}
    response = ctx.client.post(API, json=body)
    assert response.status_code == 201, response.text
    return response.json()


def _channel(ctx, channel_id) -> NotificationChannel:
    ctx.session.expire_all()
    return ctx.session.get(NotificationChannel, uuid.UUID(channel_id))


# --- module ----------------------------------------------------------------------


def test_send(hook):
    notifications.send(hook.url, "title", "body", failure=True)
    [message] = hook.received
    assert (message["title"], message["message"], message["type"]) == ("title", "body", "failure")


def test_send_at_the_same_time(hook):
    """A slow service delays no other message, and errors are not mixed up."""
    hook.status = 500
    hook.wait = threading.Event()
    errors = []

    def _slow():
        with pytest.raises(notifications.NotificationError) as exc:
            notifications.send(hook.url, "slow", "body")
        errors.append(str(exc.value))

    thread = threading.Thread(target=_slow, daemon=True)
    thread.start()
    assert hook.started.wait(5)
    with pytest.raises(notifications.NotificationError) as exc:
        notifications.send("json://127.0.0.1:1/", "other", "body")
    assert thread.is_alive()
    hook.wait.set()
    thread.join(5)
    assert "500" in errors[0]
    assert "500" not in str(exc.value)


def test_send_timeout(hook, monkeypatch):
    monkeypatch.setattr(notifications, "SEND_TIMEOUT_SECONDS", 1)
    hook.wait = threading.Event()
    with pytest.raises(notifications.NotificationError, match="no answer within 1 seconds"):
        notifications.send(hook.url, "title", "body")
    hook.wait.set()


def test_send_failure_does_not_reveal_the_url(hook, caplog, capfd):
    hook.status = 500
    with pytest.raises(notifications.NotificationError) as exc:
        notifications.send(hook.url, "title", "body")
    assert "500" in str(exc.value)
    assert "secret-path" not in str(exc.value)
    assert "secret-path" not in caplog.text + "".join(capfd.readouterr())


@pytest.mark.parametrize("url", ["", "secret-token", "nope://secret-token", "slack://secret-token"])
def test_invalid_url_is_not_repeated(url, capfd):
    with pytest.raises(notifications.InvalidNotificationUrl) as exc:
        notifications.service_name(url)
    logging.shutdown()
    assert "secret-token" not in str(exc.value) + "".join(capfd.readouterr())


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("json://me:p%40ss%2Fword@host/", "login p@ss/word failed"),
        ("json://me:p@ss-word@host/", "login p%40ss-word failed"),
        ("json://host/a b+c-token", "GET /a%20b%2Bc-token"),
        ("json://host/SecretToken", "GET /secrettoken"),
        ("tgram://123:abc/9876", "chat 9876 not found"),
    ],
)
def test_redact(url, message):
    redacted = notifications._redact(message, url)
    assert "***" in redacted
    for secret in ("p@ss", "p%40ss", "b%2Bc-token", "secrettoken", "9876"):
        assert secret not in redacted


def test_redact_basic_auth_and_ordinary_text():
    value = base64.b64encode(b"me:p@ss").decode()
    url = "json://me:p%40ss@host/abc"
    assert notifications._redact(f"Basic {value}", url) == "Basic ***"
    assert notifications._redact("abcdef, error=500", url) == "abcdef, error=500"


@pytest.mark.parametrize(
    ("url", "userinfo"),
    [
        ("json://user:pw@host?to=a@b", b"user:pw"),
        ("json://user:pw@host/path/a@b", b"user:pw"),
        ("json://user%40corp:p%40w@host/", b"user@corp:p@w"),
        ("json://host?to=a@b", None),
        ("json://host/a@b", None),
    ],
)
def test_redact_uses_the_real_user_name(url, userinfo):
    """An @ later in the URL is not the end of the user name and password."""
    if userinfo:
        value = base64.b64encode(userinfo).decode()
        assert notifications._redact(f"Basic {value}", url) == "Basic ***"
    else:
        value = base64.b64encode(url.partition("://")[2].rpartition("@")[0].encode()).decode()
        assert notifications._redact(f"Basic {value}", url) == f"Basic {value}"


def test_local_files_cannot_be_read(tmp_path):
    file = tmp_path / "account.json"
    file.write_text('{"content": "private"}')
    discord = "discord://123456789/abcdefghijklmnopqrstuvwxyz0123456789"
    assert notifications.service_name(discord) == "Discord"
    for source in (file, f"file://{file}"):
        with pytest.raises(notifications.InvalidNotificationUrl):
            notifications.service_name(f"{discord}?template={source}")
    with pytest.raises(notifications.InvalidNotificationUrl):
        notifications.service_name("syslog://")


# --- internal addresses ----------------------------------------------------------

DISCORD = "discord://123456789012345678/" + "t" * 60
ZULIP_TOKEN = "a" * 32


@pytest.mark.parametrize(
    ("url", "target"),
    [
        ("json://hook.example/x", "hook.example"),
        ("ntfy://topic", "ntfy.sh"),
        ("ntfy://ntfy.example/topic", "ntfy.example"),
        ("notica://abcdef", "notica.us"),
        ("pushdeer://pushKey", "api2.pushdeer.com"),
        ("stoat://" + "i" * 64 + "/chan", "api.stoat.chat"),
        ("mailto://me:pw@gmail.com", "smtp.gmail.com"),
        ("mailto://me:pw@mail.example?smtp=relay.example", "relay.example"),
        (f"zulip://bot@org/{ZULIP_TOKEN}", "org.zulipchat.com"),
        (f"zulip://bot@org.zulip.example/{ZULIP_TOKEN}", "org.zulip.example"),
        (f"{DISCORD}?template=https://files.example/x.json", "files.example"),
        ("acs://me@mail.example/a2V5/acs.example/to@mail.example", "acs.example"),
    ],
)
def test_checked_host(names, url, target):
    notifications.service_name(url)
    assert names == [target]


def test_provider_addresses_are_not_looked_up(names):
    assert notifications.service_name(DISCORD) == "Discord"
    assert notifications.service_name("tgram://123456789:" + "a" * 35 + "/123") == "Telegram"
    assert names == []


@pytest.mark.parametrize(
    "url",
    [
        "json://10.0.0.1/secret-path",
        "json://[::1]/secret-path",
        "json://169.254.169.254/secret-path",
        "ntfy://ntfy.internal/secret-path",
        "mailto://me:secret-path@gmail.com?smtp=relay.internal",
        f"zulip://secret-path@org.internal/{ZULIP_TOKEN}",
        f"{DISCORD}?template=http://169.254.169.254/secret-path",
        "acs://me@mail.example/a2V5/acs.internal/to@mail.example",
    ],
)
def test_internal_address_is_refused(monkeypatch, url):
    with pytest.raises(notifications.InvalidNotificationUrl, match="internal address") as exc:
        notifications.service_name(url)
    assert "secret-path" not in str(exc.value)
    # The same check applies to stored URLs.
    with pytest.raises(notifications.InvalidNotificationUrl):
        notifications.send(url, "title", "body")
    _allow(monkeypatch, "10.0.0.0/8", "::1", "169.254.169.254", "ntfy.internal", "acs.internal")
    notifications.service_name(url)


def test_redirects_are_not_followed(hook):
    hook.status, hook.location = 307, hook.url.replace("secret-path", "other")
    with pytest.raises(notifications.NotificationError):
        notifications.send(hook.url, "title", "body")
    assert len(hook.received) == 1


def test_files_loaded_while_sending_are_checked():
    """E.g. PGP keys, which are not an attribute of the service itself."""
    files = apprise.AppriseAttachment("http://169.254.169.254/latest")
    assert len(files) == 1
    assert not files.sync()


def test_unresolved_host_is_retried(monkeypatch):
    def _fail(*_args, **_kwargs):
        raise OSError

    monkeypatch.setattr(url_guard.socket, "getaddrinfo", _fail)
    with pytest.raises(notifications.InvalidNotificationUrl, match="cannot be resolved"):
        notifications.service_name("json://hook.example/")
    with pytest.raises(notifications.NotificationError, match="cannot be resolved"):
        notifications.send("json://hook.example/", "title", "body")


def test_hosted_schemes_exist():
    """After an update of Apprise: check in its source where a renamed service connects to."""
    known = set(apprise.NotificationManager().schemas())
    assert known >= notifications.HOSTED_SCHEMES
    assert set(notifications._DEFAULT_HOSTS) <= known - notifications.HOSTED_SCHEMES


# --- API -------------------------------------------------------------------------


def test_create_edit_delete(ctx, hook):
    created = _create(ctx, hook.url, events=[ISSUED, FAILED, FAILED])
    assert created["service"] == "JSON"
    assert created["events"] == [FAILED, ISSUED]
    url = f"{API}/{created['id']}"
    assert "secret-path" not in ctx.client.get(API).text
    assert "secret-path" not in _channel(ctx, created["id"]).url_ciphertext

    changes = {"name": "new", "events": [ISSUED], "enabled": False}
    assert ctx.client.patch(url, json=changes).json().items() >= changes.items()
    assert notifications.decrypt_url(ctx.cipher, _channel(ctx, created["id"])) == hook.url
    response = ctx.client.patch(url, json={"url": " ntfy://ntfy.example/topic-name "})
    assert response.json()["service"] == "ntfy"

    _create(ctx, hook.url, name="other")
    assert ctx.client.patch(url, json={"name": "other"}).status_code == 409
    assert ctx.client.delete(url).status_code == 204
    assert ctx.client.delete(url).status_code == 404
    logs = ctx.session.scalars(select(AuditLog)).all()
    assert {log.action for log in logs} == {
        f"notification_channel.{a}" for a in ("create", "update", "delete")
    }
    assert "secret-path" not in str([log.detail for log in logs])


@pytest.mark.parametrize(
    "changes", [{"url": "garbage-token"}, {"events": []}, {"events": ["x"]}, {"name": " "}]
)
def test_create_rejects_invalid_input(ctx, hook, changes):
    body = {"name": "n", "url": hook.url, "events": [FAILED], **changes}
    response = ctx.client.post(API, json=body)
    assert response.status_code == 422
    assert "garbage-token" not in response.text


def test_name_taken_by_a_simultaneous_request(ctx, hook, monkeypatch):
    _create(ctx, hook.url, "first")
    other = _create(ctx, hook.url, "other")["id"]
    monkeypatch.setattr("certsilo.api.notifications._check_name", lambda *_: None)
    body = {"name": "first", "url": hook.url, "events": [FAILED]}
    assert ctx.client.post(API, json=body).status_code == 409
    changes = {"name": "first", "url": hook.url}
    assert ctx.client.patch(f"{API}/{other}", json=changes).status_code == 409
    assert [c["name"] for c in ctx.client.get(API).json()] == ["first", "other"]


def _delete_while_sending(ctx, monkeypatch, channel_id):
    def _send(*_args, **_kwargs):
        with ctx.factory() as session:
            session.execute(
                delete(NotificationChannel).where(NotificationChannel.id == uuid.UUID(channel_id))
            )
            session.commit()

    monkeypatch.setattr(notifications, "send", _send)
    monkeypatch.setattr(tasks, "send", _send)


def test_channel_deleted_during_test_message(ctx, hook, monkeypatch):
    channel_id = _create(ctx, hook.url)["id"]
    _delete_while_sending(ctx, monkeypatch, channel_id)
    response = ctx.client.post(f"{API}/test", json={"channel_id": channel_id})
    assert response.json()["ok"] is True


def test_no_open_transaction_while_sending(ctx, hook, monkeypatch):
    channel_id = _create(ctx, hook.url)["id"]
    seen = []
    monkeypatch.setattr(notifications, "send", lambda *_: seen.append(ctx.session.in_transaction()))
    ctx.client.post(f"{API}/test", json={"channel_id": channel_id})
    ctx.client.post(f"{API}/test", json={"channel_id": channel_id, "url": hook.url})
    assert seen == [False, False]


def test_test_message(ctx, hook):
    # Not stored yet.
    response = ctx.client.post(f"{API}/test", json={"url": hook.url})
    assert response.json() == {"ok": True, "error": None, "service": "JSON"}
    assert len(hook.received) == 1
    assert ctx.client.get(API).json() == []

    # A new URL for a stored channel does not change its status; the stored URL does.
    channel_id = _create(ctx, hook.url)["id"]
    hook.status = 500
    body = {"url": hook.url, "channel_id": channel_id}
    assert ctx.client.post(f"{API}/test", json=body).json()["ok"] is False
    assert _channel(ctx, channel_id).last_status is None
    ctx.client.post(f"{API}/test", json={"channel_id": channel_id})
    assert _channel(ctx, channel_id).last_status.startswith("error: ")
    assert ctx.client.post(f"{API}/test", json={}).status_code == 422
    missing = {"channel_id": str(uuid.uuid4())}
    assert ctx.client.post(f"{API}/test", json=missing).status_code == 404


# --- worker ----------------------------------------------------------------------


def test_send_notification(ctx, hook):
    channel_id = _create(ctx, hook.url)["id"]
    args = (channel_id, FAILED, "title", "body")
    assert tasks.send_notification(*args) == "ok"
    [message] = hook.received
    assert (message["title"], message["message"], message["type"]) == ("title", "body", "failure")
    assert _channel(ctx, channel_id).last_status == "ok"

    hook.status = 500
    # apply() runs the retries at once instead of waiting for the countdown.
    assert tasks.send_notification.apply(args=args).get() == "failed"
    assert len(hook.received) == 1 + 1 + tasks.NOTIFY_MAX_RETRIES
    assert "500" in _channel(ctx, channel_id).last_status

    sent = len(hook.received)
    ctx.client.patch(f"{API}/{channel_id}", json={"enabled": False})
    assert tasks.send_notification(*args) == "skipped"
    assert tasks.send_notification(str(uuid.uuid4()), *args[1:]) == "skipped"
    assert len(hook.received) == sent


def test_retry_delays(ctx, hook, monkeypatch):
    channel_id = _create(ctx, hook.url)["id"]
    hook.status = 500
    task = tasks.send_notification
    delays = []

    def _retry(countdown):
        delays.append(countdown)
        return Retry()

    monkeypatch.setattr(task, "retry", _retry)
    for retries in range(tasks.NOTIFY_MAX_RETRIES + 1):
        task.push_request(retries=retries)
        try:
            if retries < tasks.NOTIFY_MAX_RETRIES:
                with pytest.raises(Retry):
                    task.run(channel_id, FAILED, "title", "body")
            else:
                assert task.run(channel_id, FAILED, "title", "body") == "failed"
        finally:
            task.pop_request()
    assert delays == [60, 120, 240]


def test_channel_deleted_while_sending(ctx, hook, monkeypatch):
    channel_id = _create(ctx, hook.url)["id"]
    _delete_while_sending(ctx, monkeypatch, channel_id)
    assert tasks.send_notification(channel_id, FAILED, "title", "body") == "ok"


@pytest.fixture
def issue(ctx, monkeypatch, tmp_path):
    """Run obtain_certificate with a faked lego; returns the queued notifications."""
    settings = Settings(encryption_key="x" * 16, lego_path=tmp_path)
    monkeypatch.setattr(tasks, "get_settings", lambda: settings)
    monkeypatch.setattr(tasks, "_dns_env", lambda *_: {})
    queued = []
    monkeypatch.setattr(tasks.send_notification, "delay", lambda *args: queued.append(args))
    ctx.queued = queued

    def _issue(result, not_after=None):
        queued.clear()
        monkeypatch.setattr(tasks, "run_lego", lambda *_: result)
        issued = IssuedCertificate(f"fingerprint {not_after}", not_after, not_after)
        monkeypatch.setattr(tasks, "read_certificate", lambda _: issued)
        return tasks.obtain_certificate(str(ctx.cert_id)), [args[:2] for args in queued]

    return _issue


def test_issuance_notifies_subscribed_channels(ctx, hook, issue):
    failed = _create(ctx, hook.url, "failed", [FAILED])["id"]
    both = _create(ctx, hook.url, "both", [FAILED, ISSUED])["id"]
    _create(ctx, hook.url, "disabled", [FAILED, ISSUED], enabled=False)

    status, queued = issue(LegoResult(1, "", "boom"))
    assert status == "failed"
    assert sorted(queued) == sorted([(failed, FAILED), (both, FAILED)])
    # The message is fixed when queued, whatever happens to the certificate before a retry.
    _, _, title, body = ctx.queued[0]
    assert "失敗" in title and "example.com" in title
    assert "boom" in body and "2027-01-02" in body

    renewed = datetime(2027, 4, 1)
    assert issue(LegoResult(0, "", ""), renewed) == ("ok", [(both, ISSUED)])
    # Not due yet: lego succeeds without a new certificate.
    assert issue(LegoResult(0, "", ""), renewed) == ("ok", [])


def test_first_issuance_notifies(ctx, hook, issue):
    channel_id = _create(ctx, hook.url, events=[ISSUED])["id"]
    ctx.session.get(Certificate, ctx.cert_id).not_after = None
    ctx.session.commit()
    assert issue(LegoResult(0, "", ""), datetime(2027, 4, 1)) == ("ok", [(channel_id, ISSUED)])
    assert "2027-04-01" in ctx.queued[0][3]


def test_queue_failure_does_not_affect_issuance(ctx, hook, issue, monkeypatch):
    _create(ctx, hook.url, "a")
    _create(ctx, hook.url, "b")
    tried = []

    def _down(channel_id, *_args):
        tried.append(channel_id)
        raise ConnectionError("redis is down")

    monkeypatch.setattr(tasks.send_notification, "delay", _down)
    assert issue(LegoResult(1, "", "boom"))[0] == "failed"
    assert len(set(tried)) == 2  # one failure does not stop the others


# --- expiring secret managers ----------------------------------------------------


@pytest.mark.parametrize(
    ("left", "reminder"),
    [(15, None), (14, 14), (8, 14), (7, 7), (2, 7), (1, 1), (0, 0), (-30, 0)],
)
def test_expiry_reminder(left, reminder):
    today = date(2027, 1, 1)
    assert notifications.expiry_reminder(today + timedelta(days=left), today) == reminder


@pytest.fixture
def expiring(ctx, monkeypatch):
    """A secret manager that expires on 2027-01-31, and a way to run the daily check."""
    manager = SecretManager(
        id=uuid.uuid4(),
        name="pp",
        type="proton_pass",
        credentials_ciphertext="unused",
        expires_on=date(2027, 1, 31),
    )
    ctx.session.add(manager)
    ctx.session.commit()
    queued = []
    monkeypatch.setattr(tasks.send_notification, "delay", lambda *args: queued.append(args))

    def _run(now):
        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return now.astimezone(tz)

        queued.clear()
        monkeypatch.setattr(tasks, "datetime", Clock)
        tasks.remind_expiring_secret_managers()
        ctx.session.expire_all()
        return list(queued)

    return SimpleNamespace(manager=manager, run=_run)


def _day(day, hour=3, month=1):
    return datetime(2027, month, day, hour, 15, tzinfo=UTC)


def test_one_reminder_per_stage(ctx, hook, expiring):
    channel_id = _create(ctx, hook.url, events=[EXPIRING])["id"]
    _create(ctx, hook.url, "other", [FAILED, ISSUED])
    days = [day for day in range(1, 32) if expiring.run(_day(day))]
    assert days == [17, 24, 30, 31]
    assert expiring.run(_day(5, month=2)) == []

    # A new date starts again; missed days are made up for, once.
    expiring.manager.expires_on, expiring.manager.expiry_notified_days = date(2027, 3, 10), None
    ctx.session.commit()
    [(queued_id, event, title, body)] = expiring.run(_day(5, month=3))
    assert (queued_id, event) == (channel_id, EXPIRING)
    assert "即將到期" in title and "pp" in title
    assert "Proton Pass" in body and "2027-03-10" in body and "剩餘天數：5" in body
    assert expiring.run(_day(6, month=3)) == []
    [(_, _, title, body)] = expiring.run(_day(20, month=3))
    assert "已到期" in title and "剩餘天數" not in body


def test_no_reminder_is_lost_without_a_channel(ctx, hook, expiring, monkeypatch):
    assert expiring.run(_day(24)) == []
    _create(ctx, hook.url, events=[EXPIRING])
    assert len(expiring.run(_day(25))) == 1


def test_no_reminder_is_lost_when_it_cannot_be_queued(ctx, hook, expiring, monkeypatch):
    _create(ctx, hook.url, events=[EXPIRING])

    def _down(*_args):
        raise ConnectionError("redis is down")

    with monkeypatch.context() as patch:
        patch.setattr(tasks.send_notification, "delay", _down)
        expiring.run(_day(24))
    assert expiring.manager.expiry_notified_days is None
    assert len(expiring.run(_day(25))) == 1


def test_no_reminder_while_disabled_or_without_a_date(ctx, hook, expiring):
    _create(ctx, hook.url, events=[EXPIRING])
    expiring.manager.enabled = False
    ctx.session.commit()
    assert expiring.run(_day(31)) == []
    expiring.manager.enabled, expiring.manager.expires_on = True, None
    ctx.session.commit()
    assert expiring.run(_day(31)) == []


def test_reminder_uses_the_configured_time_zone(ctx, hook, expiring):
    _create(ctx, hook.url, events=[EXPIRING])
    evening = _day(16, hour=20)  # already the 17th in Taipei
    assert expiring.run(evening) == []
    store_general_settings(ctx.session, GeneralSettings(timezone="Asia/Taipei"))
    ctx.session.commit()
    assert len(expiring.run(evening)) == 1


def test_date_changed_while_reminding(ctx, hook, expiring, monkeypatch):
    """The reminder for the previous date does not count for the new one."""
    _create(ctx, hook.url, events=[EXPIRING])

    def _change_date(*_args):
        with ctx.factory() as session:
            manager = session.get(SecretManager, expiring.manager.id)
            manager.expires_on = date(2027, 2, 1)
            session.commit()

    with monkeypatch.context() as patch:
        patch.setattr(tasks.send_notification, "delay", _change_date)
        expiring.run(_day(24))
    assert expiring.manager.expires_on == date(2027, 2, 1)
    assert expiring.manager.expiry_notified_days is None
    assert len(expiring.run(_day(25))) == 1
