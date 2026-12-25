import json
import logging
import threading
import uuid
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from certsilo import notifications
from certsilo.api.deps import get_auditor, require_user
from certsilo.audit import CLI, Auditor
from certsilo.config import Settings
from certsilo.crypto import Cipher, get_cipher
from certsilo.db import get_session
from certsilo.lego.runner import LegoResult
from certsilo.main import app
from certsilo.models import (
    AcmeAccount,
    AuditLog,
    Base,
    Certificate,
    CertificateStatus,
    DnsProvider,
    NotificationChannel,
)
from certsilo.worker import tasks

API = "/api/notification-channels"
FAILED, ISSUED = "certificate.failed", "certificate.issued"


@pytest.fixture
def hook():
    """A local webhook. ``json://`` in Apprise posts JSON to it."""
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append(json.loads(body))
            self.send_response(out.status)
            self.end_headers()

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"json://127.0.0.1:{server.server_port}/secret-path"
    out = SimpleNamespace(url=url, received=received, status=200)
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
            require_user: lambda: SimpleNamespace(),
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
    args = (channel_id, str(ctx.cert_id), FAILED)
    assert tasks.send_notification(*args) == "ok"
    [message] = hook.received
    assert "失敗" in message["title"] and "example.com" in message["title"]
    assert "no such zone" in message["message"] and "2027-01-02" in message["message"]
    assert _channel(ctx, channel_id).last_status == "ok"

    hook.status = 500
    # apply() runs the retries at once instead of waiting for the countdown.
    assert tasks.send_notification.apply(args=args).get() == "failed"
    assert len(hook.received) == 1 + 1 + tasks.NOTIFY_MAX_RETRIES
    assert "500" in _channel(ctx, channel_id).last_status

    sent = len(hook.received)
    ctx.client.patch(f"{API}/{channel_id}", json={"enabled": False})
    assert tasks.send_notification(*args) == "skipped"
    assert tasks.send_notification(channel_id, str(uuid.uuid4()), FAILED) == "skipped"
    assert len(hook.received) == sent


@pytest.fixture
def issue(ctx, monkeypatch, tmp_path):
    """Run obtain_certificate with a faked lego; returns the queued notifications."""
    settings = Settings(encryption_key="x" * 16, lego_path=tmp_path)
    monkeypatch.setattr(tasks, "get_settings", lambda: settings)
    monkeypatch.setattr(tasks, "_dns_env", lambda *_: {})
    queued = []
    monkeypatch.setattr(tasks.send_notification, "delay", lambda *args: queued.append(args))

    def _issue(result, not_after=None):
        queued.clear()
        monkeypatch.setattr(tasks, "run_lego", lambda *_: result)
        monkeypatch.setattr(tasks, "read_not_after", lambda _: not_after)
        return tasks.obtain_certificate(str(ctx.cert_id)), [(c, e) for c, _, e in queued]

    return _issue


def test_issuance_notifies_subscribed_channels(ctx, hook, issue):
    failed = _create(ctx, hook.url, "failed", [FAILED])["id"]
    both = _create(ctx, hook.url, "both", [FAILED, ISSUED])["id"]
    _create(ctx, hook.url, "disabled", [FAILED, ISSUED], enabled=False)

    status, queued = issue(LegoResult(1, "", "boom"))
    assert status == "failed"
    assert sorted(queued) == sorted([(failed, FAILED), (both, FAILED)])

    renewed = datetime(2027, 4, 1)
    assert issue(LegoResult(0, "", ""), renewed) == ("ok", [(both, ISSUED)])
    # Not due yet: lego succeeds without a new certificate.
    assert issue(LegoResult(0, "", ""), renewed) == ("ok", [])


def test_queue_failure_does_not_affect_issuance(ctx, hook, issue, monkeypatch):
    _create(ctx, hook.url)

    def _down(*_args):
        raise ConnectionError("redis is down")

    monkeypatch.setattr(tasks.send_notification, "delay", _down)
    assert issue(LegoResult(1, "", "boom"))[0] == "failed"
