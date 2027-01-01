import asyncio
import sys
import threading
import time
from unittest.mock import MagicMock

import pytest
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from certsilo import main
from certsilo.config import Settings
from certsilo.serve import api_command, background_commands, supervise
from certsilo.worker.celery_app import DEPLOY_QUEUE, celery_app

SLEEP = [sys.executable, "-c", "import time; time.sleep(60)"]
CRASH = [sys.executable, "-c", "raise SystemExit(3)"]


def _touch(path):
    return [sys.executable, "-c", f"open({str(path)!r}, 'w').close()"]


def test_api_exit_stops_everything_and_never_starts_background(tmp_path):
    marker = tmp_path / "started"
    code = supervise(CRASH, [_touch(marker)], lambda: False, threading.Event(), 0.05)
    assert code == 1
    assert not marker.exists()


def test_background_exit_stops_api():
    started = time.monotonic()
    assert supervise(SLEEP, [SLEEP, CRASH], lambda: True, threading.Event(), 0.05) == 1
    assert time.monotonic() - started < 30


def test_stop_event_is_a_clean_exit():
    stop = threading.Event()
    timer = threading.Timer(0.5, stop.set)
    timer.start()
    assert supervise(SLEEP, [SLEEP], lambda: True, stop, 0.05) == 0


def test_commands():
    assert api_command(["--proxy-headers"])[-1] == "--proxy-headers"
    worker, deploy_worker, beat = background_commands(3)
    assert "--concurrency=3" in worker
    assert not any("--queues" in arg for arg in worker)
    assert f"--queues={DEPLOY_QUEUE}" in deploy_worker
    assert "beat" in beat


def test_only_ssh_deployments_use_the_deploy_queue():
    def queue(task):
        return celery_app.amqp.router.route({}, f"certsilo.worker.tasks.{task}")["queue"].name

    assert queue("sync_target") == DEPLOY_QUEUE
    for task in ("sync_targets", "issue_certificate", "scan_renewals"):
        assert queue(task) == "celery"  # the queue of a worker started without --queues


def test_proxy_arguments():
    assert not any("proxy" in arg or "forwarded" in arg for arg in api_command())
    assert api_command(["--reload"], "172.18.0.1,10.0.0.0/8")[-3:] == [
        "--proxy-headers",
        "--forwarded-allow-ips=172.18.0.1,10.0.0.0/8",
        "--reload",
    ]


@pytest.mark.parametrize(
    "manual",
    [
        ["--proxy-headers"],
        ["--no-proxy-headers"],
        ["--forwarded-allow-ips", "10.0.0.1"],
        ["--forwarded-allow-ips=10.0.0.1"],
    ],
)
def test_manual_proxy_arguments_win(manual):
    assert api_command(manual, "172.18.0.1") == api_command(manual)


@pytest.mark.parametrize(
    ("peer", "seen"),
    [("172.18.0.1", "203.0.113.9"), ("172.19.0.1", "172.19.0.1"), ("fd00::1", "203.0.113.9")],
)
def test_uvicorn_understands_our_setting(peer, seen):
    value = Settings(forwarded_allow_ips="172.18.0.0/16, fd00::/64").forwarded_allow_ips
    scope = {
        "type": "http",
        "scheme": "http",
        "client": (peer, 1),
        # The first entry was sent by the client itself.
        "headers": [(b"x-forwarded-for", b"198.51.100.1, 203.0.113.9")],
    }

    async def app(scope, _receive, _send):
        assert scope["client"][0] == seen

    asyncio.run(ProxyHeadersMiddleware(app, value)(scope, None, None))


@pytest.mark.parametrize(
    ("cookie_secure", "proxies", "warned"),
    [(True, None, True), (True, "172.18.0.1", False), (False, None, False)],
)
def test_warning_without_proxy_setting(monkeypatch, caplog, cookie_secure, proxies, warned):
    settings = Settings(cookie_secure=cookie_secure, forwarded_allow_ips=proxies)
    monkeypatch.setattr(main, "get_settings", lambda: settings)
    for name in (
        *("upgrade_db", "init_cipher", "SessionLocal", "dummy_hash", "protect_directory"),
        "record_missing_fingerprints",
    ):
        monkeypatch.setattr(main, name, MagicMock())

    async def start():
        async with main.lifespan(main.app):
            pass

    asyncio.run(start())
    assert ("CERTSILO_FORWARDED_ALLOW_IPS" in caplog.text) is warned
