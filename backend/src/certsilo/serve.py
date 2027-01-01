"""Run the API, the Celery workers and Celery beat in one container.

``python -m certsilo.serve [extra uvicorn args]``

The API starts first because it applies the migrations; the workers and beat start once
``/api/health`` answers. If any process exits, the others are stopped and this one exits
non-zero, so the container restart policy brings everything back together.
"""

from __future__ import annotations

import signal
import subprocess
import sys
import threading
import time
import urllib.request
from collections.abc import Callable, Sequence

from certsilo.config import get_settings

PORT = 8000
# After a crash, how long the remaining processes get to stop before they are killed.
# (On ``docker stop`` Docker enforces its own limit, see stop_grace_period.)
STOP_TIMEOUT_SECONDS = 30
DEPLOY_CONCURRENCY = 2


def api_command(
    extra_args: Sequence[str] = (), forwarded_allow_ips: str | None = None
) -> list[str]:
    # Options given on the command line win over the setting.
    given = {arg.partition("=")[0] for arg in extra_args}
    proxy_args = []
    if forwarded_allow_ips and not given & {
        "--proxy-headers",
        "--no-proxy-headers",
        "--forwarded-allow-ips",
    }:
        proxy_args = ["--proxy-headers", f"--forwarded-allow-ips={forwarded_allow_ips}"]
    return [
        *(sys.executable, "-m", "uvicorn", "certsilo.main:app"),
        *("--host", "0.0.0.0", "--port", str(PORT)),
        *proxy_args,
        *extra_args,
    ]


def background_commands(concurrency: int) -> list[list[str]]:
    celery = [sys.executable, "-m", "celery", "-A", "certsilo.worker.celery_app"]
    return [
        [*celery, "worker", "--loglevel=info", f"--concurrency={concurrency}"],
        # Certificates sent over SSH, see DEPLOY_QUEUE in certsilo.worker.celery_app.
        [
            *(*celery, "worker", "--loglevel=info", f"--concurrency={DEPLOY_CONCURRENCY}"),
            *("--queues=deploy", "--hostname=deploy@%h"),
        ],
        # Separate process instead of ``worker -B``, which Celery advises against in production.
        [*celery, "beat", "--loglevel=info", "--schedule", "/tmp/celerybeat-schedule"],
    ]


def api_ready() -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/api/health", timeout=2):
            return True
    except OSError:
        return False


def _stop(processes: Sequence[subprocess.Popen]) -> None:
    for process in processes:
        if process.poll() is None:
            process.terminate()
    deadline = time.monotonic() + STOP_TIMEOUT_SECONDS
    for process in processes:
        try:
            process.wait(max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def supervise(
    api: Sequence[str],
    background: Sequence[Sequence[str]],
    ready: Callable[[], bool],
    stop: threading.Event,
    poll_seconds: float = 0.5,
) -> int:
    """Run until ``stop`` is set (returns 0) or any process exits (returns 1)."""
    processes = [subprocess.Popen(api)]
    background_started = False
    try:
        while not stop.wait(poll_seconds):
            for process in processes:
                if process.poll() is not None:
                    print(
                        f"certsilo: {' '.join(process.args)} exited with code "
                        f"{process.returncode}; stopping",
                        file=sys.stderr,
                        flush=True,
                    )
                    return 1
            if not background_started and ready():
                for command in background:
                    processes.append(subprocess.Popen(command))
                background_started = True
        return 0
    finally:
        _stop(processes)


def main() -> None:
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    settings = get_settings()
    sys.exit(
        supervise(
            api_command(sys.argv[1:], settings.forwarded_allow_ips),
            background_commands(settings.worker_concurrency),
            api_ready,
            stop,
        )
    )


if __name__ == "__main__":
    main()
