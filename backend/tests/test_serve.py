import sys
import threading
import time

from certsilo.serve import api_command, background_commands, supervise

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
    worker, beat = background_commands(3)
    assert "--concurrency=3" in worker
    assert "beat" in beat
