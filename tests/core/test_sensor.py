"""core.sensor: running a capture engine and judging how it went. The "engine" is a
small Python script, so nothing here captures traffic."""
from __future__ import annotations

import json
import sys
import time

import pytest

from core.schema import RunResult
from core.sensor import client_port, record_coverage, run_engine
from core.store import Store


def _engine(code):
    return [sys.executable, "-u", "-c", code]


FLUSHES = """
import signal, sys, time
def stop(*_):
    open("result.log", "w").write("flushed"); sys.exit(0)
signal.signal(signal.SIGINT, stop)
time.sleep({startup})
print("listening on test0")
time.sleep(30)
"""


def test_clock_starts_when_the_engine_is_listening(tmp_path):
    run = run_engine(_engine(FLUSHES.format(startup=0.6)), tmp_path, seconds=0.5, live=True,
                     ready=r"listening on \S")
    assert run.ready and run.failure == ""
    assert run.startup_seconds >= 0.6             # not counted as listening time
    assert 0.5 <= run.seconds < 5
    assert (tmp_path / "result.log").read_text() == "flushed"     # stopped cleanly


def test_ready_marker_may_be_in_the_engines_own_log(tmp_path):
    code = ("import time; open('own.log','w').write('Notice: Engine started.'); "
            "time.sleep(30)")
    run = run_engine(_engine(code), tmp_path, seconds=0.2, live=True, ready="engine started",
                     ready_logs=("own.log",), ready_limit=20)
    assert run.ready and run.startup_seconds < 15


def test_engine_that_never_reports_ready_is_still_bounded(tmp_path):
    run = run_engine(_engine("import time; time.sleep(30)"), tmp_path, seconds=0.2,
                     live=True, ready="never printed", ready_limit=0.4)
    assert not run.ready and run.failure == ""
    assert run.startup_seconds + run.seconds < 10


def test_crash_is_a_failure_with_the_engines_own_words(tmp_path):
    run = run_engine(_engine("import sys; print('fatal: no such device'); sys.exit(3)"),
                     tmp_path, seconds=20, live=True, ready="listening")
    assert run.ended_early and run.returncode == 3
    assert "exit code 3" in run.describe() and "no such device" in run.describe()


def test_engine_that_ignores_sigint_is_killed(tmp_path):
    code = ("import signal, time; signal.signal(signal.SIGINT, signal.SIG_IGN); "
            "print('up'); time.sleep(60)")
    begun = time.monotonic()
    run = run_engine(_engine(code), tmp_path, seconds=0.2, live=True, ready="up", grace=0.5)
    assert run.returncode == -9 and time.monotonic() - begun < 15
    assert run.failure == ""                      # it did listen; only the exit was rough


def test_missing_binary_is_reported(tmp_path):
    run = run_engine([str(tmp_path / "nope")], tmp_path, seconds=1, live=True)
    assert "could not be started" in run.failure


def test_offline_run(tmp_path):
    ok = run_engine(_engine("print('done')"), tmp_path, seconds=20, live=False)
    assert ok.failure == "" and ok.returncode == 0
    bad = run_engine(_engine("import sys; sys.exit(1)"), tmp_path, seconds=20, live=False)
    assert "exit code 1" in bad.failure
    slow = run_engine(_engine("import time; time.sleep(60)"), tmp_path, seconds=0.2,
                      live=False, ready="x", ready_limit=0.2, grace=2)
    assert slow.timed_out and "in time" in slow.failure


def test_operator_stop_ends_the_wait_and_is_no_failure(tmp_path):
    begun = time.monotonic()
    run = run_engine(_engine(FLUSHES.format(startup=0)), tmp_path, seconds=60, live=True,
                     ready="listening", should_stop=lambda: time.monotonic() - begun > 1)
    assert run.stopped and run.failure == "" and time.monotonic() - begun < 20


def test_how_the_sensors_did_is_saved_with_the_run(tmp_path):
    # stats["sensors"] is taken: the number of RF sensors seen, counted anew at the end.
    run = RunResult(run_id="r", workflow="w", target="10.0.0.0/24", started_at="")
    store = Store(run, tmp_path / "r.json")
    store.add_asset(ip="esp:test", kind="esp_sensor")
    record_coverage(store, "zeek", ok=True, seconds=60)
    record_coverage(store, "capture", ok=False, packets=0)
    run.compute_stats()
    store.save()
    stats = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["stats"]
    assert stats["passive_sensors"] == {"zeek": {"ok": True, "seconds": 60},
                                        "capture": {"ok": False, "packets": 0}}
    assert stats["sensors"] == 1


@pytest.mark.parametrize("port,proto,peer,expected", [
    (80, "tcp", 40000, False), (32767, "tcp", None, False), (32768, "tcp", None, True),
    (68, "udp", 67, True), (68, "tcp", None, False), (2050, "tcp", 443, True),
    (123, "udp", 123, False), (8080, "tcp", 8080, False),
])
def test_client_port(port, proto, peer, expected):
    assert client_port(port, proto, peer) is expected
