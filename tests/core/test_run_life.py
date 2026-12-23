# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How a run ends when something else ends it: the session that is closed, `kill`, a full
disk, or a service stop while the alert is being sent. What it found by then is kept, its
record says why, and the appliance's one run slot is held as long as its tool is at work.

The scans of the first part are real `sentinel run` processes with two modules of their own
and `sleep` for a tool. Nothing is sent anywhere.
"""
from __future__ import annotations

import errno
import fcntl
import json
import logging
import os
import pty
import shutil
import signal
import sqlite3
import subprocess
import sys
import termios
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import cli, orchestrator, readiness
from core.config import Config
from core.events import EventBus
from core.schema import RunResult
from core.store import NotSaved, Store
from core.triggers import OPERATOR_STOP, SKIP_LABELS
from tests.core.test_v5_chain import PROBE_RULE, host, lab, opts  # noqa: F401

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _signals_as_in_a_terminal():
    """Also where the tests themselves run in the background or under nohup, which ignore
    some of them, and so would every process that is started here."""
    usual = {signal.SIGTERM: signal.SIG_DFL, signal.SIGHUP: signal.SIG_DFL,
             signal.SIGINT: signal.default_int_handler}
    before = {number: signal.signal(number, how) for number, how in usual.items()}
    yield
    for number, how in before.items():
        signal.signal(number, how)


# The first of its standard streams becomes the terminal of a session of its own.
ITS_TERMINAL = {"start_new_session": True,
                "preexec_fn": lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0)}

_SCAN = """
import subprocess, sys
from pathlib import Path
from core import cli, readiness, registry
from core.config import Config
from core.module import Manifest, Module

root, seconds, again = Path(sys.argv[1]), sys.argv[2], float(sys.argv[3])

@registry.register
class Tool(Module):
    manifest = Manifest(name="red.tool", category="red", title="Tool", description="")
    def is_available(self, ctx):
        return True, ""
    def run(self, ctx):
        with subprocess.Popen(["sleep", seconds]) as tool:
            try:
                (root / "at.work").touch()        # only now would a hangup reach it, too
                ended = tool.wait()
            except BaseException:
                tool.kill()
                raise
        (root / "at.work").rename(root / f"ended.{ended}")
        ctx.store.add_finding(self.manifest.name, "open_service", "low", "192.0.2.7", "Found")

@registry.register
class Next(Tool):
    manifest = Manifest(name="red.next", category="red", title="Next", description="")
    def run(self, ctx):
        ctx.store.add_finding(self.manifest.name, "open_service", "low", "192.0.2.7", "Next")

(root / "workflows").mkdir()
(root / "workflows" / "workflows.yaml").write_text("two: {steps: [red.tool, red.next]}")
registry.discover = lambda: None
readiness._PROC = root / "none"
cli._AGAIN_S = again or cli._AGAIN_S
Config.from_env = classmethod(lambda cls: cls(root=root, triggers_enabled=False,
                                              correlate_enabled=False))
raise SystemExit(cli.main(["run", "two", "--target=192.0.2.0/24"]))
"""


class Scan:
    """One `sentinel run`, in a process of its own."""

    def __init__(self, root, seconds, again=0.0, shell=False, **how):
        root.mkdir()
        self.root, self.cfg = root, Config(root=root)
        argv = [sys.executable, "-c", _SCAN, str(root), str(seconds), str(again)]
        if shell:
            argv = ["sh", "-c", '"$@"; exit 0', "sh", *argv]
        how.setdefault("stdout", (root / "said").open("wb"))
        how.setdefault("stderr", subprocess.STDOUT)
        self.p = subprocess.Popen(argv, cwd=REPO, env={
            k: v for k, v in os.environ.items() if not k.startswith("SENTINEL_")}, **how)
        self.until(self.at_work)

    def until(self, true, seconds=60.0):
        end = time.monotonic() + seconds
        while not true():
            assert time.monotonic() < end and self.p.poll() is None, self.said()
            time.sleep(0.01)

    def at_work(self):
        return (self.root / "at.work").exists()

    def slot(self):
        return readiness.active_run(self.cfg)

    def said(self):
        said = self.root / "said"
        return said.read_text(encoding="utf-8", errors="replace") if said.exists() else ""

    def record(self):
        (path,) = (self.root / "data" / "results").glob("*.json")
        return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def scan(tmp_path):
    started = []

    def start(seconds, **how):
        started.append(Scan(tmp_path / "root", seconds, **how))
        return started[-1]
    yield start
    for s in started:
        if s.p.poll() is None:
            s.p.kill()
        s.p.wait(timeout=10)


def titles(run):
    return [f["title"] for f in run["findings"]]


# --------------------------------------------------------------------------- #
# a signal that ends the process
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("number, code, cause", [
    (signal.SIGTERM, 143, "the process was asked to end"),
    (signal.SIGHUP, 129, "the session was closed")])
def test_a_signal_stops_the_scan_and_keeps_what_it_found(scan, number, code, cause):
    s = scan(2.0)
    assert s.slot()["stop_requested"] is False
    s.p.send_signal(number)
    s.until(lambda: s.slot()["stop_requested"])            # every page can say "stopping"
    s.p.send_signal(number)                                # a closing session sends it twice
    assert s.p.wait(timeout=20) == code
    assert (s.root / "ended.0").exists()                   # the tool came to its own end
    run = s.record()
    assert run["finished_at"] and run["stats"]["status"] == "stopped"
    assert run["stats"]["status_reason"] == f"{cause} before red.next; 1 step(s) not run"
    assert titles(run) == ["Found", f"Run stopped: {cause}"]
    assert "operator" not in json.dumps(run)               # nobody pressed anything
    assert s.slot() is None and not os.path.lexists(s.root / "data" / "state" / "run.stop")
    assert "run stopped early" in s.said() and f"why:        {cause} before red.next" in s.said()


def test_the_slot_is_held_as_long_as_the_tool_is_at_work(scan):
    s = scan(1.5)
    s.p.send_signal(signal.SIGTERM)
    looked = 0
    while s.at_work():
        slot = s.slot()
        assert not s.at_work() or slot["pid"] == s.p.pid
        looked += 1
        time.sleep(0.02)
    assert looked > 3 and s.p.wait(timeout=20) == 143


def test_the_same_signal_again_later_breaks_off_like_ctrl_c(scan):
    s = scan(60, again=0.4)
    s.p.send_signal(signal.SIGTERM)
    s.until(lambda: s.slot()["stop_requested"])
    time.sleep(0.6)
    s.p.send_signal(signal.SIGHUP)                         # another one is no repetition
    time.sleep(0.6)
    assert s.at_work() and s.p.poll() is None
    s.p.send_signal(signal.SIGTERM)
    assert s.p.wait(timeout=10) == 143                     # after the first of them
    run = s.record()
    assert (run["stats"]["status"], run["stats"]["status_reason"]) == (
        "stopped", "the process was asked to end")
    assert [(r["module"], r["status"]) for r in run["stats"]["steps"]] == [
        ("red.tool", "error"), ("red.next", "not_run")]
    assert run["finished_at"] and "operator" not in json.dumps(run)


def test_a_signal_that_is_ignored_stays_ignored(scan):
    """nohup: whoever starts a scan like that wants it to outlive the session."""
    s = scan(1.0, preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_IGN))
    s.p.send_signal(signal.SIGHUP)
    assert s.p.wait(timeout=20) == 0
    run = s.record()
    assert run["stats"]["status"] == "complete" and titles(run) == ["Found", "Next"]


@pytest.mark.parametrize("where, number, code, cause", [
    ("terminal", signal.SIGHUP, 129, "the session was closed"),
    ("pipe", signal.SIGHUP, 129, "the session was closed"),
    ("pipe", signal.SIGTERM, 143, "the process was asked to end")])
def test_output_nobody_takes_any_more_changes_nothing(scan, where, number, code, cause):
    """A terminal that is gone answers every write with an error, a `| tee` that the same
    signal ended does too."""
    if where == "terminal":
        ours, theirs = pty.openpty()
        s = scan(1.0, stdin=theirs, stdout=theirs, stderr=theirs, **ITS_TERMINAL)
        os.close(theirs)
        os.close(ours)                                     # the kernel sends the signal
    else:
        ours, theirs = os.pipe()
        s = scan(1.0, stdout=theirs)
        os.close(theirs)
        s.p.send_signal(number)
        s.until(lambda: s.slot()["stop_requested"])
        os.close(ours)
    assert s.p.wait(timeout=20) == code
    run = s.record()
    assert run["finished_at"] and run["stats"]["status"] == "stopped"
    assert run["stats"]["status_reason"] == f"{cause} before red.next; 1 step(s) not run"
    assert "Found" in titles(run)


def test_a_stream_without_a_reader_takes_everything():
    ours, theirs = os.pipe()
    os.close(ours)
    nobody, closed = os.fdopen(theirs, "w"), open(os.devnull, "w")
    closed.close()                                         # that is a ValueError
    for stream in map(cli._Mute, (nobody, closed)):
        for _ in range(2):
            assert stream.write("text") == 4
            stream.flush()
    with pytest.raises(OSError):
        nobody.close()                                     # what it still had is lost


def test_a_session_that_is_closed_leaves_a_finished_record(scan):
    """A shell in a terminal, the scan in its foreground, and the window is closed: the
    shell is gone, and the tool has got the signal, too."""
    ours, theirs = pty.openpty()
    s = scan(60, stdin=theirs, stdout=theirs, stderr=theirs, shell=True, **ITS_TERMINAL)
    os.close(theirs)
    os.close(ours)
    assert s.p.wait(timeout=20) == -signal.SIGHUP
    end = time.monotonic() + 20
    while s.slot() is not None and time.monotonic() < end:
        time.sleep(0.05)
    run = s.record()
    assert (s.root / "ended.-1").exists() and run["finished_at"]
    assert run["stats"]["status"] == "stopped" and "Found" in titles(run)
    assert run["stats"]["status_reason"].startswith("the session was closed before red.next")


def _here(number):
    assert signal.getsignal(number) is not signal.SIG_DFL  # it would end the test run
    os.kill(os.getpid(), number)
    time.sleep(0.01)                                       # the handler has run by then


def test_a_scan_that_never_had_an_output_is_none_the_worse(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "stdout", None)               # started with `>&-`
    monkeypatch.setattr(sys, "stderr", sys.stderr)
    with cli._Ending(Config(root=tmp_path)) as ending:
        _here(signal.SIGHUP)
        print("to nobody")
    assert sys.stdout is None and ending.signals == [signal.SIGHUP]


def test_a_signal_never_stops_the_scan_of_another_process(tmp_path, monkeypatch):
    """While this one still waits for the slot, or was refused."""
    for name in ("stdout", "stderr"):                      # as they were, when it is over
        monkeypatch.setattr(sys, name, getattr(sys, name))
    cfg = Config(root=tmp_path)
    holder = subprocess.Popen([sys.executable, "-c", (
        "import sys\nfrom pathlib import Path\nfrom core import readiness\n"
        "from core.config import Config\n"
        "with readiness.run_lock(Config(root=Path(sys.argv[1])), 'full_spectrum'):\n"
        "    print('held', flush=True); sys.stdin.read()"), str(tmp_path)],
        cwd=REPO, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert holder.stdout.readline().strip() == b"held"
        with cli._Ending(cfg) as ending:
            _here(signal.SIGTERM)
        assert ending.cause() == "the process was asked to end"
        assert readiness.active_run(cfg)["stop_requested"] is False
        with cli._Ending(cfg):
            pass
    finally:
        holder.communicate(timeout=10)


@pytest.fixture
def run_args(tmp_path, monkeypatch):
    """`sentinel run` in this process, up to the point where the scan would start."""
    monkeypatch.setattr(cli, "_config", lambda: Config(root=tmp_path))
    monkeypatch.setattr(cli, "setup_logging", lambda **kw: None)
    monkeypatch.setattr(readiness, "feeds", lambda config: [])
    return ["run", "quick_recon", "--target=192.0.2.0/24"]


@pytest.mark.parametrize("ends", [0, 1, 3, KeyboardInterrupt])
def test_after_a_signal_the_exit_status_names_it_however_it_ended(run_args, monkeypatch, ends):
    before = {n: signal.getsignal(n) for n in (signal.SIGTERM, signal.SIGHUP)}

    def scan_with(numbers):
        def _scan(args, config, target, options, should_stop):
            for number in numbers:
                _here(number)
            assert bool(should_stop()) is bool(numbers)
            if ends is KeyboardInterrupt:
                raise ends
            return ends
        monkeypatch.setattr(cli, "_scan", _scan)
        streams = sys.stdout, sys.stderr
        try:
            return cli.main(run_args)
        finally:
            sys.stdout, sys.stderr = streams
    assert scan_with([signal.SIGTERM]) == 143
    assert scan_with([signal.SIGTERM, signal.SIGHUP]) == 143        # a scope being stopped
    assert scan_with([signal.SIGHUP, signal.SIGTERM]) == 129
    assert scan_with([]) == (130 if ends is KeyboardInterrupt else ends)
    assert {n: signal.getsignal(n) for n in before} == before       # as they were


def test_a_session_takes_less_than_the_pause_and_a_person_more():
    assert 1.0 <= cli._AGAIN_S <= 5.0


def test_a_scan_in_another_thread_has_no_signals_of_its_own(run_args, monkeypatch):
    """Python only lets the main thread set handlers."""
    monkeypatch.setattr(cli, "_scan", lambda *a: 7)
    got = []
    t = threading.Thread(target=lambda: got.append(cli.main(run_args)))
    t.start()
    t.join(timeout=20)
    assert got == [7]


def test_the_engine_itself_leaves_the_signals_alone(lab):  # noqa: F811
    """The dashboard and the panel run in services: how those end is their own business."""
    seen = []
    lab.on("red.a", lambda ctx: seen.append(
        [signal.getsignal(n) for n in (signal.SIGTERM, signal.SIGHUP)])).rules("rules: []")
    before = [signal.getsignal(n) for n in (signal.SIGTERM, signal.SIGHUP)]
    lab.run(["red.a"])
    assert seen == [before]


# --------------------------------------------------------------------------- #
# the record says what stopped it
# --------------------------------------------------------------------------- #
CLOSED = "the session was closed"


def test_the_cause_of_a_stop_is_told_wherever_it_lands(lab):  # noqa: F811
    due = []
    lab.on("red.a", lambda ctx: due.append(CLOSED)).on("red.b").rules("rules: []")
    lab.run(["red.a", "red.b"], should_stop=lambda: due and due[0])
    stats = lab.saved()["stats"]
    assert stats["status"] == "stopped" and not lab.ran("red.b")
    assert stats["status_reason"] == f"{CLOSED} before red.b; 1 step(s) not run"
    # during the last step, where nothing is left that would look
    due.clear()
    lab.run(["red.a"], should_stop=lambda: due and due[0], run_id="r2")
    saved = lab.saved("r2")
    assert saved["stats"]["status"] == "stopped"
    assert saved["stats"]["status_reason"] == f"{CLOSED} during red.a"
    assert titles(saved) == [f"Run stopped: {CLOSED}"]
    # the operator's stop in the same place cut nothing short: no tool was ended by it
    lab.run(["red.a"], should_stop=lambda: bool(due[1:]), run_id="r3")
    assert lab.saved("r3")["stats"]["status"] == "complete"


def test_a_cause_without_a_step_to_name_is_no_error(lab):  # noqa: F811
    lab.unavailable["red.a"] = "no such tool"
    lab.on("red.a").rules("rules: []")
    lab.mp.setattr(orchestrator, "_plan_steps", lambda *a: [])
    lab.run(["red.a"], should_stop=lambda: CLOSED)
    assert lab.saved()["stats"]["status"] == "complete"


def test_the_follow_ups_say_the_same_cause(lab):  # noqa: F811
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80, 81, 82)).on("red.probe")
    lab.rules(PROBE_RULE).run(["red.src"], options=opts(),
                              should_stop=lambda: CLOSED if lab.ran("red.probe") else "")
    saved = lab.saved()
    chain = saved["stats"]["chain"]
    assert len(lab.ran("red.probe")) == 1 and saved["stats"]["status"] == "stopped"
    assert chain["skipped"] == {"run-ended": 2}
    assert chain["stopped_reason"] == SKIP_LABELS["run-ended"]
    assert "operator" not in json.dumps(saved)
    # and the operator's is still the operator's
    lab.calls.clear()
    lab.run(["red.src"], options=opts(), run_id="r2",
            should_stop=lambda: bool(lab.ran("red.probe")))
    assert lab.saved("r2")["stats"]["chain"]["stopped_reason"] == SKIP_LABELS["stopped"]
    assert "Run stopped by operator" in titles(lab.saved("r2"))


def test_breaking_off_after_a_signal_names_the_signal(lab):  # noqa: F811
    def broken_off(ctx):
        raise KeyboardInterrupt
    lab.on("red.a", broken_off).rules("rules: []")
    for run_id, cause, why in (("r1", CLOSED, CLOSED),
                               ("r2", "", "interrupted by the operator")):
        lab.calls.clear()
        with pytest.raises(KeyboardInterrupt):
            lab.run(["red.a"], should_stop=lambda: lab.calls and cause, run_id=run_id)
        stats = lab.saved(run_id)["stats"]
        assert (stats["status"], stats["status_reason"]) == ("stopped", why)


@pytest.mark.parametrize("how", ["between the steps", "broken off"])
def test_work_left_to_a_step_that_did_not_get_to_it_names_the_cause(lab, how):  # noqa: F811
    due, drive = [], orchestrator._Chain.drive

    def then(chain, **kw):
        ran = drive(chain, **kw)
        due.append(how == "between the steps")
        return ran

    def broken_off(ctx):
        due.append(True)
        raise KeyboardInterrupt
    lab.mp.setattr(orchestrator._Chain, "drive", then)
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80, 81)).on("red.probe", broken_off)
    lab.rules(PROBE_RULE)
    try:
        lab.run(["red.src", "red.probe"], options=opts(),
                should_stop=lambda: CLOSED if any(due) else "")
    except KeyboardInterrupt:
        assert how == "broken off"
    saved = lab.saved()
    assert saved["stats"]["chain"]["skipped"] == {"run-ended": 2}
    assert saved["stats"]["status"] == "stopped" and "operator" not in json.dumps(saved)


def test_the_first_reason_is_the_one_that_counts(tmp_path):
    """Stop was pressed, and then the service was stopped while the tool still ran."""
    said = [1]
    stop = orchestrator._StopSignal(lambda: said[-1])
    assert stop() and stop.why == "stopped by the operator"
    said.append(CLOSED)
    assert stop() and stop.why == "stopped by the operator"
    assert (stop.title, stop.chain_reason) == ("Run stopped by operator", OPERATOR_STOP)


def test_a_request_from_outside_is_looked_for_once_a_second(tmp_path, monkeypatch):
    """However often a module asks: it is a look at the card."""
    now, looked = [50.0], []
    monkeypatch.setattr(orchestrator, "time", SimpleNamespace(monotonic=lambda: now[0]))
    monkeypatch.setattr(readiness, "stop_requests", lambda cfg: looked.append(now[0]) or 0)
    asked = orchestrator._asked_here_or_outside(Config(root=tmp_path), None)
    for tick in range(1000):                               # ten seconds
        now[0] = 50 + tick / 100
        assert not asked()
    assert looked[0] == 50 and 9 <= len(looked) <= 11


def test_requests_from_here_and_from_outside_are_not_added_up(tmp_path, monkeypatch):
    """The dashboard tells its own run about one from outside: that is the same request."""
    outside, own = [0], [0]
    monkeypatch.setattr(orchestrator, "_LOOK_EVERY_S", 0)
    monkeypatch.setattr(readiness, "stop_requests", lambda config: outside[0])

    def broken():
        raise RuntimeError("no such run")
    stop = orchestrator._StopSignal(orchestrator._asked_here_or_outside(None, lambda: own[0]))
    assert not stop.insisted() and not stop()
    outside[0], own[0] = 1, True
    assert stop() and not stop.insisted()
    own[0] = 2
    assert stop.insisted()
    outside[0], own[0] = 2, False
    assert stop.insisted()
    deaf = orchestrator._StopSignal(orchestrator._asked_here_or_outside(None, broken))
    assert deaf() and deaf.insisted()                      # heard from outside all the same
    outside[0] = 0
    assert not deaf.insisted()


# --------------------------------------------------------------------------- #
# the last save, on a full disk
# --------------------------------------------------------------------------- #
class Disk:
    """Fails the save of every result, from the moment ``full`` says so. Not for ever: a scan
    that never gives up fails its test and does not hang it."""

    def __init__(self, lab, code=errno.ENOSPC):
        self.lab, self.code, self.full, self.tried = lab, code, False, []
        real = Store.save

        def save(store):
            if store.run.finished_at:
                self.tried.append(time.monotonic())
            if self.full and self.code and not (self.tried and self.waited() > 60):
                raise OSError(self.code, os.strerror(self.code))
            real(store)
        lab.mp.setattr(Store, "save", save)
        lab.mp.setattr(orchestrator, "_ROOM_LOOK_S", 0.05)
        lab.mp.setattr(orchestrator, "_LOOK_EVERY_S", 0)
        lab.on("red.a", self.fills_up).rules("rules: []")

    def waited(self):
        """Since the end of the scan. What came before may take its time on a busy card."""
        return time.monotonic() - self.tried[0]

    def fills_up(self, ctx):
        host(ctx, "10.0.0.5", 80)
        self.full = True


@pytest.fixture
def disk(lab):  # noqa: F811
    return Disk(lab)


@pytest.fixture
def events():
    bus, seen = EventBus(), []
    bus.subscribe("run.done", lambda topic, data: seen.append(data))
    bus.seen = seen
    return bus


def test_the_results_are_saved_as_soon_as_there_is_room(lab, disk, events, caplog):  # noqa: F811
    lab.mp.setattr(logging.getLogger("sentinel"), "propagate", True)
    lab.mp.setattr(orchestrator, "_ROOM_WAIT_S", 30)

    def room_after_a_while():                              # the wait asks for a stop, too
        disk.full = disk.full and len(disk.tried) < 4
        return False
    store = lab.run(["red.a"], events=events, should_stop=room_after_a_while)
    saved = lab.saved()
    assert saved["stats"]["status"] == "complete" and [a["ip"] for a in saved["assets"]]
    assert saved["finished_at"] == store.run.finished_at
    assert [e["status"] for e in events.seen] == ["complete"]
    assert len(disk.tried) == 5                            # it looked again and again
    # By identity: once an earlier test has set up logging, pytest also listens at "sentinel"
    # itself and gets each record twice.
    records = {id(r): r.getMessage() for r in caplog.records}
    kept = [text for text in records.values() if "kept in memory" in text]
    assert len(kept) == 1 and "the disk is full" in kept[0]          # and said so once
    assert "there is room again" in caplog.text


def test_a_disk_that_stays_full_is_said_to_everybody(lab, disk, events):  # noqa: F811
    lab.mp.setattr(orchestrator, "_ROOM_WAIT_S", 0.5)
    with pytest.raises(NotSaved) as lost:
        lab.run(["red.a"], events=events)
    assert 0.5 <= disk.waited() < 15
    assert str(lost.value) == "not saved: the disk is full" and lost.value.disk_full
    (done,) = events.seen
    assert (done["run_id"], done["status"], done["status_reason"]) == (
        "r1", "error", "not saved: the disk is full")
    assert done["assets"] == 1                             # what was found, in numbers
    assert not lab.saved()["finished_at"]                  # what the file still says
    assert readiness.active_run(Config(root=lab.root)) is None


def test_the_next_scan_waits_about_two_minutes_at_most():
    assert 90 <= orchestrator._ROOM_WAIT_S <= 150 and 1 <= orchestrator._ROOM_LOOK_S <= 5


def _asks(lab, times):  # noqa: F811
    cfg = Config(root=lab.root)
    for _ in range(times):
        assert readiness.ask_to_stop(cfg)
        time.sleep(0.3)


@pytest.mark.parametrize("own", [False, True, 1])
def test_one_request_to_stop_waits_for_room_a_second_one_does_not(lab, disk, own):  # noqa: F811
    lab.mp.setattr(orchestrator, "_ROOM_WAIT_S", 30)
    lab.mp.setattr(orchestrator, "_ROOM_LOOK_S", 15)       # not only at the next attempt
    held = []

    def operator():
        while not disk.tried:
            time.sleep(0.01)
        _asks(lab, 1)
        time.sleep(0.3)
        held.append(readiness.active_run(Config(root=lab.root)))
        _asks(lab, 1)
    t = threading.Thread(target=operator)
    t.start()
    with pytest.raises(NotSaved):
        lab.run(["red.a"], should_stop=lambda: disk.full and own)
    assert 0.6 < disk.waited() < 12
    t.join()
    assert held[0]["workflow"] == "flow"                   # still waiting after the first


@pytest.mark.parametrize("ends", ["cause", "counted", "ctrl-c"])
def test_what_ends_the_process_ends_the_wait(lab, disk, ends):  # noqa: F811
    lab.mp.setattr(orchestrator, "_ROOM_WAIT_S", 30)
    lab.mp.setattr(orchestrator, "_ROOM_LOOK_S", 15)
    timer = None

    def stop():
        nonlocal timer
        if ends == "ctrl-c" and disk.tried and timer is None:
            timer = threading.Timer(0.3, os.kill, [os.getpid(), signal.SIGINT])
            timer.start()
        waited = disk.tried and disk.waited() > 0.3
        return {"cause": CLOSED if waited else "",
                "counted": disk.full + bool(waited)}.get(ends, 0)
    with pytest.raises(NotSaved):
        lab.run(["red.a"], should_stop=stop)
    assert disk.waited() < 12


@pytest.mark.parametrize("code, text", [(errno.EACCES, "not saved: Permission denied"),
                                        (errno.EROFS, "not saved: Read-only file system")])
def test_only_a_full_disk_is_waited_for(lab, code, text):  # noqa: F811
    disk = Disk(lab, code)
    lab.mp.setattr(orchestrator, "_ROOM_WAIT_S", 30)
    with pytest.raises(NotSaved) as lost:
        lab.run(["red.a"])
    assert disk.waited() < 15 and len(disk.tried) == 2     # before and after the alert
    assert str(lost.value) == text and not lost.value.disk_full


def test_nothing_is_waited_for_when_nothing_was_found(lab, disk):  # noqa: F811
    """A disk that is full from the start: the scan does not even begin."""
    lab.mp.setattr(orchestrator, "_ROOM_WAIT_S", 30)
    disk.full = True
    with pytest.raises(NotSaved):
        lab.run(["red.a"])
    assert lab.calls == [] and disk.waited() < 15
    assert not (lab.root / "data" / "results" / "r1.json").exists()


@pytest.mark.parametrize("error, free, told", [
    (sqlite3.OperationalError("disk I/O error"), 0, "not saved: the disk is full"),
    (OSError(errno.ENOSPC, "No space left on device"), 4096, "not saved: the disk is full"),
    (sqlite3.OperationalError("disk I/O error"), 1 << 30, "disk I/O error")])
def test_a_disk_too_full_to_begin_is_told_in_words(lab, error, free, told):  # noqa: F811
    """SQLite notices it first, and speaks as if the card were broken."""
    def fails(*a, **kw):
        raise error
    lab.mp.setattr(orchestrator, "KnowledgeBase", fails)
    lab.mp.setattr(shutil, "disk_usage", lambda path: SimpleNamespace(free=free))
    lab.on("red.a").rules("rules: []")
    with pytest.raises(NotSaved if free < 1 << 20 else sqlite3.OperationalError) as lost:
        lab.run(["red.a"])
    assert str(lost.value) == told and lab.calls == []
    assert not list((lab.root / "data" / "results").iterdir())
    assert readiness.active_run(Config(root=lab.root)) is None


def test_a_run_that_breaks_waits_for_room_as_well(lab, disk):  # noqa: F811
    lab.mp.setattr(orchestrator, "_ROOM_WAIT_S", 0.5)

    def dies(ctx):
        disk.fills_up(ctx)
        raise SystemExit(3)
    lab.on("red.a", dies)
    with pytest.raises(NotSaved) as lost:
        lab.run(["red.a"])
    assert disk.tried[-1] - disk.tried[0] > 0.2
    assert isinstance(lost.value.__context__, SystemExit)
    disk.full, disk.tried = False, []                      # and with room it is the error itself
    disk.code = 0
    with pytest.raises(SystemExit):
        lab.run(["red.a"], run_id="r2")
    assert lab.saved("r2")["stats"]["status"] == "error" and lab.saved("r2")["finished_at"]


@pytest.mark.parametrize("code, hint", [(errno.ENOSPC, "make room and run it again"),
                                        (errno.EACCES, "put that right and run it again")])
def test_the_command_line_says_that_nothing_was_saved(run_args, monkeypatch, capsys, code, hint):
    def run_workflow(*a, **kw):
        raise NotSaved(OSError(code, os.strerror(code)))
    monkeypatch.setattr(orchestrator, "run_workflow", run_workflow)
    assert cli.main(run_args) == 1
    said = capsys.readouterr()
    assert said.err.startswith("error: not saved: ") and hint in said.err
    assert "written to" not in said.out


# --------------------------------------------------------------------------- #
# the alert, which may take its time
# --------------------------------------------------------------------------- #
def test_the_run_is_finished_before_its_alert_is_sent(lab):  # noqa: F811
    during = {}

    def alert(ctx):
        during.update(lab.saved())
        time.sleep(1.1)
        ctx.store.add_finding(module="core.notify", type="alert_sent", severity="info",
                              target="(run)", title="Alert sent via webhook")
    lab.mp.setattr(orchestrator, "run_alerts", alert)
    lab.on("red.a", lambda ctx: host(ctx, "10.0.0.5", 80)).rules("rules: []")
    lab.run(["red.a"])
    after = lab.saved()
    assert during["finished_at"] and during["stats"]["status"] == "complete"
    assert during["stats"]["hosts_up"] == 1 and during["stats"]["steps"][0]["status"] == "ran"
    assert during["stats"]["findings_total"] == 0
    # what the alert adds is in the record, and counted; the scan was not longer for it
    assert titles(after) == ["Alert sent via webhook"] and after["stats"]["findings_total"] == 1
    assert after["finished_at"] == during["finished_at"]


@pytest.mark.parametrize("error", [KeyboardInterrupt(), SystemExit(3), RuntimeError("x")])
def test_a_run_that_is_cut_off_in_its_alert_is_a_finished_one(lab, error):  # noqa: F811
    def alert(ctx):
        raise error
    lab.mp.setattr(orchestrator, "run_alerts", alert)
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80)).on("red.probe").rules(PROBE_RULE)
    if isinstance(error, Exception):
        lab.run(["red.src"], options=opts())
    else:
        with pytest.raises(type(error)):
            lab.run(["red.src"], options=opts())
    saved = lab.saved()
    assert saved["finished_at"]
    assert (saved["stats"]["status"], saved["stats"]["status_reason"]) == ("complete", "")
    assert [r["status"] for r in saved["stats"]["steps"]] == ["ran"]
    assert not saved["stats"]["chain"]["stopped_reason"]


def test_a_stopped_run_that_is_cut_off_in_its_alert_stays_a_stopped_one(lab):  # noqa: F811
    def alert(ctx):
        raise KeyboardInterrupt
    lab.mp.setattr(orchestrator, "run_alerts", alert)
    lab.on("red.a").on("red.b").rules("rules: []")
    with pytest.raises(KeyboardInterrupt):
        lab.run(["red.a", "red.b"], should_stop=lambda: bool(lab.calls))
    stats = lab.saved()["stats"]
    assert (stats["status"], stats["status_reason"]) == (
        "stopped", "stopped by the operator before red.b; 1 step(s) not run")


def test_a_run_counts_as_finished_when_all_of_its_end_is_written(lab):  # noqa: F811
    """Not from the first word of it: whoever reads a finish time relies on the rest."""
    real, due = RunResult.compute_stats, [KeyboardInterrupt()]

    def compute_stats(run):
        if due:
            raise due.pop()
        real(run)
    lab.mp.setattr(RunResult, "compute_stats", compute_stats)
    lab.on("red.a").rules("rules: []")
    with pytest.raises(KeyboardInterrupt):
        lab.run(["red.a"])
    saved = lab.saved()
    assert not due and saved["finished_at"]
    assert (saved["stats"]["status"], saved["stats"]["status_reason"]) == (
        "stopped", "interrupted by the operator")


def test_a_save_that_ctrl_c_breaks_off_is_done_again(lab):  # noqa: F811
    real, due = Store.save, [KeyboardInterrupt()]

    def save(store):
        if store.run.finished_at and any(f.title == "Sent" for f in store.findings()) and due:
            raise due.pop()
        real(store)
    lab.mp.setattr(Store, "save", save)
    lab.mp.setattr(orchestrator, "run_alerts", lambda ctx: ctx.store.add_finding(
        module="core.notify", type="alert_sent", severity="info", target="(run)", title="Sent"))
    lab.on("red.a").rules("rules: []")
    with pytest.raises(KeyboardInterrupt):
        lab.run(["red.a"])
    assert not due and titles(lab.saved()) == ["Sent"]
    assert lab.saved()["stats"]["status"] == "complete"
