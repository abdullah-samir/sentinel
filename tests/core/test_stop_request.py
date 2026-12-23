"""Stopping a scan from another process: the front panel, the dashboard, the command line."""
from __future__ import annotations

import json
import os
import resource
import subprocess
import sys
from pathlib import Path

import pytest

from core import readiness
from core.config import Config

REPO = Path(__file__).resolve().parents[2]

# What a scan does while it runs, in a process of its own.
_SCAN = """
import sys, time
from pathlib import Path
from core import readiness
from core.config import Config
config = Config(root=Path(sys.argv[1]))
with readiness.run_lock(config, "full_spectrum", "192.0.2.0/24"):
    print("held", flush=True)
    until = time.monotonic() + 20
    while time.monotonic() < until and not readiness.stop_asked(config):
        time.sleep(0.02)
    print("stopped" if readiness.stop_asked(config) else "never asked", flush=True)
"""


@pytest.fixture
def cfg(tmp_path):
    return Config(root=tmp_path)


@pytest.fixture
def scan(tmp_path):
    p = subprocess.Popen([sys.executable, "-c", _SCAN, str(tmp_path)], cwd=REPO, text=True,
                         stdout=subprocess.PIPE)
    try:
        assert p.stdout.readline().strip() == "held"
        yield p
    finally:
        p.kill()
        p.wait(timeout=10)


def _note(cfg) -> Path:
    return cfg.root / "data" / "state" / "run.stop"


def _notes(cfg) -> list:
    """What lies there, a link that leads nowhere included."""
    return [name for name in os.listdir(_note(cfg).parent) if "run.stop" in name]


def test_a_scan_in_another_process_can_be_asked_to_stop(cfg, scan):
    assert readiness.active_run(cfg)["stop_requested"] is False
    asked = readiness.ask_to_stop(cfg)
    assert (asked["pid"], asked["workflow"], asked["stop_requested"]) == (
        scan.pid, "full_spectrum", True)
    assert scan.stdout.readline().strip() == "stopped"
    scan.wait(timeout=10)
    assert readiness.active_run(cfg) is None
    assert _notes(cfg) == []                              # taken away with the scan


def test_everybody_sees_that_it_was_asked(cfg, scan):
    scan.send_signal(19)                                  # SIGSTOP: it cannot answer yet
    try:
        readiness.ask_to_stop(cfg)
        assert readiness.active_run(cfg)["stop_requested"] is True
        assert readiness.stop_asked(cfg) is False         # not THIS process's scan
    finally:
        scan.send_signal(18)


def test_without_a_scan_there_is_nothing_to_ask(cfg):
    assert readiness.ask_to_stop(cfg) is None and not _note(cfg).parent.exists()
    with readiness.run_lock(cfg, "quick_recon"):
        pass
    assert readiness.ask_to_stop(cfg) is None and _notes(cfg) == []


def _leave(cfg, kind: str, text: str) -> None:
    if kind == "link":
        os.symlink(text.encode("latin-1"), _note(cfg))
    else:
        _note(cfg).write_text(text, encoding="latin-1")


@pytest.mark.parametrize("kind", ["link", "file"])
@pytest.mark.parametrize("left", [
    json.dumps([1, "2026-01-01T00:00:00Z", 1]), json.dumps([1, "2026-01-01T00:00:00Z"]),
    json.dumps({"pid": 1, "started_at": "2026-01-01T00:00:00Z"}), "{", "[]", "null", "7", "\xff"])
def test_a_note_for_another_scan_stops_nothing(cfg, kind, left):
    _note(cfg).parent.mkdir(parents=True)
    _leave(cfg, kind, left)
    with readiness.run_lock(cfg, "quick_recon"):
        assert readiness.stop_asked(cfg) is False and _notes(cfg) == []
        _leave(cfg, kind, left)                                       # or one that comes late
        assert readiness.stop_asked(cfg) is False
        assert readiness.active_run(cfg)["stop_requested"] is False
        assert readiness.ask_to_stop(cfg) and readiness.stop_asked(cfg) is True


@pytest.mark.parametrize("times", ['"x"', "null", "[1]", "1e999"])
def test_a_note_that_makes_no_sense_stops_nothing(cfg, times):
    with readiness.run_lock(cfg, "quick_recon"):
        run = readiness.active_run(cfg)
        _leave(cfg, "link", f'[{run["pid"]}, "{run["started_at"]}", {times}]')
        assert readiness.stop_requests(cfg) == 0 and readiness.stop_asked(cfg) is False
        assert readiness.active_run(cfg)["stop_requested"] is False


def test_each_request_counts_and_only_for_this_scan(cfg):
    """Whoever asks again means it: a scan that waits for room on a full disk gives up then."""
    with readiness.run_lock(cfg, "quick_recon"):
        assert readiness.stop_requests(cfg) == 0
        for n in (1, 2, 3):
            assert readiness.ask_to_stop(cfg)["stop_requested"] is True
            assert readiness.stop_requests(cfg) == n and readiness.stop_asked(cfg) is True
        assert readiness.active_run(cfg)["stop_requested"] is True
    assert readiness.stop_requests(cfg) == 0
    with readiness.run_lock(cfg, "quick_recon"):
        assert readiness.stop_requests(cfg) == 0


def test_a_scan_can_be_stopped_on_a_full_disk(cfg):
    """That is where somebody wants to. Here no file can take a single byte."""
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    with readiness.run_lock(cfg, "quick_recon"):
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, hard))
        try:
            with pytest.raises(OSError):
                (cfg.root / "other").write_text("x")
            asked = readiness.ask_to_stop(cfg)
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
        assert asked and readiness.stop_asked(cfg) is True


def test_a_link_in_its_place_is_replaced_not_followed(cfg, tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep me")
    with readiness.run_lock(cfg, "quick_recon"):
        _note(cfg).symlink_to(victim)
        assert readiness.stop_asked(cfg) is False
        assert readiness.ask_to_stop(cfg) and readiness.stop_asked(cfg) is True
        assert os.readlink(_note(cfg)) != str(victim) and _notes(cfg) == ["run.stop"]
    assert victim.read_text() == "keep me" and _notes(cfg) == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root may write everywhere")
def test_a_note_that_cannot_be_written_is_said_not_raised(cfg, caplog):
    with readiness.run_lock(cfg, "quick_recon"):
        folder = _note(cfg).parent
        folder.chmod(0o500)
        try:
            assert readiness.ask_to_stop(cfg) is None
        finally:
            folder.chmod(0o700)
    assert "could not be asked to stop" in caplog.text


# --- the scan says which result file is its own -----------------------------

def test_the_running_scan_names_its_result_for_everybody(cfg):
    readiness.name_run(cfg, "nobody-holds-the-slot")       # no slot, nothing to write in
    assert readiness.active_run(cfg) is None
    with readiness.run_lock(cfg, "quick_recon", "192.0.2.0/24"):
        before = readiness.active_run(cfg)
        assert before["run_id"] == ""                      # it has none yet
        readiness.name_run(cfg, "20260101T000000_quick_recon_abc123")
        now = readiness.active_run(cfg)
        assert now == {**before, "run_id": "20260101T000000_quick_recon_abc123",
                       "elapsed": now["elapsed"]}
        assert readiness.ask_to_stop(cfg) and readiness.stop_asked(cfg)     # still the same scan
    assert readiness.active_run(cfg) is None
    with readiness.run_lock(cfg, "quick_recon"):
        assert readiness.active_run(cfg)["run_id"] == ""   # not the last one's


def test_signing_again_never_leaves_a_moment_without_a_name(cfg, monkeypatch):
    """Whoever asks the scan to stop reads its process number from this note."""
    seen = []
    with readiness.run_lock(cfg, "quick_recon"):
        cut = os.ftruncate
        monkeypatch.setattr(readiness.os, "ftruncate", lambda fd, size: (
            seen.append(readiness.active_run(cfg)), cut(fd, size), seen.append(
                readiness.active_run(cfg))))
        readiness.name_run(cfg, "a-long-name-for-a-run")
        readiness.name_run(cfg, "short")                   # a rest of the longer one follows it
        monkeypatch.undo()
    assert [s["pid"] for s in seen] == [os.getpid()] * 4
    assert [s["run_id"] for s in seen] == ["a-long-name-for-a-run"] * 2 + ["short"] * 2


def test_the_engine_names_the_run_before_its_file_exists(cfg, monkeypatch):
    from core import orchestrator
    seen = []

    class Seen(orchestrator.Store):
        def save(self):
            seen.append((self.path.exists(), readiness.active_run(cfg)["run_id"], self.run.run_id))
            super().save()
    monkeypatch.setattr(orchestrator, "Store", Seen)
    (cfg.root / "workflows").mkdir()
    (cfg.root / "workflows" / "workflows.yaml").write_text("nothing_much: {steps: [ml.detector_template]}\n")
    store = orchestrator.run_workflow("nothing_much", None, cfg)
    assert seen[0] == (False, store.run.run_id, store.run.run_id)
    assert {named for _, named, _ in seen} == {store.run.run_id}
