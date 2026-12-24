# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Updates as jobs (core/updates.py): one at a time, never a tool replaced beside a scan, and a
result that can still be read when everything that was running is gone.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import readiness, updates
from core.config import Config

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture
def config(tmp_path):
    return Config(root=tmp_path)


# Another process that does a job until it is told to go on; sys.argv: root, kind.
_WORKER = """
import sys
from pathlib import Path
from core import updates
from core.config import Config
with updates.job(Config(root=Path(sys.argv[1])), sys.argv[2], "A job") as now:
    now.plan([("a", "Tool A", "release"), ("b", "Tool B", "apt")])
    now.step("a", "running")
    print("at work", flush=True)
    sys.stdin.readline()
    now.step("a", "done")
    now.end(True, "Good.")
"""


@pytest.fixture
def worker(config):
    started = []

    def start(kind="update"):
        p = subprocess.Popen([sys.executable, "-c", _WORKER, str(config.root), kind], cwd=REPO,
                             text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        started.append(p)
        assert p.stdout.readline().strip() == "at work"
        return p
    yield start
    for p in started:
        p.kill()
        p.communicate(timeout=10)


@pytest.fixture
def root_at_work(tmp_path, monkeypatch):
    """Root's program as others see it: switch it on and off. They cannot open its lock."""
    import fcntl
    run = tmp_path / "run"
    run.mkdir()
    monkeypatch.setattr(updates, "ROOT_RUN", run)
    held = []

    def switch(on):
        if on:
            held.append(os.open(run / "lock", os.O_RDWR | os.O_CREAT))
            fcntl.flock(held[0], fcntl.LOCK_EX)
            os.chmod(run / "lock", 0)
        else:
            os.close(held.pop())
    yield SimpleNamespace(switch=switch, run=run)
    for fd in held:
        os.close(fd)


# --------------------------------------------------------------------------- #
# a job, its record and its output
# --------------------------------------------------------------------------- #
def test_a_job_leaves_its_result_and_its_output(config, capsys):
    assert updates.view(config, "update") is None
    with updates.job(config, "update", "Update of the tools") as now:
        now.plan([("a", "Tool A", "release")])
        print("fetching")
        print("a warning", file=sys.stderr)
        seen = updates.view(config, "update")
        assert seen["state"] == "running" and seen["elapsed"] >= 0
        assert seen["steps"][0]["state"] == "waiting"
        assert updates.running(config)["pid"] == os.getpid()
        now.step("a", "done", **{"from": "1", "to": "2"})
        now.end(True, "Updated.")
    seen = updates.view(config, "update")
    assert (seen["state"], seen["message"], seen["elapsed"]) == ("done", "Updated.", None)
    assert seen["finished_at"] and seen["output"] == "fetching\na warning\n"
    assert seen["steps"][0]["from"] == "1" and seen["steps"][0]["to"] == "2"
    assert updates.running(config) is None
    out = capsys.readouterr()
    assert out.out == "fetching\n" and out.err == "a warning\n"             # as without a job
    assert (updates.folder(config) / "update.json").stat().st_mode & 0o077 == 0


def test_a_job_that_breaks_has_failed_and_says_why(config):
    with pytest.raises(ValueError):
        with updates.job(config, "check", "Check"):
            raise ValueError("the reason")
    seen = updates.view(config, "check")
    assert seen["state"] == "failed" and "the reason" in seen["message"]
    with updates.job(config, "check", "Check"):
        pass
    assert updates.view(config, "check")["state"] == "failed"               # it never said


def test_the_output_does_not_fill_the_disk(config, monkeypatch):
    monkeypatch.setattr(updates, "_MAX_LOG", 2000)
    with updates.job(config, "check", "Check") as now:
        for i in range(500):
            print(f"line {i}")
        now.end(True, "")
    assert (updates.folder(config) / "check.log").stat().st_size <= 2100
    output = updates.view(config, "check")["output"]
    assert output.startswith("[...]\nline ") and output.endswith("line 499\n")


def test_a_job_that_ends_while_somebody_looks_was_not_cut_short(config, monkeypatch):
    held = updates.job(config, "check", "Check")
    held.__enter__().end(True, "Good.")
    real = updates.running

    def running(config):
        if held.gen.gi_frame is not None:                          # between the two looks
            held.__exit__(None, None, None)
        return real(config)
    monkeypatch.setattr(updates, "running", running)
    seen = updates.view(config, "check")
    assert (seen["state"], seen["message"], seen["elapsed"]) == ("done", "Good.", None)


def test_a_folder_that_cannot_be_written(config):
    updates.folder(config).parent.mkdir(parents=True)
    updates.folder(config).write_text("not a folder")
    with pytest.raises(updates.Busy, match="cannot be written"):
        with updates.job(config, "check", "Check"):
            pass


def test_a_record_that_makes_no_sense_is_none(config):
    updates.folder(config).mkdir(parents=True)
    for text in ("", "[]", "{", '{"started_at": "x"}', '{"steps": []}'):
        (updates.folder(config) / "data.json").write_text(text)
        assert updates.view(config, "data") is None


# --------------------------------------------------------------------------- #
# one at a time, and never beside a scan
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("kind", updates.KINDS)
def test_no_job_beside_another(config, worker, kind):
    p = worker("data")
    with pytest.raises(updates.Busy, match="an update of the downloaded data is running"):
        with updates.job(config, kind, "x"):
            pass
    assert "is running" in updates.refusal(config, kind)
    p.communicate("go on\n", timeout=10)
    assert updates.refusal(config, kind) == ""


def test_no_scan_while_a_tool_is_replaced(config, worker):
    p = worker("update")
    with pytest.raises(readiness.RunBusy, match="the tools are being updated"):
        with readiness.run_lock(config, "quick_recon", ""):
            pass
    assert readiness.active_run(config) is None                  # the try left nothing behind
    p.communicate("go on\n", timeout=10)
    with readiness.run_lock(config, "quick_recon", ""):
        pass


@pytest.mark.parametrize("kind", ["check", "data"])
def test_a_look_for_updates_and_a_refresh_let_scans_start(config, worker, kind):
    worker(kind)
    with readiness.run_lock(config, "quick_recon", ""):
        assert readiness.active_run(config)


def test_no_tool_is_replaced_while_a_scan_runs(config):
    with readiness.run_lock(config, "quick_recon", "192.0.2.0/24"):
        with pytest.raises(updates.Busy, match="A scan is running.*quick_recon"):
            with updates.job(config, "update", "x"):
                pass
        assert updates.running(config) is None
        assert "A scan is running" in updates.refusal(config, "data")
        with updates.job(config, "check", "x") as now:           # only asks the internet
            now.end(True, "")
    assert updates.view(config, "update") is None                # the refused one left no trace


def test_no_scan_and_no_update_while_the_system_updates_a_tool(config, root_at_work):
    root_at_work.switch(True)
    with pytest.raises(readiness.RunBusy, match="still updating a tool"):
        with readiness.run_lock(config, "quick_recon", ""):
            pass
    assert "still busy" in updates.refusal(config, "update")
    assert updates.refusal(config, "check") == ""
    root_at_work.switch(False)
    assert updates.refusal(config, "update") == ""


def test_what_root_has_not_finished_is_known_when_it_is_not_at_work(root_at_work, tmp_path,
                                                                    monkeypatch):
    monkeypatch.setattr(updates, "ROOT_STATE", tmp_path)
    assert updates.root_unfinished() == {}
    noted = {"suricata": {"rights": {}, "services": ["suricata.service"]}}
    (tmp_path / "begun.json").write_text(json.dumps(noted))
    root_at_work.switch(True)                      # it is just being done
    assert updates.root_unfinished() == {}
    root_at_work.switch(False)
    assert updates.root_unfinished() == noted


def test_of_a_scan_and_an_update_that_begin_together_only_one_works(config):
    """Each takes its own lock first and looks at the other's then."""
    at_work, both, go = [], [], threading.Barrier(2)

    def work(enter):
        for _ in range(25):
            go.wait()
            try:
                with enter():
                    at_work.append(1)
                    if len(at_work) > 1:
                        both.append(1)
                    time.sleep(0.002)
                    at_work.pop()
            except (updates.Busy, readiness.RunBusy):
                pass
    import contextlib

    @contextlib.contextmanager
    def update():
        with updates._lock(config, "update"):
            if updates.refusal(config, "update", holding=True):
                raise updates.Busy("")
            yield
    threads = [threading.Thread(target=work, args=(enter,)) for enter in (
        update, lambda: readiness.run_lock(config, "quick_recon", ""))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert both == []


def test_not_on_a_full_disk(config, monkeypatch):
    monkeypatch.setattr(readiness, "_free_disk_bytes", lambda path: 100e6)
    assert "too full: 100 MB are free" in updates.refusal(config, "update")
    with pytest.raises(updates.Busy, match="too full"):
        with updates.job(config, "update", "x"):
            pass


# --------------------------------------------------------------------------- #
# cut short
# --------------------------------------------------------------------------- #
def test_a_killed_job_is_recognised(config, worker):
    p = worker()
    assert updates.view(config, "update")["state"] == "running"
    p.kill()
    p.wait(timeout=10)
    seen = updates.view(config, "update")
    assert seen["state"] == "interrupted" and seen["elapsed"] is None
    assert "its program was ended" in seen["message"] and "Start it again" in seen["message"]
    assert [s["state"] for s in seen["steps"]] == ["interrupted", "waiting"]
    assert updates.refusal(config, "update") == ""


def test_a_power_cut_is_recognised(config, worker, monkeypatch):
    p = worker()
    p.kill()
    p.wait(timeout=10)
    monkeypatch.setattr(updates, "boot_id", lambda: "the next one")
    assert "restarted or lost its power" in updates.view(config, "update")["message"]


def _cut_short_during(config, monkeypatch, *steps):
    with pytest.raises(KeyboardInterrupt):
        with updates.job(config, "update", "x") as now:
            now.plan([(name, name.upper(), "apt") for name, _ in steps])
            for name, state in steps:
                now.step(name, state)
            raise KeyboardInterrupt


def test_what_root_has_begun_goes_on_without_us(config, root_at_work, monkeypatch):
    _cut_short_during(config, monkeypatch, ("nmap", "running"))
    root_at_work.switch(True)
    seen = updates.view(config, "update")
    assert seen["state"] == "running" and "The system is finishing it" in seen["message"]
    root_at_work.switch(False)
    said = {"started_at": seen["steps"][0]["started_at"], "finished_at": "2099-01-01T00:00:00Z",
            "ok": True, "message": "Updated.", "from": "1", "to": "2"}
    (root_at_work.run / "nmap.json").write_text(json.dumps(said))
    seen = updates.view(config, "update")
    assert seen["state"] == "done" and seen["steps"][0]["to"] == "2"
    (root_at_work.run / "nmap.json").write_text(json.dumps({**said, "ok": False,
                                                            "message": "The disk is too full."}))
    seen = updates.view(config, "update")
    assert seen["state"] == "failed" and "Not updated: NMAP" in seen["message"]
    assert seen["steps"][0]["why"] == "The disk is too full."
    # an older result of the same tool says nothing about this update
    (root_at_work.run / "nmap.json").write_text(
        json.dumps({**said, "started_at": "2001-01-01T00:00:00Z"}))
    assert updates.view(config, "update")["state"] == "interrupted"


# --------------------------------------------------------------------------- #
# starting one from the dashboard
# --------------------------------------------------------------------------- #
def _start(config, code, kind="update", names=("nmap",), **how):
    return updates.start(config, kind, names, argv=[sys.executable, "-c", code, str(config.root)],
                         **how)


@pytest.fixture
def in_repo(config, monkeypatch):
    """The made-up appliance runs this code."""
    monkeypatch.setenv("PYTHONPATH", str(REPO))


def test_a_job_is_started_as_a_process_of_its_own(config, in_repo):
    said = _start(config, _WORKER.replace("sys.argv[2]", "'update'"))
    assert said == updates.Started(True)
    deadline = time.monotonic() + 20
    while updates.view(config, "update")["state"] == "running" and time.monotonic() < deadline:
        time.sleep(0.05)
    seen = updates.view(config, "update")
    assert seen["state"] == "done" and seen["output"] == "at work\n"


def test_the_page_learns_why_a_job_did_not_begin(config, in_repo):
    said = _start(config, "import sys; print('error: do this without sudo'); sys.exit(2)")
    assert said == updates.Started(False, "It was not started: do this without sudo")
    said = _start(config, "print('error: The disk is too full.')")
    assert said == updates.Started(False, "The disk is too full.")
    assert not _start(config, "").ok
    said = _start(config, "import time; time.sleep(5)", wait_s=0.2)
    assert not said.ok and "has not begun yet" in said.message
    said = updates.start(config, "update", ["nmap"], argv=["/nowhere/to/be/found"])
    assert not said.ok and "FileNotFoundError" in said.message


def test_what_is_started(config, monkeypatch):
    starts = []

    class Popen:
        pid = 47

        def __init__(self, argv, **how):
            starts.append((argv, how))
            updates.write_json(updates.folder(config) / f"{kind}.json", {"pid": 47})

        def poll(self):
            return None

        def wait(self):
            return 0
    monkeypatch.setattr(updates.subprocess, "Popen", Popen)
    me = ["nice", "-n", "10", sys.executable, "-m", "core.cli"]
    for kind, names, argv in (("update", ["nmap", "zeek"], ["tools", "--update", "nmap", "zeek"]),
                              ("update", ["all"], ["tools", "--update", "all"]),
                              ("check", ["x"], ["tools", "--check"]),
                              ("data", [], ["feeds", "--update"])):
        (updates.folder(config) / f"{kind}.json").unlink(missing_ok=True)
        assert updates.start(config, kind, names).ok
        assert starts[-1][0] == me + argv
        how = starts[-1][1]
        assert how["cwd"] == str(config.root) and how["start_new_session"] is True
        assert how["stdin"] == subprocess.DEVNULL and not how.get("shell")


@pytest.mark.parametrize("kind, names", [
    ("update", []), ("update", ["nothing"]), ("update", ["all", "nmap"]),
    ("update", ["--check"]), ("update", ["nmap; reboot"]), ("reboot", [])])
def test_nothing_else_can_be_started(config, monkeypatch, kind, names):
    monkeypatch.setattr(updates.subprocess, "Popen", lambda *a, **k: pytest.fail("started"))
    assert updates.start(config, kind, names) == updates.Started(False, "There is no such tool.")


def test_a_refused_job_is_not_started(config, monkeypatch):
    with readiness.run_lock(config, "quick_recon", ""):
        monkeypatch.setattr(updates.subprocess, "Popen", lambda *a, **k: pytest.fail("started"))
        said = updates.start(config, "update", ["nmap"])
    assert not said.ok and "A scan is running" in said.message


# --------------------------------------------------------------------------- #
# may tools be updated that need root?
# --------------------------------------------------------------------------- #
@pytest.fixture
def installed(tmp_path, monkeypatch):
    """Root's program and its unit are there, and belong to root as far as os.stat says."""
    program, unit = tmp_path / "program", tmp_path / "unit"
    for path in (program, unit):
        path.write_text("x")
        path.chmod(0o644)
    monkeypatch.setattr(updates, "ROOT_PROGRAM", program)
    monkeypatch.setattr(updates, "ROOT_UNIT", unit)
    owner, real = {"uid": 0}, os.stat

    def stat(path, *a, **k):
        st = real(path, *a, **k)
        if path not in (program, unit):
            return st
        return SimpleNamespace(st_uid=owner["uid"], st_mode=st.st_mode, st_mtime_ns=st.st_mtime_ns)
    monkeypatch.setattr(updates.os, "stat", stat)
    return SimpleNamespace(program=program, unit=unit, owner=owner)


@pytest.fixture
def dashboard(tmp_path, monkeypatch):
    """This process belongs to the dashboard's service; systemd answers with `says`."""
    group = tmp_path / "cgroup"
    group.write_text("0::/system.slice/sentinel-dashboard.service\n")
    monkeypatch.setattr(updates, "_CGROUP", group)
    systemd = SimpleNamespace(says=(0, ""), asked=[])

    def run(argv, **how):
        systemd.asked.append(argv)
        code, text = systemd.says
        return SimpleNamespace(returncode=code, stderr=text, stdout="")
    monkeypatch.setattr(updates.subprocess, "run", run)
    return systemd


def test_not_set_up_is_said_with_the_way_to_do_it():
    said = updates.permission()
    assert said.ready is False and "deploy/README.md" in said.why
    text = (REPO / "deploy" / "README.md").read_text(encoding="utf-8")
    assert "## Updating the tools" in text


def test_the_dashboard_tries_whether_it_may(installed, dashboard):
    assert updates.permission(ask=False).ready is None and dashboard.asked == []
    assert updates.permission() == updates.Permission(True)
    assert dashboard.asked == [["systemctl", "--no-ask-password", "start",
                                "sentinel-tool-update@check.service"]]
    updates.permission()
    assert updates.permission(ask=False).ready and len(dashboard.asked) == 1       # remembered
    os.utime(installed.unit, ns=(1, 1))
    assert updates.permission(ask=False).ready is None                 # it was installed anew


def test_an_old_answer_is_shown_until_the_new_one_is_there(installed, dashboard):
    assert not updates.permission_is_old()
    updates.permission()
    updates._asked["at"] -= 2 * updates._YES_S
    dashboard.says = (4, "Access denied")
    assert updates.permission(ask=False).ready and updates.permission_is_old()
    assert not updates.permission().ready and not updates.permission_is_old()
    updates._asked["at"] -= 2 * updates._NO_S
    installed.program.unlink()                                     # taken away: nothing to ask
    assert updates.permission(ask=False).why == updates.NOT_SET_UP
    assert not updates.permission_is_old()


def test_a_missing_rule_is_named(installed, dashboard):
    dashboard.says = (4, "Failed to start x.service: Interactive authentication required.")
    said = updates.permission()
    assert said.ready is False and "the rule for it is missing" in said.why
    dashboard.says = (1, "Job for x.service failed.")
    updates._asked.clear()
    assert "journalctl -u sentinel-tool-update@check.service" in updates.permission().why


def test_a_program_that_others_can_write_is_not_used(installed, dashboard):
    installed.program.chmod(0o666)
    assert not updates.permission().ready
    installed.program.chmod(0o755)
    installed.owner["uid"] = 1000
    assert "must belong to root" in updates.permission().why and dashboard.asked == []


def test_outside_the_dashboard_only_at_a_terminal(installed, tmp_path, monkeypatch):
    monkeypatch.setattr(updates, "_CGROUP", tmp_path / "none")
    monkeypatch.setattr(updates.subprocess, "run", lambda *a, **k: pytest.fail("asked"))
    monkeypatch.setattr(updates.sys, "stdin", SimpleNamespace(isatty=lambda: False))
    assert not updates.permission().ready
    monkeypatch.setattr(updates.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    assert updates.permission().ready


# --------------------------------------------------------------------------- #
# the daily update
# --------------------------------------------------------------------------- #
_ARGV = "ExecStart={{ path=/x/sentinel ; argv[]=/x/sentinel {} ; ignore_errors=no ; pid=0 }}\n"
_FEEDS = _ARGV.format("feeds --update --older-than 6")


@pytest.mark.parametrize("says, seen", [
    ("NextElapseUSecRealtime=Fri 2026-12-25 02:32:31 UTC\nLoadState=loaded\nActiveState=active\n\n"
     + _ARGV.format("tools --check") + _FEEDS + "LoadState=loaded\nActiveState=inactive\n",
     {"installed": True, "active": True, "next": "2026-12-25T02:32:31Z", "tools": True}),
    ("NextElapseUSecRealtime=\nLoadState=loaded\nActiveState=inactive\n\n"     # an older one
     + _FEEDS + "LoadState=loaded\nActiveState=active\n",
     {"installed": True, "active": False, "next": "", "tools": False}),
    ("LoadState=not-found\nActiveState=inactive\n\nLoadState=not-found\nActiveState=inactive\n",
     {"installed": False, "active": False, "next": "", "tools": False}),
    ("", {})])
def test_when_the_daily_update_runs_next_and_what_it_does(monkeypatch, says, seen):
    monkeypatch.setattr(updates.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=says))
    assert updates.daily() == seen
