# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The run slot after a scan that was killed: its lock is gone with it, its nmap is not. A
second scan on top of that one would be two at a time; a scan that is refused for no reason
would be worse. Processes are made up here, or live in a small world of their own.
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from core import cli, readiness
from core.config import Config

REPO = Path(__file__).resolve().parents[2]
ME = os.geteuid()

NMAP = ["nmap", "-oX", "-", "192.0.2.7", "-sT"]                  # as python-nmap starts it
PING = ["nmap", "-sn", "-n", "-oX", "-", "192.0.2.0/24"]         # as the host discovery does
INIT = (["/sbin/init"], 0, 0)
SCAN = (["/venv/bin/python", "/venv/bin/sentinel", "dashboard"], 1, ME)
SHELL = (["-bash"], 60, ME)


@pytest.fixture
def proc(tmp_path, monkeypatch):
    """Makes a /proc of {process: (its command line, its parent, its user)}."""
    def make(table):
        root = tmp_path / "proc"
        for pid, (argv, parent, user) in {1: INIT, **table}.items():
            (root / str(pid)).mkdir(parents=True)
            (root / str(pid) / "cmdline").write_bytes(
                b"".join(word.encode() + b"\0" for word in argv))
            (root / str(pid) / "status").write_text(
                f"Name:\tx\nState:\tS (sleeping)\nPid:\t{pid}\nPPid:\t{parent}\n"
                f"Uid:\t{user}\t{user}\t{user}\t{user}\nGid:\t7\t7\t7\t7\n")
        (root / "uptime").write_text("1 1")
        (root / "self").symlink_to("1")
        monkeypatch.setattr(readiness, "_PROC", root)
        return root
    return make


@pytest.mark.parametrize("table", [
    {50: (NMAP, 1, ME)},
    {50: (["/usr/bin/nmap", *NMAP[1:]], 1, ME)},
    {50: (["/bin/sh", "/opt/bin/nmap", *NMAP[1:]], 1, ME)},
    {40: (["sudo", *NMAP], 1, ME), 50: (NMAP, 40, ME)},
    {40: (["sudo", *NMAP], 1, ME), 41: (["sudo", *NMAP], 40, ME), 50: (NMAP, 41, ME)},
    {39: (["timeout", "--foreground", "9", "sudo", "-n", *PING], 1, ME),
     40: (["sudo", "-n", *PING], 39, ME), 50: (PING, 40, ME)},
    {30: (["/usr/lib/systemd/systemd", "--user"], 1, ME), 50: (NMAP, 30, ME)},
    {30: ([], 1, ME), 50: (NMAP, 30, ME)},
    {50: (NMAP, 30, ME)},
], ids=["alone", "with its path", "a script", "under sudo", "and its monitor", "under timeout",
        "of a user's systemd", "its scan is just dying", "its scan is gone since"])
def test_the_nmap_of_a_dead_scan_is_found(proc, table):
    proc(table)
    found = readiness._left_over_nmap()
    assert found["pid"] == 50
    assert found["left_over"] == ("an nmap left over from an earlier scan is still running "
                                  "(process 50); it ends by itself, or stop it with kill 50")


@pytest.mark.parametrize("table", [
    {},
    {30: SCAN, 50: (NMAP, 30, ME)},
    {30: SCAN, 40: (["sudo", *NMAP], 30, 0), 50: (NMAP, 40, 0)},
    {60: SCAN, 61: SHELL, 50: (NMAP, 61, ME)},
    {60: SCAN, 61: SHELL, 40: (["sudo", *NMAP], 61, 0), 50: (NMAP, 40, 0)},
    {50: (["nmap", "-sS", "192.0.2.7"], 1, ME)},
    {50: (["nmap", "-oX", "mine.xml", "192.0.2.7"], 1, ME)},
    {50: (["nmap", "-oX", "mine.xml", "-oN", "-", "192.0.2.7"], 1, ME)},
    {50: (["nmap", "192.0.2.7", "-oX"], 1, ME)},
    {50: (["-oX", "-", "nmap"], 1, ME)},
    {50: (["masscan", "-oX", "-", "192.0.2.7"], 1, ME)},
    {50: (["sh", "-c", "nmap -oX - 192.0.2.7"], 1, ME)},
    {50: (NMAP, 0, ME)},
    {40: (NMAP, 50, ME), 50: (NMAP, 40, ME)},
], ids=["nothing", "of a scan that runs", "under its sudo", "of a shell", "of a shell, by sudo",
        "without XML", "with a file", "with a file and text", "nonsense", "the words before it",
        "another program", "words of a shell", "from outside", "a circle"])
def test_nobody_elses_nmap_is_in_the_way(proc, table):
    proc(table)
    assert readiness._left_over_nmap() is None


def test_all_of_them_are_named(proc):
    """A scan runs several at a time."""
    proc({30: SCAN, 49: (NMAP, 30, ME), 50: (NMAP, 1, ME), 52: (NMAP, 1, ME),
          51: (["sudo", *NMAP], 1, ME), 53: (NMAP, 51, ME)})
    found = readiness._left_over_nmap()
    assert found["pid"] == 50
    assert found["left_over"] == (
        "3 nmaps left over from an earlier scan are still running (processes 50, 52, 53); "
        "they end by themselves, or stop them with kill 50 52 53")


@pytest.mark.parametrize("me, users, says", [
    (1000, [1000], "with kill 50"), (1000, [0], "with sudo kill 50"), (0, [0], "with kill 50"),
    (0, [1000], "with kill 50"), (1000, [1000, 0], "with sudo kill 50 51")])
def test_the_command_to_end_it_is_one_that_works(proc, monkeypatch, me, users, says):
    proc({50 + n: (NMAP, 1, user) for n, user in enumerate(users)})
    monkeypatch.setattr(readiness.os, "geteuid", lambda: me)
    assert readiness._left_over_nmap()["left_over"].endswith(says)


def test_what_cannot_be_read_is_in_nobodys_way(proc, tmp_path, monkeypatch):
    root = proc({n: (NMAP, 1, ME) for n in range(50, 54)})
    (root / "50" / "status").unlink()                      # it ended while we looked
    (root / "51" / "status").write_text("Name:\tx\n")
    (root / "52" / "status").write_text("PPid:\tx\nUid:\t\n")
    (root / "53" / "cmdline").unlink()
    assert readiness._left_over_nmap() is None
    monkeypatch.setattr(readiness, "_PROC", tmp_path / "none")
    assert readiness._left_over_nmap() is None


def test_a_parent_that_does_not_show_itself_is_alive(proc, monkeypatch):
    """Where /proc hides the processes of other users from each other."""
    proc({30: SCAN, 50: (NMAP, 30, ME)})
    read = Path.read_bytes

    def hidden(path):
        if path.parent.name == "30":
            raise PermissionError(1, "Operation not permitted")
        return read(path)
    monkeypatch.setattr(Path, "read_bytes", hidden)
    assert readiness._left_over_nmap() is None


# --------------------------------------------------------------------------- #
# what a scan makes of it
# --------------------------------------------------------------------------- #
def test_no_scan_starts_on_top_of_it(proc, tmp_path):
    cfg, root = Config(root=tmp_path), proc({50: (NMAP, 1, ME)})
    with pytest.raises(readiness.RunBusy) as busy:
        with readiness.run_lock(cfg, "quick_recon"):
            pytest.fail("two at a time")
    assert "left over from an earlier scan" in str(busy.value) and "process 50" in str(busy.value)
    assert "another scan" not in str(busy.value)
    assert readiness.active_run(cfg) is None               # the slot is not kept for nothing
    assert readiness.ask_to_stop(cfg) is None
    (root / "50" / "cmdline").write_bytes(b"")             # it has ended
    with readiness.run_lock(cfg, "quick_recon"):
        assert readiness.active_run(cfg)["workflow"] == "quick_recon"


def test_the_scan_itself_does_not_look_again(proc, tmp_path):
    """The command line holds the slot around the engine, which takes it once more."""
    cfg = Config(root=tmp_path)
    with readiness.run_lock(cfg, "quick_recon"):
        proc({50: (NMAP, 1, ME)})
        with readiness.run_lock(cfg, "quick_recon"):
            pass


def test_a_scan_that_runs_is_named_first(proc, tmp_path):
    cfg = Config(root=tmp_path)
    busy = []

    def second():
        try:
            readiness.run_lock(cfg, "quick_recon").__enter__()
        except readiness.RunBusy as e:
            busy.append(str(e))
    with readiness.run_lock(cfg, "full_spectrum", "192.0.2.0/24"):
        proc({50: (NMAP, 1, ME)})
        t = threading.Thread(target=second)
        t.start()
        t.join(timeout=10)
    assert busy and busy[0].startswith("another scan is already running: full_spectrum on")


def test_the_command_line_says_what_to_do_about_it(proc, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_config", lambda: Config(root=tmp_path))
    monkeypatch.setattr(cli, "setup_logging", lambda **kw: None)
    monkeypatch.setattr(readiness, "feeds", lambda config: [])
    monkeypatch.setattr("core.orchestrator.run_workflow", lambda *a, **kw: pytest.fail("a scan"))
    proc({50: (NMAP, 1, ME)})
    assert cli.main(["run", "quick_recon", "--target=192.0.2.0/24"]) == cli.EXIT_BUSY
    err = capsys.readouterr().err
    assert "stop it with kill 50\n  nothing was started\n" in err
    assert "sentinel stop" not in err                      # it reaches scans, not this


_WORLD = """
import os, signal, subprocess, sys, time
from pathlib import Path
from core import readiness
from core.config import Config
root, nmap = Path(sys.argv[1]), sys.argv[2]
cfg = Config(root=root)

def start():
    try:
        with readiness.run_lock(cfg, "quick_recon"):
            return "started"
    except readiness.RunBusy as e:
        return str(e)

by_hand = subprocess.Popen(["sh", "-c", '"$0" -oX - 192.0.2.9; exit 0', nmap])
time.sleep(0.3)
print(start())
scan = subprocess.Popen([sys.executable, "-c", '''
import subprocess, sys
from pathlib import Path
from core import readiness
from core.config import Config
with readiness.run_lock(Config(root=Path(sys.argv[1])), "full_audit"):
    tool = subprocess.Popen([sys.argv[2], "-oX", "-", "192.0.2.7"])
    print(tool.pid, flush=True)
    tool.wait()
''', str(root), nmap], stdout=subprocess.PIPE, text=True)
tool = int(scan.stdout.readline())
print(start())
scan.kill()
print(start().replace(str(tool), "TOOL"))              # at once: is it seen while it dies?
scan.wait()
print(start().replace(str(tool), "TOOL"))
os.kill(tool, signal.SIGKILL)
until = time.monotonic() + 5
while os.waitpid(-1, os.WNOHANG)[0] != tool and time.monotonic() < until:
    time.sleep(0.01)
print(start())
"""


def test_with_real_processes(tmp_path):
    """In a process table of its own, where nobody else sees the leftover."""
    world = ["unshare", "-U", "-r", "-p", "-f", "--mount-proc"]
    try:
        subprocess.run([*world, "true"], check=True, capture_output=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        pytest.skip("this system gives an ordinary user no process table of its own")
    nmap = tmp_path / "nmap"
    nmap.write_text("#!/bin/sh\nsleep 100\n")
    nmap.chmod(0o755)
    begun = time.monotonic()
    done = subprocess.run([*world, sys.executable, "-c", _WORLD, str(tmp_path), str(nmap)],
                          cwd=REPO, capture_output=True, text=True, timeout=90)
    said = done.stdout.splitlines()
    left = ("an nmap left over from an earlier scan is still running (process TOOL); it ends "
            "by itself, or stop it with kill TOOL")
    assert said[0] == "started", done.stderr               # one started by hand
    assert said[1].startswith("another scan is already running: full_audit")
    assert said[2] == left or said[2].startswith("another scan is already running: full_audit")
    assert said[3:] == [left, "started"]
    assert time.monotonic() - begun < 80                   # nobody waited for the tool
