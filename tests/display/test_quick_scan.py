# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A quick scan from the panel: how it is started, and what the panel says about its end.

No program is started here. In the first part a stand-in ends as a test tells it to. In the
second one the command line and the engine are the real ones: they run in this process, in a
folder of their own, with a stand-in for the one step that would scan.
"""
from __future__ import annotations

import contextlib
import io
import os
import shutil
import signal
import subprocess
import sys
import threading
import traceback
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import cli, readiness, registry, scope as scope_mod
from core.config import Config
from core.module import Manifest, Module
from display import actions, facts as F
from display.facts import Facts
from display.model import Outcome, Request
from tests.display.fakes import MODEL, SCAN, Rig
from tests.display.test_pages import written

QUICK = Request("quick_recon", "Quick scan")

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture
def child(monkeypatch):
    """The program that is started: ``child.ends`` with this code (or raises this error)
    after it ``child.said`` something on its stderr."""
    child = SimpleNamespace(ends=0, said="", starts=[])

    class Popen:
        def __init__(self, argv, **how):
            child.starts.append((argv, how))
            if isinstance(child.ends, OSError):
                raise child.ends
            os.write(how["stderr"].fileno(), child.said.encode())

        def wait(self, timeout=None):
            if child.ends is None:
                assert timeout, "this would wait for ever"
                raise subprocess.TimeoutExpired("scan", timeout)
            return child.ends
    monkeypatch.setattr(actions.subprocess, "Popen", Popen)
    return child


# --------------------------------------------------------------------------- #
# how it is started, and every way it can end
# --------------------------------------------------------------------------- #
def test_it_is_the_projects_own_command_line_and_outlives_the_panel(config, child):
    assert actions.scan(config, QUICK) == Outcome(True, "Finished.")
    assert actions.scan(config, replace(QUICK, target="192.0.2.0/24")).ok
    (argv, how), (with_target, _) = child.starts
    assert argv == [sys.executable, "-m", "core.cli", "run", "quick_recon"]
    assert with_target == [*argv, "--target=192.0.2.0/24"]
    assert how["cwd"] == str(config.root) and how["start_new_session"] is True
    assert how["stdin"] == how["stdout"] == subprocess.DEVNULL and not how.get("shell")


@pytest.mark.parametrize("code, said, words", [
    (3, "error: another scan is already running: full_audit on 192.0.2.0/24\n  nothing was "
        "started; wait for it to finish, or stop it in the dashboard",
     "Another scan was running, so none was started."),
    (3, "error: an nmap left over from an earlier scan is still running (process 47); it ends by "
        "itself, or stop it with kill 47\n  nothing was started\n",
     "Not started: an nmap left over from an earlier scan is still running (process 47)."),
    (2, "error: the appliance is not connected to a local network; name one with --target\n",
     "Not started: the appliance is not connected to a local network."),
    (2, "error: target 192.0.2.0/24 refused: it is outside the declared scope "
        "(198.51.100.0/24). Add it to the scope, or choose a target inside it.",
     "Not started: target 192.0.2.0/24 refused: it is outside the declared scope "
     "(198.51.100.0/24)."),
    (2, "a warning\nerror: rule 'x' is broken\nmore about it\n",
     "Not started: rule 'x' is broken."),
    (2, "usage: sentinel run [-h] workflow\nsentinel run: error: argument --profile: invalid",
     actions.NOT_STARTED),
    (2, "", "Not started: no reason given."),
    (1, "Traceback (most recent call last):\n  File x\nKeyError: 'hosts'\n",
     "The scan failed (code 1). The panel's log says why."),
    (-signal.SIGKILL, "", "The system ended the scan, probably because memory ran out."),
    (137, "", "The system ended the scan, probably because memory ran out."),
    (-signal.SIGTERM, "", "The scan was stopped."), (143, "", "The scan was stopped."),
    (129, "", "The scan was stopped."),
    (130, "\ninterrupted\n", "The scan was stopped.")])
def test_every_way_it_can_end(config, child, code, said, words):
    child.ends, child.said = code, said
    assert actions.scan(config, QUICK) == Outcome(False, words)


def test_the_log_has_the_reason_that_the_panel_points_to(config, child, caplog):
    child.ends, child.said = 1, "x" * 5000 + "\nTraceback:\n  File y\nKeyError: 'hosts'\n\n"
    assert "log says why" in actions.scan(config, QUICK).text
    assert "code 1: KeyError: 'hosts'" in caplog.text and "xxx" not in caplog.text


def test_it_does_not_wait_for_ever(config, child):
    child.ends = None
    assert not actions.scan(config, QUICK, wait_s=.01).ok
    assert "still running" in actions.scan(config, QUICK, wait_s=.01).text


def test_a_program_that_cannot_be_started(config, child):
    child.ends = PermissionError(13, "Permission denied")
    assert actions.scan(config, QUICK) == Outcome(
        False, "The scan could not be started (PermissionError).")


def test_the_scan_that_the_panel_names_is_asked_to_stop_and_no_other(config):
    assert actions.stop_scan(config, "") is False                       # nothing is running
    with readiness.run_lock(config, "full_audit", "192.0.2.0/24"):
        now = readiness.active_run(config)
        assert actions.stop_scan(config, "2026-01-01T00:00:00Z") is False   # it has ended since
        assert not readiness.stop_asked(config)
        assert actions.stop_scan(config, now["started_at"]) is True
        assert readiness.stop_asked(config)


def test_a_stop_request_that_cannot_be_left_is_reported(config, monkeypatch, caplog):
    monkeypatch.setattr(actions, "ask_to_stop", lambda config: None)
    with readiness.run_lock(config, "full_audit", "192.0.2.0/24"), caplog.at_level("INFO"):
        assert actions.stop_scan(config, readiness.active_run(config)["started_at"]) is False
    assert "could not be asked" in caplog.text


def test_the_numbers_are_those_of_the_command_line():
    assert actions.EXIT_BUSY == cli.EXIT_BUSY


def test_the_command_line_says_left_over_in_these_words(monkeypatch, tmp_path):
    (tmp_path / "47").mkdir()
    (tmp_path / "47" / "cmdline").write_bytes(b"nmap\0-oX\0-\0")
    (tmp_path / "47" / "status").write_text("PPid:\t1\nUid:\t0 0 0 0\n")
    monkeypatch.setattr(readiness, "_PROC", tmp_path)
    assert "left over" in str(readiness.RunBusy(readiness._left_over_nmap()))


# --------------------------------------------------------------------------- #
# with the real command line and the real engine
# --------------------------------------------------------------------------- #
@pytest.fixture
def engine(config, monkeypatch):
    """``engine(step, available=...)``: the command that Popen is given runs here, and
    ``step(ctx)`` stands in for nmap. Everything is read from and written to a folder of
    its own."""
    for key in [k for k in os.environ if k.startswith("SENTINEL_")]:
        monkeypatch.delenv(key)
    (config.root / "workflows").mkdir()
    shutil.copy(REPO / "workflows" / "workflows.yaml", config.root / "workflows")
    real = Config.from_env.__func__

    def from_env(cls):
        cfg = real(cls)
        cfg.root = config.root
        return cfg
    monkeypatch.setattr(Config, "from_env", classmethod(from_env))
    monkeypatch.setattr(cli, "uplink_network", lambda: "192.0.2.0/24")
    monkeypatch.setattr(cli, "setup_logging", lambda **kw: None)     # it is process-wide
    monkeypatch.setattr(scope_mod, "local_ips", lambda: {"192.0.2.99"})
    monkeypatch.setattr(scope_mod, "_iface_networks", lambda: [("lan0", "192.0.2.0/24")])
    registry.discover()

    class Popen:
        """What `python -m` makes of it: a code, and an error on stderr."""
        def __init__(self, argv, *, cwd, stderr, **how):
            assert argv[1:3] == ["-m", "core.cli"] and cwd == str(config.root)
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors), contextlib.redirect_stdout(io.StringIO()):
                try:
                    self.code = cli.main(argv[3:])
                except (Exception, SystemExit):  # noqa: BLE001 - as the interpreter would
                    traceback.print_exc()
                    self.code = 1
            os.write(stderr.fileno(), errors.getvalue().encode())

        def wait(self, timeout=None):
            return self.code
    monkeypatch.setattr(actions.subprocess, "Popen", Popen)

    def scans(step, available=(True, "")):
        class StandIn(Module):
            manifest = Manifest(name="red.recon_nmap", category="red", title="Recon",
                                description="stand-in")

            def is_available(self, ctx):
                return available

            def run(self, ctx):
                step(ctx)
        monkeypatch.setitem(registry._REG, "red.recon_nmap", StandIn)
    scans(lambda ctx: ctx.store.add_asset(ip="192.0.2.8", alive=True, open_ports=[23]))
    return scans


def shown(config, outcome=None):
    """The last scan as the panel reads it, and what the Scan page then says."""
    scan = F.read_scan(Facts(config))["scan"]
    return scan, written("scan", replace(MODEL, scan=scan, outcome=outcome))


def test_a_scan_that_did_what_it_should(config, engine):
    outcome = actions.scan(config, QUICK)
    scan, page = shown(config, outcome)
    assert outcome == Outcome(True, "Finished.")
    assert (scan.status, scan.reason, scan.trouble) == ("complete", "", "") and scan.devices == 1
    assert "Finished." in page and "1 device" in page


def target_shown(config):
    return F.read_target(Facts(config))["target"]


@pytest.mark.parametrize("uplink, networks, scope, pinned, target", [
    ("192.0.2.0/24", ["192.0.2.0/24"], "", "", "192.0.2.0/24"),
    (None, ["192.0.2.0/24"], "", "", "192.0.2.0/24"),               # no way out from there
    ("192.0.2.0/24", ["192.0.2.0/24", "198.51.100.0/24"], "", "198.51.100.0/24",
     "198.51.100.0/24"),                                            # the lab is pinned
    ("192.0.2.0/24", ["192.0.2.0/24"], "192.0.2.8", "", "192.0.2.8/32")])
def test_the_panel_names_the_network_that_the_command_line_scans(
        config, engine, monkeypatch, uplink, networks, scope, pinned, target):
    """The two must never have ideas of their own about it: before the start the page shows
    what a scan without a target takes, and that is what the record says afterwards."""
    monkeypatch.setattr(cli, "uplink_network", lambda: uplink)
    monkeypatch.setattr(scope_mod, "_iface_networks", lambda: [
        (f"lan{i}", net) for i, net in enumerate(networks)])
    monkeypatch.setenv("SENTINEL_SCOPE", scope)
    monkeypatch.setenv("SENTINEL_LAB_SUBNET", pinned)
    own = Config.from_env()
    assert target_shown(own) == target
    for asked in ("", target):
        outcome = actions.scan(own, replace(QUICK, target=asked))
        assert outcome.ok, outcome
        assert shown(own)[0].target == target
        for path in own.results_dir.glob("*.json"):
            path.unlink()


def _raises(error):
    def step(ctx):
        raise error
    return step


@pytest.mark.parametrize("what, words, trouble, devices", [
    ("the disk is full", "disk is nearly full", "cut short", 0),
    ("memory is low", "memory was running low", "cut short", 0),
    ("somebody stops it", "Stopped by hand", "cut short", 0),
    ("a rule file breaks meanwhile", "Ended by an error", "failed", 0),     # exit code 2, too
    ("a step ends the engine", "Ended by an error", "failed", 0),
    ("nmap is missing", "Nothing was scanned: nmap not installed.", "failed", 0),
    ("the step fails", "Nothing was scanned: no route to the network.", "failed", 0),
    ("the step fails halfway", "Ended by an error", "failed", 1)])
def test_the_reason_is_in_the_record_and_the_page_says_only_that(config, engine, monkeypatch,
                                                                 what, words, trouble, devices):
    """The panel looks for words in the engine's reasons, so this takes the engine's."""
    rules = config.root / "workflows" / "correlations.yaml"
    if what == "the disk is full":
        monkeypatch.setattr(readiness, "_free_disk_bytes", lambda path: 5)
    elif what == "memory is low":
        monkeypatch.setattr(readiness, "_free_mem_bytes", lambda: 5)
    elif what == "a rule file breaks meanwhile":
        engine(lambda ctx: rules.write_text("rules: 5"))
    elif what == "nmap is missing":
        engine(None, available=(False, "nmap not installed"))
    elif what == "the step fails halfway":
        engine(lambda ctx: (ctx.store.add_asset(ip="192.0.2.8", alive=True), {}["hosts"]))
    else:
        engine(_raises({"somebody stops it": KeyboardInterrupt(),
                        "a step ends the engine": SystemExit("odd"),
                        "the step fails": RuntimeError("no route to the network; use -e")}[what]))
    outcome = actions.scan(config, QUICK)
    scan, page = shown(config, outcome if outcome.ok else None)
    assert words in scan.reason and (scan.trouble, scan.devices) == (trouble, devices)
    assert trouble in page and scan.reason.split()[0] in page and "Finished" not in page

    # and the panel leaves it at that, whatever the command's exit code said
    rig = Rig(config, replace(MODEL, scan=SCAN)).begin()
    monkeypatch.setattr(actions, "scan", lambda *a: outcome)
    rig.app.start(QUICK)
    rig.facts.on_refresh = lambda: setattr(rig.facts, "value", replace(rig.facts.value, scan=scan))
    rig.finish_job()
    assert rig.app.model().outcome is None and rig.app.model().scan.reason == scan.reason


def test_what_the_command_line_refuses_reaches_the_panel_without_advice_for_a_shell(
        config, engine, monkeypatch):
    """Its real messages. Nobody can type an option on five buttons. And where it has no
    answer by itself, the page names no network either."""
    said = []

    def ask(start, target="", *, networks=("192.0.2.0/24",), scope=""):
        monkeypatch.setattr(scope_mod, "_iface_networks", lambda: [
            (f"lan{i}", net) for i, net in enumerate(networks)])
        monkeypatch.setenv("SENTINEL_SCOPE", scope)
        if not target:
            assert target_shown(Config.from_env()) == "", start
        said.append((start, actions.scan(config, replace(QUICK, target=target))))
    with readiness.run_lock(config, "full_audit", "192.0.2.0/24"):
        # the lock lets its own thread in, so another one asks
        t = threading.Thread(target=ask, args=("Another scan was running", "192.0.2.0/24"))
        t.start()
        t.join(20)
    # the way out to the internet is not in a network that a scan could take
    monkeypatch.setattr(cli, "uplink_network", lambda: "")
    ask("Not started: the appliance is not connected", networks=())
    ask("Not started: the network 10.0.0.0/8 is too large", networks=("10.0.0.0/8",))
    ask("Not started: the appliance is on several networks (192.0.2.0/24, 198.51.100.0/24)",
        networks=("192.0.2.0/24", "198.51.100.0/24"))
    ask("Not started: the scope names several", scope="198.51.100.0/24,203.0.113.0/24")
    ask("Not started: target 192.0.2.0/24 refused", "192.0.2.0/24", scope="198.51.100.0/24")
    ask("Not started: SENTINEL_SCOPE is not", "192.0.2.0/24", scope="nonsense/99")
    (config.root / "workflows" / "workflows.yaml").write_text("other: {steps: [red.recon_nmap]}")
    ask("Not started: unknown", "192.0.2.0/24")
    assert len(said) == 8
    for start, outcome in said:
        assert outcome.text.startswith(start) and not outcome.ok, outcome
        assert not any(word in outcome.text for word in ("--", "pass ", "Add it", "dashboard", ";"))
        assert len(outcome.text) < 160, outcome
    assert F.read_scan(Facts(config))["scan"] is None               # and nothing was scanned
