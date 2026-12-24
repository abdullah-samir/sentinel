# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The command line in Scan Engine v5, and the deploy files that go with it.

A run started in a shell is the run the dashboard would start (settings, depth, one run
slot); the downloaded data has an age and one command that refreshes it; the backup holds
what a rebuild needs. Nothing here touches the real appliance: every test has a root, a
home and an environment of its own, tools are stand-ins, and nothing is sent anywhere.
"""
from __future__ import annotations

import configparser
import errno
import io
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import threading
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import cli, readiness, registry
from core import scope as scope_mod
from core.config import Config, load_env_file, read_env_file
from core.enrichment import PROFILES
from core.schema import RunResult, utcnow_iso
from core.store import Store

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture
def root(tmp_path, monkeypatch):
    """An appliance of its own on 192.0.2.0/24: no SENTINEL_* setting, no state and no
    network of the real one."""
    for key in [k for k in os.environ if k.startswith("SENTINEL_")]:
        monkeypatch.delenv(key)
    (tmp_path / "workflows").mkdir()
    shutil.copy(REPO / "workflows" / "workflows.yaml", tmp_path / "workflows")
    (tmp_path / "deploy").mkdir()
    real = Config.from_env.__func__

    def from_env(cls):
        cfg = real(cls)
        cfg.root = tmp_path
        return cfg
    monkeypatch.setattr(Config, "from_env", classmethod(from_env))
    monkeypatch.setattr(cli, "uplink_network", lambda: "192.0.2.0/24")
    monkeypatch.setattr(scope_mod, "_iface_networks", lambda: [("eth0", "192.0.2.0/24")])
    monkeypatch.setattr(scope_mod, "_uplink_iface", lambda: "eth0")
    monkeypatch.setattr(scope_mod, "local_ips", lambda: {"192.0.2.99"})
    monkeypatch.setattr(cli, "setup_logging", lambda **kw: None)     # it is process-wide
    return tmp_path


def _env_file(root, text):
    (root / "deploy" / "sentinel.env").write_text(text, encoding="utf-8")


def _save_settings(root, **settings):
    (root / "data").mkdir(exist_ok=True)
    (root / "data" / "dashboard_settings.json").write_text(json.dumps(settings),
                                                           encoding="utf-8")


@pytest.fixture
def started(root, monkeypatch):
    """The runs that reach the orchestrator, instead of a scan."""
    calls = []
    state = SimpleNamespace(calls=calls, stats={})

    def run_workflow(workflow, target, *, config, authorized, options, should_stop):
        calls.append(SimpleNamespace(workflow=workflow, target=target, config=config,
                                     options=options, env=dict(os.environ)))
        run = RunResult(run_id=f"run{len(calls)}", workflow=workflow, target=target,
                        started_at=utcnow_iso())
        run.stats = {"status": "complete", **state.stats}
        run.compute_stats()
        store = Store(run, config.results_dir / f"{run.run_id}.json")
        store.save()
        return store
    monkeypatch.setattr("core.orchestrator.run_workflow", run_workflow)
    return state


# --------------------------------------------------------------------------- #
# the settings a command runs with
# --------------------------------------------------------------------------- #
def test_the_env_file_is_read_as_systemd_reads_it(tmp_path):
    f = tmp_path / "sentinel.env"
    f.write_text("# SENTINEL_A=comment\n; SENTINEL_B=comment\n\nSENTINEL_PLAIN=/opt/x y\n"
                 "SENTINEL_TWICE=1\nSENTINEL_TWICE=2\n  SENTINEL_QUOTED = \"a \\\"b\\\" #c\"\n"
                 "export SENTINEL_EXPORTED='it''s'\nSENTINEL_EMPTY=\nPATH=/evil\n"
                 "SENTINEL_URL=https://example.invalid/?a=b#c\nnonsense\n", encoding="utf-8")
    assert read_env_file(f) == {
        "SENTINEL_PLAIN": "/opt/x y", "SENTINEL_TWICE": "2", "SENTINEL_QUOTED": 'a "b" #c',
        "SENTINEL_EXPORTED": "it''s", "SENTINEL_EMPTY": "",
        "SENTINEL_URL": "https://example.invalid/?a=b#c"}
    assert read_env_file(tmp_path / "missing.env") == {}


def test_the_real_environment_wins_even_when_it_is_empty(root, monkeypatch):
    _env_file(root, "SENTINEL_ZEEK_PATH=/file/zeek\nSENTINEL_SCOPE=192.0.2.0/24\n"
                    "SENTINEL_TLSX_PATH=/file/tlsx\n")
    monkeypatch.setenv("SENTINEL_ZEEK_PATH", "/real/zeek")
    monkeypatch.setenv("SENTINEL_SCOPE", "")
    monkeypatch.setenv("SENTINEL_TLSX_PATH", "to be restored by monkeypatch")
    monkeypatch.delenv("SENTINEL_TLSX_PATH")
    assert load_env_file(root) == ["SENTINEL_TLSX_PATH"]
    cfg = Config.from_env()
    assert (cfg.zeek_path, cfg.tlsx_path, cfg.scope) == ("/real/zeek", "/file/tlsx", [])


def test_the_example_settings_are_explained_and_show_the_defaults(root, monkeypatch, tmp_path):
    """Whoever takes the "#" away from a line gets what it says, not a surprise."""
    from core.hardware import st7735
    text = (REPO / "deploy" / "sentinel.env.example").read_text(encoding="utf-8")
    lines = text.splitlines()
    for above, line in zip(lines, lines[1:]):
        if re.match(r"#?SENTINEL_", line):
            assert re.match(r"# (?!---)|#SENTINEL_", above), f"not explained: {line}"
            assert not (line.startswith("#SENTINEL_") and "_PATH=" in line
                        and above.startswith("#SENTINEL_")), f"no line of its own: {line}"
    shown = read_env_file(_write(tmp_path / "all.env", re.sub(r"(?m)^#(?=SENTINEL_)", "", text)))
    assert {"SENTINEL_SCOPE", "SENTINEL_NUCLEI_PATH", "SENTINEL_ESP_BRIDGE",
            "SENTINEL_PANEL_READONLY", "SENTINEL_TFT_SPEED_HZ"} <= set(shown)
    defaults = Config.from_env()
    for name, value in shown.items():
        if not re.search(r"_(SCOPE|PATH|URL)$", name):        # those are only examples
            monkeypatch.setenv(name, value)
    assert Config.from_env() == defaults and st7735.speed_from_env() == st7735.SPEED_HZ
    monkeypatch.setenv("SENTINEL_SCOPE", shown["SENTINEL_SCOPE"])
    assert Config.from_env().scope == [shown["SENTINEL_SCOPE"]]


def test_a_command_has_the_service_settings_for_as_long_as_it_runs(root, monkeypatch):
    _env_file(root, "SENTINEL_NUCLEI_PATH=/opt/pd/nuclei\nSENTINEL_DASH_SHELL=1\n")
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    seen = {}

    def command(args):
        seen.update(os.environ, nuclei=Config.from_env().nuclei_path)
        return 0
    monkeypatch.setattr(cli, "cmd_workflows", command)
    assert cli.main(["workflows"]) == 0
    assert seen["nuclei"] == "/opt/pd/nuclei"
    # airodump-ng and iw are in directories that not every shell has on its PATH
    assert seen["PATH"] == "/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin"
    # the dashboard's switches belong to the service, whatever command runs
    assert "SENTINEL_DASH_SHELL" not in seen
    assert "SENTINEL_NUCLEI_PATH" not in os.environ and os.environ["PATH"] == "/usr/bin:/bin"


@pytest.mark.parametrize("command", ["dashboard", "dashboard-setpass"])
def test_the_dashboard_is_configured_by_its_service_alone(root, monkeypatch, command):
    # Started by hand it must not pick up more than before: the web terminal is a switch in
    # that very file (owner decision: its availability does not change).
    _env_file(root, "SENTINEL_DASH_SHELL=1\nSENTINEL_NUCLEI_PATH=/opt/pd/nuclei\n")
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    before, seen = dict(os.environ), {}
    monkeypatch.setattr(cli, "cmd_" + command.replace("-", "_"),
                        lambda args: seen.update(os.environ) or 0)
    assert cli.main([command]) == 0
    assert seen == before


def test_saved_settings_apply_and_the_environment_beats_them(root, started, monkeypatch):
    _save_settings(root, authorized_lab=False, nmap_privileged=True, nmap_timing="3",
                   wifi_iface="wlan9")
    _env_file(root, "SENTINEL_NMAP_TIMING=2\n")
    assert cli.main(["run", "quick_recon", "--target", "192.0.2.7"]) == 0
    cfg = started.calls[0].config
    assert cfg.authorized_lab is False and cfg.nmap_privileged is True
    assert cfg.wifi_iface == "wlan9"
    assert cfg.nmap_timing == "2"                      # the env file pins it, as in the service
    monkeypatch.setenv("SENTINEL_AUTHORIZED_LAB", "1")
    assert cli.main(["run", "quick_recon", "--target", "192.0.2.7", "--timing", "1"]) == 0
    cfg = started.calls[1].config
    assert cfg.authorized_lab is True and cfg.nmap_timing == "1"      # a flag beats them all


def test_a_shell_user_is_told_that_lab_authorization_is_off(root, started, capsys):
    _save_settings(root, authorized_lab=False)
    cli.main(["run", "quick_recon"])
    assert "lab authorization is off" in capsys.readouterr().out


# --------------------------------------------------------------------------- #
# how deep, and how far
# --------------------------------------------------------------------------- #
def test_every_profile_can_be_chosen():
    for profile in PROFILES:
        assert cli.build_parser().parse_args(["run", "x", "--profile", profile]).profile == profile
    assert "max" in PROFILES
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["run", "x", "--profile", "bogus"])


def test_max_is_the_same_max_the_dashboard_runs(root, started):
    from dashboard import launcher
    assert cli.main(["run", "quick_recon", "--profile", "max"]) == 0
    call = started.calls[0]
    assert call.options.profile == "max"
    assert (call.options.max_depth, call.options.max_total_tasks,
            call.options.wall_clock_seconds) == (0, 0, 0)
    cfg = call.config
    assert cfg.nmap_all_ports and cfg.nmap_version and cfg.nmap_thorough_discovery
    assert cfg == launcher.config_from_options(cli._config(), {"profile": "max"},
                                               target="192.0.2.0/24")


def test_a_workflow_runs_at_the_depth_it_declares(root, started):
    cli.main(["run", "vuln_audit"])                             # profile: deep
    call = started.calls[0]
    assert call.options.profile == "deep"
    assert call.config.nmap_version is True and not call.config.nmap_all_ports
    cli.main(["run", "vuln_audit", "--profile", "quick"])
    assert started.calls[1].options.profile == "quick"
    assert started.calls[1].config.nmap_version is True         # its CVE match needs them
    cli.main(["run", "vuln_audit", "--fast"])                   # skips them, as its help says
    cli.main(["run", "quick_recon"])
    assert [c.config.nmap_version for c in started.calls[2:]] == [None, None]


@pytest.mark.parametrize("saved", ["nothing", "settings page", "env file"])
@pytest.mark.parametrize("workflow", ["quick_recon", "full_audit", "full_spectrum"])
@pytest.mark.parametrize("flags, ports, version", [
    (["--fast"], "top 100", False), (["--full"], "top 1000", True),
    (["--top-ports", "50"], "top 50", None), (["--fast", "--top-ports", "50"], "top 50", False)])
def test_what_the_command_line_says_about_ports_stays(root, started, flags, ports, version,
                                                      workflow, saved):
    """Recon itself says what it would scan. "Every port" may be saved as a setting, and a
    deep workflow asks for it too: neither may turn a light pass into a full sweep."""
    from plugins.red.recon_nmap import effective_recon
    if saved == "settings page":
        _save_settings(root, nmap_top_ports=65535)
    elif saved == "env file":
        _env_file(root, "SENTINEL_NMAP_TOP_PORTS=65535\n")
    cli.main(["run", workflow, *flags])
    call = started.calls[0]
    plan = effective_recon(call.config, call.target)
    assert plan["ports"] == ports
    assert version is None or plan["version"] is version


def test_a_saved_number_of_ports_counts_when_no_flag_says_otherwise(root, started):
    from plugins.red.recon_nmap import effective_recon
    _save_settings(root, nmap_top_ports=200)
    cli.main(["run", "quick_recon"])
    assert effective_recon(started.calls[0].config, "192.0.2.0/24")["ports"] == "top 200"


def test_the_default_profile_is_for_workflows_that_name_none(root, started, monkeypatch, capsys):
    cli.main(["run", "asset_discovery"])
    assert started.calls[0].options.profile == "standard"
    monkeypatch.setenv("SENTINEL_PROFILE", "deep")
    cli.main(["run", "asset_discovery"])
    assert started.calls[1].options.profile == "deep"
    cli.main(["run", "quick_recon"])
    assert started.calls[2].options.profile == "quick"          # its own wins
    monkeypatch.setenv("SENTINEL_PROFILE", "deepest")
    cli.main(["run", "asset_discovery"])
    assert started.calls[3].options.profile == "standard"
    assert "SENTINEL_PROFILE=deepest" in capsys.readouterr().err
    cli.main(["run", "quick_recon"])                                  # does not need it
    assert "SENTINEL_PROFILE" not in capsys.readouterr().err


def test_only_a_workflow_that_scans_gets_a_guessed_target(root, started, capsys):
    cli.main(["run", "passive_intel"])
    listening = started.calls[0]
    assert listening.target == "" and "auto-detected" not in capsys.readouterr().out
    assert listening.config.scope == [] and listening.config.passive_intel_scope == ""
    cli.main(["run", "passive_intel", "--target", "192.0.2.0/24"])      # typed: declared
    assert started.calls[1].config.passive_intel_scope == "192.0.2.0/24"
    cli.main(["run", "full_spectrum"])                                  # it scans the network
    assert started.calls[2].target == "192.0.2.0/24"
    assert started.calls[2].config.scope == ["192.0.2.0/24"]


@pytest.mark.parametrize("workflow", ["passive_intel", "watch"])
def test_listening_does_not_probe_what_it_hears(root, monkeypatch, workflow):
    """The real engine and the shipped rules, with a stand-in for every module: the
    listener hears one web server on the network the appliance is on."""
    for name in ("triggers.yaml", "correlations.yaml"):
        shutil.copy(REPO / "workflows" / name, root / "workflows")
    calls = []

    def stand_in(name):
        def run(self, ctx):
            calls.append(name)
            if name == "blue.passive_intel":
                heard = {"in_scope": False, "observed": "passive"}
                ctx.kb.add_fact("host", {"ip": "192.0.2.77", **heard}, source_module=name)
                ctx.kb.add_fact("service", {"host": "192.0.2.77", "port": 80, "proto": "tcp",
                                            "name": "http", **heard}, source_module=name)
        return run
    for name, cls in registry.discover().items():
        monkeypatch.setattr(cls, "is_available", lambda self, ctx: (True, ""))
        monkeypatch.setattr(cls, "run", stand_in(name))
    assert cli.main(["run", workflow]) == 0
    assert "blue.passive_intel" in calls and not [c for c in calls if c.startswith("red.")]
    calls.clear()                                   # with a declared network it is wanted
    assert cli.main(["run", workflow, "--target", "192.0.2.0/24"]) == 0
    assert "red.detect" in calls


LAN, LAB = ("eth0", "192.0.2.0/24"), ("eth1", "198.51.100.0/24")


@pytest.mark.parametrize("scope, pin, uplink, networks, expected", [
    ([], "", "192.0.2.0/24", [LAN], "192.0.2.0/24"),
    ([], "", "192.0.2.0/24", [LAN, LAB], "192.0.2.0/24"),
    ([], "", None, [LAN], "192.0.2.0/24"),                       # no way to the internet
    ([], "", None, [], ""),
    ([], "198.51.100.7/26", "192.0.2.0/24", [LAN], "198.51.100.0/26"),
    ([], "not a network", "192.0.2.0/24", [LAN], "192.0.2.0/24"),
    ([], "10.0.0.0/16", "192.0.2.0/24", [LAN], ""),              # never without being asked
    (["192.0.2.0/24"], "", "192.0.2.0/24", [LAN], "192.0.2.0/24"),
    (["192.0.2.0/28"], "", "192.0.2.0/24", [LAN], "192.0.2.0/28"),
    (["192.0.2.7"], "", "192.0.2.0/24", [LAN], "192.0.2.7/32"),
    (["192.0.2.10-192.0.2.20"], "", "192.0.2.0/24", [LAN], "192.0.2.10-20"),
    (["198.51.100.0/24"], "", "192.0.2.0/24", [LAN, LAB], "198.51.100.0/24"),
    (["198.51.100.0/24"], "", "192.0.2.0/24", [LAN], "198.51.100.0/24"),
    (["10.0.0.0/8"], "", "192.0.2.0/24", [LAN], ""),
    (["192.0.2.0/28", "198.51.100.0/28"], "", "192.0.2.0/24", [LAN], ""),
    (["192.0.2.0/24", "198.51.100.0/24"], "", None, [LAN, LAB], "198.51.100.0/24")])
def test_a_run_without_a_target_scans_what_the_dashboard_would(
        root, started, monkeypatch, capsys, scope, pin, uplink, networks, expected):
    """Both answer from the same facts; "" means that they refuse to guess."""
    from dashboard import app as app_mod
    from dashboard.config import DashConfig
    monkeypatch.setenv("SENTINEL_SCOPE", ",".join(scope))
    monkeypatch.setenv("SENTINEL_LAB_SUBNET", pin)
    monkeypatch.setattr(scope_mod, "_iface_networks", lambda: networks)
    monkeypatch.setattr(cli, "uplink_network", lambda: uplink)
    monkeypatch.setattr(app_mod.discovery_mod, "default_subnet", lambda: uplink)
    status = cli.main(["run", "quick_recon"])
    assert [c.target for c in started.calls] == ([expected] if expected else [])
    assert status == (0 if expected else 2)
    if not expected:
        assert capsys.readouterr().err.startswith("error: ")

    app = app_mod.create_app(Config.from_env(), DashConfig(
        user="admin", password_hash="x", secret="s" * 32, readonly=False,
        path=root / "data" / "dashboard.json"))
    try:
        dashboard = app.state.scheduler.prepare_fn("quick_recon", "", {})
    except ValueError:
        dashboard = ""
    assert dashboard == expected


def test_a_scope_that_cannot_be_read_stops_the_run(root, started, monkeypatch, capsys):
    _env_file(root, "SENTINEL_SCOPE=192.0.2.0/99\n")
    assert cli.main(["run", "quick_recon"]) == 2
    assert started.calls == [] and "SENTINEL_SCOPE" in capsys.readouterr().err
    monkeypatch.setenv("SENTINEL_SCOPE", "")                    # switched off on purpose
    assert cli.main(["run", "quick_recon"]) == 0


def test_a_run_that_was_cut_short_is_not_called_complete(root, started, capsys):
    started.stats = {"status": "stopped", "status_reason": "free disk below its floor"}
    cli.main(["run", "quick_recon"])
    out = capsys.readouterr().out
    assert "run stopped early" in out and "free disk below its floor" in out
    assert "run complete" not in out


def test_the_findings_are_counted_as_the_report_counts_them(root, monkeypatch, capsys):
    from reporting.report_engine import build_context

    def run_workflow(workflow, target, *, config, authorized, options, should_stop):
        run = RunResult(run_id="run1", workflow=workflow, target=target,
                        started_at=utcnow_iso())
        store = Store(run, config.results_dir / "run1.json")
        for kind, severity in (("open_service", "high"), ("open_service", "low"),
                               ("open_service", "low"), ("module_status", "low"),
                               ("change_new_host", "medium"), ("wifi_ap", "info")):
            store.add_finding(module="red.recon_nmap", type=kind, severity=severity,
                              target="192.0.2.7", title=f"{kind} {len(store.findings())}")
        run.compute_stats()
        store.save()
        return store
    monkeypatch.setattr("core.orchestrator.run_workflow", run_workflow)
    assert cli.main(["run", "quick_recon"]) == 0
    assert "findings: 3 (high=1, low=2)" in capsys.readouterr().out
    saved = json.loads((root / "data" / "results" / "run1.json").read_text(encoding="utf-8"))
    counted = build_context(saved)["stats"]["by_severity"]
    assert {k: n for k, n in counted.items() if n} == {"high": 1, "low": 2}


@pytest.mark.parametrize("problem", ["", "PDF not written: a library is missing. Install it "
                                         "with: sudo apt install -y libexample"])
def test_a_report_without_its_pdf_says_why(root, monkeypatch, capsys, problem):
    from reporting import report_engine
    run = RunResult(run_id="run1", workflow="quick_recon", target="192.0.2.0/24",
                    started_at=utcnow_iso())
    Store(run, root / "data" / "results" / "run1.json").save()

    def write_pdf(html, path):
        if not problem:
            path.write_bytes(b"%PDF")
        return problem
    monkeypatch.setattr(report_engine, "write_pdf", write_pdf)
    assert cli.main(["report", "run1", "--pdf"]) == 0           # a PDF is optional
    out = capsys.readouterr().out
    assert (f"  {problem}\n" in out) if problem else (str(root) in out and "run1.pdf" in out)
    assert ("pdf:" in out) is not bool(problem)
    cli.main(["report", "run1"])                                # nobody asked for one
    assert "PDF" not in capsys.readouterr().out


@pytest.mark.parametrize("args", [["report", "run1"], ["report", "--history"]])
def test_a_report_the_full_disk_does_not_take(root, monkeypatch, capsys, args):
    from reporting import report_engine

    def full(*a, **kw):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(report_engine, "generate_report", full)
    monkeypatch.setattr(report_engine, "generate_index", full)
    assert cli.main(args) == 1
    assert capsys.readouterr().err == "error: the report could not be made: the disk is full\n"


# --------------------------------------------------------------------------- #
# one scan at a time, across processes
# --------------------------------------------------------------------------- #
_HOLDER = """
import sys
from pathlib import Path
from core.config import Config
from core.readiness import run_lock
with run_lock(Config(root=Path(sys.argv[1])), "full_spectrum", "192.0.2.0/24"):
    print("held", flush=True)
    sys.stdin.readline()
"""


@pytest.fixture
def other_process(root):
    """Another process that is scanning (as the dashboard's would be)."""
    p = subprocess.Popen([sys.executable, "-c", _HOLDER, str(root)], cwd=REPO, text=True,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert p.stdout.readline().strip() == "held"
        yield p
    finally:
        p.kill()
        p.wait(timeout=10)


def test_a_scan_in_another_process_blocks_a_second_one(root, started, other_process, capsys):
    cfg = Config(root=root)
    assert cli.main(["run", "quick_recon"]) == cli.EXIT_BUSY == 3
    assert started.calls == []
    err = capsys.readouterr().err
    assert "full_spectrum on 192.0.2.0/24" in err and str(other_process.pid) in err
    assert readiness.active_run(cfg)["pid"] == other_process.pid
    other_process.stdin.write("done\n")
    other_process.stdin.flush()
    other_process.wait(timeout=10)
    assert readiness.active_run(cfg) is None
    assert cli.main(["run", "quick_recon"]) == 0 and len(started.calls) == 1


def test_a_scan_is_stopped_from_a_shell_wherever_it_runs(root, other_process, capsys):
    cfg = Config(root=root)
    assert cli.main(["stop"]) == 0
    out = capsys.readouterr().out
    assert "asked to stop: full_spectrum on 192.0.2.0/24" in out
    # Also true for one that is done scanning and waits for room.
    assert "is kept, unless the disk is full" in out and "tool" not in out
    assert readiness.active_run(cfg)["stop_requested"] is True
    # The second request also ends the wait for a full disk, and then something is lost.
    assert cli.main(["stop"]) == 0
    out = capsys.readouterr().out
    assert "no longer waits for room" in out and "is kept" not in out
    other_process.kill()
    other_process.wait(timeout=10)
    assert cli.main(["stop"]) == 0 and "no scan is running" in capsys.readouterr().out


def test_a_stop_that_cannot_be_asked_for_is_not_called_done(root, other_process, monkeypatch,
                                                            capsys):
    monkeypatch.setattr(readiness, "ask_to_stop", lambda config: None)
    assert cli.main(["stop"]) == 1
    said = capsys.readouterr()
    assert said.out == "" and "could not be left" in said.err


def test_a_killed_scan_leaves_no_lock_behind(root, started, other_process):
    other_process.send_signal(signal.SIGKILL)
    other_process.wait(timeout=10)
    assert readiness.active_run(Config(root=root)) is None
    assert cli.main(["run", "quick_recon"]) == 0


def test_the_slot_is_held_during_the_run_and_nests_in_its_thread(root, monkeypatch):
    cfg, seen = Config(root=root), []

    def run_workflow(workflow, target, *, config, authorized, options, should_stop):
        seen.append(readiness.active_run(cfg)["workflow"])
        with readiness.run_lock(config, workflow, target):       # as the orchestrator may
            pass
        seen.append(readiness.active_run(cfg)["workflow"])       # still held by the outer one
        with pytest.raises(readiness.RunBusy):                   # not a free pass for others
            _in_thread(lambda: readiness.run_lock(config).__enter__())
        raise ValueError("unknown workflow")
    monkeypatch.setattr("core.orchestrator.run_workflow", run_workflow)
    assert cli.main(["run", "quick_recon"]) == 2
    assert seen == ["quick_recon", "quick_recon"]
    assert readiness.active_run(cfg) is None                     # released on an error too


def _in_thread(fn):
    out = []

    def work():
        try:
            fn()
        except Exception as e:  # noqa: BLE001 — handed to the caller
            out.append(e)
    t = threading.Thread(target=work)
    t.start()
    t.join(timeout=10)
    if out:
        raise out[0]


def test_only_looking_never_makes_a_scan_fail(root):
    import fcntl
    cfg = Config(root=root)
    with readiness.run_lock(cfg):
        pass
    fd = os.open(root / "data" / "state" / "run.lock", os.O_RDONLY)
    fcntl.flock(fd, fcntl.LOCK_SH)                       # another process, in active_run()
    threading.Timer(0.15, os.close, [fd]).start()
    with readiness.run_lock(cfg, "quick_recon"):
        assert readiness.active_run(cfg)["workflow"] == "quick_recon"


def test_a_lock_that_cannot_be_used_costs_a_warning_not_the_scan(root, started, caplog):
    elsewhere = root / "elsewhere"
    elsewhere.write_text("keep me", encoding="utf-8")
    (root / "data" / "state").mkdir(parents=True)
    (root / "data" / "state" / "run.lock").symlink_to(elsewhere)      # never written through
    with caplog.at_level("WARNING", logger="sentinel.readiness"):
        import logging
        logging.getLogger("sentinel").propagate = True
        assert cli.main(["run", "quick_recon"]) == 0
    assert len(started.calls) == 1 and "run lock" in caplog.text
    assert elsewhere.read_text(encoding="utf-8") == "keep me"


# --------------------------------------------------------------------------- #
# what each module can do here
# --------------------------------------------------------------------------- #
def test_modules_tells_the_truth(root, monkeypatch, capsys):
    for name, cls in registry.discover().items():
        if name not in ("red.pd_scan", "red.vhost_enum"):      # their own check looks for tools
            monkeypatch.setattr(cls, "is_available", lambda self, ctx: (True, ""))
    monkeypatch.setattr(registry.get("blue.kismet_monitor"), "is_available",
                        lambda self, ctx: (False, "no free adapter"))
    monkeypatch.setenv("PATH", str(root / "no-programs"))
    monkeypatch.setattr(registry, "_ERRORS", {"plugins.red.broken": "SyntaxError: bad"})
    assert cli.main(["modules"]) == 0
    status = dict(re.findall(r"· (\S+) — .*? \[(.+)\]$", capsys.readouterr().out, re.MULTILINE))
    assert status["red.recon_nmap"] == "available"
    assert status["blue.kismet_monitor"] == "unavailable: no free adapter"
    assert status["red.pd_scan"].startswith("unavailable: httpx not installed")
    assert status["red.vhost_enum"].startswith("unavailable: httpx not installed")
    # these answer "available" themselves, whatever is missing
    assert status["red.cve_verify"].startswith("unavailable: nuclei not installed")
    assert status["blue.vuln_match"].startswith("unavailable: no local vulnerability database")
    assert status["blue.device_enrich"].startswith("unavailable: no list of hardware makers")
    assert status["red.name_discovery"].startswith("available, limited: tlsx not installed")


def test_a_plugin_that_does_not_load_is_named(root, monkeypatch, capsys):
    monkeypatch.setattr(registry, "_ERRORS", {"plugins.red.broken": "SyntaxError: bad"})
    cli.main(["modules"])
    assert "plugins.red.broken — SyntaxError: bad" in capsys.readouterr().out


# --------------------------------------------------------------------------- #
# the downloaded data: its age, the notice, the refresh
# --------------------------------------------------------------------------- #
def _feeds(monkeypatch, **ages):
    """nvd=20 -> present and 20 days old; anything not named is missing."""
    commands = {"ids": "sentinel ids-update", "nuclei": "sentinel pd-update"}
    items = [readiness.Feed(k, k.upper(), k in ages, "2026-12-01" if k in ages else "",
                            ages.get(k), commands.get(k, "sentinel vuln-sync"),
                            ("blue.vuln_match",) if k in ("nvd", "epss", "kev") else ())
             for k in ("nvd", "epss", "kev", "ids", "nuclei")]
    monkeypatch.setattr(readiness, "feeds", lambda config, now=None: items)


def _cve_gaps(monkeypatch, command="sentinel vuln-sync --missing"):
    monkeypatch.setattr(readiness, "cve_gaps",
                        lambda config: ("CVE years 2002-2020 are missing", command))


def test_old_data_is_announced_before_the_run(root, started, monkeypatch, capsys):
    """The run itself records it (core.orchestrator, tests/core/test_v5_chain.py)."""
    _feeds(monkeypatch, nvd=20, epss=3)
    cli.main(["run", "vuln_audit"])
    out = capsys.readouterr().out
    assert "old data: NVD 20 days old" in out and "sentinel feeds --update" in out
    assert out.index("old data") < out.index("run complete")


FRESH = {"nvd": 14, "epss": 1, "kev": 1, "ids": 0, "nuclei": 14}


def test_feeds_lists_ages_and_fails_when_something_is_old(root, monkeypatch, updaters, capsys):
    _feeds(monkeypatch, **{**FRESH, "nvd": 15})
    assert cli.main(["feeds"]) == 1
    assert re.search(r"NVD +2026-12-01, 15 days old +OLD", capsys.readouterr().out)
    _feeds(monkeypatch, **FRESH)
    assert cli.main(["feeds"]) == 0
    assert "--update" not in capsys.readouterr().out


@pytest.mark.parametrize("missing", ["nvd", "epss", "kev", "ids", "nuclei"])
def test_feeds_fails_when_something_was_never_downloaded(root, monkeypatch, updaters, capsys,
                                                         missing):
    _feeds(monkeypatch, **{k: v for k, v in FRESH.items() if k != missing})
    assert cli.main(["feeds"]) == 1
    out = capsys.readouterr().out
    assert re.search(rf"{missing.upper()} +missing: run `sentinel ", out)
    assert "sentinel feeds --update" in out
    # after an update that went well and still brought nothing, it is no success either
    assert cli.main(["feeds", "--update"]) == 1


def test_feeds_fails_when_the_cve_data_has_holes(root, monkeypatch, updaters, capsys):
    """However recent it is: a sync that was cut short leaves whole years out."""
    _feeds(monkeypatch, **FRESH)
    _cve_gaps(monkeypatch)
    assert cli.main(["feeds"]) == 1
    out = capsys.readouterr().out
    assert "CVE years 2002-2020 are missing: run `sentinel vuln-sync --missing`" in out
    cli.main(["feeds", "--update", "--older-than", "20"])            # what the timer runs
    assert updaters.names() == ["vuln_sync"] and updaters.calls[0][1].missing is True
    updaters.calls.clear()
    cli.main(["feeds", "--update"])                                  # all of it, once
    assert updaters.names() == ["vuln_sync", "ids_update", "pd_update"]
    assert updaters.calls[0][1].missing is False
    updaters.calls.clear()                       # not a full sync every day for one that
    _cve_gaps(monkeypatch, "sentinel vuln-sync")                     # would change nothing
    cli.main(["feeds", "--update", "--older-than", "20"])
    assert updaters.calls == []


def test_data_for_a_tool_that_is_not_here_is_not_missed(root, monkeypatch, capsys):
    monkeypatch.setattr(cli.shutil, "which", lambda name, **kw: None)
    _feeds(monkeypatch, nvd=1, epss=1, kev=1)
    assert cli.main(["feeds"]) == 0
    assert re.search(r"IDS +missing: suricata-update is not installed", capsys.readouterr().out)
    _feeds(monkeypatch, nvd=1, epss=1)              # the CVE data needs no other program
    assert cli.main(["feeds"]) == 1


@pytest.fixture
def updaters(monkeypatch):
    """The three update commands, which would go online."""
    calls, rc = [], {}
    for command in ("vuln_sync", "ids_update", "pd_update"):
        monkeypatch.setattr(cli, f"cmd_{command}",
                            lambda args, c=command: calls.append((c, args)) or rc.get(c, 0))
    monkeypatch.setattr(cli.shutil, "which", lambda name, **kw: f"/x/{name}")
    return SimpleNamespace(calls=calls, rc=rc, names=lambda: [c for c, _ in calls])


def test_update_refreshes_what_is_old_or_missing(root, monkeypatch, updaters):
    _feeds(monkeypatch, nvd=2, epss=9, kev=2, ids=3, nuclei=6)
    cli.main(["feeds", "--update", "--older-than", "6"])
    assert updaters.names() == ["vuln_sync", "pd_update"]
    sync_args = updaters.calls[0][1]                       # a whole sync, not a partial one
    assert not (sync_args.no_nvd or sync_args.no_epss or sync_args.no_kev or sync_args.year)
    updaters.calls.clear()
    _feeds(monkeypatch, nvd=0, epss=0, kev=0, nuclei=0)
    cli.main(["feeds", "--update"])
    assert updaters.names() == ["vuln_sync", "ids_update", "pd_update"]


def test_one_failed_update_is_reported_and_does_not_stop_the_others(root, monkeypatch, updaters):
    _feeds(monkeypatch, nvd=2, ids=2, nuclei=2)
    updaters.rc["vuln_sync"] = 1
    assert cli.main(["feeds", "--update"]) == 1
    assert updaters.names() == ["vuln_sync", "ids_update", "pd_update"]


def test_a_tool_that_is_not_installed_is_no_failure(root, monkeypatch, updaters, capsys):
    monkeypatch.setattr(cli.shutil, "which", lambda name, **kw: None)
    _feeds(monkeypatch, nvd=1, epss=1, kev=1)
    assert cli.main(["feeds", "--update"]) == 0
    assert updaters.names() == ["vuln_sync"]
    assert "suricata-update is not installed" in capsys.readouterr().out


def test_no_update_beside_a_running_scan(root, monkeypatch, updaters, other_process, capsys):
    _feeds(monkeypatch, nvd=20)
    assert cli.main(["feeds", "--update"]) == cli.EXIT_BUSY
    assert updaters.calls == [] and "full_spectrum" in capsys.readouterr().err


def test_a_refresh_leaves_its_result_for_the_page(root, monkeypatch, updaters):
    from core import updates
    cfg = Config(root=root)
    _feeds(monkeypatch, **FRESH)
    assert cli.main(["feeds"]) == 0 and updates.view(cfg, "data") is None          # only looked
    assert cli.main(["feeds", "--update"]) == 0
    seen = updates.view(cfg, "data")
    assert seen["state"] == "done"
    assert seen["message"] == "Everything that scans rely on is up to date."
    assert "NVD" in seen["output"]
    monkeypatch.setattr(cli, "cmd_ids_update", lambda args: print(
        "Sentinel ids-update -> /x\n  error: no route") or 1)
    assert cli.main(["feeds", "--update"]) == 1
    seen = updates.view(cfg, "data")
    assert seen["state"] == "failed" and "Not refreshed: IDS." in seen["message"]


def test_no_refresh_beside_another_update(root, monkeypatch, updaters, capsys):
    from core import updates
    _feeds(monkeypatch, nvd=20)
    with updates.job(Config(root=root), "update", "x") as now:
        now.end(True, "")
        assert cli.main(["feeds", "--update"]) == cli.EXIT_BUSY
        assert cli.main(["run", "quick_recon"]) == cli.EXIT_BUSY
    assert updaters.calls == []
    err = capsys.readouterr().err
    assert "error: Not now: an update of the tools is running" in err
    assert "error: the tools are being updated" in err and "stop it in the dashboard" not in err


# What nuclei 3.11.1 prints, colours included. Without -v it leaves out the warnings.
_CURRENT = "[\x1b[34mINF\x1b[0m] No new updates found for nuclei templates"
_UPDATED = "[\x1b[34mINF\x1b[0m] Successfully updated nuclei-templates (v10.0.1) to /x. GoodLuck!"
_OFFLINE = ("[\x1b[31mERR\x1b[0m] nuclei version check failed got: GET https://api.example.invalid"
            "/tools/nuclei?arch=arm64&machine_id=0123abcd giving up after 3 attempts")
_NOT_DONE = ("[\x1b[33mWRN\x1b[0m] failed to update nuclei templates: "
             'cause="lookup example.invalid: no route"')
_ASIDE = "[\x1b[33mWRN\x1b[0m] failed to update nuclei ignore file: could not read it"


@pytest.mark.parametrize("says, code, worked, confirmed", [
    ([_CURRENT], 0, True, True),
    ([_UPDATED], 0, True, True),
    (["[INF] something else entirely"], 0, True, False),
    # a warning about something else does not undo it
    ([_ASIDE, _CURRENT], 0, True, True),
    ([_ASIDE, _UPDATED], 0, True, True),
    ([_OFFLINE, _UPDATED], 0, True, True),              # it found another way
    # with no internet nuclei ends with 0, and "no new updates" is not an answer then
    ([_OFFLINE, _ASIDE, _CURRENT], 0, False, False),
    ([_OFFLINE, _NOT_DONE, _ASIDE], 0, False, False),
    ([_NOT_DONE, _CURRENT], 0, False, False),
    (["[\x1b[31mFTL\x1b[0m] no such flag"], 0, False, False),
    ([_CURRENT], 1, False, False)])
def test_pd_update_believes_what_nuclei_says_not_its_exit_code(
        root, monkeypatch, capsys, says, code, worked, confirmed):
    nuclei, spoken = root / "nuclei", root / "spoken"
    spoken.write_text("\n".join(says) + "\n", encoding="utf-8")
    nuclei.write_text(f"""#!/bin/sh
case " $* " in
    *" -v "*) cat {spoken} ;;
    *) grep -v 'ERR\\|WRN' {spoken} ;;
esac
exit {code}
""", encoding="utf-8")
    nuclei.chmod(0o755)
    monkeypatch.setenv("SENTINEL_NUCLEI_PATH", str(nuclei))
    folder = root / "data" / "state" / "nuclei-templates"
    folder.mkdir(parents=True)
    listing = folder / "templates-checksum.txt"
    listing.write_text("x", encoding="utf-8")
    os.utime(listing, (1_700_000_000, 1_700_000_000))                    # 2023-11-14
    (folder / "x.yaml").write_text("id: x\n", encoding="utf-8")
    assert cli.main(["pd-update"]) == (0 if worked else 1)
    out = capsys.readouterr().out
    assert says[-1].split("] ")[1] in out and "\x1b" not in out and "machine_id" not in out
    assert readiness.nuclei_stamp_path(Config.from_env()).exists() is confirmed
    (fed,) = [f for f in readiness.feeds(Config.from_env()) if f.key == "nuclei"]
    assert (fed.date == "2023-11-14") is not confirmed        # never younger than it is
    assert worked or "those of 2023-11-14 stay in use" in out


_OUTDATED = "[INF] Your current nuclei-templates  are outdated. Latest is v10.5.4"


def _archive(files, top="nuclei-templates-10.5.4/"):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, text in files.items():
            z.writestr(top + name, text)
    return out.getvalue()


@pytest.fixture
def slow_nuclei(root, monkeypatch):
    """nuclei on a slow link: it knows the newest version and gives up on the download."""
    nuclei, folder = root / "nuclei", root / "data" / "state" / "nuclei-templates"
    nuclei.write_text(f"#!/bin/sh\ncat <<'END'\n{_OUTDATED}\n{_NOT_DONE}\nEND\n", encoding="utf-8")
    nuclei.chmod(0o755)
    monkeypatch.setenv("SENTINEL_NUCLEI_PATH", str(nuclei))
    folder.mkdir(parents=True)
    for n in range(4):
        (folder / f"old{n}.yaml").write_text("id: old\n", encoding="utf-8")
    asked = []

    def serve(answer):
        def fetch(url, **kw):
            asked.append(url)
            if isinstance(answer, Exception):
                raise answer
            return answer
        monkeypatch.setattr("core.vuln.sync.fetch_http", fetch)
        return folder, asked
    return serve


def test_pd_update_fetches_the_templates_itself_when_nuclei_gives_up(slow_nuclei, capsys):
    folder, asked = slow_nuclei(_archive({"http/a.yaml": "id: a", "http/cves/b.yaml": "id: b",
                                          "README.md": "x"}))
    assert cli.main(["pd-update"]) == 0
    assert "v10.5.4: 2 templates" in capsys.readouterr().out
    assert (folder / "http" / "cves" / "b.yaml").read_text() == "id: b"
    assert not list(folder.glob("old*"))
    assert len(asked) == 1 and asked[0].endswith("/nuclei-templates/archive/refs/tags/v10.5.4.zip")
    (fed,) = [f for f in readiness.feeds(Config.from_env()) if f.key == "nuclei"]
    assert fed.age_days == 0
    left = sorted(p.name for p in folder.parent.iterdir() if p.name.startswith("nuclei"))
    assert left == ["nuclei-templates", "nuclei-templates.meta.json"]
    assert cli.main(["pd-update"]) == 0 and len(asked) == 1      # it has that version already


@pytest.mark.parametrize("answer", [
    OSError("no route"), b"<html>no</html>", b"", _archive({"a.yaml": "x"})[:-30],
    _archive({"a.yaml": "x"}),                                    # four are cached
    _archive({"../../evil.yaml": "x", "a.yaml": "x", "b.yaml": "x"}),
    _archive({"/evil.yaml": "x", "a.yaml": "x", "b.yaml": "x"}),
])
def test_a_bad_template_download_leaves_the_cached_ones(slow_nuclei, capsys, answer):
    folder, _ = slow_nuclei(answer)
    assert cli.main(["pd-update"]) == 1
    assert "were not refreshed" in capsys.readouterr().out
    assert sorted(p.name for p in folder.iterdir()) == [f"old{n}.yaml" for n in range(4)]
    assert not list(folder.parent.parent.parent.rglob("*evil*"))
    assert not [p for p in folder.parent.iterdir() if p.name.startswith("nuclei-templates.")]


def test_bad_downloads_never_replace_the_scores(tmp_path, monkeypatch):
    """Audit security-crosscut-8, the part test_vuln_v5 does not cover: columns that moved."""
    from core.vuln import open_db
    from core.vuln.sync import build_cache
    db_path = tmp_path / "vuln.sqlite"
    good = "#score_date:2026-12-01\ncve,epss,percentile\n" + "".join(
        f"CVE-2024-{i:05d},0.1,0.9\n" for i in range(20))
    assert build_cache(db_path, epss=good)["epss"]["status"] == "ok"
    moved = good.replace("epss,percentile", "percentile,epss").replace("0.1,0.9", "0.9,0.1")
    for bad in (moved, "<html>parked</html>", "", "cve,epss,percentile\n"):
        assert build_cache(db_path, epss=bad)["epss"]["status"] == "failed"
        with open_db(db_path) as db:
            assert db.count("epss") == 20 and db.epss_for("CVE-2024-00001")["epss"] == 0.1


# --------------------------------------------------------------------------- #
# deploy: the units (nothing here installs or starts them)
# --------------------------------------------------------------------------- #
def _unit(name):
    text = (REPO / "deploy" / "systemd" / name).read_text(encoding="utf-8")
    unit = configparser.ConfigParser(strict=False, interpolation=None)
    unit.optionxform = str
    unit.read_string(text)
    return unit


def test_the_feeds_unit_runs_a_command_that_exists():
    service = _unit("sentinel-feeds.service")["Service"]
    program, *argv = service["ExecStart"].split()
    assert program.endswith("/venv/bin/sentinel")
    args = cli.build_parser().parse_args(argv)
    assert args.func is cli.cmd_feeds and args.update
    # due again before it counts as old, with a few days to spare for retries
    assert 0 < args.older_than < readiness.FEED_MAX_AGE_DAYS - 3
    assert service["User"] == "sentinel" and service["Type"] == "oneshot"
    assert service["SuccessExitStatus"] == str(cli.EXIT_BUSY)      # put off is not failed
    assert int(service["Nice"]) > 0


def test_the_daily_update_looks_for_newer_tools_and_installs_none():
    """First, and with a "-": systemd skips what follows a command that fails, and it is the
    result of the refresh that counts."""
    lines = (REPO / "deploy" / "systemd" / "sentinel-feeds.service").read_text(encoding="utf-8")
    first, second = re.findall(r"^ExecStart=(.*)$", lines, re.M)
    assert first.startswith("-/") and " feeds " in second
    program, *argv = first[1:].split()
    assert program == second.split()[0]
    args = cli.build_parser().parse_args(argv)
    assert args.func is cli.cmd_tools and args.check and not args.update


def test_the_feeds_timer_catches_up_after_a_night_off():
    timer = _unit("sentinel-feeds.timer")
    assert timer["Timer"]["Persistent"] == "true" and timer["Timer"]["OnCalendar"]
    assert timer["Install"]["WantedBy"] == "timers.target"


def test_the_dashboard_unit_lets_a_running_scan_write_its_end():
    """Not so long as systemd's own 90 s either: a forgotten hang would hold every restart."""
    from dashboard import app, cli as dashboard_cli
    needed = dashboard_cli.SHUTDOWN_GRACE_SECONDS + app.SCAN_STOP_GRACE_SECONDS
    assert needed + 5 <= int(_unit("sentinel-dashboard.service")["Service"]["TimeoutStopSec"]) <= 30


def test_installing_the_units_stays_a_decision():
    control = (REPO / "deploy" / "sentinel-ctl.sh").read_text(encoding="utf-8")
    assert "sentinel-feeds" not in control


# --------------------------------------------------------------------------- #
# deploy: the backup
# --------------------------------------------------------------------------- #
BACKUP = REPO / "deploy" / "backup.sh"
SECRETS = ("S3CRET-WEBHOOK", "S3CRET-HASH", "S3CRET-TUNNEL", "S3CRET-NGROK")


def _write(path, text=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


class Pi:
    """A make-believe appliance: a home, an /etc, a repository and system commands."""

    def __init__(self, tmp_path):
        self.tmp = tmp_path
        self.home, self.etc = tmp_path / "home", tmp_path / "sys" / "etc"
        self.repo, self.out = self.home / "sentinel", tmp_path / "out"
        self.bin, self.log = tmp_path / "bin", tmp_path / "called"
        for d in (self.out, self.bin, tmp_path / "tmp"):
            d.mkdir(parents=True)
        self.log.write_text("", encoding="utf-8")
        for name, body in {"sudo": "exit 1", "systemctl": "", "dpkg": "", "lsusb": "",
                           "getcap": "echo '/usr/bin/suricata cap_net_admin,cap_net_raw=eip'",
                           "dpkg-query": "exit 1", "hostname": "echo testpi",
                           "crontab": "exit 1", "apt-mark": "",
                           "getent": f"echo 'me:x:1:1::{self.home}:/bin/sh'"}.items():
            self.command(name, body)
        self.env = {"PATH": f"{self.bin}:/usr/bin:/bin", "HOME": "/nonexistent",
                    "TMPDIR": str(tmp_path / "tmp"), "SENTINEL_BACKUP_DIR": str(self.out),
                    "SENTINEL_BACKUP_SYSROOT": str(tmp_path / "sys"), "LC_ALL": "C",
                    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_ALLOW_PROTOCOL": "file",           # never the network
                    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}

    def command(self, name, body):
        script = _write(self.bin / name, f'#!/bin/sh\necho "{name} $*" >> {self.log}\n{body}\n')
        script.chmod(0o755)

    def git(self, *args, cwd=None):
        return subprocess.run(["git", *args], cwd=cwd or self.repo, env=self.env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def backup(self, *args):
        p = subprocess.run(["bash", str(self.repo / "deploy" / "backup.sh"), *args],
                           env=self.env, capture_output=True, text=True, timeout=120,
                           check=False, stdin=subprocess.DEVNULL)
        said = p.stdout + p.stderr
        for secret in SECRETS:
            assert secret not in said, "a secret was printed"
        assert list((self.tmp / "tmp").iterdir()) == [], "temporary files were left behind"
        return p.returncode, said

    def archive(self):
        (path,) = self.out.iterdir()
        return path

    def unpacked(self):
        new = self.tmp / "new"
        new.mkdir()
        with tarfile.open(self.archive()) as tar:
            tar.extractall(new, filter="tar")
        (top,) = new.iterdir()
        return top


@pytest.fixture
def pi(tmp_path):
    pi = Pi(tmp_path)
    _write(pi.repo / ".gitignore", (REPO / ".gitignore").read_text(encoding="utf-8"))
    _write(pi.repo / "core" / "code.py", "one = 1\n")
    (pi.repo / "deploy").mkdir()
    shutil.copy(BACKUP, pi.repo / "deploy" / "backup.sh")
    pi.git("init", "-q", "-b", "main")
    pi.git("add", "-A")
    pi.git("commit", "-q", "-m", "first")
    pi.git("init", "-q", "--bare", str(tmp_path / "remote.git"), cwd=tmp_path)
    pi.git("remote", "add", "origin", str(tmp_path / "remote.git"))
    pi.git("push", "-q", "origin", "main")
    _write(pi.repo / "core" / "code.py", "one = 1\ntwo = 2\n")
    pi.git("commit", "-q", "-a", "-m", "never pushed")
    _write(pi.repo / "core" / "code.py", "one = 1\ntwo = 2\nthree = 3\n")     # not committed
    _write(pi.repo / "deploy" / "new tool.py", "new\n")                       # not in git
    # git-ignored: settings, secrets, state, history
    _write(pi.repo / "deploy" / "sentinel.env",
           f"SENTINEL_ALERT_WEBHOOK_URL=https://example.invalid/{SECRETS[0]}\n"
           f"SENTINEL_NUCLEI_PATH={pi.home}/pd-tools/nuclei\n"
           f'SENTINEL_TLSX_PATH="{pi.home}/pd-tools/tlsx"\n'
           f"SENTINEL_OUI_DB_PATH={pi.home}/.local/share/oui.txt\n"
           "SENTINEL_ZEEK_PATH=/opt/zeek/bin/zeek\n"
           f"SENTINEL_EXPLOITDB_PATH={pi.home}/gone\n")
    _write(pi.repo / "data" / "dashboard.json", json.dumps({"password_hash": SECRETS[1]}))
    _write(pi.repo / "data" / "results" / "a run (1).json", "{}")
    _write(pi.repo / "data" / "state" / "vuln.sqlite", "cves")
    _write(pi.repo / "data" / "state" / "known_hosts.json", "{}")
    _write(pi.repo / "venv" / "bin" / "python3", "rebuilt anyway")
    _write(pi.repo / "core" / "__pycache__" / "code.pyc", "rebuilt anyway")
    # the owner's home
    _write(pi.home / "pd-tools" / "nuclei", "binary")
    _write(pi.home / "pentest-tools" / "mana", "binary")
    (pi.home / "pentest-tools" / "link").symlink_to(pi.home / "pentest-tools" / "mana")
    _write(pi.home / "pentest-tools2" / "other", "not ours")
    _write(pi.home / ".local" / "share" / "oui.txt", "001122 Example")
    _write(pi.home / ".local" / "share" / "private.txt", "not ours")
    _write(pi.home / ".cloudflared" / "config.yml",
           f"credentials-file: {pi.home}/.cloudflared/tunnel.json\n")
    _write(pi.home / ".cloudflared" / "tunnel.json", SECRETS[2])
    _write(pi.home / ".config" / "ngrok" / "ngrok.yml", f"authtoken: {SECRETS[3]}\n")
    _write(pi.home / ".config" / "systemd" / "user" / "remote.service", "[Service]\n")
    _write(pi.etc / "systemd" / "system" / "sentinel-dashboard.service", "[Service]\n")
    _write(pi.etc / "systemd" / "system" / "sentinel-feeds.timer", "[Timer]\n")
    _write(pi.etc / "sudoers.d" / "sentinel-wifi", "rule\n")
    _write(pi.etc / "modprobe.d" / "sentinel-rtl8188eus-blacklist.conf", "blacklist x\n")
    _write(pi.etc / "apt" / "sources.list.d" / "security-zeek.list", "deb x\n")
    return pi


@pytest.mark.parametrize("script", sorted((REPO / "deploy").glob("*.sh")), ids=lambda p: p.name)
def test_shell_scripts_parse(script):
    p = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, timeout=30,
                       check=False)
    assert p.returncode == 0, p.stderr


def test_backup_dry_run_only_looks(pi):
    rc, said = pi.backup("--dry-run")
    assert rc == 0 and "nothing was written" in said
    assert list(pi.out.iterdir()) == []
    called = pi.log.read_text(encoding="utf-8")
    assert not re.search(r"(?m)^(sudo|systemctl) ", called)
    # it names what a real run would take
    assert "2 commits, 1 of them on no remote" in said
    assert "uncommitted changes to 1 file(s)" in said
    assert f"+ {pi.home}/pd-tools (" in said and f"+ {pi.home}/pentest-tools (" in said
    assert "ngrok.yml" in said and "sentinel-wifi" in said
    assert "6 git-ignored file(s)" not in said and "5 git-ignored file(s)" in said


def test_backup_holds_what_a_rebuild_needs(pi):
    rc, said = pi.backup()
    assert rc == 0 and "BACKUP COMPLETE" in said, said
    archive = pi.archive()
    assert stat.S_IMODE(archive.stat().st_mode) == 0o600
    top = pi.unpacked()
    assert re.fullmatch(r"sentinel-backup-testpi-\d{8}-\d{4}", top.name)
    have = {str(p.relative_to(top)) for p in top.rglob("*") if not p.is_dir()}

    # state, settings and secrets, with names that need care; nothing that is rebuilt anyway
    assert {f for f in have if f.startswith("repo-ignored/")} == {
        "repo-ignored/" + f for f in ("deploy/sentinel.env", "data/dashboard.json",
                                      "data/results/a run (1).json", "data/state/vuln.sqlite",
                                      "data/state/known_hosts.json")}
    assert SECRETS[1] in (top / "repo-ignored" / "data" / "dashboard.json").read_text()
    # the tools: the whole folder of a configured one, one file out of a hidden folder
    assert {"tools/pd-tools/nuclei", "tools/.local/share/oui.txt", "pentest-tools/mana"} <= have
    assert not any("private.txt" in f or "pentest-tools2" in f for f in have)
    assert os.readlink(top / "pentest-tools" / "link") == f"{pi.home}/pentest-tools/mana"
    # the system
    assert {"system/systemd/sentinel-dashboard.service", "system/systemd/sentinel-feeds.timer",
            "system/systemd-user/remote.service", "system/sudoers.d/sentinel-wifi",
            "system/apt/security-zeek.list", "tunnel/cloudflared/home-config.yml",
            "tunnel/cloudflared/tunnel.json", "tunnel/ngrok/ngrok.yml",
            "MANIFEST/REBUILD.txt"} <= have
    tools = (top / "MANIFEST" / "tools.txt").read_text()
    assert "SENTINEL_ZEEK_PATH\t/opt/zeek/bin/zeek\t" in tools and SECRETS[0] not in tools
    caps = (top / "MANIFEST" / "file-capabilities.txt").read_text()
    assert "setcap cap_net_admin,cap_net_raw=eip /usr/bin/suricata" in caps

    # the code, without the remote: every commit, then the work that was in none
    clone = pi.tmp / "clone"
    pi.git("clone", "-q", str(top / "repo" / "sentinel.bundle"), str(clone), cwd=pi.tmp)
    commit = (top / "MANIFEST" / "commit.txt").read_text().strip()
    pi.git("checkout", "-q", commit, cwd=clone)
    assert pi.git("log", "-1", "--format=%s", cwd=clone) == "never pushed"
    pi.git("apply", str(top / "repo" / "uncommitted.patch"), cwd=clone)
    assert (clone / "core" / "code.py").read_text() == "one = 1\ntwo = 2\nthree = 3\n"
    assert (top / "repo" / "untracked" / "deploy" / "new tool.py").read_text() == "new\n"


@pytest.mark.parametrize("steps", [("### 3.", "### 5."), ("## Part 2",)],
                         ids=["a new Pi", "the same Pi"])
def test_the_restore_runbook_brings_the_work_back(pi, steps):
    """The commands of deploy/RESTORE.md themselves, on an archive of the make-believe Pi."""
    runbook = (REPO / "deploy" / "RESTORE.md").read_text(encoding="utf-8")
    script = "".join(runbook.split(f"\n{step}", 1)[1].split("```bash\n", 1)[1].split("```", 1)[0]
                     for step in steps)
    place = pi.tmp / "restored"
    script = script.replace("/home/sentinel/sentinel", str(place))
    # Whatever the runbook says by then, this test stays inside its own folder.
    assert not re.search(r"\b(sudo|systemctl|apt|pip|curl|wget|ssh|scp|rsync|nmcli)\b", script)
    paths = re.sub(r"https?://\S+|/dev/null", "", script).replace(str(place), "HERE")
    assert re.findall(r"(?<![\w.])[/~]\S+", paths) == []
    assert pi.backup()[0] == 0
    if steps == ("## Part 2",):                   # it only has what was pushed
        pi.git("clone", "-q", str(pi.tmp / "remote.git"), str(place), cwd=pi.tmp)
        (place / "data" / "state").mkdir(parents=True)
    p = subprocess.run(["bash", "-euo", "pipefail", "-c", script], timeout=60, cwd=pi.tmp,
                       env={**pi.env, "A": str(pi.unpacked())},
                       capture_output=True, text=True, check=False)
    assert p.returncode == 0, p.stdout + p.stderr
    assert pi.git("log", "-1", "--format=%s", cwd=place) == "never pushed"
    assert (place / "core" / "code.py").read_text() == "one = 1\ntwo = 2\nthree = 3\n"
    assert (place / "deploy" / "new tool.py").read_text() == "new\n"
    assert (place / "data" / "results" / "a run (1).json").exists()
    secrets = [place / "data" / "dashboard.json", place / "deploy" / "sentinel.env"]
    assert SECRETS[1] in secrets[0].read_text() and SECRETS[0] in secrets[1].read_text()
    assert [stat.S_IMODE(f.stat().st_mode) for f in secrets] == [0o600, 0o600]


def test_the_restore_runbook_covers_the_whole_archive(pi):
    """What the backup saves helps nobody when the runbook does not say what it is for."""
    assert pi.backup()[0] == 0
    top = pi.unpacked()
    runbook = (REPO / "deploy" / "RESTORE.md").read_text(encoding="utf-8")
    _, layout, steps = runbook.split("## Archive layout", 1)[1].split("```", 2)
    folders = {str(p.relative_to(top)) for d in (top, top / "system", top / "tunnel")
               for p in d.iterdir()}
    assert {"repo", "tools", "system/apt", "system/systemd-user"} <= folders
    lists = [p.name for p in (top / "MANIFEST").iterdir()]
    assert sorted(n for n in lists if not re.search(rf"\b{re.escape(n)}\b", layout)) == []
    assert sorted(f for f in folders
                  if not re.search(rf"^\s*{re.escape(Path(f).name)}/", layout, re.M)) == []
    # and every folder is put back by a step
    steps = steps.replace('"', "")
    assert sorted(f for f in folders if not re.search(rf"\$A/{re.escape(f)}[/ ]", steps)) == []


def test_backup_can_leave_out_what_can_be_downloaded(pi):
    _write(pi.repo / "data" / "state" / "makers.txt", "00:11:22 Example")
    rc, said = pi.backup("--no-tools", "--no-feeds")
    assert rc == 0, said
    with tarfile.open(pi.archive()) as tar:
        names = tar.getnames()
    assert not any("/tools/" in n or n.endswith(("vuln.sqlite", "makers.txt")) for n in names)
    assert any(n.endswith("data/state/known_hosts.json") for n in names)
    assert any("/pentest-tools/" in n for n in names)            # nobody can download those


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read everything")
def test_backup_says_what_it_could_not_save(pi):
    locked = _write(pi.repo / "data" / "state" / "provisioning.json", "{}")
    locked.chmod(0)
    pi.git("worktree", "add", "-q", str(pi.home / "second"), "-b", "second")
    _write(pi.home / "second" / "core" / "code.py", "unsaved work\n")
    rc, said = pi.backup()
    assert rc == 1 and "NOT COMPLETE" in said and "BACKUP COMPLETE" not in said
    gaps = said[said.index("Not in it:"):]
    assert "data/state/provisioning.json" in gaps and f"{pi.home}/second" in gaps
    assert pi.archive().stat().st_size > 0                       # the rest is there


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read everything")
def test_backup_names_a_folder_it_may_not_open(pi):
    """Git leaves such a folder out with a warning and status 0, a shell pattern finds
    nothing in it: the backup called itself complete without a service's own state."""
    locked = [pi.repo / "data" / "state" / "service", pi.repo / "new part",
              pi.etc / "cloudflared", pi.home / ".config" / "systemd" / "user"]
    tools = [_write(pi.home / "pentest-tools" / "logs" / f"{n}.log", "x") for n in range(23)]
    for folder in locked:
        _write(folder / "a.json", "{}")
    closed = [*locked, *tools, pi.repo / "core" / "__pycache__"]
    pi.env["LC_ALL"] = "de_DE.UTF-8"              # git has another word for "warning" then
    pi.command("git", '[ "$LC_ALL" = C ] || exec 2>/dev/null\nexec /usr/bin/git "$@"')
    for path in closed:
        path.chmod(0)
    try:
        _, looked = pi.backup("--dry-run")
        rc, said = pi.backup()
    finally:
        for path in closed:
            path.chmod(0o755)
    assert rc == 1 and "NOT COMPLETE" in said and "BACKUP COMPLETE" not in said
    gaps = said[said.index("Not in it:"):]
    for folder in locked:                         # once, though both listings meet some
        assert gaps.count(f"- {folder} (no permission") == 1, gaps
        assert f"NOT SAVED: {folder} (no permission" in looked
    # what tar could not read is named too, and how much of it is not
    assert gaps.count("pentest-tools/logs/") == 20 and "- 3 more like these" in gaps
    assert "__pycache__" not in said              # rebuilt anyway


def test_backup_does_not_miss_what_was_only_passing(pi):
    """A run saves itself through a temporary file, which is gone when tar gets there."""
    passing = [_write(pi.repo / "data" / "results" / ".run.json.tmp", "{}"),
               _write(pi.repo / "core" / ".code.py.swp", "x")]
    (pi.repo / "data" / "state" / "latest").symlink_to("not-here")
    pi.command("tar", f'rm -f "{passing[0]}" "{passing[1]}"\nexec /usr/bin/tar "$@"')
    rc, said = pi.backup()
    assert rc == 0 and "BACKUP COMPLETE" in said, said
    with tarfile.open(pi.archive()) as tar:       # a link that leads nowhere is still ours
        assert [m.linkname for m in tar if m.name.endswith("data/state/latest")] == ["not-here"]


def test_backup_survives_a_log_that_grows_meanwhile(pi):
    # tar then ends with 1, which used to end the script without an archive or a word.
    pi.command("tar", '/usr/bin/tar "$@" || exit $?\n'
                      f'case "$*" in "-c "*) stat -c "mode %a" {pi.out}/* >> {pi.log}; exit 1;; esac')
    rc, said = pi.backup()
    assert rc == 0 and "BACKUP COMPLETE" in said and pi.archive().exists()
    # and nobody else may read the archive while it is still being written
    assert "mode 600" in pi.log.read_text(encoding="utf-8")


def test_backup_refuses_what_it_does_not_know(pi):
    rc, said = pi.backup("--dryrun")
    assert rc == 2 and "unknown option: --dryrun" in said and list(pi.out.iterdir()) == []
