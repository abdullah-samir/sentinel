# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""`sentinel repairs`: the list, the check, and the exit status."""
from __future__ import annotations

import json

import pytest

import core.orchestrator as orch
from core import cli, readiness
from core.config import Config
from core.store import Store
from core.schema import RunResult
from reporting.repairs import cases, decisions
from tests.repairs.world import SSH, TELNET, TV, WEB, host, recheck, scan

WAS = scan(0, host(ports={23: TELNET, 80: WEB}, hostname="tvbox\x1b[31m"))


@pytest.fixture
def home(tmp_path, monkeypatch):
    config = Config(root=tmp_path, radio_enabled=False)
    config.results_dir.mkdir(parents=True)
    monkeypatch.setattr(cli, "_config", lambda: config)
    return config


def _save(config, run):
    (config.results_dir / f"{run['run_id']}.json").write_text(json.dumps(run))


def _call(*words):
    args = cli.build_parser().parse_args(["repairs", *words])
    return args.func(args)


def test_the_list(home, capsys):
    assert _call() == 2 and "no saved scan yet" in capsys.readouterr().out
    _save(home, WAS)
    assert _call() == 1
    said = capsys.readouterr().out
    assert "1 to do" in said and "Switch off Telnet, on tvbox" in said and "\x1b" not in said
    assert "Small things: 1 (sentinel repairs --all)" in said
    assert _call("--all") == 1 and "Protect the web page" in capsys.readouterr().out
    _save(home, scan(60, host(ports={22: SSH}), not_open={TV: {"23/tcp": "closed",
                                                               "80/tcp": "closed"}}))
    assert _call() == 0


@pytest.mark.parametrize("answer, status, word", [
    (dict(closed=[23, 2323]), 0, "Repaired, proven"),
    (None, 1, "Still there"),
    (dict(silent=[23], closed=[2323]), 2, "Not proven")])
def test_a_check(home, capsys, monkeypatch, answer, status, word):
    _save(home, WAS)
    seen = {}

    def run(workflow, target, **k):
        now = host(ports={80: WEB} if answer else {23: TELNET, 80: WEB})
        _save(home, dict(recheck(60, now, **(answer or {})), run_id=k["run_id"]))
        seen.update(k, workflow=workflow, target=target)
        store = Store(RunResult(run_id=k["run_id"], workflow=workflow, target=target,
                                started_at="", finished_at=""), home.results_dir)
        return store
    monkeypatch.setattr(orch, "run_workflow", run)
    _call()
    case = capsys.readouterr().out.split("  Switch off Telnet")[0].split()[-1]
    assert _call("check", case[:5]) == status
    said = capsys.readouterr().out
    assert word in said and (seen["workflow"], seen["target"]) == ("recheck", TV)
    assert seen["config"].nmap_port_spec == "23,2323,80"


def test_a_check_that_may_not_start_changes_nothing(home, capsys, monkeypatch):
    def busy(*a, **k):
        raise readiness.RunBusy({"workflow": "full_audit", "target": "192.0.2.0/24"})
    _save(home, WAS)
    before = recheck(60, host(ports={23: TELNET, 80: WEB}))
    _save(home, before)
    case = next(c for c in cases.load(home).cases if c.action.id == "telnet")
    decisions.note_check(home, case, before["run_id"])
    monkeypatch.setattr(readiness, "run_lock", busy)
    assert _call("check", case.id) == 3 and "already running" in capsys.readouterr().err
    assert decisions.load(home)["checks"][case.id]["run_id"] == before["run_id"]


def test_what_cannot_be_checked(home, capsys):
    _save(home, WAS)
    assert _call("check") == 2 and _call("check", "nothing") == 2
    assert "no thing to do has the id" in capsys.readouterr().err
