# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""``sentinel receipt``: the receipt of a scan as text, its exit status, and the trial."""
from __future__ import annotations

import json
import sys
from types import ModuleType, SimpleNamespace

import pytest

from core import cli
from core.config import Config
from core.schema import RunResult, utcnow_iso
from core.store import Store
from tests.reporting.test_receipt_report import BAD, place, record, run

ID = "20261201T090000_full_audit_a1b2c3"


@pytest.fixture
def box(tmp_path, monkeypatch):
    """An appliance with one saved scan: ``box(record)`` writes it and asks for its receipt."""
    config = Config(root=tmp_path)
    config.results_dir.mkdir(parents=True)
    monkeypatch.setattr(cli, "_config", lambda *a, **k: config)

    def ask(rec, *args):
        saved = {**run(rec), "run_id": ID, "schema_version": 1}
        (config.results_dir / f"{ID}.json").write_text(json.dumps(saved), encoding="utf-8")
        return cli.main(["receipt", *args])
    return ask


def test_the_newest_scan_and_a_named_one(box, capsys):
    assert box(record(lookups=2)) == 0
    said = capsys.readouterr().out
    assert said.startswith(f"Receipt of the scan {ID}\nThis scan sent 202 packets, nearly all")
    assert "192.0.2.11" in said and "Nothing left the network it was allowed in, except 2" in said
    assert box(record(lookups=2), ID) == 0 and capsys.readouterr().out == said


@pytest.mark.parametrize("rec, status", [
    (record(outside=[place(3)]), 1), (record(state="partly"), 1), ({"state": "none"}, 2),
    ("missing", 2), ([], 2), (record(0), 0)])
def test_the_exit_status(box, rec, status):
    assert box(rec) == status


def test_the_record_itself(box, capsys):
    rec = record()
    assert box(rec, "--json") == 0 and json.loads(capsys.readouterr().out) == rec
    assert box("missing", "--json") == 2 and json.loads(capsys.readouterr().out) is None


def test_what_cannot_be_read_is_said(box, capsys):
    assert box(record(), "no-such-run") == 2
    assert capsys.readouterr().err.startswith("error: ")


def test_hostile_names_reach_the_terminal_cleaned(box, capsys):
    rec = record(outside=[place(3, program="nuc\x1b[2Jlei\n" + BAD)])
    box(rec)
    said = capsys.readouterr().out
    assert "\x1b" not in said and "\x00" not in said and "\u202e" not in said


def test_the_trial(box, capsys, monkeypatch):
    package, tryout = ModuleType("core.receipt"), ModuleType("core.receipt.tryout")
    package.tryout, package.__path__ = tryout, []
    monkeypatch.setitem(sys.modules, "core.receipt", package)
    monkeypatch.setitem(sys.modules, "core.receipt.tryout", tryout)
    tryout.run = lambda config: {"ok": True, "lines": ["1,000 sent, 1,000 counted"]}
    assert box(record(), "test") == 0
    assert capsys.readouterr().out == "1,000 sent, 1,000 counted\n"
    tryout.run = lambda config: {"ok": False, "lines": ["1,000 sent, 990 counted"]}
    assert box(record(), "test") == 1


def test_without_a_witness_the_trial_says_so(box, capsys, monkeypatch):
    monkeypatch.setitem(sys.modules, "core.receipt", None)
    assert box(record(), "test") == 2
    assert "no witness to test" in capsys.readouterr().err


@pytest.mark.parametrize("rec, said", [
    (record(), "  receipt:  200 packets to 2 devices; nothing left the network it was allowed "
               "in\n"),
    ({"state": "none", "why": "The kernel refuses"}, "  receipt:  none. The kernel refuses.\n"),
    (None, "")])
def test_the_end_of_a_scan_has_one_line(tmp_path, monkeypatch, capsys, rec, said):
    done = RunResult(ID, "quick_recon", "192.0.2.0/24", utcnow_iso(), finished_at=utcnow_iso())
    done.stats.update({"receipt": rec} if rec else {})
    config = Config(root=tmp_path)
    monkeypatch.setattr("core.orchestrator.run_workflow",
                        lambda *a, **k: Store(done, tmp_path / "r.json"))
    assert cli._scan(SimpleNamespace(workflow="quick_recon", i_am_authorized=False), config,
                     "192.0.2.0/24", None, lambda: False) == 0
    out = capsys.readouterr().out
    assert out.endswith(said) if said else "receipt" not in out
