"""Tests for core.schema helpers — notably the human-readable run id format."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from core.schema import (NO_TIME, RunResult, id_moment, make_run_id, moment, run_order,
                         valid_run_id)


def test_run_id_new_format():
    rid = make_run_id("quick_recon", "10.77.1.0/24")
    # YYYY-MM-DD_HH-MM_<workflow>_<target>_<shortid>
    assert re.fullmatch(
        r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}_quick-recon_10\.77\.1\.0-24_[0-9a-f]{6}", rid
    ), rid
    # filesystem-safe: only [a-z0-9._-]
    assert re.fullmatch(r"[a-z0-9._-]+", rid)


def test_run_id_is_time_sortable_prefix():
    rid = make_run_id("quick_recon", "10.0.0.1")
    assert rid.startswith(datetime.now(timezone.utc).strftime("%Y-%m-%d_"))


def test_valid_run_id_rejects_traversal_and_separators():
    assert valid_run_id("2026-10-09_18-28_quick-recon_10.77.1.0-24_e369d6")
    assert valid_run_id(make_run_id("full_audit", "10.0.0.0/24"))
    for bad in ("../etc/passwd", "a/b", "a\\b", "..", ".hidden", "-lead", "", None, 5):
        assert not valid_run_id(bad), bad


def test_run_id_sanitizes_workflow_and_target():
    rid = make_run_id("Full Audit!", "192.168.0.0/16")
    assert "_full-audit_" in rid          # lowercased, non-alnum -> '-'
    assert "_192.168.0.0-16_" in rid      # '/' -> '-', dots kept


def test_run_id_omits_empty_target():
    rid = make_run_id("quick_recon", "")
    assert re.fullmatch(
        r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}_quick-recon_[0-9a-f]{6}", rid
    ), rid


def test_run_id_unique():
    a = make_run_id("quick_recon", "10.0.0.0/24")
    b = make_run_id("quick_recon", "10.0.0.0/24")
    assert a != b                          # uuid suffix differs


def test_compute_stats_tolerates_an_unusable_stats_value():
    for odd in (None, [], "x"):
        run = RunResult(run_id="r", workflow="w", target="", started_at="t", stats=odd)
        run.compute_stats()
        assert run.stats["hosts_up"] == 0 and run.stats["findings_total"] == 0


def test_runs_are_ordered_by_the_moment_they_started():
    def run(run_id, started):
        return {"run_id": run_id, "started_at": started}
    dated = [run("a", "2026-01-01T13:00:00+02:00"), run("b", "2026-01-01T11:30:00Z"),
             run("c", "2026-01-01T11:30:00.5"), run("d", "2026-01-02")]
    assert sorted(reversed(dated), key=run_order) == dated
    assert run_order(RunResult("b", "w", "", "2026-01-01T11:30:00Z")) == run_order(dated[1])
    assert run_order(run("x", "2026-01-02")) > run_order(dated[3])       # the same start: by id


def test_a_run_without_a_usable_start_is_older_than_every_other():
    first = run_order({"run_id": "a", "started_at": "0001-01-01T00:00:00Z"})
    for start in (None, "", "soon", "2026-13-45", 7, [1], {}, True):
        order = run_order({"run_id": "z", "started_at": start})
        assert order == (NO_TIME, "z") and order < first, start
    assert run_order({}) == (NO_TIME, "") and run_order({"run_id": None})[1] == ""


def test_a_run_id_tells_when_its_scan_began():
    now = datetime.now(timezone.utc).timestamp()
    assert now - 120 < id_moment(make_run_id("quick_recon", "10.0.0.0/24")) <= now
    day = moment("2026-10-07T14:32:00Z")
    assert id_moment("2026-10-07_14-32_wifi-scan_e369d6") == day
    assert id_moment("20261007T143210_quick_recon_a1b2c3") == day        # as the first runs had it
    for name in ("", None, 5, "notes", "run-7", "2026-10-07", "2026-10-07_14-32", "2026-13-45_99-99_x",
                 "copy of 2026-10-07_14-32_wifi-scan_e369d6"):
        assert id_moment(name) == NO_TIME, name
