# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A scheduled run starts in time or not at all. What came due while the appliance was off,
had the wrong time or was read-only is counted as missed: it must not start in one burst
when that ends. Waiting for another scan to finish is something else."""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from core.config import Config
from dashboard.schedule import Scheduler
from dashboard.state import RunState

WHY = ("missed: the appliance was off, the dashboard was stopped or read-only, or the clock "
       "was wrong")


def at(text):
    return datetime.strptime(text, "%Y-%m-%d %H:%M").timestamp()


class Clocked:
    """A scheduler whose time the test sets. ``started`` are the runs that began;
    ``elsewhere`` = a scan runs that the dashboard did not start."""

    def __init__(self, root, now):
        (root / "workflows").mkdir()
        (root / "workflows" / "workflows.yaml").write_text(
            "nightly: { steps: [] }\nweekly: { steps: [] }\nsix_hourly: { steps: [] }\n",
            encoding="utf-8")
        self.now, self.started, self.elsewhere = at(now), [], False
        self.dash = SimpleNamespace(readonly=False)
        lock = threading.RLock()
        self.runs = RunState(lock=lock)
        self.sched = Scheduler(Config(root=root), self.runs, self.dash, lock, self._launch,
                               clock=lambda: self.now)

    def _launch(self, workflow, target, options):
        if self.elsewhere:
            return None
        self.started.append((workflow, datetime.fromtimestamp(self.now).strftime("%a %H:%M")))
        return f"run-{len(self.started)}"

    def daily(self, time_of_day="03:00"):
        return self.sched.create("nightly", "192.0.2.5", {}, "daily", at=time_of_day)

    def saved(self):
        """What the service finds when it starts again."""
        return json.loads(self.sched._path().read_text(encoding="utf-8"))

    def tick(self, now):
        self.now = at(now)
        self.sched.tick()

    def ticks(self, until, minutes=5):
        while self.now < at(until):
            self.now += minutes * 60
            self.sched.tick()


@pytest.fixture
def box(tmp_path):
    return Clocked(tmp_path, "2026-12-20 20:00")               # a Sunday


def _three(box):
    return (box.daily(), box.sched.create("weekly", "", {}, "weekly", at="02:00", dow=0),
            box.sched.create("six_hourly", "", {}, "interval", every_hours=6))


def test_a_corrected_clock_starts_nothing_that_was_due_in_between(box):
    """An appliance without a clock battery starts with the time it was switched off at, and
    learns the right one a moment later."""
    nightly, weekly, six_hourly = _three(box)
    box.sched.prime()                                          # nothing overdue, as far as it knows
    box.tick("2026-12-22 14:30")
    assert box.started == [] and box.sched.queue == []
    assert [s["missed"] for s in (nightly, weekly, six_hourly)] == [2, 1, 7]
    assert nightly["last_problem"] == f"2 runs {WHY}"
    assert weekly["last_problem"] == f"1 run {WHY}"
    assert nightly["next_run"] == at("2026-12-23 03:00")
    assert weekly["next_run"] == at("2026-12-28 02:00")
    assert six_hourly["next_run"] == at("2026-12-22 20:00")
    assert box.saved() == [nightly, weekly, six_hourly]
    box.tick("2026-12-22 14:31")
    assert box.started == [] and nightly["missed"] == 2        # counted once
    box.tick("2026-12-23 03:00")
    assert ("nightly", "Wed 03:00") in box.started             # the next one is a normal one
    assert "last_problem" not in nightly and nightly["missed"] == 2


def test_the_start_of_the_service_starts_nothing_that_was_due_before(box):
    """Here with the right time at once. The count is the same."""
    nightly, weekly, six_hourly = _three(box)
    box.now = at("2026-12-22 14:30")
    box.sched.prime()
    box.tick("2026-12-22 14:31")
    assert box.started == [] and box.sched.queue == []
    assert [s["missed"] for s in (nightly, weekly, six_hourly)] == [2, 1, 7]
    assert nightly["last_problem"] == f"2 runs {WHY}"
    assert nightly["next_run"] == at("2026-12-23 03:00")
    assert weekly["next_run"] == at("2026-12-28 02:00")
    assert six_hourly["next_run"] == at("2026-12-22 20:30")    # an interval begins anew


@pytest.mark.parametrize("start, started, missed", [
    ("2026-12-21 08:00", [("six_hourly", "Mon 08:00")], 1),    # due at this very moment
    ("2026-12-21 08:01", [], 2)])                              # a minute ago: not made up for
def test_a_run_due_when_the_service_starts_is_started_or_counted(box, start, started, missed):
    six_hourly = _three(box)[2]
    box.now = at(start)
    box.sched.prime()
    box.sched.tick()
    assert (box.started, six_hourly["missed"]) == (started, missed)


@pytest.fixture
def summer_time(monkeypatch):
    """A place where 29 March 2026 has 23 hours and 25 October 2026 has 25."""
    monkeypatch.setenv("TZ", "CET-1CEST,M3.5.0,M10.5.0/3")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


@pytest.mark.parametrize("seen_by", ["prime", "tick"])
@pytest.mark.parametrize("made, seen, missed, following", [
    ("2026-03-28 12:00", "2026-03-29 15:45", 2, "2026-03-30 15:29"),
    ("2026-10-24 12:00", "2026-10-25 15:20", 1, "2026-10-25 15:29")])
def test_a_day_of_23_or_25_hours_is_one_day(summer_time, tmp_path, made, seen, missed,
                                            following, seen_by):
    box = Clocked(tmp_path, made)
    nightly = box.daily("15:29")
    box.now = at(seen)
    getattr(box.sched, seen_by)()
    assert (nightly["missed"], nightly["next_run"]) == (missed, at(following))


@pytest.mark.parametrize("kind", ["daily", "weekly"])
def test_a_schedule_made_in_the_hour_that_comes_twice_runs_once(summer_time, tmp_path, kind):
    """At 02:10 for the second time, 02:30 is still ahead."""
    box = Clocked(tmp_path, "2026-10-25 02:10")
    box.now += 3600
    row = box.sched.create("nightly", "", {}, kind, at="02:30", dow=6)
    assert row["next_run"] == box.now + 20 * 60
    box.ticks("2026-10-25 04:00")
    assert len(box.started) == 1 and "missed" not in row


@pytest.mark.parametrize("nonsense", [0, -1, -1e300])
def test_a_due_time_that_cannot_be_is_one_missed_run(box, nonsense):
    """From an edited file. Not one for every day since 1970, and the counting ends."""
    nightly, _, six_hourly = _three(box)
    nightly["next_run"] = six_hourly["next_run"] = nonsense
    box.sched.prime()
    assert (nightly["missed"], nightly["next_run"]) == (1, at("2026-12-21 03:00"))
    assert (six_hourly["missed"], six_hourly["next_run"]) == (1, at("2026-12-21 02:00"))


def test_the_end_of_read_only_mode_starts_nothing_that_was_due_in_between(box):
    nightly, weekly, six_hourly = _three(box)
    box.dash.readonly = True
    box.ticks("2026-12-22 14:30")
    # already said while that mode is on, and "Next run" is never a time long gone
    assert [s["missed"] for s in (nightly, weekly, six_hourly)] == [2, 1, 7]
    assert all(s["next_run"] > box.now for s in (nightly, weekly, six_hourly))
    box.dash.readonly = False
    box.tick("2026-12-22 14:31")
    assert box.started == []
    box.ticks("2026-12-22 20:05")
    assert box.started == [("six_hourly", "Tue 20:01")]        # and on it goes


@pytest.mark.parametrize("time, starts", [
    ("2026-12-21 02:59", False), ("2026-12-21 03:00", True), ("2026-12-21 03:10", True),
    ("2026-12-21 03:11", False)])
def test_ten_minutes_late_is_still_in_time(box, time, starts):
    nightly = box.daily()
    box.tick(time)
    assert len(box.started) == starts
    assert nightly.get("missed", 0) == (time == "2026-12-21 03:11")


def test_a_short_read_only_phase_only_delays_a_run(box):
    nightly = box.daily()
    box.dash.readonly = True
    box.tick("2026-12-21 03:01")
    assert box.started == [] and "missed" not in nightly
    box.dash.readonly = False
    box.tick("2026-12-21 03:08")
    assert box.started == [("nightly", "Mon 03:08")] and "missed" not in nightly


def test_after_a_gap_the_run_that_is_just_due_still_starts(box):
    nightly = box.daily()
    box.tick("2026-12-23 03:05")
    assert nightly["missed"] == 2                              # Monday and Tuesday
    assert box.started == [("nightly", "Wed 03:05")]
    assert nightly["next_run"] == at("2026-12-24 03:00")


@pytest.mark.parametrize("other, readonly_meanwhile", [
    ("dashboard", False), ("dashboard", True), ("command line", False)])
def test_waiting_for_another_scan_is_not_being_late(box, other, readonly_meanwhile):
    nightly = box.daily()
    if other == "dashboard":
        box.runs.try_start("long one", "", "other-run")
    else:
        box.elsewhere = True
    box.tick("2026-12-21 03:00")
    assert box.started == [] and box.sched.list()[0]["queued"]
    box.dash.readonly = readonly_meanwhile
    box.ticks("2026-12-21 08:00")
    assert box.sched.list()[0]["queued"] and "missed" not in nightly
    box.dash.readonly = False
    box.runs.finish()
    box.elsewhere = False
    box.tick("2026-12-21 08:06")
    assert box.started == [("nightly", "Mon 08:06")]
    assert "missed" not in nightly and "last_problem" not in nightly


def test_waiting_runs_do_not_outlast_read_only_mode(box):
    """They waited for another scan. That ended, but then only read-only mode held them."""
    both = [box.daily(), box.daily()]
    box.runs.try_start("long one", "", "other-run")
    box.tick("2026-12-21 03:00")
    box.dash.readonly = True
    box.ticks("2026-12-21 05:00")
    box.runs.finish()
    box.ticks("2026-12-21 05:10")
    assert all(row["queued"] for row in box.sched.list())      # their turn, a moment ago
    box.ticks("2026-12-21 05:15")
    for row in box.sched.list():
        assert not row["queued"] and "waiting_since" not in row
        assert (row["missed"], row["last_problem"]) == (1, f"1 run {WHY}")
    assert box.saved() == both
    box.dash.readonly = False
    box.tick("2026-12-21 05:16")
    assert box.started == [] and both[0]["next_run"] == at("2026-12-22 03:00")


@pytest.mark.parametrize("hours", [0, -6, "often", None])
def test_an_interval_that_is_none_is_put_aside(box, hours):
    """From an edited file. Stepping over its missed runs must come to an end."""
    broken = box.sched.create("six_hourly", "", {}, "interval", every_hours=6)
    broken["every_hours"] = hours
    box.tick("2026-12-22 14:30")
    assert box.started == []
    assert broken["next_run"] > box.now + timedelta(days=300).total_seconds()
