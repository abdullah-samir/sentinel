# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the two records have in common, the one of the dropouts and the one of the power supply:
where they are kept, when they are written, and how a time of day is put right."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest

from display import dropouts, facts_supply, records
from tests.display.fakes import NOW


class Kept:
    """One of the two, with both clocks. ``happens()`` is something to write down."""

    def __init__(self, config, name):
        self.config, self.name, self.t, self.now = config, name, 5000.0, NOW
        self.starts()

    def starts(self):
        """The panel does, and reads what was written."""
        self.record = dropouts.Record(self.config, self.t, self.now) \
            if self.name == "dropouts" else facts_supply.Record(self.config, "this start")
        self.look()

    def look(self, there=False, seconds=10):
        self.t, self.now = self.t + seconds, self.now + timedelta(seconds=seconds)
        if self.name == "dropouts":
            self.record.look("link" if there else "", self.t, self.now)
            return
        self.record.note("voltage", there, False, self.t)
        self.record.settle(self.t, self.now)
        self.record.save(self.t)

    def happens(self):
        """For half a minute, and then it is over. Returns when it began or was seen last."""
        for there in (True, True, True, False, False, False):
            self.look(there)
        return self.last

    @property
    def last(self):
        return self.record.shown()[0].since if self.name == "dropouts" else \
            self.record.signs["voltage"].seen.last

    @property
    def times(self):
        return len(self.record.entries) if self.name == "dropouts" else \
            self.record.signs["voltage"].seen.times

    @property
    def path(self):
        return records.path(self.config, self.name)

    @property
    def written(self):
        """The same time, in the file."""
        said = json.loads(self.path.read_text())
        return records.time_of(said["dropouts"][-1]["since"] if self.name == "dropouts" else
                               said["signs"]["voltage"]["last"])


@pytest.fixture(params=["dropouts", "supply"])
def kept(request, config):
    return Kept(config, request.param)


@pytest.fixture
def disk(monkeypatch):
    """``disk["full"]``: nothing can be written. ``disk["writes"]``: how often it was tried."""
    state, put = {"full": False, "writes": 0}, records.os.replace

    def replace(new, target):
        state["writes"] += 1
        if state["full"]:
            raise OSError(28, "No space left on device")
        put(new, target)
    monkeypatch.setattr(records.os, "replace", replace)
    return state


def test_both_are_kept_beside_the_panels_other_files(kept):
    kept.happens()
    kept.look(seconds=60)
    folder = kept.config.root / "data" / "state"
    assert kept.path == folder / f"panel_{kept.name}.json"
    assert [p.name for p in folder.iterdir() if kept.name in p.name] == [kept.path.name]
    assert json.loads(kept.path.read_text())["version"] == 1 and kept.written == kept.last


def test_the_next_start_of_the_panel_goes_on_with_it(kept):
    at = kept.happens()
    kept.look(seconds=60)
    kept.starts()
    assert (kept.times, kept.last) == (1, at)
    kept.happens()
    assert kept.times == 2


def test_the_card_is_written_to_once_a_minute_at_most_and_only_for_news(kept, disk):
    for _ in range(60):                                 # an hour in which it never stops
        kept.happens()
    assert 1 < disk["writes"] <= 61
    kept.look(seconds=60)
    told = disk["writes"]
    for _ in range(300):
        kept.look()
    assert disk["writes"] == told and kept.written == kept.last


def test_what_cannot_be_written_is_said_once_and_tried_again(kept, disk, caplog):
    disk["full"] = True
    kept.happens()
    for _ in range(30):
        kept.look()
    assert disk["writes"] >= 5 and caplog.text.count("cannot be saved") == 1
    disk["full"] = False
    kept.look(seconds=60)
    assert kept.written == kept.last                    # nothing is lost
    disk["full"] = True                                 # and later again
    kept.happens()
    kept.look(seconds=60)
    assert caplog.text.count("cannot be saved") == 2


def test_a_damaged_file_is_said_and_replaced(kept, caplog):
    kept.path.write_text('{"version": 1, "dro')
    kept.starts()
    assert kept.times == 0 and "cannot be read" in caplog.text
    kept.happens()
    kept.look(seconds=60)
    assert kept.written == kept.last


def test_the_time_of_day_is_put_right_also_when_it_is_over(kept):
    """The time comes from the internet, so the clock is set some seconds after that is back."""
    at = kept.happens()
    kept.now += timedelta(days=40)
    kept.look()
    assert kept.last == at + timedelta(days=40)
    kept.look(seconds=60)
    assert kept.written == kept.last


def test_a_time_does_not_waver_with_a_clock_that_is_a_little_off(kept, disk):
    at = kept.happens()
    kept.look(seconds=60)
    told = disk["writes"]
    for off in (40, -70, 60, -30):
        kept.now += timedelta(seconds=off)
        kept.look(seconds=60)
        assert kept.last == at
    assert disk["writes"] == told


@pytest.mark.parametrize("text, year", [
    ("2026-03-14T14:07:00", 2026), ("2026-03-14T14:07:00+02:00", 2026), ("0001-01-01", None),
    ("9999-12-31T23:59:59", None), ("yesterday", None), ("", None), (None, None), (5, None)])
def test_a_time_that_nobody_can_have_noted_is_none(text, year):
    at = records.time_of(text)
    assert at.year == year and at.tzinfo if year else at is None
