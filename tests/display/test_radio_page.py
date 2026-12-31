# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The page Radio: what needs a look stands at the top, and the way to a check at the end."""
from __future__ import annotations

from dataclasses import replace

import pytest

from display.model import RadioNow
from display.pages import Clock, View, compose, discover
from display.preview_alarms import ATTACK, DOOR, JAM, QUIET, SILENT, with_radio
from tests.display.fakes import MODEL, NOW, Rig
from tests.display.test_pages import check, everything_written

CLOCK = Clock(NOW, 0.0)
PAGE = next(p for p in discover() if p.name == "radio")
ALL = [f.key for f in PAGE.features]


def names(m):
    return [b.name for b in PAGE.blocks(m, CLOCK)]


def said(m):
    return everything_written(PAGE, m).replace(" | ", " ")


def test_in_calm_times_there_are_the_features_and_the_check():
    assert names(with_radio(MODEL)) == ["board", *ALL, "check", "more"]
    assert "dashboard, Settings, Radio" in said(with_radio(MODEL))


@pytest.mark.parametrize("changes, words", [
    ((ATTACK,), "Look at: Wi-Fi alarms."), ((ATTACK, DOOR), "Look at: Wi-Fi alarms, Side doors."),
    ((ATTACK, DOOR, JAM, {"ears": {"level": "warn"}}, {"reach": {"level": "warn"}}),
     "and 2 more.")])
def test_what_needs_a_look_is_named(changes, words):
    m = with_radio(MODEL, *changes)
    assert names(m)[:2] == ["board", "look"] and words in said(m)
    assert [n for n in names(m) if n in ALL] == ALL             # the order stays
    check(compose(PAGE, m, CLOCK, View()))


def test_a_silent_board_is_said_once():
    down = {key: {"state": "unavailable", "level": "warn"} for key in ALL if key != "guard"}
    m = with_radio(MODEL, SILENT, down, board=QUIET)
    assert "look" not in names(m) and "says nothing" in said(m)


def test_the_check_is_there_only_when_it_can_be_started(config):
    assert "check" not in names(replace(with_radio(MODEL), readonly=True))
    none = replace(with_radio(MODEL), presets=())
    assert names(none) == ["board", *ALL]
    off = replace(MODEL, radio=RadioNow(False, "The radio features are switched off."))
    assert names(off) == ["off"]


def test_the_check_opens_the_sheet_of_its_scan_and_starts_nothing(config):
    rig = Rig(config, with_radio(MODEL)).begin().go("radio")
    rig.app._shown().focus = "check"
    rig.tap("ok")
    assert rig.overlay == "SetupSheet" and rig.app.sheet.workflow == "radio_check"
    assert not rig.starting
    rig.tap("left")
    assert rig.app.page.name == "radio" and rig.app._shown().focus == "check"


def test_one_line_says_what_is_heard_on_5_ghz_and_what_is_missing():
    def with_ear(far):
        m = with_radio(MODEL)
        return replace(m, radio=replace(m.radio, far=far))
    assert "far" not in names(with_ear({}))
    there = with_ear({"on": True, "said": "The stick for 5 GHz listens on channel 36."})
    assert names(there)[:2] == ["board", "far"] and "channel 36" in said(there)
    away = with_ear({"on": False, "said": "No ear for 5 GHz."})
    assert names(away).index("far") > names(away).index(ALL[-1])
    assert "No ear for 5 GHz" in said(away)
    for m in (there, away):
        check(compose(PAGE, m, CLOCK, View()))
