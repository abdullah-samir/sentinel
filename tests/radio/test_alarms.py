# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What needs somebody now: one rule for the idle screen, the panel's pages and the bar of the
dashboard (``core/radio/words.py``)."""
from __future__ import annotations

import pytest

from core.radio.words import alarms, needs_look

NOW = 1_800_000_000.0


def _case(**changes) -> dict:
    return {"kind": "disconnect", "verdict": "attack", "level": "bad", "on": False,
            "first": NOW - 1000, "last": NOW - 840, "title": "Attack on your Wi-Fi", **changes}


def _door(**changes) -> dict:
    return {"level": "bad", "first": NOW - 7200, "last": NOW - 3600, "now": False,
            "device": {"name": "lamp"}, "title": "lamp opened its own hotspot", **changes}


def _guard(**changes) -> dict:
    return {"on": True, "level": "warn", "since": NOW - 700, "headline": "No sensor board",
            "state": "unavailable", **changes}


def _cases(*cases) -> dict:
    return {"proof": {"incidents": list(cases)}}


def _kinds(parts, board=None) -> list:
    return [a.kind for a in alarms(parts, NOW, board)]


@pytest.mark.parametrize("case, kinds", [
    (_case(), ["attack"]),
    (_case(last=NOW - 899), ["attack"]),
    (_case(last=NOW - 900), []),                           # over, and no news any more
    (_case(last=NOW - 9000, on=True), ["attack"]),         # it goes on
    (_case(last=NOW + 60), []),                            # the clock was set back
    (_case(verdict="own"), []),
    (_case(verdict="unclear", level="note"), []),
    (_case(kind="gone", verdict="gone", level="warn", on=True), []),
    (_case(kind="second"), ["second"]),                    # its verdict can be "attack" as well
    (_case(kind="second", level="warn"), []),
])
def test_which_cases_are_news(case, kinds):
    assert _kinds(_cases(case)) == kinds


def test_an_attack_says_since_when_and_until_when():
    over, = alarms(_cases(_case()), NOW)
    goes_on, = alarms(_cases(_case(on=True)), NOW)
    assert (over.part, over.level, over.title) == ("proof", "bad", "Attack on your Wi-Fi")
    assert (over.since, over.until) == (NOW - 1000, NOW - 840)
    assert goes_on.until is None


def test_at_most_one_alarm_per_kind():
    assert _kinds(_cases(_case(on=True), _case(), _case(kind="second"))) == ["attack", "second"]


def test_a_disturbed_radio():
    jam = {"level": "bad", "since": NOW - 60, "headline": "Your Wi-Fi is disturbed"}
    alarm, = alarms({"jam": jam}, NOW)
    assert (alarm.kind, alarm.title, alarm.since) == ("jam", "Your Wi-Fi is disturbed", NOW - 60)
    assert _kinds({"jam": {**jam, "level": "warn"}}) == []


def test_an_open_hotspot_is_an_alarm_for_a_day_and_only_while_it_is_in_the_list():
    alarm, = alarms({"doors": {"doors": [_door()]}}, NOW)
    assert (alarm.kind, alarm.name, alarm.until) == ("door", "lamp", NOW - 3600)
    assert alarms({"doors": {"doors": [_door(now=True)]}}, NOW)[0].until is None
    assert _kinds({"doors": {"doors": [_door(last=NOW - 90000)]}}) == []
    assert _kinds({"doors": {"doors": [_door(level="warn")]}}) == []
    assert _kinds({"doors": {"doors": [], "earlier": [_door()]}}) == []


def test_a_hot_board_as_long_as_it_is_hot():
    hot = {"talking": True, "temp": 90, "hot_since": NOW - 60}
    alarm, = alarms({}, NOW, hot)
    assert (alarm.part, alarm.kind, alarm.level, alarm.title) == (
        "guard", "hot", "warn", "The sensor board is hot")
    assert alarm.since == NOW - 60 and alarm.until is None
    for temp in (86, None, "90", True):
        assert _kinds({}, {**hot, "temp": temp}) == []
    assert _kinds({}, {**hot, "temp": 88}) == ["hot"]      # it does not come and go with a degree
    assert _kinds({}, {"temp": 89, "hot_since": None}) == []
    assert alarms({}, NOW, {"temp": 95})[0].since == NOW
    assert _kinds({"guard": _guard()}, {"talking": False, "temp": 95}) == ["hot", "silent"]
    assert _kinds(_cases(_case()), hot) == ["attack", "hot"]


def test_a_silent_board_after_ten_minutes():
    silent = {"talking": False}
    assert _kinds({"guard": _guard()}, silent) == ["silent"]
    assert _kinds({"guard": _guard(since=NOW - 500)}, silent) == []
    assert _kinds({"guard": _guard()}, {"talking": True}) == []
    assert _kinds({"guard": _guard()}) == []                # nothing is known of the board
    assert _kinds({"guard": _guard(on=False)}, silent) == []


def test_the_most_urgent_comes_first():
    parts = {"guard": _guard(), "doors": {"doors": [_door()]}, "jam": {"level": "bad"},
             **_cases(_case(kind="second"), _case())}
    assert _kinds(parts, {"talking": False}) == ["attack", "jam", "door", "second", "silent"]


@pytest.mark.parametrize("junk", [
    None, [], 7, "x", {}, {"proof": 5, "jam": [], "doors": {"doors": 5}, "guard": None},
    _cases(None, 5, _case(first=10 ** 400, last=None, title=[1])),
    {"jam": {"level": "bad", "since": 10 ** 400}},
    {"doors": {"doors": [_door(device=5, title=None, first="x")]}},
])
def test_damaged_views_raise_nothing(junk):
    assert isinstance(alarms(junk, NOW, junk), list)


def test_words_from_the_air_are_one_clean_line():
    alarm, = alarms(_cases(_case(title="a\nb\x1b" + "c" * 500)), NOW)
    assert alarm.title.startswith("a b c") and len(alarm.title) == 60


def test_only_the_guard_speaks_for_a_board_that_is_not_there():
    missing = {"state": "unavailable", "level": "warn"}
    assert needs_look("guard", missing)
    assert not needs_look("proof", missing) and not needs_look("jam", missing)


@pytest.mark.parametrize("view, look", [
    ({"state": "ok", "level": "bad"}, True), ({"state": "learning", "level": "warn"}, True),
    ({"state": "ok", "level": "note"}, False), ({"state": "ok", "level": "good"}, False),
    ({"level": "bad"}, False),                              # a block of the report has no state
    (None, False), ([], False), ({}, False),
])
def test_what_counts_as_a_warning(view, look):
    assert needs_look("jam", view) is look
