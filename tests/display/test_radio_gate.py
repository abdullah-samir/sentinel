# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the pages beside the radio features' own learn from the engine (display/facts_radio.py):
little, in words, and nothing that makes a page be drawn again without a reason."""
from __future__ import annotations

import json
from dataclasses import replace

import pytest

from core.radio import KEYS, places
from core.radio.client import Live
from display import preview_alarms as made
from display.facts import Facts
from display.facts_radio import DEVICES, SHEETS, SOURCES, gate
from display.model import RadioNow
from display.preview_alarms import AT, BOARD, CAMERA, LAMP, door, view, views

BIG = 10 ** 400
JUNK = (None, 7, "x", [], {}, [None, 3], {"a": 1}, BIG, float("nan"), True)


def _live(*changes, carried=False, fresh=True, at=AT):
    return Live(fresh, "" if fresh else "Not running.", at, BOARD, {}, views(*changes), {},
                carried)


def _on(rssi="strong", now=True, key=LAMP):
    return {"guard": {"devices": [{"key": key.upper(), "mac": key, "name": "x", "now": now,
                                   "signal": rssi, "rssi": -58}]}}


def test_a_page_gets_the_few_values_it_can_show():
    out = gate(_live(made.ATTACK, {"guard": {"new_now": 2}, "rollcall": {"missing_n": 1}},
                     carried=True), {LAMP: {"place": "Garage", "at": 5}}, "system", AT)
    assert [a.kind for a in out.alarms] == ["attack"] and out.carried is True
    assert out.places == {LAMP: "Garage"}
    assert out.brief == {"new": 2, "silent": 1, "busy": "", "lent": "", "radar": False}
    assert set(out.part("proof")) == {"state", "why", "headline", "level"}


@pytest.mark.parametrize("change, busy", [
    ({"find": {"active": True}}, "find"), ({"reach": {"running": {"id": 1}}}, "reach"),
    ({"ears": {"compare": {"running": True}}}, "ears"),
    ({"ears": {"compare": {"running": False}}, "reach": {"running": None}}, "")])
def test_it_knows_what_is_under_way(change, busy):
    assert gate(_live(change), {}, "scan", AT).brief["busy"] == busy


@pytest.mark.parametrize("change, lent", [
    ({"find": {"active": True, "source": "adapter"}}, "find"),
    ({"find": {"active": True, "source": "board"}}, ""), ({"reach": {"running": {"id": 1}}}, "reach"),
    ({"reach": {"running": {"note": "This test listens with the box's own connection."}}}, ""),
    ({"ears": {"compare": {"running": True}}}, "ears"), ({}, "")])
def test_it_knows_who_has_the_adapter(change, lent):
    assert gate(_live(change), {}, "hotspot", AT).brief["lent"] == lent


def test_a_roll_call_that_cannot_tell_misses_nobody():
    for more in ({"state": "waiting"}, {"apart": True}):
        out = gate(_live({"rollcall": {"missing_n": 5, **more}}), {}, "devices", AT)
        assert out.brief["silent"] == 0


@pytest.mark.parametrize("now", ["still", "moving", "learning", "paused"])
def test_the_movement_radar_only_says_that_it_is_on(now):
    out = gate(_live({"motion": {"now": now, "headline": "All as usual"}}), {}, "system", AT)
    assert out.brief["radar"] is True
    assert now not in json.dumps(out.brief)
    assert gate(_live({"motion": {"now": "off"}}), {}, "system", AT).brief["radar"] is False


@pytest.mark.parametrize("page", ["system", "network", "scan", "overview", "", *DEVICES])
def test_only_the_pages_with_devices_get_what_is_said_of_devices(page):
    walk = {"outside": False, "spots": [
        {"label": "Garage", "tone": "weak", "state": "ok", "word": "Weak"},
        {"label": "Attic", "tone": "weak", "state": "failed", "word": "Weak"}]}
    brief = gate(_live(_on(), made.DOOR, {"reach": {"last": walk}}), {}, page, AT).brief
    if page not in DEVICES:
        assert set(brief) == {"new", "silent", "busy", "lent", "radar"}
        return
    assert brief["on_air"] == {LAMP: "strong"} and brief["weak"] == {"garage"}
    assert brief["doors"] == ((LAMP, "kitchen lamp has opened its own hotspot", True, "bad"),)


def test_who_is_not_heard_now_and_whose_hotspot_is_a_copy_is_left_out():
    copy = {"doors": {"doors": [door(imitated=True), door(kind="elsewhere"),
                                door(device=None)]}}
    brief = gate(_live(_on(now=False), copy), {}, "devices", AT).brief
    assert brief["on_air"] == {} and brief["doors"] == ()


def test_without_an_engine_there_are_only_the_places():
    out = gate(_live(made.ATTACK, fresh=False, carried=True), {CAMERA: {"place": "Attic"}},
               "devices", AT)
    assert (out.alarms, out.brief, out.carried) == ((), {}, False)
    assert out.places == {CAMERA: "Attic"} and out.fresh is False


@pytest.mark.parametrize("junk", JUNK, ids=lambda j: str(j)[:12])
def test_damaged_views_cost_nothing(junk):
    fields = ("incidents", "since", "doors", "devices", "new_now", "missing_n", "running", "last",
              "compare", "now", "candidates", "active", "on", "apart")
    odd = {key: dict.fromkeys(fields, junk) for key in KEYS}
    rows = {key: dict.fromkeys(fields, [dict.fromkeys((*fields, "device", "key", "spots", "label",
                                                       "kind", "level", "title"), junk)])
            for key in KEYS}
    for change in (odd, rows):
        for page in ("system", "devices", *SHEETS[:2]):
            assert isinstance(gate(_live(change), {}, page, AT), RadioNow)


def test_an_evening_does_not_redraw_a_page():
    """All ten features at work for ten minutes: page System sees another model only when one of
    its few values differs."""
    def evening(second):
        return _live({"guard": {"devices_now": second % 23, "frames_s": second,
                                "devices": [{"key": LAMP, "now": True, "signal": "fair",
                                             "rssi": -60 - second % 9}]},
                      "motion": {"now": "moving" if second % 7 else "still"},
                      "find": {"active": True, "source": str(second)},
                      "ears": {"ears": [second]}, "air": {"busy": second / 600}}, made.ATTACK,
                     at=AT + second)
    seen = [gate(evening(s), {}, "system", AT + s) for s in range(0, 600, 3)]
    assert all(m == seen[0] for m in seen)
    assert gate(_live({"guard": {"new_now": 1}}), {}, "system", AT) != seen[0]


def test_a_place_is_there_without_an_engine_and_without_a_scan(config):
    places.set_place(config, LAMP, "Garage")
    facts = Facts(config, sources=SOURCES)
    facts.refresh("radio")
    assert facts.model().radio.places == {LAMP: "Garage"}
    assert facts.model().radio.fresh is False


def test_the_words_of_the_engine_stay_as_they_are():
    out = gate(_live({"jam": view("<b>odd</b>", "bad")}), {}, "network", AT)
    assert out.part("jam")["headline"] == "<b>odd</b>"
    assert replace(out, quick={}) == out
