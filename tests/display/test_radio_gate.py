# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the pages beside the radio features' own learn from the engine (display/facts_radio.py):
little, in words, and nothing that makes a page be drawn again without a reason."""
from __future__ import annotations

import json
import os
import time
from dataclasses import replace

import pytest

from core.radio import KEYS, client, files, places
from core.radio.client import Live
from display import preview_alarms as made
from display.facts import Facts
from display.facts_radio import AGAIN_S, DEVICES, SHEETS, SOURCES, gate, shown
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


# --------------------------------------------------------------------------- #
# how often the two files are read
# --------------------------------------------------------------------------- #
class Desk:
    """An engine that writes, a panel that reads, and a clock the test moves."""

    def __init__(self, config, monkeypatch, page="radio-air"):
        self.t, self.config, self.reads = 100.0, config, []
        self.folder = files.make_live(config)
        real = client.live
        monkeypatch.setattr(client, "live", lambda c: self.reads.append(self.t) or real(c))
        self.facts = Facts(config, clock=lambda: self.t, sources=SOURCES)
        self.facts.look_at(page)

    def write(self, **board):
        files.write_json(self.folder / "live.json", {
            "at": time.time(), "pid": os.getpid(), "parts": views(), "board": {**BOARD, **board}})

    def pulse(self, pace="fast", **more):
        files.write_json(self.folder / "pulse.json", {"mono": time.monotonic(), "parts": {"air": {
            "rows": ["0" * 84] * 60, "names_in": 0, "pace": pace, "rate": 9.4,
            "flow": {"n": 5, "ms": 100, "rows": ["K" * 84] * 120},
            "heard": {"n": 5, "ms": 100, "rows": [[212, 81230, 0]] * 300, "fine": True}, **more}}})

    def go_on(self, seconds):
        """As the thread does it. Returns how often it looked."""
        end, looks = self.t + seconds, 0
        while self.t < end:
            self.facts.read_due()
            looks += 1
            self.t += self.facts.idle_time()
        return looks


@pytest.fixture
def desk(config, monkeypatch):
    return lambda **more: Desk(config, monkeypatch, **more)


def test_what_the_features_show_is_only_read_again_when_it_has_changed(desk):
    d = desk()
    d.write()
    for _ in range(8):
        d.t += .1
        d.facts.refresh("radio")
    assert len(d.reads) == 1
    d.write(channel=11)
    d.facts.refresh("radio")
    assert len(d.reads) == 2 and d.facts.model().radio.board["channel"] == 11
    d.t += AGAIN_S                              # unchanged for long: is the engine still there?
    d.facts.refresh("radio")
    assert len(d.reads) == 3


def test_another_page_gets_its_own_share_of_what_was_read(desk):
    d = desk()
    d.write()
    d.facts.refresh("radio")
    assert "devices" in d.facts.model().radio.part("guard")
    d.facts.look_at("network")
    d.facts.refresh("radio")
    assert "devices" not in d.facts.model().radio.part("guard") and len(d.reads) == 1


@pytest.mark.parametrize("page, pace, looks", [
    ("radio-air", "fast", 10), ("radio-air", "close", 10), ("radio-air", "slow", 4),
    ("radio-find", "fast", 4), ("system", "fast", 1), ("", "fast", 1)])
def test_only_the_picture_that_runs_is_looked_at_ten_times_a_second(desk, page, pace, looks):
    d = desk(page=page)
    d.write()
    d.pulse(pace)
    d.go_on(.3)
    assert d.go_on(2.9) <= looks * 3
    assert d.go_on(2.9) >= looks * 2 or looks == 1


def test_of_the_quick_values_only_what_is_drawn_reaches_the_model(desk):
    """Every change of the model costs a picture. While a row is a second, that is one."""
    d = desk()
    d.write()
    d.pulse()
    d.facts.refresh("radio")
    assert set(d.facts.model().radio.pulse("air")) == {"rows", "names_in", "pace", "flow"}
    d.pulse("slow")
    d.facts.refresh("radio")
    before = d.facts.model()
    d.pulse("slow", rate=1.1, flow={"n": 6, "ms": 100, "rows": ["A" * 84]}, heard=None)
    d.facts.refresh("radio")
    assert d.facts.model() is before or d.facts.model() == before
    assert "flow" not in before.radio.pulse("air")
    assert shown({"find": {"rssi": -50}}) == {"find": {"rssi": -50}}


@pytest.mark.parametrize("page, known", [("", True), ("system", True), ("network", False),
                                         ("radio-guard", False)])
def test_the_temperature_of_the_board_redraws_no_page_that_does_not_show_it(page, known):
    now = replace(_live(), board={**BOARD, "temp": 53, "frames_s": 212.0})
    board = gate(now, {}, page, AT).board
    assert board.get("temp") == (53 if known else None) and "frames_s" not in board
    assert "temp" not in gate(replace(now, fresh=False), {}, page, AT).board
