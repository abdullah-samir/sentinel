# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The roll call on the panel: every state fits the screen and can be read to its end, the rows
do what they say, and nothing starts by itself."""
from __future__ import annotations

from dataclasses import replace

import pytest

from core.config import Config
from core.radio import rollcall_words as words
from core.radio.parts import Answer
from display import actions, preview_radio_rollcall, radio_parts
from display.model import Outcome, Plan, RadioNow, Running
from display.page_radio import RadioPage
from display.pages import Layout, View, compose
from display.preview import CLOCK
from display.preview_radio_rollcall import CALL, device, heard
from display.radio_rollcall import DeviceSheet, RollcallPanel, UnknownSheet
from tests.display import fakes
from tests.display.test_pages import check, edges

BASE = replace(fakes.MODEL, presets=(CALL, *fakes.MODEL.presets))
LAMP = device(1, "Kitchen lamp", "rare")
EVIL = "\"><b>x</b>" + "k" * 40
OFF = words.without(*words.SWITCHED_OFF[:3], 0.0)
OK = {"state": "ok", "why": "", "headline": "", "level": "none"}


def scenes() -> dict:
    """The pictures of the preview: name -> (sheet or page, model)."""
    out = {}
    preview_radio_rollcall.add(lambda name, page, m, **_: out.update({name: (page, m)}),
                               lambda name, sheet, m, held=0.0: out.update({name: (sheet, m)}))
    return {name: scene for name, scene in out.items() if not isinstance(scene[0], str)}


SCENES = scenes()


def result(facts: dict, *, source: str = "live", **more) -> dict:
    end = fakes.NOW.timestamp() - 7200
    return words.finish(facts, fakes.NOW.timestamp(), source=source, run={
        "id": "x", "at": end - 60, "end": end, "workflow": "roll_call"}, **more)


def model(v: dict, m=BASE, **others):
    return replace(m, radio=RadioNow(True, "", {"talking": True, "channel": 6, "addition": True},
                                     {"rollcall": v, **others}))


def blocks(v: dict, m=BASE, **others) -> list:
    return RollcallPanel().blocks(v, model(v, m, **others), CLOCK)


def names(v: dict, m=BASE, **others) -> list:
    return [b.name for b in blocks(v, m, **others)]


def written(sheet, m) -> str:
    """Every text of a sheet, from its beginning to its end. It stays where it is scrolled to."""
    texts, before, sheet.view = [], sheet.view, View()
    while True:
        texts += [what[6:-1] for c in sheet.draw(m, CLOCK, 0.0).canvases for what, *_ in c.ink
                  if what.startswith("text ")]
        layout = Layout(sheet.blocks(m, CLOCK))
        layout.settle(sheet.view)
        if not layout.can(sheet.view, 1):
            sheet.view = before
            return " ".join(texts).replace("\\xa0", " ")
        layout.move(sheet.view, 1)


# --------------------------------------------------------------------------- #
# every state
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", SCENES)
def test_every_state_fits_and_every_row_can_be_reached(name):
    make, m = SCENES[name]
    sheet = make()
    rows = {b.name for b in sheet.blocks(m, CLOCK) if b.on_ok}
    assert len({b.name for b in sheet.blocks(m, CLOCK)}) == len(sheet.blocks(m, CLOCK))
    sheet.view.offset = 0
    seen, reached = set(), set()
    for _ in range(60):
        frame = check(sheet.draw(m, CLOCK, 0.0))
        layout, view = Layout(sheet.blocks(m, CLOCK)), sheet.view
        end = layout.end(view.offset)
        assert not edges(frame.canvases[1], view.offset, end)
        seen |= set(range(view.offset, end))
        reached.add(view.focus)
        if not layout.can(view, 1):
            break
        layout.move(view, 1)
    assert seen >= set(range(layout.height)) and reached - {""} == rows


@pytest.mark.parametrize("name", SCENES)
def test_no_screen_calls_a_device_lost_or_says_that_all_is_well(name):
    make, m = SCENES[name]
    said = written(make(), m).lower()
    assert not [word for word in ("missing", "gone", "safe", "lost", "!") if word in said]


def test_the_list_of_features_shows_the_headline():
    frame = check(compose(RadioPage(), model(result(heard([LAMP]))), CLOCK))
    assert "1 heard, no answer" in " ".join(str(what) for c in frame.canvases for what, *_ in
                                           c.ink).replace("\\xa0", " ")


def test_what_needs_somebody_comes_first():
    v = result(heard([LAMP, device(2, "Camera", "moved")], unknown=1, by="board", seconds=900),
               running=False)
    assert names(v) == ["top", "unknown", "device 00:00:5E:00:53:01", "device 00:00:5E:00:53:02",
                        "numbers", "new", "note0", "note1"]
    assert names({**v, "why": "Something else."})[-1] == "note2"


def test_the_numbers_stand_with_time_and_ear():
    v = result(heard(both=19, unheard=5, by="board", seconds=8700))
    said = written(radio_parts.RadioSheet(RollcallPanel()), model(v))
    for text in ("All 19 we heard", "Roll call, 2 h ago", "Answered 24", "Heard on Wi-Fi 19",
                 "Both 19", "Listened 2 h 25 min", "By big antenna"):
        assert text in said
    # nobody listened, and nothing was compared: no numbers at all, and never a 0 for "unknown"
    assert "numbers" not in names(result({}))


def test_forty_devices_are_six_rows_and_a_number():
    v = result(heard([device(i, f"Lamp {i}") for i in range(40)], both=90))
    assert len([n for n in names(v) if n.startswith("device")]) == 6
    assert "34 more in the dashboard" in written(radio_parts.RadioSheet(RollcallPanel()), model(v))


def test_names_from_outside_are_only_text():
    rows = [device(1, EVIL), device(2, "", kind="", ip=""), device(3, "مصباح المطبخ" * 4)]
    v = result(heard(rows))
    for sheet in (radio_parts.RadioSheet(RollcallPanel()), *(DeviceSheet(v, d) for d in rows)):
        check(sheet.draw(model(v), CLOCK, 0.0))
    assert "00:00:5E:00:53:02" in written(DeviceSheet(v, rows[1]), model(v))


def test_a_scan_with_an_odd_date_has_no_age():
    for end in (None, "x", 1e30, float("nan")):
        v = {**result(heard()), "run": {"id": "x", "end": end, "workflow": "roll_call"}}
        assert "time unknown" in written(radio_parts.RadioSheet(RollcallPanel()), model(v))


# --------------------------------------------------------------------------- #
# what can be started, and when not
# --------------------------------------------------------------------------- #
def test_a_new_roll_call_needs_a_scan_that_exists():
    v = result(heard([LAMP]))
    none = replace(BASE, presets=())
    large = replace(BASE, presets=tuple(p for p in BASE.presets if p.workflow != "roll_call"))
    assert "new" in names(v) and "new" in names(v, large) and "new" not in names(v, none)
    sheet = radio_parts.RadioSheet(RollcallPanel())
    assert "can take hours" in written(sheet, model(v, large))
    assert names(OFF) == ["why", "new"] and names(OFF, none) == ["why"]


@pytest.mark.parametrize("m", [replace(BASE, readonly=True),
                               replace(BASE, running=Running("Full audit", began="x"))])
def test_a_read_only_panel_and_a_running_scan_offer_nothing_to_start(m, find):
    v = result(heard([LAMP]))
    assert "new" not in names(v, m)
    assert "new" not in names(OFF, m)
    offered = {b.name for b in DeviceSheet(v, LAMP).blocks(model(v, m, find=OK), CLOCK)}
    assert not offered & {"scan", "find"}


def test_a_running_scan_says_that_this_is_the_one_before():
    v = result(heard([LAMP]), running=True)                 # the engine has noticed it first
    assert names(v)[:2] == ["top", "running"] and "new" not in names(v)
    shown = names({**OFF, "running": True})
    assert shown == ["why", "running"]


class Find(radio_parts.RadioPart):
    key, title, icon = "find", "Find it", "target"

    def blocks(self, v, m, clock):
        return []


@pytest.fixture
def find(monkeypatch):
    monkeypatch.setitem(radio_parts.RADIO, "find", Find())


def test_find_it_is_there_only_when_it_can_run(monkeypatch, find):
    v = result(heard([LAMP]))

    def offered(**others):
        return [b.name for b in DeviceSheet(v, LAMP).blocks(model(v, **others), CLOCK)]
    known = {**OK, "candidates": [{"key": LAMP["key"], "name": LAMP["name"], "ip": LAMP["ip"]}]}
    assert "find" in offered(find=known)
    assert "find" not in offered(find=OK)                   # it cannot be looked for
    assert "find" not in offered(find={**OK, "state": "unavailable"}) + offered()
    monkeypatch.delitem(radio_parts.RADIO, "find")
    assert "find" not in offered(find=known)


def test_a_device_whose_old_address_is_taken_is_not_scanned():
    moved = device(2, "Camera", "moved")
    v = result(heard([moved]))
    assert "scan" not in [b.name for b in DeviceSheet(v, moved).blocks(model(v), CLOCK)]


# --------------------------------------------------------------------------- #
# the sheets of single devices follow what happens
# --------------------------------------------------------------------------- #
def test_a_device_that_answers_while_its_sheet_is_open():
    v = result(heard([LAMP]))
    sheet = DeviceSheet(v, LAMP)
    assert "Heard now" in written(sheet, model(v))
    assert "earlier" in written(sheet, model(result(heard([{**LAMP, "now": False}]))))
    assert "in the scan" in written(sheet, model(result(heard([LAMP]), source="scan")))
    # what says nothing about this device changes nothing
    for other in (OFF, {k: v[k] for k in OK},
                  result(heard(missing_n=19, both=1, unheard=0, apart=True))):
        assert "It is heard rarely" in written(sheet, model(other))
    later = written(sheet, model(result(heard())))
    assert "Kitchen lamp" in later and "It answered, or it is" in later


def test_unknown_devices_that_the_guard_takes_over_stay_on_their_sheet():
    v = result(heard(unknown=2))
    sheet = UnknownSheet(v)
    assert "2 unknown" in written(sheet, model(v)) and "Espressif" in written(sheet, model(v))
    assert "unknown" not in names(result(heard(unknown=2), guarded=True))
    assert "Espressif" in written(sheet, model(result(heard(unknown=2), guarded=True)))
    assert "It answered, or it is" in written(sheet, model(result(heard())))


# --------------------------------------------------------------------------- #
# with the keys
# --------------------------------------------------------------------------- #
@pytest.fixture
def started(monkeypatch):
    out = []
    monkeypatch.setattr(actions, "plan", lambda config, request: Plan(request, problem=""))
    monkeypatch.setattr(actions, "scan", lambda config, request: (
        out.append(request), Outcome(True, "Finished."))[1])
    return out


@pytest.fixture
def rig(tmp_path, started):
    for folder in ("state", "results"):
        (tmp_path / "data" / folder).mkdir(parents=True)
    v = result(heard([LAMP]))
    known = {**OK, "candidates": [{"key": LAMP["key"], "name": LAMP["name"], "ip": LAMP["ip"]}]}
    rig = fakes.Rig(Config(root=tmp_path), model(v, find=known)).begin().go("radio")
    press(rig, "rollcall")
    return rig


def press(rig, name: str) -> None:
    """DOWN until that row is highlighted, then OK."""
    for _ in range(40):
        if rig.app._shown().focus == name:
            return rig.tap("ok")
        rig.tap("down")
    raise AssertionError(f"{name} cannot be reached")


def test_a_new_roll_call_starts_only_when_ok_is_held(rig, started):
    press(rig, "new")
    assert rig.overlay == "SetupSheet" and not started
    rig.finish_jobs()
    rig.wait(.1)
    rig.tap("ok")
    assert not rig.starting
    rig.down("ok")
    rig.wait(1.7)
    rig.up("ok")
    rig.finish_jobs()
    assert [(r.workflow, r.target) for r in started] == [("roll_call", "192.0.2.0/24")]
    assert rig.app.page.name == "scan"


def test_coming_back_from_the_scans_sheet_keeps_the_place(rig):
    full = rig.facts.value.radio
    press(rig, "new")
    rig.facts_are(radio=replace(full, parts={"rollcall": {
        k: full.part("rollcall")[k] for k in OK}}))         # what is read for the other pages
    rig.tap("left")
    assert rig.overlay == "RadioSheet" and rig.app._shown().focus == "new"
    rig.facts_are(radio=full)
    assert rig.app._shown().focus == "new"


def test_scanning_a_silent_device_does_not_skip_it_for_its_silence(rig, started):
    press(rig, "device 00:00:5E:00:53:01")
    press(rig, "scan")
    rig.finish_jobs()
    request = rig.app.sheet.chosen
    assert (request.workflow, request.target, request.no_ping) == ("vuln_audit", LAMP["ip"], True)
    assert not started


def test_find_it_opens_the_meter_at_once_and_a_refusal_says_why(rig, monkeypatch):
    asked = []
    monkeypatch.setattr(radio_parts.client, "ask", lambda config, key, verb, args, by: (
        asked.append((key, verb, args)), Answer(len(asked) > 1, "Not now.", {"id": 1}))[1])
    press(rig, "device 00:00:5E:00:53:01")
    press(rig, "find")
    assert not asked and rig.overlay == "MeterSheet"
    rig.finish_jobs()
    assert rig.overlay == "Message"                         # the first time it is refused
    rig.wait(.1)
    rig.tap("ok")
    assert rig.overlay == "DeviceSheet"
    press(rig, "find")
    rig.finish_jobs()
    assert asked == [("find", "start", {"key": LAMP["key"]})] * 2
    assert rig.overlay == "MeterSheet"


def test_drawing_asks_nobody(monkeypatch):
    """The sheet is drawn on the panel's thread: whatever it needs is in the model."""
    def refuse(*args, **kwargs):
        raise AssertionError("not while drawing")
    for name in ("live", "ask", "watch", "pulses"):
        monkeypatch.setattr(radio_parts.client, name, refuse)
    v = result(heard([device(i, f"Lamp {i}") for i in range(64)], both=90))
    assert blocks(v) and DeviceSheet(v, v["missing"][0]).blocks(model(v), CLOCK)
    assert RollcallPanel().moving(v, model(v)) == 0
