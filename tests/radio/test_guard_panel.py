# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Radio guard on the panel: every state fits on the screen, nothing is claimed that the guard
cannot know, the highlight stays where it is, and each press does one thing and shows it."""
from __future__ import annotations

import re
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from core.config import Config
from core.radio import files, guard_words
from core.radio.part_guard import GuardPart
from core.radio.parts import Answer
from display import preview, radio_guard, radio_parts
from display import preview_radio_guard as made_up
from display.gfx import CYAN, LINE, OK
from display.model import Model, RadioNow
from display.overlays import Message
from display.pages import Clock, Layout, compose
from display.preview_radio_guard import (BOARD, BOARDS, CAMERA, EVIL, FAULT, GAPS, HOME, HOUR,
                                         MINUTE, NONE, NOW, STATES, device, gap, news, radio,
                                         stranger, view)
from tests.display import fakes
from tests.radio import simboard as sim
from tests.radio.helpers import START, Lab

CLOCK = preview.CLOCK
MAC = stranger()["mac"]


class Neighbour(radio_parts.RadioPart):
    """Another feature, as far as the guard needs it: something that opens."""

    def __init__(self, key: str) -> None:
        self.key, self.title, self.icon = key, key.title(), "shield"

    def blocks(self, v, m, clock):
        return []


@pytest.fixture(autouse=True)
def features(monkeypatch):
    """A guard without a memory, and by default none of the features its rows lead to."""
    for key in ("proof", "ears", "find"):
        monkeypatch.delitem(radio_parts.RADIO, key, raising=False)
    part = radio_guard.GuardPanel()
    monkeypatch.setitem(radio_parts.RADIO, "guard", part)
    return lambda *keys: [monkeypatch.setitem(radio_parts.RADIO, key, Neighbour(key))
                          for key in keys]


def scenes():
    out = []

    def show(name, page, m, **_more):
        out.append((name, page, m, 0.0))
    made_up.add(show, lambda name, make, m=preview.MODEL, held=0.0: out.append(
        (name, make, m, held)))
    return out


SCENES = scenes()
SHEETS = [s for s in SCENES if not isinstance(s[1], str)]


def model(v=None, board=None, **more) -> Model:
    return replace(fakes.MODEL, radio=radio(v or view(), board), **more)


def state(name: str, **more) -> Model:
    return model({**STATES[name], **more}, BOARDS.get(name))


def guard():
    return radio_parts.RadioSheet(radio_parts.RADIO["guard"])


def blocks(m: Model, sheet=None) -> dict:
    return {b.name: b for b in (sheet or guard()).blocks(m, CLOCK)}


def texts(frame) -> list:
    return [what[6:-1] for c in frame.canvases for what, *_ in c.ink if what.startswith("text")]


def drawn(m: Model, make=guard, clock=CLOCK) -> str:
    """Every text of a sheet, from its top to its end; each screen of it is checked."""
    sheet, out = make(), []
    layout = Layout(sheet.blocks(m, clock))
    while True:
        frame = sheet.draw(m, clock, 0.0)
        assert not [p for c in frame.canvases for p in c.problems()]
        end = layout.end(sheet.view.offset)
        assert not [what for what, (_, top, _, bottom), _ in frame.canvases[1].ink
                    if what.startswith("text") and top < end < bottom], "cut by the lower edge"
        out += [t for t in texts(frame) if t not in out]
        if not layout.can(sheet.view, 1):
            return " ".join(out)
        layout.move(sheet.view, 1)


# --------------------------------------------------------------------------- #
# the pictures
# --------------------------------------------------------------------------- #
UNWANTED = re.compile(r"\bsafe|all clear|intruder|metre|dBm|\bframes?\b|[!]", re.I)
# Only what a person, a device or a network calls itself may be cut.
NAMES = [d["name"] for d in (*EVIL, stranger(), stranger(maker="Shenzhen Example Electronics"))
         ] + ["Channel 11, <img src=x onerror>"]


@pytest.mark.parametrize("name, make, m, held", SHEETS, ids=[s[0] for s in SHEETS])
def test_every_picture_fits_and_promises_nothing(name, make, m, held):
    frame = make().draw(m, CLOCK, held)
    assert not [p for c in frame.canvases for p in c.problems()]
    for text in texts(frame):
        assert "…" not in text or any(text.rstrip("…").strip() in n for n in NAMES), text
    assert not UNWANTED.search(" ".join(texts(frame)))
    if not name.endswith("-end") and not isinstance(make(), Message):
        drawn(m, make)                      # everything can be reached, and no line is cut


def test_the_row_on_the_page_radio_fits():
    from display.page_radio import RadioPage
    for v in STATES.values():
        frame = compose(RadioPage(), model(v), CLOCK)
        assert not [p for c in frame.canvases for p in c.problems()]
        assert "Radio guard" in texts(frame)


def test_the_pictures_show_every_state_that_the_engine_can_say():
    shown = {(v["word"], v["why"]) for v in STATES.values()}
    for name, (word, _headline, why) in guard_words.STATES.items():
        if name == "nobody_yet":            # looks like "listening", with a 0
            continue
        assert any(w == word and (why == "{why}" or why.format(channel=6) == said)
                   for w, said in shown), name


# --------------------------------------------------------------------------- #
# only what the guard can know
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", [n for n, v in STATES.items() if v["devices_now"] is None])
def test_what_is_not_known_is_not_shown_as_none_or_zero(name):
    rows = blocks(state(name))
    assert "heard" not in rows and "not heard" not in rows
    assert ("new" in rows) is bool(STATES[name]["new_now"])


def test_while_it_learns_it_does_not_say_that_nobody_is_new():
    said = drawn(state("learning"))
    assert "New devices" not in said and "Heard now" in said
    assert "4 of 24 hours done" in said and "It reports new devices" in said


@pytest.mark.parametrize("name", ["off", "off-long-ago", "silent", "no-board", "no-link"])
def test_no_word_about_alarms_while_nobody_listens(name):
    assert "alarms" not in blocks(state(name, alarms_day=NONE))


def test_alarms_are_none_unclear_or_not_judged_and_an_attack_comes_first():
    assert "Alarms none" in drawn(state("listening"))
    assert "2 unclear" in drawn(state("unclear"))
    assert "not judged" in drawn(state("not-judged"))
    rows = list(blocks(state("attack-and-new")))
    assert rows.index("alarms") == rows.index("new") - 1 == 1
    assert "2 attacks" in drawn(state("attack-and-new")) and \
        "last on Fri 18:07" in drawn(state("attack-and-new"))
    # an attack that was proven is not forgotten because the cable was pulled since
    assert "1 attack" in drawn(state("silent", alarms_day={**NONE, "attack": 1}))


def test_an_attack_and_a_new_device_both_stand_on_the_first_screen():
    m = state("attack-and-new")
    layout = Layout(guard().blocks(m, CLOCK))
    assert layout.end(0) >= next(top + b.height for b, top in layout.spots if b.name == "new")


def test_the_reason_is_always_there_when_the_engine_gives_one():
    for name, v in STATES.items():
        if name != "basic-fault":
            assert v["why"] in drawn(state(name)), name
        assert ("why" in blocks(state(name))) is bool(v["why"])


def test_small_print_counts_neighbours_and_never_names_them():
    for count, words in ((40, "about 40 addresses"), (3, "3 addresses"), (1, "1 address,"),
                         (0, "none heard"), (None, "")):
        said = drawn(state("listening", neighbours_now=count))
        assert words in said and ("Neighbours" in said) is (count is not None)
        assert "a stranger's is counted, not reported" in " ".join(said.split())
    assert "It hears 69 Wi-Fi" in drawn(state("basic"))


# --------------------------------------------------------------------------- #
# the last 24 hours
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("share, known, words", [
    (1.0, 40 * 24, "100%"), (.99, 40 * 24, "99%"), (.94, 24, "94%"), (.9, 24, "90%"),
    (.89, 24, "21 h"), (.5, 24, "12 h"), (.03, 24, "<1 h"), (0.0, 24, "<1 h"),
    (1.0, 4.5, "4 h"),                      # began today: four hours are not "100%"
    (.5, 2, "1 h"), (None, .3, "")])
def test_how_much_of_the_day_is_rounded_down(share, known, words):
    v = view(heard_day=share, begun=NOW - known * HOUR)
    assert radio_guard._listened(v, NOW) == words


def strip(m: Model) -> list:
    """The colours of the strip, from left to right."""
    frame = guard().draw(m, CLOCK, 0.0)
    column = frame.canvases[1].img
    y = 3 + blocks(m)["state"].height - 4
    return [column.getpixel((x, y)) for x in range(9, 119)]


def holes(colours: list) -> list:
    """``[(begin, length)]`` of the grey stretches."""
    out = []
    for i, colour in enumerate(colours):
        if colour == LINE and (i == 0 or colours[i - 1] != LINE):
            out.append([i, 0])
        if colour == LINE:
            out[-1][1] += 1
    return [tuple(h) for h in out]


def test_the_strip_has_a_hole_for_every_gap_of_the_day():
    assert holes(strip(state("no-gap"))) == [] and strip(state("no-gap"))[0] == OK
    found = holes(strip(state("listening")))
    assert len(found) == 2                  # the third one was 39 hours ago
    assert all(length >= 2 for _, length in found)


def test_a_gap_that_goes_on_reaches_the_right_edge_and_the_time_before_the_first_day_is_grey():
    wrong = strip(state("wrong-channel"))
    begin, length = holes(wrong)[-1]
    assert begin + length == len(wrong) and CYAN in wrong
    begin, length = holes(strip(state("learning")))[0]
    assert begin == 0 and length == pytest.approx(110 * 19.5 / 24, abs=1.5)


def test_no_share_is_claimed_before_the_time_without_a_guard_is_worked_out():
    assert STATES["starting"]["heard_day"] == 1.0
    assert "Listened" not in drawn(state("starting"))
    assert "Listened" not in drawn(state("off")) and "Listened" not in drawn(state("no-board"))


def test_gaps_longer_than_a_day_leave_nothing_green():
    m = model(view(gaps=[gap("engine", 90 * HOUR)], heard_day=0.0))
    assert set(strip(m)) == {LINE}


# --------------------------------------------------------------------------- #
# keys, on the real panel with invented data
# --------------------------------------------------------------------------- #
@pytest.fixture
def asked(monkeypatch):
    """What the engine is asked for, and what it answers."""
    class Asked(list):
        answer = Answer(True, "Done.")
    out = Asked()

    def ask(_config, key, verb, args, by):
        out.append((key, verb, args, by))
        return out.answer
    monkeypatch.setattr(radio_parts.client, "ask", ask)
    return out


@pytest.fixture
def rig(tmp_path):
    (tmp_path / "data" / "state").mkdir(parents=True)
    rig = fakes.Rig(Config(root=tmp_path), model()).begin()
    return rig


def open_guard(rig, v=None, board=None, **more):
    """The guard's sheet over the page Radio, as OK on its row opens it."""
    rig.facts_are(radio=radio(v or view(), board), **more)
    rig.app.show_page("radio")
    rig.wait(.1)
    press(rig, "guard")
    assert top(rig) == "RadioSheet"
    return rig


def shows(rig, v, board=None):
    rig.facts_are(radio=radio(v, board))


def press(rig, name, key="ok"):
    """UP or DOWN until that row is highlighted, then OK."""
    for _ in range(90):
        view, rows = rig.app._shown(), names(rig)
        if view.focus == name:
            rig.tap(key)
            return
        above = view.focus in rows and rows.index(name) < rows.index(view.focus)
        rig.tap("up" if above else "down")
    raise AssertionError(f"{name} cannot be reached: {names(rig)}")


def top(rig) -> str:
    return type(rig.app.overlay).__name__


def names(rig) -> list:
    return [b.name for b in rig.app._layout().blocks]


def written(rig) -> str:
    app = rig.app
    return " ".join(texts(app.frame(app.model(), rig.t)))


def test_the_highlight_stays_when_the_numbers_change(rig, features):
    features("proof")
    open_guard(rig)
    assert rig.app._shown().focus == "heard"
    shows(rig, STATES["attack-and-new"])
    assert rig.app._shown().focus == "heard"
    shows(rig, STATES["listening"])
    press(rig, "gaps")
    rig.tap("left")
    for name in ("unclear", "attack", "new", "basic", "listening"):
        shows(rig, STATES[name])
        assert rig.app._shown().focus == "gaps", name


def test_turning_off_needs_a_hold_and_is_asked_for_once(rig, asked):
    open_guard(rig)
    press(rig, "power")
    assert top(rig) == "TurnOffSheet"
    rig.tap("ok", "right")                  # neither a short press nor RIGHT
    rig.finish_jobs()
    assert asked == []
    rig.down("ok")
    rig.wait(1.7)
    rig.up("ok")
    assert top(rig) == "RadioSheet" and "Turning off" in written(rig)
    rig.finish_jobs()
    assert asked == [("guard", "off", {}, "panel")]
    assert "Turning off" in written(rig)    # the answer is there, the new view not yet
    shows(rig, STATES["off"])
    assert "Turning" not in written(rig) and "Turn on" in written(rig)
    assert rig.app._shown().focus == "power"


def test_turning_on_is_one_press_and_a_second_one_asks_for_nothing(rig, asked):
    open_guard(rig, STATES["off"])
    press(rig, "power")
    assert "Turning on" in written(rig) and len(rig.jobs) == 1
    rig.tap("ok")
    assert top(rig) == "RadioSheet" and len(rig.jobs) == 1
    rig.finish_jobs()
    assert asked == [("guard", "on", {}, "panel")]
    shows(rig, STATES["listening"])
    assert "Turning" not in " ".join(names(rig)) and "power" in names(rig)


def test_a_refusal_is_said_and_the_row_comes_back(rig, asked):
    asked.answer = Answer(False, guard_words.NOT_SAVED)
    open_guard(rig, STATES["off"])
    press(rig, "power")
    rig.finish_jobs()
    assert top(rig) == "Message" and "saved. The disk" in written(rig)
    rig.wait(.2)
    rig.tap("ok")
    assert "Turn on" in written(rig)


def test_an_answer_without_a_new_view_does_not_leave_the_row_busy(rig, asked):
    open_guard(rig, STATES["off"])
    press(rig, "power")
    rig.finish_jobs()
    rig.wait(3)
    assert "Turn on" in written(rig) and not rig.app.overlay.part.asked


def test_an_addition_without_room_can_be_tried_again_at_once(rig, asked):
    open_guard(rig, STATES["basic-fault"], BOARDS["basic-fault"])
    assert "every minute" not in drawn(state("basic-fault"))            # its first sentence only
    press(rig, "again")
    assert "Turning on" in written(rig)
    rig.finish_jobs()
    assert asked == [("guard", "on", {}, "panel")]
    shows(rig, STATES["basic-switching"])
    assert "again" not in names(rig) and "power" in names(rig)


def test_without_a_fault_there_is_nothing_to_try_again():
    assert "again" not in blocks(state("basic"))
    off = blocks(model(STATES["off"], {**BOARD, "fault": FAULT}))
    assert "again" not in off and "power" in off


def test_yes_names_exactly_this_device(rig, asked):
    asked.answer = Answer(True, guard_words.named("Lamp 2"))
    open_guard(rig, news(stranger()))
    press(rig, "new")
    assert top(rig) == "NewDeviceSheet"
    press(rig, "yes")
    press(rig, "option5")
    assert top(rig) == "NewDeviceSheet" and "Saving" in written(rig)
    rig.finish_jobs()
    assert asked == [("guard", "know", {"mac": MAC, "name": "Lamp"}, "panel")]
    assert top(rig) == "Message" and "from now on." in written(rig)
    rig.wait(.2)
    rig.tap("ok")
    assert top(rig) == "RadioSheet"         # the question is answered: back to the first sheet


def test_something_else_counts_as_known_without_a_name(rig, asked):
    open_guard(rig, news(stranger()))
    press(rig, "new")
    press(rig, "yes")
    press(rig, f"option{len(radio_guard.KINDS)}")
    rig.finish_jobs()
    assert asked == [("guard", "know", {"mac": MAC, "name": ""}, "panel")]


def test_a_name_that_was_not_saved_leaves_the_question_open(rig, asked):
    asked.answer = Answer(False, guard_words.NOT_SAVED)
    open_guard(rig, news(stranger()))
    press(rig, "new")
    press(rig, "yes")
    press(rig, "option0")
    rig.finish_jobs()
    assert top(rig) == "Message"
    rig.wait(.2)
    rig.tap("ok")
    assert top(rig) == "NewDeviceSheet" and "Do you know it?" in written(rig)


def test_no_says_what_to_do_and_leads_to_a_scan(rig):
    open_guard(rig, news(stranger()))
    press(rig, "new")
    press(rig, "no")
    assert top(rig) == "NotOursSheet" and "Wi-Fi password." in written(rig)
    press(rig, "scan")
    assert top(rig) == "SetupSheet"


def test_several_new_devices_open_a_list_and_one_opens_itself(rig):
    open_guard(rig, STATES["new-3"])
    press(rig, "new")
    assert top(rig) == "NewSheet"
    rig.tap("down", "ok")
    assert top(rig) == "NewDeviceSheet" and rig.app.overlay.mac == stranger(0x22)["mac"]
    rig.tap("left", "left")
    press(rig, "heard")
    press(rig, f"device {CAMERA['mac']}")
    assert top(rig) == "DeviceSheet" and "Hikvision" in written(rig)


def test_a_device_that_leaves_the_list_under_an_open_sheet(rig):
    open_guard(rig, news(stranger()))
    press(rig, "new")
    shows(rig, view())
    assert "It is not in the list any" in written(rig)
    shows(rig, view(devices=[{**stranger(), "new": False, "name": "hall lamp"}]))
    assert "It is called hall lamp." in written(rig)
    assert "yes" not in names(rig)


def test_the_guard_was_switched_off_elsewhere_while_the_question_was_open(rig, asked):
    open_guard(rig)
    press(rig, "power")
    rig.down("ok")
    rig.wait(.8)
    shows(rig, STATES["off"])
    rig.wait(1.5)
    rig.up("ok")
    rig.finish_jobs()
    assert asked == [] and "switched off already." in written(rig)


def test_a_read_only_panel_shows_everything_and_offers_no_change():
    for name in STATES:
        assert not {"power", "again"} & set(blocks(replace(state(name), readonly=True)))
    sheet = radio_guard.NewDeviceSheet(radio_parts.RADIO["guard"], MAC)
    assert not {"ask", "yes", "no"} & set(blocks(replace(state("new"), readonly=True), sheet))


# --------------------------------------------------------------------------- #
# the other features
# --------------------------------------------------------------------------- #
def test_rows_lead_to_other_features_only_when_they_are_there(rig, features):
    assert blocks(state("listening"))["alarms"].on_ok is None
    assert blocks(state("attack"))["alarms"].on_ok is None
    assert "ears" not in blocks(state("nobody"))
    features("proof", "ears")
    assert "ears" in blocks(state("nobody")) and "ears" not in blocks(state("listening"))
    open_guard(rig, STATES["attack"])
    press(rig, "alarms")
    assert rig.app.overlay.part.key == "proof"


def test_find_it_is_asked_with_the_key_of_the_device(features, monkeypatch):
    import sys
    import types

    from display import parts
    got = []
    module = types.ModuleType("display.radio_find")
    module.find_row = lambda key, m, door=False: got.append(key) or [
        parts.row("find", "Find this device")]
    d = radio_guard.DeviceSheet(CAMERA["mac"])
    assert "find" not in blocks(state("listening"), d)
    features("find")
    monkeypatch.setitem(sys.modules, "display.radio_find", module)
    monkeypatch.setattr("display.radio_find", module, raising=False)
    assert "find" in blocks(state("listening"), d)
    assert "find" in blocks(state("new"), radio_guard.NotOursSheet(MAC))
    assert got == [CAMERA["key"], MAC.lower()]


# --------------------------------------------------------------------------- #
# lists
# --------------------------------------------------------------------------- #
def test_the_list_says_who_is_heard_now_who_is_quiet_and_how_many_hide():
    m = model(news(stranger()))
    rows = list(blocks(m, radio_guard.HeardSheet(None)))
    assert rows[0] == f"device {MAC}"
    assert rows.index("hidden") < rows.index("quiet") < rows.index("why quiet")
    said = drawn(m, lambda: radio_guard.HeardSheet(None))
    assert "2 more hide their" in said and "heard 19 h ago" in said and "since 03:13" in said


def test_a_deaf_guard_lists_nobody():
    said = drawn(state("silent"), lambda: radio_guard.HeardSheet(None))
    assert "The board is silent." in said and "Quiet" not in said


def test_an_empty_list_says_whether_it_is_early_or_quiet():
    for name, words in (("first-hour", "Nothing yet."), ("nobody", "15 minutes")):
        assert words in drawn(state(name, devices=[]), lambda: radio_guard.HeardSheet(None))


def test_a_full_house_and_a_long_record_are_drawn_quickly():
    import time
    full = [device(i, f"Lamp {i}", f"192.0.2.{i}") for i in range(1, 65)]
    m = model(view(devices=full, devices_now=70, more=True, gaps=[
        gap("silent", 7 * 24 * HOUR - i * HOUR, 90) for i in range(64)]))
    assert "64+" in drawn(m)
    sheet = radio_guard.HeardSheet(None)
    sheet.draw(m, CLOCK, 0.0)
    begun = time.process_time()
    for _ in range(10):
        sheet.blocks(m, CLOCK)
        guard().blocks(m, CLOCK)
    assert (time.process_time() - begun) / 10 < .1      # some milliseconds; the Pi may be busy
    listed = list(blocks(m, radio_guard.GapsSheet()))
    assert len([n for n in listed if n.startswith("gap ")]) == radio_guard.LISTED
    assert "44 older ones are not" in drawn(m, radio_guard.GapsSheet)


def test_gaps_say_when_how_long_and_why():
    m = model(view(gaps=[gap("silent", 5 * MINUTE), *GAPS]))
    said = drawn(m, radio_guard.GapsSheet)
    assert "14:02 ongoing" in said and "2 min" in said and "Sentinel was not" in said


def test_odd_numbers_do_not_cost_the_sheet():
    v = news(stranger(first=1e30), since=-1e18, devices_now=3, alarms_day={"attack": 1})
    assert "1 new device" in drawn(model(v)) and "1 attack" in drawn(model(v))
    cut_off = view("new", level="note", new_now=2, devices=HOME)        # no room for them
    assert blocks(model(cut_off))["new"].on_ok is None


# --------------------------------------------------------------------------- #
# what is read, and how often it is drawn
# --------------------------------------------------------------------------- #
def test_the_data_goes_on_being_read_under_every_sheet():
    part = radio_parts.RADIO["guard"]
    new = radio_guard.NewDeviceSheet(part, MAC)
    for sheet in (guard(), new, new.what(), radio_guard.HeardSheet(part),
                  radio_guard.NewSheet(part), radio_guard.DeviceSheet(MAC),
                  radio_guard.NotOursSheet(MAC), radio_guard.GapsSheet(),
                  radio_guard.TurnOffSheet(part)):
        assert sheet.shows == "radio-guard"


def test_the_first_moment_shows_dots_and_claims_nothing():
    short = {f: view()[f] for f in ("state", "why", "headline", "level")}
    for sheet in (guard(), radio_guard.HeardSheet(None), radio_guard.DeviceSheet(MAC)):
        for m in (model(short), replace(fakes.MODEL, radio=RadioNow(True, "", BOARD, {}))):
            frame = sheet.draw(m, CLOCK, 0.0)
            assert "Reading" in texts(frame) and sheet.moving == 4.0
            assert "It is not in the list any more." not in " ".join(texts(frame))


def test_nothing_moves_while_all_is_known():
    for name in STATES:
        sheet = guard()
        sheet.draw(state(name), CLOCK, 0.0)
        assert sheet.moving == (4.0 if name == "starting" else 0.0), name


def test_when_the_engine_stops_every_sheet_says_so():
    for sheet in (guard(), radio_guard.HeardSheet(None), radio_guard.GapsSheet()):
        frame = sheet.draw(model({**made_up.BROKEN, "why": made_up.NOT_RUNNING}), CLOCK, 0.0)
        assert "The dashboard is not" in " ".join(texts(frame))


def test_the_same_facts_give_the_same_picture_later_in_the_minute():
    m = state("listening")
    later = Clock(CLOCK.now.replace(second=50), CLOCK.t + 30)
    assert guard().draw(m, CLOCK, 0.0).img.tobytes() == guard().draw(m, later, 0.0).img.tobytes()


def test_unknown_things_are_left_out():
    v = view(net="", channel=None, since=None, begun=None)
    assert "since" not in drawn(model(v)) and "Channel" not in drawn(model(v))
    d = {**CAMERA, "ip": "", "maker": "", "signal": "", "rssi": None}
    said = drawn(model(view(devices=[d])), lambda: radio_guard.DeviceSheet(d["mac"]))
    assert "Address" not in said and "Maker" not in said and "Signal" not in said


# --------------------------------------------------------------------------- #
# with the real engine and a simulated board
# --------------------------------------------------------------------------- #
def heard_by(lab) -> str:
    """The guard's sheet with what the real engine shows now, and the lists behind it."""
    now = RadioNow(True, "", lab.engine.live()["board"], dict(lab.engine.views), {})
    m, clock = replace(fakes.MODEL, radio=now), Clock(
        datetime.fromtimestamp(lab.time, timezone.utc), 0.0)
    part = radio_parts.RADIO["guard"]
    return " ".join(drawn(m, make, clock) for make in (
        guard, lambda: radio_guard.HeardSheet(part), lambda: radio_guard.NewSheet(part),
        radio_guard.GapsSheet, *(lambda d=d: radio_guard.NewDeviceSheet(part, d["mac"])
                                 for d in lab.view("guard").get("devices", ()))))


def test_what_the_real_engine_says_can_be_read(tmp_path):
    folder = files.folder(Config(root=tmp_path))
    folder.mkdir(parents=True)
    files.write_json(folder / "guard.json", {
        "v": 1, "begun": START - 9 * 86400, "learned": {sim.ROUTER: 9 * 86400.0}, "met": {},
        "new": {}, "gaps": [], "off": None})
    lab = Lab(tmp_path, GuardPart, addition=True).run(3)
    assert "Starting" in heard_by(lab)
    lab.run(180, 1)
    said = heard_by(lab)
    assert "Listening" in said and "lamp" in said and "camera" in said
    lab.air.scene("stranger")
    lab.run(400, 1)
    said = heard_by(lab)
    assert "1 new device" in said and "Do you know it?" in said
    assert lab.ask("guard", "know", mac=sim.STRANGER, name="Lamp").ok
    assert "Do you know it?" not in heard_by(lab)
    lab.board.silent = True
    lab.run(90, 1)
    assert "Board silent" in heard_by(lab) and "ongoing" in heard_by(lab)
    assert lab.ask("guard", "off").ok
    said = heard_by(lab)
    assert "Switched off" in said and "Turn on" in said


def test_with_the_firmware_of_today(tmp_path):
    lab = Lab(tmp_path, GuardPart).run(300, 1)
    said = heard_by(lab)
    assert "for attacks only" in said and "to name devices." in said
    assert "Heard now" in said and "New devices none" not in said


# --------------------------------------------------------------------------- #
# the stick for 5 GHz
# --------------------------------------------------------------------------- #
def test_a_box_without_the_stick_shows_no_row_for_it():
    assert "far" not in blocks(state("listening"))
    assert "far" not in blocks(state("off", far=made_up.far(False)))


@pytest.mark.parametrize("name, value, inside", [
    ("5ghz", "channel 36", ("Listened, 24 h 97%", "A scan used the stick.")),
    ("5ghz-learns", "3 of 24 h", ("3 of 24 hours learned", "reports no new device there")),
    ("5ghz-gone", "not heard", ("No ear for", "ongoing", "The stick for 5 GHz was not plugged"))])
def test_the_stick_has_a_row_and_behind_it_what_it_listened_to(name, value, inside):
    m, opened = state(name), []
    assert f"5 GHz {value}" in drawn(m)
    blocks(m)["far"].on_ok(type("App", (), {"open": opened.append})())
    [sheet] = opened
    said = " ".join(drawn(m, lambda: sheet).split())
    assert not [words for words in inside if words not in said], said


def test_a_device_on_5_ghz_says_so_and_the_small_print_follows():
    m = state("5ghz")
    assert "On 5 GHz" in drawn(m, lambda: radio_guard.DeviceSheet(CAMERA["mac"]))
    assert "On" not in blocks(m, radio_guard.DeviceSheet(made_up.LAMP["mac"]))
    assert "Not heard: 5 GHz" in drawn(state("listening"))
    assert "Not heard: other channels" in " ".join(drawn(m).split())
