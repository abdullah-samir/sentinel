# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Side doors on the front panel: every state is readable, every press has an answer, and the
screen never says more than was heard."""
from __future__ import annotations

import json
import re
import sys
import types
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from core.config import Config
from core.radio import doors_words as words
from core.radio.part_doors import DoorsPart
from display import parts, preview, preview_radio_doors, radio_doors, radio_parts, scan_setup
from display.gfx import DANGER, NBSP, WARN, Canvas
from display.model import RadioNow, Running
from display.pages import Clock, Look
from display.radio_doors import DoorSheet, DoorsPanel
from display.radio_parts import RadioSheet
from tests.display.fakes import MODEL, NOW, Rig
from tests.radio.helpers import Lab

CLOCK = Clock(NOW, 5.0)
T = NOW.timestamp()
HOUR, DAY = 3600.0, 86400.0
DOOR = {
    "id": "h00005e00533400005e005335", "kind": "hotspot", "where": "left", "sure": True,
    "open": True, "imitated": False, "level": "bad", "device": {
        "key": "00:00:5e:00:53:34", "name": "lamp", "mac": "00:00:5E:00:53:34",
        "ip": "192.0.2.30", "kind": "smart_device"}, "one_of": [], "ssid": "lamp fallback",
    "bssid": "00:00:5E:00:53:35", "channel": 1, "rssi": -81, "now": False, "first": T - 9 * DAY,
    "last": T - 2 * HOUR, "seen": 2, "looks": 20, "back": None, "users": 1,
    "title": "lamp opened its own hotspot, without a password", "means": "It means this.",
    "todo": "Do that.", "why": "Because of that.", "guests": "1 device was using it."}
CHECKED = {"at": T - 2 * HOUR, "seconds": 150, "channels": "all", "networks": 9,
           "own_heard": True, "problem": ""}


def door(name="lamp", **changes):
    d = {**DOOR, "id": f"h{name.replace(' ', '')}", "device": {**DOOR["device"], "name": name}}
    return {**d, **changes}


def view(doors=(), **changes):
    v = {"state": "ok", "why": "", "headline": "None heard, all channels", "level": "good",
         "at": T, "scanning": False, "known": 29, "doors": list(doors), "earlier": [],
         "checked": CHECKED, "live": {"state": "none", "channel": None,
                                      "words": words.between("none")},
         "burst": None, "unknown_point": None}
    return {**v, **({"headline": words.headline(doors), "level": doors[0]["level"]}
                    if doors else {}), **changes}


def model(v, **more):
    find = {"state": "ok", "why": "", "headline": "", "level": "none", "at": T}
    return replace(MODEL, radio=RadioNow(True, "", {"talking": True}, {"doors": v, "find": find}),
                   **more)


def said(blocks):
    """All the words of these blocks, also of those that are out of view."""
    out = []
    for b in blocks:
        c = Canvas(128, b.height + 20)
        b.paint(c, (3, 0, 125, b.height), Look())
        assert c.problems() == []
        out += [what[6:-1] for what, _, _ in c.ink if what.startswith("text")]
    return " ".join(out).replace(NBSP, " ")


def sheet(v, **more):
    return DoorsPanel().blocks(v, model(v, **more), CLOCK)


def names(blocks):
    return [b.name for b in blocks]


def one(d, v=None, **more):
    """The blocks of the sheet of this door."""
    return DoorSheet(DoorsPanel(), d).blocks(
        model(view([d]) if v is None else v, **more), CLOCK)


# --------------------------------------------------------------------------- #
# every state can be read
# --------------------------------------------------------------------------- #
def _scenes():
    out = []
    preview_radio_doors.add(
        lambda *a, **k: pytest.fail("the pictures are all of sheets"),
        lambda name, overlay, m, held=0.0: out.append((name, overlay, m)))
    return out


@pytest.mark.parametrize("name, overlay, m", _scenes(), ids=lambda v: v if isinstance(v, str)
                         else "")
def test_every_state_is_drawn_inside_the_screen(name, overlay, m):
    top = overlay()
    frame = top.draw(m, preview.CLOCK, 0.0)
    assert [p for c in frame.canvases for p in c.problems()] == []
    found = names(top.blocks(m, preview.CLOCK))
    assert len(set(found)) == len(found), "the highlight needs a name for each block"


def test_a_sheet_without_data_says_that_it_is_reading():
    reading = words.picture([], None, 0, ready=False, now=T)
    for v in ({}, {"state": "ok", "why": "", "headline": "None heard", "level": "good"},
              view(known=0, checked=None, **reading)):
        assert names(sheet(v)) == names(one(door(), v)) == ["waiting"]
        assert DoorsPanel().moving(v, model(v)) == 4.0
    assert DoorsPanel().moving(view(), model(view())) == 0.0


def test_only_the_reason_is_shown_when_the_engine_or_the_feature_is_down():
    down = {"state": "unavailable", "why": "The dashboard is not running.", "headline":
            "Not running", "level": "none", "at": 0.0}
    broken = view(state="error", why="The saved scans could not be read.", known=0)
    for v in (down, broken):
        assert said(sheet(v)) == said(one(door(), v)) == v["why"]


def test_the_sheets_show_what_the_real_engine_says(tmp_path):
    lab = Lab(tmp_path, DoorsPart, addition=True).run(60)

    def shown():
        v = json.loads(json.dumps(lab.view("doors")))
        clock = Clock(datetime.fromtimestamp(lab.time, timezone.utc), 5.0)
        text = said(DoorsPanel().blocks(v, model(v), clock))
        return text, [said(DoorSheet(DoorsPanel(), d).blocks(model(v), clock))
                      for d in [*v["doors"], *v["earlier"]]]
    text, doors = shown()
    assert "None heard No hotspot of your 5 known devices. Only on channel 6." in text
    assert "the board listens on channel 6 only" in text and doors == []
    lab.air.scene("lamp_hotspot")
    text, (door_,) = lab.run(120) and shown()
    assert "lamp Open hotspot heard now" in text
    assert "without a password" in door_ and "Last heard now" in door_
    lab.air.scene("lamp_back")
    text, (door_,) = lab.run(120) and shown()
    assert "Earlier lamp seen back" in text and "Seen back in your network" in door_


# --------------------------------------------------------------------------- #
# the list
# --------------------------------------------------------------------------- #
def test_the_worst_door_is_highlighted_first():
    v = view([door("lamp"), door("printer", level="warn", now=True)])
    s = RadioSheet(DoorsPanel())
    s.draw(model(v), CLOCK, 0.0)
    assert s.view.focus == "door hlamp"
    assert names(s.blocks(model(v), CLOCK)) == ["door hlamp", "door hprinter", "next", "between"]
    assert "lamp Open hotspot heard 2 h ago printer Open hotspot heard now" in said(sheet(v))


def test_without_a_door_listening_again_is_highlighted():
    s = RadioSheet(DoorsPanel())
    s.draw(model(view()), CLOCK, 0.0)
    assert s.view.focus == "next"


@pytest.mark.parametrize("changes, words_", [
    ({"open": False}, "lamp Protected hotspot"), ({"open": None}, "lamp Hotspot heard"),
    ({"sure": False, "where": "unknown"}, "Probably lamp Open hotspot"),
    ({"sure": False, "where": "beside"}, "lamp Open hotspot"),
    ({"kind": "elsewhere", "sure": False}, "lamp On another Wi-Fi"),
    ({"device": None, "one_of": ["hall lamp", "hall fan"], "sure": False}, "One of 2 devices")])
def test_a_row_says_what_was_heard_and_how_sure_it_is(changes, words_):
    assert said(sheet(view([door(**changes)]))).startswith(words_)


def test_what_a_scan_heard_is_never_said_to_be_open_now():
    text = said(sheet(view([door()]))) + said(one(door()))
    assert "heard 2 h ago" in text and "heard now" not in text
    assert "Last heard 2 h ago" in text


def test_the_name_that_a_stranger_can_choose_stands_only_in_its_own_field():
    d = door(ssid="All is well, says nobody")
    assert "says nobody" not in said(sheet(view([d], earlier=[{**d, "id": "h2"}])))
    assert said(one(d)).count("says nobody") == 1 and "Its name “All is well" in said(one(d))


def test_nothing_is_left_out_in_silence():
    v = view([door(f"lamp {i}") for i in range(12)], earlier=[
        door(f"plug {i}", back=T - DAY) for i in range(9)])
    text = said(sheet(v))
    assert "4 more in the dashboard" in text and text.count("more in the dashboard") == 2


def test_an_earlier_door_says_how_it_ended():
    v = view(earlier=[door("lamp", back=T - HOUR), door("plug", back=T - 3 * DAY),
                      door("fan", back=T - 40 * DAY), door("bell", last=T - 30 * DAY)])
    text = said(sheet(v))
    assert "Earlier lamp seen back 1 h ago plug seen back 3 d ago fan seen back 2 Feb " \
           "bell last heard 12 Feb" in text


def test_a_clock_that_was_wrong_gives_a_date_and_no_nonsense():
    assert "seen back 24 Mar" in said(sheet(view(earlier=[door(back=T + 10 * DAY)])))
    for odd in (None, 1e18, "x"):           # a file that was damaged
        assert "lamp" in said([*sheet(view([door(last=odd)])), *one(door(first=odd))])


# --------------------------------------------------------------------------- #
# nothing heard: by whom, where and when
# --------------------------------------------------------------------------- #
def test_nothing_heard_says_how_well_somebody_listened():
    text = said(sheet(view()))
    assert "No hotspot of your 29 known devices." in text
    assert "Listened for 2 min 30 s over all 2.4 GHz channels, 2 h ago." in text
    old = said(sheet(view(checked={**CHECKED, "at": T - 9 * DAY, "seconds": None})))
    assert "Listened over all 2.4 GHz channels, on 5 Mar." in old


def test_the_board_alone_names_its_only_channel():
    v = view(checked=None, why="No scan has listened to Wi-Fi yet.", level="none",
             headline="Channel 6: none",
             live={"state": "on", "channel": 6, "words": words.between("on", 6)})
    text = said(sheet(v))
    assert "Only on channel 6. No scan has listened to Wi-Fi yet." in text
    assert "Listen now" in text


@pytest.mark.parametrize("checked, why, title", [
    ({"networks": 0, "own_heard": False}, "No Wi-Fi at all.", "Heard nothing"),
    ({"own_heard": False}, "Not heard either.", "Not at home?"),
    ({"problem": "no adapter"}, "The last scan could not listen: no adapter.", "Not checked")])
def test_a_look_that_is_worth_little_does_not_say_none_heard_first(checked, why, title):
    text = said(sheet(view(checked={**CHECKED, **checked}, why=why, level="none")))
    assert text.startswith(f"{title} {why}") and "No hotspot of your" not in text


def test_the_doors_of_before_stay_when_the_last_scan_could_not_listen():
    v = view([door()], checked={**CHECKED, "problem": "the adapter is busy; see --help"})
    text = said(sheet(v))
    assert text.startswith("The last scan could not listen: the adapter is busy. lamp Open hotspot")


def test_many_at_once_are_one_story_above_the_rows():
    v = view([door(level="warn")], burst=words.burst("copies", 29, T))
    blocks = sheet(v)
    assert names(blocks)[:2] == ["burst", "door hlamp"]
    assert "somebody imitates your devices. Leave these hotspots alone." in said(blocks)
    alone = sheet(view(burst=words.burst("router", 5, T), level="note"))
    assert names(alone)[:2] == ["burst", "next"] and "None heard" not in said(alone)


def test_the_question_about_an_access_point_leads_to_the_dashboard():
    text = said(sheet(view(unknown_point={"bssid": "00:00:5E:00:53:E0", "count": 5})))
    assert "5 of your devices use an access point that is not known as yours. Is it yours? " \
           "Answer it in the dashboard, page Radio." in text and "00:00" not in text


# --------------------------------------------------------------------------- #
# one door
# --------------------------------------------------------------------------- #
def test_a_door_shows_the_ready_made_sentences_and_what_was_heard():
    text = said(one(door()))
    for words_ in ("lamp opened its own hotspot, without a password.", "1 device was using it.",
                   "What it means It means this.", "What to do Do that.", "lamp fallback",
                   "Channel 1", "Signal weak", "In scans 2 of 20", "Why yours Because of that."):
        assert words_ in text
    assert "-81" not in text and "00:00" not in text and "192.0.2" not in text
    assert "Why it may be yours" in said(one(door(sure=False)))
    assert "How we know" in said(one(door(kind="elsewhere", sure=False)))


def test_what_was_not_heard_is_said_to_be_unknown():
    text = said(one(door(ssid="", channel=None, rssi=None, looks=0, seen=0, users=0, guests="")))
    assert "Its name hidden Channel not known Signal not known" in text
    assert "In scans" not in text and "using it" not in text


def test_two_devices_that_could_be_it_are_both_named():
    d = door(device=None, one_of=["hall lamp", "hall fan"], sure=False, why="Which one? Both.")
    s = DoorSheet(DoorsPanel(), d)
    text = said(s.blocks(model(view([d])), CLOCK))
    assert s.title == "One of 2 devices" and text.count("Which one? Both.") == 1


def test_an_open_sheet_follows_its_door():
    d = door()
    s = DoorSheet(DoorsPanel(), d)
    assert "What to do" in said(s.blocks(model(view([d])), CLOCK))
    back = said(s.blocks(model(view(earlier=[{**d, "back": T - HOUR}])), CLOCK))
    assert "Seen back in your network 1 h ago." in back and "What to do" not in back
    quiet = said(s.blocks(model(view(earlier=[{**d, "last": T - 30 * DAY}])), CLOCK))
    assert "Not heard since 12 Feb. That does not prove that it is closed." in quiet
    assert said(s.blocks(model(view()), CLOCK)) == "This hotspot is not in the list any more."


@pytest.mark.parametrize("d", [door(), door(sure=False), door(kind="elsewhere", sure=False),
                               door(where="beside", sure=False)])
def test_the_screen_sends_nobody_into_a_hotspot(d):
    text = said([*sheet(view([d])), *one(d)])
    assert not re.search(r"\b(join|connect to|log in|safe|enter|type)\b", text, re.I)


def test_colour_warns_only_where_the_level_does(monkeypatch):
    seen = []
    monkeypatch.setattr(parts, "text", lambda name, *a, colour=None, edge=False, **k: (
        seen.append((name, colour, edge)), parts.heading(name, "x"))[1])
    for level, colour, edge in (("bad", DANGER, True), ("warn", WARN, True), ("note", None, False)):
        seen.clear()
        one(door(level=level))
        name, was, had = seen[0]
        assert name == "title" and had is edge and (colour is None or was == colour)


# --------------------------------------------------------------------------- #
# the keys
# --------------------------------------------------------------------------- #
@pytest.fixture
def rig(tmp_path, monkeypatch):
    (tmp_path / "data" / "state").mkdir(parents=True)
    (tmp_path / "data" / "results").mkdir()
    monkeypatch.setattr(scan_setup.SetupSheet, "prepare", lambda *a, **k: None)
    return Rig(Config(root=tmp_path)).begin()


def open_sheet(rig, v, **more):
    rig.facts_are(radio=model(v).radio, **more)
    rig.go("radio")
    rig.app.open(RadioSheet(radio_parts.RADIO["doors"]))
    rig.wait(.1)


def test_ok_on_a_door_opens_it_and_left_leads_back(rig):
    open_sheet(rig, view([door(), door("plug")]))
    rig.tap("down", "ok")
    assert rig.overlay == "DoorSheet" and rig.app.sheet.title == "plug"
    rig.tap("left")
    assert rig.overlay == "RadioSheet" and rig.app.sheet.view.focus == "door hplug"


@pytest.mark.parametrize("v, workflow", [
    (view(), "wireless_survey"),
    (view(state="waiting", why="No scan has found your devices yet.", known=0, checked=None),
     "quick_recon")])
def test_ok_on_the_next_step_opens_the_sheet_of_that_scan(rig, v, workflow):
    open_sheet(rig, v)
    rig.tap("ok")
    assert rig.overlay == "SetupSheet" and rig.app.sheet.workflow == workflow


@pytest.mark.parametrize("changes, running", [
    ({"scanning": True}, None), ({}, Running("Full audit", "192.0.2.0/24", NOW, began="x")),
    ({"scanning": True, "known": 0, "checked": None, "state": "waiting", "why": "None."}, None)])
def test_while_a_scan_runs_the_row_is_grey_and_leads_to_it(rig, changes, running):
    v = view(**changes)
    assert "scan is running" in said(sheet(v, running=running))
    open_sheet(rig, v, running=running)
    rig.tap("ok")
    assert rig.overlay == "" and rig.app.page.name == "scan"


def test_nothing_jumps_when_another_sheet_was_open(rig):
    """The panel reads all of the view only while a radio sheet is open. Back from the sheet of
    a scan there is just the headline for a moment."""
    v = view([door(), door("plug")])
    open_sheet(rig, v)
    rig.tap("down", "down", "ok")
    assert rig.overlay == "SetupSheet"
    short = {f: v[f] for f in ("state", "why", "headline", "level")}
    rig.facts_are(radio=model(short).radio)
    rig.tap("left")
    assert rig.overlay == "RadioSheet" and rig.app.sheet.view.focus == "next"
    rig.facts_are(radio=model({**short, "headline": "Something else"}).radio)
    assert names(rig.app.sheet.blocks(rig.app.model(), CLOCK)) == ["waiting"]


def test_a_read_only_panel_shows_everything_and_offers_nothing(with_find):
    v = view([door()], earlier=[door("plug", back=T - DAY)])
    blocks = sheet(v, readonly=True)
    assert names(blocks) == ["door hlamp", "door hplug", "between"]
    assert "find" not in names(one(door(), readonly=True))


# --------------------------------------------------------------------------- #
# Find it
# --------------------------------------------------------------------------- #
@pytest.fixture
def with_find(monkeypatch):
    """The feature Find it as the others may use it: ``find_row`` gives a row, or none."""
    asked = []

    def find_row(key, m, door=False):
        asked.append((key, door))
        return [] if m.readonly else [parts.row("find", "Find this device", on_ok=print)]
    monkeypatch.setitem(sys.modules, "display.radio_find", types.SimpleNamespace(
        find_row=find_row))
    monkeypatch.setitem(radio_parts.RADIO, "find", object())
    return asked


def test_find_it_follows_the_hotspot_of_a_device_that_is_surely_ours(with_find):
    s = DoorSheet(DoorsPanel(), door())
    s.draw(model(view([door()])), CLOCK, 0.0)
    assert s.view.focus == "find" and set(with_find) == {("00:00:5e:00:53:34", True)}


@pytest.mark.parametrize("changes", [
    {"sure": False}, {"kind": "elsewhere"}, {"sure": False, "where": "beside"},
    {"device": None, "one_of": ["hall lamp", "hall fan"]}])
def test_nobody_is_sent_after_what_may_be_a_neighbours(with_find, changes):
    d = door(**changes)
    assert "find" not in names(one(d)) and with_find == []


def test_an_earlier_door_cannot_be_followed(with_find):
    assert "find" not in names(one(door(), view(earlier=[door(back=T - DAY)])))


def test_without_the_feature_find_it_there_is_no_row(monkeypatch):
    monkeypatch.delitem(radio_parts.RADIO, "find", raising=False)
    assert "find" not in names(one(door()))


# --------------------------------------------------------------------------- #
# quick
# --------------------------------------------------------------------------- #
def test_drawing_reads_no_file_and_starts_nothing(monkeypatch):
    v = view([door(f"lamp {i}") for i in range(64)], earlier=[door(f"p {i}") for i in range(20)])
    m, s = model(v), RadioSheet(DoorsPanel())
    s.draw(m, CLOCK, 0.0)                   # the fonts are loaded once

    def refuse(*args, **kwargs):
        raise AssertionError("not while drawing")
    monkeypatch.setattr("builtins.open", refuse)
    monkeypatch.setattr("subprocess.Popen", refuse)
    s.draw(m, CLOCK, 0.0)
    assert len(s.blocks(m, CLOCK)) == radio_doors.DOORS + radio_doors.EARLIER + 4
