# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Find it on the panel: every state fits on the screen, no old word of warmth stays there, the
highlight stays on its device, and each key does what the bottom line says."""
from __future__ import annotations

import re
from dataclasses import replace

import pytest

from core.config import Config
from core.radio import find_words, places
from core.radio.part_find import FindPart
from core.radio.parts import Answer
from display import preview, radio_find, radio_parts
from display import preview_radio_find as made_up
from display.gfx import CYAN, HEIGHT, OK, WIDTH
from display.model import Model, Prefs, RadioNow
from display.overlays import Message
from display.pages import Clock, Layout
from display.preview_radio_find import (BOARD, CAMERA, DEVICES, ENDS, ID, LAMP, LISTS, LONG,
                                        NAMELESS, WORDS, ended, searching, view)
from display.radio_find import KEY, MeterSheet, find_row
from tests.display import fakes
from tests.radio import simboard as sim
from tests.radio.helpers import Lab

WARMTH = ("Very cold", "Cold", "Cool", "Warm", "Hot", "Very hot")
CLOCK = preview.CLOCK


def scenes():
    """The sheets among the pictures; tests/display draws the page."""
    out = []
    made_up.add(lambda *a, **k: None,
                lambda name, make, m=preview.MODEL, held=0.0: out.append((name, make, m)))
    return out


SCENES = scenes()


def model(v=None, p=None, **more) -> Model:
    return replace(fakes.MODEL, radio=RadioNow(True, "", BOARD, {KEY: v or view()},
                                               {KEY: p} if p else {}), **more)


def the_list():
    return radio_parts.RadioSheet(radio_parts.RADIO[KEY])


def meter(d=CAMERA, search=ID):
    return MeterSheet(radio_parts.RADIO[KEY], d["key"], d["name"], search=search)


def texts(frame) -> list:
    return [what[6:-1] for c in frame.canvases for what, *_ in c.ink if what.startswith("text")]


def written_on(sheet, m) -> list:
    """Every text of a sheet: from the top, pressing DOWN until nothing more comes. Each screen
    on the way is checked."""
    sheet.view.offset, out = 0, []
    layout = Layout(sheet.blocks(m, CLOCK))
    while True:
        frame = sheet.draw(m, CLOCK, 0.0)
        assert not [p for c in frame.canvases for p in c.problems()]
        end = layout.end(sheet.view.offset)
        assert not [what for what, (_, top, _, bottom), _ in frame.canvases[1].ink
                    if what.startswith("text") and top < end < bottom], "cut by the lower edge"
        out += texts(frame)
        if not layout.can(sheet.view, 1):
            return out
        layout.move(sheet.view, 1)


def said(sheet, m) -> str:
    return " ".join(written_on(sheet, m))


# --------------------------------------------------------------------------- #
# the pictures
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name, make, m", SCENES, ids=[name for name, *_ in SCENES])
def test_every_state_fits_on_the_screen(name, make, m):
    frame = make().draw(m, CLOCK, 0.0)
    assert not [p for c in frame.canvases for p in c.problems()]
    # only what a person or a device has named may be cut
    names = [str(d[f]) for d in (*DEVICES, *made_up.EVIL) for f in ("name", "place", "what")]
    for text in texts(frame):
        assert "…" not in text or any(n.startswith(text.rstrip("…").strip()) for n in names), text


@pytest.mark.parametrize("name, make, m", SCENES, ids=[name for name, *_ in SCENES])
def test_everything_can_be_reached_and_no_line_is_cut(name, make, m):
    sheet = make()
    if not isinstance(sheet, Message):
        assert written_on(sheet, m)


def test_the_preview_shows_every_state():
    names = " ".join(name for name, *_ in SCENES)
    for group, states in (("list", LISTS), ("meter", WORDS), ("ended", ENDS),
                          ("refused", made_up.REFUSED)):
        assert all(f"find-{group}-{state}" in names for state in states)


def test_no_screen_promises_more_than_a_strength_knows():
    for name, make, m in SCENES:
        text = " ".join(texts(make().draw(m, CLOCK, 0.0)))
        assert not re.search(r"metre|\d m away|found it|near it|is here|dBm|safe|[!→←↑↓]", text,
                             re.I), name


REASONS = [v for k, v in vars(find_words).items() if k.isupper() and isinstance(v, str)]


@pytest.mark.parametrize("words", REASONS)
def test_every_reason_of_the_engine_can_be_read_in_full(words):
    """As the reason on the list, of a refusal, and of the end of a search."""
    shown = [the_list().draw(model({**LISTS["scan"], "why": words}), CLOCK, 0.0),
             Message("Find it", (f"Not started: {words}",)).draw(model(), CLOCK, 0.0)]
    if words.startswith(("Stopped", "Not started")):
        sheet, m = meter(), model(ended(words))
        shown.append(sheet.draw(m, CLOCK, 0.0))
        layout = Layout(sheet.blocks(m, CLOCK))
        assert layout.height <= layout.window               # its rows are seen without scrolling
    for frame in shown:
        assert not [p for c in frame.canvases for p in c.problems()]
    assert not [text for frame in shown[1:] for text in texts(frame) if "…" in text]


@pytest.mark.parametrize("seconds", [9, 119, 599])
def test_the_longest_times_fit_on_the_meter(seconds):
    time = find_words.lasted(seconds)
    p = {**WORDS["quiet"], "say": f"Not heard for {time}", "hint": f"Warmest {time} ago"}
    written = texts(meter().draw(model(searching(), p), CLOCK, 0.0))
    assert p["say"] in written and p["hint"] in written


def test_the_lines_of_the_meter_have_fixed_places():
    def at(p):
        frame = meter().draw(model(searching(), p), CLOCK, 0.0)
        return {what.split("'")[1]: allowed[1::2] for what, _, allowed in frame.canvases[1].ink
                if what.startswith("text")}
    first, rest = at(WORDS["colder"]), [WORDS[k] for k in ("very-hot", "quiet", "seldom")]
    for p in rest:
        lines = at(p)
        assert lines[p["hint"]] == first["Warmest 20 s ago"]
        assert lines["now"] == first["now"]


def test_the_bars_are_as_many_as_the_step_and_green_only_at_the_goal():
    def lit(p, colour):
        paint = meter().draw(model(searching(), p), CLOCK, 0.0).canvases[1].img.getpixel
        return sum(paint((3 + 6 + 1 + 18 * i + 7, 3 + 38 + 18)) == colour for i in range(6))
    for p in WORDS.values():
        if p["say"]:
            bars = 0 if p["step"] is None else p["step"] + 1
            assert (lit(p, CYAN), lit(p, OK)) == ((0, 6) if bars == 6 else (bars, 0)), p["word"]


# --------------------------------------------------------------------------- #
# no word of warmth without fresh values
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("m", [
    model(searching()),                                                 # no quick values
    model(searching(), {**WORDS["very-hot"], "id": ID - 1}),            # of another search
    model(view(), WORDS["very-hot"]),                                   # nobody searches
    model(ENDS["time"], WORDS["very-hot"]),
    model(made_up.FAULT, WORDS["very-hot"]),
    replace(fakes.MODEL, radio=RadioNow(False, made_up.NOT_RUNNING, {}, {KEY: searching()},
                                        {KEY: WORDS["very-hot"]}))],
    ids=["no pulse", "another search", "nobody", "ended", "fault", "engine gone"])
def test_an_old_word_of_warmth_does_not_stay(m):
    assert not set(written_on(meter(), m)) & set(WARMTH)
    good = model(searching(), WORDS["very-hot"])
    assert "Very hot" in written_on(meter(), good)          # with fresh ones it is there


def test_without_quick_values_the_meter_says_so_and_offers_to_go_on():
    text = said(meter(), model(searching()))
    assert "One moment" in text and "No news just now." in text


def test_the_end_of_an_older_search_is_not_shown():
    old = ended("Stopped after 10 minutes.")
    assert "10 minutes" in said(meter(), model(old))
    text = said(meter(search=ID + 1), model(old))
    assert "10 minutes" not in text and "The search has ended." in text


def test_a_search_for_another_device_is_not_taken_for_this_one():
    other = searching(LAMP, target={**searching(LAMP)["target"], "id": ID + 1})
    text = said(meter(), model(other, {**WORDS["very-hot"], "id": ID + 1}))
    assert "Very hot" not in text and "The search has ended." in text


# --------------------------------------------------------------------------- #
# the list
# --------------------------------------------------------------------------- #
def names_of(m) -> list:
    return [b.name for b in the_list().blocks(m, CLOCK) if b.name.startswith("dev-")]


def test_the_highlight_stays_on_its_device_when_the_list_changes():
    sheet = the_list()
    sheet.view.focus = "dev-tv"
    for v in (view(), view(candidates=DEVICES[::-1]),
              view(candidates=[LONG, NAMELESS, *DEVICES[1:4]]),
              searching(DEVICES[3]), view()):                   # a search for it begins and ends
        sheet.draw(model(v), CLOCK, 0.0)
        assert sheet.view.focus == "dev-tv"
        layout = Layout(sheet.blocks(model(v), CLOCK))
        assert "dev-tv" in layout.usable(sheet.view.offset)     # and it can be seen


def test_a_running_search_stands_first_and_its_device_only_once():
    assert names_of(model(searching(LAMP))) == ["dev-lamp", "dev-cam", "dev-print", "dev-tv",
                                                "dev-esp", "dev-nas"]


def test_devices_on_a_cable_come_last_under_their_own_heading():
    names = [b.name for b in the_list().blocks(model(), CLOCK)]
    assert names.index("dev-esp") < names.index("cable") < names.index("dev-nas")


def test_the_way_to_start_comes_before_the_remarks_and_after_what_prevents_it():
    def order(state):
        return [b.name for b in the_list().blocks(model(LISTS[state]), CLOCK)]
    assert order("router-only")[:2] == ["dev-router", "why"]
    assert order("scan")[:2] == order("no-ear")[:2] == ["why", "dev-cam"]
    assert order("no-device") == ["why"]


def test_a_read_only_panel_shows_the_list_and_starts_nothing():
    sheet, m = the_list(), model(readonly=True)
    blocks = sheet.blocks(m, CLOCK)
    assert not [b for b in blocks if b.on_ok]
    assert "starts no search" in said(sheet, m) and "Hallway" in said(the_list(), m)


def test_the_first_look_has_no_devices_yet_and_does_not_say_that_there_are_none():
    seen = {f: view()[f] for f in ("state", "why", "headline", "level")}
    assert "Reading" in said(the_list(), model(seen))
    assert "Phones" not in said(the_list(), model(seen))


def test_other_sheets_get_a_row_only_for_a_device_that_can_be_looked_for():
    assert [b.name for b in find_row("cam", model())] == ["find"]
    assert find_row("a-phone", model()) == [] == find_row("cam", model(readonly=True))
    assert find_row("cam", Model()) == [] == find_row("cam", model(made_up.FAULT))
    assert [b.name for b in find_row("a-phone", model(), door=True)] == ["find"]
    assert find_row("a-phone", model(LISTS["scan"]), door=True) == []


# --------------------------------------------------------------------------- #
# the keys
# --------------------------------------------------------------------------- #
class Engine:
    """What the panel asks the engine, and the answers of it."""

    def __init__(self) -> None:
        self.asked, self.refuse = [], {}

    def ask(self, config, key, verb, args, by) -> Answer:
        assert (key, by) == (KEY, "panel")
        self.asked.append((verb, args))
        if verb in self.refuse:
            return Answer(False, self.refuse[verb])
        return Answer(True, "", {"start": {"id": ID}, "place": {"place": args.get("text")}}.get(
            verb, {}))


@pytest.fixture
def engine(monkeypatch):
    e = Engine()
    monkeypatch.setattr(radio_parts.client, "ask", e.ask)
    return e


class Panel(fakes.Rig):
    """The real panel with the list open. ``shows`` is what the engine's files say."""

    def shows(self, v, p=None) -> None:
        self.facts_are(radio=model(v, p).radio)

    def finish_jobs(self) -> None:
        super().finish_jobs()
        self.wait(.1)                       # until the answer is on the screen

    @property
    def title(self) -> str:
        return self.app.overlay.title if self.app.overlay else ""

    @property
    def written(self) -> str:
        return " ".join(texts(self.app.overlay.draw(self.app.model(), Clock(
            fakes.NOW, self.t), 0.0)))


@pytest.fixture
def panel(tmp_path, engine):
    (tmp_path / "data" / "state").mkdir(parents=True)
    p = Panel(Config(root=tmp_path), model()).begin()
    radio_parts.RADIO[KEY].open(p.app)
    p.wait(.1)
    return p


def search(panel) -> None:
    """OK on the first device; the engine has begun and heard it."""
    panel.tap("ok")
    panel.finish_jobs()
    panel.shows(searching(), WORDS["warmer"])


def test_ok_on_a_device_opens_the_meter_before_the_engine_has_answered(panel, engine):
    panel.tap("ok")
    assert panel.title == "Garage camera" and "Listening" in panel.written
    assert engine.asked == []
    panel.finish_jobs()
    assert engine.asked == [("start", {"key": "cam"})]
    assert "Listening" in panel.written                     # the files are still the old ones
    panel.shows(searching())
    assert "Listening" in panel.written                     # and the first value takes a moment
    panel.shows(searching(), WORDS["warmer"])
    assert "Warm" in panel.written and "Getting warmer" in panel.written


def test_the_end_of_the_last_search_does_not_flash_up_when_a_new_one_begins(panel):
    panel.shows(view(ended={**ENDS["time"]["ended"], "id": ID - 1}))
    panel.tap("ok")
    panel.finish_jobs()
    panel.wait(1)
    assert "Listening" in panel.written
    panel.wait(4)                                           # it never came into the files
    assert "The search has ended." in " ".join(panel.written.split())


def test_a_refusal_closes_the_meter_and_says_why(panel, engine):
    engine.refuse["start"] = "Not started: this device is not in the list."
    panel.tap("ok")
    panel.finish_jobs()
    assert panel.overlay == "Message" and "not in" in panel.written
    panel.tap("ok")
    assert panel.title == "Find it" and panel.app.under == []


def test_a_refusal_also_closes_the_meter_below_the_places(panel, engine):
    engine.refuse["start"] = "Not started: this device is not in the list."
    panel.tap("ok", "ok")
    assert panel.title == "Where is it?"
    panel.finish_jobs()
    assert panel.overlay == "Message"
    assert not [s for s in panel.app.under if isinstance(s, MeterSheet)]


def test_left_ends_the_search_and_leads_back_to_the_list(panel, engine):
    search(panel)
    panel.tap("left")
    assert panel.title == "Find it"
    panel.finish_jobs()
    assert engine.asked[-1] == ("stop", {}) and panel.overlay == "RadioSheet"


def test_left_before_the_answer_stops_as_soon_as_it_is_there(panel, engine):
    panel.tap("ok", "left")
    assert panel.title == "Find it" and len(panel.jobs) == 1    # no message that it is busy
    panel.finish_jobs()
    assert [verb for verb, _ in engine.asked] == ["start", "stop"]
    assert panel.overlay == "RadioSheet"


def test_left_before_a_refusal_has_nothing_to_stop(panel, engine):
    engine.refuse["start"] = "Not started: this device is not in the list."
    panel.tap("ok", "left")
    panel.finish_jobs()
    assert [verb for verb, _ in engine.asked] == ["start"] and panel.overlay == "Message"
    panel.tap("ok")
    assert panel.title == "Find it" and panel.app.under == []


def test_left_on_a_search_that_is_over_stops_nobody_elses(panel, engine):
    search(panel)
    panel.shows(searching(LAMP, target={**searching(LAMP)["target"], "id": ID + 1}))
    panel.wait(4)
    panel.tap("left")
    panel.finish_jobs()
    assert "stop" not in [verb for verb, _ in engine.asked]


def test_a_search_that_the_dashboard_began_can_be_looked_at_and_ended(panel, engine):
    panel.shows(searching(LAMP, by="dashboard"), WORDS["same"])
    panel.tap("up", "up", "ok")
    assert panel.title == "Lamp" and "About the same" in panel.written and engine.asked == []
    panel.tap("left")
    panel.finish_jobs()
    assert engine.asked == [("stop", {})]


def test_look_again_starts_with_the_same_device(panel, engine):
    search(panel)
    panel.shows(ENDS["time"])
    assert "Look again" in panel.written
    panel.tap("ok")
    assert "Listening" in panel.written
    panel.finish_jobs()
    assert engine.asked[-1] == ("start", {"key": "cam"})


def test_look_again_for_a_hotspot_that_the_dashboard_followed(panel, engine):
    door = {**searching(LAMP)["target"], "door": True}
    panel.shows(searching(LAMP, target=door), WORDS["same"])
    panel.tap("up", "up", "ok")
    panel.shows(ended("Stopped after 10 minutes.", d=LAMP))
    panel.tap("ok")
    panel.finish_jobs()
    assert engine.asked == [("start", {"key": "lamp", "door": True})]


def test_look_again_refused_leaves_the_way_to_the_place(panel, engine):
    search(panel)
    panel.shows(ENDS["time"])
    engine.refuse["start"] = made_up.REFUSED["scan"]
    panel.tap("ok")
    panel.finish_jobs()
    assert panel.overlay == "Message"
    panel.tap("ok")
    assert "Here it is" in panel.written and "Look again" in panel.written


def test_when_a_scan_ended_it_only_the_place_is_offered(panel):
    search(panel)
    panel.shows(ENDS["scan"])
    assert "Look again" not in " ".join(b.name for b in panel.app.sheet.blocks(
        panel.app.model(), CLOCK)) and "Here it is" in panel.written


def test_a_busy_panel_says_so_and_opens_no_meter(panel, engine):
    panel.app.do("something else", lambda: None, lambda result: None)
    panel.tap("ok")
    assert panel.overlay == "Message" and "still busy" in " ".join(panel.written.split())
    panel.tap("ok")
    assert panel.title == "Find it" and panel.app.under == []


def test_the_hotspot_of_a_device_is_followed_when_asked_for(panel, engine):
    find_row("cam", model(), door=True)[0].on_ok(panel.app)
    panel.finish_jobs()
    assert engine.asked == [("start", {"key": "cam", "door": True})]


# --------------------------------------------------------------------------- #
# the place
# --------------------------------------------------------------------------- #
def choose(panel, value) -> None:
    """DOWN until this answer is highlighted, then OK."""
    sheet = panel.app.sheet
    at = f"option{[v for v, *_ in sheet.options].index(value)}"
    for _ in range(60):
        if sheet.view.focus == at:
            break
        panel.tap("down")
    panel.tap("ok")


def test_a_room_and_only_the_room(panel, engine):
    search(panel)
    panel.tap("ok")
    assert panel.title == "Where is it?"
    choose(panel, "Kitchen")
    assert panel.title == "Where exactly?" and "Only the room." in panel.written
    panel.tap("ok")
    assert panel.title == "Garage camera" and "Saving" in panel.written
    panel.finish_jobs()
    assert engine.asked[-1] == ("place", {"key": "cam", "text": "Kitchen"})
    assert panel.title == "Saved" and "The report shows" in panel.written
    panel.tap("ok")
    assert panel.title == "Find it" and panel.app.under == []   # where the search was started


def test_a_room_and_a_spot_in_it(panel, engine):
    search(panel)
    panel.tap("ok")
    choose(panel, "Living room")
    choose(panel, "Behind the TV")
    panel.finish_jobs()
    assert engine.asked[-1][1]["text"] == "Living room, behind the TV"


def test_every_ready_answer_is_stored_as_it_is_shown():
    from core import device_names
    for room in places.ROOMS:
        for spot in places.SPOTS:
            text = f"{room}, {spot[0].lower()}{spot[1:]}"
            assert device_names.clean(text) == text


def test_left_goes_back_through_the_places_and_the_search_goes_on(panel, engine):
    search(panel)
    panel.tap("ok")
    choose(panel, "Kitchen")
    for title in ("Where is it?", "Garage camera"):
        assert panel.facts.looked_at[-1] == ("radio-find", False)     # somebody still looks
        panel.tap("left")
        assert panel.title == title
    assert panel.jobs == [] and [verb for verb, _ in engine.asked] == ["start"]


def test_the_own_words_come_first_and_are_saved_at_once(panel, engine):
    search(panel)
    panel.shows(searching(used=["Room 2, behind the big shelf", "Kitchen"]), WORDS["same"])
    panel.tap("ok")
    values = [v for v, *_ in panel.app.sheet.options]
    assert values == ["Room 2, behind the big shelf", "Kitchen", *(r for r in places.ROOMS if r != "Kitchen")]
    panel.tap("ok")
    panel.finish_jobs()
    assert engine.asked[-1][1]["text"] == "Room 2, behind the big shelf"


def test_the_rooms_of_the_home_come_first_and_can_be_said_more_exactly(panel, engine):
    search(panel)
    panel.shows(searching(used=["Study", "Kitchen", "Study, on a shelf"]), WORDS["same"])
    panel.tap("ok")
    assert [v for v, *_ in panel.app.sheet.options][:4] == ["Study", "Kitchen", "Study, on a shelf", "Living room"]
    choose(panel, "Study")
    choose(panel, "By the window")
    panel.finish_jobs()
    assert engine.asked[-1][1]["text"] == "Study, by the window"


def test_the_present_place_is_ticked_and_can_be_forgotten(panel, engine):
    panel.shows(searching(LAMP), WORDS["same"])
    panel.tap("up", "up", "ok", "ok")
    sheet = panel.app.sheet
    assert sheet.options[0] == (LAMP["place"], "Hallway", "on the ceiling")
    assert sheet.now == LAMP["place"] and sheet.options[-1][1] == "No place"
    choose(panel, "")
    panel.finish_jobs()
    assert engine.asked[-1] == ("place", {"key": "lamp", "text": ""})
    assert "forgotten" in panel.written


def test_a_place_that_was_not_saved_says_why_and_the_search_goes_on(panel, engine):
    engine.refuse["place"] = made_up.REFUSED["disk"]
    search(panel)
    panel.tap("ok")
    choose(panel, "Kitchen")
    panel.tap("ok")
    panel.finish_jobs()
    assert panel.overlay == "Message" and "disk is" in panel.written
    panel.tap("ok")
    assert "Getting warmer" in panel.written


def test_left_while_a_place_is_saved_does_not_forget_the_search_if_that_fails(panel, engine):
    engine.refuse["place"] = made_up.REFUSED["disk"]
    search(panel)
    panel.tap("ok")
    choose(panel, "Kitchen")
    panel.tap("ok", "left")
    panel.finish_jobs()
    assert [verb for verb, _ in engine.asked] == ["start", "place", "stop"]


def test_a_device_without_a_name_is_told_where_to_get_one():
    text = " ".join(texts(radio_find.saved("192.0.2.77", "Kitchen", False).draw(
        model(), CLOCK, 0.0)))
    assert "It has no name yet." in text and "The report" not in text


# --------------------------------------------------------------------------- #
# the light, the pictures a second, and the real engine
# --------------------------------------------------------------------------- #
def test_the_screen_stays_on_while_a_search_runs_and_not_longer(panel):
    search(panel)
    panel.app.prefs = Prefs(sleep_s=60)
    panel.wait(300)
    assert panel.app.asleep is False
    panel.tap("ok")                                         # also while a place is chosen
    panel.wait(300)
    assert panel.app.asleep is False and panel.title == "Where is it?"
    panel.tap("left")
    panel.shows(ENDS["time"])
    panel.wait(90)
    assert panel.app.asleep is True


def test_only_the_dots_move_by_themselves():
    def rate(v, p=None, sheet=None):
        sheet = sheet or meter()
        sheet.draw(model(v, p), CLOCK, 0.0)
        return sheet.moving
    assert rate(searching(), WORDS["listening"]) == 4
    assert rate(searching(), WORDS["warmer"]) == rate(searching()) == rate(ENDS["time"]) == 0
    assert rate(view(), sheet=the_list()) == 0


def test_all_sheets_ask_for_the_quick_values():
    where = made_up._Sheets(model(searching())).places(CAMERA)
    assert {the_list().shows, meter().shows, where.shows} == {"radio-find"}


def test_the_panel_shows_what_the_real_engine_says(tmp_path, monkeypatch):
    """The whole way with the simulated board: choose, listen, warm words, stop, and the end."""
    from core.radio import adapter, part_find
    monkeypatch.setattr(part_find, "neighbours", lambda: [])        # both look at the real Pi
    monkeypatch.setattr(adapter, "choose", lambda config, *_more: ([], "There is none."))
    lab = Lab(tmp_path, FindPart, addition=True)
    lab.run(40)

    def now() -> Model:
        return model(lab.view(KEY), lab.engine.pulses.get(KEY))
    listed = said(the_list(), now())
    assert "lamp" in listed and "camera" in listed and "Sam's phone" not in listed
    key = sim.LAMP.lower()
    answer = lab.ask(KEY, "start", mac=sim.LAMP)
    assert answer.ok, answer.words
    sheet = MeterSheet(radio_parts.RADIO[KEY], key, "lamp", search=answer.data["id"])
    seen = set()
    for _ in range(80):
        lab.watch(KEY, .25)
        seen |= set(texts(sheet.draw(now(), CLOCK, 0.0)))
    assert seen & set(WARMTH) and "One moment" not in seen
    assert "big antenna" in said(sheet, now()) and "5 GHz" not in said(sheet, now())
    far = lab.view(KEY)
    far.update(source="adapter", band="5")
    assert "USB adapter, 5 GHz" in said(sheet, model(far, lab.engine.pulses.get(KEY)))
    lab.air.radios[sim.LAMP].on = False
    lab.watch(KEY, 12)
    quiet = written_on(sheet, now())
    assert "Quiet" in quiet and not set(quiet) & set(WARMTH)
    lab.ask(KEY, "stop")
    assert "Stopped" in said(sheet, now()) and "Look again" in said(sheet, now())


def test_the_picture_has_the_size_of_the_screen():
    assert meter().draw(model(searching(), WORDS["same"]), CLOCK, 0.0).img.size == (WIDTH, HEIGHT)
