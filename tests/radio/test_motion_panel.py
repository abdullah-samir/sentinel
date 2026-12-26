# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The movement radar on the panel: every state fits on the screen, an old answer never stays
there, what a person has to see is on the first screen, and each key does what the bottom line
says."""
from __future__ import annotations

import re
from dataclasses import replace

import pytest

from core.config import Config
from core.radio.part_motion import ANEW, ENDED, MotionPart
from core.radio.parts import Answer, complete
from display import preview, preview_radio_motion as made_up, radio_motion, radio_parts
from display.gfx import CYAN, LINE, Canvas
from display.model import Model, Prefs, RadioNow
from display.overlays import Message
from display.pages import Block, Layout, Look
from display.preview_radio_motion import STATES, model, past, pulse, running, sheet
from tests.display import fakes
from tests.radio.helpers import Lab

CLOCK = preview.CLOCK
CALM = re.compile(r"no movement|noticed for|misses who|nothing in", re.I)
FORBIDDEN = re.compile(
    r"\b(nobody|no one|intruders?|persons?|safe|all clear|secure|detect\w*|37|41)\b|[%!]", re.I)


def shown(state: str, **more) -> Model:
    return model(fakes.MODEL, *STATES[state], **more)


def blocks(m: Model, hour: bool = False) -> list:
    return sheet(m, CLOCK, hour=hour).blocks(m, CLOCK)


def painted(block: Block) -> Canvas:
    c = Canvas(128, block.height)
    block.paint(c, (3, 0, 125, block.height), Look())
    return c


def texts(block: Block) -> str:
    return " ".join(what[6:-1] for what, *_ in painted(block).ink if what.startswith("text"))


def words(m: Model, hour: bool = False) -> str:
    """Every text of the sheet, also of what has to be scrolled to."""
    return " ".join(texts(b) for b in blocks(m, hour))


def tops(all_of_them: list) -> dict:
    """Where each block ends, counted from the top of the first screen."""
    return {b.name: top + b.height for b, top in Layout(all_of_them).spots}


# --------------------------------------------------------------------------- #
# every state
# --------------------------------------------------------------------------- #
def wrong(frame_or_block) -> list:
    canvases = [painted(frame_or_block)] if isinstance(frame_or_block, Block) else \
        frame_or_block.canvases
    return [problem for c in canvases for problem in c.problems()]


def both(state: str) -> list:
    """With the minute, and where there is a curve also with the hour."""
    return [False, True] if STATES[state][0].get("now") in radio_motion.JUDGING else [False]


@pytest.mark.parametrize("state", STATES)
def test_every_state_fits_on_the_screen(state):
    for hour in both(state):
        m = shown(state)
        s = sheet(m, CLOCK, hour=hour)
        assert not wrong(s.draw(m, CLOCK, 0.0))
        assert not [x for b in s.blocks(m, CLOCK) for x in wrong(b)]
        assert Layout(s.blocks(m, CLOCK)).height < 420


@pytest.mark.parametrize("state", ["off", "learning", "moving", "fault"])
def test_down_leads_to_the_end_and_cuts_no_line(state):
    m = shown(state)
    s = sheet(m, CLOCK)
    for _ in range(20):
        frame, layout = s.draw(m, CLOCK, 0.0), Layout(s.blocks(m, CLOCK))
        assert not wrong(frame)
        end = layout.end(s.view.offset)
        assert not [what for what, (_, top, _, bottom), _ in frame.canvases[1].ink
                    if what.startswith("text") and top < end < bottom]
        if not layout.can(s.view, 1):
            return
        layout.move(s.view, 1)
    pytest.fail("the end is never reached")


def test_the_preview_has_every_state_and_its_other_pictures_can_be_drawn():
    pages, sheets = [], {}
    made_up.add(lambda name, page, m, **k: pages.append((name, page)),
                lambda name, make, m, held=0.0: sheets.__setitem__(name, (make, m, held)))
    assert {f"motion-{state}" for state in STATES} < set(sheets)
    assert pages and {page for _, page in pages} == {"radio"}
    for name, (make, m, held) in sheets.items():
        if name.removeprefix("motion-") not in STATES:
            assert not wrong(make().draw(m, CLOCK, held)), name


@pytest.mark.parametrize("state", ["still", "moving", "moving-long", "unsure", "paused",
                                   "still-reading"])
def test_word_curve_and_sentence_are_on_the_first_screen(state):
    assert tops(blocks(shown(state)))["note"] <= Layout.window


@pytest.mark.parametrize("to", ["your router", "your access point"])
def test_the_reason_and_the_row_that_helps_are_on_the_first_screen(to):
    for view in (made_up.off(to=to), *(made_up.ended(key, to=to) for key in ENDED)):
        m = model(fakes.MODEL, view)
        s = sheet(m, CLOCK)
        assert not wrong(s.draw(m, CLOCK, 0.0))
        assert s.view.offset == 0 and s.view.focus == "on"
        assert tops(s.blocks(m, CLOCK))["on"] <= Layout.window, view["why"]


@pytest.mark.parametrize("state", ["away", "away-access-point", "learning"])
def test_the_countdown_and_what_to_do_are_on_the_first_screen(state):
    assert tops(blocks(shown(state)))["how"] <= Layout.window


def test_who_is_still_about_reads_why_the_minute_began_anew():
    headline, why = ANEW
    quiet, waits = running("learning"), {**running("learning"), "headline": headline, "why": why,
                                         "anew": True}
    m = model(fakes.MODEL, waits, pulse("learning", 40, 58))
    assert why in words(m) and "0:58" in words(m)
    assert tops(blocks(m))["how"] <= Layout.window
    assert why not in words(model(fakes.MODEL, quiet, pulse("learning", 40, 58)))


def test_what_cannot_be_switched_on_now_has_no_row_but_says_why():
    for state, (_, headline, why) in made_up.IN_THE_WAY.items():
        out = blocks(shown(state))
        assert not [b for b in out if b.on_ok], state
        said = " ".join(texts(b) for b in out)
        assert headline in said and why in said


def test_without_the_addition_it_says_what_works_and_whether_the_place_would_do():
    said = words(shown("missing"))
    assert "Needs the radio addition on the board." in said
    assert "Find it and Reach test work without it." in said and made_up.PLACE in said
    assert "Also in the way: Your Wi-Fi is on channel 11" in words(shown("missing-and-more"))


def test_the_countdown_shows_the_digits_larger_than_everything_else():
    for state, digits in (("away", "17"), ("learning", "0:42"), ("learning-begins", "1:00")):
        ink = [(box[3] - box[1], what[6:-1]) for b in blocks(shown(state))
               for what, box, _ in painted(b).ink if what.startswith("text")]
        assert max(ink)[1] == digits


def test_the_access_point_is_named_where_the_box_does_not_talk_to_the_router():
    for state in ("off", "away"):
        assert "your router" in words(shown(state))
        said = words(shown(f"{state}-access-point"))
        assert "your access point" in said and "router" not in said


def test_movement_is_a_bright_card_and_calm_is_not():
    def card(state):
        return painted(blocks(shown(state))[0]).img.getpixel((115, 5))
    assert card("moving") == CYAN
    assert CYAN not in (card("still"), card("unsure"), card("paused"), card("still-reading"))


def test_after_ten_minutes_of_movement_it_offers_to_learn_again():
    def said(lasts):
        return words(model(fakes.MODEL, running("moving"), pulse("moving", lasts)))
    assert "Your hand counts too." in said(599) and "Not true?" not in said(599)
    assert "Not true? Learn again." in said(600)


@pytest.mark.parametrize("lasts, text", [
    (0, "0 s"), (119, "119 s"), (120, "2 min"), (3599, "59 min"), (3600, "over 1 h"),
    (10 ** 9, "over 1 h")])
def test_a_time_is_never_longer_than_the_hour_that_is_kept(lasts, text):
    m = model(fakes.MODEL, running("still"), pulse("still", lasts))
    assert f"noticed for {text}" in words(m)


# --------------------------------------------------------------------------- #
# honest
# --------------------------------------------------------------------------- #
def test_an_old_answer_never_stays_without_quick_values():
    for quick in ({}, {"now": "off"}, {"now": "?"}, {"series": [.1] * 60}, {"now": None}):
        for now in ("still", "moving"):
            said = words(model(fakes.MODEL, running(now), quick))
            assert "Reading" in said and not CALM.search(said) and "Movement for" not in said


def test_the_quick_values_say_the_word_before_the_view_does():
    m = model(fakes.MODEL, running("still"), pulse("moving", 1))
    assert "Movement for 1 s" in words(m)
    m = model(fakes.MODEL, running("learning"), pulse("still", 0))
    assert "No movement noticed for 0 s" in words(m)


def test_quick_values_that_are_left_over_cannot_bring_an_answer_back():
    for state in ("off", "ended-restarted", "missing", "not-running", "error"):
        m = model(fakes.MODEL, STATES[state][0], pulse("still", 60))
        assert words(m) == words(shown(state))


@pytest.mark.parametrize("state", STATES)
def test_no_word_or_number_promises_too_much(state):
    view, quick = STATES[state]
    m = model(fakes.MODEL, {**view, "score": 37, "limit": 41}, {**quick, "score": 37, "limit": 41}
              if quick else {})
    for hour in both(state):
        assert not FORBIDDEN.search(words(m, hour))


def test_every_sheet_that_can_be_used_says_that_it_is_an_experiment():
    for state, (view, _) in STATES.items():
        if view.get("can") or view.get("now") in radio_motion.JUDGING:
            assert "experiment, not an alarm system" in words(shown(state)), state


def test_a_gap_in_the_minute_is_a_hole_and_not_a_calm_line():
    curve = painted(blocks(shown("paused"))[1]).img
    # 36 seconds were measured, two pixels each; the plot begins at x = 4 and has 35 rows
    assert any(curve.getpixel((4 + 70, y)) == CYAN for y in range(3, 38))
    assert not any(curve.getpixel((x, y))[2] > 150 for x in range(4 + 74, 122)
                   for y in range(20, 37))


def test_a_minute_that_was_not_measured_has_not_even_a_line_at_the_bottom():
    values = [None] * 57 + [0, 1, 50]
    m = model(fakes.MODEL, running("still", hour=values), pulse("still", 5))
    img = painted(blocks(m, hour=True)[1]).img
    x0, bottom = 4, 38
    assert [img.getpixel((x0 + 2 * i, bottom)) == LINE for i in (55, 56, 57, 58, 59)] == [
        False, False, True, True, True]

    def height(i):
        return sum(img.getpixel((x0 + 2 * i, y)) == CYAN for y in range(3, bottom))
    assert [height(i) for i in (56, 57, 58)] == [0, 0, 3]       # a little movement can be seen
    assert 16 <= height(59) <= 19


@pytest.mark.parametrize("hour, sentence", [
    (past(), "Moved in 8 of 52 min."), (past(moved=False), "None seen in 52 min."),
    ([None] * 60, "No minute to show."), ([], "No minute to show."),
    ([30] * 60, "In 60 of 60 min.")])
def test_the_hour_is_one_line_in_words(hour, sentence):
    m = model(fakes.MODEL, running("still", hour=hour), pulse("still", 5))
    note = next(b for b in blocks(m, hour=True) if b.name == "note")
    assert texts(note) == sentence and note.height == 21


def test_a_pause_soon_after_learning_does_not_say_that_nothing_was_measured():
    m = model(fakes.MODEL, running("paused", hour=[None] * 60), pulse("paused", 5))
    assert "No minute to show." in words(m, hour=True) and "Not measured" not in words(m, True)


# --------------------------------------------------------------------------- #
# odd data
# --------------------------------------------------------------------------- #
def test_before_the_first_look_it_says_reading():
    assert [b.name for b in blocks(model(fakes.MODEL, {}))] == ["waiting"]
    assert [b.name for b in sheet(Model(), CLOCK).blocks(Model(), CLOCK)] == ["waiting"]


@pytest.mark.parametrize("hour", [
    None, "x", {}, [5], [0] * 59, [0] * 61, [0] * 500, [float("nan"), "7", True, -3, 1e300, [1]]])
def test_odd_curves_are_cut_or_filled_and_never_fail(hour):
    m = model(fakes.MODEL, running("still", hour=hour),
              {"now": "still", "series": hour, "lasts": "x", "left": []})
    for of_the_hour in (False, True):
        s = sheet(m, CLOCK, hour=of_the_hour)
        assert not wrong(s.draw(m, CLOCK, 0.0))
        assert "broken" not in [b.name for b in s.blocks(m, CLOCK)]


@pytest.mark.parametrize("view", [
    {}, {"now": "off"}, {"now": "still"}, {"now": "learning"}, {"now": "dancing"},
    {"state": "ok", "now": "moving", "to": None}, {"state": "not_installed", "place": None},
    {"now": "off", "can": True, "ended": True}])
def test_half_a_view_is_shown_as_far_as_it_goes(view):
    for quick in ({}, {"now": "learning"}, {"now": "still"}, {"now": "away", "left": 1e300}):
        m = model(fakes.MODEL, complete(view, 1.0), quick)
        s = sheet(m, CLOCK)
        assert not wrong(s.draw(m, CLOCK, 0.0))
        assert "broken" not in [b.name for b in s.blocks(m, CLOCK)]


# --------------------------------------------------------------------------- #
# the keys
# --------------------------------------------------------------------------- #
def names_and_heights(m: Model, hour: bool) -> list:
    return [(b.name, b.height, b.about) for b in blocks(m, hour)]


def test_nothing_jumps_while_the_answer_changes():
    """The hand at the box turns "still" into "moving" while OK is held."""
    first = names_and_heights(shown("still"), False)
    for state in ("moving", "moving-long", "unsure", "paused", "still-reading", "just-learned"):
        for hour in (False, True):
            assert names_and_heights(shown(state), hour) == first


class Asked(list):
    """Stands in for the way to the engine and keeps what was asked."""
    answer = Answer(True, "Step away now. In 20 seconds it begins to learn.")

    def __call__(self, config, key, verb, args, by):
        self.append((key, verb, args, by))
        return self.answer


@pytest.fixture
def panel(tmp_path, monkeypatch):
    (tmp_path / "data" / "state").mkdir(parents=True)
    rig = fakes.Rig(Config(root=tmp_path), shown("off")).begin()
    rig.asked = Asked()
    monkeypatch.setattr(radio_parts.client, "ask", rig.asked)
    rig.go("radio")
    while rig.app.view().focus != "motion":
        rig.tap("down")
    rig.tap("ok")
    return rig


def shows(rig, state: str) -> None:
    """The data changes, and the person has seen it before the next key."""
    rig.facts_are(radio=shown(state).radio)
    rig.wait(.1)


def on_screen(rig) -> str:
    m = rig.app.model()
    frame = rig.app.overlay.draw(m, CLOCK, 0.0)
    return " ".join(what[6:-1] for c in frame.canvases for what, *_ in c.ink
                    if what.startswith("text"))


def hold_ok(rig, seconds: float = 2.0) -> None:
    rig.wait(.2)
    rig.down("ok")
    rig.wait(seconds)
    rig.up("ok")


def test_the_page_leads_to_the_sheet_and_left_back_without_ending_anything(panel):
    assert isinstance(panel.app.sheet, radio_motion.MotionSheet)
    panel.tap("left")
    assert panel.app.sheet is None and panel.asked == []


def test_holding_ok_switches_it_on_and_the_row_answers_at_once(panel):
    hold_ok(panel, 1.0)
    assert panel.jobs == []                             # too short
    hold_ok(panel)
    assert "One moment" in on_screen(panel)
    panel.finish_jobs()
    assert panel.asked == [("motion", "on", {}, "panel")]
    assert "One moment" not in on_screen(panel)
    shows(panel, "away")
    assert "17" in on_screen(panel) and panel.app.sheet.view.offset == 0


def test_a_refusal_is_shown_with_its_reason(panel):
    panel.asked.answer = Answer(False, "A scan is running. Try it again when it has ended.")
    hold_ok(panel)
    panel.finish_jobs()
    assert isinstance(panel.app.overlay, Message)
    assert "A scan is running." in on_screen(panel)


def test_a_hold_counts_although_the_hand_turns_calm_into_movement(panel):
    shows(panel, "still")
    panel.tap("down", "down")
    assert panel.app.sheet.view.focus == "off"
    panel.wait(.2)
    panel.down("ok")
    panel.wait(.7)
    shows(panel, "moving")
    panel.wait(1.0)
    panel.finish_jobs()
    assert [verb for _, verb, *_ in panel.asked] == ["off"]


def test_a_hold_on_switch_off_counts_although_the_learning_ends_meanwhile(panel):
    shows(panel, "learning")
    panel.tap("down")
    assert panel.app.sheet.view.focus == "off" and "stops learning" in on_screen(panel)
    panel.wait(.2)
    panel.down("ok")
    panel.wait(.7)
    shows(panel, "still")
    panel.wait(1.0)
    panel.finish_jobs()
    assert [verb for _, verb, *_ in panel.asked] == ["off"]


def test_learn_again_is_the_same_request_as_switch_on(panel):
    shows(panel, "still")
    panel.tap("down")
    assert panel.app.sheet.view.focus == "learn"
    hold_ok(panel)
    panel.finish_jobs()
    assert [verb for _, verb, *_ in panel.asked] == ["on"]
    shows(panel, "away")                                # the row was below the first screen
    assert panel.app.sheet.view.offset == 0 and "17" in on_screen(panel)


def test_the_word_comes_back_into_view_when_the_learning_ends(panel):
    shows(panel, "learning")
    panel.tap("down")
    assert panel.app.sheet.view.offset > 0
    shows(panel, "just-learned")
    assert panel.app.sheet.view.offset == 0 and panel.app.sheet.view.focus == "curve"


def test_reading_on_is_not_disturbed_by_new_values(panel):
    shows(panel, "still")
    panel.tap("down", "down", "down")
    before = replace(panel.app.sheet.view)
    assert before.offset > 0
    for state in ("moving", "unsure", "still-reading", "still"):
        shows(panel, state)
        assert panel.app.sheet.view == before


@pytest.mark.parametrize("key", ["ok", "right"])
def test_ok_and_right_change_between_the_minute_and_the_hour(panel, key):
    shows(panel, "still")
    assert "1 min ago" in on_screen(panel) and "1 hour" in on_screen(panel)
    panel.tap(key)
    assert "1 h ago" in on_screen(panel) and "Moved in 8 of 52 min." in on_screen(panel)
    panel.tap(key)
    assert "1 min ago" in on_screen(panel)
    assert panel.asked == []


def test_it_always_opens_with_the_minute(panel):
    shows(panel, "still")
    panel.tap("ok", "left")
    assert panel.app.sheet is None
    panel.tap("ok")
    assert "1 min ago" in on_screen(panel)


def test_while_a_scan_runs_it_cannot_learn_and_says_so(panel):
    shows(panel, "paused")
    panel.tap("down")
    assert panel.app.sheet.view.focus == "off"
    assert "A scan is running" in on_screen(panel)


def test_a_read_only_panel_shows_everything_but_offers_nothing():
    for state, (view, _) in STATES.items():
        out = blocks(shown(state, readonly=True))
        assert not [b.name for b in out if b.hold], state
        offers = view.get("can") or view.get("now") in radio_motion.RUNNING
        assert ("readonly" in [b.name for b in out]) == bool(offers), state


def test_the_screen_stays_on_only_while_it_runs(panel):
    panel.app.prefs = Prefs(sleep_s=60)
    for state in ("away", "learning", "still", "moving", "unsure", "paused", "still-reading"):
        shows(panel, state)
        panel.wait(300)
        assert panel.app.asleep is False, state
    shows(panel, "ended-ended")
    panel.wait(120)
    assert panel.app.asleep is True


def test_the_screen_goes_dark_when_the_dashboard_has_stopped(panel):
    panel.app.prefs = Prefs(sleep_s=60)
    shows(panel, "not-running")
    panel.wait(120)
    assert panel.app.asleep is True


# --------------------------------------------------------------------------- #
# with the real engine
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    """A radar that has learned: it takes the longest, so the tests share it."""
    out = Lab(tmp_path_factory.mktemp("radar"), MotionPart, addition=True).run(5)
    assert out.ask("motion", "on").ok
    return out


def of(lab: Lab) -> Model:
    """What the panel shows of this engine, read as display/facts_radio.py does it."""
    lab.watch("motion", .5)
    return replace(fakes.MODEL, radio=RadioNow(True, "", {}, dict(lab.engine.views),
                                               dict(lab.engine.pulses)))


def test_a_whole_run_of_the_real_engine_can_be_followed(lab):
    assert re.search(r"Step away (19|20) Keep the way", words(of(lab)))
    lab.run(20)
    assert re.search(r"Learning (0:5\d|1:00) Nothing should move", words(of(lab)))
    lab.run(62)
    assert words(of(lab)).startswith("No movement noticed for ")
    lab.air.scene("movement")
    lab.run(6)
    assert re.match(r"Movement for \d s 1 min ago now Your hand counts too\.", words(of(lab)))
    lab.scan = {"id": "run-2"}
    lab.run(3)
    assert words(of(lab)).startswith("Paused a scan is running")
    lab.scan = None
    lab.run(3)
    assert lab.ask("motion", "off").ok
    assert words(of(lab)).startswith("An experiment: notices movement between the box and your")


def test_the_real_engine_without_the_addition(tmp_path):
    lab = Lab(tmp_path, MotionPart).run(60)         # it has had the time to report itself
    said = words(of(lab))
    assert said.startswith("Addition not installed Needs the radio addition on the board.")
    assert "Find it and Reach test work without it. Nothing else is in the way, as far as " \
        "the box can tell without it." in said
    assert not lab.ask("motion", "on").ok
    assert not [c for c in lab.board.commands if "motion" in c]


def test_the_row_on_the_page_radio_carries_the_headline():
    part = radio_parts.RADIO["motion"]
    assert part.order == 100 and part.title == "Movement radar" == MotionPart.title
    for state, headline in (("off", "Switched off"), ("moving", "Movement now"),
                            ("still", "No movement noticed"),
                            ("missing", "Addition not installed")):
        m = shown(state)
        assert texts(part.row(m.radio.part("motion"), m)) == f"Movement {headline}"
