# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The movement radar on the panel: every state fits on the screen, an old answer never stays
there, what a person has to see is on the first screen, and each key does what the bottom line
says."""
from __future__ import annotations

import re
from dataclasses import replace

import pytest

from core.config import Config
from core.radio.motion_words import DISTURBED
from core.radio.part_motion import MotionPart
from core.radio.parts import Answer, complete
from display import preview, preview_radio_motion as made_up, radio_motion, radio_parts, sonar
from display.gfx import LINE, OK, Canvas
from display.model import Model, Prefs, RadioNow
from display.overlays import Message
from display.pages import Block, Layout, Look
from display.preview_radio_motion import STATES, model, past, pulse, running, sheet
from tests.display import fakes
from tests.radio.helpers import Lab

CLOCK = preview.CLOCK
CALM = re.compile(r"quiet|noticed|moved|misses who|nothing in", re.I)
FORBIDDEN = re.compile(
    r"\b(nobody|no one|intruders?|safe|all clear|secure|detect\w*|37|41)\b|(?<![5-9]\d )%|!|"
    r"(?<!not the shape of a )\bpersons?\b", re.I)
PICTURES = radio_motion.PICTURES


def shown(state: str, **more) -> Model:
    return model(fakes.MODEL, *STATES[state], **more)


def blocks(m: Model, show: str = "sonar") -> list:
    return sheet(m, CLOCK, show=show).blocks(m, CLOCK)


def painted(block: Block) -> Canvas:
    c = Canvas(128, block.height)
    block.paint(c, (3, 0, 125, block.height), Look())
    return c


def texts(block: Block) -> str:
    return " ".join(what[6:-1] for what, *_ in painted(block).ink if what.startswith("text"))


def words(m: Model, show: str = "sonar") -> str:
    """Every text of the sheet, also of what has to be scrolled to."""
    return " ".join(texts(b) for b in blocks(m, show))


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


def pictures(state: str) -> tuple:
    return PICTURES if STATES[state][0].get("now") in radio_motion.RUNNING else ("sonar",)


@pytest.mark.parametrize("state", STATES)
def test_every_state_fits_on_the_screen(state):
    for show in pictures(state):
        m = shown(state)
        s = sheet(m, CLOCK, show=show)
        assert not wrong(s.draw(m, CLOCK, 0.0))
        assert not [x for b in s.blocks(m, CLOCK) for x in wrong(b)]
        assert Layout(s.blocks(m, CLOCK)).height < 730


@pytest.mark.parametrize("state", ["off", "begins", "moving", "fault"])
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


@pytest.mark.parametrize("state", ["begins", "begun", "still", "moving", "little",
                                   "moving-long", "unsure", "paused", "still-reading"])
def test_the_word_and_the_picture_are_on_the_first_screen(state):
    for show in PICTURES:
        assert tops(blocks(shown(state), show))["curve"] <= Layout.window
        assert show == "sonar" or tops(blocks(shown(state), show))["note"] <= Layout.window


@pytest.mark.parametrize("state", ["round-ready", "round-first", "round-second"])
def test_who_turns_round_sees_the_mark_the_word_and_the_seconds_without_a_key(state):
    out = blocks(shown(state))
    assert [b.name for b in out[:3]] == ["word", "turning", "stop"]
    assert tops(out)["turning"] <= Layout.window
    assert str(STATES[state][1]["round"]["left"]) in texts(out[1])


def test_the_mark_turns_evenly_between_two_answers_and_not_past_the_end():
    part = type(radio_parts.RADIO["motion"])()
    first = {"turn": 1, "angle": 90, "left": 30}
    assert [part._smooth(first, t)["angle"] for t in (10, 10.5, 11, 14)] == [90, 94.5, 99, 103.5]
    assert [part._smooth({"turn": 2, "angle": 5}, t)["angle"] for t in (15, 16)] == [5, 0]
    assert part._smooth({"turn": 1, "angle": 358}, 17)["angle"] == 358
    assert part._smooth({"turn": 1, "angle": 358}, 18)["angle"] == 359
    for odd in ({}, {"turn": 0, "angle": 0}, {"turn": 1}, {"angle": "x", "turn": 1}):
        assert part._smooth(odd, 1) == odd


def test_when_the_turn_is_over_it_says_how_well_it_went():
    assert "Done 4 of 6 devices have a direction now. To the radar" in words(shown("round-done"))
    assert "The two turns did not agree." in words(shown("round-failed"))


# --------------------------------------------------------------------------- #
# the small sonar
# --------------------------------------------------------------------------- #
def disc(view: dict, quick: dict, size: int = 72):
    c = Canvas(size, size)
    sonar.paint(c, 0, 0, size, view, quick)
    return c.img


def green(img, x: float, y: float) -> int:
    """How much greener than blue a place of the disc is."""
    half = img.width / 2
    red, grn, blue = img.getpixel((round(half + x * (half - 1)), round(half - y * (half - 1))))
    return grn - blue


def test_the_cloud_lies_where_the_box_says_and_is_gone_with_the_movement():
    view = {**running("moving"), "map": {"points": []}}
    for x, y in ((.4, .4), (-.5, .1), (0, -.6)):
        cloud = {"x": x, "y": y, "rx": .2, "ry": .1, "turn": 0, "heat": 1.0}
        img = disc(view, {"clouds": [cloud]})
        assert green(img, x, y) > 40 and green(img, -x, -y) < 10
    assert green(disc(view, {"clouds": [], "cloud": None}), .4, .4) < 10


def test_a_long_cloud_lies_along_its_angle():
    cloud = {"x": 0, "y": 0, "rx": .5, "ry": .08, "turn": .785, "heat": 1.0}      # up to the right
    img = disc({}, {"clouds": [cloud]})
    assert green(img, .3, .3) > 8 and green(img, .3, -.3) < -5


def test_a_device_whose_direction_is_not_known_stands_on_its_ring_and_not_on_the_box():
    p = {"key": "p1", "x": 0, "y": 0, "known": False, "ring": 2, "kind": "phone"}
    [spot] = sonar.points({"map": {"points": [p]}})
    assert round((spot["x"] ** 2 + spot["y"] ** 2) ** .5, 2) == .64


def test_a_disturbed_line_is_bright_and_a_calm_one_is_not():
    p = {"key": "a", "x": 0, "y": .8, "used": True, "kind": "fixed"}
    view = {"map": {"points": [p, {**p, "key": "b", "y": -.8}]}}
    img = disc(view, {"waves": {"n": 9, "ms": 250, "rows": [[1.0, .05]] * 24}})

    def light(y: float) -> int:
        half = img.width // 2
        return max(sum(img.getpixel((x, round(half - y * (half - 1))))) for x in range(half - 4, half + 5))
    assert light(.4) > light(-.4) + 150


@pytest.mark.parametrize("odd", [
    {"clouds": [None, 5, {}, {"x": "a"}, {"x": 9, "y": 9, "rx": 1, "ry": 1, "turn": 0, "heat": 1}]},
    {"cloud": {"x": 0, "y": 0, "rx": 1e9, "ry": -5, "turn": 1e300, "heat": 7}},
    {"waves": {"rows": [None, 5, ["x", {}, -3, 1e300]]}}, {"waves": {"rows": "x"}}, {"waves": 7},
    {"beam": ["x"], "moves": [None, [], ["a"], ["a", "x", 1], ["lamp", .1, .1, 5]]}])
def test_odd_values_never_cost_the_picture(odd):
    p = {"key": "lamp", "x": .5, "y": .5, "kind": "fixed"}
    for points in ([p], [None, 3, {}, {"x": "q"}, {**p, "x": float("nan")}, {**p, "x": 0, "y": 0}, p], "x"):
        disc({"map": {"points": points}}, odd)
        c = Canvas(78, 78)
        sonar.turning(c, 0, 0, 78, {"angle": 1e300, "turn": 1, "seen": {"lamp": "x"}, **odd},
                      {"map": {"points": points}})
        assert not c.problems()




@pytest.mark.parametrize("to", ["your router", "your access point"])
def test_the_reason_and_the_row_that_helps_are_on_the_first_screen(to):
    for view in (made_up.off(to=to), made_up.returns(to=to), made_up.returns(True, to=to)):
        m = model(fakes.MODEL, view)
        s = sheet(m, CLOCK)
        assert not wrong(s.draw(m, CLOCK, 0.0))
        assert s.view.offset == 0 and s.view.focus == "on"
        assert tops(s.blocks(m, CLOCK))["on"] <= Layout.window, view["why"]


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
    assert "Also in the way: The Wi-Fi of the box is on channel 11" in words(shown("missing-and-more"))


def test_it_says_where_and_how_many_help_and_what_would_give_more():
    assert "Behind the box, to the right, towards plug." in words(shown("moving"))
    assert "6 of 9 devices help." in words(shown("still"))
    assert "Every other device on this Wi-Fi that is switched on helps." in words(shown("one-line"))


def test_it_names_the_likely_room_and_says_whether_the_rooms_were_tested():
    assert "Kitchen, likely, or Living room." in words(shown("room"))
    assert "Rooms: right in 31 of 45 looks, always one room: 15." in words(shown("room"))
    assert "Leave the box where it is." in words(shown("walk"))
    for state in ("still", "moving"):
        assert "Rooms:" not in words(shown(state)) and "Walk through" not in words(shown(state))
    view, quick = STATES["moving"]
    for odd in (None, 7, {"proof": 7}, {"proof": {"short": None}}):
        assert "Rooms:" not in words(model(fakes.MODEL, {**view, "rooms": odd}, quick)), odd


def test_it_says_how_sure_it_is_only_where_that_is_known():
    assert "95 %" in words(shown("moving")) and "80 %" in words(shown("little"))
    assert "7 of 10 walks would show. 6 of 9 devices help." in words(shown("still"))
    assert "70 % sure." in words(shown("breath")) and "would show" not in words(shown("breath"))
    view, quick = STATES["moving"]
    for odd in (None, 7, {"word": None}, {"word": "x"}, {"word": 100}, {"word": 12}, {"word": True}):
        said = words(model(fakes.MODEL, view, {**quick, "sure": odd}))
        assert "%" not in said and "Movement much" in said, odd


def test_it_says_how_much_and_when_something_moved_last():
    assert "Movement much" in words(shown("moving"))
    assert "Movement a little" in words(shown("little"))
    assert "Quiet now moved 12 min ago" in words(shown("still"))
    assert "Quiet now none noticed yet" in words(shown("begun"))
    assert "Paused by a scan" in words(shown("paused"))
    assert "Paused The box is carried" in words(shown("carried"))
    said = words(shown("disturbed"))
    assert said.startswith("Disturbed cannot tell now") and DISTURBED in said


def test_it_says_how_well_it_knows_the_place():
    assert "Fitted to this place." in words(shown("still"))
    assert "Rough so far" in words(shown("begun")) and "Fitted" not in words(shown("begun"))


def test_movement_is_a_bright_card_and_calm_is_not():
    def card(state):
        return painted(blocks(shown(state))[0]).img.getpixel((115, 5))
    assert card("moving") == card("little") == OK
    assert OK not in (card("begins"), card("still"), card("unsure"), card("paused"), card("still-reading"))


def test_after_ten_minutes_of_movement_it_offers_to_begin_anew():
    def said(lasts):
        return words(model(fakes.MODEL, running("moving"), pulse("moving", lasts)))
    assert "Your hand counts too." in said(599) and "Not true?" not in said(599)
    assert "Not true? Begin anew." in said(600)
    # Where the box stands it finds out by itself: this is for a fan that runs now and belongs to the place.
    assert "Begin anew learns the lines " in said(600) and "moving it" not in said(600)


@pytest.mark.parametrize("lasts, text", [
    (0, "0 s"), (119, "119 s"), (120, "2 min"), (3599, "59 min"), (3600, "over 1 h"),
    (10 ** 9, "over 1 h")])
def test_a_time_is_never_longer_than_the_hour_that_is_kept(lasts, text):
    m = model(fakes.MODEL, running("still"), pulse("still", 5, lasts))
    assert f"moved {text} ago" in words(m)


# --------------------------------------------------------------------------- #
# honest
# --------------------------------------------------------------------------- #
def test_an_old_answer_never_stays_without_quick_values():
    for quick in ({}, {"now": "off"}, {"now": "?"}, {"series": [.1] * 60}, {"now": None}):
        for now in ("still", "moving"):
            said = words(model(fakes.MODEL, running(now), quick))
            assert "Reading" in said and not CALM.search(said) and "Movement" not in said


def test_the_quick_values_say_the_word_before_the_view_does():
    m = model(fakes.MODEL, running("still"), pulse("moving", 1))
    assert "Movement a little" in words(m)
    m = model(fakes.MODEL, running("begins"), pulse("still", 0))
    assert "Quiet now none noticed yet" in words(m)


def test_quick_values_that_are_left_over_cannot_bring_an_answer_back():
    for state in ("off", "returns", "returns-broken", "missing", "not-running", "error"):
        m = model(fakes.MODEL, STATES[state][0], pulse("still", 60))
        assert words(m) == words(shown(state))


@pytest.mark.parametrize("state", STATES)
def test_no_word_or_number_promises_too_much(state):
    view, quick = STATES[state]
    m = model(fakes.MODEL, {**view, "score": 37, "limit": 41}, {**quick, "score": 37, "limit": 41}
              if quick else {})
    for show in pictures(state):
        assert not FORBIDDEN.search(words(m, show))


def test_every_sheet_that_can_be_used_says_that_it_is_an_experiment():
    for state, (view, _) in STATES.items():
        if (view.get("can") or view.get("now") in radio_motion.RUNNING) and "round" not in state:
            assert "experiment, not an alarm system" in words(shown(state)), state


def test_a_gap_in_the_minute_is_a_hole_and_not_a_calm_line():
    curve = painted(blocks(shown("paused"), "minute")[1]).img
    # 36 seconds were measured, two pixels each; the plot begins at x = 4 and has 34 rows
    assert any(curve.getpixel((4 + 70, y))[1] > 150 for y in range(3, 37))
    assert not any(curve.getpixel((x, y))[1] > 150 for x in range(4 + 74, 122)
                   for y in range(20, 37))


def test_a_minute_that_was_not_measured_has_not_even_a_line_at_the_bottom():
    values = [None] * 57 + [0, 1, 50]
    m = model(fakes.MODEL, running("still", hour=values), pulse("still", 5))
    img = painted(blocks(m, "hour")[1]).img
    x0, bottom = 4, 37
    assert [img.getpixel((x0 + 2 * i, bottom)) == LINE for i in (55, 56, 57, 58, 59)] == [
        False, False, True, True, True]

    def height(i):
        return sum(img.getpixel((x0 + 2 * i, y)) == OK for y in range(3, bottom))
    assert [height(i) for i in (56, 57, 58)] == [0, 0, 3]       # a little movement can be seen
    assert 16 <= height(59) <= 19


@pytest.mark.parametrize("hour, sentence", [
    (past(), "Moved in 8 of 52 min."), (past(moved=False), "None seen in 52 min."),
    ([None] * 60, "No minute to show."), ([], "No minute to show."),
    ([30] * 60, "In 60 of 60 min.")])
def test_the_hour_is_one_line_in_words(hour, sentence):
    m = model(fakes.MODEL, running("still", hour=hour), pulse("still", 5))
    note = next(b for b in blocks(m, "hour") if b.name == "note")
    assert texts(note) == sentence and note.height == 21


def test_a_pause_soon_after_the_start_does_not_say_that_nothing_was_measured():
    m = model(fakes.MODEL, running("paused", hour=[None] * 60), pulse("paused", 5))
    assert "No minute to show." in words(m, "hour") and "Not measured" not in words(m, "hour")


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
    for show in PICTURES:
        s = sheet(m, CLOCK, show=show)
        assert not wrong(s.draw(m, CLOCK, 0.0))
        assert "broken" not in [b.name for b in s.blocks(m, CLOCK)]


@pytest.mark.parametrize("view", [
    {}, {"now": "off"}, {"now": "still"}, {"now": "begins"}, {"now": "dancing"},
    {"state": "ok", "now": "moving", "to": None}, {"state": "not_installed", "place": None},
    {"now": "off", "can": True, "ended": True}])
def test_half_a_view_is_shown_as_far_as_it_goes(view):
    for quick in ({}, {"now": "begins"}, {"now": "still"}, {"now": "still", "moved": 1e300}):
        m = model(fakes.MODEL, complete(view, 1.0), quick)
        s = sheet(m, CLOCK)
        assert not wrong(s.draw(m, CLOCK, 0.0))
        assert "broken" not in [b.name for b in s.blocks(m, CLOCK)]


# --------------------------------------------------------------------------- #
# the keys
# --------------------------------------------------------------------------- #
def names_and_heights(m: Model, show: str) -> list:
    return [(b.name, b.height, b.about) for b in blocks(m, show)]


def test_nothing_jumps_while_the_answer_changes():
    """The hand at the box turns "still" into "moving" while OK is held."""
    for state in ("begins", "begun", "little", "moving", "moving-long", "unsure", "paused",
                  "still-reading"):
        for show in PICTURES:
            assert names_and_heights(shown(state), show) == names_and_heights(shown("still"), show)


# --------------------------------------------------------------------------- #
# which lines count
# --------------------------------------------------------------------------- #
def test_quiet_is_said_of_the_lines_that_are_watched_and_never_of_the_whole_place():
    assert words(shown("part")).startswith("Quiet on 6 devices  Moved 3 min ago.")
    assert words(shown("chosen")).startswith("Quiet on 2 of 3 devices  None noticed yet.")
    assert words(shown("nothing")).startswith("No line left nothing to watch  Choose at least one.")
    assert "Quiet" not in words(shown("nothing"))
    for state in ("part", "chosen", "nothing"):
        assert names_and_heights(shown(state), "sonar") == names_and_heights(shown("still"), "sonar")


def test_the_row_says_which_lines_count():
    row = {"still": "Lines all 8 of 8 devices", "part": "Lines near+middle 6 of 8 devices",
           "chosen": "Lines chosen (3) 3 of 8 devices", "nothing": "Lines none 0 of 8 devices"}
    for state, said in row.items():
        block = next(b for b in blocks(shown(state)) if b.name == "lines")
        assert texts(block) == said
        assert block.ok == "next" and not block.hold
    for odd in (None, [], {}, {"rings": "x", "on": "3", "of": None, "only": 1, "chosen": [], "none": 4,
                               "quiet": 7}):
        m = model(fakes.MODEL, running("still", watch=odd), pulse("still", 9))
        assert not [x for b in blocks(m) for x in wrong(b)]


def test_ok_goes_to_the_next_choice_and_a_read_only_panel_has_no_such_row(panel):
    shows(panel, "still")
    to(panel, "lines")
    panel.tap("ok")
    assert "One moment" in on_screen(panel)
    panel.finish_jobs()
    assert panel.asked == [("motion", "watch", {"next": True}, "panel")]
    assert "lines" not in [b.name for b in blocks(shown("still", readonly=True))]


def two_bands() -> dict:
    return {"of": "both", "five": {"there": True}, "lines": {"2.4": 6, "5": 3}}


def test_the_row_for_the_bands_is_only_there_with_an_ear_for_5_ghz(panel):
    def row(**more):
        view = running("still", bands={**two_bands(), **more})
        m = model(fakes.MODEL, view, pulse("still", 9))
        assert not [x for b in blocks(m) for x in wrong(b)]
        return [texts(b) for b in blocks(m) if b.name == "bands"]
    assert row() == ["Bands both 6 on 2.4, 3 on 5"] and row(of="5") == ["Bands 5 GHz 6 on 2.4, 3 on 5"]
    assert row(five={"there": False}) == row(five=7) == []
    assert row(of="5", five={"there": False}), "else nobody could choose the other band again"
    assert row(of=[], lines="x") == ["Bands 0 on 2.4, 0 on 5"]
    shows(panel, "bands")
    to(panel, "bands")
    panel.tap("ok")
    assert "One moment" in on_screen(panel)
    panel.finish_jobs()
    assert panel.asked == [("motion", "bands", {"next": True}, "panel")]


def test_the_row_for_the_ears_is_only_there_with_an_ear():
    def row(ears):
        m = model(fakes.MODEL, running("still", ears=ears), pulse("still", 9))
        assert not [x for b in blocks(m) for x in wrong(b)]
        return [texts(b) for b in blocks(m) if b.name == "ears"]
    kitchen, office = {"room": "Kitchen", "state": "on"}, {"room": "Office", "state": "silent"}
    assert row({"all": [kitchen, office]}) == ["Ears 1 of 2 Not heard: Office"]
    assert row({"all": [kitchen]}) == ["Ears 1 of 1 Kitchen"]
    assert row({"all": []}) == row(None) == row(7) == row({"all": [7]}) == []
    assert row({"all": [{}]}) == ["Ears 0 of 1 Not heard: "]


# --------------------------------------------------------------------------- #
# only some rooms are told
# --------------------------------------------------------------------------- #
TOLD = [state for state in STATES if state.startswith("told-")]


def is_green(state: str) -> bool:
    return painted(blocks(shown(state))[0]).img.getpixel((115, 5)) == OK


def test_the_word_is_that_of_the_watched_rooms_and_green_only_for_what_is_told():
    says = {"told-quiet": "Quiet moved 3 min ago", "told-here": "Movement in Study", "told-elsewhere": "Movement elsewhere",
            "told-likely": "Movement a little", "told-likely-on": "Movement, perhaps in Study", "told-unsure": "Movement a little",
            "told-blind": "Movement now much", "told-late": "Movement One moment"}
    for state, said in says.items():
        head = texts(blocks(shown(state))[0])
        assert head == said, (state, head)
    assert [s for s in TOLD if is_green(s)] == ["told-here", "told-likely-on", "told-blind", "told-long"]


def test_where_it_moves_is_what_the_box_says_of_the_watched_rooms():
    def where(state):
        return texts(next(b for b in blocks(shown(state)) if b.name == "where"))
    assert where("told-elsewhere") == "Kitchen, likely" and where("told-unsure") == "It cannot say in which room."
    assert where("told-likely") == "Not sure in which room. It may be Study."
    assert where("told-blind") == "All movement is told: it cannot tell rooms apart yet.", "shorter than on the page, so nothing is cut"
    assert where("told-here") == "6 of 9 devices help.", "the word has said it"


def test_nothing_jumps_while_what_is_told_changes_and_a_long_name_is_cut():
    """The word changes between one line and two while a row below it is being held."""
    for show in PICTURES:
        for state in TOLD:
            assert names_and_heights(shown(state), show) == names_and_heights(shown("told-quiet"), show), state
            assert tops(blocks(shown(state), show))["curve"] <= Layout.window
    for now in ("begins", "unsure", "paused"):
        quick = {**pulse(now, 3), "series": []}
        assert painted(blocks(model(fakes.MODEL, running(now, **made_up.told()), quick))[0]).img.height == \
            painted(blocks(shown("told-here"))[0]).img.height
    assert texts(blocks(shown("told-long"))[0]) == "Movement in The large kitche…" and len(made_up.LONG) == 40


def test_the_row_says_which_rooms_are_told_and_ok_goes_to_the_next_one(panel):
    def row(state, **more):
        return [texts(b) for b in blocks(shown(state, **more)) if b.name == "told"]
    assert row("home") == ["Rooms all the whole home"] and row("told-here") == ["Rooms 1 of 4 Only Study"]
    assert row("told-two") == ["Rooms 2 of 4 Only Study, Kitchen"]
    assert row("still") == row("room") == [] and row("home", readonly=True) == []
    asked = []
    for state in ("home", "told-here", "told-long", "told-two"):       # nobody, the first, the second, several
        shows(panel, state)
        to(panel, "told")
        panel.tap("ok")
        assert "One moment" in on_screen(panel)
        panel.finish_jobs()
        asked.append(panel.asked.pop()[2])
    assert asked == [{"ids": ["r0c4d1e"], "likely": False}, {"ids": ["r5b2c3d"], "likely": False},
                     {"ids": ["r77aa01"], "likely": False}, {"ids": [], "likely": False}]


def test_a_room_that_the_box_refuses_is_left_out_and_every_other_refusal_is_told(panel):
    view = made_up.told(watched=("r77aa01",))
    panel.facts_are(radio=model(fakes.MODEL, running("still", **view), pulse("still", 9, 9)).radio)
    panel.wait(.1)
    answers = iter([Answer(False, "Walk through it first."), Answer(True, "The whole home is told.")])
    real = panel.asked.__call__
    panel.asked.answer = None
    import display.radio_parts as rp
    rp.client.ask = lambda *a: (real(*a), next(answers))[1]
    to(panel, "told")
    panel.tap("ok")
    panel.finish_jobs()
    panel.finish_jobs()
    assert [a[2]["ids"] for a in panel.asked] == [["r9e8d7c"], []] and not isinstance(panel.app.overlay, Message)
    rp.client.ask = lambda *a: Answer(False, "It could not be saved. The card may be full.")
    panel.tap("ok")
    panel.finish_jobs()
    assert isinstance(panel.app.overlay, Message) and "could not be saved" in on_screen(panel)


@pytest.mark.parametrize("odd", [None, 7, {}, {"list": 7}, {"list": [7, {}, {"id": 5}], "watched": 3},
                                 {"list": made_up.HOME, "watched": ["r0c4d1e"], "tells": 7, "tells_say": 7},
                                 {"list": made_up.HOME, "watched": [7, None, "r000000"]}])
def test_odd_rooms_never_cost_the_panel_its_sheet(odd):
    for now in ("still", "moving"):
        m = model(fakes.MODEL, running(now, rooms=odd), pulse(now, 5, 5))
        s = sheet(m, CLOCK)
        assert not wrong(s.draw(m, CLOCK, 0.0)) and "broken" not in [b.name for b in s.blocks(m, CLOCK)]


def test_who_is_not_watched_is_not_on_the_small_sonar():
    view = running("still", map={"points": [
        {"key": k, "kind": "fixed", "x": .4, "y": .4, "on": True, **more}
        for k, more in (("a", {}), ("b", {"watched": False}), ("c", {"on": False}))]})
    assert [(p["key"], p["at"]) for p in sonar.points(view)] == [("a", 0)]


class Asked(list):
    """Stands in for the way to the engine and keeps what was asked."""
    answer = Answer(True, "Switched on. The first answer usually comes within half a minute.")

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


def to(rig, row: str) -> None:
    """DOWN until this row is highlighted."""
    for _ in range(12):
        if rig.app.sheet.view.focus == row:
            return
        rig.tap("down")
    pytest.fail(f"{row} is never reached")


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
    shows(panel, "begins")
    assert "Listening" in on_screen(panel) and panel.app.sheet.view.offset == 0


def test_a_refusal_is_shown_with_its_reason(panel):
    panel.asked.answer = Answer(False, "A scan is running. Try it again when it has ended.")
    hold_ok(panel)
    panel.finish_jobs()
    assert isinstance(panel.app.overlay, Message)
    assert "A scan is running." in on_screen(panel)


def test_a_hold_counts_although_the_hand_turns_calm_into_movement(panel):
    shows(panel, "still")
    to(panel, "off")
    panel.wait(.2)
    panel.down("ok")
    panel.wait(.7)
    shows(panel, "moving")
    panel.wait(1.0)
    panel.finish_jobs()
    assert [verb for _, verb, *_ in panel.asked] == ["off"]


def test_begin_anew_asks_for_a_new_beginning(panel):
    shows(panel, "still")
    to(panel, "anew")
    hold_ok(panel)
    panel.finish_jobs()
    assert [verb for _, verb, *_ in panel.asked] == ["anew"]


def test_look_round_begins_ends_and_leads_back(panel):
    shows(panel, "still")
    to(panel, "look")
    hold_ok(panel)
    panel.finish_jobs()
    shows(panel, "round-first")
    assert panel.app.sheet.view.offset == 0 and "Turn right" in on_screen(panel)
    to(panel, "stop")
    hold_ok(panel)
    panel.finish_jobs()
    shows(panel, "round-done")
    to(panel, "close")
    panel.tap("ok")
    assert "Quiet now" in on_screen(panel), "the engine still says how the turn ended"
    assert [verb for _, verb, *_ in panel.asked] == ["round", "round_stop"]
    shows(panel, "round-ready")
    shows(panel, "round-failed")
    assert "Not clear" in on_screen(panel), "a new turn is shown again"


def test_reading_on_is_not_disturbed_by_new_values(panel):
    shows(panel, "still")
    panel.tap("down", "down", "down")
    before = replace(panel.app.sheet.view)
    assert before.offset > 0
    for state in ("moving", "unsure", "still-reading", "still"):
        shows(panel, state)
        assert panel.app.sheet.view == before


@pytest.mark.parametrize("key", ["ok", "right"])
def test_ok_and_right_go_from_the_sonar_to_the_minute_and_the_hour(panel, key):
    shows(panel, "still")
    assert "ago now" not in on_screen(panel) and "1 min" in on_screen(panel)
    panel.tap(key)
    assert "1 min ago" in on_screen(panel) and "1 hour" in on_screen(panel)
    panel.tap(key)
    assert "1 h ago" in on_screen(panel) and "Moved in 8 of 52 min." in on_screen(panel)
    panel.tap(key)
    assert "ago now" not in on_screen(panel)
    assert panel.asked == []


def test_it_always_opens_with_the_sonar(panel):
    shows(panel, "still")
    panel.tap("ok", "left")
    assert panel.app.sheet is None
    panel.tap("ok")
    assert "1 min ago" not in on_screen(panel)


def test_while_it_is_paused_it_cannot_begin_anew_and_says_so(panel):
    shows(panel, "paused")
    to(panel, "off")
    assert "It is paused" in words(shown("paused"))
    assert not [b for b in blocks(shown("paused")) if b.name in ("look", "anew") and b.on_ok]


def test_a_read_only_panel_shows_everything_but_offers_nothing():
    for state, (view, _) in STATES.items():
        out = blocks(shown(state, readonly=True))
        assert not [b.name for b in out if b.hold], state
        offers = view.get("can") or view.get("now") in radio_motion.RUNNING
        assert ("readonly" in [b.name for b in out]) == bool(offers), state


def test_the_screen_stays_on_only_while_it_runs(panel):
    panel.app.prefs = Prefs(sleep_s=60)
    for state in ("begins", "still", "moving", "unsure", "paused", "still-reading"):
        shows(panel, state)
        panel.wait(300)
        assert panel.app.asleep is False, state
    shows(panel, "returns")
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
    """A radar that is on."""
    out = Lab(tmp_path_factory.mktemp("radar"), MotionPart, addition=True).run(5)
    assert out.ask("motion", "on").ok
    return out


def of(lab: Lab) -> Model:
    """What the panel shows of this engine, read as display/facts_radio.py does it."""
    lab.watch("motion", .5)
    return replace(fakes.MODEL, radio=RadioNow(True, "", {}, dict(lab.engine.views),
                                               dict(lab.engine.pulses)))


def test_a_whole_run_of_the_real_engine_can_be_followed(lab):
    assert words(of(lab)).startswith("Listening half a minute ")
    lab.run(20)
    assert words(of(lab)).startswith("Quiet now none noticed yet ")
    lab.air.scene("movement")
    lab.run(6)
    assert re.match("Movement (much|a little) 1 min ago now Your hand counts too.", words(of(lab), "minute"))
    m = of(lab)
    assert len(sonar.points(m.radio.part("motion"))) > 1 and m.radio.pulse("motion")["clouds"]
    assert not wrong(sheet(m, CLOCK).draw(m, CLOCK, 0.0))
    lab.air.scene("still")
    lab.run(60)
    assert words(of(lab)).startswith("Quiet now moved ")
    lab.scan = {"id": "run-2"}
    lab.run(3)
    assert words(of(lab)).startswith("Paused by a scan")
    lab.scan = None
    lab.run(3)
    assert lab.ask("motion", "off").ok
    assert words(of(lab)).startswith("An experiment: shows where something moves around the box.")


def test_the_real_engine_without_the_addition(tmp_path):
    lab = Lab(tmp_path, MotionPart).run(60)         # it has had the time to report itself
    said = words(of(lab))
    assert said.startswith("Addition not installed Needs the radio addition on the board.")
    assert "Find it and Reach test work without it." in said
    assert not lab.ask("motion", "on").ok
    assert not [c for c in lab.board.commands if "motion" in c]


def test_the_row_on_the_page_radio_carries_the_headline():
    part = radio_parts.RADIO["motion"]
    assert part.order == 100 and part.title == "Movement radar" == MotionPart.title
    for state, headline in (("off", "Switched off"), ("moving", "Movement now"),
                            ("still", "Quiet now"),
                            ("missing", "Addition not installed")):
        m = shown(state)
        assert texts(part.row(m.radio.part("motion"), m)) == f"Movement {headline}"
