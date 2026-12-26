# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The live picture of the air on the panel: every state, every key, and what may never be on it.
The states are those of the pictures (display/preview_radio_air.py), with the engine's words."""
from __future__ import annotations

import ast
import json
from dataclasses import replace

import pytest

from core.config import Config
from core.radio import air_watch, air_words, client
from core.radio.air_rules import LIKELY, MAYBE, SURE, Label, Row
from core.radio.part_air import AirPart
from core.radio.parts import Answer
from display import radio_air as air
from display import radio_parts
from display.gfx import CARD, CYAN, INK, WARN, WIDTH, Canvas, text_width
from display.model import Job, RadioNow
from display.pages import Clock, Layout, Look
from display.preview_radio_air import (BEACONS, CALM, LOUD, MUSIC, OVEN, SILENCE, STATES, STEADY,
                                       USUAL, WIFI, WIFI_11, WITH_OVEN, model, rows, running,
                                       still)
from display.radio_parts import RadioSheet
from tests.display.fakes import MODEL, NOW, Rig
from tests.display.test_pages import check, edges
from tests.radio.air_frames import play
from tests.radio.helpers import Lab

CLOCK = Clock(NOW, 5.0)
SHOWN = {name: model(MODEL, *state) for name, state in STATES.items()}
RUNS = [name for name, (v, *_) in STATES.items() if v["state"] == "ok"]
SEEN = [name for name, (_, heard, *_) in STATES.items() if heard]
ALL_KINDS = [WIFI, WIFI_11, BEACONS, MUSIC, OVEN, STEADY, Label("unknown", MAYBE, 10, 16),
             Label("wifi", MAYBE, 60, 78, 13), Label("steady", SURE, 9, 9), Label("odd", 9, 0, 83)]
EVIL = "<img src=x onerror=alert(1)>\"'`\x00\u202e" + "W" * 20


def sheet(asked=None):
    part = air.AirPanel()
    if asked is not None:
        part.asked = asked
    return RadioSheet(part)


def texts(canvas):
    return [ast.literal_eval(what[5:]) for what, _, _ in canvas.ink if what.startswith("text ")]


def walk(it, m):
    """Every text of a sheet, from the top to the bottom. Nothing leaves its box, no line is
    cut in half, no word is shortened."""
    for _ in range(60):
        column = check(it.draw(m, CLOCK, 0.0)).canvases[1]
        layout = Layout(it.blocks(m, CLOCK))
        assert not edges(column, it.view.offset, layout.end(it.view.offset))
        if not layout.can(it.view, 1):
            layout.settle(it.view)
            whole = Canvas(WIDTH, max(layout.height, layout.window))
            for block, top in layout.spots:
                block.paint(whole, (3, top, WIDTH - 3, top + block.height), Look())
            return texts(whole)
        layout.move(it.view, 1)
    pytest.fail("DOWN never comes to an end")


def first_screen(it, m):
    """The texts that are on the screen when it opens."""
    column = check(it.draw(m, CLOCK, 0.0)).canvases[1]
    end = Layout(it.blocks(m, CLOCK)).end(0)
    return [ast.literal_eval(what[5:]) for what, (_, _, _, bottom), _ in column.ink
            if what.startswith("text ") and bottom <= end]


# --------------------------------------------------------------------------- #
# every state
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", STATES)
def test_every_state_fits_and_can_be_read_to_the_end(name):
    for m in (SHOWN[name], replace(SHOWN[name], readonly=True)):
        for it in (sheet(), air.Explain(air.AirPanel())):
            assert not [t for t in walk(it, m) if "…" in t]


@pytest.mark.parametrize("name", RUNS)
def test_the_picture_is_highlighted_and_never_scrolled_away(name):
    it, m = sheet(), SHOWN[name]
    for state in ("starting", name, "more-than-three", name):       # names come and go
        it.draw(SHOWN[state], CLOCK, 0.0)
        assert (it.view.focus, it.view.offset) == ("picture", 0)
    assert "strong signals only" in first_screen(it, m)


@pytest.mark.parametrize("name", SEEN)
def test_wherever_rows_are_seen_it_says_strong_signals_only(name):
    blocks = [b.name for b in sheet().blocks(SHOWN[name], CLOCK)]
    assert ("picture" in blocks) == ("strong signals only" in walk(sheet(), SHOWN[name]))


@pytest.mark.parametrize("reason", [*air_words.STATES, "Find it", "Movement radar"])
def test_the_reason_is_on_the_first_screen_with_or_without_an_old_picture(reason):
    v = still(reason, {"hour": "hour", "stopped": "stopped", "lost": "guard",
                       "restarts": "guard"}.get(reason, ""))
    for heard in ([], WITH_OVEN):
        said = " ".join(first_screen(sheet(), model(MODEL, v, heard)))
        short = air.ENDED.get(v["ended"])
        assert (short or v["why"]).replace(" ", "") in said.replace(" ", "")
        assert "Listening" not in said


def test_a_time_that_has_passed_is_grey_and_has_no_bars():
    def colours(name):
        column = sheet().draw(SHOWN[name], CLOCK, 0.0).canvases[1]
        return [{c for _, c in column.img.crop((4, top, 124, bottom)).getcolors(9999)}
                for top, bottom in ((5, 3 + TOP - 1), (3 + TOP, 3 + TOP + air.FALL))]

    def coloured(found):
        return [c for c in found if max(c) - min(c) > 60]
    bars, fall = colours("microwave")
    assert CYAN in bars and coloured(fall)
    for name, word in (("scan", "Paused"), ("an-hour-is-over", "Stopped"),
                       ("no-answer", "Stopped")):
        bars, fall = colours(name)
        assert not coloured(bars) and not coloured(fall)
        assert word in first_screen(sheet(), SHOWN[name])


def test_without_a_row_there_is_no_empty_frame_while_it_does_not_run():
    for name in ("scan-at-the-start", "few-channels", "not-started", "no-dashboard"):
        assert "picture" not in [b.name for b in sheet().blocks(SHOWN[name], CLOCK)]


def test_no_text_promises_or_advises():
    """The picture shows only strong senders, so it can call no channel free and no home calm."""
    said = " ".join(t for name in STATES for it in (sheet(), air.Explain(air.AirPanel()))
                    for t in walk(it, SHOWN[name])).lower()
    for word in ("free", "empty", "quiet", "clean", "best", "better", "camera", "dbm", "mhz", "%",
                 "addition", "safe"):
        assert word not in said, word
    assert "brighter means more often, not stronger." in said.replace("  ", " ")
    assert "strong signals only" in said


# --------------------------------------------------------------------------- #
# the picture itself
# --------------------------------------------------------------------------- #
TOP = 2 + air.BARS                                             # where the rows begin
SECONDS = air.FALL // 2


def pixels(rows_, over="", **more):
    c = Canvas(WIDTH, 80)
    block = air.picture(air.Rows(rows_, **more), 6, over=over)
    block.paint(c, (3, 0, WIDTH - 3, block.height), Look())
    assert not c.problems()
    return c.img.crop((4, TOP, 124, TOP + air.FALL))


@pytest.mark.parametrize("over", ["", "Paused"])
def test_not_listened_to_never_looks_like_nothing_heard(over):
    dark = pixels(["0" * 84] * SECONDS)
    assert dark.getcolors() == [(120 * air.FALL, CARD)]
    half = pixels(["0" * 42 + "-" * 42] * 7 + [""] * 20, over)
    for box, hatched in (((0, 0, 58, 2), False), ((62, 0, 120, 2), True), ((0, 24, 120, 28), True)):
        found = half.crop(box).getcolors()
        assert (len(found) == 2) is hatched, (box, found)


def test_what_was_before_the_first_row_was_not_listened_to():
    assert pixels(["0" * 84] * 3).tobytes() == pixels(["0" * 84] * 3 + [""] * 20).tobytes()


def test_more_often_is_brighter_and_the_rarest_can_be_seen():
    light = [sum(air.shade(i / 20)) for i in range(21)]
    assert light == sorted(set(light)) and air.shade(0) == CARD
    assert light[1] - light[0] > 100                    # one of 20 looks: an ordinary evening
    assert air.shade(9) == air.shade(1.0)


def test_the_newest_row_is_on_top_and_the_left_end_is_2400():
    lit = pixels(["K" + "0" * 83] + ["0" * 84] * 19)
    assert lit.getpixel((0, 0)) == lit.getpixel((0, 1)) != CARD
    assert lit.getpixel((0, 2)) == lit.getpixel((4, 0)) == CARD


def test_the_bars_are_the_mean_of_the_rows_that_were_heard():
    top = air.BARS - 1
    assert air._heights(["K" * 84] * 9) == [top] * 84
    assert air._heights(["", "K" * 84, "", "K" * 84, "K" * 84]) == [top] * 84
    assert air._heights(["-" + "5" * 83])[:2] == [0, round(top / 2)]
    assert air._heights([""] * 5) == []                         # nothing is known about now


@pytest.mark.parametrize("own", range(1, 14))
def test_the_own_channel_is_marked_and_touches_no_other_number(own):
    c = Canvas(WIDTH, 80)
    block = air.picture(air.Rows(USUAL), own)
    block.paint(c, (3, 0, WIDTH - 3, block.height), Look())
    found = [(box[0], box[2], ast.literal_eval(what[5:])) for what, box, _ in c.ink
             if what.startswith("text '") and what[6].isdigit()]
    assert str(own) in [n for _, _, n in found] and len(found) >= 3
    assert all(a[1] + 3 <= b[0] for a, b in zip(found, found[1:])) and not c.problems()
    middle = next(left + right for left, right, n in found if n == str(own)) / 2
    assert abs(middle - (4 + (7 + 5 * own + .5) * air.WIDE / 84)) <= 1.5


@pytest.mark.parametrize("own", [None, 0, 14, -1, 10**9, "6", 6.0, True, [6]])
def test_without_a_known_channel_there_is_no_mark(own):
    m = model(MODEL, {**running(), "own_channel": own}, ["0" * 84] * 14)
    c, block = Canvas(WIDTH, 80), sheet().blocks(m, CLOCK)[0]
    block.paint(c, (3, 0, WIDTH - 3, block.height), Look())
    assert CYAN not in [colour for _, colour in c.img.getcolors(9999)]
    assert [t for t in texts(c) if t.isdigit()] == ["1", "6", "11"]


@pytest.mark.parametrize("n", range(11))
def test_a_row_of_the_engine_is_as_bright_as_it_was_busy(n):
    side = [None] + [n] * 80 + [None] * 3                       # hits in ten passes
    lit = pixels([air_watch.text(Row(10, 80, side, side))] * SECONDS)
    assert lit.crop((3, 0, 113, 40)).getcolors() == [(110 * 40, air.shade(n / 10))]
    assert len(lit.crop((117, 0, 120, 40)).getcolors()) == 2    # 2482 and 2483: hatched


# --------------------------------------------------------------------------- #
# the picture that runs
# --------------------------------------------------------------------------- #
def flow(rows_, pace="fast", heard=USUAL):
    return RadioNow(True, "", {}, {"air": running(WIFI)}, {"air": {
        "rows": heard, "pace": pace, "flow": {"n": 5, "ms": 100, "rows": rows_}}})


@pytest.mark.parametrize("pace", ["fast", "close"])
def test_while_it_runs_a_row_of_pixels_is_a_tenth_of_a_second(pace):
    tenths = ["K" * 84] + ["0" * 84] * 5 + ["A" * 84] + ["0" * 84] * 113
    seen = air._rows(flow(tenths, pace))
    assert (len(seen.rows), seen.high, seen.now) == (air.FALL, 1, 10) and air.FALL >= 40
    column = air._fall(seen, False).crop((60, 0, 61, air.FALL))
    assert column.tobytes() == bytes([*air.shade(1), *CARD * 5, *air.shade(.5), *CARD * 33])


@pytest.mark.parametrize("quick", [
    {"pace": "slow"}, {"pace": None}, {"flow": None}, {"flow": {}}, {"flow": {"rows": None}},
    {"flow": {"rows": [""] * 120}}, {"flow": {"rows": ["0" * 83, 5, None]}}, {"flow": [1]}])
def test_else_the_picture_is_of_seconds(quick):
    now = flow(["K" * 84] * 120)
    now = replace(now, quick={"air": {**now.quick["air"], **quick}})
    assert air._rows(now) == air.Rows(USUAL[:SECONDS])


def test_a_tenth_in_which_nobody_listened_is_hatched_at_its_place():
    seen = air._rows(flow(["0" * 84] * 3 + [""] * 2 + ["0" * 84] * 35))
    picture = air._fall(seen, False)
    hatched = [y for y in range(air.FALL)
               if len(picture.crop((0, y, 120, y + 1)).getcolors()) == 2]
    assert hatched == [3, 4]


def test_the_faint_bars_are_the_last_minute_and_stand_behind_those_of_now():
    """A network that sends now and then is a few points in a second: over the minute it is
    there all the time."""
    def bars(pace):
        now = flow([MUCH] * 10 + ["0" * 84] * 30, pace, heard=["5" * 84] * 60)
        c, seen = Canvas(WIDTH, 80), air._rows(now)
        air.picture(seen, 6).paint(c, (3, 0, WIDTH - 3, 79), Look())
        return [[c.img.getpixel((x, y)) for y in range(1, 1 + air.BARS)] for x in (20, 100)]
    MUCH = "K" * 42 + "0" * 42
    left, right_ = bars("fast")
    half = round(.5 * (air.BARS - 1))
    assert left.count(CYAN) == air.BARS - 1 and air.BEHIND not in left
    assert right_.count(air.BEHIND) == half and CYAN not in right_
    assert air.BEHIND not in sum(bars("slow"), [])


def test_the_sheet_says_how_long_a_row_is():
    runs = " ".join(walk(air.Explain(air.AirPanel()), SHOWN["running"]))
    stands = " ".join(walk(air.Explain(air.AirPanel()), SHOWN["ordinary-day"]))
    for said, here, away in ((runs, air.RUNNING, air.STANDING),
                             (stands, air.STANDING, air.RUNNING)):
        said = said.replace(" ", "")
        assert here.replace(" ", "") in said and away.replace(" ", "") not in said
        assert (air.BEFORE.replace(" ", "") in said) == (here is air.RUNNING)


@pytest.mark.parametrize("why", air_words.PACE)
@pytest.mark.parametrize("pace", ["close", "slow"])
def test_why_it_is_not_as_quick_as_it_could_be_is_said_in_short_and_in_full(pace, why):
    note = air_words.PACE[why]
    m = model(MODEL, {**running(WIFI), "pace_note": note}, USUAL, flow=CALM, pace=pace)
    said = first_screen(sheet(), m)
    assert ("Looking closer" if why == "oven" else "Slower for a while") in said
    assert air.BRIGHT not in said
    whole = " ".join(walk(air.Explain(air.AirPanel()), m)).replace(" ", "")
    assert note.replace(" ", "") in whole


def test_the_picture_keeps_its_place_when_the_pace_changes():
    boxes = {pace: Layout(sheet().blocks(model(MODEL, running(WIFI, BEACONS), USUAL, flow=CALM,
                                               pace=pace), CLOCK)).spots[1][1]
             for pace in ("fast", "close", "slow")}
    assert len(set(boxes.values())) == 1


@pytest.mark.parametrize("name", [n for n in SHOWN if n.startswith("running")])
def test_the_names_are_on_the_first_screen_while_it_runs(name):
    v = SHOWN[name].radio.part("air")
    said = first_screen(sheet(), SHOWN[name])
    assert v["say"] or v["labels"] == [] or all(x["short"] in said for x in v["labels"][:3])


# --------------------------------------------------------------------------- #
# the card below it
# --------------------------------------------------------------------------- #
def below(v, names_in=0, heard=USUAL):
    said = first_screen(sheet(), model(MODEL, v, heard, names_in))
    return said[said.index("strong signals only") + 1:]


def test_names_stand_with_how_sure_and_bluetooth_is_one_line():
    assert below(running(WIFI, BEACONS)) == ["sure", "Wi-Fi, ch 6", "likely", "Bluetooth",
                                             "Bright = more often"]
    for first, second in ((LIKELY, MAYBE), (MAYBE, LIKELY)):
        v = running(replace(BEACONS, sure=first), replace(MUSIC, sure=second))
        assert below(v) == ["likely", "Bluetooth", "Bright = more often"]


def test_at_most_three_names_and_the_rest_is_counted():
    three = below(running(WIFI, BEACONS, MUSIC, OVEN))
    assert three == ["sure", "Wi-Fi, ch 6", "likely", "Bluetooth", "maybe", "Microwave"]
    assert below(running(WIFI, WIFI_11, BEACONS, MUSIC, OVEN)) == [
        "sure", "Wi-Fi, ch 6", "likely", "Wi-Fi, ch 11", "and 2 more"]


@pytest.mark.parametrize("found", ALL_KINDS, ids=lambda x: f"{x.kind}-{x.sure}")
def test_every_name_fits_beside_its_word(found):
    v = running(found)
    said = below(v)
    assert v["labels"][0]["short"] in said and not [t for t in said if "…" in t]


def test_before_there_are_names_it_says_when():
    early = running(reason="few")
    assert below(early, 9)[0] == "Names in 9 s" and below(early)[0] == "Names will follow"
    assert below(early, "soon")[0] == "Names will follow"


@pytest.mark.parametrize("reason, colour", [("", INK), ("full", CYAN), ("own", CYAN),
                                            ("disagree", WARN), ("deaf", WARN), ("one", WARN)])
def test_instead_of_names_it_says_why_in_the_colour_of_the_level(reason, colour, monkeypatch):
    v, drawn = running(reason=reason), []
    monkeypatch.setattr(air, "voice", lambda lines, remarks, colour=INK:
                        drawn.append((lines[0][0], remarks, colour)))
    air.said(v, {})
    assert drawn == [(v["say"]["line"] or "No names now", [v["say"]["remark"]], colour)]
    assert reason in ("", "one") or drawn[0][0] != "Nothing strong"


def test_a_setting_without_ovens_is_told_behind_the_names():
    v = {**running(WIFI), "note": air_words.NO_OVEN}
    texts = [b.name for b in air.Explain(air.AirPanel()).blocks(model(MODEL, v, USUAL), CLOCK)]
    assert "note" in texts


def test_one_silent_radio_is_said_beside_the_names():
    said = walk(sheet(), model(MODEL, running(WIFI, reason="one"), USUAL))
    assert "One radio is silent" in said and "Wi-Fi, ch 6" in said


def test_the_sheet_shows_what_the_engine_really_says(tmp_path):
    """From the sweeps of a simulated board to the words on the screen."""
    lab = Lab(tmp_path, AirPart)
    play(lab, download=11)

    def look(seconds):
        """What the panel has read after so many seconds with the sheet open."""
        quick = {"air": pulses[-1]} if (pulses := lab.watch("air", seconds)) else {}
        now = json.loads(json.dumps([{"air": lab.view("air")}, quick]))
        return " ".join(first_screen(sheet(), replace(MODEL, radio=RadioNow(True, "", {}, *now))))
    assert "Show the picture" in look(6)
    assert lab.ask("air", "start").ok
    assert "Names in " in look(5)
    assert "Wi-Fi, ch 6 " in (said := look(20)) and "Wi-Fi, ch 11" in said
    lab.scan = {"run_id": "run-2"}
    assert "Paused" in (said := look(4)) and "A scan is running." in said
    lab.scan = None
    assert "Names in " in look(6)
    assert lab.ask("air", "stop").ok
    assert "Stopped" in (said := look(2)) and "Start again it was stopped" in said


def test_while_the_board_looks_ten_times_a_second_the_picture_runs(tmp_path):
    """From the single sweeps of a simulated board to the rows of pixels."""
    lab = Lab(tmp_path, AirPart)
    play(lab, download=11)
    assert lab.ask("air", "start").ok
    pulse = json.loads(json.dumps(lab.watch("air", 8)[-1]))
    now = RadioNow(True, "", {}, {"air": lab.view("air")}, {"air": pulse})
    seen = air._rows(now)
    assert now.runs and seen.high == 1 and len(seen.rows) == air.FALL
    assert sum(map(bool, seen.rows)) >= 36 and set("".join(seen.rows)) <= set("0AK-")
    picture = air._fall(seen, False)
    busy = [sum(picture.crop((air._at(mhz), 0, air._at(mhz) + 1, air.FALL)).convert("L").tobytes())
            for mhz in (62, 70 + 9)]
    assert busy[0] > 2 * busy[1]                                # channel 11, and beside it
    assert sum(air._heights(seen.minute)[53:71]) > 0
    said = first_screen(sheet(), replace(MODEL, radio=now))
    assert "Listening" not in said and "strong signals only" in said


# --------------------------------------------------------------------------- #
# damaged data
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("pulse", [
    {}, {"rows": None}, {"rows": 5}, {"rows": "0" * 84}, {"rows": [None, 5, "", "0" * 83, ["0"]]},
    {"rows": [EVIL.ljust(84), "é" * 84, "z" * 84, "0" * 84]}, {"rows": ["K" * 84] * 9999},
    {"rows": USUAL, "names_in": "9"}, {"rows": USUAL, "names_in": True}, {"names_in": 10**30},
    {"pace": "fast", "flow": {"rows": [EVIL.ljust(84)[:84], "é" * 84, "z" * 84, "K" * 84, 7] * 40}},
    {"pace": "fast", "flow": {"rows": ["😀" * 84] * 40}, "rows": 5}, {"pace": ["fast"]}])
def test_damaged_rows_cost_nothing_but_themselves(pulse):
    m = replace(MODEL, radio=RadioNow(True, "", {}, {"air": running()}, {"air": pulse}))
    part = air.AirPanel()
    assert [b.name for b in part.blocks(m.radio.part("air"), m, CLOCK)] == [
        "picture", "voice", "show", "record"]
    check(RadioSheet(part).draw(m, CLOCK, 0.0))


@pytest.mark.parametrize("more", [
    {"labels": None}, {"labels": ["x", 5, None]}, {"labels": [{}]}, {"labels": {"a": 1}},
    {"labels": [{"short": EVIL, "sure": EVIL, "about": EVIL}] * 3}, {"say": "x"}, {"say": {}},
    {"say": {"line": EVIL, "remark": EVIL, "about": EVIL}}, {"own_channel": EVIL},
    {"ended": EVIL, "state": "off", "why": EVIL}, {"ended": None, "state": "off", "why": None},
    {"state": "error", "why": EVIL, "level": "bad"}, {"level": None}])
def test_a_damaged_view_breaks_nothing(more):
    m = model(MODEL, {**running(WIFI), **more}, USUAL)
    part = air.AirPanel()
    part.blocks(m.radio.part("air"), m, CLOCK)                  # raises nothing by itself
    for it in (RadioSheet(part), air.Explain(part)):
        check(it.draw(m, CLOCK, 0.0))
        assert "This cannot be shown right now." not in texts(it.draw(m, CLOCK, 0.0).canvases[1])


# --------------------------------------------------------------------------- #
# the keys
# --------------------------------------------------------------------------- #
class Desk:
    """The whole panel with a simulated engine that answers when the test says so."""

    def __init__(self, tmp_path, monkeypatch, state="not-started", readonly=False):
        (tmp_path / "data" / "state").mkdir(parents=True)
        self.asked, self.answer = [], Answer(True, "")
        monkeypatch.setattr(client, "ask", self._ask)
        self.rig = Rig(Config(root=tmp_path), SHOWN[state], readonly=readonly).begin()
        self.app, self.part = self.rig.app, air.AirPanel()
        self.app.show_page("radio")
        self.rig.wait(.2)

    def _ask(self, config, key, verb, args=None, by="", timeout=8.0):
        self.asked.append((key, verb, args, by))
        return self.answer

    def open(self):
        self.part.open(self.app)
        self.app._dirty = True                                  # as after the press of a key
        self.rig.wait(.2)
        return self

    def now(self, state):
        self.rig.facts_are(radio=SHOWN[state].radio)

    @property
    def screen(self):
        it = self.app.overlay
        frame = it.draw(self.app.model(), Clock(NOW, self.rig.t), 0.0)
        return " ".join(texts(frame.canvases[1]))


@pytest.fixture
def desk(tmp_path, monkeypatch):
    return lambda *a, **k: Desk(tmp_path, monkeypatch, *a, **k)


def test_opening_it_is_the_wish_to_see_it(desk):
    d = desk().open()
    assert "Listening" in d.screen and d.asked == []            # at once, before any answer
    d.rig.finish_jobs()
    assert d.asked == [("air", "start", {}, "panel")]
    d.now("starting")
    assert "Names in 14 s" in d.screen
    d.now("ordinary-day")
    d.rig.wait(60)
    assert "Wi-Fi, ch 6" in d.screen and len(d.asked) == 1 and not d.rig.jobs


def test_a_read_only_panel_starts_nothing_and_says_where_one_can(desk):
    d = desk(readonly=True).open()
    d.rig.tap("ok", "right", "down", "ok")
    assert not d.rig.jobs and d.asked == [] and "read-only" in d.screen
    d.now("ordinary-day")
    assert "Bluetooth" in d.screen                              # somebody else has started it


def test_after_harm_it_waits_until_a_person_starts_it_again(desk):
    d = desk("lost-frames").open()
    assert not d.rig.jobs and "Stopped, because" in d.screen
    d.rig.tap("ok")
    assert "Listening" in d.screen and "Stopped" not in d.screen
    d.rig.finish_jobs()
    assert d.asked == [("air", "start", {}, "panel")]


def test_it_starts_although_the_panel_is_busy_with_something_else(desk):
    d = desk()
    d.app.job = Job("update", d.rig.t)
    d.open().rig.finish_jobs()
    assert len(d.asked) == 1 and d.app.job.what == "update"


def test_when_nothing_comes_there_is_a_button_instead_of_an_endless_wait(desk):
    d = desk().open()
    d.rig.finish_jobs()
    d.rig.wait(2.5)
    before = len(d.rig.panel.pictures)
    assert "Listening" in d.screen
    d.rig.wait(3)                                               # no news from the engine
    assert "Show the" in d.screen and len(d.rig.panel.pictures) > before
    count = len(d.rig.panel.pictures)
    d.rig.wait(5)
    assert len(d.rig.panel.pictures) <= count + 1               # and nothing moves any more


@pytest.mark.parametrize("answer, words", [(Answer(False, "No answer in time. Try again."),
                                            "No answer in time."), (Answer(False), "did not work"),
                                           (None, "did not work")])
def test_a_refusal_is_told_after_a_press_and_not_after_opening(desk, answer, words):
    d = desk()
    d.answer = answer
    d.open().rig.finish_jobs()
    assert isinstance(d.app.overlay, RadioSheet) and "Show the" in d.screen
    d.rig.wait(.2)
    d.rig.tap("ok")
    assert "Listening" in d.screen
    d.rig.finish_jobs()
    assert d.rig.overlay == "Message" and words in d.screen
    d.rig.wait(.2)
    d.rig.tap("ok")
    assert isinstance(d.app.overlay, RadioSheet) and "Show the" in d.screen


@pytest.mark.parametrize("key", ["ok", "right"])
def test_ok_on_the_picture_explains_and_left_goes_back(desk, key):
    d = desk("microwave").open()
    d.rig.finish_jobs()
    d.rig.tap(key)
    assert isinstance(d.app.overlay, air.Explain) and "with this box" in d.screen
    assert d.rig.facts.looked_at[-1] == ("radio-air", False)    # it goes on being looked at
    d.now("scan")
    assert "A scan is running." in d.screen
    d.now("microwave")
    d.rig.tap("left")
    assert isinstance(d.app.overlay, RadioSheet) and "Microwave" in d.screen
    d.rig.tap("left")
    assert d.app.overlay is None and d.app.page.name == "radio"


def test_every_key_does_something_or_the_line_below_does_not_offer_it(desk):
    d = desk("scan").open()
    d.rig.finish_jobs()
    it, m = d.app.overlay, d.app.model()
    hint = texts(it.draw(m, CLOCK, 0.0).canvases[0])
    assert "OK" not in hint and "back" in hint
    d.now("microwave")
    assert "explain" in texts(it.draw(d.app.model(), CLOCK, 0.0).canvases[0])
    before = d.rig.panel.pictures[-1].tobytes()
    d.rig.tap("down")
    assert "Bright = more often" in d.screen and d.rig.panel.pictures[-1].tobytes() != before
    d.rig.tap("up", "up")                      # the rows below can be highlighted as well
    assert it.view.focus == "picture" and d.rig.panel.pictures[-1].tobytes() == before


@pytest.mark.parametrize("deeper", [False, True])
def test_the_screen_stays_on_while_it_runs(desk, deeper):
    d = desk("ordinary-day").open()
    d.rig.finish_jobs()
    if deeper:
        d.rig.tap("ok")
    d.rig.wait(250)
    assert not d.app.asleep
    d.now("an-hour-is-over")
    d.rig.wait(250)
    assert d.app.asleep


def test_only_the_dots_of_listening_move():
    part = air.AirPanel()
    for name, m in SHOWN.items():
        assert part.moving(m.radio.part("air"), m) == (4.0 if name == "starting" else 0.0), name


def test_the_row_leads_there_and_the_page_wifi_is_still_the_page_wifi(desk):
    assert isinstance(radio_parts.RADIO["air"], air.AirPanel)
    part = air.AirPanel()
    assert text_width(part.title, "strong", 11) <= 86 and text_width(part.title, "title", 13) <= 111
    assert text_width(air.Explain.title, "title", 13) <= 111
    for m in SHOWN.values():
        v = m.radio.part("air")
        assert len(v["headline"]) <= air_words.HEADLINE_MAX and part.row(v, m).height <= 42
    d = desk()
    d.app.show_page("air")
    assert d.app.page.title == "Wi-Fi"


def test_drawing_reads_nothing_and_is_as_quick_as_a_page(monkeypatch):
    """blocks() only puts together what is there: no file, no question to the engine."""
    def refuse(*_a, **_k):
        raise AssertionError("the sheet must not read or ask while it is drawn")
    for name in ("live", "ask", "watch", "pulses"):
        monkeypatch.setattr(client, name, refuse)
    monkeypatch.setattr("builtins.open", refuse)
    for heard in (LOUD, SILENCE, rows((1, None), (20, lambda mhz: .5))):
        part, m = air.AirPanel(), model(MODEL, running(WIFI, OVEN), heard)
        assert len(part.blocks(m.radio.part("air"), m, CLOCK)) == 4


# --------------------------------------------------------------------------- #
# a part of the band, and recordings
# --------------------------------------------------------------------------- #
def _with(choice, state="running-download"):
    it = sheet()
    it.part.choice = choice
    return " ".join(walk(it, SHOWN[state])), it


def _down_to(d, name):
    for _ in range(8):
        if d.app.overlay.view.focus == name:
            return
        d.rig.tap("down")
    pytest.fail(f"DOWN never comes to {name}")


def test_ok_on_show_goes_through_the_channels_and_begins_with_the_whole_band(desk):
    d = desk("running-download").open()
    d.rig.finish_jobs()
    _down_to(d, "show")
    values = []
    for _ in range(6):
        values.append(d.part.choice)
        assert {"all": "Whole band", "own": "Yours, 6", "wifi-1": "Channel 1", "wifi-11":
                "Channel 11", "ble": "Bluetooth"}[d.part.choice] in d.screen
        d.rig.tap("ok")
        it = d.app.overlay                     # picture and row are both on the screen now
        assert (it.view.focus, it.view.offset) == ("show", 0)
        said = " ".join(first_screen(it, d.app.model()))
        assert "strong signals only" in said and "Show" in said
    assert values == ["all", "own", "wifi-1", "wifi-11", "ble", "all"]
    d.part.choice = "wifi-11"
    d.rig.tap("left")
    d.open()
    assert d.part.choice == "all"              # remembered until the sheet is closed


def test_without_a_known_channel_there_is_no_row_for_it():
    assert air._shows(None) == ["all", "wifi-1", "wifi-6", "wifi-11", "ble"]
    assert air._shows(3) == list(air.SHOWS) and air._shows(6).count("own") == 1
    v, heard, *_ = STATES["ordinary-day"]
    it = sheet()
    it.part.choice = "own"                     # the router is gone meanwhile
    assert "Whole band" in " ".join(walk(it, model(MODEL, {**v, "own_channel": None}, heard)))


def test_a_channel_fills_the_picture_and_says_how_busy_it_is():
    said, _ = _with("wifi-11")
    assert "2454" in said and "2470" in said and "ch 11" in said and "Channel 11" in said
    now = int(said.split("now ")[1].split(" of 100")[0])
    assert 60 <= now <= 80                     # the download is .7
    said, _ = _with("own")
    assert "Yours, 6" in said and "ch 6" in said and int(
        said.split("now ")[1].split(" of")[0]) <= 8
    said, _ = _with("ble")
    assert all(mhz in said for mhz in ("2402", "2426", "2480")) and "Bluetooth" in said


@pytest.mark.parametrize("choice", air.SHOWS)
@pytest.mark.parametrize("name", STATES)
def test_every_part_of_the_band_can_be_drawn_in_every_state(name, choice):
    it = sheet()
    it.part.choice = choice
    assert not [t for t in walk(it, SHOWN[name]) if "…" in t]


def test_the_larger_picture_shows_the_same_looks():
    rows = ["0" * 46 + "K" + "0" * 37] * 40
    box = air.picture(air.Rows(rows, 1, 10), 11, choice="wifi-8")
    canvas = Canvas(WIDTH, box.height)
    box.paint(canvas, (3, 0, WIDTH - 3, box.height), Look())
    lit = [x for x in range(4, 124) if canvas.img.getpixel((x, 40)) == air.shade(1.0)]
    assert 6 <= len(lit) <= 8 and lit == list(range(lit[0], lit[-1] + 1))      # 120 / 17 pixels
    assert lit[0] == 4 + round(7 * 120 / 17)               # 2446 is the 8th from 2439 on


def test_the_sheet_says_that_a_part_is_only_the_same_picture_larger():
    part = air.AirPanel()
    assert air.LARGER not in " ".join(walk(air.Explain(part), SHOWN["running"]))
    part.choice = "ble"
    assert "always listens to the whole band" in " ".join(walk(air.Explain(part),
                                                               SHOWN["running"]))


def test_record_a_minute_and_end_it(desk):
    d = desk("running").open()
    d.rig.finish_jobs()
    _down_to(d, "record")
    d.rig.tap("ok")
    d.rig.finish_jobs()
    assert d.asked[-1] == ("air", "record", {"minutes": 1, "adapter": False, "channel": None,
                                             "name": ""}, "panel")
    d.now("recording")
    assert "0:42 left" in " ".join(walk(d.app.overlay, d.app.model()))
    d.rig.tap("ok")
    d.rig.finish_jobs()
    assert d.asked[-1][:2] == ("air", "record_stop")
    d.now("studying")
    assert "Kitchen: the box is studying it." in " ".join(walk(d.app.overlay, d.app.model()))
    d.now("recorded")
    assert "Maybe a microwave oven ran" in " ".join(walk(d.app.overlay, d.app.model()))


def test_a_refused_recording_says_why(desk):
    d = desk("running").open()
    d.rig.finish_jobs()
    d.answer = Answer(False, air_words.SHELF_FULL)
    _down_to(d, "record")
    d.rig.tap("ok")
    d.rig.finish_jobs()
    assert "limit" in d.screen


def test_a_read_only_panel_shows_recordings_and_begins_none():
    m = replace(SHOWN["recorded"], readonly=True)
    said = " ".join(walk(sheet(), m))
    assert "Record a minute" not in said and "Maybe a microwave" in said
    said = " ".join(walk(sheet(), replace(SHOWN["recording"], readonly=True)))
    assert "0:42 left" in said and "OK: end" not in said


def test_the_words_of_a_recording_may_be_anything():
    v, heard, *_ = STATES["recorded"]
    for damage in ({"line": EVIL, "name": EVIL}, {"line": None, "at": "x"}, {"at": 1e300 * 10},
                   {"state": 7}, {"at": -5e18}):
        it = {**v, "recordings": [{**v["recordings"][0], **damage}]}
        assert walk(sheet(), model(MODEL, it, heard))
    for odd in ({"recordings": 7, "recording": "x"}, {"recording": {"seconds": "x", "until": []}}):
        assert walk(sheet(), model(MODEL, {**v, **odd}, heard))


def test_the_sheet_shows_a_real_recording(tmp_path, monkeypatch):
    from core.radio import air_study
    monkeypatch.setattr(air_study, "run", lambda c, i, s: air_study.write(c, i) or True)
    lab = Lab(tmp_path, AirPart)
    play(lab, download=11)
    lab.run(6)
    assert lab.ask("air", "record", minutes=1).ok
    lab.watch("air", 20)

    def said():
        m = model(MODEL, lab.view("air"), lab.engine.pulses["air"]["rows"])
        return " ".join(walk(sheet(), m))
    assert "0:40 left" in said() or "0:41 left" in said()
    lab.watch("air", 45)
    assert "Wi-Fi channel 11 was busy in" in said()
