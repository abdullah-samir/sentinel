# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Ear check on the front panel: every state fits on the screen, the action is always on the
first one, and what the five keys do."""
import copy
from dataclasses import replace

import pytest

from core.adapters import NO_EAR
from core.radio import ears_view, hearing
from core.radio.ears_checks import TWO_SENDERS
from core.radio.part_ears import EarsPart
from core.radio.parts import HEADLINE_MAX, Answer
from display import preview_radio_ears as made
from display import radio_ears, radio_parts
from display import widgets as w
from display.gfx import text_width, wrap
from display.model import Job, Model, RadioNow
from display.pages import Clock, Layout, View
from display.preview import CLOCK
from display.radio_ears import EarsPanel
from display.radio_parts import RadioSheet
from tests.display.fakes import Rig
from tests.radio import simboard as sim
from tests.radio.helpers import Lab, home
from tests.radio.test_ears_live import long_tap

RUNS = [name for name, v in made.STATES.items() if v.get("ears")]      # the feature runs


def _model(state="well", **more) -> Model:
    v = state if isinstance(state, dict) else made.STATES[state]
    now = made.radio(state) if isinstance(state, str) else RadioNow(
        True, "", made.BOARD, {"ears": v})
    return Model(radio=now, ready=True, **more)


def _blocks(state="well", panel=None, clock=CLOCK, **more) -> list:
    m = _model(state, **more)
    return (panel or EarsPanel()).blocks(m.radio.part("ears"), m, clock)


def _names(*args, **more) -> list:
    return [b.name for b in _blocks(*args, **more)]


def _words(state, **more) -> str:
    """Everything that is written on the sheet, from its first line to its last, without the
    title and the line about the keys."""
    m, out = _model(state, **more), []
    sheet = RadioSheet(EarsPanel())
    for _ in range(40):
        before = (sheet.view.focus, sheet.view.offset)
        frame = sheet.draw(m, CLOCK, 0.0)
        assert [p for c in frame.canvases for p in c.problems()] == []
        out += [what[6:-1] for what, _, _ in frame.canvases[1].ink
                if what.startswith("text")]
        Layout(sheet.blocks(m, CLOCK)).move(sheet.view, 1)
        if (sheet.view.focus, sheet.view.offset) == before:
            return " ".join(dict.fromkeys(out))
    raise AssertionError("DOWN never comes to an end")


# --- the pictures
@pytest.mark.parametrize("state", made.STATES)
def test_every_state_fits_from_top_to_bottom(state):
    words = _words(state)
    assert "…" not in words                                # nothing was cut short
    for never in ("safe", "OK", "all clear", "%", "beacon", "packet"):
        assert never not in words


@pytest.mark.parametrize("state", RUNS)
def test_what_can_be_pressed_is_on_the_first_screen(state):
    layout, view = Layout(_blocks(state)), View()
    layout.settle(view)
    name = "stop" if made.STATES[state]["compare"]["running"] else "check"
    block, top = next((b, top) for b, top in layout.spots if b.name == name)
    assert view.offset == 0 and top + block.height <= layout.end(0)
    assert view.focus == (name if made.STATES[state]["busy"] is None else "")


@pytest.mark.parametrize("state", made.STATES)
def test_the_row_on_the_page_radio_shows_the_whole_headline(state):
    v = made.STATES[state]
    assert len(v["headline"]) <= HEADLINE_MAX
    assert len(wrap(v["headline"], w.INNER - 9, "text", 10)) <= 2
    assert EarsPanel().row(v, _model(state)).height <= 42


def test_the_names_of_the_blocks_differ_in_every_state():
    for state in made.STATES:
        names = _names(state)
        assert len(names) == len(set(names)), state


# --- the words, against the room they have
DO = ("", "See Jamming alarm.", "Check the antenna's plug.", "Put the box nearer to the router.")


@pytest.mark.parametrize("share, do", [
    *((share, do) for share in (0, .04, .3, .49) for do in DO), (.5, ""), (.79, ""), (1, "")])
def test_number_sentence_and_advice_stand_in_one_card_above_the_action(share, do):
    names = _names(made.view(share, advice=do))
    assert names[:2] == ["main", "check"] and "why" not in names


@pytest.mark.parametrize("words", [one for pair in ears_view._CHECK.values() for one in pair])
def test_the_sentences_about_a_scan_take_three_lines_at_most(words):
    assert len(wrap(words, w.INNER, "text", 10)) <= radio_ears.LINES


@pytest.mark.parametrize("small", [
    *{e["small"] for v in made.STATES.values() for e in v.get("ears", ())},
    "not connected", "scan 28 Dec", "check 28 Dec", "check their wires", "strength not known",
    "best, 128 networks"])
def test_every_small_line_fits(small):
    assert text_width(small, "text", 10) <= w.INNER


@pytest.mark.parametrize("name, values", [
    ("Small radios", ("answer", "silent", "1 silent", "1 deaf", "unclear", "busy", "in use")),
    ("Pi's own Wi-Fi", ("strong", "fair", "weak", "–")), ("USB adapter", ("~100", "100", "–"))])
def test_name_and_value_stand_on_one_line(name, values):
    for value in values:
        assert text_width(name, "text", 10) + 4 + text_width(value, "strong", 11) <= w.INNER


@pytest.mark.parametrize("busy", ["a scan is running", "which Wi-Fi?", "5 GHz only", "starting",
                                  "one moment",
                                  *(Job(what, 0).busy for what in ("provisioning", "mgmt",
                                                                   "restart"))])
def test_the_reason_beside_the_grey_action_fits(busy):
    assert text_width(busy, "text", 10) <= radio_ears.BUTTON


# --- what is said
def test_the_number_and_its_colour_are_those_of_the_ear_not_of_a_silent_small_radio():
    v = made.STATES["one-silent"]
    assert v["level"] == "warn"
    assert radio_ears._level(v, v["ears"][0]) == "good"
    assert radio_ears._level(made.STATES["weaker"], made.STATES["weaker"]["ears"][0]) == "note"


def test_what_is_wrong_with_a_small_radio_is_said_once():
    assert _names("one-silent").count("why") == 1 and "radios" not in _names("one-silent")
    assert "radios" in _names("one-deaf")                  # its headline speaks of the antenna
    assert "radios" in _names("badly-jam") and "radios" not in _names("well")


def test_without_a_number_the_headline_explains_the_sentence():
    assert "Router not heard since 14:02 It is off, on another channel or too far away." \
        in _words("gone")
    assert f"5 GHz only {NO_EAR['5']}" in _words("5-ghz")              # not said twice


def test_the_stick_for_5_ghz_has_its_place():
    assert _names("five")[:2] == ["main", "check"] and "others" in _names("five")
    assert "Stick for 5 GHz 92" in _words("five") and "about-far" in _names("five")
    assert "Hears badly on 5\u00a0GHz" == made.STATES["five-badly"]["headline"]
    assert "nearer to the router" in _words("five-badly")
    assert NO_EAR["5"] in _words("five-no-ear") and "looks for your Wi-Fi" in _words("five-searching")
    top = _blocks("five-only")[0]
    assert top.name == "main" and "of 100 calls" in _words("five-only")
    assert "needs the radio addition" in _words("five-speaks").lower()


def test_a_long_reason_goes_below_the_action():
    assert _names("fault")[:3] == ["case", "check", "why"]
    assert "why" not in _names("silent")


def test_what_is_not_measured_is_a_dash_and_never_a_zero():
    row = radio_ears._counted({"key": "board", "name": "Big antenna", "of100": None})
    assert (row.value, row.level) == ("–", "none")
    for odd in (True, "97", 1.5, -1, 101, float("nan"), [1]):
        assert radio_ears._of_100({"of100": odd}) is None
    assert radio_ears._of_100({"share": 1.96}) is None


@pytest.mark.parametrize("of100, shown", [(81, "~80"), (3, "~10"), (0, "~0"), (97, "~100")])
def test_an_estimate_is_shown_in_tens_and_not_judged(of100, shown):
    row = radio_ears._counted({"name": "USB adapter", "of100": of100, "about": True,
                               "level": "warn"})
    assert (row.value, row.level) == (shown, "none")


def test_the_small_print_tells_only_what_the_number_does_not():
    assert "about-board" in _names("well") and "about-adapter" in _names("well")
    assert "This count is new and not proven yet." in _words("well")
    assert "about-adapter" not in _names("today-badly")


def test_the_ear_that_is_clearly_better_is_named_and_no_other():
    assert "best, 14 networks 9 networks" not in _words("result-alike")
    assert "best, 14 networks" in _words("result")
    assert "best" not in _words("result-alike").replace("best case", "")


def test_an_ear_that_heard_nothing_while_none_did_is_not_called_bad():
    v = made.STATES["result-nobody"]
    top, action, rows = _blocks("result-nobody")[:3]
    assert (top.name, action.name, rows.name) == ("nobody", "check", "result")
    assert "31" not in _words("result-nobody") and v["level"] == "none"


def _clock(seconds: float) -> Clock:
    return Clock(CLOCK.now.fromtimestamp(made.NOW + seconds, CLOCK.now.tzinfo), CLOCK.t)


def test_a_result_makes_room_for_the_present_number_after_ten_minutes():
    assert _names("result")[:2] == ["result", "check"]
    assert _names("result", clock=_clock(600))[:2] == ["main", "check"]
    assert _names("result", clock=_clock(-7200))[0] == "main"       # the clock was set back


def test_why_a_check_has_ended_early_is_said_for_a_minute():
    assert _names("cut-by-hand")[:2] == ["cut", "check"]
    assert _names("cut-by-hand", clock=_clock(60))[:2] == ["main", "check"]


def test_what_a_check_of_one_ear_says_is_shown_once():
    v = made.view(case=ears_view.NEEDS, check={**made.result(None, .97), "words": TWO_SENDERS})
    assert _names(v)[:3] == ["main", "check", "note"]
    v = made.view(case=ears_view.TWO, check={**made.result(None, .97), "words": TWO_SENDERS})
    assert "note" not in _names(v)


def test_a_number_from_a_check_says_when_that_was():
    e = {"by": "check", "at": made.NOW - 80}
    assert radio_ears._when(e, CLOCK.now) == ("14:06", "14:06")
    assert radio_ears._when({**e, "at": made.NOW - 40 * 3600}, CLOCK.now) == ("Thu 22:07", "Thu")
    assert radio_ears._when({**e, "at": 1e300}, CLOCK.now) == ("",)
    assert radio_ears._when({"by": "", "at": made.NOW}, CLOCK.now) == ("now",)


# --- odd data
@pytest.mark.parametrize("state", ["well", "running", "result", "today-well", "fault"])
def test_a_view_with_a_missing_or_odd_field_still_draws(state):
    whole, odd_ones = made.STATES[state], (None, "x", -5, 1e300, [None], {})
    trials = [{k: v for k, v in whole.items() if k != key} for key in whole]
    trials += [{**whole, key: odd} for key in whole for odd in odd_ones]
    for odd in odd_ones:
        for part in ("ears", "compare"):
            for key in whole["ears"][0] if part == "ears" else whole["compare"]:
                v = copy.deepcopy(whole)
                for d in v["ears"] if part == "ears" else [v["compare"], *v["compare"]["rows"]]:
                    d[key] = odd
                trials.append(v)
    for v in trials:
        m = _model(v)
        for block in EarsPanel().blocks(v, m, CLOCK):
            assert block.height > 0
        EarsPanel().moving(v, m), EarsPanel().awake(v)
    for v in trials[::7]:
        assert RadioSheet(EarsPanel()).draw(_model(v), CLOCK, 0.0).img


def test_an_empty_view_draws():
    m = Model(ready=True)
    assert [b.name for b in EarsPanel().blocks({}, m, CLOCK)] == ["case"]
    assert RadioSheet(EarsPanel()).draw(m, CLOCK, 0.0).img


def test_words_of_any_length_stay_in_their_boxes():
    evil = "<img src=x onerror=alert(1)>\u202e\x1b[31m" + "W" * 30
    v = copy.deepcopy(made.STATES["one-deaf"])
    v.update({"headline": evil, "why": evil, "say": evil, "busy": {"short": evil}})
    for e in v["ears"]:
        e.update(small=evil, words=evil, value=evil, name=evil)
    for trial in (v, {**v, "main": None}, {**v, "compare": made.cut(evil)}):
        frame = RadioSheet(EarsPanel()).draw(_model(trial), CLOCK, 0.0)
        assert [p for c in frame.canvases for p in c.problems()
                if "leaves its box" in p] == []


# --- the keys
@pytest.fixture
def rig(tmp_path, monkeypatch):
    """The panel with the sheet open, and an engine that answers as the test wants."""
    from core.config import Config
    (tmp_path / "data" / "state").mkdir(parents=True)
    asked = []
    answer = [Answer(True, "Started. It takes about a minute.")]
    monkeypatch.setattr(radio_parts.client, "ask", lambda config, key, verb, args, by: (
        asked.append((key, verb, args, by)), answer[0])[1])

    def make(state="well", **more):
        rig = Rig(Config(root=tmp_path), replace(_model(state)), **more).begin()
        rig.asked, rig.answer = asked, answer
        rig.app.open(RadioSheet(EarsPanel()))
        rig.wait(.2)
        return rig
    return make


def _shown(rig) -> list:
    return [b.name for b in rig.app.sheet.blocks(rig.app.model(), CLOCK)]


def _says(rig) -> str:
    m = rig.app.model()
    frame = rig.app.overlay.draw(m, Clock(CLOCK.now, rig.t), 0.0)
    return " ".join(what for c in frame.canvases for what, _, _ in c.ink)


@pytest.mark.parametrize("key", ["ok", "right"])
def test_ok_starts_the_check_and_the_press_is_answered_at_once(rig, key):
    rig = rig()
    rig.tap(key)
    assert rig.app.job.what == "radio compare" and "starting" in _says(rig)
    rig.tap("ok", "ok")                                     # nothing more happens meanwhile
    assert len(rig.jobs) == 1
    rig.finish_job()
    assert rig.asked == [("ears", "compare", {}, "panel")]
    assert rig.app.job is None and "starting" in _says(rig)     # the engine shows it in a second
    rig.facts_are(radio=made.radio("running"))
    assert _shown(rig)[0] == "checking" and "starting" not in _says(rig)


def test_when_the_engine_never_shows_it_the_action_comes_back(rig):
    rig = rig()
    rig.tap("ok")
    rig.finish_job()
    rig.wait(radio_ears.SHOWS_S + 1)
    assert "starting" not in _says(rig) and "takes 1 minute" in _says(rig)


def test_a_refusal_is_shown_and_the_action_stays(rig):
    rig = rig()
    rig.answer[0] = Answer(False, "The USB adapter is not free now. Try again in a moment.")
    rig.tap("ok")
    rig.finish_job()
    assert rig.overlay == "Message" and "not free now" in _says(rig)
    rig.wait(.2)
    rig.tap("ok")
    assert rig.overlay == "RadioSheet" and "takes 1 minute" in _says(rig)


def test_stop_has_to_be_held_and_the_screen_says_that_it_stops(rig):
    rig = rig("running")
    rig.tap("ok")
    rig.tap("right")
    rig.down("right")
    rig.wait(2)
    rig.up("right")
    assert not rig.jobs                                     # a short press, or RIGHT, ends nothing
    rig.down("ok")
    rig.wait(1.7)
    assert rig.app.job.what == "radio stop" and "Stopping" in _says(rig)
    rig.up("ok")
    rig.finish_job()
    assert rig.asked == [("ears", "stop", {}, "panel")] and "Stopping" in _says(rig)
    assert "stop" not in _shown(rig)
    rig.facts_are(radio=made.radio("cut-by-hand"))
    assert _shown(rig)[:2] == ["cut", "check"]


@pytest.mark.parametrize("state", ["scan-runs", "cut-by-scan", "which-wifi", "5-ghz"])
def test_what_cannot_be_done_now_says_why_and_does_nothing(rig, state):
    rig = rig(state)
    rig.tap("ok", "right")
    assert not rig.jobs and made.STATES[state]["busy"]["short"] in _says(rig)


def test_beside_another_job_of_the_panel_the_action_waits(rig):
    rig = rig()
    assert rig.app.do("mgmt", lambda: 1, lambda _: None)
    rig.wait(.1)
    assert "Busy: Hotspot" in _says(rig)
    rig.tap("ok")
    assert len(rig.jobs) == 1


@pytest.mark.parametrize("state", ["well", "running", "result", "today"])
def test_a_read_only_panel_offers_nothing_to_press(rig, state):
    rig = rig(state, readonly=True)
    assert not {"check", "stop"} & set(_shown(rig))
    rig.tap("ok", "right")
    assert not rig.jobs and rig.overlay == "RadioSheet"


def test_left_goes_back_and_the_check_goes_on(rig):
    rig = rig("running")
    rig.tap("left")
    assert rig.overlay == "" and not rig.jobs


def test_only_a_running_check_moves_and_keeps_the_screen_on():
    part = EarsPanel()
    for state, v in made.STATES.items():
        running = bool(v.get("compare", {}).get("running"))
        assert part.moving(v, _model(state)) == (4.0 if running else 0.0)
        assert part.awake(v) == running


# --- as the page Radio finds it
def test_the_panel_finds_the_feature_and_its_icon():
    found = {p.key: p for p in radio_parts.discover()}
    assert isinstance(found["ears"], EarsPanel)
    assert (found["ears"].title, found["ears"].order) == ("Ear check", 50)
    assert found["ears"].icon in w.ICONS


# --- with the real engine and a simulated board
def _lab(tmp_path, **more) -> Lab:
    return Lab(tmp_path, EarsPart, **more)


def _sheet(lab, **more) -> tuple:
    """The names of the blocks and the text, drawn from what the engine shows now."""
    m = Model(radio=RadioNow(True, "", lab.engine.board.view(), {"ears": lab.view("ears")},
                             {"ears": lab.engine.parts["ears"].pulse(lab.time) or {}}),
              ready=True, **more)
    clock = Clock(CLOCK.now.fromtimestamp(lab.time, CLOCK.now.tzinfo), 0.5)
    sheet = RadioSheet(EarsPanel())
    frame = sheet.draw(m, clock, 0.0)
    assert [p for c in frame.canvases for p in c.problems()] == []
    names = [b.name for b in sheet.blocks(m, clock)]
    assert len(names) == len(set(names)) and "broken" not in names
    return names, " ".join(what[6:-1] for what, _, _ in frame.canvases[1].ink)


def test_today_without_the_addition_a_check_gives_the_number(tmp_path):
    lab = _lab(tmp_path).run(30)
    names, words = _sheet(lab)
    assert names[:2] == ["case", "check"] and "Not checked yet" in words
    lab.tap, lab.hold = long_tap(lab, .8), {"adapter ears"}
    assert lab.ask("ears", "compare").ok
    names, words = _sheet(lab)
    assert names[0] == "checking" and "stop" in names
    lab.finish("adapter ears")
    lab.run(2)
    names, words = _sheet(lab)
    assert names[:2] == ["main", "check"] and "The USB adapter hears well here." in words
    assert "Check again" in words


def test_with_the_addition_the_number_stands_there_without_a_key(tmp_path):
    lab = _lab(tmp_path, addition=True).run(180)
    names, words = _sheet(lab)
    assert names[:2] == ["main", "check"] and "of 100 calls" in words
    assert "“No alarm” means something here." in words
    lab.tap, lab.hold = long_tap(lab, .5), {"adapter ears"}
    assert lab.ask("ears", "compare").ok
    lab.finish("adapter ears")
    lab.run(2)
    names, words = _sheet(lab)
    assert names[:3] == ["result", "check", "note"] and "best" in words


def test_a_check_beside_a_board_on_the_wrong_channel_shows_its_number(tmp_path):
    lab = _lab(tmp_path, addition=True).run(65)
    lab.home = home(channel=11)
    lab.air.move_channel(11)
    lab.run(60)
    lab.tap, lab.hold = long_tap(lab, .8), {"adapter ears"}
    assert lab.ask("ears", "compare").ok
    lab.finish("adapter ears")
    lab.run(2)
    names, words = _sheet(lab)
    assert names[:3] == ["case", "check", "result"] and "others" not in names
    assert "Wrong channel" in words and "USB adapter" in words
    assert str(lab.view("ears")["ears"][1]["of100"]) in words


def test_stopped_and_without_an_adapter(tmp_path):
    lab = _lab(tmp_path, addition=True).run(120)
    lab.hold = {"adapter ears"}
    lab.ask("ears", "compare")
    lab.ask("ears", "stop")
    names, words = _sheet(lab)
    assert names[:2] == ["cut", "check"] and "Nothing was kept." in words
    lab.finish("adapter ears")
    lab.hold, lab.adapter = set(), ""
    lab.run(5).ask("ears", "compare")
    lab.run(2)
    assert "There is no second USB Wi-Fi adapter." in _sheet(lab)[1]


def test_when_something_is_in_the_way(tmp_path):
    lab = _lab(tmp_path, addition=True).run(120)
    lab.scan = {"run_id": "run-2"}
    names, words = _sheet(lab.run(3))
    assert names[:2] == ["main", "check"] and "a scan is running" in words
    lab.scan = None
    lab.board.silent = True
    assert "The board is silent" in _sheet(lab.run(30))[1]
    lab.plugged = False
    assert "No sensor board" in _sheet(lab.run(5))[1]


def test_the_feature_that_fails_or_does_not_run(tmp_path):
    lab = _lab(tmp_path).run(5)
    lab.engine.parts["ears"].view = lambda now: 1 / 0
    lab.run(5)
    names, words = _sheet(lab)
    assert names == ["case"] and "Something went wrong here." in words


def test_nothing_from_the_air_is_in_what_the_sheet_shows(tmp_path):
    v = _lab(tmp_path, addition=True).run(90).view("ears")
    assert sim.OWN_NAME not in str(v) and sim.ROUTER not in str(v)
