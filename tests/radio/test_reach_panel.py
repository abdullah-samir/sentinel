# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The reach test on the front panel: a whole walk with the five buttons, on the real engine
with a simulated radio, and what the sheet does when something is missing, slow or odd."""
from __future__ import annotations

from dataclasses import replace

import pytest

from core.radio import KEYS, client
from core.radio import reach_words as words
from core.radio.part_reach import ReachPart
from core.radio.parts import Answer, complete
from core.radio.words import signal_word
from display import preview_radio_reach as pr
from display.gfx import WIDTH, Canvas
from display.model import Job, RadioNow
from display.overlays import Message
from display.pages import Clock, Look, View, compose, discover
from display.preview import CLOCK, MODEL, NOW
from display.radio_parts import RadioSheet
from display.radio_reach import SPOT, About, NewTest, ReachPanel, ReachSheet, _list
from tests.display.conftest import _no_hardware_no_programs, config, rig  # noqa: F401
from tests.display.fakes import Rig
from tests.radio.reach_walk import WalkLab, walks_end  # noqa: F401

BLOCKED = words.WHY["scan"][1]


def radio(v: dict, left=None) -> RadioNow:
    others = {key: complete({"state": "ok"}, 1.0) for key in KEYS}
    return RadioNow(True, "", {"open": True, "talking": True, "channel": 6, "addition": False},
                    {**others, "reach": v}, {} if left is None else {"reach": {"left": left}})


def reduced(v: dict) -> RadioNow:
    """As it is read while something else than the sheet is on the screen."""
    return radio({key: v[key] for key in ("state", "why", "headline", "level")})


def texts(frame) -> str:
    """What is written in a picture, the parts divided by " | "."""
    assert [p for c in frame.canvases for p in c.problems()] == []
    return " | ".join(what[6:-1] for c in frame.canvases for what, _, _ in c.ink
                      if what.startswith("text"))


class Hand(Rig):
    """Somebody with the box in the hand, on the sheet of the reach test. The answers come
    from ``self.answer(verb, args)``, once ``finish_jobs`` is called."""

    def __init__(self, config, monkeypatch, v, answer=None, **more):
        super().__init__(config, replace(MODEL, radio=radio(v)), **more)
        self.asked, self.answer = [], answer or (lambda verb, args: Answer(True))
        monkeypatch.setattr(client, "ask", self._ask)
        self.begin()
        self.go("radio")
        ReachPanel().open(self.app)
        self.wait(.1)

    def _ask(self, _config, key, verb, args=None, by="", timeout=8.0):
        assert (key, by) == ("reach", "panel")
        self.asked.append((verb, args or {}))
        return self.answer(verb, args or {})

    def shows(self, v, left=None):
        self.facts_are(radio=radio(v, left))
        self.wait(.1)

    def finish_jobs(self):
        super().finish_jobs()
        self.wait(.1)                       # until its answer can be seen

    @property
    def names(self):
        return [b.name for b in self.app._layout().blocks]

    @property
    def focus(self):
        self.app._layout()
        return self.app._shown().focus

    def texts(self):
        """Everything that stands on the screen now."""
        return texts(self.app.frame(self.app.model(), self.t))

    def on(self, name):
        """DOWN until that row is highlighted."""
        for _ in range(60):
            if self.focus == name:
                return self
            self.tap("down")
        raise AssertionError(f"{name} cannot be reached: {self.names}")


# --------------------------------------------------------------------------- #
# pictures
# --------------------------------------------------------------------------- #
def scenes():
    out, pages = [], discover()

    def show(name, page, m=MODEL, *, offset=0, held=0.0, t=CLOCK.t):
        one = next(p for p in pages if p.name == page)
        out.append((name, lambda: compose(one, m, Clock(NOW, t), View("", offset), held=held)))

    def over(name, overlay, m=MODEL, held=0.0):
        out.append((name, lambda: overlay().draw(m, CLOCK, held)))
    pr.add(show, over)
    return out


@pytest.mark.parametrize("name, draw", [pytest.param(*s, id=s[0]) for s in scenes()])
def test_every_picture_stays_inside_its_boxes(name, draw):
    frame = draw()
    assert [p for c in frame.canvases for p in c.problems()] == []
    assert not any("cannot be shown" in what for c in frame.canvases for what, _, _ in c.ink)


def test_the_card_and_its_three_rows_fill_exactly_one_screen(config, monkeypatch):
    hand = Hand(config, monkeypatch, pr.walking(pr.INSIDE[:3]))
    layout = hand.app._layout()
    assert layout.usable(0) == ["measure", "name", "finish"]
    assert layout.spots[3][1] + layout.spots[3][0].height == layout.window


# --------------------------------------------------------------------------- #
# a whole walk, on the real engine
# --------------------------------------------------------------------------- #
class Walk(Hand):
    def __init__(self, tmp_path, monkeypatch, **more):
        self.lab = WalkLab(tmp_path, ReachPart, **more)
        self.lab.run(3)
        super().__init__(self.lab.config, monkeypatch, self.lab.view("reach"),
                         lambda verb, args: self.lab.ask("reach", verb, **args))

    def pass_(self, seconds, every=1.0):
        """Time passes for the box and for the panel, which looks ``every`` so many seconds."""
        for _ in range(round(seconds / every)):
            self.lab.watch("reach", every)
            self.see()

    def see(self):
        self.shows(self.lab.view("reach"),
                   self.lab.engine.pulses.get("reach", {}).get("left"))

    def ok(self):
        self.tap("ok")
        self.finish_jobs()
        self.see()


def test_a_walk_needs_only_one_key_and_ends_with_its_result(config, monkeypatch, tmp_path):
    hand = Walk(tmp_path, monkeypatch)
    assert "where is it weak?" in hand.texts() and hand.focus == "inside"
    hand.ok()
    assert "Ready" in hand.texts() and hand.focus == "measure"
    said = []
    for shift in (0, -8, -14, -28):
        hand.lab.walk((3, shift))
        hand.see()
        hand.ok()
        assert "Turn slowly" in hand.texts() and hand.focus == "measure"
        hand.pass_(8)
        assert hand.focus == "measure"
        said.append(hand.lab.view("reach")["running"]["spots"][-1]["word"])
        assert said[-1] in hand.texts()
    assert said[0] in ("Strong", "Fair") and said[-1] == "Weak"
    hand.on("finish").ok()
    result = hand.lab.view("reach")
    assert result["running"] is None and hand.focus == "new"
    assert result["headline"].removesuffix(" spots") in hand.texts()


def test_the_seconds_are_those_of_the_engine(config, monkeypatch, tmp_path):
    hand = Walk(tmp_path, monkeypatch)
    hand.ok()
    hand.pass_(3)
    hand.ok()
    seen = []
    for _ in range(26):
        hand.pass_(.25, .25)
        seen += [n for n in range(7) if f"| {n} s |" in hand.texts()]
    assert seen == sorted(seen, reverse=True) and {5, 4, 3, 2, 1} <= set(seen) and 0 not in seen


def test_a_scan_in_the_middle_keeps_the_walk_and_says_why(config, monkeypatch, tmp_path):
    hand = Walk(tmp_path, monkeypatch)
    hand.ok()
    hand.pass_(3)
    hand.ok()
    hand.pass_(2)
    hand.lab.scan = {"workflow": "full_audit"}
    hand.pass_(1)
    assert "Not measured" in hand.texts() and "waits for the scan" in hand.texts()
    asked = len(hand.asked)
    hand.tap("ok")
    assert hand.overlay == "Message" and hand.app.overlay.texts == [BLOCKED]
    assert len(hand.asked) == asked
    hand.tap("ok")
    hand.lab.scan = None
    hand.pass_(3)
    assert hand.focus == "measure" and "turn once, slowly" in hand.texts()
    assert "why" not in hand.names                      # "a scan is running" would be wrong now
    hand.ok()
    hand.pass_(8)
    assert [s["state"] for s in hand.lab.view("reach")["running"]["spots"]] == ["failed", "heard"]


def test_a_walk_where_nothing_was_heard_says_so_and_begins_anew(config, monkeypatch, tmp_path):
    hand = Walk(tmp_path, monkeypatch)
    hand.ok()
    hand.lab.air.box_shift = -60
    hand.pass_(1)
    hand.ok()
    hand.pass_(20)
    hand.on("finish").ok()
    assert hand.app.overlay.texts == [words.NOTHING]
    hand.tap("ok")
    assert hand.focus == "inside"


# --------------------------------------------------------------------------- #
# the keys
# --------------------------------------------------------------------------- #
def test_the_press_itself_changes_the_card(config, monkeypatch):
    hand = Hand(config, monkeypatch, pr.walking(pr.INSIDE[:2]),
                lambda verb, args: Answer(True, "", {"n": 3}))
    hand.tap("ok")                                      # nobody has answered yet
    assert hand.asked == [] and "Spot 3 | Turn slowly | 6 s" in hand.texts()
    hand.finish_jobs()                                  # answered, but not to be seen yet
    assert hand.asked == [("spot", {})] and "Spot 3 | Turn slowly | 6 s" in hand.texts()
    hand.shows(pr.walking(pr.INSIDE[:2], listens=""), 5)
    assert "5 s" in hand.texts() and hand.focus == "measure"


def test_the_seconds_do_not_wait_when_the_view_is_quicker_than_the_answer(config, monkeypatch):
    hand = Hand(config, monkeypatch, pr.walking(pr.INSIDE[:2]))
    hand.tap("ok")
    hand.shows(pr.walking(pr.INSIDE[:2], listens=""), 6)
    hand.finish_jobs()
    hand.shows(pr.walking(pr.INSIDE[:2], listens=""), 5)
    assert "| 5 s" in hand.texts()


def test_an_answer_that_changes_nothing_is_not_waited_for_for_ever(config, monkeypatch):
    hand = Hand(config, monkeypatch, pr.walking(pr.INSIDE[:2]))
    hand.tap("ok")
    hand.finish_jobs()
    hand.wait(3)
    assert "Turn slowly" not in hand.texts() and "Kitchen" in hand.texts()


def test_ok_while_it_listens_does_nothing(config, monkeypatch):
    hand = Hand(config, monkeypatch, pr.walking(pr.INSIDE[:2], listens=""))
    hand.shows(pr.walking(pr.INSIDE[:2], listens=""), 4)
    for _ in range(4):
        hand.tap("ok")
        assert hand.focus == "measure" and hand.overlay == "ReachSheet"
    hand.finish_jobs()
    assert hand.asked == []
    hand.shows(pr.walking(pr.INSIDE[:3]), 0)
    assert hand.focus == "measure" and "Strong" in hand.texts()


def test_who_waits_on_finish_for_the_last_word_can_press_it_then(config, monkeypatch):
    hand = Hand(config, monkeypatch, pr.walking(pr.INSIDE[:2], listens=""))
    hand.on("finish")
    hand.shows(pr.walking(pr.INSIDE[:3]), 0)
    assert hand.focus == "finish"
    hand.tap("ok")
    assert "Ending" in hand.texts() and hand.focus == "finish"
    hand.finish_jobs()
    hand.shows(pr.ended(pr.INSIDE[:3], NOW.timestamp()))
    assert hand.asked == [("finish", {})] and hand.focus == "new"


def test_a_double_press_on_remove_costs_one_spot_only(config, monkeypatch):
    hand = Hand(config, monkeypatch, pr.walking(pr.INSIDE[:3]))
    hand.on("remove")
    assert "Remove spot 3" in hand.texts()
    hand.twice("ok")
    hand.finish_jobs()
    assert hand.asked == [("undo", {})]
    hand.shows(pr.walking(pr.INSIDE[:2]))
    assert hand.focus == "measure" and hand.app._shown().offset == 0


@pytest.mark.parametrize("listens", [None, ""])
def test_a_name_is_chosen_and_the_highlight_goes_back(config, monkeypatch, listens):
    spots = pr.INSIDE[:3] if listens is None else pr.INSIDE[:2]
    v = pr.walking([{**s, "label": ""} for s in spots], listens=listens)
    hand = Hand(config, monkeypatch, v)
    hand.on("name").tap("ok")
    assert hand.overlay == "Names" and "Name spot 3" in hand.texts()
    assert hand.app.sheet.shows == "radio-reach"        # the countdown goes on below it
    hand.tap("down", "ok")
    hand.finish_jobs()
    assert hand.asked == [("rename", {"id": 7, "n": 3, "label": words.ROOMS[1]})]
    assert hand.overlay == "ReachSheet" and hand.focus == "measure"


def test_left_leaves_the_sheet_and_not_the_walk(config, monkeypatch):
    hand = Hand(config, monkeypatch, pr.walking(pr.INSIDE[:2]))
    hand.tap("left")
    hand.finish_jobs()
    assert hand.overlay == "" and hand.asked == [] and hand.app.page.name == "radio"


def test_without_a_spot_it_can_be_cancelled(config, monkeypatch):
    hand = Hand(config, monkeypatch, pr.walking())
    assert "finish" not in hand.names and "name" not in hand.names
    hand.on("cancel").tap("ok")
    assert hand.focus == "cancel"
    hand.finish_jobs()
    hand.shows(pr.view())
    assert hand.asked == [("cancel", {})] and hand.focus == "inside"


@pytest.mark.parametrize("way", ["inside", "outside"])
def test_a_new_test_after_a_result(config, monkeypatch, way):
    hand = Hand(config, monkeypatch, pr.ended(pr.INSIDE, NOW.timestamp()))
    assert hand.focus == "new"
    hand.tap("ok")
    assert isinstance(hand.app.overlay, NewTest) and hand.asked == []
    hand.on(way).tap("ok")
    assert "One moment" in hand.texts()
    hand.finish_jobs()
    assert hand.asked == [("begin", {"outside": way == "outside"})]
    assert hand.overlay == "ReachSheet" and "Weak at" not in hand.texts()
    hand.shows(pr.walking(outside=way == "outside"))
    assert hand.focus == "measure" and "Ready" in hand.texts()


def test_a_refused_start_is_explained_before_and_after_the_press(config, monkeypatch):
    v = pr.view(start={"ok": False, "why": pr.SCAN})
    hand = Hand(config, monkeypatch, v)
    assert "A scan is running." in hand.texts()
    hand.tap("ok")
    assert hand.app.overlay.texts == [pr.SCAN]
    hand.tap("ok")
    assert hand.asked == [] and hand.overlay == "ReachSheet"
    hand = Hand(config, monkeypatch, pr.view(), lambda verb, args: Answer(False, "Not today."))
    hand.tap("ok")
    hand.finish_jobs()
    assert hand.app.overlay.texts == ["Not today."]


def test_a_busy_panel_says_so_and_the_press_is_not_lost_in_silence(config, monkeypatch):
    hand = Hand(config, monkeypatch, pr.walking(pr.INSIDE[:2]))
    hand.app.job = Job("update", hand.t)
    hand.tap("ok")
    assert isinstance(hand.app.overlay, Message) and "One moment" in hand.app.overlay.texts[0]
    assert hand.asked == []


def test_after_a_message_the_sheet_is_as_it_was(config, monkeypatch):
    """While a message is open the panel reads only the headlines of the features."""
    v = pr.walking(pr.INSIDE[:3])
    hand = Hand(config, monkeypatch, v, lambda verb, args: Answer(False, "Still listening."))
    hand.on("finish").tap("ok")
    hand.finish_jobs()
    assert hand.overlay == "Message"
    hand.facts_are(radio=reduced(v))
    hand.tap("ok")
    assert hand.focus == "finish" and "3 spots" in hand.texts()
    hand.app.close()
    ReachPanel().open(hand.app)                          # opened anew: nothing old is shown
    hand.wait(.1)
    assert "Reading" in hand.texts() and hand.focus == ""


def test_what_ends_elsewhere_leaves_the_highlight_on_the_first_row(config, monkeypatch):
    hand = Hand(config, monkeypatch, pr.walking(pr.INSIDE[:3])).on("about-walk")
    hand.shows(pr.ended(pr.INSIDE[:3], NOW.timestamp()))
    assert hand.focus == "new"
    hand.shows({"state": "unavailable", "why": client.NOT_RUNNING, "headline": "Not running",
                "level": "none"})
    assert hand.focus == "about-trouble" and "The dashboard is not" in hand.texts()
    hand.shows(pr.walking(pr.INSIDE[:3]))
    assert hand.focus == "measure"


# --------------------------------------------------------------------------- #
# the light, and a panel that changes nothing
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("above", [None, "name", "about-walk"])
def test_the_screen_stays_on_during_a_walk(config, monkeypatch, above):
    hand = Hand(config, monkeypatch, pr.walking(pr.INSIDE[:2]))
    hand.app.prefs = replace(hand.app.prefs, sleep_s=60)
    if above:
        hand.on(above).tap("ok")
        assert hand.overlay in ("Names", "About")
    hand.wait(600)
    assert not hand.app.asleep
    while above and hand.overlay != "ReachSheet":
        hand.tap("left")
    hand.shows(pr.ended(pr.INSIDE[:2], NOW.timestamp()))
    hand.wait(120)
    assert hand.app.asleep


def test_it_moves_only_while_something_happens():
    part, still = ReachPanel(), replace(MODEL, radio=radio(pr.walking(pr.INSIDE[:2])))
    assert part.moving({}, still) == part.moving(still.radio.part("reach"), still) == 0
    assert part.moving(pr.walking(listens=""), still) == 4
    assert part.moving(pr.view(), replace(still, job=Job("radio begin", 1.0))) == 4
    assert part.moving(pr.view(), replace(still, job=Job("scan", 1.0))) == 0


@pytest.mark.parametrize("v, seen", [
    (pr.view(), "read-only"), (pr.ended(pr.INSIDE, NOW.timestamp()), "Weak at 2 of 6"),
    (pr.walking(pr.INSIDE[:4]), "Weak")])
def test_a_read_only_panel_shows_everything_and_starts_nothing(config, monkeypatch, v, seen):
    hand = Hand(config, monkeypatch, v, readonly=True)
    assert seen in hand.texts() and "read-only" in hand.names
    assert not {"inside", "outside", "new", "measure", "name", "finish", "remove"} & \
        set(hand.names)


# --------------------------------------------------------------------------- #
# words and odd data
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("outside", [False, True])
def test_the_word_is_that_of_the_page_network(outside):
    sheet = ReachSheet(ReachPanel())
    for dbm in range(-94, -19):
        v = pr.walking([pr.spot(1, "", dbm)], outside=outside)
        said = texts(sheet.draw(replace(MODEL, radio=radio(v)), CLOCK, 0.0))
        assert signal_word(dbm).capitalize() in said and "Nothing heard" not in said
    if outside:                                         # nothing is good or bad out there
        assert "can be heard here" in said


def test_the_scale_on_the_sheet_is_the_scale_of_the_words():
    m, c = replace(MODEL, radio=radio(pr.view())), Canvas(WIDTH, 100)
    scale = next(b for b in About().blocks(m, CLOCK) if b.name == "scale")
    scale.paint(c, (3, 0, WIDTH - 3, scale.height), Look())
    written = [what[6:-1] for what, _, _ in c.ink if what.startswith("text")]
    assert written[:2] == ["In dBm", "from"] and written[-2:] == ["Weak", "below"]
    steps = dict(zip(written[2:-2:2], map(int, written[3:-2:2])))
    assert list(steps) == ["Very strong", "Strong", "Fair"]
    for word, dbm in steps.items():
        assert signal_word(dbm) == word.lower() != signal_word(dbm - 1)


def test_a_reason_that_is_over_is_not_repeated(config, monkeypatch):
    for why, stays in (("scan", False), ("busy", False), ("offline", False), ("router", True),
                       ("unheard", True), ("gone", True)):
        hand = Hand(config, monkeypatch, pr.walking([pr.spot(1, why=why)]))
        assert ("why" in hand.names) is stays, why
        assert "Not measured" in hand.texts()


def test_a_lost_connection_is_said_once(config, monkeypatch):
    lost = pr.walking([pr.spot(1, why="offline")], offline=True, link=True)
    assert [n for n in Hand(config, monkeypatch, lost).names if n in ("why", "offline", "note")] \
        == ["offline", "note"]
    fine = pr.walking(pr.INSIDE[:1], offline=True)
    assert "offline" in Hand(config, monkeypatch, fine).names


@pytest.mark.parametrize("run", [
    {"id": 1}, {"spots": None}, {"spots": 5}, {"spots": ["x", None]}, {"spots": [{}]},
    {"spots": [{"state": "listening"}]}, {"spots": [{"n": 3, "state": "heard", "word": None}]},
    {"spots": [{"n": 1, "state": "later version", "bars": 9, "tone": "blue"}], "names": None},
    {"spots": [dict(SPOT, n=1, label="x" * 500, word="y" * 200, about="z" * 90, big="w" * 80,
                    strength="v" * 60)], "takes": None, "blocked": "u " * 300}])
def test_an_engine_of_another_version_does_not_break_the_sheet(run):
    m = replace(MODEL, radio=radio(pr.view(running=run)))
    part = ReachPanel()
    assert part.blocks(m.radio.part("reach"), m, CLOCK)
    frame = RadioSheet(part).draw(m, CLOCK, 0.0)
    assert [p for c in frame.canvases for p in c.problems()] == []


@pytest.mark.parametrize("last", [
    {}, {"at": "yesterday"}, {"at": 1e300, "notes": None}, {"at": None, "spots": [{}]},
    {"headline": None, "advice": None, "spots": [{"state": "failed"}, {"word": "Not sure"}]}])
def test_an_odd_result_is_shown_as_far_as_it_goes(last):
    m = replace(MODEL, radio=radio(pr.view(last={"headline": "Heard at 1 spot", **last})))
    assert ReachPanel().blocks(m.radio.part("reach"), m, CLOCK)
    frame = RadioSheet(ReachPanel()).draw(m, CLOCK, 0.0)
    assert [p for c in frame.canvases for p in c.problems()] == []


def test_weak_for_the_big_antenna_alone_does_not_look_like_weak(config, monkeypatch):
    seen = [Hand(config, monkeypatch, pr.walking(list(pr.WITH_BIG[:n]), outside=True)).texts()
            for n in (2, 3)]
    assert "| big antenna: -70 dBm" in seen[0] and "| only big: -88 dBm" in seen[1]


def test_a_spot_with_nothing_heard_has_a_word_in_the_list():
    block, canvas = _list([words.shown(s, False, True) for s in (
        pr.spot(1, "Hall", -60), pr.spot(2, "Shed"))]), Canvas(WIDTH, 60)
    block.paint(canvas, (0, 0, WIDTH, 60), Look())
    assert [what for what, _, _ in canvas.ink if "nothing" in what]
