# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The jamming alarm on the front panel: every state can be read to its end, a press shows at
once, and calm never looks like a promise."""
from __future__ import annotations

import re
from functools import lru_cache

import pytest

from core.config import Config
from core.radio import client, jam_words as W
from core.radio.part_jam import JamPart
from core.radio.parts import Answer
from display.gfx import OK, WARN, Canvas
from display.model import Job
from display.page_radio import RadioPage
from display.pages import Clock, Layout, Look
from display.preview_radio_jam import VIEWS, model
from display.radio_jam import JamPanel, Numbers
from display.radio_parts import RADIO, RadioSheet
from tests.display.fakes import NOW, Rig
from tests.radio.helpers import Lab

CLOCK = Clock(NOW, 5.0)
ORDINARY = [name for name in VIEWS if name not in ("reading", "too-long")]


@lru_cache(maxsize=None)
def shown(part, name):
    """The sheet of this view from top to bottom and back: ``(texts, frame)`` for every place it
    stops at. On the way nothing may leave its box, stand over something else or be cut in
    half."""
    sheet, m, out = RadioSheet(part()), model(VIEWS[name]), []
    for way in (1, -1):
        for _ in range(60):
            frame = sheet.draw(m, CLOCK, 0.0)
            assert [p for c in frame.canvases for p in c.problems()] == []
            layout, start = Layout(sheet.blocks(m, CLOCK)), sheet.view.offset
            lines = [(what[6:-1], top, bottom) for what, (_, top, _, bottom), _ in
                     frame.canvases[1].ink if what.startswith("text")]
            end = layout.end(start)
            assert not [text for text, top, bottom in lines
                        if top < start < bottom or top < end < bottom]
            out.append((" ".join(text for text, *_ in lines), frame))
            if not layout.can(sheet.view, way):
                break
            layout.move(sheet.view, way)
        else:
            pytest.fail("the end of the sheet is never reached")
    return out


def squeezed(text):
    """Without spaces: a line may end at any of them."""
    return re.sub(r"\s", "", text)


def said(part, name):
    return squeezed("".join(text for text, _ in shown(part, name)))


def names(v, **more):
    return [b.name for b in JamPanel().blocks(v, model(v, **more), CLOCK)]


# --------------------------------------------------------------------------- #
# what it shows
# --------------------------------------------------------------------------- #
def test_there_is_a_picture_of_every_state():
    assert set(W.STATES) <= set(VIEWS)


@pytest.mark.parametrize("name", VIEWS)
def test_every_state_is_drawn_inside_its_boxes_from_top_to_bottom(name):
    shown(JamPanel, name)
    shown(Numbers, name)


@pytest.mark.parametrize("name", ORDINARY)
def test_nothing_of_the_view_is_cut_or_left_out(name):
    v = VIEWS[name]
    wanted = [v["headline"], v["why"], *v.get("todo", ())[:2], v.get("not_measured", ""),
              v.get("looked", "")]
    for s in v.get("signs", ()):
        wanted += [s["name"], s["word"] or s["value"]]
    if v.get("last_alarm"):
        wanted.append(v["last_alarm"]["text"])
    text = said(JamPanel, name)
    assert [t for t in wanted if squeezed(t) not in text] == []
    figures = said(Numbers, name)
    assert [t for s in v.get("signs", ()) for t in (s["value"], s["usual"], s["about"])
            if squeezed(t) not in figures] == []


def test_from_top_to_bottom():
    assert names(VIEWS["nothing"]) == ["head", "look", "signs", "numbers", "not measured",
                                       "limits"]
    assert names(VIEWS["all-signs"]) == ["head", "look", "signs", "numbers", "last", "limits"]
    assert names(VIEWS["strong"]) == ["head", "look", "todo", "signs", "numbers", "not measured",
                                      "limits"]
    assert names({**VIEWS["nothing"], "signs": []}) == ["head", "look", "not measured"]
    assert names(VIEWS["strong_gone"]) == ["head", "look", "looked", "todo", "signs", "numbers",
                                           "limits"]
    assert "looked" not in names({**VIEWS["strong_gone"], "checking": True})
    assert names(VIEWS["scan"]) == ["head", "last"]
    assert names(VIEWS["scan_alarm"]) == ["head", "todo"]
    assert names(VIEWS["used"]) == ["head", "signs", "numbers", "not measured", "last"]
    assert names(VIEWS["off"]) == names(VIEWS["error"]) == ["head"]


def test_the_first_moment_has_only_what_the_list_had():
    """When the sheet opens, the model has no more than the page "Radio" needed."""
    for v in VIEWS.values():
        short = {k: v[k] for k in ("state", "why", "headline", "level") if k in v}
        if short:
            assert names(short) == ["head"]


def test_only_a_good_state_is_green_and_only_a_bad_one_red_or_amber():
    def colours(name):
        return {c for _, frame in shown(JamPanel, name)
                for _, c in frame.img.getcolors(1 << 15)}
    assert OK in colours("all-signs")
    for name in set(ORDINARY) - {"all-signs"}:
        assert OK not in colours(name), name
    for name in ("nothing", "energy-alone", "only_box", "learning", "scan", "off"):
        assert WARN not in colours(name), name


def test_while_it_learns_the_figures_stand_there_instead_of_a_verdict():
    text = said(JamPanel, "learning")
    assert "62/s" in text and "usual" not in text.replace(squeezed(W.LEARN), "")
    ink = shown(JamPanel, "learning")[0][1].canvases[1].ink
    empty, full = [box for what, box, _ in ink if what == "shape" and box[3] - box[1] == 3]
    assert (full[2] - full[0]) / (empty[2] - empty[0]) == pytest.approx(4 / 6, abs=.01)


FORBIDDEN = re.compile(r"\b(safe|clear|attack\w*|jammed|jammer|neighbours?|beacons?|frames?|dBm)\b"
                       r"|\d\d:\d\d:\d\d|\d\.\d", re.I)


@pytest.mark.parametrize("name", ORDINARY)
def test_no_word_accuses_or_soothes(name):
    for part in (JamPanel, Numbers):
        for text, _ in shown(part, name):
            assert not FORBIDDEN.search(text.replace("2.4 GHz", "").replace("5 GHz", ""))


def test_nothing_noticed_never_stands_alone():
    """Channel, how long and the last look are on the screen before any key is pressed."""
    for name in ("nothing", "all-signs", "energy-alone", "only_box"):
        first, _ = shown(JamPanel, name)[0]
        assert "Channel 6" in first and "5 h" in first and "14:04" in first


def test_5_ghz_has_its_card_and_only_where_somebody_listens():
    assert "5GHz" not in said(JamPanel, "nothing").replace("5GHz.", "")
    for name in (n for n in VIEWS if n.startswith("far-") and n != "far-last"):
        assert squeezed(f"On 5 GHz: {VIEWS[name]['far']['headline']}") in said(JamPanel, name), name
    assert squeezed("not its cause") in said(JamPanel, "far-nothing")
    v = VIEWS["far-unclear"]
    headed = names({**v, "far": {**v["far"], "headed": True}})
    assert "far" not in headed and "far todo" in headed        # the first card says it already
    assert squeezed("Nothing was heard on 5 GHz") in said(JamPanel, "far-last")


def test_its_row_on_the_page_radio():
    assert isinstance(RADIO["jam"], JamPanel)
    for name in VIEWS:
        m = model(VIEWS[name])
        block = next(b for b in RadioPage().blocks(m, CLOCK) if b.name == "jam")
        c = Canvas(128, 80)
        block.paint(c, (3, 3, 125, 3 + block.height), Look(True))
        assert not c.problems()
        texts = [what[6:-1] for what, *_ in c.ink if what.startswith("text")]
        assert texts[0] == "Jamming"
        if name in ORDINARY:
            assert squeezed("".join(texts[1:])) == squeezed(VIEWS[name]["headline"])


def test_what_the_engine_really_shows_fits_the_sheet(tmp_path):
    """The views above are invented. This one is from the feature itself."""
    lab = Lab(tmp_path, JamPart, addition=True).run(180, 1)
    v = lab.view("jam")
    assert names(v) == ["head", "look", "signs", "numbers", "limits"]
    assert len(Numbers().blocks(v, model(v), CLOCK)) == len(v["signs"]) + 1
    assert JamPanel().moving(v, model(v)) == 0 and lab.ask("jam", "check").ok
    assert JamPanel().moving(lab.engine.parts["jam"].view(lab.time), model(v)) == 4
    lab.scan = {"id": "run-2"}
    assert "look" not in names(lab.run(2).view("jam"))


# --------------------------------------------------------------------------- #
# the keys
# --------------------------------------------------------------------------- #
@pytest.fixture
def desk(tmp_path, monkeypatch):
    """The panel with the sheet open, and an engine that answers what ``desk.answer`` says."""
    (tmp_path / "data" / "state").mkdir(parents=True)
    rig = Rig(Config(root=tmp_path), model(VIEWS["nothing"])).begin()
    rig.asked, rig.answer = [], Answer(True, W.ANSWERS["ok"])

    def ask(_config, key, verb, args=None, by="", **_more):
        rig.asked.append((key, verb, args, by))
        return rig.answer
    monkeypatch.setattr(client, "ask", ask)
    rig.view = lambda name, **more: rig.facts_are(radio=model({**VIEWS[name], **more}).radio)
    JamPanel().open(rig.app)
    rig.wait(.1)
    return rig


def on_screen(rig):
    frame = rig.app.frame(rig.app.model(), rig.t)
    return " ".join(what[6:-1] for c in frame.canvases for what, *_ in c.ink
                    if what.startswith("text"))


def test_ok_looks_at_once_and_says_so_until_the_result_is_there(desk):
    assert "Look now" in on_screen(desk) and desk.app.overlay.moving == 0
    drawn = len(desk.panel.pictures)
    desk.tap("ok")
    assert len(desk.panel.pictures) > drawn             # the engine has not answered yet
    assert "Looking" in on_screen(desk) and desk.app.overlay.moving == 4
    desk.finish_jobs()
    assert desk.asked == [("jam", "check", {}, "panel")]
    desk.wait(.5)                                       # it said yes, its view comes later
    assert "Looking" in on_screen(desk)
    desk.view("nothing", checking=True)
    desk.wait(5)
    desk.tap("ok", "right")                             # nothing more to ask meanwhile
    assert "Looking" in on_screen(desk) and "OK" not in on_screen(desk) and not desk.jobs
    desk.view("strong")
    desk.wait(.3)
    assert "Look now" in on_screen(desk) and desk.app.overlay.moving == 0
    assert desk.app.overlay.view.focus == "look" and len(desk.asked) == 1


def test_a_look_that_was_over_before_anybody_saw_it(desk):
    desk.tap("ok")
    desk.finish_jobs()
    desk.wait(3)
    assert "Look now" in on_screen(desk) and desk.app.overlay.moving == 0


def test_a_scan_that_begins_meanwhile_ends_the_movement(desk):
    desk.tap("ok")
    desk.finish_jobs()
    desk.view("scan")
    desk.wait(3)
    assert "Look" not in on_screen(desk) and desk.app.overlay.moving == 0


@pytest.mark.parametrize("why", ["scan", "used", "no_sweeps", "off"])
def test_a_refusal_says_why(desk, why):
    desk.answer = Answer(False, W.ANSWERS[why])
    desk.tap("ok")
    desk.finish_jobs()
    desk.wait(.1)
    assert squeezed(W.ANSWERS[why]) in squeezed(on_screen(desk))
    desk.tap("ok")
    assert "Look now" in on_screen(desk) and desk.app.overlay.moving == 0


def test_a_busy_panel_says_so(desk):
    desk.app.job = Job("update", desk.t)
    desk.tap("ok")
    assert desk.overlay == "Message" and not desk.jobs


def test_a_read_only_panel_shows_everything_but_the_row(desk):
    assert "look" not in names(VIEWS["strong"], readonly=True)
    assert names(VIEWS["strong"], readonly=True) == [
        n for n in names(VIEWS["strong"]) if n != "look"]
    desk.app.readonly = True
    desk.tap("ok")                                      # the numbers, the only row there is
    assert not desk.jobs and desk.app.overlay.title == "The numbers"


def test_the_numbers_are_one_ok_further_and_keep_up(desk):
    desk.tap("down")
    desk.tap("ok")
    assert desk.app.overlay.title == "The numbers" and "62/s" in on_screen(desk)
    assert desk.facts.looked_at[-1] == ("radio-jam", False)     # so the engine is still asked
    desk.view("strong")
    assert "3/s" in on_screen(desk)
    desk.view("scan")                                   # nothing is measured any more
    assert "Paused" in on_screen(desk)
    desk.tap("left")
    assert desk.app.overlay.title == "Jamming alarm"
