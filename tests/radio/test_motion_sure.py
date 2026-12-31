# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How sure the radar is, in percent, and the table "How exact is it?": what is not proven has no
number, nothing flickers, and the numbers stand in one place."""
import json
import re
from pathlib import Path

import pytest

import core.radio
from core.radio import motion_sure as sure
from core.radio.motion_sure import CURVE, KNOWN, Sure, of_walks, step_of, with_own
from core.radio.part_motion import MotionPart
from tests.radio.helpers import Lab, sim
from tests.radio.simsignals import answer, line

PAPER = (Path(core.radio.__file__).parents[2] / "deploy" / "MOVEMENT-RADAR.md").read_text("utf-8")
GOOD = [(6.0, 1.0, .95)] * 9               # nine lines, six waves a second, noise known
STRONG, WEAK = CURVE[-1][0] + 5, CURVE[0][0]


def told(s, now, evidence=0.0, seconds=1, lines=GOOD, breaths=0, least=None, trials={}):
    out = []
    for _ in range(seconds):
        for _ in range(2):
            s.hear(evidence, evidence >= WEAK)
        s.second(now, lines, breaths, (now == "moving") if least is None else least, trials)
        out.append(s.said["word"])
    return out


# --- the curve ----------------------------------------------------------------------------------
def test_more_evidence_is_never_less_sure_and_nothing_is_certain():
    at, percent = zip(*CURVE)
    assert list(at) == sorted(set(at)) and list(percent) == sorted(set(percent))
    assert 50 <= percent[0] and percent[-1] <= 99 and len(CURVE) <= 6
    assert at[0] == 7, "from here on the chain says movement (movers.ON)"
    from core.radio.signals import movers
    assert movers.ON == 10 ** -at[0]
    assert step_of(at[0] - .1) == -1 and step_of(99) == len(CURVE) - 1


def test_the_percentage_goes_one_step_a_second_and_holds_as_long_as_the_word():
    s = Sure()
    assert told(s, "moving", WEAK) == [CURVE[0][1]], "the first word has its number at once"
    up = told(s, "moving", STRONG, len(CURVE) + 1)
    assert up == [p for _, p in CURVE[1:]] + [CURVE[-1][1]] * 2
    assert told(s, "moving", 0.0, sure.HOLD_S - 1) == [CURVE[-1][1]] * (sure.HOLD_S - 1)


def test_nothing_is_said_where_nothing_can_be_said():
    s = Sure()
    for now in ("", "begins", "unsure", "paused"):
        told(s, now, STRONG)
        assert s.said == dict.fromkeys(sure.THINGS) and s.say == ""
    told(s, "still", lines=[])
    assert s.said["word"] is None and s.say == sure.NO_LINE
    told(s, "moving", 0.0, sure.HOLD_S + 1)                 # only the board's simple score
    assert s.said["word"] is None and s.say == sure.NO_PERCENT
    told(s, "moving", STRONG, 2, breaths=1, least=2)
    assert s.said["word"]
    never = ("many", "where", "still", "speed", "machine")
    assert [s.said[k] for k in never] == [None] * 5, "only tried with invented people"
    told(s, "still", breaths=1, least=1)
    assert s.said["still"] == s.said["many"] == sure.BREATH and "keeps still: about 70 %" in s.say


def test_where_only_an_extra_ear_sees_it_a_sentence_stands_instead_of_the_number():
    s, words = Sure(), "The ear in the kitchen shows it."
    s.second("moving", GOOD, 0, 1, {}, instead=words)
    assert s.said["word"] is None and s.say == words
    told(s, "moving", STRONG, 2)
    s.hear(STRONG, True)
    s.second("moving", GOOD, 0, 1, {}, instead=words)
    assert s.said["word"] and words not in s.say, "the board shows it by itself"
    s = Sure()
    s.second("still", [], 0, 0, {}, instead=words)
    assert s.said["word"] is None and s.say == words


def test_one_who_moves_is_as_sure_as_the_word_and_two_have_no_number():
    s = Sure()
    told(s, "moving", STRONG, 2)
    assert s.said["many"] == s.said["word"]
    told(s, "moving", STRONG, 1, least=2)
    assert s.said["many"] is None


def test_the_chain_hands_out_its_evidence_as_the_zeros_of_the_chance():
    from core.radio.signals.mind import Mind, Movement
    for chance, zeros in ((1.0, 0), (1e-12, 12), (0.0, 99)):
        said = Mind().put(1.0, {}, Movement(least=1, chance=chance), [])
        assert said["movers"]["evidence"] == zeros


# --- quiet --------------------------------------------------------------------------------------
def test_quiet_says_how_often_a_walk_would_show_and_not_how_quiet_it_is():
    s = Sure()
    told(s, "still")
    n = s.said["word"]
    assert n % 10 == 0 and 50 <= n <= 90
    assert s.say == \
        f"A walk near these 9 lines would show in about {n // 10} of 10 cases, estimated."
    told(s, "still", lines=GOOD[:1], seconds=2)
    assert s.say.startswith("A walk near this one line would show")


def test_it_depends_on_how_well_the_lines_see_and_not_on_how_many_there_are():
    clear, weak = (6.0, 1.0, .95), (6.0, 1.0, .6)
    assert of_walks([clear]) == (95, 1) and of_walks([clear] * 20) == (95, 20)
    assert of_walks([weak]) == (60, 1) and of_walks([clear, weak]) == (77.5, 2)
    few_waves, learns, blind = (.5, 1.0, .95), (30.0, .5, .95), (30.0, 1.0, .3)
    assert of_walks([few_waves, learns, blind]) == (None, 0)
    s = Sure()
    told(s, "still", lines=[weak] * 9)
    assert s.said["word"] == 60
    told(s, "still", lines=[learns] * 9)
    assert s.said["word"] is None and s.say == sure.NO_LINE


def test_the_number_of_quiet_does_not_flicker_when_a_line_comes_and_goes():
    s, seen = Sure(), set()
    for i in range(60):
        seen.update(told(s, "still", lines=GOOD[:6] + [(6.0, 1.0, .6)] * (3 + i % 2)))
    assert len(seen) == 1


# --- his own test -------------------------------------------------------------------------------
def test_his_own_test_stands_beside_it_and_counts_more():
    s = Sure()
    bad = {"alone": (4, 10), "walk": (5, 10)}
    told(s, "moving", STRONG, 3, trials=bad)
    assert s.say.endswith("In your own test here: right in 9 of 20.")
    assert abs(s.said["word"] - 45) < abs(s.said["word"] - CURVE[-1][1])
    assert with_own(97, {"alone": (0, 10), "walk": (0, 10)}, "moving") == 50, "never below"
    assert with_own(97, {"alone": (10, 10), "walk": (10, 10)}, "moving") == 99, "never certain"
    assert with_own(97, {"two": (0, 10)}, "moving") == 97, "that step tells nothing about it"
    told(s, "still", trials={"walk": (5, 10)}, seconds=2)
    assert s.said["word"] == 60 and "In your own test here 5 of 10 showed." in s.say


# --- the real part ------------------------------------------------------------------------------
@pytest.fixture
def lab(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True)
    lab.board._listen = lambda passed: None
    lab.run(8)
    assert lab.ask("motion", "on").ok
    lab.signals.says = says()
    return lab.run(40)


def says(evidence=0.0, rate=6.0):
    calm = {k: line(rate=rate) for k in ("router", "d1", "d2")}
    if evidence:
        calm["d1"] = line(80, .99, rate=rate)
    out = answer(calm)

    def said(lab):
        return {**out, "movers": {**out["movers"], "evidence": evidence}}
    return said


def test_the_word_never_stands_beside_the_number_of_another_word(lab):
    seen = set()
    for evidence in (0.0, STRONG, 0.0):
        lab.signals.says = says(evidence)
        for p in lab.watch("motion", 14):
            seen.add((p["now"], p["sure"]["word"], p["sure_say"][:6]))
            json.dumps(p, allow_nan=False)
    curve = {p for _, p in CURVE}
    assert {n for n, *_ in seen} == {"still", "moving"}
    for now, percent, say in seen:
        assert percent in curve and say == "About " if now == "moving" else \
            percent % 10 == 0 and say == "A walk", (now, percent, say)
    v = lab.view("motion")
    assert v["sure"]["word"] and "walk near these 3 lines" in v["sure_say"]


def test_a_scan_or_a_radar_without_the_chain_has_no_percentage(lab, tmp_path):
    lab.signals.says = None
    lab.run(8)
    p = lab.watch("motion", 1)[-1]
    assert p["sure"] == dict.fromkeys(sure.THINGS) and p["sure_say"] == "" and p["evidence"] is None
    lab.ask("motion", "off")
    v = lab.view("motion")
    assert v["sure"] is None and v["sure_say"] == ""


# --- the table ----------------------------------------------------------------------------------
def test_every_line_of_the_table_says_how_it_was_tried_and_what_makes_it_wrong():
    assert len(KNOWN) >= 8 and {x.proof for x in KNOWN} == {"board", "others", "simulated"}
    for x in KNOWN:
        assert x.says and not x.says.endswith(".")
        for words in (x.right, x.tried, x.wrong):
            assert words and words.endswith(".") and "!" not in words and "%" not in words, words
            assert not re.search(r"\b(safe|accurate|reliable|guarantee\w*|always)\b", words)
        assert re.search(r"\.(md|log), \d+ \w+ 2026$", x.source), x.source


def test_the_paper_has_the_same_table():
    rows = [" | ".join((x.says, sure.PROOF[x.proof] + ": " + x.right, x.tried, x.wrong))
            for x in KNOWN]
    for row in rows:
        assert f"| {row} |" in PAPER, row
    for _, percent in CURVE:
        assert f"{percent} of 100" in PAPER
    assert sure.MEASURED_ON in PAPER and "2.4 GHz" in sure.MEASURED_ON


def test_nobody_who_has_only_been_invented_gets_a_percentage():
    for x in KNOWN:
        if x.proof == "simulated":
            assert not set(re.findall(r"\w+", x.says.lower())) & {"movement", "breaths"}, x.says
