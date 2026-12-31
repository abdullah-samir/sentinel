# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""One line on the page for a device that several ears hear, and one clock for all of them."""
from __future__ import annotations

import random

from core.radio import motion_many as many
from tests.radio.simsignals import answer, line


def said(**lines):
    return {k: line(**x) if isinstance(x, dict) else x for k, x in lines.items()}


# --- names --------------------------------------------------------------------------------
def test_a_name_has_the_letter_of_its_ear_and_none_is_cut_short():
    assert many.name("b", "d12") == "bd12" and many.name("i", "router") == "irouter"
    assert many.name("b", "bd12") == "", "that is a name already"
    assert many.name("c", "d999999") == "cd999999" and many.name("c", "d9999999") == ""
    assert many.name("", "d12") == "d12"


# --- which ear stands for a device ----------------------------------------------------------
def test_in_calm_it_is_the_box_as_long_as_it_hears_the_device_well():
    assert many.stands({"": line(), "b": line(good=.99)}) == ""
    assert many.stands({"": line(), "b": line()}, before="b") == ""
    assert many.stands({"": line(rate=.5), "b": line()}) == "b", "the box hears hardly anything"
    assert many.stands({"": line(learned=.4), "b": line()}) == "b", "it does not know its noise yet"
    assert many.stands({"b": line(good=.5), "c": line(good=.9)}) == "c"
    assert many.stands({"b": line(rate=0), "c": line(good=.1)}) == "c", "one that is silent"


def test_who_is_surest_speaks_with_all_that_it_says():
    calm, weak, sure = line(), line(30, .9, speed="slow"), line(70, .999, speed="walk")
    lines = {"": calm, "b": weak, "c": sure}
    assert many.stands(lines) == "c"
    out, who = many.together(answer({"d1": calm, "bd1": weak, "cd1": sure}), {})
    assert out["lines"] == {"d1": sure} and who == {"d1": "c"}


def test_the_page_does_not_jump_between_two_that_are_as_good():
    a, b = line(60, .99), line(65, .99)
    assert many.stands({"": a, "b": b}, before="") == ""
    assert many.stands({"": a, "b": line(80, .99)}, before="") == "b", "that is a lot more"
    assert many.stands({"": a, "b": line(50, .999)}, before="") == "b", "that is surer"
    assert many.stands({"b": line(good=.80), "c": line(good=.85)}, before="b") == "b"
    assert many.stands({"b": line(good=.60), "c": line(good=.85)}, before="b") == "c"
    assert many.stands({"b": line(rate=0), "c": line(good=.2)}, before="b") == "c", "it fell silent"


def test_a_fan_at_one_ear_is_no_movement_and_hides_none():
    fan = line(70, .99, machine=True)
    assert many.stands({"": line(), "b": fan}) == "b", "the page says what it is"
    assert many.stands({"": line(40, .99), "b": fan}) == "", "somebody walks there, too"


# --- the whole answer -----------------------------------------------------------------------
def test_an_answer_with_many_ears_has_one_of_everything_for_each_device():
    raw = answer({"d1": line(), "bd1": line(50, .99), "cd2": line(40, .98)},
                 still=[(15, "bd2"), (12, "d3")], ask=[("d1", 5), ("bd1", 90), ("cd2", 20)])
    raw["movers"]["groups"] = [["bd1", "d1", "cd1"], ["cd2"]]
    raw["prints"] = {"bd1": "ear", "d1": "box", "cd2": "other"}
    raw["inside"] = {"line": "bd1", "raw": 1}
    out, who = many.together(raw, {})
    assert set(out["lines"]) == {"d1", "d2"} and who == {"d1": "b", "d2": "c"}
    assert out["movers"]["groups"] == [["d1"], ["d2"]]
    assert out["ask"] == [{"line": "d1", "rate": 90}, {"line": "d2", "rate": 20}]
    assert out["prints"] == {"d1": "box", "d2": "other"}
    assert [(b["lines"], b["ears"]) for b in out["still"]] == [(["d2"], True), (["d3"], False)]
    assert out["inside"] == {"line": "d1", "ear": "b", "raw": 1}
    assert raw["inside"]["line"] == "bd1" and set(raw["lines"]) == {"d1", "bd1", "cd2"}, \
        "the answer itself stays as it is"


def test_which_ears_show_a_movement():
    raw = answer({"d1": line(20, .9), "bd1": line(50, .99), "cd2": line(40, .99),
                  "dd2": line(90, .99, machine=True), "ed1": line()})
    assert many.shown_at(raw) == ["b", "c", ""]
    assert many.shown_at({}) == [] and many.together({}, {}) == ({"lines": {}}, {})


# --- one time for all ears --------------------------------------------------------------------
def test_the_same_frame_gets_the_same_time_at_every_ear():
    """Each ear's own clock is right to some milliseconds, and the access point's is quicker."""
    clock, rnd, apart, late = many.RouterClock(), random.Random(1), [], []
    for n in range(12000):
        at = 100 + n / 20
        router = int((at * 1.00005 + 5000) * 1e6)
        a, b = (clock.of(at + rnd.uniform(0, .012), router + rnd.randint(-2, 2)) for _ in "ab")
        apart.append(abs(a - b))
        late.append(a - at)
    assert max(apart[400:]) < .00005, "as whose.py needs it"
    assert -.002 < min(late[400:]) and max(late) < .013, "ten minutes later, too"


def test_few_waves_are_enough_to_follow_the_clock_of_the_access_point():
    clock, late = many.RouterClock(), []
    for n in range(1200):
        at = 100 + n
        late.append(clock.of(at, int(at * 1.00005 * 1e6)) - at)
    assert max(map(abs, late)) < .002


def test_other_access_points_have_other_clocks_and_an_ear_without_one_keeps_its_own():
    clock = many.RouterClock()
    for n in range(200):
        at = 10 + n / 10
        assert abs(clock.of(at, int(at * 1e6) + 7_000_000) - at) < .001
        assert abs(clock.of(at + .02, int(at * 1e6) + 900_000_000) - at - .02) < .001
    assert clock.of(50.0, 0) == 50.0


def test_nobody_can_shift_the_waves_of_others_by_what_he_claims():
    clock = many.RouterClock()
    for n in range(50):
        assert abs(clock.of(10 + n / 10, int((10 + n / 10) * 1e6)) - 10 - n / 10) < .001
    for n in range(100):                                   # nonsense, each time another one
        at = 20 + n / 100
        assert abs(clock.of(at, 1 + n * 10 ** 9) - at) <= many.NEAR_S
    assert len(clock._known) <= many.CLOCKS
    assert abs(clock.of(21.5, int(21.5e6)) - 21.5) < .001
