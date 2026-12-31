# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: many lines, one device: one row with a key that stays, one line that stands for it, one witness."""
from core.device_bonds import Bonds
from core.radio import motion_math as maths
from core.radio.motion_lines import ROUTER, Line
from core.radio.motion_one import Row, rows, stands, witnesses
from tests.radio.simsignals import line as said

CABLE, LOW, HIGH, LAMP = "00:00:5e:00:53:01", "02:00:00:77:10:20", "02:00:00:77:10:21", "02:00:00:00:00:34"
BOUND = Bonds().bind([CABLE, LOW, HIGH])


def lines(*those):
    return [Line(key, ident, 0.0, kind=kind) for key, ident, kind in those]


HERE = lines((ROUTER, LOW, "router"), ("d3", LAMP, "fixed"), ("d4", HIGH, "fixed"), ("n1", "n1", "light"))


def test_a_bound_device_is_one_row_and_everybody_else_as_before():
    assert rows(HERE, BOUND) == [Row(ROUTER, (ROUTER, "d4"), CABLE), Row("d3", ("d3",), LAMP), Row("n1", ("n1",), "n1")]
    assert [r.lines for r in rows(HERE, Bonds())] == [(ROUTER,), ("d3",), ("d4",), ("n1",)]


def test_the_key_of_the_row_stays_when_the_box_goes_to_another_radio_or_a_line_comes_back():
    first = rows(lines(("d10", HIGH, "fixed"), ("d2", LOW, "fixed")), BOUND)
    assert first[0].key == "d2"
    now = rows(lines((ROUTER, HIGH, "router"), ("d2", LOW, "fixed")), BOUND, first)
    assert now[0].key == "d2" and now[0].lines == ("d2", ROUTER)
    assert rows(lines((ROUTER, HIGH, "router")), BOUND, now)[0].key == ROUTER


def test_the_surest_line_stands_for_the_device_and_in_calm_its_own():
    row = Row(ROUTER, (ROUTER, "d4"), CABLE)
    calm, moves = said(), said(60, .99)
    assert stands(row, {ROUTER: calm, "d4": calm}) == ROUTER
    assert stands(row, {ROUTER: calm, "d4": moves}) == "d4"
    assert stands(row, {"d4": calm}) == "d4" and stands(row, {}) == ROUTER
    assert stands(row, {ROUTER: moves, "d4": moves}, "d4") == "d4", "it does not jump to and fro"


def test_three_restless_lines_of_one_box_are_one_witness():
    three = [Row(ROUTER, (ROUTER, "d1", "d2"), CABLE), *(Row(f"d{i}", (f"d{i}",), str(i)) for i in range(3, 8))]
    now = {ROUTER: 1.4, "d1": 1.6, "d2": 1.5, **{f"d{i}": .2 for i in range(3, 8)}}
    loose, bound = ([[v] for v in x.values()] for x in (now, witnesses(three, now)))
    assert maths.together(loose) > 1 > maths.together(bound)
    assert witnesses(three, {"d1": None}) == {} and witnesses(three, {"d1": .5}) == {ROUTER: .5}
