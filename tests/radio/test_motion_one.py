# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: many lines, one device: one row with a key that stays, one line that speaks for it, one witness."""
import pytest

from core.device_bonds import Bonds
from core.radio import motion_math as maths
from core.radio.motion_lines import ROUTER, Line, Lines
from core.radio.motion_map import Directions, Moved, Together, places
from core.radio.motion_one import Row, Rows, Whole, as_one, stands
from core.radio.motion_watch import Choice
from tests.radio.simsignals import line as said

CABLE, LOW, HIGH, LAMP = "00:00:5e:00:53:01", "02:00:00:77:10:20", "02:00:00:77:10:21", "00:00:5e:00:53:34"
BOUND = Bonds().bind([CABLE, LOW, HIGH])


def lines(*those) -> Lines:
    out = Lines()
    out.all = {key: Line(key, ident, float(i), kind=kind) for i, (key, ident, kind) in enumerate(those)}
    return out


def later(run: Lines, *those) -> Lines:
    """The same run a moment later: these lines are there."""
    run.all = lines(*those).all
    return run


HERE = ((ROUTER, LOW, "router"), ("d3", LAMP, "fixed"), ("d4", HIGH, "fixed"), ("n1", "n1", "light"))


def bound(bonds=BOUND, **kept) -> Rows:
    table = dict(kept.get("kept") or {})
    rows = Rows(lambda: bonds, lambda: table)
    rows.table = table
    return rows


# --------------------------------------------------------------------------- rows
def test_a_bound_device_is_one_row_and_everybody_else_as_before():
    assert bound().rows(lines(*HERE)) == (Row(ROUTER, (ROUTER, "d4"), CABLE, ROUTER), Row("d3", ("d3",), LAMP, "d3"),
                                          Row("n1", ("n1",), "n1", "n1"))
    alone = Rows().rows(lines(*HERE))
    assert [(r.key, r.lines, r.lead, r.stands) for r in alone] == [(k, (k,), ident, k) for k, ident, _ in HERE]


def test_the_rows_stand_in_the_order_of_the_lines():
    """The columns of the waves and the entries of the picture have this one order."""
    here = lines(("d9", LAMP, "fixed"), ("d4", HIGH, "fixed"), (ROUTER, LOW, "router"), ("p2", "x", "phone"))
    assert [r.key for r in Rows().rows(here)] == here.order() == [ROUTER, "d9", "d4", "p2"]
    assert [r.key for r in bound().rows(here)] == [ROUTER, "d9", "p2"]


def test_a_line_leads_to_its_row_also_one_that_has_left():
    rows = Rows(lambda: BOUND, gone=lambda key: ROUTER if key == "d7" else key)
    rows.rows(lines(*HERE))
    assert [rows.row_of(k) for k in (ROUTER, "d4", "d3", "n1", "d7", "d99")] == [ROUTER, ROUTER, "d3", "n1", ROUTER, "d99"]
    assert rows.of("d4").lead == CABLE and rows.of("d7") is None and rows.of_lead(CABLE).key == ROUTER
    assert [r.lead for r in rows.bound] == [CABLE]


def test_the_key_of_the_row_stays_when_the_box_goes_to_another_radio_or_a_line_comes_back():
    rows, run = bound(), lines(("d10", HIGH, "fixed"), ("d2", LOW, "fixed"))
    assert rows.rows(run)[0].key == "d2"
    now = rows.rows(later(run, (ROUTER, HIGH, "router"), ("d2", LOW, "fixed")))
    assert now[0].key == "d2" and now[0].lines == ("d2", ROUTER)
    assert rows.rows(later(run, (ROUTER, HIGH, "router")))[0].key == ROUTER
    assert rows.rows(later(run, (ROUTER, HIGH, "router"), ("d2", LOW, "fixed")))[0].key == ROUTER, "the other one had left"


def test_the_key_is_the_same_after_a_restart_although_the_lines_come_one_after_the_other():
    rows, all_ = bound(), (("d7", LOW, "fixed"), ("d10", HIGH, "fixed"))
    here = lines(all_[1])
    assert rows.rows(here)[0].key == "d10"
    here.all.update(lines(all_[0]).all)
    assert rows.rows(here)[0].key == "d10" and rows.table == {CABLE: "d10"}
    again = bound(kept=rows.table)
    here = lines(all_[0])
    assert again.rows(here)[0].key == "d7" and again.table == {CABLE: "d10"}, "it only lends its key"
    here.all.update(lines(all_[1]).all)
    assert again.rows(here)[0].key == "d10"
    begun = lines(all_[0])                                 # another run of the same program
    assert again.rows(begun)[0].key == "d7" and again.table == {CABLE: "d10"}


def test_what_is_kept_goes_with_the_bond():
    bonds = BOUND
    rows = Rows(lambda: bonds, lambda: table)
    table = {CABLE: "d4", LAMP: "d3"}
    here = lines(("d1", LOW, "fixed"), ("d4", HIGH, "fixed"))
    assert rows.rows(here)[0].key == "d4" and table == {CABLE: "d4"}, "the lamp is bound to nobody"
    bonds = BOUND.bind([LAMP, HIGH], scanned=[LAMP])       # another one leads now, and the key stays
    assert rows.rows(here)[0].key == "d4" and table == {LAMP: "d4"}
    bonds = bonds.take_apart([LAMP, CABLE, LOW, HIGH])
    assert [r.key for r in rows.rows(here)] == ["d1", "d4"] and table == {}


def test_rows_are_only_made_anew_when_something_is_another_one(monkeypatch):
    rows, here, made = bound(), lines(*HERE), []
    real = Rows._make
    monkeypatch.setattr(Rows, "_make", lambda self, *a: made.append(1) or real(self, *a))
    first = [rows.rows(here) for _ in range(5)]
    assert made == [1] and all(x is first[0] for x in first)
    del here.all["d3"]
    assert len(rows.rows(here)) == 2 and len(made) == 2
    here.all["d4"] = Line("d4", LAMP, 2.0)                 # it is somebody else now
    assert [r.lines for r in rows.rows(here)] == [(ROUTER,), ("d4",), ("n1",)]


# --------------------------------------------------------------------------- who speaks for it
def test_the_surest_line_speaks_for_the_device_and_in_calm_its_own():
    here = lines(*HERE)
    row, calm, moves = Row(ROUTER, (ROUTER, "d4"), CABLE, ROUTER), said(), said(60, .99)
    assert stands(row, {ROUTER: calm, "d4": calm}, here.all) == ROUTER
    assert stands(row, {ROUTER: calm, "d4": moves}, here.all) == "d4"
    assert stands(row, {"d4": calm}, here.all) == "d4"
    assert stands(row._replace(stands="d4"), {ROUTER: moves, "d4": moves}, here.all) == "d4", "it does not jump to and fro"


def test_without_the_chain_the_loudest_speaks_and_else_the_one_that_is_heard():
    here = lines(*HERE)
    row = Row(ROUTER, (ROUTER, "d4"), CABLE, ROUTER)
    assert stands(row, {}, here.all) == ROUTER and stands(row, {}, {}) == ROUTER
    here.all[ROUTER].share, here.all["d4"].share = .1, .9
    assert stands(row, {}, here.all) == "d4"
    here.all[ROUTER].share = .8
    assert stands(row._replace(stands="d4"), {}, here.all) == "d4" and stands(row, {}, here.all) == ROUTER
    here.all[ROUTER].share = here.all["d4"].share = None
    here.all["d4"].heard = 100.0                           # the other one has been silent for long
    assert stands(row, {}, here.all) == "d4"


def test_all_lines_of_the_row_hear_of_who_speaks():
    rows, here = bound(), lines(*HERE)
    rows.rows(here)
    now = rows.speak(here.all, {ROUTER: said(), "d4": said(60, .99), "d3": said(60, .99)})
    assert now[0].stands == rows.of("d4").stands == rows.of(ROUTER).stands == rows.of_lead(CABLE).stands == "d4"
    assert now[0].key == ROUTER and now == rows.rows(here)
    here.all["n2"] = Line("n2", "n2", 9.0, kind="light")   # somebody comes: it speaks on
    assert rows.rows(here)[0].stands == "d4"


# --------------------------------------------------------------------------- one witness
def test_three_restless_lines_of_one_box_are_one_witness():
    calm = [[.2, .2, .2] for _ in range(5)]
    three = [[.2, 1.3, 1.3], [None, 1.4, 1.4], [.2, None, 1.35]]
    assert as_one(three) == [.2, 1.4, 1.4]
    assert maths.together([*three, *calm]) > 1 > maths.together([as_one(three), *calm])


def test_series_of_different_length_end_at_the_same_second():
    assert as_one([[1.0], [.1, .2, None]]) == [.1, .2, 1.0] and as_one([]) == []
    assert as_one([[None, None], [None]]) == [None, None]


@pytest.mark.parametrize("others, one, three", [(0, True, True), (1, True, True), (2, False, True), (3, False, True),
                                                (4, False, False)])
def test_a_router_that_changes_its_power_is_no_box_that_was_carried(others, one, three):
    """Its three lines alone would say so while two or three other devices are there."""
    here = lines((ROUTER, LOW, "router"), ("d1", CABLE, "fixed"), ("d2", HIGH, "fixed"),
                 *((f"d{i}", f"00:00:5e:00:53:{i:02x}", "fixed") for i in range(10, 10 + others)))
    for k, x in here.all.items():
        x.share, x.rssi = 0.0, -50 if k in (ROUTER, "d1", "d2") else -60
        for _ in range(70):
            x.fit.second(10, -60)
    rows = bound()
    rows.rows(here)
    for row_of, moved in ((rows.row_of, one), (str, three)):
        found = Moved()
        assert any(found.second(list(here.all.values()), row_of) for _ in range(70)) is moved


# --------------------------------------------------------------------------- one point on the picture
def test_a_device_stands_where_the_first_of_its_entries_does():
    def spot(hand=(), angles=(), ring=2):
        return places([Whole(ROUTER, (CABLE, LOW, HIGH), "Router", "router", ring, "", None)],
                      Directions(dict(angles), dict(hand)), Together(), 0.0)[ROUTER]
    assert spot({HIGH: (.1, .2)}, {LOW: 90.0})[:2] == (.1, .2), "what somebody has shown counts more"
    assert spot({HIGH: (.1, .2), CABLE: (.3, .4)}) == (.3, .4, True)
    assert spot((), {LOW: 90.0, HIGH: 180.0}, 1) == (.4, 0.0, True) and not spot().known


# --------------------------------------------------------------------------- does it count?
def test_a_device_is_as_near_as_the_nearest_of_its_lines_and_chosen_when_one_of_them_was():
    here = lines(*HERE)
    here.bonds = lambda: BOUND
    near, far, lamp = here.all[ROUTER], here.all["d4"], here.all["d3"]
    near.ring, far.ring, lamp.ring = 1, 3, 3

    def counts(**choice):
        choice = Choice(**choice)
        here.choose(choice.takes, choice.off)
        assert (near.on, near.chosen, near.waits) == (far.on, far.chosen, far.waits), "all lines of a device follow"
        return near.watched, lamp.watched
    assert counts() == (True, True) and counts(rings=frozenset({1})) == (True, False)
    assert counts(rings=frozenset({3})) == (False, True), "it is shown as near, so it is not one of the far ones"
    assert counts(only=True, chosen=(HIGH,)) == (True, False) and counts(only=True, chosen=(LAMP,)) == (False, True)
    near.ring = near.lies = None
    assert counts(rings=frozenset({3})) == (True, True) and not near.waits
    far.ring = far.lies = None
    assert counts(rings=frozenset({3})) == (False, True) and near.waits and far.waits


def test_a_device_is_left_out_only_when_all_of_its_lines_are():
    here = lines(*HERE)
    here.bonds = lambda: BOUND
    for off, out in (({LOW}, False), ({HIGH}, False), ({LOW, HIGH}, True), ({CABLE, LOW, HIGH}, True), (set(), False)):
        here.choose(Choice().takes, off)
        assert (here.all[ROUTER].on, here.all["d4"].on) == (not out, not out), off
        assert here.left_out(LOW) is here.left_out(HIGH) is out
    del here.all["d4"]                                     # that one is silent, but it was not left out
    here.keys[HIGH] = "d4"
    here.choose(Choice().takes, {LOW})
    assert here.all[ROUTER].on
    here.keys.clear()                                      # in another network, where nobody has ever heard it
    here.follow()
    assert not here.all[ROUTER].on
