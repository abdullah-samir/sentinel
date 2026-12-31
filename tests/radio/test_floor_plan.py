"""The plan of the home: core/radio/floor_plan.py. Invented rooms and devices."""
import json
import subprocess
import sys

import pytest

from core.radio import floor_plan as mp
from core.radio.floor_plan import Plan, Plans, Rect, laid_out, size_of, touch

LIVING, KITCHEN, HALL, BATH = "r0c4d1e", "r77aa01", "r5b2c3d", "r000001"
LAMP = "02:00:00:00:00:11"


def made(**said):
    plan, why = Plan().changed({"rooms": {LIVING: ["f1", 0, 0, 9, 7], KITCHEN: ["f1", 9, 0, 6, 5],
                                          HALL: ["f1", 4, 7, 11, 2], BATH: ["f1", 0, 7, 4, 4]}, **said}, 1000.0)
    assert why == ""
    return plan


def test_a_change_is_only_what_is_new():
    plan = made(things={LAMP: [LIVING, .3, .85]})
    new, why = plan.changed({"rooms": {KITCHEN: ["f1", 10, 0, 6, 5]}}, 1010.0)
    assert (why, new.rev, new.rooms[KITCHEN]) == ("", 2, Rect("f1", 10, 0, 6, 5))
    assert new.rooms[LIVING] == plan.rooms[LIVING] and new.things == plan.things
    assert plan.rooms[KITCHEN].x == 9                                  # the old one is as it was
    same, why = new.changed({"rooms": {KITCHEN: ["f1", 10, 0, 6, 5]}}, 1020.0)
    assert same is new and why == ""


def test_a_room_goes_off_the_plan_and_a_thing_too():
    plan, _ = made(things={LAMP: [LIVING, .3, .85]}).changed({"rooms": {BATH: None}, "things": {LAMP: None}}, 1001.0)
    assert BATH not in plan.rooms and not plan.things


@pytest.mark.parametrize("said", [
    {"rooms": {KITCHEN: ["f1", 9, 0, 1, 5]}}, {"rooms": {KITCHEN: ["f1", 9, 0, 6, 41]}}, {"rooms": {KITCHEN: ["f1", 9.5, 0, 6, 5]}},
    {"rooms": {KITCHEN: ["f1", 201, 0, 6, 5]}}, {"rooms": {KITCHEN: ["f9", 9, 0, 6, 5]}}, {"rooms": {"kitchen": ["f1", 9, 0, 6, 5]}},
    {"rooms": {KITCHEN: ["f1", True, 0, 6, 5]}}, {"rooms": {KITCHEN: "f1"}}, {"things": {LAMP: [LIVING, 1.2, 0]}}, {"things": {LAMP: [LIVING, float("nan"), 0]}},
    {"things": {"": [LIVING, .5, .5]}}, {"floors": []}, {"floors": [["f1", "a"], ["f1", "b"]]}, {"floors": [["cellar", "a"]]}, {"floors": [["f2", "Upstairs"]]},
    {"floors": [[f"f{i}", "x"] for i in range(1, 8)]}])
def test_all_of_a_change_or_nothing(said):
    plan = made()
    new, why = plan.changed({**said, "rooms": {BATH: None, **said.get("rooms", {})}}, 1001.0)
    assert new is plan and why


def test_nobody_puts_more_on_it_than_there_is_room_for():
    many = {f"r{i:06x}": ["f1", 0, 0, 4, 4] for i in range(mp.ROOMS_MAX + 1)}
    assert Plan().changed({"rooms": many}, 1.0)[1]
    many.popitem()
    assert Plan().changed({"rooms": many}, 1.0)[1] == ""
    assert Plan().changed({"things": {str(i): [LIVING, .5, .5] for i in range(mp.THINGS_MAX + 1)}}, 1.0)[1]


def test_stretching_a_room_leaves_its_things_where_they_are():
    plan = made(things={LAMP: [LIVING, .5, .5]})
    assert plan.point(LAMP, LIVING) == ("f1", 4.5, 3.5)
    plan, _ = plan.changed({"rooms": {LIVING: ["f1", -3, 0, 12, 7]}}, 1001.0)
    assert plan.point(LAMP, LIVING) == ("f1", 3.0, 3.5) and plan.things[LAMP].u == .5


def test_a_place_holds_only_for_its_room():
    plan = made(things={LAMP: [LIVING, .1, .1]})
    assert plan.spot(LAMP, LIVING) and plan.spot(LAMP, KITCHEN) is None
    assert plan.point(LAMP, KITCHEN) == ("f1", 12.0, 2.5)              # somewhere in the kitchen
    assert plan.point(LAMP, "rffffff") is None


def test_the_smaller_room_lies_on_top():
    plan = made(rooms={LIVING: ["f1", 0, 0, 9, 7], BATH: ["f1", 6, 4, 3, 3], HALL: ["f2", 0, 0, 9, 9]}, floors=[["f1", "Ground"], ["f2", "Upstairs"]])
    assert [plan.on_top("f1", *p) for p in ((7, 5), (1, 1), (20, 1))] == [BATH, LIVING, ""]
    assert plan.on_top("f2", 7, 5) == HALL
    assert plan.beside(BATH) == {LIVING}


def test_a_deleted_room_is_not_shown_and_comes_back_where_it_lay():
    plan = made(things={LAMP: [BATH, .5, .5]})
    shown = plan.only({LIVING, KITCHEN, HALL})
    assert BATH not in shown.rooms and shown.point(LAMP, BATH) is None and BATH not in shown.passing([(LAMP, BATH, mp.BOX, LIVING)])
    assert plan.only({LIVING, KITCHEN, HALL, BATH}).point(LAMP, BATH) == plan.point(LAMP, BATH)


def test_neighbours_share_a_wall_not_a_corner():
    a = Rect("f1", 0, 0, 4, 4)
    assert touch(a, Rect("f1", 4, 3, 4, 4)) and touch(a, Rect("f1", 2, 2, 4, 4))
    assert not touch(a, Rect("f1", 4, 4, 4, 4)) and not touch(a, Rect("f1", 5, 0, 4, 4))


def test_lines_that_pass_through_a_room():
    plan = made(things={mp.BOX: [LIVING, .1, .1], LAMP: [KITCHEN, .9, .1]})
    got = plan.passing([(LAMP, KITCHEN, mp.BOX, LIVING)])
    assert got == {LIVING: 1, KITCHEN: 1, HALL: 0, BATH: 0}
    # from the bathroom to the kitchen it goes through the living room as well
    got = plan.passing([("tv", BATH, LAMP, KITCHEN)])
    assert got[LIVING] == got[BATH] == got[KITCHEN] == 1
    # who has no room on the plan still counts nowhere else
    assert plan.passing([("tv", "", mp.BOX, LIVING)]) == {LIVING: 1, KITCHEN: 0, HALL: 0, BATH: 0}


def test_back_to_what_was_before_the_last_sittings():
    first = made()
    second, _ = first.changed({"rooms": {BATH: None}}, 1000.0 + mp.SITTING_S + 1)
    third, _ = second.changed({"rooms": {HALL: None}}, 1000.0 + mp.SITTING_S + 30)       # the same sitting
    assert len(third.before) == 1
    back = third.back(5000.0)
    assert back.rooms == first.rooms and back.rev == third.rev + 1 and not back.before
    assert back.back(5001.0) is back
    plan = first
    for i in range(9):
        plan, _ = plan.changed({"rooms": {BATH: ["f1", i, 9, 4, 4]}}, 10_000.0 * (i + 1))
    assert len(plan.before) == mp.BEFORE_MAX and not any(b.before for b in plan.before)


def test_written_and_read_again():
    plans = Plans()
    plan, _ = made(things={LAMP: [LIVING, .3, .85]}, floors=[["f1", "Ground"], ["f2", "Up\nstairs" + "x" * 60]]).changed({"rooms": {BATH: None}}, 9000.0)
    plans.put("h1a2b3c", plan)
    again = Plans(json.loads(json.dumps(plans.written())))
    assert again.of("h1a2b3c") == plan and again.of("hffffff") == Plan()
    assert "\n" not in plan.floors[1][1] and len(plan.floors[1][1]) <= mp.NAME_MAX
    for i in range(20):
        again.put(f"h{i:06x}", plan)
    assert len(again.written()["plans"]) == mp.PLANS_MAX


@pytest.mark.parametrize("stored", [None, [], {"plans": 7}, {"plans": {"h1": 5}}, {"plans": {"h1": {"rooms": {LIVING: ["f1", 0, 0, 1e9, 2], KITCHEN: ["f1", 0, 0, 4, 4]}, "rev": "x",
                                    "things": {LAMP: "here"}, "floors": 3, "at": "now", "before": [3, {"before": [{}]}]}}}])
def test_a_damaged_file_costs_only_what_is_damaged(stored):
    plan = Plans(stored).of("h1")
    assert plan.rev == 0 and LIVING not in plan.rooms
    if isinstance(stored, dict) and stored["plans"] != 7 and isinstance(stored["plans"]["h1"], dict):
        assert plan.rooms == {KITCHEN: Rect("f1", 0, 0, 4, 4)} and not any(b.before for b in plan.before)


def test_laid_out_by_itself():
    rooms = {k: size_of(n) for k, n in ((LIVING, "Living room"), (KITCHEN, "Kitchen"), (HALL, "Hallway"), (BATH, "Bathroom"))}
    put = laid_out(rooms, [(HALL, LIVING), (HALL, KITCHEN), (HALL, BATH)])
    assert set(put) == set(rooms) and {k: v[2:] for k, v in put.items()} == rooms
    at = {k: Rect("f1", *v) for k, v in put.items()}
    ids = list(at)
    for i, a in enumerate(ids):                                        # none lies over another one
        for b in ids[i + 1:]:
            a_, b_ = at[a], at[b]
            assert a_.x + a_.w <= b_.x or b_.x + b_.w <= a_.x or a_.y + a_.h <= b_.y or b_.y + b_.h <= a_.y
    assert sum(touch(at[HALL], at[k]) for k in (LIVING, KITCHEN, BATH)) >= 2
    assert laid_out({}) == {} and laid_out({LIVING: (4, 4)}) == {LIVING: (0, 0, 4, 4)}
    assert laid_out(rooms, [(HALL, "rffffff")])                        # a way to a room that is not there


def test_the_dashboard_loads_it_without_numpy():
    code = "import sys, core.radio.floor_plan; sys.exit('numpy' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], check=False).returncode == 0
