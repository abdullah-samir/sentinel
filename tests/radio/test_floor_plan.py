# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The plan of the home: core/radio/floor_plan.py. Invented rooms and devices."""
import ast
import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.radio import files, floor_plan as mp, room_book
from core.radio.floor_plan import Plan, Plans, Rect, laid_out, size_of, touch

LIVING, KITCHEN, HALL, BATH, STORE = "r0c4d1e", "r77aa01", "r5b2c3d", "r000001", "r570e5e"
ALIVE = (LIVING, KITCHEN, HALL, BATH)
LAMP, FAN = "02:00:00:00:00:11", "02:00:00:00:00:12"
FLAT, OFFICE = "h1a2b3c", "h2b3c4d"
ROUTER, OTHER = "02:00:00:00:00:01", "02:00:00:00:00:02"


def change(plan, said, alive=ALIVE, now=1000.0, anew=False):
    return plan.changed(said, alive, now, anew)


def made(alive=ALIVE, **said):
    plan, why = change(Plan(), {"rooms": {LIVING: ["f1", 0, 0, 9, 7], KITCHEN: ["f1", 9, 0, 6, 5],
                                          HALL: ["f1", 4, 7, 11, 2], BATH: ["f1", 0, 7, 4, 4]}, **said}, alive)
    assert why == ""
    return plan


@pytest.fixture
def config(tmp_path):
    return SimpleNamespace(root=tmp_path)


def put(config, home, plan):
    mp.change(config, lambda plans: plans.put(home, plan))


# --------------------------------------------------------------------------- one change
def test_a_change_is_only_what_is_new():
    plan = made(things={LAMP: [LIVING, .3, .85]})
    new, why = change(plan, {"rooms": {KITCHEN: ["f1", 10, 0, 6, 5]}})
    assert (why, new.rev, new.rooms[KITCHEN]) == ("", 2, Rect("f1", 10, 0, 6, 5))
    assert new.rooms[LIVING] == plan.rooms[LIVING] and new.things == plan.things
    assert plan.rooms[KITCHEN].x == 9                                  # the old one is as it was
    same, why = change(new, {"rooms": {KITCHEN: ["f1", 10, 0, 6, 5]}})
    assert same is new and why == ""


def test_a_room_goes_off_the_plan_and_a_thing_too():
    plan, _ = change(made(things={LAMP: [LIVING, .3, .85]}), {"rooms": {BATH: None}, "things": {LAMP: None}})
    assert BATH not in plan.rooms and not plan.things


@pytest.mark.parametrize("said", [
    {"rooms": {KITCHEN: ["f1", 9, 0, 1, 5]}}, {"rooms": {KITCHEN: ["f1", 9, 0, 6, 41]}}, {"rooms": {KITCHEN: ["f1", 9.5, 0, 6, 5]}},
    {"rooms": {KITCHEN: ["f1", 201, 0, 6, 5]}}, {"rooms": {KITCHEN: ["f9", 9, 0, 6, 5]}}, {"rooms": {"kitchen": ["f1", 9, 0, 6, 5]}},
    {"rooms": {KITCHEN: ["f1", True, 0, 6, 5]}}, {"rooms": {KITCHEN: "f1"}}, {"things": {LAMP: [LIVING, 1.2, 0]}}, {"things": {LAMP: [LIVING, float("nan"), 0]}},
    {"things": {"": [LIVING, .5, .5]}}, {"floors": []}, {"floors": [["f1", "a"], ["f1", "b"]]}, {"floors": [["cellar", "a"]]}, {"floors": [["f2", "Upstairs"]]},
    {"floors": [[f"f{i}", "x"] for i in range(1, 8)]}])
def test_all_of_a_change_or_nothing(said):
    plan = made()
    new, why = change(plan, {**said, "rooms": {BATH: None, **said.get("rooms", {})}})
    assert new is plan and why


def test_a_room_that_nobody_knows_or_that_was_deleted_is_refused():
    """Another page may have deleted it a moment ago."""
    plan = made()
    for said in ({"rooms": {STORE: ["f1", 20, 0, 4, 4]}}, {"rooms": {STORE: None}}, {"things": {LAMP: [STORE, .5, .5]}}):
        assert change(plan, said) == (plan, room_book.NOT_THERE)
    assert change(plan, {"rooms": {STORE: ["f1", 20, 0, 4, 4]}}, alive=(*ALIVE, STORE))[1] == ""


def test_nobody_puts_more_on_it_than_there_is_room_for():
    many = {f"r{i:06x}": ["f1", 0, 0, 4, 4] for i in range(mp.ROOMS_MAX + 1)}
    assert change(Plan(), {"rooms": many}, alive=many)[1]
    first, rect = many.popitem()
    full, why = change(Plan(), {"rooms": many}, alive=many)
    assert why == "" and len(full.rooms) == mp.ROOMS_MAX
    # a deleted room is no reason to refuse the one that was made in its place
    alive = {*many, first} - {"r000000"}
    new, why = change(full, {"rooms": {first: rect}}, alive=alive)
    assert why == "" and "r000000" in new.rooms and first in new.rooms


def test_what_stands_in_deleted_rooms_makes_way_for_others():
    things = {f"02:00:00:00:{i // 256:02x}:{i % 256:02x}": [STORE if i < 3 else LIVING, .5, .5] for i in range(mp.THINGS_MAX)}
    full, why = change(made(), {"things": things}, alive=(*ALIVE, STORE))
    assert why == "" and len(full.things) == mp.THINGS_MAX
    one_more = {"things": {"192.0.2.77": [LIVING, .1, .1]}}
    assert change(full, one_more, alive=(*ALIVE, STORE))[1]             # full
    new, why = change(full, one_more)                                  # the store is deleted
    assert why == "" and "192.0.2.77" in new.things and len(new.things) == mp.THINGS_MAX
    assert "02:00:00:00:00:00" not in new.things and "02:00:00:00:00:01" in new.things        # the oldest one goes


def test_a_floor_goes_when_only_deleted_rooms_lie_on_it():
    plan = made(floors=[["f1", "Ground floor"], ["f2", "Upstairs"]], rooms={LIVING: ["f1", 0, 0, 9, 7], BATH: ["f2", 0, 0, 4, 4]})
    assert change(plan, {"floors": [["f1", "Ground floor"]]})[1] == mp.FLOOR_USED
    new, why = change(plan, {"floors": [["f1", "Ground floor"]]}, alive=(LIVING, KITCHEN, HALL))
    assert why == "" and [f[0] for f in new.floors] == ["f1"] and BATH not in new.rooms


def test_stretching_a_room_leaves_its_things_where_they_are():
    plan = made(things={LAMP: [LIVING, .5, .5]})
    assert plan.point(LAMP, LIVING) == ("f1", 4.5, 3.5)
    plan, _ = change(plan, {"rooms": {LIVING: ["f1", -3, 0, 12, 7]}})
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


# --------------------------------------------------------------------------- rooms that change
def test_a_deleted_room_is_not_shown_and_comes_back_where_it_lay():
    plan = made(things={LAMP: [BATH, .5, .5]})
    shown = plan.only({LIVING, KITCHEN, HALL})
    assert BATH not in shown.rooms and shown.point(LAMP, BATH) is None and BATH not in shown.passing([(LAMP, BATH, mp.BOX, LIVING)])
    assert plan.only({LIVING, KITCHEN, HALL, BATH}).point(LAMP, BATH) == plan.point(LAMP, BATH)


def test_a_room_that_was_joined_to_one_off_the_plan_gives_it_its_place():
    """Somebody has drawn his flat behind a new router and says then that it is the same home: its kitchen and
    the known one become one, and what was drawn stays."""
    plan = made(things={LAMP: [KITCHEN, .2, .8], FAN: [LIVING, .5, .5]})
    now = {KITCHEN: STORE}
    seen = plan.joined(lambda id_: now.get(id_, id_))
    assert seen.rooms[STORE] == plan.rooms[KITCHEN] and seen.things[LAMP] == (STORE, .2, .8) and seen.things[FAN] == plan.things[FAN]
    # to one that lies there already: that one stays as it is, and the lamp is somewhere in it
    now = {KITCHEN: LIVING}
    assert plan.joined(lambda id_: now.get(id_, id_)) is plan and plan.spot(LAMP, LIVING) is None
    assert plan.joined(lambda id_: id_ if id_ != KITCHEN else "") is plan                        # deleted: nobody takes it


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


# --------------------------------------------------------------------------- as it was before, and back
def test_back_to_what_was_before_the_last_sittings():
    first = made()
    second, _ = change(first, {"rooms": {BATH: None}}, anew=True)
    third, _ = change(second, {"rooms": {HALL: None}})                 # the same sitting
    assert len(third.before) == 1
    back = third.back(5000.0)
    assert back.rooms == first.rooms and back.rev == third.rev + 1 and not back.before
    assert back.back(5001.0) is back
    plan = first
    for i in range(9):
        plan, _ = change(plan, {"rooms": {BATH: ["f1", i, 9, 4, 4]}}, anew=True)
    assert len(plan.before) == mp.BEFORE_MAX and not any(b.before or b.after for b in plan.before)
    assert not change(Plan(), {"floors": [["f1", "Flat"]]}, anew=True)[0].before          # there was nothing yet


def test_take_that_back():
    """Three sittings, twice "As it was before", and all the way forth again: nothing is lost on it."""
    one = made()
    two, _ = change(one, {"rooms": {BATH: ["f1", 1, 9, 4, 4]}}, anew=True)
    three, _ = change(two, {"rooms": {BATH: ["f1", 2, 9, 4, 4]}}, anew=True)
    back = three.back(1.0)
    assert (back.rooms[BATH].x, len(back.before), len(back.after)) == (1, 1, 1)
    first = back.back(2.0)
    assert (first.rooms, len(first.before), len(first.after)) == (one.rooms, 0, 2)
    again = first.forth(3.0).forth(4.0)
    assert (again.rooms, again.things, again.rev) == (three.rooms, three.things, three.rev + 4) and not again.after
    assert [b.rooms for b in again.before] == [b.rooms for b in three.before] and again.forth(5.0) is again


def test_who_goes_on_from_an_older_plan_does_not_lose_the_newer_one():
    evening, _ = change(made(), {"rooms": {BATH: ["f1", 7, 9, 4, 4]}}, anew=True)
    old = evening.back(1.0)
    new, _ = change(old, {"rooms": {HALL: ["f1", 0, 20, 9, 2]}})       # the same sitting, all the same
    assert not new.after and new.rev == old.rev + 1
    assert [b.rooms[BATH].x for b in new.before] == [0, 7]              # as it was a moment ago, then the evening's
    assert new.back(2.0).back(3.0).rooms == evening.rooms


# --------------------------------------------------------------------------- the key of a device changes
def test_a_device_that_shows_its_hardware_address_keeps_its_place():
    plan, _ = change(made(things={"192.0.2.17": [LIVING, .3, .85], FAN: [HALL, .5, .5]}), {"rooms": {BATH: None}}, anew=True)
    new = plan.renamed("192.0.2.17", LAMP)
    assert new.things == {LAMP: (LIVING, .3, .85), FAN: (HALL, .5, .5)} and new.before[0].things[LAMP] == (LIVING, .3, .85)
    assert new.rev == plan.rev + 1 and plan.renamed("192.0.2.18", LAMP) is plan
    both = made(things={"192.0.2.17": [LIVING, .3, .85], LAMP: [HALL, .1, .1]}).renamed("192.0.2.17", LAMP)
    assert both.things == {LAMP: (HALL, .1, .1)}                       # it had one of its own


# --------------------------------------------------------------------------- written and read
def test_written_and_read_again():
    plan, _ = change(made(things={LAMP: [LIVING, .3, .85]}, floors=[["f1", "Ground"], ["f2", "Up\nstairs" + "x" * 60]]),
                     {"rooms": {BATH: None}}, now=9000.0, anew=True)
    plan = plan.back(9001.0)
    again = Plans(json.loads(json.dumps(Plans().put(FLAT, plan).written())))
    assert again.of(FLAT) == plan and again.of("hffffff") is None
    assert "\n" not in plan.floors[1][1] and len(plan.floors[1][1]) <= mp.NAME_MAX


def test_no_home_loses_its_plan_to_another_one():
    """As many plans as homes. When there are more, those go first whose home is gone."""
    plan, homes = made(), [f"h{i:06x}" for i in range(mp.PLANS_MAX)]
    plans = Plans()
    for home in homes:
        plans = plans.put(home, plan, homes)
    assert plans.homes == homes
    homes.remove("h000003")                                            # that home was forgotten
    plans = plans.put(FLAT, plan, [*homes, FLAT])
    assert plans.homes == [*homes, FLAT]
    assert plans.put(homes[0], plan, homes).homes[-1] == homes[0]       # used last, so it is the last one


def test_older_plans_give_way_before_the_file_grows_too_large():
    things = {f"02:00:00:00:{i // 256:02x}:{i % 256:02x}": [LIVING, .123, .456] for i in range(mp.THINGS_MAX)}
    plan = made(things=things)
    for i in range(6):
        plan, _ = change(plan, {"rooms": {BATH: ["f1", i + 1, 9, 4, 4]}}, anew=True)
    plans = Plans()
    for home in ("h000001", "h000002", "h000003", FLAT):
        plans = plans.put(home, plan)
    said = plans.written()
    assert len(files.dumps(said)) <= mp.FILE_MAX < len(files.dumps(plan.written())) * 4
    again = Plans(said)
    assert all(again.of(h).rooms == plan.rooms and again.of(h).things == plan.things for h in plans.homes)      # none of the plans
    assert len(again.of(FLAT).before) == mp.BEFORE_MAX and not again.of("h000001").before


@pytest.mark.parametrize("stored", [None, [], {"plans": 7}, {"plans": {"h1": 5}}, {"v": 2, "plans": {"h1": {"rev": 3}}},
                                    {"plans": {"h1": {"rooms": {LIVING: ["f1", 0, 0, 1e9, 2], KITCHEN: ["f1", 0, 0, 4, 4]}, "rev": "x",
                                                      "things": {LAMP: "here"}, "floors": 3, "at": "now", "before": [3, {"before": [{}]}],
                                                      "after": {}}}}])
def test_a_damaged_file_costs_only_what_is_damaged(stored):
    plan = Plans(stored).of("h1")
    if isinstance(stored, dict) and stored["plans"] != 7 and isinstance(stored["plans"]["h1"], dict) and stored.get("v") != 2:
        assert plan.rev == 0 and plan.rooms == {KITCHEN: Rect("f1", 0, 0, 4, 4)} and not any(b.before for b in plan.before)
    else:
        assert plan is None


# --------------------------------------------------------------------------- the file
def test_it_is_on_the_card_and_read_once(config, monkeypatch):
    plan = made()
    put(config, FLAT, plan)
    assert mp.load(config).of(FLAT) == plan and mp.path(config).name == "floor-plan.json"
    monkeypatch.setattr(files, "read_json", lambda *a, **k: pytest.fail("it is read again"))
    assert mp.load(config) is mp.load(config)


def test_what_cannot_be_saved_has_not_happened(config, monkeypatch):
    put(config, FLAT, made())
    before = mp.path(config).read_bytes()
    monkeypatch.setattr(files, "write_json", lambda *a, **k: (_ for _ in ()).throw(OSError(28, "no room")))
    with pytest.raises(OSError):
        put(config, FLAT, change(made(), {"rooms": {BATH: None}})[0])
    assert BATH in mp.load(config).of(FLAT).rooms and mp.path(config).read_bytes() == before
    mp.key_moved(config, LAMP, FAN)                                    # says it to the log and goes on


def test_one_that_cannot_be_read_is_put_aside(config):
    mp.path(config).parent.mkdir(parents=True)
    mp.path(config).write_text('{"v": 1, "plans": {"h1a2b3c": {"rev"')
    assert mp.load(config).homes == []
    put(config, FLAT, made())
    assert mp.path(config).with_suffix(".damaged").read_text().endswith('"rev"') and mp.load(config).of(FLAT)


@pytest.mark.parametrize("bad", [b"", b"\x00" * 300, b'{"v": 1, "plans": {"h1a2b3c"', b'{"v": 2, "plans": {}}'])
def test_a_file_that_the_card_has_damaged_costs_the_last_change_only(config, bad):
    put(config, FLAT, made())
    put(config, FLAT, change(made(), {"rooms": {BATH: None}})[0])
    for _ in range(2):                                                 # the second time the good one is still there
        mp.path(config).write_bytes(bad)
        plan = mp.load(config).of(FLAT)
        assert plan == made()
        put(config, FLAT, change(plan, {"floors": [["f1", "Flat"]]})[0])
        assert mp.load(config).of(FLAT).floors == (("f1", "Flat"),) and BATH in mp.load(config).of(FLAT).rooms
    aside = sorted(mp.path(config).parent.glob("floor-plan.damaged*"))
    assert [p.read_bytes() for p in aside] == [bad, bad]


def test_the_one_before_it_is_another_file_and_forgets_a_home_too(config, monkeypatch):
    put(config, FLAT, made())
    assert not mp.last_path(config).exists()
    put(config, OFFICE, made())
    file, last = mp.path(config), mp.last_path(config)
    assert list(json.loads(last.read_text())["plans"]) == [FLAT] and last.stat().st_ino != file.stat().st_ino
    with monkeypatch.context() as full:
        full.setattr(files, "write_json", lambda *a, **k: (_ for _ in ()).throw(OSError(28, "no room")))
        for _ in range(2):
            with pytest.raises(OSError):
                mp.home_gone(config, FLAT)
    assert mp.load(config).homes == [FLAT, OFFICE]
    mp.home_gone(config, FLAT)
    assert [p.name for p in file.parent.iterdir()] == [file.name] and FLAT not in file.read_text()
    monkeypatch.setattr(mp.os, "link", lambda *a: (_ for _ in ()).throw(OSError(1, "no links here")))
    put(config, FLAT, made())
    assert mp.load(config).homes == [OFFICE, FLAT] and not last.exists()


def test_a_device_changes_its_key_in_every_home(config):
    for home in (FLAT, OFFICE):
        put(config, home, made(things={"192.0.2.17": [LIVING, .3, .85]}))
    mp.key_moved(config, "192.0.2.17", LAMP.upper())
    assert all(list(mp.load(config).of(h).things) == [LAMP] for h in (FLAT, OFFICE))


def two_homes(config):
    room_book.enter(config, ROUTER)
    room_book.add(config, "Kitchen")
    flat = room_book.load(config).here
    room_book.enter(config, OTHER)
    room_book.add(config, "Kitchen")
    return flat, room_book.load(config).here


def test_the_plan_goes_along_when_a_home_turns_out_to_be_a_known_one(config):
    known, new = two_homes(config)
    assert mp.home_moved(config, new, known) == "" and mp.load(config).homes == []         # nobody has drawn anything
    drawn = made()
    put(config, new, drawn)
    assert mp.home_moved(config, new, known) == ""
    assert mp.load(config).homes == [known] and mp.load(config).of(known) == drawn
    assert mp.home_moved(config, known, known) == "" and mp.load(config).of(known) == drawn


def test_with_two_plans_that_of_the_known_home_counts_and_the_other_is_kept(config):
    known, new = two_homes(config)
    put(config, known, change(made(), {"rooms": {HALL: None}}, anew=True)[0])
    drawn = made(rooms={KITCHEN: ["f1", 3, 3, 4, 4]})
    put(config, new, drawn)
    assert mp.home_moved(config, new, known) == mp.OTHERS_COUNT and mp.load(config).homes == [known]
    plan = mp.load(config).of(known)
    assert HALL not in plan.rooms and LIVING in plan.rooms and plan.before[-1].rooms == drawn.rooms and len(plan.before) == 2
    mp.home_gone(config, known)
    assert mp.load(config).homes == []


@pytest.mark.parametrize("known_had_one", [False, True])
def test_a_wrong_tap_on_the_same_home_costs_nobody_his_drawing(config, known_had_one):
    """"It is the same home", and then "This is another place": the plan that was drawn here is here again."""
    known, new = two_homes(config)
    here, there = (room_book.load(config).shown(h)[0].id for h in (new, known))
    of_known = made(rooms={there: ["f1", 0, 0, 5, 5]}, alive=(*ALIVE, there)) if known_had_one else None
    if of_known:
        of_known = replace(of_known, rooms={there: of_known.rooms[there]})
        put(config, known, of_known)
    drawn = replace(made(rooms={here: ["f1", 3, 3, 4, 4]}, alive=(*ALIVE, here)), rooms={here: Rect("f1", 3, 3, 4, 4)})
    put(config, new, drawn)
    mp.home_moved(config, new, known)
    assert mp.load(config).homes == [known]
    mp.home_apart(config, known, new)
    assert mp.load(config).of(new).rooms == drawn.rooms
    left = mp.load(config).of(known)
    assert left is None if of_known is None else (left.rooms, left.before) == (of_known.rooms, ())
    mp.home_apart(config, known, new)                                  # once more changes nothing
    assert mp.load(config).of(new).rooms == drawn.rooms


def test_a_plan_that_was_cleared_keeps_what_is_behind_it_also_through_a_wrong_tap(config):
    known, new = two_homes(config)
    here, there = (room_book.load(config).shown(h)[0].id for h in (new, known))

    def sketch(room, x):
        return Plan(rooms={room: Rect("f1", x, 0, 4, 4)})
    cleared = Plan(rev=7, before=(sketch(there, 1), sketch(there, 2)))
    put(config, known, cleared)
    put(config, new, replace(sketch(here, 3), before=(sketch(here, 4),)))
    assert mp.home_moved(config, new, known) == ""                     # nobody has to be told: his was empty
    plan = mp.load(config).of(known)
    assert plan.rooms == sketch(here, 3).rooms
    assert [p.rooms for p in plan.before] == [sketch(r, x).rooms for r, x in ((here, 4), (there, 1), (there, 2))]
    mp.home_apart(config, known, new)
    back, left = mp.load(config).of(new), mp.load(config).of(known)
    assert [p.rooms for p in back.all()] == [sketch(here, 3).rooms, sketch(here, 4).rooms]
    assert [p.rooms for p in left.all()] == [p.rooms for p in cleared.before] and not left.after


def test_who_has_gone_back_to_his_own_drawing_after_a_wrong_tap_takes_nothing_from_the_other_home(config):
    """The page says "the one that was drawn here is behind it", he goes back to it, and only then he sees that it
    is another place."""
    known, new = two_homes(config)
    here, there = (room_book.load(config).shown(h)[0].id for h in (new, known))
    of_known, older, drawn = (Plan(rooms={r: Rect("f1", x, 0, 4, 4)}) for r, x in ((there, 1), (there, 2), (here, 3)))
    put(config, known, replace(of_known, before=(older,)))
    put(config, new, drawn)
    assert mp.home_moved(config, new, known) == mp.OTHERS_COUNT
    for _ in range(2):
        put(config, known, mp.load(config).of(known).back(5.0))
    assert mp.load(config).of(known).rooms == drawn.rooms
    mp.home_apart(config, known, new)
    back, left = mp.load(config).of(new), mp.load(config).of(known)
    assert [p.rooms for p in back.all()] == [drawn.rooms]
    assert left.rooms == of_known.rooms and [p.rooms for p in left.before] == [older.rooms] and not left.after


@pytest.mark.skipif("net" not in room_book.Room.__dataclass_fields__, reason="part R notes where a room was made")
@pytest.mark.parametrize("elsewhere", [(), ("Study",), ("Kitchen", "Study")])
def test_what_was_drawn_goes_by_where_its_rooms_were_made(config, elsewhere):
    """Not by where they are. After "It is the same home" rooms of one name are one, and after "This is another place"
    they need not all be where they were: each of the two keeps his drawing."""
    ids = {(home, name): f"r0000{n}{m}" for n, home in enumerate((FLAT, OFFICE))
           for m, name in enumerate(("Kitchen", "Study"))}
    nets = {FLAT: ROUTER, OFFICE: OTHER}
    plans = {home: Plan(rooms={ids[home, name]: Rect("f1", 5 * i, n, 4, 4) for i, name in enumerate(("Kitchen", "Study"))})
             for n, home in enumerate(nets)}
    for home, plan in plans.items():
        put(config, home, plan)
    assert mp.home_moved(config, OFFICE, FLAT) == mp.OTHERS_COUNT and mp.load(config).homes == [FLAT]

    def there(home, name):
        """One of the office is still joined to that of the flat, and one of the flat is in the office."""
        if name not in elsewhere:
            return room_book.Room(ids[home, name], name, home, net=nets[home])
        return room_book.Room(ids[home, name], name, FLAT, gone=5.0, into=ids[FLAT, name], net=OTHER) if home == OFFICE \
            else room_book.Room(ids[home, name], name, OFFICE, net=ROUTER)
    room_book.make_again(config, room_book.Book(tuple(there(*key) for key in ids),
                                                tuple(room_book.Home(h, (net,)) for h, net in nets.items()), OTHER))
    mp.home_apart(config, FLAT, OFFICE)
    for home, plan in plans.items():
        assert [p.rooms for p in mp.load(config).of(home).all()] == [plan.rooms]


# --------------------------------------------------------------------------- laid out by itself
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
    assert laid_out(rooms, [(HALL, LIVING)]) == laid_out(rooms, [(HALL, LIVING)])


NAMES = ("Living room", "Kitchen", "Bedroom", "Bathroom", "Hallway", "Study", "Garage", "Balcony", "Guest room", "Stairs", "Attic", "Lab")


@pytest.mark.parametrize("many", range(1, 13))
def test_the_first_plan_is_nearly_as_high_as_wide(many):
    """Five rooms are never wider than 14 steps, so their names can be read on a phone."""
    for names in (NAMES[:many], NAMES[::-1][:many], ["Living room"] * many, ["Hallway"] * many):
        put = laid_out({f"r{i:06x}": size_of(n) for i, n in enumerate(names)}).values()
        wide, high = max(x + w for x, _, w, _ in put), max(y + h for _, y, _, h in put)
        assert many > 5 or wide <= 14
        assert many < 3 or min(wide, high) * 2 >= max(wide, high), (names, wide, high)
    without = laid_out({k: (6, 5) for k in (KITCHEN, LIVING, HALL, BATH)})
    assert list(without) == [KITCHEN, LIVING, HALL, BATH] and without[KITCHEN][:2] == (0, 0)       # the owner's order


# --------------------------------------------------------------------------- what it must not do
def _imports(module):
    text = Path(sys.modules[module].__file__ if module in sys.modules else __import__(module, fromlist=["x"]).__file__).read_text(encoding="utf-8")
    for x in ast.walk(ast.parse(text)):
        if isinstance(x, ast.Import):
            yield from (a.name for a in x.names)
        elif isinstance(x, ast.ImportFrom) and x.module:
            yield x.module
            yield from (f"{x.module}.{a.name}" for a in x.names)


def test_the_plan_takes_no_part_in_the_judgement():
    """What says whether something moves, and in which room, never imports it, not by a detour either."""
    root = Path(mp.__file__).parent
    todo = {"core.radio.motion_rooms", "core.radio.motion_walk", "core.radio.motion_signals", "core.radio.motion_lit",
            *(f"core.radio.signals.{p.stem}" for p in (root / "signals").glob("*.py"))}
    seen = set()
    while todo:
        module = todo.pop()
        seen.add(module)
        for name in _imports(module):
            if name.startswith("core.radio") and name not in seen and (root.parent.parent / (name.replace(".", "/") + ".py")).is_file():
                todo.add(name)
    assert "core.radio.floor_plan" not in seen and "core.radio.motion_do_plan" not in seen
    assert {"core.radio.files", "core.radio.motion_map"} <= seen      # it did look


def test_the_dashboard_loads_it_without_numpy():
    code = "import sys, core.radio.floor_plan; sys.exit('numpy' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], check=False).returncode == 0
