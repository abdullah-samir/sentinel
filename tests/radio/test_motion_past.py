# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The last ten minutes of the movement radar and the list of what happened (core/radio/motion_past.py),
and what the signal chain tells the page besides: waves counted, how a device looks."""
from __future__ import annotations

import json
import random

import pytest

from core.radio.motion_past import EVENTS, KEPT, Past, letter
from tests.radio import simworlds as sw
from tests.radio.simsignals import invented

CLOUD = {"x": .123, "y": 0, "rx": .2, "ry": .1, "turn": 0, "heat": .5, "more": 1}


def moving(past, seconds, shares, **more):
    for at in seconds:
        past.second(at, "moving", more.get("much", False), shares, speed=more.get("speed"))


def test_a_second_is_one_letter_for_each_line_and_one_that_nobody_told_is_a_hole():
    past = Past()
    past.second(5, "still", False, {"router": 0.0, "d1": None})
    past.second(6, "moving", True, {"router": .5, "d1": 1.0}, [CLOUD], "walk", ["d1"])
    past.second(6, "still", False, {"router": 0.0})                    # told twice: the first one counts
    past.second(9, "paused", False, {"d2": 2.0})
    said = past.shown(["d1", "router"])
    assert said["keys"] == ["d1", "router", "d2"], "who has left stands behind"
    assert said["rows"] == [["s", "-0"], ["M", "zU", [[.12, 0, .2, .1, 0, .5]], "walk", ["d1"], [-1, -1, -1, -1]],
                            ["-", ""], ["-", ""], ["p", "--z"]]


def test_ten_minutes_are_kept_and_a_long_hole_costs_nothing():
    past = Past()
    for at in range(5000):
        past.second(at, "moving", False, {f"d{k}": .5 for k in range(30)}, [CLOUD])
    assert len(past.shown([])["rows"]) == KEPT and len(json.dumps(past.shown([]))) < 90_000
    past.second(10 ** 9, "still", False, {})
    assert [r[0] for r in past.shown([])["rows"]].count("-") == KEPT - 1


def test_what_happened_joins_what_belongs_together_and_names_the_lines_that_trembled_most():
    past = Past()
    moving(past, range(10, 14), {"a": .9, "b": .4, "calm": .1}, speed="walk")
    past.second(15, "still", False, {})
    moving(past, range(17, 20), {"a": .2, "b": .5, "c": .6, "d": .4}, much=True)          # the same one
    past.second(30, "still", False, {})
    moving(past, [40], {"calm": .1})
    newest, first = past.events()
    assert first == {"ago": 30, "lasts": 10, "much": True, "on": False, "speed": "walk",
                     "lines": ["a", "b", "c"], "in": ""}
    assert newest == {"ago": 0, "lasts": 1, "much": False, "on": True, "speed": None, "lines": [],
                      "in": ""}
    for n in range(100):
        moving(past, [100 + 10 * n], {})
    assert len(past.events()) == EVENTS


def test_a_movement_has_its_room_when_one_was_named_for_most_of_it():
    past = Past()
    for first, rooms in ((0, ["", "", "Lab", "Lab", "Lab"]), (20, ["", "", "Lab", "Lab"]),
                         (40, ["Lab", "Lab", "Hall", "Hall", "Hall", "Hall"]), (60, [])):
        for at, room in enumerate(rooms, first):
            past.second(at, "moving", False, {"a": .9}, rooms=(room,))
    assert [e["in"] for e in past.events()] == ["Hall", "", "Lab"]
    again = Past()                                                     # after a restart
    again.restore(["a"], [], [{"at": 5, "lasts": 4, "much": False, "speed": None, "lines": ["a"],
                               "in": "r1ab000", "room": "Lab"},
                              {"at": 20, "lasts": 4, "much": False, "speed": None, "lines": ["a"], "in": "",
                               "room": "Hall"},                         # of before rooms had ids
                              {"at": 30, "lasts": 4, "much": False, "speed": None, "lines": ["a"]}])
    assert [e["in"] for e in again.events()] == ["", "Hall", "r1ab000"]


@pytest.mark.parametrize("seconds, in_, through", [
    ((("Kitchen", 10), ("", 2), ("Lab", 10)), "", ["Kitchen", "Lab"]),
    ((("Lab", 7), ("Kitchen", 8), ("Hall", 8)), "", ["Lab", "Kitchen", "Hall"]),
    ((("Kitchen", 12), ("Hall", 2), ("Lab", 13)), "", ["Kitchen", "Lab"]),         # two seconds on the way are no stay
    ((("Kitchen", 10), ("Lab", 30)), "Lab", None),                                 # most of it: that one alone
    ((("Kitchen", 8), ("", 20), ("Lab", 5)), "", None),                            # of most of it nobody knows where it was
    ((("Kitchen", 2), ("Lab", 2)), "", None)])
def test_who_goes_from_one_room_into_another_was_in_both(seconds, in_, through):
    """He is in none of them for most of the time, so nothing was said of the rooms, although each second knew its own."""
    past = Past()
    for at, room in enumerate(room for room, n in seconds for _ in range(n)):
        past.second(at, "moving", False, {"a": .9}, rooms=(room,))
    [event] = past.events()
    assert event["in"] == in_ and event.get("through") == through


def test_a_movement_does_not_go_on_when_other_lines_were_chosen():
    past = Past()
    past.cut()                                             # nothing has happened yet
    moving(past, range(5), {"a": .9})
    assert past.events()[0]["on"]
    past.cut()
    assert not past.events()[0]["on"]
    moving(past, [5, 6], {"b": .9})
    assert [(e["on"], e["lines"]) for e in past.events()] == [(True, ["b"]), (False, ["a"])]


# --------------------------------------------------------------------------- which rooms were lit
STUDY, KITCHEN, HALL, STORE = "r5d0001", "r5d0002", "r5d0003", "r5d0004"


def test_each_second_with_movement_says_which_rooms_were_lit():
    past = Past()
    past.second(1, "still", False, {"a": .1})
    past.second(2, "moving", False, {"a": .9}, rooms=(KITCHEN, HALL))
    past.second(3, "moving", True, {"a": .9}, [CLOUD], "walk", ["a"], rooms=("", HALL, STUDY, STORE, KITCHEN))
    past.second(4, "moving", False, {"a": .9})                         # no walk: noted, and none could be told
    said = past.shown(["a"])
    assert said["in"] == [KITCHEN, HALL, STUDY, STORE]
    assert [len(r) for r in said["rows"]] == [2, 6, 6, 6]
    assert [r[5] for r in said["rows"][1:]] == [[0, 1, -1, -1], [-1, 1, 2, 3], [-1, -1, -1, -1]]
    assert said["rows"][1][:5] == ["m", "t", [], None, []] and said["rows"][2][3:5] == ["walk", ["a"]]
    past.moved()                                                       # a cloud goes, the rooms stay
    assert [r[5] for r in past.shown(["a"])["rows"][1:]] == [r[5] for r in said["rows"][1:]]


def test_a_second_of_before_rooms_were_noted_says_so():
    """Five values, not six: the page then says that nobody noted in which room it was."""
    past = Past()
    past.restore(["a"], [(1, ["m", "z"]), (2, ["m", "z", [], "walk", ["a"]]), (3, ["m", "z", [], None, [], ["", HALL]]),
                         (4, ["s", "0"])], [])
    assert [len(r) for r in past.shown(["a"])["rows"]] == [5, 5, 6, 2] and past.shown(["a"])["in"] == [HALL]


def test_joined_rooms_are_one_when_somebody_looks_back():
    now = {KITCHEN: HALL}
    past = Past()
    past.second(1, "moving", False, {}, rooms=(KITCHEN, HALL, STUDY))
    past.second(2, "moving", False, {}, rooms=("", HALL, KITCHEN))
    said = past.shown([], now=lambda r: now.get(r, r))
    assert (said["in"], [r[5] for r in said["rows"]]) == ([HALL, STUDY], [[0, 1, -1, -1], [-1, 0, -1, -1]])
    assert past.shown([])["in"] == [KITCHEN, HALL, STUDY]              # what was noted stays


def test_lines_of_one_device_are_one_row_when_somebody_looks_and_two_again_when_they_are_taken_apart():
    past = Past()
    past.second(1, "moving", False, {"router": .2, "d2": .9, "d3": .5}, still=["d2", "d3"], rooms=("",))
    past.second(2, "moving", False, {"d2": .8, "d3": .9})
    past.second(3, "still", False, {"d3": .1})
    bound = {"d2": "router"}
    said = past.shown(["router", "d3"], lambda k: bound.get(k, k))
    assert said["keys"] == ["router", "d3"]
    assert [r[1] for r in said["rows"]] == [letter(.9) + letter(.5), letter(.8) + letter(.9), "-" + letter(.1)]
    assert said["rows"][0][4] == ["router", "d3"] and said["events"][0]["lines"] == ["router", "d3"]
    apart = past.shown(["router", "d2", "d3"])
    assert [r[1] for r in apart["rows"]] == [letter(.2) + letter(.9) + letter(.5), "-" + letter(.8) + letter(.9), "--" + letter(.1)]
    assert apart["events"][0]["lines"] == ["d2", "d3"]


def test_what_came_back_with_a_wrong_clock_is_read_again():
    """The Pi begins at the time at which it was switched off, so what was hours ago seems to be of just now. When
    somebody sets the clock it is read again, and what had come back before goes."""
    past = Past()
    old = {"much": False, "speed": None, "lines": ["a"], "room": ""}
    for at in (100, 101):
        past.second(at, "moving", False, {"a": .9}, rooms=(HALL,))
    past.restore(["a"], [(90, ["m", "z", [], None, [], [STUDY]])], [{**old, "at": 90, "lasts": 1, "in": STUDY}])
    assert [e["in"] for e in past.events()] == [HALL, STUDY] and len(past.shown([])["rows"]) == 12
    past.second(102, "moving", False, {"a": .9}, rooms=(HALL,))
    past.restore(["a"], [(97, ["m", "z", [], None, [], [KITCHEN]])], [{**old, "at": 97, "lasts": 1, "in": KITCHEN},
                                                                      {**old, "at": 100, "lasts": 2, "in": HALL}])
    assert [(e["in"], e["lasts"]) for e in past.events()] == [(HALL, 3), (KITCHEN, 1)]
    assert [r[0] for r in past.shown([])["rows"]] == ["m", "-", "-", "m", "m", "m"]
    past.restore([], [], [])                                           # nothing is of the last day
    assert [e["in"] for e in past.events()] == [HALL] and len(past.shown([])["rows"]) == 3
    past.second(103, "still", False, {})
    assert past.events()[0]["ago"] == 3


def test_the_part_tells_the_page_what_was_and_forgets_it_with_off(tmp_path):
    lab = sw.world(tmp_path, "room", seed=3)
    lab.signals.says = invented
    assert lab.ask("motion", "on").ok and lab.ask("motion", "past").data["events"] == []
    lab.run(70)
    sw.people(lab, 1, "room")
    lab.run(15)
    said = lab.ask("motion", "past").data
    assert 80 <= len(said["rows"]) <= 86 and said["keys"][0] == "router"
    assert said["events"] and said["events"][0]["on"] and said["events"][0]["ago"] <= 16
    assert set(lab.ask("motion", "past", events=True).data) == {"events", "in", "names"}
    json.dumps(said)
    lab.ask("motion", "off")
    assert lab.ask("motion", "past").data == {}
    assert lab.ask("motion", "on").ok and lab.ask("motion", "past").data["events"] == []


def test_the_quick_values_have_the_counted_waves_and_how_each_device_looks(tmp_path):
    lab = sw.world(tmp_path, "room", seed=3)
    lab.signals.says = invented
    lab.ask("motion", "on")
    first, *_, last = lab.watch("motion", 30)[-40:]
    assert set(last["prints"]) == set(last["chain"]) and all(len(p) == 52 for p in last["prints"].values())
    assert len(set(last["prints"].values())) == len(last["prints"]), "no two look alike"
    assert all(last["chain"][k][5] > row[5] for k, row in first["chain"].items() if k in last["chain"])
    assert last["whose"] is None, "this board names every receipt"


def test_the_real_chain_counts_its_waves_and_draws_them():
    import numpy as np

    from core.radio.signals.mind import Chain
    from core.radio.signals.rows import Row
    rng, chain = random.Random(1), Chain()
    chain.who({"d1": {"kind": "fixed", "at": "router"}})
    still = 30 * np.exp(1j * np.linspace(0, 3, 52)) * np.linspace(.3, 1, 52)
    said = {}
    for look in range(1, 90):
        rows = []
        for n in range(5):
            h = still * np.exp(1j * rng.uniform(0, 6.28)) + np.random.default_rng(look * 9 + n).normal(size=52)
            iq = np.column_stack((h.real, h.imag)).round().clip(-127, 127).astype(np.int8).tobytes()
            rows.append(Row(look / 2 - .4 + n * .08, "d1", "d", -60, 40, 0, iq, 11))
        said = chain.look(rows, look / 2)
    assert said["lines"]["d1"]["heard"] == 89 * 5
    drawn = said["prints"]["d1"]
    assert len(drawn) == 52 and sorted((min(drawn), max(drawn))) == [min(drawn), "z"]


def test_when_the_devices_stand_elsewhere_only_the_clouds_of_before_go():
    past = Past()
    cloud = {"x": .5, "y": 0, "rx": .1, "ry": .1, "turn": 0, "heat": 1}
    for at in range(3):
        past.second(at, "moving", True, {"a": 1.0}, [cloud], "walk")
    past.moved()
    said = past.shown(["a"])
    assert past.map == 1 and said["rows"] == [["M", "z", [], "walk", [], [-1, -1, -1, -1]]] * 3
    assert len(said["events"]) == 1
    past.elsewhere()
    assert past.map == 2 and past.shown(["a"]) == {"keys": ["a"], "rows": [], "in": [], "events": []}


def test_a_device_that_is_put_elsewhere_makes_the_picture_a_new_one(tmp_path):
    lab = sw.world(tmp_path, "flat")
    lab.ask("motion", "on")
    lab.run(20)
    before = lab.view("motion")["map"]["n"]
    key = next(p["key"] for p in lab.view("motion")["map"]["points"] if p["kind"] == "fixed")
    assert lab.ask("motion", "put", key=key, x=.5, y=.5).ok
    lab.run(2)
    assert lab.view("motion")["map"]["n"] == before + 1


def test_a_phone_is_no_line_that_trembles(tmp_path):
    lab = sw.world(tmp_path, "flat", phones=2)
    lab.ask("motion", "on")
    lab.run(30)
    sw.people(lab, 1, "flat", phones=True)
    keys = [p["key"] for p in lab.view("motion")["map"]["points"]]
    phones = [i for i, p in enumerate(lab.view("motion")["map"]["points"]) if p["kind"] == "phone"]
    rows = [p["waves"]["rows"][0] for p in lab.watch("motion", 30)]
    assert phones and all(row[i] is None for row in rows for i in phones if len(row) == len(keys))
    assert any(v and v > 1 / 3 for row in rows for v in row)
