# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The stand-in for the box with rooms fits the table of fields in every scene, and it behaves: the page Radar
is built on it, and the real program is held against the same table later (``house_fields.py``)."""
from __future__ import annotations

import copy
import json

import pytest

from tests.radio.house_fields import FIELDS, HOUR, LOG, ORDERS, PAST, PLAN, PULSE, faults, rules
from tests.radio.house_stand_in import BED, HALL, KITCHEN, LIVING, SCENES, STUDY, House, attach

ALL = [str(n) for n in range(1, 32)]


def checked(house, name=""):
    """Everything that a page can get from it, held against the table."""
    view, pulse, plan = house.view(), house.pulse(), house.ask("plan").data
    found = faults(view) + faults(plan, PLAN, "plan") + faults(house.last_hour(), HOUR, "hour") \
        + (faults(pulse, PULSE, "pulse") if pulse else []) + rules(view, plan, pulse)
    assert not found, (name, found[:5])
    json.dumps([view, pulse, plan])
    return view


@pytest.mark.parametrize("name", list(SCENES))
def test_every_scene_fits_the_table(name):
    checked(House().scene(name), name)


def test_there_is_a_scene_for_every_state_of_the_page_and_an_order_for_every_verb():
    assert set(ALL) <= {n.rstrip("bcde") for n in SCENES}
    assert [v for v in ORDERS if not House().knows(v)] == []


def test_the_table_finds_what_is_missing_unknown_or_of_another_kind():
    view = House().view()
    for spoil, said in ((lambda v: v["rooms"]["list"][0].pop("help"), "view.rooms.list[0].help is missing"),
                        (lambda v: v["rooms"].update(watch=[]), "view.rooms.watch is not in the table"),
                        (lambda v: v["lit"].update(named=None), "view.lit.named: None is not room | ''"),
                        (lambda v: v["ago"].update(Kitchen=4), "view.ago: 'Kitchen' is no room"),
                        (lambda v: v.pop("question"), "view.question is missing"),
                        (lambda v: v["map"]["points"][0]["one"].pop("by"), "view.map.points[0].one.by is missing")):
        wrong = copy.deepcopy(view)
        spoil(wrong)
        assert said in faults(wrong), said
    wrong = copy.deepcopy(view)
    wrong["rooms"]["box"], wrong["map"]["points"][1]["name"] = "Hall", "02:00:00:00:00:01"
    assert [f[:12] for f in rules(wrong)] == ["rooms.box is", "view: an add"]
    assert len({f.path for f in FIELDS}) == len(FIELDS)


def test_a_new_name_is_everywhere_and_undo_takes_back_only_what_the_page_had_set():
    h = House().scene("2")
    stamp = h.view()["plan"]["stamp"]
    assert h.ask("room_name", id=KITCHEN, name="  Cooking,  corner ").words == "It is called Cooking corner now."
    v = checked(h)
    assert v["where"].startswith("Cooking corner, likely.") and v["rooms"]["now"]["room"] == "Cooking corner"
    assert [p["room"] for p in v["map"]["points"] if p["in"] == KITCHEN] == ["Cooking corner"]
    assert v["plan"]["stamp"] != stamp and h.last_hour()["names"][KITCHEN] == "Cooking corner"
    no = h.ask("room_name", id=KITCHEN, name="Kitchen", was="Kitchen")
    assert (no.ok, no.words) == (False, "It was changed somewhere else meanwhile.")
    assert h.ask("room_name", id=KITCHEN, name="Kitchen", was="Cooking corner").ok
    taken = h.ask("room_name", id=KITCHEN, name="hall")
    assert not taken.ok and taken.data == {"join": HALL} and "already" in taken.words
    assert not h.ask("room_name", id=KITCHEN, name="On a shelf").ok and not h.ask("room_name", id=KITCHEN, name=" , ").ok


@pytest.mark.parametrize("name, tells, word, small", [
    ("5", "here", "Movement in Study", ""), ("5b", "elsewhere", "Movement elsewhere", "Kitchen, likely"),
    ("5c", "unsure", "Movement", "It cannot say in which room."), ("5d", "likely", "Movement", "Not sure in which room. It may be Study."),
    ("5e", "elsewhere", "Movement elsewhere", "Not sure: Hall or Living room."),
    ("21", "all", "Movement now", "It cannot tell your rooms apart yet, so every movement is told."), ("2", "", "", "")])
def test_what_is_told_while_a_room_is_watched(name, tells, word, small):
    h = House().scene(name)
    rooms = checked(h)["rooms"]
    assert (rooms["tells"], rooms["tells_say"]["word"], rooms["tells_say"]["small"]) == (tells, word, small)
    if name == "5d":
        h.ask("watch_rooms", ids=[STUDY], likely=True)
        assert checked(h)["rooms"]["tells_say"]["word"] == "Movement, perhaps in Study"
    h.goes("")
    assert h.view()["rooms"]["tells_say"]["word"] == ("Quiet" if tells else "")


def test_a_room_with_something_in_it_asks_first_and_comes_back_with_all_of_it():
    h = House().scene("5b")
    asks = h.ask("room_gone", id=KITCHEN, sure=False)
    assert not asks.ok and asks.data["ask"].startswith("Delete Kitchen? 2 devices will stand in no room.")
    assert h.ask("room_gone", id=KITCHEN, sure=True).words == "Kitchen is deleted."
    v = checked(h)
    assert v["lit"]["named"] == "" and v["where"].startswith("Near the line to Speaker"), "movement there lights nothing"
    assert [(g["name"], g["into"]) for g in v["rooms"]["gone"]] == [("Kitchen", "")] and KITCHEN not in h.ask("plan").data["rooms"]
    assert h.ask("room_back", id=KITCHEN).ok and checked(h)["lit"]["named"] == KITCHEN
    assert h.ask("room_gone", id=STUDY, sure=True).words == "Study is deleted, so the whole home is told again."
    v = checked(h)
    assert v["rooms"]["watched"] == [] and v["rooms"]["box_id"] == "" and v["question"]["id"] == "box-room"
    assert not h.ask("room_gone", id=LIVING, sure=True).ok, "an extra ear stands there"


def test_a_joined_room_is_the_other_one_and_can_be_taken_apart():
    h = House().scene("2")
    assert h.ask("room_join", id=KITCHEN, into=HALL).data["ask"].startswith("Put Kitchen into Hall?")
    assert h.ask("room_join", id=KITCHEN, into=HALL, sure=True).ok
    v = checked(h)
    assert v["lit"] == {"named": HALL, "also": []} and v["rooms"]["gone"][0]["into"] == "Hall"
    assert {p["name"] for p in v["map"]["points"] if p["in"] == HALL} == {"Router", "Lamp by the door", "Speaker"}
    assert h.ask("room_back", id=KITCHEN).ok and checked(h)["lit"]["named"] == KITCHEN


def test_the_plan_counts_its_changes_and_two_pages_lose_nothing():
    h = House().scene("1")
    rev = h.ask("plan").data["rev"]
    a = h.ask("plan_put", rev=rev, rooms={KITCHEN: ["f1", 11, 0, 6, 4]})
    assert a.data == {"rev": rev + 1} and checked(h)["plan"]["rev"] == rev + 1
    b = h.ask("plan_put", rev=rev, things={"d3": [HALL, .5, .5]})
    assert b.ok and b.data["other"] is True and b.data["rooms"][KITCHEN][1] == 11 and b.data["things"]["d3"] == [HALL, .5, .5]
    no = h.ask("plan_put", rev=rev + 2, rooms={KITCHEN: ["f1", 10, 0, 6, 4]}, was={"rooms": {KITCHEN: ["f1", 9, 0, 6, 4]}})
    assert not no.ok and no.data["rooms"][KITCHEN][1] == 11
    assert h.ask("plan_put", rev=rev + 2, rooms={KITCHEN: ["f1", 10, 0, 6, 4]}, was={"rooms": {KITCHEN: ["f1", 11, 0, 6, 4]}}).ok
    for wrong in ({"rooms": {KITCHEN: ["f1", 0, 0, 1, 4]}}, {"rooms": {"r000000": ["f1", 0, 0, 4, 4]}}, {"floors": [["f2", "Up"]]},
                  {"things": {"d99": [HALL, .1, .1]}}, {"things": {"d3": [HALL, 1.1, .1]}}):
        assert not h.ask("plan_put", rev=rev + 3, **wrong).ok, wrong
    old = h.ask("plan_back", rev=rev + 3).data
    assert old["after"] is True and old["rooms"][KITCHEN][1] == 10 and old["things"]["d3"] == [HALL, .86, .5]
    again = h.ask("plan_back", rev=old["rev"], forth=True).data
    assert again["things"]["d3"] == [HALL, .5, .5] and again["after"] is False and h.view()["plan"]["rev"] == again["rev"]


def test_a_guess_is_nobodys_plan_until_the_first_change_carries_all_of_it():
    h = House().scene("23")
    guess = h.ask("plan").data
    assert guess["guess"] is True and len(guess["rooms"]) == 5 and max(x + w for _, x, _, w, _ in guess["rooms"].values()) <= 14
    assert not h.ask("plan_put", rev=0, rooms={KITCHEN: ["f1", 0, 0, 4, 4]}).ok
    assert h.ask("plan_put", rev=0, floors=guess["floors"], rooms=guess["rooms"]).data == {"rev": 1}
    v = checked(h)
    assert v["plan"]["guess"] is False and v["question"] is None


def test_another_page_changes_the_plan_while_this_one_edits():
    h = House().scene("28")
    a = h.ask("plan_put", rev=h.view()["plan"]["rev"], rooms={KITCHEN: ["f1", 12, 0, 6, 4]})
    assert a.data["other"] is True and a.data["rooms"][KITCHEN][1] == 12 and a.data["rooms"][BED][1] == 8


def test_what_cannot_be_saved_is_not_changed():
    h = House().scene("27")
    before = h.view()
    for verb, args in (("room_name", {"id": HALL, "name": "Hallway"}), ("room_gone", {"id": BED, "sure": True}), ("room_add", {"name": "Attic"}),
                       ("plan_put", {"rev": 14, "rooms": {BED: None}}), ("room", {"key": "d3", "id": BED}), ("more", {"key": "d3", "on": True}),
                       ("watch_rooms", {"ids": [STUDY], "likely": False}), ("one_apart", {"key": "router"})):
        a = h.ask(verb, **args)
        assert (a.ok, a.words) == (False, "It could not be saved. The card may be full."), verb
    assert h.view() == before
    h.saves = True
    assert h.ask("room_name", id=HALL, name="Hallway").ok


def test_a_bound_device_is_one_row_and_its_lines_stay_underneath():
    h = House().scene("15")
    rows = [p["key"] for p in h.view()["map"]["points"]]
    assert "d11" not in rows and "d13" in rows and len(h.pulse()["waves"]["rows"][0]) == len(rows)
    a = h.ask("one_yes", id="a7")
    assert a.data["key"] == "d2" and a.words == "Repeater is one device now, with 2 lines."
    v = checked(h)
    [p] = [p for p in v["map"]["points"] if p["key"] == "d2"]
    assert [(x["key"], x["band"], x["stands"]) for x in p["one"]["lines"]] == [("d2", "2.4", True), ("d13", "5", False)]
    assert v["alike"] == [] and v["watch"]["say"] == "Watching all 9 devices"
    assert h.ask("one_undo", n=a.data["n"]).ok and checked(h)["alike"][0]["keys"] == ["d2", "d13"]
    assert h.ask("one_apart", key="router").ok and {"router", "d11"} <= {p["key"] for p in checked(h)["map"]["points"]}
    assert not h.ask("one_undo", n=99).ok


def test_binding_asks_only_when_it_must():
    h = House().scene("24")
    a = h.ask("one", keys=["d2", "d13"])
    assert (a.ok, a.data["ask"], a.data["rooms"]) == (False, "rooms", [LIVING, HALL]) and "One device has one room." in a.data["say"]
    assert h.ask("one", keys=["d2", "d13"], room=HALL).ok and [p["room"] for p in checked(h)["map"]["points"] if p["key"] == "d2"] == ["Hall"]
    b = House().scene("25").ask("one", keys=["router", "d2"])
    assert (b.ok, b.data["ask"], b.data["rooms"]) == (False, "two", [])


def test_a_walk_from_its_first_room_to_what_it_has_shown():
    h = House().scene("6")
    ids = [h.ask("room_add", name=n).data["id"] for n in ("Kitchen", "Hall")]
    assert h.ask("walk", rooms=[ids[0], "Hall", "New room"]).ok and len(checked(h)["rooms"]["walk"]["rooms"]) == 3
    for room in ids * 2:
        assert h.ask("walk_in", room=room, ago=0).ok
        assert checked(h)["rooms"]["walk"]["in"] == room and h.pulse()["rooms"]["in"] == room
    assert h.ask("walk_back").ok and h.ask("walk_in", room=ids[1]).ok and h.ask("walk_done").ok
    v = checked(h)
    assert v["rooms"]["walk"] is None and [r["id"] for r in v["rooms"]["proof"]["rooms"]] == ids
    assert [r["walk"] for r in v["rooms"]["list"]] == [True, True, False] and v["rooms"]["list"][2]["word"] == "not walked"


def test_an_interrupted_walk_can_go_on_be_finished_or_be_dropped():
    h = House().scene("19")
    v = checked(h)
    assert v["question"]["id"] == "draft" and v["rooms"]["draft"]["on"] is True and [r["n"] for r in v["rooms"]["draft"]["rooms"]] == [2, 2, 2, 1, 0]
    no = h.ask("walk", rooms=[KITCHEN, HALL])
    assert not no.ok and no.data == {"ask": v["rooms"]["draft"]["say"], "on": True}
    assert h.ask("answer", id="draft", yes=True).ok and checked(h)["rooms"]["walk"]["rooms"][0]["n"] == 2
    away = House().scene("19b")
    assert not away.ask("walk_more", do="on").ok and away.ask("walk_more", do="finish").ok and checked(away)["rooms"]["proof"]["ok"]


def test_the_box_carried_and_back():
    h = House().scene("2")
    a = h.ask("box_room", id=KITCHEN, carried=True)
    assert a.words == "The box stands in Kitchen now. What it learned in Study waits." and checked(h)["lit"]["named"] == ""
    assert h.ask("box_room", undo=True).ok and checked(h)["lit"]["named"] == KITCHEN
    assert not h.ask("box_room", undo=True).ok
    assert h.ask("room", key="box", id=HALL).ok and checked(h)["rooms"]["box"] == "Hall" and h.view()["rooms"]["proof"], "the room was wrong"


def test_a_new_place_shows_no_name_of_another_home_before_somebody_says_so():
    h = House().scene("18")
    v = checked(h)
    assert v["rooms"]["home"] == {"id": "", "new": True} and v["rooms"]["list"] == [] and "Kitchen" not in json.dumps([v["map"], h.ask("plan").data])
    a = h.ask("answer", id="home", yes=True)
    assert a.data["rooms"][0] == "Living room" and len(checked(h)["rooms"]["list"]) == 5
    other = House().scene("18")
    assert other.ask("answer", id="home", yes=False).ok and checked(other)["rooms"]["home"]["new"] is False
    assert other.ask("room_add", name="Lab").ok and [r["name"] for r in checked(other)["rooms"]["list"]] == ["Lab"]


def test_a_question_that_was_put_away_does_not_come_again():
    h = House().scene("4")
    assert h.view()["question"]["id"] == "walk" and not h.ask("answer", id="plan", yes=False).ok
    assert h.ask("answer", id="walk", yes=False).ok and h.view()["question"] is None


def test_the_past_names_rooms_only_when_somebody_had_walked_then():
    at = {"keys": ["router", "d5"], "rows": [["s", "11"], ["m", "1Z", [], None, []], ["m", "1Z"]], "events": [{"ago": 20, "lasts": 21, "on": True, "lines": ["d5"]}]}
    out = {n: House().scene(n).over_past(at) for n in ("2", "4", "17b")}
    assert all(faults(d, PAST) == [] for d in out.values())
    assert [[r[5:] for r in d["rows"]] for d in out.values()] == [[[], [[0, 1, -1, -1]]] + [[[0, 1, -1, -1]]], [[], [[-1] * 4], [[-1] * 4]], [[], [], []]]
    assert [d["events"][0]["in"] for d in out.values()] == [KITCHEN, "", ""] and out["2"]["in"] == [KITCHEN, HALL]
    record = {"parts": [{"at": round(House().zero) - 3, "keys": ["d5"], "rows": [["m", "Z"]] * 3}], "events": []}
    parts = [House().scene(n).over_record(record)["parts"][0] for n in ("2", "4", "17b")]
    assert [(p.get("in"), p.get("who"), p.get("also")) for p in parts] == [([KITCHEN, HALL], "000", "1--1--1"), ([], "", ""), (None, None, None)]


def test_over_the_real_radar_it_is_the_same_home(tmp_path):
    """The Sonar, the waves, the word and the strip are those of the real part, the rooms those of the stand-in."""
    lab = attach(House(), tmp_path, "2", lived=40)
    lab.engine.watch("motion")
    lab.run(1)
    view, pulse = lab.view("motion"), lab.engine.pulses["motion"]
    plan, past = lab.ask("motion", "plan").data, lab.ask("motion", "past").data
    assert faults(view) + faults(pulse, PULSE) + faults(plan, PLAN) + faults(past, PAST) + rules(view, plan, pulse) == []
    assert view["now"] == "moving" and view["where"] == "Kitchen, likely. Or Hall."
    [speaker] = [p for p in view["map"]["points"] if p["name"] == "Speaker"]
    assert speaker["key"] == "d5" and speaker["in"] == KITCHEN and pulse["waves"]["rows"][0][view["map"]["points"].index(speaker)] > 1 / 3
    assert [(e["in"], e["on"]) for e in past["events"][:2]] == [(KITCHEN, True), (HALL, False)] and past["rows"][-1][5][:2] == [0, 1]
    assert lab.ask("motion", "room_name", id=KITCHEN, name="Cooking corner").ok
    assert lab.view("motion")["where"] == "Cooking corner, likely. Or Hall."
    log = lab.house.over_log({"events": []}, lab.time - 86400, lab.time)
    assert faults(log, LOG) == [] and len(log["events"]) == 9
    lab.ask("motion", "off")
    off = lab.view("motion")
    assert faults(off) + rules(off, lab.ask("motion", "plan").data) == [] and off["now"] == "off" and len(off["rooms"]["list"]) == 5
