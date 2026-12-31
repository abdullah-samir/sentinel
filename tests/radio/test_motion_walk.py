# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The walk through the rooms, as somebody does it with a phone in one hand, and what is seen
afterwards. The arithmetic has tests of its own; here the lines are simply louder in his room."""
import json
import random
from dataclasses import replace

import pytest

from core.radio import places
from core.radio.motion_rooms import Guess, Level, Proof, Rooms
from core.radio.motion_walk import (FORGOTTEN_S, LATE_S, QUIET_S, RoomWalk, offered, seconds_ago)
from core.radio import motion_words as words
from core.radio.part_motion import MotionPart
from tests.radio.helpers import Lab
from tests.radio.simrooms import ROOMS, Home

STRENGTHS = {"a": -50, "b": -60, "c": -70}
HOMES = {"a": "Kitchen", "b": "Lab", "c": "Hall"}


class Alone:
    """A walk without a radar: one line in each of three rooms, one second after the other."""

    def __init__(self, walk=None, clear=12.0):
        self.walk, self.at, self.clear, self.rng = walk or RoomWalk(), 100.0, clear, random.Random(5)

    def run(self, seconds, room="", box="Hall"):
        for _ in range(seconds):
            self.at += 1
            self.walk.second(self.at, bool(room), {
                k: Level(-40 + self.clear * (r == room) + self.rng.gauss(0, 1.5), -60.0, -36.0, 4.0)
                for k, r in HOMES.items()}, HOMES, box)
        return self

    def goes(self, room, seconds=12, late=0.0):
        assert self.walk.enter(room, self.at, late)
        return self.run(seconds, room)

    def whole(self, rounds=3):
        assert self.walk.begin(ROOMS, self.at, "") == ""
        for _ in range(rounds):
            for room in ROOMS:
                self.goes(room)
        return self

    def done(self, net="02:00:00:00:00:01"):
        return self.walk.finish(self.at, 5000.0, net, STRENGTHS)


@pytest.fixture
def walked():
    alone = Alone().whole()
    assert alone.done() == ""
    return alone


# --------------------------------------------------------------------------- the walk alone
def test_a_walk_teaches_and_afterwards_the_room_is_named(walked):
    proof = walked.walk.rooms.proof
    assert proof.limit is not None and proof.right > proof.always
    for room in ROOMS:
        walked.run(12, room)
        assert walked.walk.guess("").room == room
    walked.run(3)
    assert walked.walk.guess("") is None                       # nothing moves


def test_it_never_names_a_room_when_the_rooms_cannot_be_told_apart():
    alone = Alone(clear=0.0).whole()
    assert alone.done() == ""
    said = alone.walk.view("", HOMES, [], "", True, False, True)
    assert said["proof"]["ok"] is False and "tell your rooms apart, so it names none" in said["proof"]["then"]
    for room in ROOMS:
        alone.run(12, room)
        assert alone.walk.guess("") is None
    assert not alone.walk.view("", HOMES, [], "", True, False, True)["unsure"]     # as without a walk


def test_a_tap_counts_from_the_touch_also_when_it_came_late():
    alone = Alone()
    alone.walk.begin(ROOMS, alone.at, "")
    alone.goes("Kitchen", 10).run(8, "Lab")                    # he is in the Lab, his tap is on the way
    alone.goes("Lab", 6, late=8.0)
    alone.walk.pause(alone.at)
    looks = {v[0].room: [at for piece in v for at, _ in piece.looks]
             for v in alone.walk.rooms._walk.visits()}
    assert max(looks["Kitchen"]) <= 110 - 2 and set(looks) == {"Kitchen", "Lab"}


def test_a_tap_is_never_older_than_it_may_be_nor_than_the_one_before():
    assert [seconds_ago(x) for x in (3, 99, -5, None, "7", float("nan"), True)][:4] \
        == [3.0, LATE_S, 0.0, 0.0]
    assert all(0 <= seconds_ago(x) <= LATE_S for x in ("7", float("nan"), True, [], 1e300))
    alone = Alone()
    alone.walk.begin(ROOMS, alone.at, "")
    alone.goes("Kitchen", 3)
    alone.walk.enter("Lab", alone.at, 14.0)                    # that would be before the Kitchen
    assert alone.walk.rooms._walk.taps[-1].begun == 100.0


def test_a_tap_by_mistake_is_taken_back():
    alone = Alone()
    alone.walk.begin(ROOMS, alone.at, "")
    alone.goes("Kitchen", 8)
    alone.walk.enter("Hall", alone.at)
    assert alone.walk.back(alone.at)
    alone.run(8, "Kitchen")
    alone.goes("Lab")
    assert alone.walk.rooms.visits == {"Kitchen": 1, "Lab": 0, "Hall": 0}
    assert RoomWalk().back(0.0) is False


def test_a_visit_in_which_too_little_moved_is_told():
    alone = Alone()
    alone.walk.begin(ROOMS, alone.at, "")
    alone.walk.enter("Kitchen", alone.at)
    alone.run(12).goes("Lab")                                  # he stood still in the Kitchen
    said = alone.walk.view("", HOMES, [], "", False, False, True)["walk"]
    assert "Too little was noticed in Kitchen" in said["say"]
    alone.goes("Hall")
    assert "Too little" not in alone.walk.view("", HOMES, [], "", False, False, True)["walk"]["say"]


def test_whoever_leaves_after_a_moment_hears_nothing_of_it():
    alone = Alone()
    alone.walk.begin(ROOMS, alone.at, "")
    alone.goes("Kitchen", 3)
    alone.walk.enter("Lab", alone.at)
    assert alone.walk.missed == ""


def test_a_phone_that_was_put_away_does_not_go_on_teaching():
    alone = Alone().whole(1)
    alone.run(int(QUIET_S) + 200, "Kitchen")                   # he sat down and forgot about it
    assert alone.walk.rooms.room == "" and alone.walk.walking
    last = alone.walk.rooms._walk.taps[-1]
    assert last.room == "Hall" and len(last.looks) <= 60       # two minutes of it at most
    assert not alone.walk.left_alone(alone.at)
    alone.run(int(FORGOTTEN_S - QUIET_S))
    assert alone.walk.left_alone(alone.at)


def test_giving_up_leaves_everything_as_it_was(walked):
    before = json.dumps(walked.walk.written(), sort_keys=True)
    walked.walk.begin(ROOMS, walked.at, "")
    walked.goes("Kitchen")
    walked.walk.stop()
    assert json.dumps(walked.walk.written(), sort_keys=True) == before
    walked.run(12, "Lab")
    assert walked.walk.guess("").room == "Lab"


def test_a_second_walk_adds_to_the_first_one_and_one_with_other_lines_replaces_it(walked):
    first = len(walked.walk.rooms.written()["looks"])
    walked.whole(2)
    assert walked.done() == "" and len(walked.walk.rooms.written()["looks"]) > first
    walked.walk.begin(ROOMS, walked.at, "1 2")
    assert not walked.walk.taught
    walked.walk.stop()
    assert walked.walk.taught and walked.walk.by == ""


def test_a_walk_that_is_too_short_says_what_is_missing_and_goes_on():
    alone = Alone().whole(1)
    assert "once more" in alone.done() and alone.walk.walking
    assert not alone.walk.enough


# --------------------------------------------------------------------------- does it still count?
def test_after_a_new_start_it_waits_until_the_strengths_say_that_it_is_the_same_place(walked):
    net, stored = walked.walk.net, json.loads(json.dumps(walked.walk.written()))
    again = Alone(RoomWalk(stored))
    assert again.walk.check(net, {"a": -50}) == ""             # one is not enough
    again.run(12, "Kitchen")
    assert again.walk.guess("") is None
    assert again.walk.check(net, {"a": -52, "b": -58, "z": -40}) == "same"
    again.run(12, "Kitchen")
    assert again.walk.guess("").room == "Kitchen" and again.walk.box_room == "Hall"
    moved = RoomWalk(stored)
    assert moved.check(net, {"a": -65, "b": -45, "c": -70}) == "moved"
    assert not moved.taught and moved.written() == {}
    assert "was moved" in moved.view("", HOMES, [], "", False, False, True)["say"]


def test_in_another_network_nobody_uses_it_and_it_is_not_lost(walked):
    walk = RoomWalk(walked.walk.written())
    assert walk.check("02:00:00:00:00:99", STRENGTHS) == "" and walk.here is None and walk.taught
    other = walk.view("", HOMES, [], "", False, False, True, "02:00:00:00:00:99")
    assert other["proof"] is None and other["say"] == words.WALK_INVITE
    assert walk.view("", HOMES, [], "", False, False, True, walk.net)["proof"]["ok"]
    assert walk.check(walk.net, STRENGTHS) == "same"


def test_with_other_lines_it_says_why_it_names_no_room(walked):
    walked.run(12, "Kitchen")
    assert walked.walk.guess("1") is None
    said = walked.walk.view("", HOMES, [], "1", True, False, True, walked.walk.net)
    assert said["say"] == words.WALK_OTHER_LINES and not said["unsure"]


@pytest.mark.parametrize("stored", [
    None, [], "x", 7, {"rooms": 5}, {"rooms": {"looks": [[1, 2]]}, "strengths": [1]},
    {"net": 5, "by": None, "strengths": {"a": "x", "b": True, "c": 40}, "rooms": {"ears": "x"}}])
def test_a_damaged_file_teaches_nothing(stored):
    walk = RoomWalk(stored)
    assert not walk.taught and walk.strengths == {} and walk.written() == {}
    assert walk.check("x", STRENGTHS) == "" and walk.guess("") is None


def test_a_box_that_is_moved_in_another_network_does_not_lose_the_walk_at_home(walked):
    home, other = walked.walk.net, "02:00:00:00:00:99"
    walk = RoomWalk(walked.walk.written())
    walk.check(other, STRENGTHS)
    assert walk.box_moved() is False and walk.taught           # nothing to write either
    assert walk.view("", HOMES, [], "", False, False, True, other)["say"] == words.WALK_INVITE
    walk.begin(ROOMS, 0.0, "")
    assert walk.box_moved() is False and walk.taught and not walk.walking      # that walk is over
    assert walk.check(home, STRENGTHS) == "same" and walk.box_moved() and not walk.taught


def test_a_phone_that_begins_to_be_carried_during_the_walk_does_not_count():
    alone = Alone()
    alone.walk.begin(ROOMS, alone.at, "")
    for i in range(3):
        for room in ROOMS:
            alone.goes(room)
        alone.walk.second(alone.at, False, {}, {}, "", ["a"] if i == 1 else [])
    assert alone.done() == ""
    assert {k for *_, much in alone.walk.rooms.written()["looks"] for k in much} == {"b", "c"}


# --------------------------------------------------------------------------- words
def test_the_names_that_are_offered():
    stand = {"d1": "Lab", "d2": "Pantry", "d3": "Lab", "d4": ""}
    names = offered(stand, "Hall", ["pantry", "Attic"])
    assert names[:4] == ["Lab", "Pantry", "Hall", "Attic"]
    assert len({n.casefold() for n in names}) == len(names) and "Kitchen" in names


@pytest.mark.parametrize("place, room", [
    ("Kitchen", "Kitchen"), ("kitchen, On a shelf", "Kitchen"), ("on a shelf", ""), ("", ""),
    ("Cupboard, room 2", "Room 2"), ("Sewing room, by the window", "Sewing room"), (None, "")])
def test_the_room_of_a_place(place, room):
    assert places.room_of(place) == room


@pytest.mark.parametrize("share, said", [
    (1.0, "nearly always"), (.75, "about three quarters"), (.5, "about half"), (.33, "a third"),
    (.22, "a quarter"), (.1, "only now and then"), (0, "only now and then")])
def test_how_often_it_speaks_is_never_made_to_sound_more(share, said):
    assert said in words.often(share)


def test_the_result_stands_beside_chance_and_says_what_follows():
    proof = Proof(31, 45, 16, "Living room", .7, 22, 18, {"Kitchen": (9, 12)})
    said, follows = words.proved(proof)
    assert said == "Right in 31 of 45 looks of your walk. Always saying Living room would be right in 16."
    assert follows == "From now on it names a room when it is sure, about half of the time."
    assert "18 of 22" in words.when_sure(proof) and "always one room: 16" in words.proved_short(proof)
    assert "After so few visits" in words.when_sure(proof)
    assert "few visits" not in words.when_sure(replace(proof, visits=21))
    none = Proof(17, 45, 16, "Lab", None, 0, 0, {}, visits=20)
    assert "cannot tell your rooms apart" in words.proved(none)[1] and words.when_sure(none) == ""
    short = words.proved(replace(none, visits=9))[1]           # that proves nothing about the box
    assert "not enough" in short and "Another walk" in short and "cannot" not in short


def test_the_second_room_is_told_only_when_it_is_close():
    assert words.likely(Guess("Lab", .6, "Hall", .3)) == "Lab, likely, or Hall."
    assert words.likely(Guess("Lab", .8, "Hall", .1)) == "Lab, likely."


# --------------------------------------------------------------------------- with the whole radar
@pytest.fixture
def lab(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True)
    lab.board._listen = lambda passed: None
    lab.run(8)
    lab.home_ = Home(lab)
    lab.part = lab.engine.parts["motion"]
    lab.ask("motion", "on")
    lab.run(12)
    lab.part.signals.state = lambda at: {"state": "on", "breath_in": None, "learned": 100}
    return lab


def rooms(lab):
    lab.run(1)
    return lab.view("motion")["rooms"]


@pytest.fixture
def known(lab):
    lab.home_.walks()
    assert lab.ask("motion", "walk_done").ok
    return lab


def test_without_rooms_there_is_one_line_that_invites(lab):
    said = rooms(lab)
    assert said["say"] == words.WALK_INVITE and said["proof"] is None and said["walk"] is None
    assert said["given"] == 0 and said["box"] == "" and said["offer"][0] == "Living room"
    lab.home_.he("Kitchen")
    lab.run(10)
    v = lab.view("motion")
    assert v["now"] == "moving" and "room" not in v["where"] and v["rooms"]["now"] is None


def test_the_walk_from_the_first_tap_to_the_room_in_where(known):
    said = rooms(known)
    assert said["proof"]["ok"] and said["proof"]["say"].startswith("Right in ") and not said["say"]
    for room in ROOMS:
        known.home_.he(room)
        known.run(14)
        v = known.view("motion")
        assert v["where"].startswith(f"{room}, likely") and v["rooms"]["now"]["room"] == room
    known.home_.he("")
    known.run(15)
    v = known.view("motion")
    assert v["now"] == "still" and v["rooms"]["now"] is None and "likely" not in v["where"]


def test_the_walk_is_shown_while_it_goes_on(lab):
    assert not lab.ask("motion", "walk", rooms=["Kitchen"]).ok
    assert not lab.ask("motion", "walk", rooms="Kitchen").ok
    assert not lab.ask("motion", "walk_in", room="Kitchen").ok         # none goes on
    assert not lab.ask("motion", "walk_done").ok
    lab.ask("motion", "walk", rooms=list(ROOMS))
    walk = rooms(lab)["walk"]
    assert walk["rooms"] == [[r, 0] for r in ROOMS] and walk["in"] == "" and not walk["back"]
    assert not lab.ask("motion", "walk_in", room="Cellar").ok
    assert not lab.ask("motion", "walk_in", room=["Kitchen"]).ok
    lab.home_.goes("Kitchen")
    assert rooms(lab)["walk"]["in"] == "Kitchen"
    assert lab.watch("motion", 1)[-1]["rooms"]["in"] == "Kitchen"
    lab.home_.goes("Lab")
    assert rooms(lab)["walk"]["rooms"][0] == ["Kitchen", 1]
    assert lab.ask("motion", "walk_pause").ok and rooms(lab)["walk"]["in"] == ""
    assert rooms(lab)["walk"]["rooms"][1] == ["Lab", 1]
    assert lab.ask("motion", "walk_stop").ok and rooms(lab)["walk"] is None
    assert lab.watch("motion", 1)[-1]["rooms"]["in"] is None


def test_the_page_gets_how_loud_every_line_is_and_the_chances_of_the_rooms(known):
    known.home_.he("Lab")
    known.run(20)
    said = known.watch("motion", 1)[-1]["rooms"]
    points = known.view("motion")["map"]["points"]
    assert set(said["lines"]) == {p["key"] for p in points if p["kind"] in ("router", "fixed")}
    assert all(usual == -36 and -70 < now < 0 for now, usual in said["lines"].values())
    assert set(said["chances"]) == set(ROOMS) and max(said["chances"], key=said["chances"].get) == "Lab"
    assert abs(sum(said["chances"].values()) - 1) < .05
    known.home_.he("")
    known.run(15)
    assert known.watch("motion", 1)[-1]["rooms"]["chances"] == {}, "nothing moves"


def test_a_scan_only_ends_the_visit(lab):
    lab.home_.walks(1)
    lab.scan = {"id": 1}
    lab.run(5)
    walk = rooms(lab)["walk"]
    assert walk["in"] == "" and [n for _, n in walk["rooms"]] == [1, 1, 1]
    assert "paused" in walk["say"] and not lab.ask("motion", "walk_in", room="Lab").ok
    lab.scan = None
    lab.run(5)
    assert "Tap the room" in rooms(lab)["walk"]["say"]
    lab.home_.goes("Kitchen")
    assert rooms(lab)["walk"]["in"] == "Kitchen"


def test_nothing_else_begins_during_a_walk(lab):
    lab.ask("motion", "walk", rooms=list(ROOMS))
    for verb, args in (("round", {}), ("teach", {"n": 1}), ("test", {"what": "alone"})):
        a = lab.ask("motion", verb, **args)
        assert not a.ok and a.words == words.WALK_FIRST


def test_a_walk_that_nobody_ends_is_examined_or_given_up(lab):
    lab.home_.walks(1)
    lab.home_.he("")
    lab.run(FORGOTTEN_S + 5, 1.0)
    said = rooms(lab)
    assert said["walk"] is None and said["gave_up"] and said["proof"] is None


def test_an_event_has_the_room_that_was_named_for_most_of_it(known):
    known.home_.he("")
    known.run(30)
    known.home_.he("Lab")
    known.run(30)
    known.home_.he("")
    known.run(20)
    assert known.ask("motion", "past", events=True).data["events"][0]["room"] == "Lab"
    known.run(70)
    path = known.config.root / "data" / "state" / "radio"
    noted = [json.loads(line) for f in path.rglob("*.jsonl") for line in f.read_text().splitlines()]
    assert [x["room"] for x in noted if x.get("k") == "event" and x.get("room")][-1] == "Lab"


def test_the_rooms_outlive_a_restart_of_the_program(known):
    known.ask("motion", "room", key="box", room="Hall")
    known.run(2)
    known.restart_engine()
    known.run(1)
    known.home_ = Home(known)
    known.run(40)
    known.home_.he("Kitchen")
    known.run(30)
    v = known.view("motion")
    assert v["rooms"]["box"] == "Hall" and v["rooms"]["proof"]["ok"]
    assert v["where"].startswith("Kitchen, likely")


def test_a_box_that_was_moved_names_no_room_any_more(known):
    known.part._box_moved(known.part.run)
    said = rooms(known)
    assert said["proof"] is None and said["say"] == words.WALK_MOVED
    path = known.config.root / "data" / "state" / "radio" / "motion-rooms.json"
    assert json.loads(path.read_text()) == {}


def test_begin_anew_waits_until_the_place_is_known_again(known):
    known.home_.he("Kitchen")
    assert known.ask("motion", "anew").ok
    known.run(20)
    assert known.view("motion")["rooms"]["now"] is None    # how strong all arrive is not known yet
    known.home_.he("")
    known.run(40)
    known.home_.he("Kitchen")
    known.run(20)
    assert known.view("motion")["rooms"]["now"]["room"] == "Kitchen"


def test_forgetting_the_walks_leaves_the_rooms_of_the_devices(known):
    key = next(p["key"] for p in known.view("motion")["map"]["points"] if p["kind"] == "fixed")
    assert known.ask("motion", "room", key=key, room="Pantry").ok
    assert known.ask("motion", "walk_forget").ok
    said = rooms(known)
    assert said["proof"] is None and said["given"] == 1 and said["offer"][0] == "Pantry"


# --------------------------------------------------------------------------- where devices stand
def test_the_room_of_a_device_is_its_place_everywhere(lab):
    lab.run(5)
    points = {p["name"]: p for p in lab.view("motion")["map"]["points"]}
    lamp = points["lamp"]
    assert lamp["room"] is not None and points["Sam's phone"]["room"] is None
    assert lab.ask("motion", "room", key=lamp["key"], room="kitchen").words == "lamp: Kitchen."
    lab.run(1)
    now = {p["name"]: p["room"] for p in lab.view("motion")["map"]["points"]}
    assert now["lamp"] == "Kitchen"
    assert [v["place"] for v in places.places(lab.config).values()].count("Kitchen") == 1
    router = points["Router"]["key"]
    assert lab.ask("motion", "room", key=router, room="Hall").ok
    lab.run(1)
    assert {p["name"]: p["room"] for p in lab.view("motion")["map"]["points"]}["Router"] == "Hall"
    assert lab.ask("motion", "room", key=lamp["key"], room="").ok
    lab.run(1)
    assert {p["name"]: p["room"] for p in lab.view("motion")["map"]["points"]}["lamp"] == ""


def test_the_spot_stays_while_the_room_does(lab):
    key = {p["name"]: p["key"] for p in lab.view("motion")["map"]["points"]}["lamp"]
    ident = lab.part.run.lines.all[key].ident
    places.set_place(lab.config, lab.part.things.entry(ident), "Kitchen, On a shelf")
    lab.run(12)
    assert lab.part.things.word(ident) == "Kitchen"              # somebody has written it on Assets
    lab.ask("motion", "room", key=key, room="Kitchen")
    assert "Kitchen, On a shelf" in [v["place"] for v in places.places(lab.config).values()]
    lab.ask("motion", "room", key=key, room="Lab")
    assert "Kitchen, On a shelf" not in [v["place"] for v in places.places(lab.config).values()]


def test_two_spellings_of_a_room_are_one_everywhere(lab):
    keys = [p["key"] for p in lab.view("motion")["map"]["points"] if p["kind"] == "fixed"][:2]
    for key, room in zip(keys, ("Sewing room", "sewing ROOM")):
        lab.run(2)
        assert lab.ask("motion", "room", key=key, room=room).ok
    lab.run(1)
    told = {p["room"] for p in lab.view("motion")["map"]["points"] if p["key"] in keys}
    assert len(told) == 1
    said = lab.part.walk.view("", {"d1": "Lab", "d2": "LAB"}, ["lab"], "", False, False, True)
    assert [x for x in said["offer"] if x.casefold() == "lab"] == ["Lab"]


@pytest.mark.parametrize("args", [{}, {"key": "d1"}, {"key": "d1", "room": 5}, {"room": "Lab"},
                                  {"key": ["box"], "room": "Lab"}, {"key": "d999", "room": "Lab"}])
def test_a_question_that_makes_no_sense_changes_nothing(lab, args):
    before = places.places(lab.config)
    assert not lab.ask("motion", "room", **args).ok
    assert places.places(lab.config) == before


def test_a_phone_has_no_room(lab):
    key = {p["name"]: p["key"] for p in lab.view("motion")["map"]["points"]}["Sam's phone"]
    a = lab.ask("motion", "room", key=key, room="Lab")
    assert not a.ok and a.words == words.NO_ROOM_THERE


def test_the_room_of_the_box_belongs_to_its_place(lab):
    assert lab.ask("motion", "room", key="box", room="Hall").words == "The box: Hall."
    assert rooms(lab)["box"] == "Hall"
    lab.part._box_moved(lab.part.run)
    assert rooms(lab)["box"] == ""


def test_no_address_is_told_by_the_rooms(known):
    text = json.dumps([rooms(known), known.watch("motion", 2)[-1]["rooms"]]).upper()
    for mac in known.air.radios:
        assert mac not in text and mac.replace(":", "") not in text


def test_every_line_says_how_loud_it_is_beside_its_usual(known):
    known.home_.he("Kitchen")
    known.run(12)
    said = known.watch("motion", 1)[-1]["rooms"]
    keys = {p["key"] for p in known.view("motion")["map"]["points"]}
    assert said["lines"] and set(said["lines"]) <= keys
    assert all(len(x) == 2 and x[1] == -36.0 for x in said["lines"].values())
    assert set(said["chances"]) == set(ROOMS) and max(said["chances"].values()) <= 1


def test_without_a_walk_the_rooms_alone_name_nothing():
    """The places of the devices alone are a first guess, and nobody has tried it here."""
    alone = Alone()
    alone.walk.here = True
    alone.run(20, "Kitchen")
    assert Rooms().now is None and alone.walk.guess("") is None
