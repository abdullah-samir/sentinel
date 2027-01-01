# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The walk through the rooms, as somebody does it with a phone in one hand, and what is seen
afterwards. The arithmetic has tests of its own; here the lines are simply louder in his room."""
import json
import random
from dataclasses import replace

import pytest

from core.radio import files, places, room_book
from core.radio.motion_rooms import Level, Proof, Rooms
from core.radio.motion_walk import (FORGOTTEN_S, LATE_S, QUIET_S, YOUNG_S, About, Going, RoomWalk, finished, read,
                                    seconds_ago)
from core.radio import motion_walk, motion_walk_words as walk_words, motion_words as words
from core.radio.part_motion import MotionPart
from tests.radio.helpers import Lab
from tests.radio.simrooms import ROOMS, Home

STRENGTHS = {"a": -50, "b": -60, "c": -70}
HOMES = {"a": "Kitchen", "b": "Lab", "c": "Hall"}


class Alone:
    """A walk without a radar: one line in each of three rooms, one second after the other. Rooms are meant by their
    words here."""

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

    def done(self):
        return self.walk.finish(self.at, 5000.0, STRENGTHS)


def file_of(walk):
    """What the card would have of it."""
    return json.loads(json.dumps(walk.about.written(walk.rooms.written(), walk.rooms.spent, str))) if walk.taught else {}


def names(proof):
    return {x["name"]: (x["right"], x["of"]) for x in proof["rooms"]}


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
    said = alone.walk.shown()
    assert said["proof"]["ok"] is False and "tell your rooms apart, so it names none" in said["proof"]["then"]
    for room in ROOMS:
        alone.run(12, room)
        assert alone.walk.guess("") is None
    assert not alone.walk.speaks("")                           # as without a walk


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
    said = alone.walk.shown()["walk"]
    assert "Too little was noticed in Kitchen" in said["say"]
    alone.goes("Hall")
    assert "Too little" not in alone.walk.shown()["walk"]["say"]


def test_after_half_a_minute_in_a_room_it_says_that_he_can_go_on():
    """Nobody counts while he walks with a phone in his hand."""
    alone, say = Alone(), "Walk about as usual. Tap the room when you go in."
    alone.walk.begin(ROOMS, alone.at, "")

    def now():
        walk = alone.walk.shown()["walk"]
        return walk["long"], walk["say"]
    alone.goes("Kitchen", 29)
    assert now() == (False, say)
    alone.run(1, "Kitchen")
    assert now() == (True, "Long enough in Kitchen. Go on into the next room.")
    alone.goes("Lab", 5)
    assert now() == (False, say), "in the next room it begins again"
    alone.walk.pause(alone.at)
    alone.run(40)
    assert not now()[0], "while it is paused he is nowhere"
    alone.at += 10
    alone.goes("Hall", 20, late=10.0)
    assert now()[0], "it counts from the touch, also when the box heard of it later"
    for _ in range(3):
        for room in ROOMS:
            alone.goes(room)
    alone.run(18, ROOMS[-1])
    assert now() == (True, f"Long enough in {ROOMS[-1]}. Go on into the next room, or press Done.")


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
    before = json.dumps(file_of(walked.walk), sort_keys=True)
    walked.walk.begin(ROOMS, walked.at, "")
    walked.goes("Kitchen")
    walked.walk.drop()
    assert json.dumps(file_of(walked.walk), sort_keys=True) == before
    walked.run(12, "Lab")
    assert walked.walk.guess("").room == "Lab" and walked.walk.draft is None


def test_a_second_walk_adds_to_the_first_one_and_one_with_other_lines_replaces_it(walked):
    walked.walk.about = replace(walked.walk.about, id="w000001")
    first = len(file_of(walked.walk)["rooms"]["looks"])
    walked.whole(2)
    assert walked.walk.going.adds == "w000001"
    assert walked.done() == "" and len(file_of(walked.walk)["rooms"]["looks"]) > first and walked.walk.id == "w000001"
    looks = len(file_of(walked.walk)["rooms"]["looks"])
    walked.walk.begin(ROOMS, walked.at, "1 2", About("w000002"))
    assert walked.walk.going.adds == "" and walked.walk.by == "1 2"
    walked.walk.stop()
    assert walked.walk.taught and walked.walk.by == "" and len(file_of(walked.walk)["rooms"]["looks"]) == looks
    walked.walk.begin(ROOMS, walked.at, "1 2", About("w000002"))
    for room in ROOMS * 2:
        walked.goes(room)
    assert walked.done() == "" and (walked.walk.id, walked.walk.by) == ("w000002", "1 2")
    assert len(file_of(walked.walk)["rooms"]["looks"]) < first


def test_a_walk_that_is_too_short_says_what_is_missing_and_goes_on():
    alone = Alone().whole(1)
    assert "once more" in alone.done() and alone.walk.walking
    assert not alone.walk.enough


# --------------------------------------------------------------------------- a walk that is interrupted
def test_a_walk_that_is_interrupted_waits_and_goes_on_as_if_nothing_had_been():
    """Only the visit that was going on is missing (SPEC 5.2; before, all of it was lost)."""
    alone = Alone()
    alone.walk.begin(ROOMS, alone.at, "", About("w000001", "02:00:00:00:00:01", 5000.0, stand="s000001"))
    for room in ("Kitchen", "Lab", "Hall", "Kitchen"):
        alone.goes(room)
    alone.walk.stop()
    assert not alone.walk.walking and alone.walk.rooms.proof is None
    draft = alone.walk.draft
    assert draft.rooms.visits == {"Kitchen": 1, "Lab": 1, "Hall": 1} and draft.twice == 0
    said = json.loads(json.dumps(draft.written(str)))
    assert said["asked"] == list(ROOMS) and said["stand"] == "s000001" and said["adds"] == ""
    assert {x[2] for x in said["rooms"]["looks"]} == set(ROOMS) and [x[1] for x in said["spent"]] == ["Kitchen", "Lab", "Hall"]
    for again in (draft, Going.read(said)):                    # in the same minute, or from the card
        walk = RoomWalk()
        walk.draft = again
        assert walk.go_on(1000.0) and walk.draft is None and walk.walking
        after = Alone(walk)
        after.at = 1000.0
        assert not walk.enough and walk.shown()["walk"]["rooms"] == [
            {"id": r, "name": r, "n": 1} for r in ROOMS]
        for room in ("Kitchen", "Lab", "Hall"):
            after.goes(room)
        assert after.done() == ""
        looks = file_of(walk)["rooms"]["looks"]
        assert {x[0] for x in looks} == {1, 2} and {x[1] for x in looks} == set(range(1, 7))
        assert walk.rooms.proof is not None and walk.id == "w000001"
        assert [x.visit for x in walk.rooms.spent] == list(range(1, 7))


def test_a_draft_can_be_finished_with_what_there_is():
    alone = Alone()
    alone.walk.begin((*ROOMS, "Attic"), alone.at, "", About("w000001"))
    for room in ("Kitchen", "Lab", "Kitchen", "Lab", "Hall", "Kitchen"):
        alone.goes(room)
    alone.walk.stop()
    said = finished(alone.walk.draft, None)
    assert {x[2] for x in said["rooms"]["looks"]} == {"Kitchen", "Lab"}, "in the Hall he was only once"
    assert [x[1] for x in said["spent"] if not x[0]] == ["Hall"], "but his seconds there are known"
    about, rooms = read(said, "w000001")
    assert about.id == "w000001" and set(rooms.proof.by_room) == {"Kitchen", "Lab"}
    too_little = Alone()
    too_little.walk.begin(ROOMS, too_little.at, "")
    too_little.goes("Kitchen").goes("Lab").walk.stop()
    assert finished(too_little.walk.draft, None) is None


def test_a_walk_without_one_finished_visit_leaves_nothing_behind():
    alone = Alone()
    alone.walk.begin(ROOMS, alone.at, "")
    alone.goes("Kitchen").walk.stop()
    assert alone.walk.draft is None and not alone.walk.walking


@pytest.mark.parametrize("said", [
    None, [], {}, {"id": "w000001"}, {"id": "w000001", "asked": ["Kitchen", "Lab"]}, {"id": "w000001", "asked": 5},
    {"id": "nobody", "asked": ["Kitchen"], "rooms": {"looks": [[1, 1, "Kitchen", {"a": -20.0, "b": -30.0}]]}},
    {"id": "w000001", "asked": ["Lab"], "rooms": {"looks": "x"}, "spent": 5, "carried": 7, "stood": [], "ears": 3}])
def test_a_damaged_draft_is_none(said):
    assert Going.read(said) is None


def test_the_odd_parts_of_a_draft_are_left_out():
    look = [1, 1, "Kitchen", {"a": -20.0, "b": -30.0}]
    said = {"id": "w000001", "asked": ["Kitchen", 5, "", "Lab"], "adds": "x", "carried": ["a", 5], "stand": 7,
            "spent": [[1, "Kitchen", 9, 8], [1, "Kitchen", 8, 9], ["x"], [1, 5, 9, 8], [True, "Kitchen", 9, 8]],
            "rooms": {"looks": [look, ["x"], look], "homes": 5, "ears": {"box": 7}}, "ears": {"b": ["1"], "c": ["2", "Lab"]}}
    going = Going.read(said)
    assert going.rooms.visits == {"Kitchen": 1, "Lab": 0} and going.adds == "" and going.about.stand == ""
    assert going.rooms._walk.spent == [(1, "Kitchen", 9, 8)] and going.about.ears == {"c": ("2", "Lab")}


# --------------------------------------------------------------------------- how a room is noticed
def test_the_seconds_in_every_room_are_known_and_in_how_many_of_them_movement_was_told():
    alone = Alone()
    alone.walk.begin(ROOMS, alone.at, "")
    for _ in range(2):
        alone.goes("Kitchen", 20)
        alone.walk.enter("Lab", alone.at)
        alone.run(8).run(12, "Lab")                            # for eight seconds nothing was noticed
        alone.walk.enter("Hall", alone.at)
        alone.run(20)                                          # in the hall never
    assert alone.done() == ""
    facts = alone.walk.facts()
    assert facts["Kitchen"].seen == (34, 34), "without the two seconds beside each tap"
    assert facts["Lab"].seen == (20, 34) and facts["Hall"].seen == (0, 34)
    assert facts["Hall"].apart is None and facts["Hall"].told is None, "nothing was learned there"
    right, of = facts["Kitchen"].apart
    assert 0 < right <= of and facts["Kitchen"].elsewhere == facts["Lab"].apart[1]
    assert facts["Kitchen"].told[0] == right <= facts["Kitchen"].told[1]
    again = RoomWalk(file_of(alone.walk))
    assert again.facts() == facts
    assert RoomWalk().facts() == {}


def test_a_visit_with_a_pause_in_it_is_one_and_a_tap_put_right_at_once_none():
    alone = Alone()
    alone.walk.begin(ROOMS, alone.at, "")
    alone.goes("Kitchen", 10).walk.pause(alone.at)
    alone.run(30)
    alone.goes("Kitchen", 10)
    alone.goes("Lab", 3).goes("Kitchen", 12).goes("Lab", 12)
    looks, spent = alone.walk.rooms.copy(alone.at)._walk.taught(1, 1, ROOMS)
    assert [(x.visit, x.room, x.seconds) for x in spent] == [(1, "Kitchen", 7 + 7 + 9), (2, "Lab", 9)]
    assert {(x.visit, x.room) for x in looks} == {(1, "Kitchen"), (2, "Lab")}


# --------------------------------------------------------------------------- does it still count?
def test_after_a_new_start_it_counts_from_the_first_second_until_the_strengths_say_something_else(walked):
    """SPEC 5.3: in the same network the last place counts at once (before, nothing was named until enough devices had been
    compared). And what does not fit rests; before, it was deleted."""
    stored = file_of(walked.walk)
    again = Alone(RoomWalk(stored))
    again.run(12, "Kitchen")
    assert again.walk.here and again.walk.guess("").room == "Kitchen"
    again.walk.check({"a": -50})                               # one is not enough
    assert again.walk.here and not again.walk.certain
    again.walk.check({"a": -52, "b": -58, "z": -40})
    assert again.walk.here and again.walk.certain
    again.walk.check({"a": -80, "b": -90})                     # later nobody compares any more
    assert again.walk.here
    moved = Alone(RoomWalk(stored))
    moved.walk.check({"a": -65, "b": -45, "c": -70})
    assert not moved.walk.here and moved.walk.taught and file_of(moved.walk) == stored
    moved.run(12, "Kitchen")
    assert moved.walk.guess("") is None and moved.walk.facts() == {}
    assert moved.walk.shown()["say"] == walk_words.CHANGED and moved.walk.shown()["proof"]["ok"]
    moved.walk.check({"a": -52, "b": -58, "c": -70})           # somebody has put it back
    moved.run(12, "Kitchen")
    assert moved.walk.here and moved.walk.guess("").room == "Kitchen"


def test_a_walk_with_one_device_is_compared_by_that_one():
    walk = RoomWalk()
    walk.about = About(stood={"a": -50})
    for now, fits in (({}, True), ({"b": -90}, True), ({"a": -61}, False), ({"a": -55}, True)):
        walk.check(now)
        assert walk.fits is fits


def test_another_place_has_another_walk_or_none(walked):
    """Which one belongs to a place says the place (``motion_do_walk``); here one is simply put for another."""
    about, rooms = walked.walk.about, walked.walk.rooms
    walked.walk.take(About())
    walked.run(12, "Kitchen")
    assert not walked.walk.taught and walked.walk.guess("") is None and walked.walk.shown()["proof"] is None
    walked.walk.take(about, rooms)
    walked.run(12, "Kitchen")
    assert walked.walk.guess("").room == "Kitchen"


def test_with_other_lines_it_says_why_it_names_no_room(walked):
    walked.run(12, "Kitchen")
    assert walked.walk.guess("1") is None
    assert walked.walk.shown("1")["say"] == words.WALK_OTHER_LINES and not walked.walk.speaks("1")
    assert walked.walk.shown(None)["say"] == "", "while the radar is off nobody watches lines"


@pytest.mark.parametrize("stored", [
    None, [], "x", 7, {"rooms": 5}, {"rooms": {"looks": [[1, 2]]}, "stood": [1]},
    {"net": 5, "by": None, "stood": {"a": "x", "b": True, "c": 40}, "rooms": {"ears": "x"}}])
def test_a_damaged_file_teaches_nothing(stored):
    walk = RoomWalk(stored)
    assert not walk.taught and walk.about == About() and walk.guess("") is None and not walk.here


def test_a_phone_that_begins_to_be_carried_during_the_walk_does_not_count():
    alone = Alone()
    alone.walk.begin(ROOMS, alone.at, "")
    for i in range(3):
        for room in ROOMS:
            alone.goes(room)
        alone.walk.second(alone.at, False, {}, {}, "", ["a"] if i == 1 else [])
    assert alone.done() == ""
    assert {k for *_, much in alone.walk.rooms.written()["looks"] for k in much} == {"b", "c"}


# --------------------------------------------------------------------------- the list of rooms
class Book:
    """As ``room_book.Book``: what has become of the rooms since. ``away``: these are in another home."""
    here = "h000001"

    def __init__(self, names, into=(), away=()):
        self.names, self.into, self.away = names, dict(into), away

    def home(self, id_):
        return "h000002" if id_ in self.away else self.here if id_ else ""

    def now(self, id_):
        return self.into.get(id_, id_ if id_ in self.names else "")

    def name(self, id_, then=""):
        return self.names.get(self.now(id_), then)

    def shown(self):
        return [type("Room", (), {"id": k}) for k in self.names if k not in self.into]


def test_another_name_a_deletion_and_a_join_change_what_is_said_and_nothing_is_examined(walked, monkeypatch):
    from core.radio import motion_rooms
    monkeypatch.setattr(motion_rooms, "examine", lambda *a: pytest.fail("examined anew"))
    walk, whole = walked.walk, names(walked.walk.shown()["proof"])
    called = {"Kitchen": "Galley", "Lab": "Study", "Hall": "Hallway"}
    walk.heed(Book(called))
    assert names(walk.shown()["proof"]) == {called[k]: v for k, v in whole.items()}
    assert "Always saying" in walk.shown()["proof"]["say"] and walk.shown()["proof"]["always"]["name"] in called.values()
    walked.run(12, "Lab")
    assert walk.guess("").room == "Lab" and set(walk.facts()) == set(ROOMS)
    walk.heed(Book(called, {"Lab": ""}))                       # deleted
    walked.run(12, "Lab")
    assert walk.guess("") is None and "Lab" not in walk.rooms.chances and set(walk.facts()) == {"Kitchen", "Hall"}
    assert set(names(walk.shown()["proof"])) == {"Galley", "Hallway"}
    walk.heed(Book(called, {"Lab": "Hall"}))                   # joined
    walked.run(12, "Lab")
    assert walk.guess("").room == "Hall"
    one = walk.facts()["Hall"]
    assert one.seen == tuple(map(sum, zip(*(x[3:1:-1] for x in walk.rooms.spent if x.room != "Kitchen"))))
    assert names(walk.shown()["proof"])["Hallway"][1] == whole["Lab"][1] + whole["Hall"][1]
    walk.heed(Book(called, {"Lab": "", "Hall": ""}))           # one room alone says nothing
    walked.run(12, "Kitchen")
    assert walk.shown()["proof"] is None and walk.guess("") is None and not walk.speaks("")
    walk.heed(Book(called, away=("Lab",)))                     # the room belongs to another home: its name is not told here
    walked.run(12, "Lab")
    assert walk.guess("") is None and "Study" not in names(walk.shown()["proof"]) and "Lab" not in walk.facts()
    walk.heed(Book(called))                                    # all of it back
    walked.run(12, "Lab")
    assert walk.guess("").room == "Lab" and names(walk.shown()["proof"]).keys() == set(called.values())


# --------------------------------------------------------------------------- words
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
    assert follows == "When something moves it now names a room about half of the time. Daily life is harder: in invented flats it was " \
        "right 65 times in 100, not 89.", "the walk promises too much, and it says so itself"
    assert "18 of 22" in words.when_sure(proof) and "always one room: 16" in words.proved_short(proof)
    sure = "When it named a room, it was right in 18 of 22 looks."
    assert words.when_sure(replace(proof, visits=21)) == sure
    assert words.when_sure(proof) == sure + " Another walk helps.", "after few visits one more is worth it"
    assert len(f"Always saying Kitchen would be right in 15. {words.when_sure(proof)}".split()) <= 25, "the page shows both in one text"
    none = Proof(17, 45, 16, "Lab", None, 0, 0, {}, visits=20)
    assert "cannot tell your rooms apart" in words.proved(none)[1] and words.when_sure(none) == ""
    short = words.proved(replace(none, visits=9))[1]           # that proves nothing about the box
    assert "not enough" in short and "Another walk" in short and "cannot" not in short


# --------------------------------------------------------------------------- with the whole radar
@pytest.fixture
def lab(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True)
    lab.board._listen = lambda passed: None
    lab.run = lambda seconds, step=.5: Lab.run(lab, seconds, step)             # two turns a second do as well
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


def ids(lab):
    """name -> id, of the home of now."""
    return {r.name: r.id for r in room_book.load(lab.config).shown()}


def on_card(lab):
    folder = files.folder(lab.config) / "walks"
    return sorted(p.stem for p in folder.glob("*.json")) if folder.is_dir() else []


@pytest.fixture
def known(lab):
    lab.home_.walks()
    assert lab.ask("motion", "walk_done").ok
    assert lab.view("motion")["rooms"]["busy"] and not lab.ask("motion", "walk_forget").ok
    return lab.run(2)                                          # it is examined and written beside the engine


def test_who_has_two_rooms_is_asked_for_a_walk_and_nobody_else(lab):
    """The line that invited (``say``) is one of the box's questions now (SPEC 5.11)."""
    said = rooms(lab)
    assert (said["say"], said["proof"], said["walk"], said["draft"], said["busy"]) == ("", None, None, None, False)
    assert said["given"] == 0 and said["box"] == "" and said["list"] == [] and said["ready"][0] == "Living room"
    room_book.add(lab.config, "Kitchen")
    lab.run(1)
    assert lab.part._question_walk(lab.part.run) == [], "in a single room the lines say where it moves"
    room_book.add(lab.config, "Lab")
    lab.run(1)
    (_, question), = lab.part._question_walk(lab.part.run)
    assert question.shown() == {"id": "walk", "say": walk_words.INVITE, "yes": "Begin", "no": "Not now", "opens": "walk"}
    assert lab.part._question_walk(None) == []                 # while it is off nobody can walk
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
    assert not lab.ask("motion", "walk_done").ok and room_book.load(lab.config).rooms == ()
    lab.ask("motion", "walk", rooms=list(ROOMS))
    walk, id_ = rooms(lab)["walk"], ids(lab)
    assert walk["rooms"] == [{"id": id_[r], "name": r, "n": 0} for r in ROOMS] and walk["in"] == "" and not walk["back"]
    assert not lab.ask("motion", "walk", rooms=list(ROOMS)).ok         # one goes on already
    assert not lab.ask("motion", "walk_in", room="Cellar").ok
    assert not lab.ask("motion", "walk_in", room=["Kitchen"]).ok
    lab.home_.goes("Kitchen")
    assert rooms(lab)["walk"]["in"] == id_["Kitchen"]
    assert lab.watch("motion", 1)[-1]["rooms"]["in"] == id_["Kitchen"]
    assert lab.ask("motion", "walk_in", room=id_["Lab"]).ok            # the page says it by the id
    lab.home_.he("Lab").lab.run(8)
    assert [x["n"] for x in rooms(lab)["walk"]["rooms"]] == [1, 0, 0]
    assert lab.ask("motion", "walk_pause").ok and rooms(lab)["walk"]["in"] == ""
    assert [x["n"] for x in rooms(lab)["walk"]["rooms"]] == [1, 1, 0]
    assert lab.ask("motion", "walk_stop").ok and rooms(lab)["walk"] is None
    assert lab.watch("motion", 1)[-1]["rooms"]["in"] is None and on_card(lab) == [] and rooms(lab)["draft"] is None


@pytest.mark.parametrize("said", [None, "Kitchen", [], [5, None], ["Kitchen", "kitchen "], ["r0c4d1e", "r5b2c3d"],
                                  ["Kitchen", "On a shelf"], [f"Room {i}" for i in range(1, 14)]])
def test_a_walk_through_rooms_that_make_no_sense_does_not_begin(lab, said):
    before = room_book.load(lab.config).rooms
    answer = lab.ask("motion", "walk", rooms=said)
    assert not answer.ok and answer.words and rooms(lab)["walk"] is None
    assert room_book.load(lab.config).rooms == before, "and leaves no rooms behind"


def test_a_room_that_nobody_has_added_yet_can_be_walked_and_a_deleted_one_comes_back(lab):
    lab_ = room_book.add(lab.config, "Lab").id
    room_book.delete(lab.config, lab_)
    assert lab.ask("motion", "walk", rooms=["Kitchen", "lab"]).ok
    assert ids(lab)["lab"] == lab_ and [x["name"] for x in rooms(lab)["walk"]["rooms"]] == ["Kitchen", "lab"]


def test_the_page_gets_how_loud_every_line_is_and_the_chances_of_the_rooms(known):
    known.home_.he("Lab")
    known.run(20)
    said = known.watch("motion", 1)[-1]["rooms"]
    points = known.view("motion")["map"]["points"]
    assert set(said["lines"]) == {p["key"] for p in points if p["kind"] in ("router", "fixed")}
    assert all(usual == -36 and -70 < now < 0 for now, usual in said["lines"].values())
    assert set(said["chances"]) == set(ids(known).values())
    assert max(said["chances"], key=said["chances"].get) == ids(known)["Lab"]
    assert abs(sum(said["chances"].values()) - 1) < .05
    known.home_.he("")
    known.run(15)
    assert known.watch("motion", 1)[-1]["rooms"]["chances"] == {}, "nothing moves"


def test_a_scan_only_ends_the_visit(lab):
    lab.home_.walks(1)
    lab.scan = {"id": 1}
    lab.run(5)
    walk = rooms(lab)["walk"]
    assert walk["in"] == "" and [x["n"] for x in walk["rooms"]] == [1, 1, 1]
    assert "paused" in walk["say"] and not lab.ask("motion", "walk_in", room="Lab").ok
    lab.scan = None
    lab.run(5)
    assert "Tap the room" in rooms(lab)["walk"]["say"]
    lab.home_.goes("Kitchen")
    assert rooms(lab)["walk"]["in"] == ids(lab)["Kitchen"]


def test_nothing_else_begins_during_a_walk(lab):
    lab.ask("motion", "walk", rooms=list(ROOMS))
    for verb, args in (("round", {}), ("teach", {"n": 1}), ("test", {"what": "alone"}), ("anew", {})):
        a = lab.ask("motion", verb, **args)
        assert not a.ok and a.words == words.WALK_FIRST


def test_a_walk_that_nobody_ends_is_examined_or_given_up(lab, monkeypatch):
    monkeypatch.setattr(motion_walk, "FORGOTTEN_S", QUIET_S + 60)                  # not half an hour of computing
    lab.home_.walks(1)
    lab.home_.he("")
    lab.run(QUIET_S + 65, 1.0)
    said = rooms(lab)
    assert said["walk"] is None and said["gave_up"] and said["proof"] is None and said["draft"]["on"]
    # What there was of it waits (SPEC 5.2). Half an hour after the last visit has ended it cannot go on, and one round is
    # too little to finish.
    lab.time += YOUNG_S
    said = rooms(lab)
    assert not said["draft"]["on"] and [x["n"] for x in said["draft"]["rooms"]] == [1, 1, 1] and on_card(lab) == ["draft"]
    assert "draft" not in {x[1].id for x in lab.part._question_walk(lab.part.run)}
    assert lab.ask("motion", "walk", rooms=list(ROOMS)).ok, "the next one takes its place"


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


def test_a_box_that_was_moved_names_no_room_any_more_and_its_walk_waits(known):
    """Before, the walk was deleted for good (SPEC 5.2, 5.3)."""
    walk, study = on_card(known), known.part.stand
    known.part._box_moved(known.part.run)
    known.part._asks_from = known.steady + 120
    said = rooms(known)
    assert said["proof"] is None and said["say"] == "", "in the first two minutes it may find its place by itself"
    known.part._asks_from -= 120
    assert rooms(known)["say"] == walk_words.WAITS and on_card(known) == walk == [study.walk]
    assert known.part._back(known.part.run, study)
    known.home_.he("Lab")
    known.run(14)
    said = known.view("motion")["rooms"]
    assert said["proof"]["ok"] and said["say"] == "" and said["now"]["room"] == "Lab", "it is back, and so is the walk"


def test_begin_anew_costs_nothing_of_the_walk(known):
    """It forgets only what is usual on each line (SPEC 5.3). Before, no room was named until all had been compared."""
    known.home_.he("Kitchen")
    assert known.ask("motion", "anew").ok
    known.run(20)
    assert known.view("motion")["rooms"]["now"]["room"] == "Kitchen"


def test_forgetting_the_walks_leaves_the_rooms_of_the_devices(known):
    key = next(p["key"] for p in known.view("motion")["map"]["points"] if p["kind"] == "fixed")
    assert known.ask("motion", "room", key=key, room="Pantry").ok
    assert known.ask("motion", "walk_forget").ok
    said = rooms(known)
    assert said["proof"] is None and said["given"] == 1 and "Pantry" in [r["name"] for r in said["list"]]
    assert on_card(known) == [] and known.part.stand.walk == ""
    known.restart_engine()
    known.run(5)
    assert known.view("motion")["rooms"]["proof"] is None


# --------------------------------------------------------------------------- where devices stand
def test_the_room_of_a_device_is_its_place_everywhere(lab):
    lab.run(5)
    points = {p["name"]: p for p in lab.view("motion")["map"]["points"]}
    lamp = points["lamp"]
    assert lamp["room"] is not None and points["Sam's phone"]["room"] is None
    assert lab.ask("motion", "room", key=lamp["key"], room="kitchen").words == "lamp stands in Kitchen now."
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
    assert [r["name"] for r in rooms(lab)["list"]] == ["Sewing room"] == [*told]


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
    assert lab.ask("motion", "room", key="box", room="Hall").words == "The box stands in Hall now."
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
    assert set(said["chances"]) == set(ids(known).values()) and max(said["chances"].values()) <= 1


def test_without_a_walk_the_rooms_alone_name_nothing():
    """The places of the devices alone are a first guess, and nobody has tried it here."""
    alone = Alone().run(20, "Kitchen")
    assert Rooms().now is None and alone.walk.guess("") is None and not alone.walk.here
