# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The walk through the rooms with extra ears: what they were worth is told beside the box alone, and what an
ear has heard that stands elsewhere now rests until it is back. All of it is invented."""
from __future__ import annotations

import json
import random

import pytest

from core.radio import motion_ear_words as words, motion_rooms, motion_walk_words as walk_words
from core.radio.motion_rooms import BOX
from core.radio.motion_walk import About, RoomWalk
from tests.radio.test_motion_rooms_ears import EARS, FLAT, HOMES, NUMBER, levels
from tests.radio.test_motion_walk import file_of

ROOMS = list(FLAT)
STRENGTHS = {ident: -50 - n for n, ident in enumerate(HOMES)}
BOTH = {letter: (NUMBER[letter], room) for letter, room in EARS.items()}


class Walker:
    """``box`` and ``ear``: by how many dB a line is louder in his room, at the box and at an ear."""

    def __init__(self, walk=None, ears=BOTH, box=0.0, ear=6.0):
        self.walk, self.ears, self.box, self.ear = walk or RoomWalk(), dict(ears), box, ear
        self.at, self.rng = 100.0, random.Random(7)
        self.walk.follow(self.ears)

    def run(self, seconds, room=""):
        for _ in range(seconds):
            self.at += 1
            self.walk.second(self.at, bool(room), levels(
                room, self.rng, "".join(self.ears), box=self.box, ear=self.ear), HOMES, "Hall")
        return self

    def whole(self):
        assert self.walk.begin(ROOMS, self.at, "", About("w000001")) == ""
        for room in ROOMS * 3:
            assert self.walk.enter(room, self.at)
            self.run(20, room)
        assert self.walk.finish(self.at, 5000.0, STRENGTHS) == ""
        return self

    def named(self, room, seconds=30):
        """So often in 100 seconds this room was named."""
        right = 0
        for _ in range(seconds):
            guess = self.run(1, room).walk.guess("")
            right += guess is not None and guess.room == room
        return round(100 * right / seconds)


def test_the_result_stands_beside_the_box_alone_and_beside_the_largest_room():
    walker = Walker().whole()
    proof, said = walker.walk.rooms.proof, walker.walk.shown()
    assert proof.alone.of == proof.of and proof.alone.right < proof.right
    assert f"With the box alone it would have been {proof.alone.right} of {proof.of}." in said["proof"]["say"]
    assert "Always saying" in said["proof"]["say"] and said["proof"]["ok"] is True
    assert said["proof"]["short"].endswith(f"Without ears {proof.alone.right} of {proof.of}.")
    assert said["say"] == "" and walker.named("Kitchen") > 50


def test_ears_that_do_not_help_are_told_so():
    said = Walker(box=9.0, ear=0.0).whole().walk.shown()["proof"]
    assert "so the ears did not help. Try other places for them." in said["say"]
    said = Walker(box=0.0, ear=0.0).whole().walk.shown()["proof"]
    assert said["ok"] is False and said["then"] == words.NOT_WITH_THEM


@pytest.mark.parametrize("now, says", [
    ({"b": BOTH["b"]}, walk_words.EAR_FORGOTTEN),
    ({**BOTH, "c": (NUMBER["c"], "Office")}, walk_words.ear_away(["Bedroom"])),
    ({**BOTH, "c": ("4799", EARS["c"])}, words.new_since_walk(["Bedroom"]))])
def test_what_an_ear_heard_that_is_gone_or_elsewhere_rests_and_comes_back_with_it(now, says):
    """Before, its examples were deleted at once (SPEC 5.2: they rest)."""
    walker = Walker(ear=12.0).whole()
    stored = file_of(walker.walk)
    assert stored["ears"] == {k: list(v) for k, v in BOTH.items()}
    walker.walk.follow({k: (id_, room.upper()) for k, (id_, room) in BOTH.items()})
    assert walker.walk.shown()["say"] == "", "it is the same room"
    walker.walk.follow(BOTH)
    whole = walker.walk.result
    # Now, or after a new start of the program: it is found out from what is on the card.
    for walk in (walker.walk, RoomWalk(stored)):
        after = Walker(walk, now, ear=12.0)
        walk.look()
        assert walk.shown()["say"] == says and file_of(walk) == stored
        assert after.named("Kitchen") > 50, "the other ear still knows its part"
        assert walk.rooms._by == {BOX, "b"} and walk.result.right < whole.right
        after.ears = dict(BOTH)
        walk.follow(BOTH)
        assert walk.shown()["say"] == "" and walk.result == whole, "it is back"


def test_an_ear_that_is_dragged_away_and_back_costs_nothing(monkeypatch):
    """SPEC 5.2: dragged on the plan, five seconds, Undo: the result is the same, and nobody has examined anything."""
    walker = Walker(ear=12.0).whole()
    whole, waits = walker.walk.result, []
    walker.walk.rooms.run = lambda what, work, done: waits.append(what)
    walker.run(5, "Kitchen")
    monkeypatch.setattr(motion_rooms, "examine", lambda *a: pytest.fail("examined anew"))
    walker.walk.follow({**BOTH, "c": (NUMBER["c"], "Office")})
    walker.run(5, "Kitchen")
    walker.walk.follow(BOTH)
    walker.run(5, "Kitchen")
    assert walker.walk.result == whole and not waits


def test_a_new_walk_ends_what_was_said_of_a_lost_ear():
    walker = Walker().whole()
    walker.ears = {"b": BOTH["b"]}
    walker.walk.follow(walker.ears)
    assert walker.whole().walk.shown()["say"] == "" and set(walker.walk.about.ears) == {"b"}
    assert walker.walk.about.added == ("w000001",) and not any(
        k.startswith("e" + NUMBER["c"]) for x in walker.walk.rooms.written()["looks"] for k in x[3])


def test_an_ear_that_came_later_counts_from_the_next_walk_on():
    walker = Walker(ears={"b": BOTH["b"]}).whole()
    walker.ears = dict(BOTH)
    walker.walk.follow(walker.ears)
    walker.run(3, "Kitchen")
    assert walker.walk.shown()["say"] == words.new_since_walk(["Bedroom"]) == \
        "The ear in Bedroom came after your walk. It counts for the rooms from the next walk on."
    assert walker.whole().walk.shown()["say"] == ""


def test_a_walk_that_is_given_up_leaves_the_ears_as_they_were():
    walker = Walker(ears={"b": BOTH["b"]}).whole()
    before = file_of(walker.walk)
    walker.ears = dict(BOTH)
    walker.walk.follow(walker.ears)
    walker.walk.begin(ROOMS, walker.at, "")
    walker.walk.enter("Kitchen", walker.at)
    walker.run(10, "Kitchen")
    assert set(walker.walk.going.about.ears) == {"b", "c"}
    walker.walk.drop()
    assert file_of(walker.walk) == before


def test_an_ear_that_is_moved_in_the_middle_of_a_walk_begins_anew_where_it_stands():
    walker = Walker(box=9.0)
    walker.walk.begin(ROOMS, walker.at, "")
    for turn in range(3):
        for room in ROOMS:
            walker.walk.enter(room, walker.at)
            walker.run(20, room)
        if not turn:
            walker.ears["c"] = (NUMBER["c"], "Office")
            walker.walk.follow(walker.ears)
    assert walker.walk.finish(walker.at, 5000.0, STRENGTHS) == ""
    heard = {x.round: any(k.startswith("e" + NUMBER["c"]) for k in x.much) for x in walker.walk.rooms._looks}
    assert heard == {1: False, 2: True, 3: True} and walker.walk.about.ears["c"] == (NUMBER["c"], "Office")


def test_without_an_ear_nobody_speaks_of_ears():
    walk = Walker(ears={}, box=9.0).whole().walk
    assert file_of(walk)["ears"] == {} and file_of(walk)["rooms"]["hears"] == {}
    proof = walk.shown()["proof"]
    assert "box alone" not in proof["say"] and "ears" not in proof["short"]


@pytest.mark.parametrize("ears", [None, 7, [], {"b": 7}, {"b": ["1"]}, {"b": [1, 2, 3]}])
def test_a_damaged_file_costs_no_walk(ears):
    walk = RoomWalk({**file_of(Walker(ears={}, box=9.0).whole().walk), "ears": ears, "lost": "x"})
    assert walk.taught and walk.about.ears == {} and not walk.about.lost


def test_an_ear_whose_examples_an_older_program_has_deleted_is_told_until_the_next_walk():
    walker = Walker(RoomWalk({**file_of(Walker(ears={}, box=9.0).whole().walk), "lost": True}), {}, box=9.0)
    assert walker.walk.shown()["say"] == words.EAR_GONE and walker.whole().walk.shown()["say"] == ""
