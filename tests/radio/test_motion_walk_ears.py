# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The walk through the rooms with extra ears: what they were worth is told beside the box alone, and an
ear that is moved or forgotten takes only its own examples along. All of it is invented."""
from __future__ import annotations

import json
import random

import pytest

from core.radio import motion_ear_words as words
from core.radio.motion_walk import RoomWalk
from tests.radio.test_motion_rooms_ears import EARS, FLAT, HOMES, NUMBER, levels

ROOMS, NET = list(FLAT), "02:00:00:00:00:01"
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
        assert self.walk.begin(ROOMS, self.at, "") == ""
        for room in ROOMS * 3:
            assert self.walk.enter(room, self.at)
            self.run(20, room)
        assert self.walk.finish(self.at, 5000.0, NET, STRENGTHS) == ""
        return self

    def view(self):
        return self.walk.view("Hall", HOMES, [], "", True, False, True)

    def named(self, room, seconds=30):
        """So often in 100 seconds this room was named."""
        right = 0
        for _ in range(seconds):
            guess = self.run(1, room).walk.guess("")
            right += guess is not None and guess.room == room
        return round(100 * right / seconds)


def test_the_result_stands_beside_the_box_alone_and_beside_the_largest_room():
    walker = Walker().whole()
    proof, said = walker.walk.rooms.proof, walker.view()
    assert proof.alone.of == proof.of and proof.alone.right < proof.right
    assert f"With the box alone it would have been {proof.alone.right} of {proof.of}." in said["proof"]["say"]
    assert "Always saying" in said["proof"]["say"] and said["proof"]["ok"] is True
    assert said["proof"]["short"].endswith(f"Without ears {proof.alone.right} of {proof.of}.")
    assert said["say"] == "" and walker.named("Kitchen") > 50


def test_ears_that_do_not_help_are_told_so():
    said = Walker(box=9.0, ear=0.0).whole().view()["proof"]
    assert "so the ears did not help. Try other places for them." in said["say"]
    said = Walker(box=0.0, ear=0.0).whole().view()["proof"]
    assert said["ok"] is False and said["then"] == words.NOT_WITH_THEM


@pytest.mark.parametrize("now", [{"b": BOTH["b"]}, {**BOTH, "c": (NUMBER["c"], "Office")},
                                 {**BOTH, "c": ("4799", EARS["c"])}])
def test_an_ear_that_is_gone_or_elsewhere_takes_only_its_own_examples_along(now):
    walker = Walker(ear=12.0).whole()
    stored = json.loads(json.dumps(walker.walk.written()))
    spelt = {k: (id_, room.upper()) for k, (id_, room) in BOTH.items()}
    assert not walker.walk.follow(spelt), "it is the same room"
    assert not walker.walk.follow(BOTH) and stored["ears"] == {k: list(v) for k, v in BOTH.items()}
    # Now, or after a new start of the program: it is found out from what is on the card.
    for walk in (walker.walk, RoomWalk(stored)):
        assert walk.follow(now) and not walk.follow(now)
        assert walk.check(NET, STRENGTHS) in ("same", "")
        after = Walker(walk, now, ear=12.0)
        assert after.view()["say"] == words.EAR_GONE
        used = {k for look in walk.rooms.written()["looks"] for k in look[3]}
        assert any(k.startswith("e" + NUMBER["b"]) for k in used) and set(HOMES) <= used
        assert not any(k.startswith("e" + NUMBER["c"]) for k in used)
        assert after.named("Kitchen") > 50, "the other ear still knows its part"
        assert RoomWalk(json.loads(json.dumps(walk.written()))).lost, "told until the next walk"


def test_a_new_walk_ends_what_was_said_of_a_lost_ear():
    walker = Walker().whole()
    walker.ears = {"b": BOTH["b"]}
    walker.walk.follow(walker.ears)
    assert walker.whole().view()["say"] == "" and set(walker.walk.ears) == {"b"}


def test_an_ear_that_came_later_counts_from_the_next_walk_on():
    walker = Walker(ears={"b": BOTH["b"]}).whole()
    walker.ears = dict(BOTH)
    walker.walk.follow(walker.ears)
    walker.run(3, "Kitchen")
    assert walker.view()["say"] == words.new_since_walk(["Bedroom"]) == \
        "The ear in Bedroom came after your walk. It counts for the rooms from the next walk on."
    assert walker.whole().view()["say"] == ""


def test_a_walk_that_is_given_up_leaves_the_ears_as_they_were():
    walker = Walker(ears={"b": BOTH["b"]}).whole()
    before, looks = walker.walk.written(), walker.walk.rooms.written()["looks"]
    walker.ears = dict(BOTH)
    walker.walk.follow(walker.ears)
    walker.walk.begin(ROOMS, walker.at, "")
    walker.walk.enter("Kitchen", walker.at)
    walker.run(10, "Kitchen")
    assert set(walker.walk.ears) == {"b", "c"}
    walker.walk.stop()
    after = walker.walk.written()
    assert after["ears"] == before["ears"] and after["rooms"]["looks"] == looks


def test_without_an_ear_the_file_is_the_one_of_before():
    said = Walker(ears={}, box=9.0).whole()
    assert set(said.walk.written()) == {"net", "by", "strengths", "rooms"}
    proof = said.view()["proof"]
    assert "box alone" not in proof["say"] and "ears" not in proof["short"]


@pytest.mark.parametrize("ears", [None, 7, [], {"b": 7}, {"b": ["1"]}, {"b": [1, 2, 3]}])
def test_a_damaged_file_costs_no_walk(ears):
    walk = RoomWalk({**Walker(ears={}, box=9.0).whole().walk.written(), "ears": ears, "lost": "x"})
    assert walk.taught and walk.ears == {} and not walk.lost
