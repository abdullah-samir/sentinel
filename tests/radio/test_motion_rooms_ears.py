# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which room, with extra ears in other rooms: the same looks are judged with all lines and with
those of the box alone, and nobody believes more ears than are there now. All of it is invented."""
from __future__ import annotations

import json
import random
from dataclasses import replace

import pytest

from core.radio import files, motion_rooms as rooms
from core.radio.motion_rooms import BOX, FIVE, Level, Look, Places, Rooms, at_ear, examine, plain

FLAT = {"Kitchen": ("aa", "bb"), "Living room": ("cc", "dd"), "Bedroom": ("ee", "ff")}
HOMES = {ident: room for room, idents in FLAT.items() for ident in idents}
EARS = {"b": "Kitchen", "c": "Bedroom"}
NUMBER = {"b": "4711", "c": "4712"}


def levels(room, rng, ears="bc", box=0.0, ear=6.0, noise=2.0, hears_box=True):
    """Every line in a second in which somebody moves in this room. The box alone cannot tell the
    rooms apart (``box`` dB), an extra ear can."""
    out = {}
    for letter in ("", *ears):
        clear, loud = ear if letter else box, rng.gauss(0, 3)
        for i, (ident, home) in enumerate(HOMES.items()):
            name = at_ear(NUMBER[letter], ident) if letter else ident
            if letter or hears_box:
                out[name] = Level(-30 + i + loud + rng.gauss(0, noise) + clear * (home == room),
                                  -60.0, -28.0 + i, 3.0, letter or BOX)
    return out


class Home:
    def __init__(self, stored=None, ears="bc", **how):
        self.rooms, self.there, self.how = Rooms(stored), ears, how
        self.rng, self.at = random.Random(7), 100.0
        self.rooms.ears = {k: EARS[k] for k in ears}

    def stay(self, room, seconds, **how):
        said = []
        for _ in range(seconds):
            self.at += 1
            self.rooms.second(self.at, True, levels(room, self.rng, self.there,
                                                    **{**self.how, **how}), HOMES)
            said.append(self.rooms.now)
        return said

    def walk(self, order=tuple(FLAT) * 3, seconds=20):
        assert self.rooms.walk(tuple(FLAT), self.at) == ""
        for room in order:
            self.rooms.enter(room, self.at)
            self.stay(room, seconds)
        return self.rooms.finish(self.at, 1_800_000_000.0)


@pytest.fixture(scope="module")
def taught():
    home = Home()
    assert home.walk() == ""
    return home.rooms.written()


def right(home, room, seconds=30, **how):
    said = home.stay(room, seconds, **how)[8:]
    return sum(x is not None and x.room == room for x in said) / len(said)


# --- names --------------------------------------------------------------------------------------
def test_every_line_is_brought_back_to_the_device_that_sends_it():
    assert at_ear("4711", "d-9") == "e4711 d-9" and plain("e4711 d-9") == "d-9"
    assert plain("d-9") == "d-9" and plain(FIVE + "d-9") == "d-9"
    assert plain("eth0-box") == "eth0-box" and plain("e0:01:02:03:04:05") == "e0:01:02:03:04:05"
    assert at_ear("47 11", "d-9") == "e4711 d-9"
    r = Rooms()
    r.second(1.0, True, {at_ear("1", "n7"): Level(-3.0, ear="b"), at_ear("1", "x7"): Level(
        -3.0, ear="b"), at_ear("1", "aa"): Level(-3.0, ear="b")}, HOMES)
    assert list(r._hears) == [at_ear("1", "aa")], "a stranger's device is one at an ear, too"
    assert r._homes == {at_ear("1", "aa"): "Kitchen"}


# --- the examination ------------------------------------------------------------------------------
def test_the_same_looks_are_judged_with_all_ears_and_with_the_box_alone():
    home = Home()
    assert home.walk() == ""
    p = home.rooms.proof
    assert p.passed and p.right > .9 * p.of
    assert p.alone is not None and not p.alone.passed and p.alone.right < .7 * p.of
    assert (p.alone.of, p.alone.always, p.alone.always_room) == (p.of, p.always, p.always_room)
    assert p.alone.alone is None
    assert {k: of for k, (_, of) in p.alone.by_room.items()} == {
        k: of for k, (_, of) in p.by_room.items()}


def test_the_box_alone_is_judged_as_it_would_be_without_any_ear():
    """5 GHz lines are the box's, too."""
    rng, looks, hears = random.Random(3), [], {}
    for turn in range(3):
        for i, room in enumerate(FLAT):
            for _ in range(8):
                lines = levels(room, rng, box=4.0)
                lines.update({FIVE + k: replace(x, ear=BOX) for k, x in list(lines.items())[:2]})
                hears.update({k: x.ear for k, x in lines.items()})
                looks.append(Look(turn, turn * 3 + i, room, {k: x.much for k, x in lines.items()}))
    own = [x._replace(much={k: v for k, v in x.much.items() if not k.startswith("e4")})
           for x in looks]
    assert any(FIVE in k for k in own[0].much)
    assert rooms.only(looks, hears, (BOX,)) == own
    places = Places(HOMES, hears, {**EARS, BOX: ""})
    assert examine(rooms.only(looks, hears, (BOX,)), places, FLAT) == \
        examine(own, Places(HOMES, {}, {}), FLAT)


def test_without_an_ear_nothing_is_said_of_two_examinations():
    home = Home(ears="", box=6.0)
    assert home.walk() == ""
    assert home.rooms.proof.passed and home.rooms.proof.alone is None
    assert "e4" not in json.dumps(home.rooms.written()) and "hears" in home.rooms.written()


# --- ears come and go ---------------------------------------------------------------------------
def beside(rooms, waits):
    """Somebody who does the work later: what is asked for lies in ``waits`` until it is called."""
    rooms.run = lambda what, work, done: waits.append((what, work, done))


def test_the_examination_without_one_ear_is_made_before_an_ear_falls_silent(taught):
    home, waits = Home(taught), []
    beside(home.rooms, waits)
    made = []
    for _ in range(5):
        home.rooms.look()
        if waits:
            what, work, done = waits.pop()
            made.append(what)
            done(work())
    assert made == ["prove"] * 3 and not waits
    assert set(home.rooms._learned.proofs) == {frozenset(x) for x in (
        ("box", "b", "c"), ("box",), ("b", "c"), ("box", "b"), ("box", "c"))}
    home.there = "b"
    assert right(home, "Kitchen") > .5 and not waits, "it was there at once"


def test_two_ears_that_fall_silent_at_once_leave_the_answer_to_what_was_examined(taught):
    """Until the examination by the rest is made, those of them count that were examined together."""
    home, waits = Home(taught, hears_box=False), []
    home.rooms.look()
    beside(home.rooms, waits)
    home.there = "b"
    assert not any(home.stay("Kitchen", 10)) and home.rooms._by == frozenset()
    home.how = {}                                              # the box is there again
    home.stay("Kitchen", 1)
    assert home.rooms._by == {BOX}, "the ear b alone with the box was never examined"
    home.rooms.look()
    (what, work, done), = waits
    done(work())
    home.stay("Kitchen", 1)
    assert what == "prove" and home.rooms._by == {BOX, "b"} and home.rooms.temper


def test_when_an_ear_falls_silent_only_what_the_others_have_shown_is_believed(taught):
    home = Home(taught)
    assert right(home, "Kitchen") > .8
    home.there = ""                                            # both chargers are pulled out
    assert not any(home.stay("Kitchen", 40, box=20.0)), "the box alone has failed"
    home.there = "b"
    named = right(home, "Kitchen")
    one = home.rooms._learned.proofs[frozenset({BOX, "b"})]
    assert one.right > home.rooms.proof.alone.right
    assert (named > .6) is one.passed
    home.there = "bc"
    assert right(home, "Bedroom") > .8, "both are back"
    assert home.rooms.proof.passed, "what the walk has shown is not changed by that"


def test_when_the_board_is_missing_the_ears_name_the_room_by_themselves(taught):
    home = Home(taught, hears_box=False)
    assert right(home, "Kitchen") > .7
    assert home.rooms._learned.proofs[frozenset("bc")].passed


def test_an_ear_that_came_after_the_walk_says_nothing_until_the_next_one():
    home = Home(ears="b")
    home.walk()
    before = home.rooms.proof
    home.there, home.rooms.ears = "bc", dict(EARS)
    said = home.stay("Kitchen", 20)
    lines = home.rooms._learned.model._of["Kitchen"]
    assert not any(k.startswith("e4712") for k in lines) and said[-1].room == "Kitchen"
    assert home.rooms.proof == before
    assert home.walk() == ""
    assert any(k.startswith("e4712") for k in home.rooms._learned.model._of["Kitchen"])


def test_what_an_ear_has_taught_rests_while_it_stands_elsewhere_and_nothing_of_the_others(taught):
    """Before, its examples were deleted, and one drag with the mouse could cost them (SPEC 5.2)."""
    home = Home(taught)
    whole, alone = home.rooms.proof, home.rooms.proof.alone
    assert right(home, "Kitchen") > .8
    home.rooms.rest = frozenset("c")
    home.rooms.look()
    named = right(home, "Kitchen")
    p = home.rooms.proof
    assert p.of == alone.of and p.alone == alone and p.right > alone.right and named > .6
    assert home.rooms._by == {BOX, "b"}, "its lines are heard, but say nothing"
    home.rooms.rest = frozenset("bc")
    home.stay("Kitchen", 1)
    p = home.rooms.proof
    assert p.alone is None and (p.right, p.of) == (alone.right, alone.of)
    home.rooms.rest = frozenset()
    assert home.rooms.proof is whole and right(home, "Bedroom") > .8, "it is back, and nothing was made anew"
    assert home.rooms.written()["looks"] == taught["looks"]


def test_a_new_walk_replaces_what_an_ear_said_from_another_room(taught):
    home = Home(taught)
    home.rooms.rest = frozenset("c")
    assert home.walk() == ""
    old, new = [x for x in home.rooms._looks if x.round <= 3], [x for x in home.rooms._looks if x.round > 3]
    assert old and new and not any(k.startswith("e4712") for x in old for k in x.much)
    assert all(any(k.startswith("e4712") for k in x.much) for x in new) and not home.rooms.rest
    assert all(any(k.startswith("e4711") for k in x.much) for x in old)


def test_an_ear_that_is_moved_during_the_walk_loses_what_it_has_said_so_far():
    home = Home(box=6.0)
    r = home.rooms
    r.walk(tuple(FLAT), home.at)
    for i, room in enumerate(tuple(FLAT) * 3):
        r.enter(room, home.at)
        home.stay(room, 20)
        if i == 3:
            r.ear_moved("b")
    assert r.finish(home.at) == ""
    per = [any(k.startswith("e4711") for k in x.much) for x in r._looks]
    assert not any(per[:30]) and all(per[-30:]) and len(per) > 60
    assert all(any(k.startswith("e4712") for k in x.much) for x in r._looks)


# --- on the card ----------------------------------------------------------------------------------
def test_a_new_start_knows_which_ear_heard_which_line(taught):
    said = json.loads(json.dumps(taught))
    assert said["hears"][at_ear("4711", "aa")] == "b" and BOX not in said["hears"].values()
    home, fresh = Home(said), Rooms(said)
    assert fresh.proof == home.rooms.proof and fresh.proof.alone is not None
    assert right(home, "Bedroom") > .8


def test_the_file_of_a_long_walk_with_many_ears_can_be_read_again(taught):
    r = Rooms(json.loads(json.dumps(taught)))
    names = [f"e4294967295 02:00:00:00:00:{i:02x}" for i in range(100)]
    r._looks = rooms._fitting([
        Look(i // 100, i // 20, "Kitchen" if i % 40 < 20 else "Bedroom",
             dict.fromkeys(names, -33.3)) for i in range(rooms.LOOKS_MAX)])
    r._hears = dict.fromkeys(names, "b")
    said = json.dumps(r.written())
    assert len(said) < files.READ_MAX and len(r._looks) >= 500
    assert Rooms(json.loads(said))._looks == r._looks


def test_a_phone_that_is_carried_teaches_at_no_ear():
    home = Home(box=6.0)
    r = home.rooms
    r.walk(tuple(FLAT), home.at)
    for room in tuple(FLAT) * 3:
        r.enter(room, home.at)
        home.stay(room, 20)
    r.carry(["aa"])
    assert r.finish(home.at) == ""
    taught = {k for x in r._looks for k in x.much}
    assert len(taught) == 15 and "aa" not in {plain(k) for k in taught}


def test_an_ear_whose_room_is_spelt_otherwise_stands_in_the_same_room(taught):
    home = Home(taught)
    before = home.rooms.proof
    home.rooms.ears = {"b": "KITCHEN", "c": "bedroom"}
    assert right(home, "Kitchen") > .8 and home.rooms.proof == before
    assert set(home.rooms.chances) == set(FLAT)


@pytest.mark.parametrize("hears", [None, 5, {"e4711 aa": 7}, {"e4711 aa": "b" * 999}, ["b"]])
def test_whatever_the_file_says_of_the_ears_it_starts(taught, hears):
    r = Rooms({**json.loads(json.dumps(taught)), "hears": hears})
    r.second(1.0, True, levels("Kitchen", random.Random(1)), HOMES)
    assert r.written()["looks"]


# --- each second goes on from two seconds before ------------------------------------------------
def heard(seconds, ears, room="Kitchen"):
    rng = random.Random(5)
    return [levels(room, rng, ears) for _ in range(seconds)]


@pytest.mark.parametrize("ears", ["", "bc"])
def test_with_ears_a_look_counts_as_in_the_examination_however_often_somebody_asks(taught, ears):
    often, seldom, said = Rooms(taught), Rooms(taught), heard(41, ears)
    for i, much in enumerate(said):
        often.second(100.0 + i, True, much, HOMES)
        if i % 2 == 0:
            seldom.second(100.0 + i, True, much, HOMES)
    same = all(often.chances[room] == pytest.approx(p) for room, p in seldom.chances.items())
    assert same == bool(ears), "the box alone goes on with half of the weight each second"


def test_an_ear_that_comes_or_goes_does_not_make_the_chances_jump(taught):
    r, said = Rooms(taught), heard(60, "bc")
    for i, much in enumerate(said):
        there = "bc" if i % 20 < 10 else ""
        r.second(100.0 + i, True, {k: x for k, x in much.items() if x.ear in ("box", *there)},
                 HOMES)
        assert sum(r.chances.values()) == pytest.approx(1.0)
        assert not 6 <= i % 20 < 10 or max(r.chances, key=r.chances.get) == "Kitchen"


def test_another_number_of_rooms_forgets_the_seconds_before(taught):
    r, said = Rooms(taught), heard(12, "bc")
    for i, much in enumerate(said):
        homes = {**HOMES, "aa": "Attic"} if i == 6 else HOMES
        r.second(100.0 + i, i != 3, much, homes)
        assert i == 3 or sum(r.chances.values()) == pytest.approx(1.0)
