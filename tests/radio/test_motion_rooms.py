# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: which room. The rule that matters most: a room is never named that was not examined
here, on a walk with taps, and found to be right clearly more often than by always saying the same
one. Everything here is invented: lines, rooms and how loud they are."""
import json
import math
import random

import pytest

from core.radio import motion_rooms as rooms
from core.radio.motion_rooms import Guess, Level, Look, Places, Rooms, examine

FLAT = {"Kitchen": ("a", "b"), "Living room": ("c", "d"), "Bedroom": ("e", "f")}
HOMES = {line: room for room, lines in FLAT.items() for line in lines}


def levels(room, rng, clear=6.0, noise=2.0, missing=()):
    """Every line in a second in which somebody moves in this room."""
    loud = rng.gauss(0, 3)                                     # of the whole second: says nothing
    return {k: Level(-30 + i + loud + rng.gauss(0, noise) + clear * (home == room), -60.0, -28.0 + i,
                     3.0)
            for i, (k, home) in enumerate(HOMES.items()) if k not in missing}


class Home:
    """Somebody in invented rooms, a second at a time."""

    def __init__(self, stored=None, homes=HOMES, **how):
        self.rooms, self.homes, self.how = Rooms(stored), homes, how
        self.rng, self.at = random.Random(5), 100.0

    def stay(self, room, seconds, moves=True, **how):
        said = []
        for _ in range(seconds):
            self.at += 1
            self.rooms.second(self.at, moves, levels(room, self.rng, **{**self.how, **how}),
                              self.homes)
            said.append(self.rooms.now)
        return said

    def walk(self, order=tuple(FLAT) * 3, seconds=20, tapped=None, names=tuple(FLAT)):
        assert self.rooms.walk(names, self.at) == ""
        for i, room in enumerate(order):
            assert self.rooms.enter(tapped[i] if tapped else room, self.at)
            self.stay(room, seconds)
        return self.rooms.finish(self.at, 1_800_000_000.0)


@pytest.fixture(scope="module")
def taught():
    home = Home()
    assert home.walk() == ""
    return home.rooms.written()


# --- when it speaks ------------------------------------------------------------------------------
def test_without_a_walk_no_room_is_named_however_clear_it_looks():
    home = Home(clear=20.0, noise=.5)
    assert not any(home.stay("Kitchen", 30))
    assert home.rooms.proof is None
    assert max(home.rooms.chances, key=home.rooms.chances.get) == "Kitchen"        # for the page


def test_after_a_walk_it_names_the_room_and_how_sure_it_is():
    home = Home()
    assert home.walk() == "" and home.rooms.proof.passed
    for room in FLAT:
        said = home.stay(room, 30)[10:]
        assert sum(x is not None and x.room == room for x in said) > .8 * len(said)
    now = home.rooms.now
    assert isinstance(now, Guess) and now.sure >= home.rooms.proof.limit
    assert now.second in FLAT and now.second != now.room and now.second_sure <= 1 - now.sure
    assert sum(home.rooms.chances.values()) == pytest.approx(1)


def test_it_says_nothing_while_nothing_moves(taught):
    home = Home(taught)
    assert any(home.stay("Kitchen", 20))
    assert not any(home.stay("Kitchen", 5, moves=False)) and home.rooms.chances == {}


def test_below_its_limit_it_is_not_sure(taught):
    home = Home(taught)
    home.stay("Kitchen", 3)
    limit = home.rooms.proof.limit
    unsure = 0
    for _ in range(60):
        said = home.stay("Kitchen", 1, clear=0.0, noise=1.0)[0]
        most = max(home.rooms.chances.values())
        assert (said is not None) == (most >= limit) and (said is None or said.sure == most)
        unsure += said is None
    assert unsure > 20


def test_where_the_lines_say_nothing_the_examination_fails_and_no_room_is_ever_named():
    named = passed = 0
    for seed in range(12):
        home = Home(clear=0.0)
        home.rng = random.Random(seed)
        assert home.walk(tuple(FLAT) * 4) == ""
        passed += home.rooms.proof.passed
        if not home.rooms.proof.passed:
            named += any(home.stay("Kitchen", 60, clear=20.0))
    assert named == 0 and passed <= 1


def test_taps_that_are_wrong_fail_too():
    """In each round he taps another room than the one that he is in, and each time another one."""
    home = Home()
    assert home.walk(tapped=["Bedroom", "Kitchen", "Living room", "Kitchen", "Living room", "Bedroom",
                             "Living room", "Bedroom", "Kitchen"]) == ""
    assert not home.rooms.proof.passed and not any(home.stay("Kitchen", 30))


# --- the walk -------------------------------------------------------------------------------------
def test_the_visits_can_be_followed():
    home = Home()
    r = home.rooms
    assert r.visits == {} and not r.walking and r.room == ""
    assert r.walk(["Kitchen", " Living  room ", "Kitchen"], 100.0) == ""
    assert r.walking and r.asked == ["Kitchen", "Living room"]
    assert r.visits == {"Kitchen": 0, "Living room": 0} and r.room == ""
    r.enter("Kitchen", home.at)
    home.stay("Kitchen", 15)
    assert r.room == "Kitchen" and r.visits["Kitchen"] == 0    # it goes on
    r.enter("Living room", home.at)
    assert r.room == "Living room" and r.visits == {"Kitchen": 1, "Living room": 0}
    r.cancel()
    assert not r.walking and r.visits == {} and r.proof is None


@pytest.mark.parametrize("names, good", [
    (["Kitchen"], False), ([], False), (["Kitchen", "Kitchen"], False), (["", "\x07", "Lab"], False),
    (None, False), ("Kitchen", False), ([5, None, "Lab", "Attic"], True),
    ([f"Room {i}" for i in range(12)], True), ([f"Room {i}" for i in range(13)], False)])
def test_two_to_twelve_rooms(names, good):
    r = Rooms()
    assert (r.walk(names, 0.0) == "") is good and r.walking is good


def test_only_rooms_of_the_walk_can_be_entered():
    r = Rooms()
    assert not r.enter("Kitchen", 1.0)
    r.walk(["Kitchen", "Lab"], 0.0)
    assert r.enter("Lab", 1.0) and not r.enter("Attic", 2.0) and not r.enter(None, 3.0)
    assert r.room == "Lab"


def test_two_seconds_beside_a_tap_do_not_count():
    home = Home()
    home.walk()
    looks = home.rooms.written()["looks"]
    assert len(looks) == 9 * 9                                 # of 20 s: 2 to 18, one in two
    home = Home()
    home.rooms.walk(list(FLAT), home.at)
    for room in FLAT:
        home.rooms.enter(room, home.at)
        home.stay(room, 4)                                     # through a room, no visit
    home.rooms.pause(home.at)
    assert not any(home.rooms.visits.values())


def test_what_is_heard_while_nothing_moves_teaches_nothing():
    home = Home()
    home.rooms.walk(list(FLAT), home.at)
    home.rooms.enter("Kitchen", home.at)
    home.stay("Kitchen", 30, moves=False)
    home.rooms.pause(home.at)
    assert home.rooms.visits["Kitchen"] == 0


def test_a_pause_ends_the_visit_and_the_same_room_again_is_the_same_visit():
    home = Home()
    r = home.rooms
    r.walk(list(FLAT), home.at)
    r.enter("Kitchen", home.at)
    home.stay("Kitchen", 12)
    r.pause(home.at)
    assert r.room == "" and r.visits["Kitchen"] == 1
    home.stay("Bedroom", 30)                                   # wherever he is now
    r.enter("Kitchen", home.at)
    home.stay("Kitchen", 12)
    r.enter("Bedroom", home.at)
    assert r.visits["Kitchen"] == 1
    r.enter("Bedroom", home.at)                                # tapped twice: nothing changes
    home.stay("Bedroom", 12)
    r.enter("Kitchen", home.at)
    assert r.visits == {"Kitchen": 1, "Living room": 0, "Bedroom": 1}


def test_a_tap_by_mistake_can_be_taken_back():
    home = Home()
    r = home.rooms
    assert not r.take_back(home.at)
    r.walk(list(FLAT), home.at)
    r.enter("Kitchen", home.at)
    home.stay("Kitchen", 12)
    r.enter("Bedroom", home.at)
    home.stay("Kitchen", 12)
    assert r.take_back(home.at) and r.room == "Kitchen"
    home.stay("Kitchen", 12)
    r.pause(home.at)
    assert r.visits == {"Kitchen": 1, "Living room": 0, "Bedroom": 0}
    r.enter("Bedroom", home.at)
    assert r.take_back(home.at) and r.room == ""               # it was paused, and is so again
    assert not r.take_back(home.at)


def test_a_wrong_tap_that_was_put_right_at_once_leaves_no_trace():
    home = Home()
    r = home.rooms
    r.walk(list(FLAT), home.at)
    r.enter("Kitchen", home.at)
    home.stay("Kitchen", 12)
    r.enter("Bedroom", home.at)
    home.stay("Kitchen", 3)
    r.enter("Kitchen", home.at)
    home.stay("Kitchen", 12)
    r.enter("Living room", home.at)
    assert r.visits == {"Kitchen": 1, "Living room": 0, "Bedroom": 0}


def test_two_visits_of_each_room_are_the_least_and_the_walk_goes_on_until_then():
    home = Home()
    r = home.rooms
    assert r.finish(home.at)                                   # none has begun
    assert home.walk(("Kitchen", "Bedroom", "Kitchen", "Living room", "Bedroom")) != ""
    assert r.walking and r.room == "Bedroom" and "Living room" in r.finish(home.at)
    r.enter("Living room", home.at)
    home.stay("Living room", 20)
    assert r.finish(home.at) == "" and not r.walking and r.proof.when == 0.0
    left_out = Home()
    assert left_out.walk(("Kitchen", "Bedroom") * 3) == ""     # one room was never entered
    assert set(left_out.rooms.proof.by_room) == {"Kitchen", "Bedroom"}


def test_a_second_walk_adds_to_the_first():
    home = Home()
    home.walk()
    first = home.rooms.proof
    home.walk(tuple(FLAT) * 2)
    looks = home.rooms.written()["looks"]
    assert home.rooms.proof.of > first.of and len({x[0] for x in looks}) == 5
    assert len({x[1] for x in looks}) == 15


# --- the examination ------------------------------------------------------------------------------
def test_the_result_stands_beside_always_the_same_room():
    home = Home()
    home.rooms.walk(list(FLAT), home.at)
    for room in tuple(FLAT) * 3:
        home.rooms.enter(room, home.at)
        home.stay(room, 30 if room == "Living room" else 14)
    home.rooms.finish(home.at, 1_800_000_000.0)
    p = home.rooms.proof
    assert p.always_room == "Living room" and p.always == p.by_room["Living room"][1]
    assert p.of == sum(of for _, of in p.by_room.values())
    assert p.right == sum(right for right, _ in p.by_room.values()) > p.always
    assert p.when == 1_800_000_000.0
    limit = next(x for x in p.limits if x[0] == p.limit)
    assert (p.speaks, p.speaks_right) == limit[1:] and p.speaks_right >= .7 * p.speaks >= 7
    assert [x[0] for x in p.limits] == [.5, .6, .7, .8, .9]


def test_no_visit_is_judged_by_a_model_that_knows_its_round(monkeypatch):
    made = []

    class Watched(rooms.Model):
        def __init__(self, looks, *more):
            super().__init__(looks, *more)
            self.knows = {x.round for x in looks}
            made.append(self)

        def scores(self, now):
            asked.append(self.knows)
            return super().scores(now)
    looks = [Look(turn, 10 * turn + i, room, {k: x.much for k, x in levels(
        room, random.Random(turn * 7 + i)).items()}) for turn in (1, 2, 3)
        for i, room in enumerate(FLAT) for _ in range(4)]
    asked = []
    monkeypatch.setattr(rooms, "Model", Watched)
    examine(looks, Places(HOMES, {}, {}), list(FLAT))
    assert len(asked) == len(looks)
    assert all(x.round not in knows and len(knows) == 2 for x, knows in zip(looks, asked))


def test_a_round_never_holds_a_room_twice():
    home = Home()
    home.walk(("Kitchen", "Bedroom", "Kitchen", "Living room", "Bedroom", "Living room", "Kitchen"))
    seen = {}
    for turn, visit, room, _ in home.rooms.written()["looks"]:
        assert seen.setdefault((turn, room), visit) == visit
    assert len({turn for turn, _ in seen}) == 3


def test_many_looks_of_few_visits_are_no_proof():
    """In one long visit all looks are right or wrong together."""
    right = [(1, "Kitchen", .95, True)] * 60
    assert not rooms._better(right, .9, .5)
    assert not rooms._better(right + [(2, "Bedroom", .95, False)] * 40, .9, .5)
    assert rooms._better([(i, "Kitchen", .95, i != 3) for i in range(12) for _ in range(5)], .9, .5)


# --- which lines ----------------------------------------------------------------------------------
def test_a_line_that_is_missing_or_not_known_yet_does_not_stop_the_others(taught):
    home = Home(taught)
    said = home.stay("Kitchen", 30, missing=("a", "c", "f"))
    assert said[-1] and said[-1].room == "Kitchen"
    r = Rooms(taught)
    some = {**levels("Kitchen", random.Random(1)), "new": Level(-20.0, -50.0), "off": Level(None),
            "n7": Level(-3.0, -50.0, -40.0, 2.0), "": Level(-3.0, -50.0, -40.0, 2.0)}
    for at in range(20):
        r.second(float(at), True, some, HOMES)
    assert r.now.room == "Kitchen"
    r.second(21.0, True, {}, {})
    r.second(22.0, True, {"a": Level(math.nan, math.nan)}, {})
    assert sum(r.chances.values()) == pytest.approx(1)


def test_nothing_shows_less_than_its_floor():
    assert Level(-70.0, -50.0).much == -50.0 and Level(-40.0, -50.0).much == -40.0
    assert Level(None, -50.0).much is None and Level(-40.0).much == -40.0


def test_the_places_of_the_devices_are_a_first_guess_and_the_taps_replace_it():
    """Here the devices of the kitchen are loud when somebody is in the bedroom."""
    other = {"Kitchen": "Bedroom", "Bedroom": "Kitchen", "Living room": "Living room"}
    wrong = {line: other[room] for line, room in HOMES.items()}
    home = Home(homes=wrong)
    home.stay("Kitchen", 20)
    assert max(home.rooms.chances, key=home.rooms.chances.get) == "Bedroom"
    assert home.walk() == "" and home.rooms.proof.passed
    assert home.stay("Kitchen", 20)[-1].room == "Kitchen"


def test_taps_alone_are_enough_when_no_device_has_a_place():
    home = Home(homes={})
    home.stay("Kitchen", 5)
    assert home.rooms.chances == {}
    assert home.walk() == "" and home.rooms.proof.passed
    assert home.stay("Bedroom", 20)[-1].room == "Bedroom"


def test_a_line_belongs_to_the_ear_that_hears_it():
    """Two devices in the hallway, each heard by an ear in another room."""
    r, homes = Rooms(), {"a": "Hallway", "b": "Hallway", "c": "Hallway"}
    r.ears = {"box": "Kitchen", "e1": "Bedroom"}
    for at in range(10):
        r.second(float(at), True, {"a": Level(-20.0, -60.0, -30.0, 3.0),
                                   "b": Level(-30.0, -60.0, -30.0, 3.0, "e1"),
                                   "c": Level(-30.0, -60.0, -30.0, 3.0, "e1")}, homes)
    assert max(r.chances, key=r.chances.get) == "Kitchen"
    assert set(r.chances) == {"Hallway", "Kitchen", "Bedroom"}


def test_another_place_of_a_device_is_examined_anew(taught):
    home = Home(taught)
    home.stay("Kitchen", 1)
    before = home.rooms.proof
    home.stay("Kitchen", 1)
    assert home.rooms.proof is before
    home.homes = {**HOMES, "a": "Attic"}
    home.stay("Kitchen", 1)
    assert home.rooms.proof is not before and "Attic" in home.rooms.chances


# --- kept, and forgotten ----------------------------------------------------------------------------
def test_the_walk_outlasts_a_restart_and_is_judged_the_same(taught):
    home = Home()
    home.walk()
    again = Rooms(json.loads(json.dumps(home.rooms.written())))
    assert again.proof == home.rooms.proof and again.taught
    assert again.written() == home.rooms.written()


def test_no_time_of_a_look_is_kept(taught):
    for turn, visit, room, much in taught["looks"]:
        assert type(turn) is int and type(visit) is int and room in FLAT
        assert all(v == round(v, 1) for v in much.values())
    assert set(taught) == {"looks", "homes", "hears", "ears", "when"}


def test_what_was_learned_goes_when_the_box_is_moved(taught):
    r = Rooms(taught)
    r.ears = {"box": "Kitchen"}
    r.walk(["Kitchen", "Lab"], 0.0)
    r.forget()
    assert r.written() == {} and r.proof is None and not r.walking and r.now is None
    assert r.ears == {"box": "Kitchen"}


def test_no_more_is_kept_than_there_is_room_for(monkeypatch):
    monkeypatch.setattr(rooms, "LOOKS_MAX", 100)
    home = Home()
    for _ in range(3):
        home.walk()
    looks = home.rooms.written()["looks"]
    assert len(looks) <= 100 and home.rooms.proof
    assert max(x[0] for x in looks) == 9                       # the newest


GOOD = [1, 1, "Kitchen", {"a": -20.0, "b": -30.0}]


@pytest.mark.parametrize("stored", [
    None, [], "x", 5, {"looks": 5}, {"looks": [5, [], [1, 1, "Kitchen"], None]},
    {"looks": [[1, 1, "", {"a": 1, "b": 2}], [-1, 1, "Lab", {"a": 1, "b": 2}],
               [True, 1, "Lab", {"a": 1, "b": 2}], [1, 1.5, "Lab", {"a": 1, "b": 2}],
               [1, 1, "Lab", {"a": math.nan, "b": 2}], [1, 1, "Lab", {"a": "x", "b": True}],
               [1, 1, "Lab", {"a": 1e300, "b": 2}], [1, 1, "Lab", {"n1": 1, "b": 2}],
               [1, 1, 7, {"a": 1, "b": 2}], [1, 1, "Lab", [1, 2]]]},
    {"ears": 5, "homes": [], "hears": {"a": 5}, "when": "now"},
    {"rooms": [["Kitchen", 1, [{"a": .5}] * 9]], "strengths": {"a": -50}}])        # of the old kind
def test_a_file_that_is_damaged_or_old_teaches_nothing(stored):
    r = Rooms(stored)
    assert not r.taught and r.proof is None and r.written() == {}
    r.second(1.0, True, levels("Kitchen", random.Random(1)), HOMES)
    assert r.now is None


def test_what_is_sound_in_a_damaged_file_is_kept(taught):
    torn = {**taught, "looks": [None, *taught["looks"][:40], ["x"], *taught["looks"][40:]],
            "ears": {"box": "Kitchen", "e": 5}, "homes": {**taught["homes"], "z": None}}
    r = Rooms(torn)
    assert r.written()["looks"] == taught["looks"] and r.ears == {"box": "Kitchen"}
    assert Rooms({"looks": [GOOD]}).proof is None              # one look is no examination


@pytest.mark.parametrize("at", [50.0, 5000.0])
def test_a_clock_that_jumps_begins_anew(taught, at):
    home = Home(taught)
    home.stay("Kitchen", 20)
    home.at = at
    home.stay("Bedroom", 1)
    assert max(home.rooms.chances.values()) < .9


def test_a_device_that_goes_to_5_ghz_keeps_its_room_but_teaches_another_pattern(taught):
    r = Rooms(taught)
    for i in range(3):
        lines = levels("Kitchen", random.Random(i))
        lines["5 a"] = lines.pop("a")
        r.second(5000.0 + i, True, lines, HOMES)
    assert r.chances and r._homes["5 a"] == "Kitchen" == r._homes["a"]
    assert "5 a" not in r._model.middle and r.written()["looks"] == taught["looks"]
