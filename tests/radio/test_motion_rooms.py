# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: which room. The rule that matters most: a room is never named that was not examined
here, on a walk with taps, and found to be right clearly more often than by always saying the same
one. Everything here is invented: lines, rooms and how loud they are."""
import json
import math
import random

import pytest

from core.radio import files, motion_rooms as rooms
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
    assert unsure > 10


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
    assert tuple(x[0] for x in p.limits) == rooms.LIMITS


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


def test_work_beside_the_engine_gets_a_copy_and_the_first_one_notices_nothing(taught):
    """Nothing that was learned is ever thrown away by itself (before, ``forget`` did that when the box was moved): a
    walk is finished in a copy, and until that is there all is as it was."""
    home = Home(taught)
    first, r = home.rooms.proof, home.rooms
    r.walk(tuple(FLAT), home.at)
    for room in tuple(FLAT) * 2:
        r.enter(room, home.at)
        home.stay(room, 20)
    copy = r.copy(home.at)                                     # the visit that goes on ends in the copy
    assert r.room == "Bedroom" and copy.room == "" and copy.visits["Bedroom"] == 2 > r.visits["Bedroom"]
    assert r.copy().visits == r.visits, "without a time it is left out"
    assert copy.finish(home.at) == "" and copy.proof.of > first.of and r.proof is first and r.walking
    home.stay("Bedroom", 20)
    r.cancel()
    assert r.written()["looks"] == taught["looks"] and r.proof is first
    assert home.stay("Kitchen", 20)[-1].room == "Kitchen"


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
    home.stay("Kitchen", 1)
    sure = home.rooms.chances["Kitchen"]
    home.at = at
    home.stay("Bedroom", 1)
    assert home.rooms.chances["Bedroom"] < sure                    # one look, not twenty


def test_a_device_that_goes_to_5_ghz_keeps_its_room_but_teaches_another_pattern(taught):
    r = Rooms(taught)
    for i in range(3):
        lines = levels("Kitchen", random.Random(i))
        lines["5 a"] = lines.pop("a")
        r.second(5000.0 + i, True, lines, HOMES)
    assert r.chances and r._homes["5 a"] == "Kitchen" == r._homes["a"]
    assert "5 a" not in r._learned.model.middle and r.written()["looks"] == taught["looks"]


# --- what the examiner tried ------------------------------------------------------------------------
def visits(rng, names, rounds, said=None, clear=0.0, looks=9):
    """A walk as the examination gets it. Each visit has a noise of its own, because nobody walks
    twice the same way. ``said``: the taps, else they are right."""
    out, last, turn, seen, visit = [], None, 1, set(), 0
    for _ in range(rounds):
        order = rng.sample(names, len(names))
        for room in order[1:] + order[:1] if order[0] == last else order:
            last, tap = room, said() if said else room
            if not out or tap != out[-1].room:
                visit += 1
                turn, seen = (turn + 1, {tap}) if tap in seen else (turn, seen | {tap})
            own = [rng.gauss(0, 1.5) for _ in range(8)]
            for _ in range(looks):
                out.append(Look(turn, visit, tap, {
                    f"l{i}": -30 + i + own[i] + rng.gauss(0, 2) + clear * (names[i % len(names)] == room)
                    for i in range(8)}))
    return out


@pytest.mark.parametrize("many", [2, 3, 4])
@pytest.mark.parametrize("by_lot", [False, True])
def test_luck_seldom_passes_however_few_the_rooms(many, by_lot):
    """Lines that say nothing, or taps by lot in rooms that could well be told apart."""
    names, passed = [f"R{i}" for i in range(many)], 0
    for seed in range(60):
        rng = random.Random(seed)
        looks = visits(rng, names, 3, (lambda: rng.choice(names)) if by_lot else None, 6.0 * by_lot)
        proof = examine(looks, Places({}, {}, {}), names)
        passed += proof is not None and proof.passed
    assert passed <= 8                                         # with the old rule up to 15
    real = examine(visits(random.Random(1), names, 3, clear=9.0), Places({}, {}, {}), names)
    assert real.passed                                         # and what is clear still passes


def test_four_visits_are_no_proof_even_when_all_are_right():
    right = [(i, "Kitchen", .95, True) for i in range(4) for _ in range(9)]
    assert not rooms._better(right, .9, .5)
    assert rooms._better(right + [(i, "Lab", .95, True) for i in (5, 6) for _ in range(9)], .9, .5)


def test_an_hour_of_short_visits_does_not_need_a_model_for_every_round(monkeypatch):
    made = []

    class Watched(rooms.Model):
        def __init__(self, looks, *more):
            super().__init__(looks, *more)
            self.knows = {x.round for x in looks}
            made.append(self)

        def scores(self, now):
            asked.append(self.knows)
            return super().scores(now)
    asked = []
    monkeypatch.setattr(rooms, "Model", Watched)
    looks = visits(random.Random(2), ["Kitchen", "Lab"], 60, clear=9.0, looks=2)
    assert examine(looks, Places({}, {}, {}), ["Kitchen", "Lab"]).passed
    assert len({x.round for x in looks}) > 50 and len(made) <= rooms.FOLDS
    assert all(x.round not in knows for x, knows in zip(looks, asked))


def test_two_spellings_are_one_room():
    homes = {**HOMES, "a": "KITCHEN", "b": "kitchen"}
    home = Home(homes=homes)
    home.rooms.ears = {"box": "living ROOM"}
    assert home.rooms.walk(["Kitchen", "kitchen "], 0.0) != ""         # that is only one
    assert home.walk(("Kitchen", "living room", "BEDROOM") * 3) == ""
    home.stay("Kitchen", 1)                                    # as long as somebody walks there are no chances
    assert len(home.rooms.chances) == 3 == len(home.rooms.proof.by_room)
    stored = home.rooms.written()
    stored["looks"][0][2] = stored["looks"][0][2].upper()
    assert len(Rooms(stored).proof.by_room) == 3


def test_a_room_in_which_nobody_walked_is_never_named():
    home = Home()
    names = ("Kitchen", "Living room")
    assert home.walk(names * 4, names=names) == "" and home.rooms.proof.passed
    said = home.stay("Bedroom", 60, clear=14.0)                # two devices stand there
    assert max(home.rooms.chances, key=home.rooms.chances.get) == "Bedroom"
    assert not any(x and x.room == "Bedroom" for x in said)
    judged = examine([x for x in home.rooms._looks], Places(HOMES, {}, {}), list(FLAT))
    assert set(judged.by_room) == set(names)


def test_a_phone_that_lay_still_at_first_teaches_nothing_once_it_is_carried():
    home = Home()
    r = home.rooms
    r.walk(list(FLAT), home.at)
    for i, room in enumerate(tuple(FLAT) * 3):
        r.enter(room, home.at)
        home.stay(room, 20)
        if i == 4:
            r.carry(["a", "somebody else"])                    # now it is seen that it moves
    assert r.finish(home.at) == ""
    assert not any("a" in much for *_, much in r.written()["looks"])
    assert all("b" in much for *_, much in r.written()["looks"])
    r.carry(["b"])                                             # after the walk nothing is lost
    assert all("b" in much for *_, much in r.written()["looks"])


def test_many_lines_never_make_a_file_that_is_too_big_to_be_read_again():
    row = {f"02:00:00:00:{i // 256:02x}:{i % 256:02x}": -20.5 for i in range(200)}
    r = Rooms({"looks": [[i // 10 + 1, i // 5 + 1, ("Lab", "Hall")[i // 5 % 2], row]
                         for i in range(1000)]})
    raw = files.dumps(r.written())
    assert r.proof and len(raw) < files.READ_MAX / 1.5
