# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The places where the box stands and stood, without a radar: how one is known again by the strengths, what is kept of
it, and which one goes when there are too many. The strengths are invented."""
import json
import random

import pytest

from core.radio.motion_map import Directions, Together
from core.radio.motion_place import Places
from core.radio.motion_stands import (ALL_MOST, ASK, EACH_MOST, LATE_S, MOST, PAIRS_MOST, SAME, SOON_S, VERSION, Stand,
                                      Stands, apart, carried, is_id, there, which)

HOME, HOME_2, OFFICE = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:99:01"
NAMES = [f"00:00:5e:00:53:{n:02x}" for n in range(16, 40)]
ROUTER = HOME.lower()


def strengths(n=6, first=-45, each=-4):
    return {NAMES[i]: first + each * i for i in range(n)}


def day(stood, spread=3.0, rng=None, shift=0.0):
    """The same place on another day."""
    rng = rng or random.Random(1)
    return {k: round(min(-1, v + shift + rng.gauss(0, spread))) for k, v in stood.items()}


def off(stood, by, only=None):
    """``by`` dB away, up and down in turn."""
    return {k: v + (by if i % 2 else -by) for i, (k, v) in enumerate(stood.items()) if only is None or i < only}


def stand(id_, stood=None, **more):
    return Stand(id_, HOME, stood=stood or {}, **more)


def home(net):
    return "h1a2b3c" if net in (HOME, HOME_2) else ""


def again(stands):
    """Written to the card and read again."""
    return Stands(json.loads(json.dumps(stands.written())))


# --------------------------------------------------------------------------- after a start in the same network
@pytest.mark.parametrize("stand_there, heard", [(1, 1), (2, 2), (4, 2), (6, 3), (12, 5), (12, 12)])
def test_where_it_stood_it_stands_also_in_a_small_home_and_with_half_of_the_devices_off(stand_there, heard):
    rng, stood = random.Random(3), strengths(stand_there, each=-2)
    says = [carried(stood, dict(list(day(stood, rng=rng).items())[:heard])) for _ in range(200)]
    assert says.count(False) >= 199 and None not in says


def test_half_of_the_devices_say_that_it_was_carried_and_never_a_single_one_of_many():
    stood = strengths(6)
    assert carried(stood, {**stood, **off(dict(list(stood.items())[:3]), 10)}) is True
    assert carried(stood, {**stood, **off(dict(list(stood.items())[:2]), 30)}) is False
    assert carried(stood, dict(list(stood.items())[:1])) is None and carried(stood, {}) is None
    lamp = strengths(1)
    assert carried(lamp, lamp) is False and carried(lamp, off(lamp, 12)) is True          # it is the only one
    assert carried({}, stood) is None


def test_three_entries_of_one_device_are_one_witness():
    """The router was put on another shelf: its three radios are one device, and five others say that nothing was moved."""
    stood = strengths(8)
    now = {**stood, **off(dict(list(stood.items())[:4]), 20)}
    box = set(list(stood)[:4])
    assert carried(stood, now) is True
    assert carried(stood, now, lambda k: "box" if k in box else k) is False
    assert sorted(apart(stood, now, lambda k: "box" if k in box else k)) == [0, 0, 0, 0, 20]


# --------------------------------------------------------------------------- which place is it?
def test_the_nearest_of_the_places_that_fit_is_the_one():
    study, kitchen, hall = (stand(f"s00000{n}", s) for n, s in enumerate(
        (strengths(8), strengths(8, -75, 4), strengths(8, -48))))
    places = [study, kitchen, hall]
    assert which(places, day(study.stood, 1), 60.0) == (study, SAME)
    assert which(places, day(kitchen.stood, 1), 60.0) == (kitchen, SAME)
    assert which(places, day(hall.stood, 1), 60.0) == (hall, SAME)
    assert which(places, off(study.stood, 25), 9e9) == (None, "") == which([], study.stood, 9e9)


def test_in_between_the_owner_is_asked_but_not_in_the_first_moments():
    study = stand("s000001", strengths(6))
    beside = off(study.stood, 7)
    assert which([study], beside, SOON_S - 1) == (None, "")
    assert which([study], beside, SOON_S) == (study, ASK)
    kitchen = stand("s000002", off(study.stood, 3))
    assert which([study, kitchen], beside, SOON_S) == (kitchen, SAME)


@pytest.mark.parametrize("stand_there, heard", [(1, 1), (2, 2), (2, 1), (6, 3), (6, 2), (12, 6)])
def test_too_few_devices_prove_nothing_and_after_ten_minutes_the_owner_is_asked(stand_there, heard):
    study = stand("s000001", strengths(stand_there))
    now = dict(list(study.stood.items())[:heard])
    assert which([study], now, LATE_S - 1) == (None, "")
    assert which([study], now, LATE_S) == (study, ASK)
    assert which([study], off(now, 14), LATE_S) == (None, "")          # these few say that it is not there


def test_without_a_common_device_nobody_is_asked():
    assert which([stand("s000001", strengths(3))], {"z": -50}, 9e9) == (None, "")
    assert which([stand("s000001")], strengths(3), 9e9) == (None, "")


def test_the_routers_own_line_is_no_witness():
    """A router can change its power by itself, and it is heard in every room."""
    study = stand("s000001", {ROUTER: -40, **strengths(2)}, router=ROUTER)
    assert which([study], {ROUTER: -40, **strengths(2)}, 60.0) == (None, "")
    five = stand("s000002", {ROUTER: -40, **strengths(5)}, router=ROUTER)
    assert which([five], strengths(3), 60.0) == (five, SAME)           # three of five, and not three of six


def test_of_two_places_alike_the_one_used_last_is_meant():
    a, b = stand("s000001", strengths(6)), stand("s000002", strengths(6))
    assert which([a, b], strengths(6), 60.0)[0] is b


# --------------------------------------------------------------------------- the owner has said the room
def test_who_says_the_room_is_believed_unless_the_strengths_say_that_it_is_another_spot():
    desk, shelf = stand("s000001", strengths(6)), stand("s000002", strengths(6, -80, 5))
    assert there([desk, shelf], off(desk.stood, 7), 0.0) is desk       # in between, and nobody has to ask
    assert there([desk, shelf], day(shelf.stood, 2), 0.0) is shelf
    assert there([desk], off(desk.stood, 14), 9e9) is None
    lamp = stand("s000003", strengths(1))
    assert there([lamp], strengths(1), 0.0) is lamp                    # a home with one lamp
    assert there([desk], strengths(1), 0.0) is None and there([desk], strengths(1), LATE_S) is desk
    assert there([desk], {}, LATE_S - 1) is None and there([desk], {}, LATE_S) is desk     # no lamp at all


# --------------------------------------------------------------------------- the list
def filled(stands, net=HOME, **more):
    """One more place behind this router, with a room."""
    return stands.use(stands.new(room="Study", in_="r0c4d1e", **more), net)


def test_an_empty_place_goes_when_the_box_leaves_it_and_all_others_stay():
    stands = Stands()
    empty = stands.use(stands.new(), HOME)
    assert stands.last(HOME) is empty and stands.list == [empty] and is_id(empty.id)
    study = filled(stands)
    assert stands.list == [study] and stands.last(HOME) is study
    office = stands.use(stands.new(), OFFICE)
    assert stands.list == [study, office] and stands.last(HOME) is study
    stands.use(study, HOME)
    assert stands.list == [study] and stands.last(OFFICE) is None
    for what in ({"walk": "w1a2b3c"}, {"tests": {"alone": (9, 10)}}, {"taught": {"people": []}},
                 {"directions": Directions({"a": 1.0})}):
        kept = stands.use(stands.new(**what), OFFICE)
        stands.use(study, HOME)
        assert kept in stands.list, what
    light = stands.use(stands.new(directions=Directions(hand={"n4": (.5, .5)})), OFFICE)
    stands.use(study, HOME)
    assert light not in stands.list                                    # nobody finds a light again


def test_seven_spots_in_one_evening_and_the_place_that_was_taught_is_still_there():
    stands = Stands()
    taught = filled(stands, walk="w1a2b3c")
    for n in range(7):
        stands.use(stands.new(), HOME)
        stands.trim(home)
    assert taught in stands.list
    spots = [filled(stands) for n in range(20) if not stands.trim(home)]
    stands.trim(home)
    assert len(stands.list) == MOST and stands.list == [taught, *spots[-MOST + 1:]]


def test_the_longest_unused_goes_first_and_those_with_a_walk_last():
    stands = Stands()
    rows = [filled(stands, walk="w%06x" % n if n % 3 == 0 else "") for n in range(MOST + 1)]
    stands.use(rows[1], HOME)                                          # it was used again since
    stands.trim(home)
    assert len(stands.list) == MOST and rows[2] not in stands.list and rows[1] in stands.list
    walked = [filled(stands, walk="w%06x" % (90 + n)) for n in range(MOST + 5)]
    stands.trim(home)
    assert stands.list == walked[-MOST:]


def test_the_place_of_now_and_the_one_that_is_asked_about_never_go():
    stands = Stands()
    left = filled(stands)
    walked = [filled(stands, walk="w%06x" % n) for n in range(MOST + 3)]
    stands.use(left, HOME)
    now = stands.use(stands.new(before=left.id, moved=True), HOME)
    stands.trim(home)
    assert now in stands.list and left in stands.list and len(stands.list) == MOST and walked[-1] in stands.list


def test_two_routers_of_a_home_have_ten_together_and_another_place_has_its_own():
    stands = Stands()
    for n in range(2 * MOST):
        filled(stands, (HOME, HOME_2)[n % 2])
        filled(stands, OFFICE)
    stands.trim(home)
    assert len(stands.list) == 2 * MOST and sum(s.net == OFFICE for s in stands.list) == MOST
    for n in range(ALL_MOST):
        filled(stands, f"02:00:00:01:00:{n:02x}")
    stands.trim(home)
    assert len(stands.list) == ALL_MOST and all(stands.of(id_) for id_ in stands.now.values())


# --------------------------------------------------------------------------- the file
def whole():
    stands = Stands()
    beside = Together()
    for _ in range(8):
        beside.second(["d2", "router"])
    beside.around(["d2", "router"], {}, 0.0)
    s = filled(stands, stood={ROUTER: -40, NAMES[0]: -61}, router=ROUTER, beside=beside, walk="w1a2b3c", at=1767186000.0,
               directions=Directions({NAMES[0]: 33.3, "n4": 5.0}, {NAMES[1]: (.5, -.25)}, True), north=120.5,
               tests={"alone": (9, 10)}, taught={"strengths": {}, "people": [[1, 1, []]], "by": "1"})
    return stands, s


def test_a_place_comes_back_from_its_file():
    stands, s = whole()
    got = again(stands)
    here = got.last(HOME)
    assert got.written() == stands.written() and "n4" not in json.dumps(got.written())
    for name in ("id", "net", "room", "in_", "stood", "router", "north", "walk", "tests", "taught", "faces", "at"):
        assert getattr(here, name) == getattr(s, name), name
    assert here.directions == Directions({NAMES[0]: 33.3}, {NAMES[1]: (.5, -.25)}, True)
    assert here.beside.near("d2", "router") == 1 and not here.faces and not here.moved
    said = stands.written()
    assert said["now"] == {HOME: s.id} and set(said["list"][0]) >= {
        "id", "net", "room", "in", "stood", "looked", "angles", "hand", "north", "beside", "walk", "tests", "taught",
        "faces", "at"}                                                 # SPEC 3.4


def test_directions_that_wait_are_kept_beside_those_that_were_shown_since():
    stands, s = whole()
    s.turned()
    assert s.faces and not s.directions.any and s.north is None
    s.directions.hand[NAMES[2]] = (0.0, 1.0)
    row = stands.written()["list"][0]
    assert row["faces"] is True and row["angles"] == {NAMES[0]: 33.3} and row["north"] == 120.5
    yes, no = again(stands).last(HOME), again(stands).last(HOME)
    assert yes.faces and yes.directions.hand == {NAMES[2]: (0.0, 1.0)}
    yes.faces_as_before(True)
    assert yes.directions == Directions({NAMES[0]: 33.3}, {NAMES[1]: (.5, -.25), NAMES[2]: (0.0, 1.0)}, True)
    assert yes.north == 120.5 and not yes.faces
    no.faces_as_before(False)
    assert no.directions == Directions({}, {NAMES[2]: (0.0, 1.0)}) and no.north is None and not no.faces


def test_turning_round_says_anew_where_all_stand_but_nothing_of_who_was_put_there_by_hand():
    _, s = whole()
    s.looked({NAMES[3]: 90.0}, 45.0)
    assert s.directions == Directions({NAMES[3]: 90.0}, {NAMES[1]: (.5, -.25)}, True) and s.north == 45.0
    assert not s.faces and s.room == "Study" and s.walk and s.stood
    s.turned()
    s.looked({NAMES[4]: 10.0}, None)                                   # the box is back, and somebody looks round at once
    assert s.directions.angles == {NAMES[4]: 10.0} and s.north is None
    assert s.faces, "whether the lamp still stands where he had put it only he knows"
    s.faces_as_before(True)
    assert s.directions == Directions({NAMES[4]: 10.0}, {NAMES[1]: (.5, -.25)}, True)


def test_carried_twice_before_anybody_answered_nothing_is_lost():
    _, s = whole()
    s.turned()
    s.turned()
    s.faces_as_before(True)
    assert s.directions.angles and s.directions.hand and s.north == 120.5


def test_a_place_where_a_walk_was_begun_is_kept():
    stands = Stands()
    begun = stands.use(stands.new(begun="w1a2b3c"), HOME)
    stands.use(stands.new(), OFFICE)
    assert again(stands).of(begun.id).begun == "w1a2b3c" and not begun.bare


@pytest.mark.parametrize("raw", [
    None, [], "x", {"v": 1}, {"v": VERSION + 1, "list": [{"id": "s1a2b3c", "net": HOME, "room": "Study"}]},
    {"v": 1, "now": [1], "list": {"a": 1}}, {"v": 1, "now": {HOME: ["s1a2b3c"]}, "list": [3, None, {}, {"id": "x"}]},
    {"v": 1, "now": {HOME: "s999999"}, "list": [{"id": "s1a2b3c", "net": 5}]}])
def test_a_file_that_makes_no_sense_is_none(raw):
    stands = Stands(raw)
    assert stands.list == [] and stands.now == {} and stands.last(HOME) is None


def test_odd_files_never_make_it_stumble():
    rng = random.Random(4)
    odd = [None, True, -1, 1e999, "d1", "", [], {}, [1, 2], {"d1": "d2"}, ["d1", "d2", 3], "n1", [["a", "b", 1]], "s1a2b3c",
           {"alone": [3, 5]}, {"alone": [11, 10], "walk": ["x", 1]}, {"hand": {"a": [.1, .2]}}]
    names = ["room", "in", "stood", "looked", "angles", "hand", "north", "beside", "walk", "tests", "taught", "faces", "since",
             "before", "moved", "no", "router", "at"]
    for n in range(3000):
        row = {k: rng.choice(odd) if rng.random() < .6 else {str(rng.choice(odd)): rng.choice(odd)} for k in names}
        said = {"v": 1, "now": {HOME: rng.choice(odd)}, "list": [{**row, "id": "s1a2b3c", "net": HOME}, rng.choice(odd)]}
        stands = Stands(said)
        assert len(stands.list) == 1
        assert again(stands).written() == stands.written()
        stands.use(stands.new(), HOME)
        stands.trim(home)
        which(stands.list, {"a": -50}, 9e9)
        there(stands.list, {"a": -50}, 9e9)


def test_a_place_with_everything_in_it_stays_small():
    """Sixty devices of which every two were restless together: a table of 1770 pairs."""
    stands, beside, keys = Stands(), Together(), [f"d{n}" for n in range(1, 61)]
    rng = random.Random(2)
    for _ in range(4000):
        beside.second(rng.sample(keys, 5))
    beside.around(keys, {}, 0.0)
    ids = [f"00:00:5e:00:53:{n:02x}" for n in range(60)]
    for n in range(MOST):
        filled(stands, stood=dict.fromkeys(ids, -60), beside=beside, walk="w1a2b3c",
               directions=Directions(dict.fromkeys(ids, 123.4), dict.fromkeys(ids, (.123, -.456)), True))
    kept = stands.written()["list"][0]["beside"]
    assert len(kept["both"]) == PAIRS_MOST and len(json.dumps(stands.written())) < 150_000     # ten of the biggest
    for name in (-1, 0):
        there_ = again(stands).list[name].beside
        assert there_.order == beside.order and there_.near(*kept["both"][0][:2]) == beside.near(*kept["both"][0][:2])
    stands.list[0].stood = {f"id{n}": -50 for n in range(EACH_MOST + 50)}
    assert len(again(stands).list[0].stood) == EACH_MOST


# --------------------------------------------------------------------------- what an older program has written
def head(**what):
    """One network as ``motion-place.json`` has it."""
    return {"nets": {HOME: {"keys": {NAMES[0]: "d4"}, "north": None, "looked": False, "angles": {}, "hand": {},
                            "beside": {}, "stood": strengths(4), "room": "Study", **what}}}


def test_the_places_of_before_are_taken_over_once():
    places = Places(head(hand={NAMES[0]: [.5, .5]}), meant=lambda net, word: {"Study": "r0c4d1e"}.get(word, ""))
    s = places.stands.last(HOME)
    assert (s.room, s.in_, s.stood, s.directions.hand) == ("Study", "r0c4d1e", strengths(4), {NAMES[0]: (.5, .5)})
    here = places.enter(HOME)
    assert here.stand is s and here.keys == {NAMES[0]: "d4"} and not s.faces
    stored = json.loads(json.dumps((places.written(), places.stands.written())))
    twice = Places(stored[0], Stands(stored[1]))
    assert twice.enter(HOME).stand.id == s.id and len(twice.stands.list) == 1
    assert stored[0]["nets"][HOME]["stand"] == s.id and stored[0]["nets"][HOME]["in"] == "r0c4d1e"
    assert Places({"nets": {HOME: {"keys": {NAMES[0]: "d4"}, "room": "", "stood": {}}}}).stands.list == []


def older(stands, **what):
    """The new program has written its places, then the older one ran, which knows no ``stand`` and no ``in``."""
    s = Stands(json.loads(json.dumps(stands.written())))
    return Places(head(**what), s, lambda net, word: {"Study": "r0c4d1e", "Office": "r0c4d1e", "Attic": "r5b2c3d"}.get(word, ""))


def test_what_the_older_program_has_changed_counts_and_nothing_else_is_lost():
    stands = Stands()
    s = filled(stands, stood=strengths(4), walk="w1a2b3c", tests={"alone": (9, 10)},
               directions=Directions({NAMES[1]: 90.0}, {}, True), north=10.0)
    same = older(stands, angles={NAMES[1]: 90.0}, looked=True, north=10.0).stands
    assert same.written() == stands.written()
    now = older(stands, room="Attic", angles={NAMES[1]: 45.0}, looked=True, north=20.0, stood=day(s.stood, 2)).stands.last(HOME)
    assert (now.id, now.room, now.in_, now.walk, now.tests) == (s.id, "Attic", "r5b2c3d", "w1a2b3c", {"alone": (9, 10)})
    assert now.directions.angles == {NAMES[1]: 45.0} and now.north == 20.0 and now.stood == day(s.stood, 2)
    named = older(stands, room="Office").stands.last(HOME)             # a former name of the same room
    assert (named.room, named.in_) == ("Study", "r0c4d1e")
    empty = older(stands, room="").stands.last(HOME)                   # that program throws it away after "Look round"
    assert (empty.id, empty.room, empty.directions.angles) == (s.id, "Study", {NAMES[1]: 90.0})


def test_a_box_that_was_carried_while_the_older_program_ran_has_a_new_place_and_the_old_one_rests():
    stands = Stands()
    s = filled(stands, stood=strengths(4), walk="w1a2b3c")
    for what in ({"room": "Attic", "stood": off(s.stood, 20)}, {"room": "", "stood": off(s.stood, 20)},
                 {"room": "", "stood": {}}):
        got = older(stands, **what).stands
        now = got.last(HOME)
        rests = got.of(s.id)
        if what["room"]:
            assert now.id != s.id and now.room == "Attic" and now.in_ == "r5b2c3d" and not now.walk
        assert rests.walk == "w1a2b3c" and rests.room == "Study"


def test_a_list_that_was_lost_is_made_again_under_the_same_names():
    stands = Stands()
    s = filled(stands, stood=strengths(4), walk="w1a2b3c")
    places = Places(head(stand=s.id, **{"in": "r0c4d1e"}), Stands())
    assert places.enter(HOME).stand.id == s.id and places.now.room_id == "r0c4d1e"
    assert Places(head(stand="../x")).stands.list[0].id != "../x"


# --------------------------------------------------------------------------- behind another router
def test_a_place_that_goes_along_to_another_router_is_kept_as_it_was_until_that_is_sure():
    stands, s = whole()
    stands.use(stands.along(s, HOME_2), HOME_2)
    twin = stands.of(s.twin)
    assert (s.net, twin.net, twin.walk, twin.room) == (HOME_2, HOME, "w1a2b3c", "Study") and stands.last(HOME) is twin
    s.directions.hand[NAMES[5]] = (.1, .9)                             # nothing that is done here changes that one
    s.beside.second(["d2", "router"])
    assert NAMES[5] not in twin.directions.hand and twin.beside.written() != s.beside.written()
    stands.use(stands.along(s, OFFICE), OFFICE)
    assert len(stands.list) == 2 and stands.of(s.twin) is twin         # the first one, however many routers there are
    back = again(stands)
    here = back.last(OFFICE)
    back.sure(here)
    assert back.list == [here] and not here.twin
    stands.use(stands.along(s, HOME), HOME)
    assert stands.list == [s] and not s.twin                           # it is behind the old one again


def test_when_it_was_another_home_after_all_the_old_place_has_its_name_again():
    stands, s = whole()
    id_ = s.id
    stands.use(stands.along(s, OFFICE), OFFICE)
    s.directions.hand[NAMES[5]] = (.1, .9)
    s.tests["walk"] = (3, 10)
    twin = stands.of(s.twin)
    assert s.since(twin) == {"walk": "", "begun": "", "north": None, "tests": {"walk": (3, 10)},
                             "directions": Directions({}, {NAMES[5]: (.1, .9)}, False)}
    assert stands.as_before(s) is twin and twin.id == id_ and s.id != id_
    assert stands.last(HOME) is twin and stands.last(OFFICE) is s and not s.twin


def test_under_which_key_the_page_knows_a_device_of_several_entries_belongs_to_the_network():
    places = Places()
    places.enter(HOME).rows.update({"a": "d2", "b": "router"})
    places.enter(OFFICE).rows["c"] = "d9"
    later = Places(*json.loads(json.dumps([places.written()])), again(places.stands))
    assert later.enter(HOME).rows == {"a": "d2", "b": "router"} and later.enter(OFFICE).rows == {"c": "d9"}
    assert "rows" not in Places({"nets": {HOME: {"rows": {"a": 5, "b": "x"}}}}).written()["nets"][HOME]
