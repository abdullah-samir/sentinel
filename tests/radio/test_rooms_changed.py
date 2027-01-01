# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What becomes of a walk when a room gets another name, is deleted, or is joined to another one: nothing that was
learned is ever thrown away or written anew, and taking it back gives the same answers as before."""
import types

import pytest

from core.radio import motion_rooms, places, room_book, room_first
from core.radio.motion_rooms import Rooms
from tests.radio.test_motion_rooms import FLAT, HOMES, Home

IDS = {"Kitchen": "r000001", "Living room": "r000002", "Bedroom": "r000003"}
BY_ID = {line: IDS[room] for line, room in HOMES.items()}
KITCHEN, LIVING, BEDROOM = IDS.values()


class ById(Home):
    """The same invented home, but its rooms are ids."""

    def stay(self, room, seconds, moves=True, **how):
        name = next((n for n, id_ in IDS.items() if id_ == room), room)
        return super().stay(name, seconds, moves, **how)


@pytest.fixture(scope="module")
def taught():
    home = ById(homes=BY_ID)
    assert home.walk(order=tuple(IDS.values()) * 3, names=tuple(IDS.values())) == ""
    return home.rooms.written()


def named(home, room, seconds=30):
    return [g.room if g else "" for g in home.stay(room, seconds)]


def test_ids_say_exactly_what_names_said(taught):
    names = Home()
    assert names.walk() == ""
    old, new = names.rooms.proof, Rooms(taught).proof
    assert (old.right, old.of, old.limit) == (new.right, new.of, new.limit)
    assert {IDS[r]: n for r, n in old.by_room.items()} == new.by_room
    a = named(Home(names.rooms.written()), "Kitchen")
    assert [IDS.get(r, "") for r in a] == named(ById(taught, BY_ID), KITCHEN) and any(a)


def test_the_scoring_and_the_ids_live_together(taught):
    """Two branches changed the same second: how steadily a line has told the rooms apart, and rooms that are ids, deleted or
    joined. The same walk by word and by id: the same chances to the last digit, and what a deleted room had is nobody's."""
    names = Home()
    assert names.walk() == ""
    ids, words = (r._learned.model._wanders for r in (Rooms(taught), names.rooms))
    assert ids and ids == words
    word, id_, gone = Home(names.rooms.written()), ById(taught, BY_ID), ById(taught, BY_ID)
    gone.rooms.into = {BEDROOM: ""}
    for room in ("Kitchen", "Bedroom", "Living room") * 4:
        for home in (word, id_, gone):
            home.stay(room, 3)
        assert {IDS[r]: p for r, p in word.rooms.chances.items()} == id_.rooms.chances
        assert id_.rooms.chances == id_.rooms.all_chances == gone.rooms.all_chances
        assert gone.rooms.chances == {r: p for r, p in id_.rooms.chances.items() if r != BEDROOM}
        assert sum(gone.rooms.chances.values()) + gone.rooms.all_chances[BEDROOM] == pytest.approx(1)


def test_a_new_name_is_not_examined_anew(taught, monkeypatch):
    home = ById(taught, BY_ID)
    named(home, KITCHEN, 3)
    monkeypatch.setattr(motion_rooms, "examine", lambda *a: pytest.fail("examined anew"))
    named(home, KITCHEN, 3)                                # the list of rooms has another name now: nothing to do


def test_a_deleted_room_is_never_told_and_no_other_one_is_told_instead(taught):
    home = ById(taught, BY_ID)
    before = named(home, BEDROOM)
    home.rooms.into = {BEDROOM: ""}
    told = named(home, BEDROOM)
    assert before.count(BEDROOM) > 20 and told[8:] == [""] * 22
    assert BEDROOM not in home.rooms.chances and "" not in home.rooms.chances
    assert named(home, KITCHEN).count(KITCHEN) > 20
    home.rooms.into = {}                                   # taken back
    assert named(home, BEDROOM).count(BEDROOM) > 20


def test_joined_rooms_are_told_as_one(taught):
    home = ById(taught, BY_ID)
    home.rooms.into = {BEDROOM: KITCHEN}
    assert named(home, BEDROOM).count(KITCHEN) > 20 and named(home, KITCHEN).count(KITCHEN) > 20
    assert named(home, LIVING)[8:].count(KITCHEN) == 0


def test_the_examination_is_told_for_the_rooms_that_there_are(taught):
    proof = Rooms(taught).proof
    one = proof.said_as({BEDROOM: KITCHEN})
    assert set(one.by_room) == {KITCHEN, LIVING} and one.of == proof.of and one.right >= proof.right
    assert one.by_room[KITCHEN][1] == proof.by_room[KITCHEN][1] + proof.by_room[BEDROOM][1]
    less = proof.said_as({BEDROOM: ""})
    assert less.of == proof.of - proof.by_room[BEDROOM][1] and set(less.by_room) == {KITCHEN, LIVING}
    assert less.limit == one.limit == proof.limit and proof.said_as({KITCHEN: KITCHEN}) is proof
    assert proof.said_as({BEDROOM: "", KITCHEN: ""}).limit is None      # one room alone says nothing


def test_the_table_of_the_examination_adds_up(taught):
    proof = Rooms(taught).proof
    assert sum(n for n, _ in proof.told.values()) == proof.of
    assert sum(right for _, right in proof.told.values()) == proof.right


# --- the places of the devices -------------------------------------------------------------------
NET = "02:00:00:00:00:01"                  # without a network a room is only a word: test_places.py


@pytest.fixture
def config(tmp_path):
    config = types.SimpleNamespace(root=tmp_path)
    room_book.enter(config, NET)
    return config


LAMP, PLUG = "02:00:00:00:01:01", "02:00:00:00:01:02"


def said(config):
    return {k: v["place"] for k, v in places.places(config).items()}


def test_a_new_name_of_a_room_is_the_new_name_of_every_place_in_it(config):
    places.set_place(config, LAMP, "Kitchen, On a shelf")
    places.set_place(config, PLUG, "behind the big box, kitchen")
    id_ = places.places(config)[LAMP]["room"]
    assert id_ and places.places(config)[PLUG]["room"] == id_
    mark = places.stamp(config)
    room_book.rename(config, id_, "Galley")
    assert said(config) == {LAMP: "Galley, On a shelf", PLUG: "behind the big box, Galley"}
    assert places.stamp(config) != mark                    # whoever keeps something made of them learns of it


def test_a_deleted_room_leaves_the_spot_and_comes_back_with_the_devices(config):
    places.set_place(config, LAMP, "Kitchen, On a shelf")
    places.set_place(config, PLUG, "Kitchen")
    id_ = places.places(config)[LAMP]["room"]
    room_book.delete(config, id_)
    assert said(config) == {LAMP: "On a shelf"} and places.places(config)[LAMP]["room"] == ""
    room_book.back(config, id_)
    assert said(config) == {LAMP: "Kitchen, On a shelf", PLUG: "Kitchen"}


def test_joined_rooms_show_the_name_that_stays(config):
    places.set_place(config, LAMP, "Dining corner, On a table")
    places.set_place(config, PLUG, "Kitchen")
    a, b = (places.places(config)[k]["room"] for k in (LAMP, PLUG))
    room_book.join(config, a, b)
    assert said(config) == {LAMP: "Kitchen, On a table", PLUG: "Kitchen"}


def test_places_from_before_the_list_are_taken_over_without_a_loss(config):
    old = {LAMP: {"place": "Kitchen, On a shelf", "at": 5.0}, PLUG: {"place": "In a bag", "at": 6.0},
           "192.0.2.7": {"place": "cupboard, room 2", "at": 7.0}}
    places.files.write_json(places.path(config), old, durable=True)
    assert said(config) == {k: v["place"] for k, v in old.items()}       # also before anything was taken over
    for _ in range(2):
        room_first.take_over(config, NET, old)             # all three are behind the router of now
    assert said(config) == {k: v["place"] for k, v in old.items()}
    assert {r.name for r in room_book.load(config).shown()} == {"Kitchen", "Room 2"}
    assert {k: v["at"] for k, v in places.places(config).items()} == {k: v["at"] for k, v in old.items()}
    raw = places.files.read_json(places.path(config))
    assert {k: v["place"] for k, v in raw.items()} == {k: v["place"] for k, v in old.items()}      # for an older program


def test_without_the_list_of_rooms_the_places_still_say_what_was_written(config):
    places.set_place(config, LAMP, "Kitchen, On a shelf")
    room_book.path(config).unlink()
    assert said(config) == {LAMP: "Kitchen, On a shelf"}
