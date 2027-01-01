# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The places of the devices: a text that a person has written, and the id of the room in it."""
import json
import types

import pytest

from core.radio import files, places, room_book

NET, OFFICE = "02:00:00:00:00:01", "02:00:00:00:00:99"
LAMP, PLUG, RADIO = "00:00:5e:00:53:11", "00:00:5e:00:53:12", "00:00:5e:00:53:13"


@pytest.fixture
def config(tmp_path):
    config = types.SimpleNamespace(root=tmp_path)
    room_book.enter(config, NET)
    return config


def said(config):
    return {k: v["place"] for k, v in places.places(config).items()}


def ids(config):
    return {k: id_ for k, (id_, _) in places.rooms(config).items()}


def test_a_text_and_the_id_of_its_room(config):
    assert places.set_place(config, LAMP.upper(), " Kitchen,  On a shelf ") == "Kitchen, On a shelf"
    places.set_place(config, PLUG, "In a bag")
    room = room_book.load(config).named("Kitchen")
    raw = files.read_json(places.path(config))
    assert raw[LAMP]["room"] == room.id and raw[LAMP]["word"] == "Kitchen" and "room" not in raw[PLUG]
    assert places.rooms(config) == {LAMP: (room.id, "Kitchen")}


def test_the_spelling_of_a_text_stays_until_the_room_gets_another_name(config):
    places.set_place(config, LAMP, "sewing room, On a shelf")
    places.set_place(config, PLUG, "SEWING ROOM")
    assert said(config) == {LAMP: "sewing room, On a shelf", PLUG: "SEWING ROOM"}
    room = room_book.load(config).shown()[0]
    assert room.name == "sewing room" and len(room_book.load(config).shown()) == 1
    room_book.rename(config, room.id, "Sewing room")       # only another spelling: the text that had the old one follows
    assert said(config)[LAMP] == "Sewing room, On a shelf"
    room_book.rename(config, room.id, "Atelier")
    assert said(config) == {LAMP: "Atelier, On a shelf", PLUG: "Atelier"}


def test_a_ready_word_makes_a_room_in_its_own_spelling(config):
    """As the radar has always shown it: "kitchen", typed on Assets, is the "Kitchen"."""
    places.set_place(config, LAMP, "on a shelf, kitchen")
    assert said(config) == {LAMP: "on a shelf, kitchen"} and places.rooms(config)[LAMP][1] == "Kitchen"
    assert [r.name for r in room_book.load(config).shown()] == ["Kitchen"]


def test_what_was_written_and_what_is_now(config):
    """Two ids: the walk goes by the first, everything that is shown by the second."""
    for key, room in ((LAMP, "Kitchen"), (PLUG, "Dining corner"), (RADIO, "Hall")):
        places.set_place(config, key, f"{room}, On a shelf")
    before = ids(config)
    room_book.join(config, before[PLUG], before[LAMP])
    room_book.delete(config, before[RADIO])
    assert ids(config) == before
    assert {k: v["room"] for k, v in places.places(config).items()} == {
        LAMP: before[LAMP], PLUG: before[LAMP], RADIO: ""}
    assert said(config) == {LAMP: "Kitchen, On a shelf", PLUG: "Kitchen, On a shelf", RADIO: "On a shelf"}
    assert places.rooms(config)[RADIO] == (before[RADIO], "")


def test_a_room_given_by_its_id_keeps_the_spot(config):
    places.set_place(config, LAMP, "cupboard, room 2", 5.0)
    study = room_book.add(config, "Study")
    assert places.set_room(config, LAMP, study.id) == "Study, cupboard"
    assert ids(config) == {LAMP: study.id} and said(config) == {LAMP: "Study, cupboard"}
    assert places.set_room(config, PLUG, study.id) == "Study"
    assert places.set_room(config, LAMP, "") == "cupboard" and places.set_room(config, PLUG, "") == ""
    assert said(config) == {LAMP: "cupboard"} and ids(config) == {} == places.without_id(config)      # it is no room
    long_ = room_book.add(config, "The room behind the big stairs")
    assert places.set_room(config, LAMP, long_.id) == "The room behind the big stairs, cupboard"[:40]
    places.set_place(config, PLUG, "On the ceiling")
    assert places.set_room(config, PLUG, long_.id) == "The room behind the big stairs"         # not half a spot
    for wrong in ("r000000", "Kitchen"):
        with pytest.raises(ValueError):
            places.set_room(config, LAMP, wrong)


def test_a_word_belongs_to_the_home_in_which_the_device_stands(config):
    """Written in the office for a lamp at home, "Attic" is a room of the home."""
    places.set_place(config, LAMP, "Kitchen")
    home = room_book.load(config).here
    files.keep(files.folder(config) / "motion-place.json", {"nets": {
        NET: {"keys": {PLUG: "d1", RADIO: "d2"}}, OFFICE: {"keys": {RADIO: "d1"}}}})
    room_book.enter(config, OFFICE)
    for key in (LAMP, PLUG, NET, RADIO, "192.0.2.7"):
        places.set_place(config, key, "Attic")
    book, now = room_book.load(config), ids(config)
    assert {k: book.home(id_) == home for k, id_ in now.items()} == {
        LAMP: True, PLUG: True, NET: True, RADIO: False, "192.0.2.7": False}
    assert book.home(now[RADIO]) == book.home(now["192.0.2.7"]) == book.here
    assert len({now[k] for k in (LAMP, PLUG, NET)}) == 1


def test_who_types_the_name_of_a_deleted_room_has_it_back(config):
    places.set_place(config, LAMP, "Office, On a shelf")
    was = ids(config)[LAMP]
    room_book.delete(config, was)
    places.set_place(config, PLUG, "office")
    assert ids(config) == {LAMP: was, PLUG: was} and said(config) == {LAMP: "Office, On a shelf", PLUG: "office"}


def test_without_a_network_a_text_is_a_text(tmp_path):
    config = types.SimpleNamespace(root=tmp_path)
    assert places.set_place(config, LAMP, "Kitchen, On a shelf") == "Kitchen, On a shelf"
    assert said(config) == {LAMP: "Kitchen, On a shelf"} and places.rooms(config) == {LAMP: ("", "Kitchen")}
    assert places.without_id(config) == {LAMP: "Kitchen"} and not room_book.path(config).exists()


def test_taken_away_together_and_put_back_together(config):
    for key in (LAMP, PLUG, RADIO):
        places.set_place(config, key, "Hall, On a shelf")
    before = files.read_json(places.path(config))
    gone = places.forget(config, [LAMP.upper(), PLUG, "nobody"])
    assert set(gone) == {LAMP, PLUG} and set(said(config)) == {RADIO}
    places.put_back(config, gone)
    assert files.read_json(places.path(config)) == before


def test_nobody_loses_a_place_because_the_file_cannot_be_read(config):
    places.set_place(config, LAMP, "Kitchen")
    whole = places.path(config).read_text()
    places.path(config).write_text(whole[:-5])
    assert said(config) == {}
    places.set_place(config, PLUG, "Hall")
    assert places.path(config).with_name("places.damaged").read_text() == whole[:-5] and set(said(config)) == {PLUG}


def test_whatever_the_file_holds_it_can_be_read(config):
    places.path(config).write_text(json.dumps({
        LAMP: {"place": "Kitchen", "room": "../x", "word": "Kitchen"}, PLUG: {"place": "Hall", "room": "r000009"},
        RADIO: {"place": " "}, "a": "b", "c": {"place": "Hall", "room": "r000009", "word": "Hall", "at": "x"}}))
    assert said(config) == {LAMP: "Kitchen", PLUG: "Hall", "c": "Hall"}
    assert places.rooms(config) == {LAMP: ("", "Kitchen"), PLUG: ("", "Hall"), "c": ("r000009", "Hall")}
    assert set(places.without_id(config)) == {LAMP, PLUG, "c"}


def test_several_devices_at_once_and_back(config):
    places.set_place(config, LAMP, "Kitchen, On a shelf", 5.0)
    raw = places._raw(config)
    study = room_book.add(config, "Study")
    before = places.set_rooms(config, {LAMP: study.id, PLUG: study.id}, 9.0)
    assert said(config) == {LAMP: "Study, On a shelf", PLUG: "Study"}
    places.put_back(config, before)
    assert places._raw(config) == raw                      # the plug had no place, and has none again
    with pytest.raises(ValueError):
        places.set_rooms(config, {LAMP: "", PLUG: "r999999"})
    assert places._raw(config) == raw
    mark = places.stamp(config)
    places.set_rooms(config, {PLUG: ""})                   # nothing to do: nothing is written
    assert places.stamp(config) == mark


def test_behind_which_router_a_device_came_into_its_home(config):
    """Should that network turn out to be another place, the device goes there (``motion_do_homes.py``)."""
    def behind():
        return {k: net for k, (_, net) in places.came_by(config).items()}
    places.set_place(config, LAMP, "Kitchen")
    hall, home = room_book.add(config, "Hall"), room_book.load(config).here
    room_book.enter(config, OFFICE)
    places.set_place(config, PLUG, "Lab")
    room_book.same(config, home)                           # the home has a new router
    were = places.set_rooms(config, {LAMP: hall.id, PLUG: hall.id, RADIO: hall.id})
    assert behind() == {LAMP: NET, PLUG: OFFICE, RADIO: OFFICE}, "from room to room of a home it stays"
    places.put_back(config, were)
    assert behind() == {LAMP: NET, PLUG: OFFICE}
    raw = files.read_json(places.path(config))
    files.write_json(places.path(config), {k: {x: y for x, y in v.items() if x != "net"} for k, v in raw.items()})
    assert behind() == {LAMP: NET, PLUG: OFFICE}, "a text from before: where the room was made"
    assert places.set_place(config, PLUG, "On a shelf") and behind() == {LAMP: NET}


def test_a_device_of_the_office_gets_its_room_while_the_box_is_at_home(config):
    """On Assets. The room is one of the office, and so the device belongs there."""
    room_book.add(config, "Kitchen")
    files.write_json(files.folder(config) / "motion-place.json", {"nets": {OFFICE: {"keys": {PLUG: "d1"}}, NET: {"keys": {}}}})
    places.set_place(config, PLUG, "Lab")
    book = room_book.load(config)
    assert places.came_by(config)[PLUG][1] == OFFICE and book.home(places.rooms(config)[PLUG][0]) == book.home_of(OFFICE).id
    places.set_place(config, PLUG, "Den")
    book = room_book.load(config)
    assert [(r.name, r.net) for r in book.shown(book.home_of(OFFICE).id)] == [("Lab", OFFICE), ("Den", OFFICE)]
    assert book.net == NET and [r.name for r in book.shown()] == ["Kitchen"]
