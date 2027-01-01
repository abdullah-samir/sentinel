# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The first start with a list of rooms: the words in the files of before become its rooms, each in its own home,
and nothing that is shown changes by it. Two invented buildings, both with a sewing room."""
import json
import types

import pytest

from core import device_names
from core.radio import files, motion_words as words, outpost_book, places, room_book, room_first

FLAT, SCHOOL = "02:00:00:00:00:01", "02:00:00:00:00:99"
LAMP, PLUG, SPEAKER, CAMERA, SCREEN, EAR, HEATER = (f"00:00:5e:00:53:{n:02x}" for n in range(0x11, 0x18))
BY_IP = "192.0.2.7"                        # it has no hardware address, and there is one in both buildings

PLACES = {                                 # the newest one is the plug's
    LAMP: {"place": "Sewing room, On a shelf", "at": 1.0}, PLUG: {"place": "sewing room", "at": 9.0},
    SPEAKER: {"place": "behind the sofa, living room", "at": 2.0}, CAMERA: {"place": "Sewing room", "at": 3.0},
    SCREEN: {"place": "Hall, On the wall", "at": 4.0}, EAR: {"place": "Attic", "at": 5.0},
    HEATER: {"place": "Cellar", "at": 6.0}, FLAT: {"place": "Hall", "at": 7.0},
    BY_IP: {"place": "Lab", "at": 8.0}, "00:00:5e:00:53:20": {"place": "In a bag", "at": 1.0}}
PLACE = {"nets": {                         # who was heard behind which router, and where the box stood
    SCHOOL: {"keys": {CAMERA: "d1", SCREEN: "d2", BY_IP: "d3"}, "room": "", "stood": {}},
    FLAT: {"keys": {LAMP: "d1", PLUG: "d2", SPEAKER: "p1", BY_IP: "d4"}, "room": "Study", "stood": {}}}}


@pytest.fixture
def config(tmp_path):
    config = types.SimpleNamespace(root=tmp_path)
    write(config, "places", PLACES)
    write(config, "motion-place", PLACE)
    write(config, "outposts", {"version": 1, "ears": [
        {"letter": "b", "key": "0b" * 32, "room": "Attic", "mac": EAR.upper(), "network": FLAT, "since": 1.0}]})
    return config


def write(config, name, value):
    files.write_json(files.folder(config) / f"{name}.json", value, durable=True)


def read(config, name):
    return files.read_json(files.folder(config) / f"{name}.json")


def said(config):
    return {k: v["place"] for k, v in places.places(config).items()}, \
        [(e.letter, e.room) for e in outpost_book.load(config).ears]


def rooms(config, net):
    book = room_book.load(config)
    home = book.home_of(net)
    return {r.name for r in book.shown(home.id)} if home else set()


def everything(config):
    return {p.name: p.read_bytes() for p in files.folder(config).iterdir() if p.is_file()}


def test_a_room_that_the_lost_list_had_last_comes_back_with_its_id(config):
    """The list cannot be read, so the one before its last change counts. That change had made a room, and then somebody has
    put a device into it, carried the box there and drawn it: all of that has its id."""
    room_first.begin(config)
    room_book.enter(config, FLAT)
    new = room_book.add(config, "Workshop")
    places.set_room(config, LAMP, new.id)
    room_book.path(config).write_bytes(b'{"v": 1, "rooms": [')
    assert not room_book.load(config).knows(new.id) and files.unread(config) == []
    room_first.begin(config)
    book = room_book.load(config)
    assert (book.room(new.id).name, book.net_of(new.id)) == ("Workshop", FLAT) and places.rooms(config)[LAMP] == (new.id, "Workshop")
    assert files.unread(config) == ["rooms"] and (files.folder(config) / "rooms.damaged").exists()
    room_first.begin(config)
    assert room_book.load(config) == book


def test_what_cannot_be_read_is_told_at_the_start_and_put_aside_only_when_somebody_writes(config):
    """Until then a later program could read it again."""
    names = device_names.path(config)
    names.parent.mkdir(parents=True, exist_ok=True)
    names.write_bytes(b"{")
    write(config, "motion-more", {"v": 9, "what": 1})
    room_first.begin(config)
    assert files.unread(config) == ["device_names", "motion-more"] and names.read_bytes() == b"{"
    names.write_text("{}")                                 # somebody has put back an older one
    assert files.unread(config) == ["motion-more"]
    names.write_bytes(b"{")
    device_names.save(config, LAMP, "Lamp")
    assert files.unread(config) == ["device_names", "motion-more"] and names.with_suffix(".damaged").read_bytes() == b"{"


def test_the_page_has_a_sentence_for_each_of_them(config):
    for path in (*(x.path(config) for x in room_first.LISTS), *(files.folder(config) / f"{name}.json" for name in room_first.NAMED),
                 files.folder(config) / "walks" / "draft.json"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"\x00" * 40)
    room_first.begin(config)
    said = words.unread(files.unread(config))
    assert set(files.unread(config)) == set(words.LISTS) and said.count("could not be read. It was kept.") == len(words.LISTS)


def test_every_word_becomes_a_room_of_its_own_home_and_nothing_that_is_shown_changes(config):
    before = said(config)
    room_first.begin(config)
    assert said(config) == before == ({k: v["place"] for k, v in PLACES.items()}, [("b", "Attic")])
    assert rooms(config, FLAT) == {"sewing room", "Living room", "Hall", "Study", "Attic", "Lab"}  # the newest spelling
    assert rooms(config, SCHOOL) == {"Sewing room", "Hall"}
    at = {k: id_ for k, (id_, _) in places.rooms(config).items()}
    assert at[LAMP] == at[PLUG] != at[CAMERA] and at[FLAT] != at[SCREEN]       # two spellings; two sewing rooms, two halls
    assert at[HEATER] == "" and places.without_id(config) == {HEATER: "Cellar"}        # nobody knows yet where it is
    assert outpost_book.load(config).ears[0].room_id == at[EAR]
    assert [h.nets for h in room_book.load(config).homes] == [(SCHOOL,), (FLAT,)]      # in the order of use


def test_twice_is_as_good_as_once(config):
    room_first.begin(config)
    once = everything(config)
    for _ in range(3):
        room_first.begin(config)
        room_first.take_over(config)
    assert everything(config) == once


def test_what_belongs_to_no_home_waits_until_the_box_is_there(config):
    room_first.begin(config)
    room_first.take_over(config, SCHOOL, {LAMP, "somebody else"})
    assert places.without_id(config) == {HEATER: "Cellar"}
    room_first.take_over(config, FLAT, {HEATER})
    assert places.without_id(config) == {} and "Cellar" in rooms(config, FLAT)
    assert said(config)[0][HEATER] == "Cellar"


def test_a_power_cut_between_the_files_loses_nothing(config, monkeypatch):
    """The list is written first. The next start finds its rooms again and makes none twice."""
    real = files.keep

    def cut(path, value):
        if path.name == "places.json":
            raise OSError("the power went")
        real(path, value)
    monkeypatch.setattr(files, "keep", cut)
    room_first.begin(config)                               # it does not raise: the rooms are words for one more day
    assert read(config, "places") == PLACES and rooms(config, SCHOOL) == {"Sewing room", "Hall"}
    monkeypatch.undo()
    ids = {r.id for r in room_book.load(config).rooms}
    room_first.begin(config)
    assert {r.id for r in room_book.load(config).rooms} == ids and set(places.without_id(config)) == {HEATER}


def test_what_an_older_program_has_written_meanwhile_finds_its_room(config):
    """It knows no ids and drops them. A deleted or joined room does not come back by that."""
    room_first.begin(config)
    book = room_book.load(config)
    home = book.home_of(FLAT).id
    room_book.enter(config, FLAT)
    hall, attic, study, sewing = (book.named(n, home).id for n in ("Hall", "Attic", "Study", "Sewing room"))
    room_book.delete(config, hall)
    room_book.join(config, attic, study)
    room_book.rename(config, sewing, "Atelier")
    shown = [r.name for r in room_book.load(config).shown(home)]
    old = {k: {"place": v["place"], "at": v["at"]} for k, v in read(config, "places").items()}
    write(config, "places", {**old, LAMP: {"place": "Pantry", "at": 20.0}})
    ears = read(config, "outposts")
    ears["ears"][0].pop("in")
    write(config, "outposts", ears)
    room_first.begin(config)
    at = {k: id_ for k, (id_, _) in places.rooms(config).items()}
    assert (at[FLAT], at[EAR], at[PLUG]) == (hall, attic, sewing) and outpost_book.load(config).ears[0].room_id == attic
    assert [r.name for r in room_book.load(config).shown(home)] == [*shown, "Pantry"]
    assert said(config)[0][EAR] == "Study" and said(config)[0][PLUG] == "Atelier" and FLAT not in said(config)[0]


def test_an_ear_in_a_room_without_a_device_makes_that_room(config):
    write(config, "places", {})
    room_first.begin(config)
    assert rooms(config, FLAT) == {"Attic", "Study"} and rooms(config, SCHOOL) == set()


@pytest.mark.parametrize("name", ["places", "motion-place", "outposts"])
@pytest.mark.parametrize("what", ["", "[]", '{"nets": 5, "ears": {}}', '{"nets": {"x": [], "": {}}}', "null"])
def test_nonsense_in_a_file_stops_nothing(config, name, what):
    (files.folder(config) / f"{name}.json").write_text(what)
    room_first.take_over(config)
    room_first.take_over(config)
    assert isinstance(room_book.load(config), room_book.Book)


@pytest.mark.parametrize("odd", [None, True, 5, "x", [5], {"x": 5}, [{"in": 5}], {"h000001": {"rooms": 7}}])
def test_a_lost_list_and_nonsense_everywhere_else(config, odd):
    for name, field in (("motion-stands", "list"), ("floor-plan", "plans"), ("motion-more", "homes"),
                        ("walks/w000001", "names"), ("places", BY_IP), ("motion-place", "nets"), ("outposts", "ears")):
        write(config, name, {field: odd})
    room_first._make_again(config)                         # and not only because `begin` catches everything
    room_first.take_over(config)


def test_a_box_that_nobody_told_anything_gets_no_files(tmp_path):
    config = types.SimpleNamespace(root=tmp_path)
    room_first.begin(config)
    assert not files.folder(config).exists()


# --------------------------------------------------------------------------- a lost list
def lose(config):
    for path in (room_book.path(config), room_book.last_path(config)):
        path.write_text("{")


def test_a_lost_list_is_made_again_from_the_ids_in_the_other_files(config):
    room_first.begin(config)
    book = room_book.load(config)
    flat, school = book.home_of(FLAT).id, book.home_of(SCHOOL).id
    room_book.enter(config, FLAT)
    ids = {r.name: r.id for r in book.shown(flat)}
    balcony = room_book.add(config, "Balcony").id          # nothing stands there; it is only on the plan
    room_book.rename(config, ids["Study"], "Workshop")
    room_book.rename(config, ids["sewing room"], "Atelier")
    write(config, "floor-plan", {"v": 1, "plans": {flat: {"rooms": {ids["sewing room"]: ["f1", 0, 0, 9, 7],
                                                                    balcony: ["f1", 9, 0, 4, 4]}}}})
    write(config, "motion-more", {"v": 1, "homes": {flat: {"rooms": [ids["Study"]]}}})
    write(config, "walks/w000001", {"v": 2, "net": FLAT, "at": 5.0, "names": {ids["Study"]: "Study", ids["Hall"]: "Hall"}})
    write(config, "walks/w000002", {"v": 2, "net": FLAT, "at": 9.0, "names": {ids["Study"]: "Workshop"}})
    write(config, "motion-stands", {"v": 1, "list": [{"net": FLAT, "in": ids["Attic"], "room": "Attic"}, 5]})
    was = {k: v for k, v in places.rooms(config).items()}
    lose(config)
    assert room_book.load(config) == room_book.Book() and room_book.lost(config)
    room_first.begin(config)
    book = room_book.load(config)
    assert book.home_of(FLAT).id == flat and book.home_of(SCHOOL).id != school         # of the school no file has the id
    names = {r.id: r.name for r in book.shown(flat)}
    assert set(names) == {*ids.values(), balcony}
    assert names[ids["Study"]] == "Workshop"               # as the newest walk calls it; the box still says "Study"
    assert names[ids["sewing room"]] == "sewing room" and names[balcony] == "Room 1"   # the best that is still known
    assert {k: id_ for k, (id_, _) in places.rooms(config).items()} == {k: id_ for k, (id_, _) in was.items()}
    assert rooms(config, SCHOOL) == {"Sewing room", "Hall"} and book.homes[-1].id == flat
    assert (room_book.path(config).with_name("rooms.damaged")).exists()
    before = everything(config)
    room_first.begin(config)
    assert everything(config) == before


def test_a_list_that_somebody_has_emptied_is_not_lost(config):
    room_first.begin(config)
    write(config, "rooms", {"v": 1, "net": FLAT, "homes": [], "rooms": []})
    write(config, "motion-place", {})
    write(config, "outposts", {})
    room_first.begin(config)
    assert room_book.load(config).rooms == ()


def test_two_rooms_of_one_name_get_two_names():
    book = room_first._put_together({"h000001": ["r000001", "r000002", "r000003"]}, {FLAT: ["r000001", "r000004"]},
                                    {"r000001": ["Office"], "r000002": ["office"], "r000004": ["Room 1"]}, [FLAT])
    assert [(r.id, r.name) for r in book.rooms] == [
        ("r000001", "Office"), ("r000002", "Room 1"), ("r000003", "Room 2"), ("r000004", "Room 3")]
    assert book.homes == (room_book.Home("h000001", (FLAT,)),) and json.dumps(room_book.written(book))
