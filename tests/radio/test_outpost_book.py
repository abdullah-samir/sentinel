# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which extra ears there are: what is stored, who may read it, and what the rest of Sentinel then
calls such a device."""
from __future__ import annotations

import json
import logging

import pytest

from core import device_names
from core.config import Config
from core.radio import outpost_book as book, places, room_book
from tests.radio.simear import ROUTER, key_of

MAC = "02:00:00:00:0B:01"


@pytest.fixture
def config(tmp_path):
    return Config(root=tmp_path)


def add(config, n=1, room="Kitchen", mac=None, now=1000.0):
    return book.add(config, key_of(n), room, mac=mac or f"02:00:00:00:0B:{n:02X}",
                    network=ROUTER, wifi="Example Wi-Fi", now=now + n)


def test_what_is_added_is_there_after_a_restart(config):
    ear = add(config)
    assert (ear.letter, ear.room, ear.heard, ear.since) == ("b", "Kitchen", 0.0, 1001.0)
    assert book.load(config).ears == (ear,)
    assert book.path(config).stat().st_mode & 0o777 == 0o600


def test_the_key_is_shown_nowhere(config, caplog):
    caplog.set_level(logging.DEBUG)
    ear = add(config)
    book.path(config).write_text("{" + json.dumps(ear.key.hex()))
    book.load(config), add(config, 2)
    for said in (repr(ear), str(book.load(config)), caplog.text):
        assert key_of(1).hex() not in said and str(key_of(1)) not in said
    assert "damaged" in caplog.text and book.path(config).with_suffix(".damaged").exists()


def test_eight_ears_are_the_most(config):
    assert "".join(add(config, n).letter for n in range(1, 9)) == book.LETTERS
    with pytest.raises(book.NotDone, match="8 ears already"):
        add(config, 9)
    assert add(config, 3, "Office").letter == "d"          # a board that is there already


def test_a_letter_rests_before_somebody_else_gets_it(config):
    add(config, 1)
    add(config, 2)
    assert book.forget(config, "b", 5000.0) == ""
    assert [add(config, n).letter for n in range(3, 9)] == list("defghi")
    assert add(config, 9).letter == "b"


def test_the_same_board_again_is_the_same_ear_with_a_new_key(config):
    add(config, 1)
    ear = book.add(config, key_of(5), "Office", mac=MAC, network=ROUTER, now=9.0)
    assert (ear.letter, book.load(config).ears) == ("b", (ear,))
    book.forget(config, "b")
    add(config, 1)
    assert book.load(config).gone == ()


def test_a_forgotten_one_waits_until_it_was_told(config):
    ear = add(config)
    book.forget(config, "b", 5000.0)
    (gone,) = book.load(config).gone
    assert (gone.key, gone.gone, gone.told) == (ear.key, 5000.0, False)
    book.told(config, ear.id, True)
    assert book.load(config).gone[0].told
    for n in range(2, 40):
        add(config, n)
        book.forget(config, book.load(config).ears[0].letter, 5000.0 + n)
    assert len(book.load(config).gone) == book.GONE_MOST
    book.forget(config, add(config, 50).letter, 5000.0 + 200 * 86400)
    assert len(book.load(config).gone) == 1


@pytest.mark.parametrize("raw", [
    b"", b"[]", b"{", b'{"ears": 5, "gone": {}, "last": [], "sensor": 1}', b"\xff\xfe",
    b'{"ears": [1, null, {}, {"letter": "b"}, {"letter": "zz", "key": "00"}]}',
    b'{"ears": [{"letter": "b", "key": "' + b"0" * 63 + b'"}]}'])
def test_a_file_that_makes_no_sense_is_no_ear(config, raw):
    book.path(config).parent.mkdir(parents=True)
    book.path(config).write_bytes(raw)
    assert book.load(config).ears == book.load(config).gone == ()
    assert add(config).letter == "b" and len(book.load(config).ears) == 1


def test_one_damaged_ear_costs_only_itself(config):
    add(config, 1), add(config, 2)
    said = json.loads(book.path(config).read_text())
    said["ears"][0]["key"] = "not a key"
    said["ears"][1].update(since="x", heard=float("1e400"), room=None)
    book.path(config).write_text(json.dumps(said))
    (ear,) = book.load(config).ears
    assert (ear.letter, ear.since, ear.heard, ear.room) == ("c", 0.0, 0.0, "")


def test_a_full_card_changes_nothing(config, monkeypatch):
    add(config)

    def full(*_a, **_k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(book.files, "write_json", full)
    assert book.place(config, "b", "Office") == book.forget(config, "b") == book.NOT_SAVED
    assert book.load(config).ear("b").room == "Kitchen"


# --- the device in the network -----------------------------------------------------------------
def names(config):
    return device_names.load(config), {k: v["place"] for k, v in places.places(config).items()}


def test_it_is_known_by_its_room_before_it_is_in_the_network(config):
    add(config)
    assert names(config) == ({MAC.lower(): "Radar ear, Kitchen"}, {MAC.lower(): "Kitchen"})
    assert book.place(config, "b", "  Living   room ") == ""
    assert names(config) == ({MAC.lower(): "Radar ear, Living room"},
                             {MAC.lower(): "Living room"})
    assert book.place(config, "b", " ") == book.NO_ROOM and book.place(config, "c", "Attic") \
        == book.NOT_THERE
    book.forget(config, "b")
    assert names(config) == ({}, {})


def test_two_in_one_room_have_two_names(config):
    add(config, 1), add(config, 2), add(config, 3, "K" * 40)
    assert sorted(names(config)[0].values()) == [
        "Radar ear, " + "K" * 29, "Radar ear, Kitchen", "Radar ear, Kitchen 2"]


def test_a_name_that_the_owner_has_given_stays(config):
    add(config)
    device_names.save(config, MAC, "White board")
    book.place(config, "b", "Office")
    assert names(config) == ({MAC.lower(): "White board"}, {MAC.lower(): "Office"})
    book.forget(config, "b")
    assert names(config)[0] == {MAC.lower(): "White board"}


def test_a_set_up_that_failed_leaves_nothing(config):
    add(config)
    book.drop(config, "b")
    assert book.load(config).ears == book.load(config).gone == () and names(config) == ({}, {})


def test_a_set_up_that_failed_leaves_an_older_ear_as_it_was(config):
    was = add(config)
    book.add(config, key_of(9), "Office", mac=MAC, network=ROUTER)
    book.drop(config, "b", was)
    assert book.load(config).ears == (was,)
    assert names(config) == ({MAC.lower(): "Radar ear, Kitchen"}, {MAC.lower(): "Kitchen"})


def test_a_set_up_that_failed_does_not_hide_that_a_forgotten_ear_has_the_password(config):
    add(config)
    book.forget(config, "b", 1000.0)
    gone = book.gone_of(config, MAC.lower())
    assert gone is not None and book.load(config).gone == (gone,)
    new = book.add(config, key_of(9), "Office", mac=MAC, network=ROUTER)
    assert book.load(config).gone == ()
    book.drop(config, new.letter, None, gone)
    assert book.load(config).ears == () and book.load(config).gone == (gone,)
    assert book.gone_of(config, "") is None


def test_the_marks_of_the_sensor_board_are_kept(config):
    book.sensor_is(config, {"usb": "1-1.2", "kind": "1a86:55d3", "serial": "5A", "more": "no"})
    book.sensor_is(config, {})
    add(config)
    assert book.load(config).sensor == {"usb": "1-1.2", "kind": "1a86:55d3", "serial": "5A"}


# --------------------------------------------------------------------------- rooms of the list
def test_a_room_by_its_id_and_what_stands_beside_it_in_the_text(config):
    room_book.enter(config, ROUTER)
    ear, study = add(config), room_book.add(config, "Study")
    places.set_place(config, MAC, "Kitchen, On a shelf")
    assert book.place(config, "b", id_=study.id) == ""
    now = book.load(config).ear("b")
    assert (now.room, now.room_id) == ("Study", study.id) != (ear.room, ear.room_id)
    assert names(config) == ({MAC.lower(): "Radar ear, Study"}, {MAC.lower(): "Study, On a shelf"})
    assert book.place(config, "b", id_="r999999") == room_book.NOT_THERE and book.load(config).ear("b") == now


def test_a_place_from_another_page_comes_into_this_book(config):
    room_book.enter(config, ROUTER)
    add(config)
    assert book.write_down(config, MAC.lower(), "Hall, On the wall", 5.0) == "Hall, On the wall"
    hall = room_book.load(config).named("Hall").id
    assert (book.load(config).ear("b").room, book.load(config).ear("b").room_id) == ("Hall", hall)
    for text in ("", "On a shelf"):
        with pytest.raises(ValueError, match="An extra ear needs a room"):
            book.write_down(config, MAC.lower(), text)
    places.set_place(config, MAC, "Attic")                 # an older program knows nothing of two files
    book.follow(config)
    assert book.load(config).ear("b").room == "Attic"
    places.set_place(config, MAC, "")
    book.follow(config)
    assert names(config)[1] == {MAC.lower(): "Attic"}
    mark = book.mark(config)
    book.follow(config)
    assert book.mark(config) == mark                       # nothing to do: nothing is written


def test_a_new_name_of_the_room_is_the_new_name_of_the_ear(config):
    room_book.enter(config, ROUTER)
    ear = add(config)
    room_book.rename(config, ear.room_id, "Galley")
    book.follow(config)
    assert names(config) == ({MAC.lower(): "Radar ear, Galley"}, {MAC.lower(): "Galley"})
    pantry = room_book.add(config, "Pantry")
    room_book.join(config, ear.room_id, pantry.id)
    book.follow(config)
    now = book.load(config).ear("b")                       # what was learned in the galley belongs to the ear still
    assert (now.room, now.room_id) == ("Pantry", ear.room_id)


def test_only_a_name_that_was_made_of_the_room_follows_it(config):
    room_book.enter(config, ROUTER)
    ear, second = add(config, 1), add(config, 2)
    given = add(config, 3)
    device_names.save(config, given.mac.lower(), "Radar ear upstairs")                 # the owner's own words
    room_book.rename(config, ear.room_id, "Room 7")
    book.follow(config)
    assert names(config)[0] == {ear.mac.lower(): "Radar ear, Room 7", second.mac.lower(): "Radar ear, Room 7 2",
                                given.mac.lower(): "Radar ear upstairs"}
    room_book.rename(config, ear.room_id, "R" * 40)
    book.follow(config)
    room_book.rename(config, ear.room_id, "Den")
    book.follow(config)
    assert names(config)[0][second.mac.lower()] == "Radar ear, Den 2"


def test_a_power_cut_between_the_two_files_heals_itself(config, monkeypatch):
    room_book.enter(config, ROUTER)
    add(config)
    study = room_book.add(config, "Study")
    monkeypatch.setattr(book, "_set", lambda *a, **k: (_ for _ in ()).throw(SystemExit()))
    with pytest.raises(SystemExit):
        book.place(config, "b", id_=study.id)
    monkeypatch.undo()
    assert book.load(config).ear("b").room == "Kitchen"
    book.follow(config)
    assert book.load(config).ear("b").room == "Study" and names(config)[0] == {MAC.lower(): "Radar ear, Study"}


def test_when_the_second_file_cannot_be_written_the_first_is_as_before(config, monkeypatch):
    room_book.enter(config, ROUTER)
    add(config)
    study, real = room_book.add(config, "Study"), book.files.keep
    monkeypatch.setattr(book.files, "keep", lambda path, *a, **k: (_ for _ in ()).throw(OSError(28, "full"))
                        if path.name == "outposts.json" else real(path, *a, **k))
    assert book.place(config, "b", id_=study.id) == book.NOT_SAVED
    assert names(config) == ({MAC.lower(): "Radar ear, Kitchen"}, {MAC.lower(): "Kitchen"})
    assert book.load(config).ear("b").room == "Kitchen"
