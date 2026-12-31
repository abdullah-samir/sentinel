# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The rooms of the home as things of their own: a new name is one word in one file, and whatever is deleted or
joined can be taken back without a loss. All names and addresses are invented."""
import json
import types

import pytest

from core.radio import files, room_book as book_
from core.radio.room_book import NotDone

HOME, OFFICE = "02:00:00:00:00:01", "02:00:00:00:00:99"


@pytest.fixture
def config(tmp_path):
    book_._read.clear()
    return types.SimpleNamespace(root=tmp_path)


def names(config, home=""):
    return [r.name for r in book_.load(config).shown(home)]


def test_a_room_exists_before_anything_stands_in_it(config):
    room = book_.add(config, "  Sewing\nroom ")
    assert names(config) == ["Sewing room"] and book_.load(config).room(room.id) == room


def test_a_new_name_changes_one_word_and_the_old_one_still_leads_there(config):
    room = book_.add(config, "Office")
    book_.rename(config, room.id, "Study")
    book = book_.load(config)
    assert book.name(room.id) == "Study" and book.find("office").id == room.id
    new = book_.add(config, "Office")                      # the word is free again, and belongs to the new one
    assert book_.load(config).find("OFFICE").id == new.id != room.id


def test_two_spellings_are_one_room(config):
    room = book_.add(config, "Kitchen")
    with pytest.raises(NotDone, match="There is a room Kitchen already"):
        book_.add(config, "kitchen")
    assert book_.rename(config, room.id, "KITCHEN").name == "KITCHEN"
    assert book_.load(config).room(room.id).was == ()
    with pytest.raises(NotDone):
        book_.rename(config, room.id, " \n ")


def test_a_deleted_room_comes_back_with_its_id_and_its_place_on_the_plan(config):
    room = book_.add(config, "Store")
    book_.draw(config, room.id, 1, [[0, 0, 2, 3.5]])
    book_.delete(config, room.id)
    book = book_.load(config)
    assert book.room(room.id) is None and book.now(room.id) == "" and names(config) == []
    assert book.name(room.id) == "Store" and book.name(room.id, "Shed") == "Shed"     # the past
    again = book_.add(config, "store")                     # the same word is the same room
    assert (again.id, again.shape, again.floor) == (room.id, ((0.0, 0.0, 2.0, 3.5),), 1)
    book_.delete(config, room.id)
    assert book_.back(config, room.id).id == room.id and names(config) == ["store"]


def test_joined_rooms_are_one_and_can_be_two_again(config):
    a, b, c = (book_.add(config, n) for n in ("Dining", "Kitchen", "Hall"))
    book_.join(config, a.id, b.id)
    book_.join(config, b.id, c.id)
    book = book_.load(config)
    assert book.now(a.id) == book.now(b.id) == c.id and names(config) == ["Hall"]
    book_.back(config, b.id)
    assert book_.load(config).now(a.id) == b.id
    book_.back(config, a.id)
    assert book_.load(config).now(a.id) == a.id
    for wrong in ((a.id, a.id), (a.id, "r000000"), ("", b.id)):
        with pytest.raises(NotDone):
            book_.join(config, *wrong)


def test_a_name_that_is_taken_meanwhile_does_not_come_back_twice(config):
    a, b = book_.add(config, "Lab"), book_.add(config, "Store")
    book_.join(config, a.id, b.id)
    book_.add(config, "Lab")
    with pytest.raises(NotDone, match="already"):
        book_.back(config, a.id)


def test_the_order_is_the_owners(config):
    ids = [book_.add(config, n).id for n in "ABCD"]
    book_.order(config, [ids[2], ids[0], "nobody"])
    assert names(config) == ["C", "A", "B", "D"]


def test_another_network_is_another_home_unless_our_devices_are_there(config):
    book_.enter(config, HOME)
    rooms = [book_.add(config, n).id for n in ("Kitchen", "Hall")]
    first = book_.load(config).here
    book_.enter(config, OFFICE, rooms[:1])                 # one of our devices is there, too: a laptop
    assert names(config) == [] and book_.load(config).here != first
    book_.add(config, "Kitchen")                           # the kitchen of the office
    book_.enter(config, HOME)
    assert names(config) == ["Kitchen", "Hall"] and len(book_.load(config).rooms) == 3
    book_.enter(config, "02:00:00:00:00:02", [*rooms, rooms[0]])                  # only the router is new
    assert names(config) == ["Kitchen", "Hall"] and book_.load(config).here == first
    assert book_.load(config).home_of(HOME) == book_.load(config).home_of("02:00:00:00:00:02")


def test_rooms_from_before_any_network_was_known_stay(config):
    book_.add(config, "Kitchen")
    book_.enter(config, HOME)
    assert names(config) == ["Kitchen"] and len(book_.load(config).homes) == 1


def test_what_other_files_say_makes_the_list_and_makes_it_again_when_it_is_lost(config):
    said = [("", "Kitchen"), ("", "kitchen"), ("", "Under the roof"), ("", "")]
    ids = book_.gather(config, said)
    assert names(config) == ["Kitchen", "Under the roof"]
    assert book_.gather(config, said) == ids               # may be done again and again
    book_.path(config).write_text('{"rooms": [{"id')       # the card has failed
    assert book_.load(config) == book_.Book()
    copies = [(id_, name) for name, id_ in ids.items()]    # every other file has the id and the name
    book_.gather(config, copies)
    assert {r.id for r in book_.load(config).shown()} == set(ids.values())
    assert book_.path(config).with_suffix(".damaged").exists()


def test_nothing_changes_when_the_card_is_full(config, monkeypatch):
    room = book_.add(config, "Kitchen")
    before = book_.path(config).read_bytes()
    monkeypatch.setattr(files, "write_json", lambda *a, **k: (_ for _ in ()).throw(OSError("full")))
    with pytest.raises(NotDone, match="could not be saved"):
        book_.rename(config, room.id, "Bath")
    assert book_.path(config).read_bytes() == before and names(config) == ["Kitchen"]


@pytest.mark.parametrize("said", [
    None, [], 7, {"rooms": 3, "homes": {}}, {"homes": [{"id": "h1"}], "rooms": [{"id": "r1"}]},
    {"homes": [{"id": "h000001"}], "rooms": [
        {"id": "r000001", "name": "\n", "home": "h000001"}, {"id": "../x", "name": "A", "home": "h000001"},
        {"id": "r000002", "name": "A", "home": "h000009"}, "x"]}])
def test_whatever_the_file_holds_it_can_be_read(said):
    assert book_.book_of(said).rooms == ()


def test_a_shape_without_sense_is_no_shape():
    for wrong in ([[0, 0, 0, 1]], [[0, 0, 1]], [[0, 0, float("nan"), 1]], [[0, 0, 5000, 1]], "x", [[True, 0, 1, 1]]):
        assert book_.shape(wrong) is None
    assert book_.shape([]) == ()


def test_too_many_rooms_are_refused_and_the_deleted_ones_do_not_pile_up(config):
    for i in range(book_.MOST):
        book_.add(config, f"Desk {i}")
    with pytest.raises(NotDone, match="the most"):
        book_.add(config, "One more")
    for room in book_.load(config).shown():
        book_.delete(config, room.id, now=1.0)
    for i in range(10):
        book_.delete(config, book_.add(config, f"Later {i}").id, now=2.0 + i)
    book = book_.load(config)
    assert len(book.deleted()) == book_.GONE_MOST and book.deleted()[0].name == "Later 9"


def test_what_is_written_can_be_read_again(config):
    a, b = book_.add(config, "Kitchen"), book_.add(config, "Hall")
    book_.draw(config, a.id, -1, [[0, 0, 4, 3], [4, 0, 1.23456, 2]])
    book_.join(config, b.id, a.id)
    book = book_.load(config)
    assert book_.book_of(json.loads(json.dumps(book_.written(book)))) == book
