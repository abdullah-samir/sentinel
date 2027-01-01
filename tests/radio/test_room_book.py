# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The rooms of the homes as things of their own: a new name is one word in one file, and whatever is deleted or
joined can be taken back without a loss. All names and addresses are invented."""
import json
import types

import pytest

from core.radio import files, room_book as book_
from core.radio.room_book import BACK, NEW, THERE, NotDone

HOME, OFFICE = "02:00:00:00:00:01", "02:00:00:00:00:99"


@pytest.fixture
def config(tmp_path):
    config = types.SimpleNamespace(root=tmp_path)
    book_.enter(config, HOME)
    return config


def names(config, home=None):
    return [r.name for r in book_.load(config).shown(home)]


# --------------------------------------------------------------------------- rooms
def test_a_room_exists_before_anything_stands_in_it(config):
    room = book_.add(config, "  Sewing\nroom ")
    assert names(config) == ["Sewing room"] and book_.load(config).room(room.id) == room


def test_a_new_name_changes_one_word_and_old_files_still_find_the_room(config):
    room = book_.add(config, "Office")
    book_.rename(config, room.id, "Study")
    book = book_.load(config)
    assert book.name(room.id) == "Study" and book.meant("office").id == room.id and book.named("office") is None
    new = book_.add(config, "Office")                      # the word is free again, and belongs to the new one
    assert book_.load(config).meant("OFFICE").id == new.id != room.id


def test_two_spellings_are_one_room(config):
    room = book_.add(config, "Kitchen")
    with pytest.raises(NotDone, match="There is a room Kitchen already"):
        book_.add(config, "kitchen")
    assert book_.rename(config, room.id, "KITCHEN").name == "KITCHEN"
    assert book_.load(config).room(room.id).was == ("Kitchen",)        # a text with this spelling follows, too
    with pytest.raises(NotDone):
        book_.rename(config, room.id, " \n ")


@pytest.mark.parametrize("typed, kept", [
    ("Bath, upstairs", "Bath upstairs"), ("a" * 60, "a" * 40), ("<b>Lab</b> \"1\"", "<b>Lab</b> \"1\""),
    ("مطبخ", "مطبخ"), (" , Hall,, ", "Hall"), ("Küche\u0000", "Küche")])
def test_a_name_is_one_line_without_a_comma(config, typed, kept):
    """In "Kitchen, On a shelf" the comma stands between the room and the spot."""
    room = book_.add(config, typed)
    assert room.name == kept and names(config) == [kept]
    assert book_.typed(config, typed)[0].id == room.id


@pytest.mark.parametrize("name", ["On a shelf", "by the WINDOW", ", In a bag ,"])
def test_a_place_inside_a_room_is_no_room(config, name):
    with pytest.raises(NotDone, match="That is a place inside a room"):
        book_.add(config, name)
    room = book_.add(config, "Hall")
    with pytest.raises(NotDone, match="Give the room another name"):
        book_.rename(config, room.id, name)


def test_a_deleted_room_comes_back_with_its_id(config):
    room = book_.add(config, "Store")
    book_.delete(config, room.id)
    book = book_.load(config)
    assert book.room(room.id) is None and book.now(room.id) == "" and names(config) == []
    assert book.name(room.id) == "Store" and book.name(room.id, "Shed") == "Shed"     # the past
    again = book_.add(config, "store")                     # the same word is the same room
    assert again.id == room.id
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
    book_.delete(config, a.id)
    book_.rename(config, b.id, "Lab")
    with pytest.raises(NotDone, match="already"):
        book_.back(config, a.id)


def test_the_order_is_the_owners(config):
    ids = [book_.add(config, n).id for n in "ABCD"]
    book_.order(config, [ids[2], ids[0], "nobody"])
    assert names(config) == ["C", "A", "B", "D"]


# --------------------------------------------------------------------------- a word that somebody types
def test_a_typed_word_is_the_room_that_is_there_or_one_that_comes_back_or_a_new_one(config):
    hall = book_.add(config, "Hall")
    assert book_.typed(config, "hall") == (hall, THERE)
    shed, dining = book_.add(config, "Shed"), book_.add(config, "Dining corner")
    book_.delete(config, shed.id)
    book_.join(config, dining.id, hall.id)
    assert (book_.typed(config, "shed")[0].id, book_.typed(config, "Shed")[1]) == (shed.id, THERE)
    room, how = book_.typed(config, "Dining corner")       # two were one, and somebody speaks of the first again
    assert (room.id, how) == (dining.id, BACK) and book_.load(config).now(dining.id) == dining.id
    assert book_.typed(config, "Attic")[1] == NEW and names(config) == ["Hall", "shed", "Dining corner", "Attic"]
    assert book_.is_back("Shed") == "Shed is back."


def test_a_typed_word_belongs_to_the_home_of_the_device(config):
    kitchen = book_.add(config, "Kitchen")
    own = book_.load(config).here
    book_.enter(config, OFFICE)
    assert book_.typed(config, "Kitchen", home=own)[0].id == kitchen.id
    assert book_.typed(config, "Kitchen", net=HOME)[0].id == kitchen.id
    there = book_.typed(config, "Kitchen")[0]              # that of the office, and with it the office has a home
    assert there.id != kitchen.id and there.home == book_.load(config).here != own


# --------------------------------------------------------------------------- homes
def test_being_somewhere_makes_no_home(config):
    for net in (OFFICE, HOME, OFFICE):
        assert book_.enter(config, net).homes == () and names(config) == []
    assert book_.load(config).net == OFFICE and book_.load(config).here == ""


def test_another_network_is_another_home(config):
    first = book_.add(config, "Kitchen").home
    book_.enter(config, OFFICE)
    assert names(config) == [] and names(config, first) == ["Kitchen"] and book_.load(config).here == ""
    assert book_.add(config, "Kitchen").home == book_.load(config).here != first
    book_.enter(config, HOME)
    assert names(config) == ["Kitchen"] and book_.load(config).here == first and len(book_.load(config).rooms) == 2


def test_without_a_network_nothing_can_be_kept(tmp_path):
    config = types.SimpleNamespace(root=tmp_path)
    for what in (lambda: book_.add(config, "Kitchen"), lambda: book_.home_for(config)):
        with pytest.raises(NotDone, match="still looking for its network"):
            what()
    assert book_.enter(config, "") == book_.Book() and not book_.path(config).exists()


def test_the_homes_stand_in_the_order_of_use(config):
    nets = [HOME, OFFICE, "02:00:00:00:00:77"]
    homes = []
    for net in nets:
        book_.enter(config, net)
        homes.append(book_.add(config, "Hall").home)
    book_.enter(config, HOME)
    assert [h.id for h in book_.load(config).homes] == [homes[1], homes[2], homes[0]]
    book_.typed(config, "Attic", net=OFFICE)               # to speak of another home is not to be there
    assert book_.load(config).homes[-1].id == homes[0]


def test_a_router_that_two_homes_name_belongs_to_the_one_used_last(config):
    """No order makes that, but a file may say so. Found by random files: the two took turns, with a write each time."""
    files.write_json(book_.path(config), {"v": 1, "net": HOME, "homes": [
        {"id": "h000001", "nets": [HOME]}, {"id": "h000002", "nets": [HOME]}], "rooms": [
        {"id": "r000001", "name": "Kitchen", "home": "h000001"}, {"id": "r000002", "name": "Desk", "home": "h000002"}]})
    before = book_.path(config).read_bytes()
    for _ in range(3):
        assert book_.enter(config, HOME).here == "h000002" and names(config) == ["Desk"]
    assert book_.path(config).read_bytes() == before


def test_twenty_other_networks_in_between_and_the_own_one_is_still_there(config):
    ids = [book_.add(config, n).id for n in ("Kitchen", "Study")]
    book_.delete(config, ids[1])
    for n in range(20):
        book_.enter(config, f"02:00:00:00:01:{n:02x}")
        book_.add(config, "Desk")
        book_.enter(config, HOME)
        assert [r.id for r in book_.load(config).shown()] == ids[:1]
        assert [r.id for r in book_.load(config).deleted()] == ids[1:]


def test_a_home_with_rooms_never_goes_by_itself(config):
    """Above 24 the one without a room goes that was used longest ago; when all have rooms the owner is asked."""
    first = book_.home_for(config, own=True)
    assert first.own and first.nets == (HOME,)
    for n in range(book_.HOMES_MOST - 1):
        book_.enter(config, f"02:00:00:00:01:{n:02x}")
        book_.add(config, "Desk")
    assert len(book_.load(config).homes) == book_.HOMES_MOST and book_.load(config).homes[0] == first
    book_.enter(config, OFFICE)
    room = book_.add(config, "Desk")
    book = book_.load(config)
    assert len(book.homes) == book_.HOMES_MOST and book.home_of(HOME) is None and book.here == room.home
    book_.delete(config, room.id)                          # also a home whose rooms are all deleted stays
    book_.enter(config, HOME)
    before = book_.path(config).read_bytes()
    with pytest.raises(NotDone, match="24 places are the most. Forget the one used longest ago"):
        book_.add(config, "Kitchen")
    assert book_.path(config).read_bytes() == before


# --------------------------------------------------------------------------- the file
def test_before_each_write_the_present_list_is_kept(config):
    book_.add(config, "Kitchen")
    before = book_.load(config)
    book_.add(config, "Hall")
    book_.path(config).write_text('{"rooms": [{"id')       # the card has failed
    assert book_.load(config) == before and not book_.lost(config)
    book_.add(config, "Attic")
    assert names(config) == ["Kitchen", "Attic"]
    assert book_.path(config).with_name("rooms.damaged").read_text() == '{"rooms": [{"id'
    book_.path(config).unlink()                            # or somebody has deleted it
    assert names(config) == ["Kitchen"]
    book_.last_path(config).write_text("")
    assert book_.load(config) == book_.Book() and book_.lost(config)


def test_the_list_of_a_later_program_is_neither_read_nor_written_over(config):
    book_.add(config, "Kitchen")
    later = json.dumps({"v": 2, "net": HOME, "homes": {"other": "form"}})
    book_.path(config).write_text(later)
    assert names(config) == []                             # as it was before the kitchen
    book_.add(config, "Hall")
    assert book_.path(config).with_name("rooms.damaged").read_text() == later


def test_nothing_changes_when_the_card_is_full(config, monkeypatch):
    room = book_.add(config, "Kitchen")
    before = book_.path(config).read_bytes()
    monkeypatch.setattr(files, "write_json", lambda *a, **k: (_ for _ in ()).throw(OSError("full")))
    with pytest.raises(NotDone, match="could not be saved"):
        book_.rename(config, room.id, "Bath")
    assert book_.path(config).read_bytes() == before and names(config) == ["Kitchen"]


@pytest.mark.parametrize("said", [
    None, [], 7, {"rooms": 3, "homes": {}, "net": 5, "took": "x"}, {"homes": [{"id": "h1"}], "rooms": [{"id": "r1"}]},
    {"homes": [{"id": "h000001"}], "rooms": [
        {"id": "r000001", "name": "\n", "home": "h000001"}, {"id": "../x", "name": "A", "home": "h000001"},
        {"id": "r000002", "name": "A", "home": "h000009"}, "x"]}])
def test_whatever_the_file_holds_it_can_be_read(said):
    assert book_.book_of(said).rooms == () and book_.book_of(said).net == ""


def test_too_many_rooms_are_refused_and_the_deleted_ones_do_not_pile_up(config):
    for i in range(book_.MOST):
        book_.add(config, f"Desk {i}")
    with pytest.raises(NotDone, match="the most"):
        book_.add(config, "One more")
    for room in book_.load(config).shown():
        book_.delete(config, room.id, now=1.0)
    kept = book_.add(config, "Later 0")
    book_.join(config, book_.add(config, "Corner").id, kept.id)        # its id is needed as long as the corner
    book_.delete(config, kept.id, now=0.5)
    for i in range(1, 10):
        book_.delete(config, book_.add(config, f"Later {i}").id, now=2.0 + i)
    book = book_.load(config)
    assert len(book.deleted()) == book_.GONE_MOST + 1 and book.deleted()[1].name == "Later 9" and book.knows(kept.id)


def test_what_is_written_can_be_read_again(config):
    a, b = book_.add(config, "Kitchen"), book_.add(config, "Hall")
    book_.join(config, b.id, a.id)
    book_.rename(config, a.id, "Galley")
    book_.took(config, "w1a2b3c")
    book_.took(config, "w1a2b3c")
    book_.home_for(config, own=True)
    book = book_.load(config)
    assert book.took == ("w1a2b3c",) and book.homes[0].own
    assert book_.book_of(json.loads(json.dumps(book_.written(book)))) == book


# --------------------------------------------------------------------------- a new router, another place, a mistake
def test_a_first_room_in_a_new_network_leaves_open_whose_it_is(config):
    assert book_.load(config).new and book_.load(config).others() == []
    kitchen = book_.add(config, "Kitchen")                 # the first home of all: there is nothing to ask
    assert not book_.load(config).new
    book_.enter(config, OFFICE)
    assert book_.load(config).new and [h.id for h in book_.load(config).others()] == [kitchen.home]
    lab = book_.add(config, "Lab")
    assert book_.load(config).new and book_.load(config).here == lab.home != kitchen.home
    assert book_.home_for(config, own=True).own and not book_.load(config).new         # "Another place"
    assert not book_.book_of(json.loads(json.dumps(book_.written(book_.load(config))))).new


def test_a_network_joins_a_home_with_all_that_was_made_there(config):
    kitchen, hall = book_.add(config, "Kitchen"), book_.add(config, "Hall")
    book_.enter(config, OFFICE)
    second, attic, store = (book_.add(config, n) for n in ("kitchen", "Attic", "Store"))
    book_.delete(config, store.id, 5.0)
    book_.join(config, attic.id, second.id, 6.0)
    book = book_.same(config, kitchen.home, 9.0)
    assert names(config) == ["Kitchen", "Hall"] and len(book.homes) == 1 and book.homes[0].nets == (HOME, OFFICE)
    assert book.now(second.id) == book.now(attic.id) == kitchen.id and book.now(store.id) == ""
    assert {r.id for r in book.deleted()} == {second.id, attic.id, store.id}
    assert book_.same(config, kitchen.home) == book and not book.new
    book_.back(config, store.id)
    assert names(config) == ["Kitchen", "Hall", "Store"]
    with pytest.raises(NotDone, match="There is no such place"):
        book_.same(config, "h999999")
    assert book_.load(config).room(hall.id).home == kitchen.home


def test_a_network_that_was_taken_for_the_home_leaves_it_with_its_rooms(config):
    kitchen, hall = book_.add(config, "Kitchen"), book_.add(config, "Hall")
    with pytest.raises(NotDone):
        book_.apart(config, (), ())                        # its only router: it has a home of its own already
    book_.enter(config, OFFICE)
    book_.same(config, kitchen.home)
    lab, desk, den = (book_.add(config, n) for n in ("Lab", "Desk", "Den"))
    book_.join(config, desk.id, lab.id)
    book_.delete(config, den.id)
    book_.delete(config, hall.id)
    new, left = book_.apart(config, {lab.id, kitchen.id}, {kitchen.id}, 9.0)
    book = book_.load(config)
    assert {r.id for r in book.deleted()} == {desk.id, den.id}, "what was deleted there can be brought back there"
    assert book_.back(config, hall.id).home == kitchen.home
    assert sorted(names(config)) == ["Kitchen", "Lab"] and book.now(desk.id) == lab.id and book.home(desk.id) == book.here
    assert list(new) == [kitchen.id] and book.name(new[kitchen.id]) == "Kitchen" and new[kitchen.id] != kitchen.id
    assert left == {}
    assert book.home_of(OFFICE).own and book.home_of(HOME).nets == (HOME,)
    book_.enter(config, HOME)
    assert [r.id for r in book_.load(config).shown()] == [kitchen.id, hall.id]


def test_the_room_that_a_network_had_before_it_was_taken_for_the_home_is_back(config):
    kitchen = book_.add(config, "Kitchen")
    book_.enter(config, OFFICE)
    second = book_.add(config, "kitchen")
    book_.same(config, kitchen.home)
    assert names(config) == ["Kitchen"] and book_.load(config).now(second.id) == kitchen.id
    assert book_.apart(config, (), {kitchen.id}) == ({kitchen.id: second.id}, {}), "also when nothing stands in it"
    book = book_.load(config)
    assert [(r.id, r.name) for r in book.shown()] == [(second.id, "kitchen")] and book.now(second.id) == second.id
    assert [r.id for r in book.shown(kitchen.home)] == [kitchen.id]


def test_a_room_belongs_to_the_place_where_it_was_made_whatever_stands_in_it(config):
    kitchen, hall, den = (book_.add(config, n) for n in ("Kitchen", "Hall", "Den"))
    book_.enter(config, OFFICE)
    book_.same(config, kitchen.home)
    lab, desk = book_.add(config, "Lab"), book_.add(config, "Desk")
    book_.join(config, den.id, lab.id)                     # a room of the home is a part of one of this place ...
    book_.join(config, desk.id, kitchen.id)                # ... and the other way round
    ours, left = book_.apart(config, {lab.id, hall.id, kitchen.id}, {lab.id, kitchen.id}, 9.0)
    book = book_.load(config)
    assert {r.id for r in book.shown()} == {lab.id, desk.id, ours[hall.id]} and ours[kitchen.id] == desk.id
    assert {r.id for r in book.shown(kitchen.home)} == {kitchen.id, hall.id, den.id} and left == {lab.id: den.id}
    assert [r.net for r in book.shown()] == [OFFICE] * 3 and book.home_of(HOME).id == kitchen.home


def test_a_home_gets_a_room_of_its_own_for_what_stands_in_one_of_the_other_place(config):
    kitchen = book_.add(config, "Kitchen")
    book_.enter(config, OFFICE)
    book_.same(config, kitchen.home)
    porch = book_.add(config, "Porch")
    ours, left = book_.apart(config, {porch.id}, {porch.id}, 9.0)
    book = book_.load(config)
    assert ours == {porch.id: porch.id} or ours == {}
    assert [r.id for r in book.shown()] == [porch.id]
    assert [(r.id, r.name, r.net) for r in book.shown(kitchen.home)] == [
        (kitchen.id, "Kitchen", HOME), (left[porch.id], "Porch", HOME)]


def test_a_home_can_be_forgotten_but_never_the_one_of_now(config):
    kitchen = book_.add(config, "Kitchen")
    with pytest.raises(NotDone):
        book_.forget_home(config, kitchen.home)
    book_.enter(config, OFFICE)
    lab = book_.add(config, "Lab")
    book_.forget_home(config, kitchen.home)
    assert book_.load(config).rooms == (lab,) and not book_.load(config).knows(kitchen.id)


def test_a_deleted_room_can_be_joined_when_its_name_is_taken(config):
    store = book_.add(config, "Store")
    book_.delete(config, store.id)
    new = book_.add(config, "Shed")
    book_.rename(config, new.id, "Store")
    with pytest.raises(NotDone) as why:
        book_.back(config, store.id)
    assert why.value.join == new.id
    book_.join(config, store.id, new.id)
    assert book_.load(config).now(store.id) == new.id


def test_a_name_is_only_taken_back_while_it_is_there(config):
    room = book_.add(config, "Office")
    book_.rename(config, room.id, "Study", "Office")
    with pytest.raises(NotDone, match="It was changed somewhere else meanwhile"):
        book_.rename(config, room.id, "Attic", "Office")
    assert names(config) == ["Study"]
