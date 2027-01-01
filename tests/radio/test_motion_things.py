# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who is who, in which room each device stands, and what the page calls it: with lines, without them, and when several
entries are one device. An invented flat."""
import types
from dataclasses import replace

import pytest

from core import device_bonds, device_names
from core.device_bonds import Bonds
from core.radio import outpost_book, places, room_book
from core.radio.known import Device, Home, Known, Link, Point
from core.radio.motion_lines import ROUTER, Lines
from core.radio.motion_things import BOX, Things

NET = "00:00:5E:00:53:01"                  # the router's address on the cable ...
NEAR, FAR = "00:00:5E:00:53:02", "02:00:00:77:10:21"       # ... a radio of it beside that, and one of another maker's number
LAMP, PLUG, LAPTOP, PHONE, TV = (f"00:00:5E:00:53:{n:02X}" for n in range(0x21, 0x26))
MADE_UP, EAR = "02:00:00:00:01:07", "00:00:5E:00:53:31"


def device(mac, name, kind="smart_device", ip="", here=True, last=True):
    return Device(mac.lower() or ip, mac, ip, name, kind, here=here, in_last_run=last)


class Box:
    """As much of the engine's box as is needed."""

    def __init__(self, root):
        self.config, self.time = types.SimpleNamespace(root=root), 1000.0
        self.book = Known((device(NET, "Hall router", "router", "192.0.2.1"), device(LAMP, "lamp"),
                           device(PLUG, "plug", last=False), device("", "printer", "printer", "192.0.2.9"),
                           device(LAPTOP, "laptop", "computer"), device(PHONE, "phone", "phone"),
                           device(TV, "television", here=False), device(MADE_UP, "speaker")), ready=True)
        self.point = Home({NEAR: Point(NEAR, "Lab-WiFi", 6), FAR: Point(FAR, "Lab-WiFi-5G", 36, "router")},
                          router=("192.0.2.1", NET), own=frozenset(), link=Link("wlan9", NEAR, "Lab-WiFi", 6), ready=True)

    def known(self):
        return self.book

    def home(self):
        return self.point

    def now(self):
        self.time += 1
        return self.time


@pytest.fixture
def box(tmp_path):
    box = Box(tmp_path)
    room_book.enter(box.config, NET)
    return box


@pytest.fixture
def table():
    return {LAMP.lower(): "d1", PHONE.lower(): "p1"}


@pytest.fixture
def things(box, table):
    things = Things(box, lambda: table)
    things.look()
    return things


def device_named(d, name):
    return replace(d, name=name, named=True)


def low(*macs):
    return [m.lower() for m in macs]


def put(things, ident, room):
    """Into the room of this name, as the order ``room`` does it; "" into none."""
    things.put_in(ident, room_book.typed(things._box.config, room)[0].id if room else "")


# --------------------------------------------------------------------------- in which room
def test_a_room_has_two_ids_and_one_name(box, things):
    put(things, LAMP, "Kitchen")
    put(things, PLUG, "Dining corner")
    kitchen, corner = things.written(LAMP), things.written(PLUG)
    room_book.join(box.config, corner, kitchen)
    room_book.rename(box.config, kitchen, "Galley")
    things.look()
    assert (things.written(PLUG), things.shown(PLUG), things.word(PLUG)) == (corner, kitchen, "Galley")
    room_book.delete(box.config, kitchen)
    things.look()
    assert (things.written(LAMP), things.shown(LAMP), things.word(LAMP)) == (kitchen, "", "")
    assert things.written(TV) == things.shown(TV) == things.word(TV) == ""


def test_an_access_point_stands_where_the_device_beside_its_address_does(box, things):
    """Only the router's address on the cable is in the scans."""
    places.set_place(box.config, NET.lower(), "Hall, On the wall")
    things.look()
    assert things.word(NEAR.lower()) == "Hall" and things.word(FAR.lower()) == ""
    put(things, NEAR.lower(), "Study")                      # and there it is written, too
    assert places.places(box.config)[NET.lower()]["place"] == "Study, On the wall" and things.word(NET.lower()) == "Study"
    put(things, NEAR.lower(), "")                          # out of every room; what is written beside it stays
    assert [x["place"] for x in places.places(box.config).values()] == ["On the wall"]
    assert things.word(NEAR.lower()) == things.word(NET.lower()) == ""


def test_the_spot_stays_also_in_another_room(box, things):
    places.set_place(box.config, LAMP, "Kitchen, On a shelf")
    things.look()
    put(things, LAMP, "kitchen")
    assert places.places(box.config)[LAMP.lower()]["place"] == "Kitchen, On a shelf"
    put(things, LAMP, "Hall")
    assert places.places(box.config)[LAMP.lower()]["place"] == "Hall, On a shelf"


def test_one_spelling_for_one_room_that_of_the_list(box, things):
    """The page has the list of rooms beside the devices, and both have to say the same word."""
    places.set_place(box.config, LAMP, "Sewing room", 5.0)
    places.set_place(box.config, PLUG, "sewing ROOM", 9.0)
    things.look()
    assert things.word(LAMP) == things.word(PLUG) == "Sewing room"


def test_a_room_that_is_only_a_word_has_the_newest_spelling(tmp_path, table):
    box = Box(tmp_path)                                    # in no network yet, so nothing can come into the list
    places.set_place(box.config, LAMP, "Sewing room", 5.0)
    places.set_place(box.config, PLUG, "sewing ROOM", 9.0)
    things = Things(box, lambda: table)
    things.look()
    assert things.word(LAMP) == things.word(PLUG) == "sewing ROOM" and things.waits == set(low(LAMP, PLUG))


def test_who_stands_in_a_room_of_another_home_stands_in_none_here(box, things):
    places.set_place(box.config, LAMP, "Kitchen")
    kitchen = room_book.load(box.config).named("Kitchen").id
    things.look()
    assert (things.word(LAMP), things.shown(LAMP), things.written(LAMP)) == ("Kitchen", kitchen, kitchen)
    room_book.enter(box.config, "02:00:00:00:99:01")
    things.look()
    assert (things.word(LAMP), things.shown(LAMP), things.written(LAMP)) == ("", "", "")
    room_book.enter(box.config, NET)
    things.look()
    assert things.shown(LAMP) == kitchen and things.word(LAMP) == "Kitchen"


def test_a_room_by_its_id_and_all_of_it_taken_back(box, things):
    places.set_place(box.config, LAMP, "Kitchen, On a shelf", 5.0)
    places.set_place(box.config, PLUG, "Hall", 6.0)
    bind(box, things, LAMP, PLUG)
    study = room_book.add(box.config, "Study")
    raw = places._raw(box.config)
    assert things.put_in(PLUG, study.id) == {LAMP.lower(): raw[LAMP.lower()]}          # at the lead, the other keeps its own
    assert places.places(box.config)[LAMP.lower()]["place"] == "Study, On a shelf" and things.shown(PLUG) == study.id
    places.put_back(box.config, {LAMP.lower(): raw[LAMP.lower()]})
    before = things.put_in(LAMP, "")                       # out of every room, all entries at once
    assert things.word(LAMP) == things.word(PLUG) == "" and before == raw
    places.put_back(box.config, before)
    things.look()
    assert places._raw(box.config) == raw and things.word(LAMP) == "Kitchen"


# --------------------------------------------------------------------------- several entries, one device
def bind(box, things, *macs, **more):
    device_bonds.change(box.config, Bonds.bind, low(*macs), scanned=low(NET), **more)
    things.look()


def test_a_bound_device_has_the_name_and_the_room_of_its_first_entry_that_has_one(box, things):
    places.set_place(box.config, FAR, "Kitchen")
    device_names.save(box.config, FAR.lower(), "Old box")
    bind(box, things, FAR, NET, NEAR)
    assert {things.lead(m) for m in (FAR, NEAR, NET)} == {NET.lower()} and things.lead(LAMP) == LAMP.lower()
    assert {things.word(m) for m in (FAR, NEAR, NET)} == {"Kitchen"} and things.name(NEAR) == "Old box"
    put(things, NEAR, "Hall")                               # it is written at the lead, and the others keep what they had
    now = {k: v["place"] for k, v in places.places(box.config).items()}
    assert now == {NET.lower(): "Hall", FAR.lower(): "Kitchen"} and things.word(FAR) == "Hall"
    put(things, FAR, "")                                    # taken away under all entries, or the kitchen would come up
    assert places.places(box.config) == {} and things.word(NET) == ""


def test_the_deleted_room_of_the_lead_does_not_bring_up_an_old_one(box, things):
    places.set_place(box.config, NET, "Hall")
    places.set_place(box.config, FAR, "Kitchen")
    bind(box, things, NET, FAR)
    room_book.delete(box.config, things.written(NET))
    things.look()
    assert things.word(FAR) == things.shown(FAR) == "" != things.written(FAR)


# --------------------------------------------------------------------------- what the page calls it
def test_the_keys_of_the_page_lead_both_ways(box, things, table):
    assert things.key(LAMP) == "d1" and things.key(BOX) == BOX and things.key(NEAR) == ROUTER
    assert not things.gave
    assert things.key(PLUG) == "d2" and things.key("192.0.2.9") == "d3" and things.key(LAPTOP) == "p2" and things.gave
    for entry in (*low(LAMP, PLUG, LAPTOP, PHONE, NEAR), "192.0.2.9", BOX):
        assert things.of(things.key(entry)) == entry
    assert things.of("d99") == things.of(None) == things.of(["d1"]) == ""


def test_a_device_keeps_its_key_when_it_gets_a_line(box, things, table):
    """The key of the plan is that of the list, also for a laptop, which begins as something carried."""
    given = {mac: things.key(mac) for mac in (PLUG, LAPTOP, FAR)}
    lines = Lines(NEAR, keys=table)
    heard = lines.ears({PLUG: False, LAPTOP: False, FAR: True}, box.known(), {}, 5.0)
    assert heard == given


def test_several_entries_that_are_one_device_have_one_key_also_without_a_line(box, table):
    kept = {}
    things = Things(box, lambda: table, lambda: kept)
    things.look()
    tv = things.key(TV)
    assert (things.key(LAMP), tv) == ("d1", "d2")
    bind(box, things, TV, LAMP)
    assert things.key(LAMP) == things.key(TV) == "d1" and things.key(PLUG) == "d3", "the oldest of them"
    kept[TV.lower()] = "d2"                                # the one under which the page knew it last
    assert things.key(LAMP) == things.key(TV) == "d2" and things.of("d2") == TV.lower() and things.of("d1") == LAMP.lower()
    kept[TV.lower()] = "d3"                                # left over from another bond: that is the plug now
    assert things.key(LAMP) == "d1"
    bind(box, things, NEAR, FAR)
    assert things.key(FAR) == things.key(NEAR) == ROUTER, "the box is connected to one of them"


def test_what_the_page_calls_a_device(box, things):
    """What its owner says; else what the scans know of it; else what it is; an access point goes by its network."""
    assert things.called(PLUG, "plug") == "plug" and things.called(FAR, "Lab-WiFi-5G") == "Lab-WiFi-5G"
    bind(box, things, NEAR, FAR)
    assert things.called(NEAR, "Lab-WiFi") == things.called(FAR, "Lab-WiFi-5G") == "Router"
    bind(box, things, NEAR, NET)
    assert [t.name for t in things.without_line() if t.kind == "router"] == ["Hall router"]
    assert things.called(FAR, "Lab-WiFi-5G") == "Hall router" and things.is_router(FAR) and not things.is_router(LAMP)
    device_names.save(box.config, FAR.lower(), "Big one")
    things.look()
    assert things.called(NET) == things.called(NEAR) == "Big one" and things.names(NET) == {FAR.lower(): "Big one"}
    device_names.save(box.config, LAMP.lower(), "Desk")
    box.book = Known(tuple(d if d.name != "lamp" else device_named(d, "Desk") for d in box.book.devices), ready=True)
    things.look()
    assert things.called(LAMP, "Desk") == "Desk"
    device_names.save(box.config, LAMP.lower(), "")        # the address book hears of it only half a minute later
    things.look()
    assert things.called(LAMP, "Desk") == "Smart-home device"


# --------------------------------------------------------------------------- what has no line now
def names(things, *lines):
    return {t.name: t.kind for t in things.without_line(low(*lines))}


def test_what_may_stand_on_the_plan_without_a_line(box, things):
    assert names(things) == {"Hall router": "router", "lamp": "fixed", "plug": "fixed", "printer": "fixed",
                             "Lab-WiFi-5G": "fixed"}       # the radio beside the router's address is the router
    assert names(things, LAMP, NEAR) == {"plug": "fixed", "printer": "fixed", "Lab-WiFi-5G": "fixed"}
    last = {t.name: t.last for t in things.without_line()}
    assert last["lamp"] and not last["plug"]


def test_what_people_carry_stands_only_where_the_owner_says_so(box, things):
    for mac in (LAPTOP, MADE_UP):
        places.set_place(box.config, mac, "Study")
    places.set_place(box.config, TV, "Hall")               # found in other networks only
    things.look()
    assert {"laptop", "speaker"} <= set(names(things)) and not {"phone", "television"} & set(names(things))


def test_an_extra_ear_is_there_before_any_scan_has_met_it(box, things):
    outpost_book.add(box.config, b"k" * outpost_book.KEY_BYTES, "Attic", mac=EAR, network=NET)
    things.look()
    ear = next(t for t in things.without_line() if t.kind == "ear")
    assert (ear.entry, ear.name, ear.named) == (EAR.lower(), "Radar ear, Attic", True)
    assert things.word(EAR) == "Attic" and things.key(EAR) == "d2" and EAR.lower() not in {
        t.entry for t in things.without_line([EAR])}


def test_who_was_in_no_scan_stands_where_the_owner_has_put_it(box, things):
    """A lamp that is only heard: when it is silent, or the radar is off, it is still in its room."""
    heard = "00:00:5e:00:53:41"
    places.set_place(box.config, heard, "Study")
    things.look()
    assert {t.entry: tuple(t)[1:] for t in things.without_line()}[heard] == ("", "fixed", False, False)
    assert heard not in {t.entry for t in things.without_line([heard])}
    device_names.save(box.config, heard, "Reading lamp")
    things.look()
    assert "Reading lamp" in names(things)
    room_book.enter(box.config, "00:00:5E:00:53:F1")       # that room is in another home
    things.look()
    assert "Reading lamp" not in names(things)


def test_a_router_that_the_box_is_connected_to_is_there_whatever_the_last_scan_has_found(box, things):
    box.book = Known(tuple(replace(d, in_last_run=False) for d in box.book.devices), ready=True)
    things.look()
    assert {t.name: (t.kind, t.last) for t in things.without_line()}["Hall router"] == ("router", True)


def test_who_is_one_device_is_one_thing(box, things):
    device_names.save(box.config, NET.lower(), "Router in the hall")
    bind(box, things, NET, FAR)
    assert [t.entry for t in things.without_line() if t.kind == "router"] == [NET.lower()]
    assert "Lab-WiFi-5G" not in names(things) and "Router in the hall" in names(things)
    assert not {"Router in the hall", "Lab-WiFi-5G"} & set(names(things, FAR))         # one of its lines is there


# --------------------------------------------------------------------------- when it looks
def test_a_file_is_only_read_when_it_is_another_one(box, things, monkeypatch):
    read = []
    real = things._read
    monkeypatch.setattr(things, "_read", lambda config: read.append(1) or real(config))
    stamp = things.stamp
    for _ in range(5):
        things.look()
    assert not read and things.stamp == stamp
    for n, change in enumerate((
            lambda: places.set_place(box.config, LAMP, "Kitchen"), lambda: room_book.add(box.config, "Hall"),
            lambda: device_names.save(box.config, LAMP, "Lamp"),
            lambda: device_bonds.change(box.config, Bonds.bind, low(LAMP, PLUG)),
            lambda: outpost_book.add(box.config, b"k" * outpost_book.KEY_BYTES, "Hall", mac=EAR, network=NET)), 1):
        change()
        things.look()
        things.look()
        assert len(read) == n and things.stamp == stamp + n
    box.book = Known(box.book.devices, ready=True)         # another scan: nothing has to be read, but all may differ
    things.look()
    assert len(read) == 5 and things.stamp == stamp + 6
    box.point = Home(box.point.points, router=box.point.router, own=frozenset(),
                     link=Link("wlan9", NEAR, "Lab-WiFi", 6, signal=-40), ready=True)              # only its strength
    things.look()
    assert things.stamp == stamp + 6


def test_behind_a_new_router_the_devices_of_the_home_are_there_before_the_next_scan(box, things):
    places.set_place(box.config, TV, "Hall")               # found in another network only ...
    places.set_place(box.config, LAMP, "Hall")
    things.look()
    assert TV.lower() not in {t.entry for t in things.without_line()}
    home = room_book.load(box.config).here
    room_book.enter(box.config, "02:00:00:00:77:01")
    room_book.same(box.config, home)
    things.look()
    assert TV.lower() in {t.entry for t in things.without_line()}                      # ... that is the same home now
