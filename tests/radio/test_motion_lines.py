# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who is around, for the movement radar: everybody joins by himself, gets the best name there is,
and becomes a line or a dot. Of strangers nothing is kept but a light with a number."""
from dataclasses import replace

import pytest

from core.radio import protocol
from core.radio.known import Device, Home, Known
from core.radio.motion_lines import EDGE, LEAVE_S, WAVES_KEPT, Lines, Rows
from core.radio.protocol import Sender, Wave, Waves, Who

ROUTER, PI = "00:00:5E:00:53:01", "00:00:5E:00:53:10"
LAMP, PLUG, PHONE = "00:00:5E:00:53:34", "00:00:5E:00:53:36", "02:00:00:00:20:01"
LAPTOP, THEIRS = "00:00:5E:00:53:50", "00:00:5E:00:53:A1"
HOME = Home(router=("192.0.2.1", ROUTER), own=frozenset({PI}), ready=True)


def device(mac, name, kind, **more):
    return Device(mac.lower(), mac, f"192.0.2.{int(mac[-2:], 16)}", name, kind, **more)


BOOK = Known((device(LAMP, "lamp", "smart_device", named=True, place="Kitchen"),
              device(LAPTOP, "laptop", "computer", named=True),
              device(PHONE, "Phone or tablet", "phone")), ready=True)


def lines(*rows, book=BOOK, names=None, maker=lambda mac: "", at=0.0):
    out = Lines(ROUTER, maker)
    out.router(at, "Router", "192.0.2.1", -50)
    out.who(Who(tuple(rows)), book, HOME, names or {}, at)
    return out


def says(all_, number, score=5, n=5, rssi=-60, seconds=1, at=0.0):
    for i in range(int(4 * seconds)):
        all_.waves(Waves((Wave(number, score, n, rssi),)), at + i / 4)
    return at + seconds


def test_names_come_from_the_address_book_then_the_maker_then_a_number():
    maker = {PLUG: "Espressif Inc."}
    all_ = lines(Sender(0, ROUTER, 0, True), Sender(1, LAMP, 0, True), Sender(2, PLUG, 0, True),
                 Sender(3, "00:00:5E:00:53:37", 0, True), Sender(4, PHONE, 0, True),
                 Sender(5, "02:00:00:00:21:01", 0, True), Sender(6, PI, 0, True),
                 maker=lambda m: maker.get(m, ""))
    by = {x.name: x for x in all_.all.values()}
    assert set(by) == {"Router", "lamp", "Espressif device 2", "Device 3", "Phone 1", "Phone 2"}
    assert by["lamp"].room == "Kitchen" and by["lamp"].ip == "192.0.2.52"
    assert by["Device 3"].ip == "" and by["Phone 2"].kind == "phone"


def test_strangers_are_lights_and_their_access_points_have_the_name_of_the_network():
    all_ = lines(Sender(7, THEIRS, 7, False), Sender(8, "", 7, False), Sender(9, "", 7, False),
                 names={THEIRS: "Next door"})
    assert [(x.name, x.kind, x.ip) for x in all_.all.values() if x.key != "router"] == [
        ("Next door", "light", ""), ("Light 2", "light", ""), ("Light 3", "light", "")]
    assert all(THEIRS.lower() not in (x.key, x.ident) for x in all_.all.values())


def test_a_device_of_an_own_access_point_is_ours_also_when_the_board_does_not_say_so():
    all_ = lines(Sender(0, ROUTER, 0, False), Sender(1, LAMP, 0, False))
    assert [x.name for x in all_.all.values()] == ["Router", "lamp"]


def test_who_was_a_stranger_until_the_network_was_known_is_no_light_any_more():
    """After a trip the board names nobody at first. Else the box would go on hearing itself as a sender of another network,
    so near that it says nothing but "calm"."""
    out = Lines("", lambda mac: "")
    out.who(Who((Sender(0, "", 0, False), Sender(1, "", 0, False), Sender(2, "", 0, False))), BOOK, HOME, {}, 0.0)
    assert [x.kind for x in out.all.values()] == ["light"] * 3
    out.moved_on(ROUTER)
    out.router(1.0, "Router", "192.0.2.1", -50)
    out.who(Who((Sender(0, ROUTER, 0, True), Sender(1, LAMP, 0, True), Sender(2, PI, 0, True))), BOOK, HOME, {}, 1.0)
    assert [x.name for x in out.all.values()] == ["Router", "lamp"]
    says(out, 2, at=1.0)
    assert out.with_number(2) is None, "what the box sends itself is no line"


def test_an_access_point_of_another_place_is_none_of_ours_here_although_the_board_still_says_so():
    """It remembers four that it was told. In the office those at home are still among them, with all whom it has heard
    there, and nobody of them stands in the office."""
    there, rows = replace(HOME, elsewhere=frozenset({THEIRS})), (Sender(0, ROUTER, 0, True), Sender(1, LAMP, 0, True),
                                                                 Sender(7, THEIRS, 7, True), Sender(8, LAPTOP, 7, True))
    out = Lines(ROUTER, lambda mac: "")
    out.router(0.0, "Router", "192.0.2.1", -50)
    out.who(Who(rows), BOOK, there, {}, 0.0)
    assert [(x.name, x.kind) for x in out.all.values()] == [
        ("Router", "router"), ("lamp", "fixed"), ("Light 1", "light"), ("Light 2", "light")]
    assert set(out.keys) == {LAMP.lower()}, "and nobody else gets a key here"
    out.who(Who(rows), BOOK, HOME, {}, 1.0)
    assert LAPTOP.lower() in out.keys, "at home it is"


@pytest.mark.parametrize("parts", [1, 2])
def test_who_stands_in_the_list_before_that_access_point_is_not_here_either(parts):
    """The board numbers them as it has heard them, and a long list comes in two parts. Until the second one is there nobody
    knows where the access point of the first ones is."""
    there, rows = replace(HOME, elsewhere=frozenset({THEIRS})), (
        Sender(0, ROUTER, 0, True), Sender(2, LAPTOP, 8, True), Sender(3, LAMP, 0, True), Sender(8, THEIRS, 8, True))
    out, gone = Lines(ROUTER, lambda mac: ""), []
    out.router(0.0, "Router", "192.0.2.1", -50)
    for part in (rows,) if parts == 1 else (rows[:3], rows[3:]):
        gone += out.who(Who(part), BOOK, there, {}, 0.0)
    assert [(x.name, x.kind) for x in out.all.values() if x.kind != "light"] == [("Router", "router"), ("lamp", "fixed")]
    assert out.with_number(2) is None or out.with_number(2).kind == "light"
    assert len(gone) == parts - 1, "whoever had a line until then is named, so that nobody asks him any more"
    assert out.who(Who(rows), BOOK, there, {}, 1.0) == [] and [x.kind for x in out.all.values()].count("light") == 2


def test_a_number_that_somebody_else_gets_does_not_take_over_what_was_measured():
    all_ = lines(Sender(1, LAMP, 0, True), Sender(2, "", 7, False))
    says(all_, 1, seconds=5)
    lamp = next(x for x in all_.all.values() if x.name == "lamp")
    light = next(k for k, x in all_.all.items() if x.kind == "light")
    all_.who(Who((Sender(1, LAPTOP, 0, True), Sender(2, "", 9, False), Sender(5, LAMP, 0, True))),
             BOOK, HOME, {}, 5.0)
    assert all_.with_number(5) is lamp and len(lamp.values) >= 4
    assert all_.with_number(1).name == "laptop" and not all_.with_number(1).values
    assert light not in all_.all and all_.with_number(2).kind == "light"


def test_a_list_in_several_parts_throws_nobody_out():
    all_ = lines(Sender(1, LAMP, 0, True))
    all_.who(Who((Sender(2, LAPTOP, 0, True),)), BOOK, HOME, {}, 0.0)
    assert all_.with_number(1).name == "lamp" and all_.with_number(2).name == "laptop"


def test_who_is_silent_for_ten_minutes_leaves_but_never_the_router():
    all_ = lines(Sender(1, LAMP, 0, True), Sender(2, LAPTOP, 0, True))
    says(all_, 2, at=LEAVE_S - 5)
    assert all_.leave(LEAVE_S - 1) == []
    gone = all_.leave(LEAVE_S + 1)
    assert len(gone) == 1 and {x.name for x in all_.all.values()} == {"Router", "laptop"}
    all_.who(Who((Sender(1, LAMP, 0, True),)), BOOK, HOME, {}, LEAVE_S + 2)
    assert all_.with_number(1).name == "lamp" and [all_.with_number(1).key] == gone, "it is him"


def test_when_the_box_comes_into_another_network_half_a_minute_is_enough():
    all_ = lines(Sender(1, LAMP, 0, True), Sender(2, LAPTOP, 0, True))
    says(all_, 2, at=100.0)
    lamp = next(k for k, x in all_.all.items() if x.name == "lamp")
    assert all_.leave(102.0) == [] and all_.leave(102.0, 30.0) == [lamp]
    assert {x.name for x in all_.all.values()} == {"Router", "laptop"} and all_.keys[LAMP.lower()] == lamp


def test_in_another_network_nobody_keeps_a_key_that_is_another_one_there():
    all_ = lines(Sender(1, LAMP, 0, True), Sender(2, PLUG, 0, True), Sender(3, LAPTOP, 0, True))
    lamp, plug, laptop = (all_.with_number(n).key for n in (1, 2, 3))
    assert all_.leave_for({}) == [], "where nobody is known all keep theirs"
    assert all_.leave_for({LAMP.lower(): plug, LAPTOP.lower(): laptop}) == [lamp, plug]
    assert {x.name for x in all_.all.values()} == {"Router", "laptop"} and all_.with_number(1) is None


def test_what_is_carried_about_is_a_dot_and_what_keeps_its_strength_a_line():
    all_ = lines(Sender(1, LAPTOP, 0, True), Sender(2, PLUG, 0, True), Sender(3, PHONE, 0, True))
    row = tuple(Sender(n, m, 0, True) for n, m in ((1, LAPTOP), (2, PLUG), (3, PHONE)))
    for i in range(200):
        all_.waves(Waves((Wave(1, 5, 5, -60), Wave(2, 5, 5, -50 if i // 40 % 2 else -75),
                          Wave(3, 5, 5, -60))), float(i))
    all_.who(Who(row), BOOK, HOME, {}, 200.0)
    laptop, plug, phone = (all_.with_number(n) for n in (1, 2, 3))
    assert laptop.kind == "fixed" and laptop.counts            # it stands on a desk
    assert plug.kind == "phone" and not plug.counts            # nobody knows it, but it moves
    assert phone.kind == "phone" and phone.carried() is False  # it lies still, and stays a phone


def test_a_line_needs_three_samples_a_second_and_a_zero_needs_five():
    all_ = lines(Sender(1, LAMP, 0, True))
    lamp = all_.with_number(1)
    at = says(all_, 1, score=60, n=0, seconds=4)
    assert lamp.share is None and lamp.level is None
    at = says(all_, 1, score=60, n=1, seconds=4, at=at)
    assert lamp.share == pytest.approx(60 / 28 / 3, abs=.01) and lamp.level > 1
    at = says(all_, 1, score=0, n=1, seconds=4, at=at)         # "0" from 4 samples: not known
    assert lamp.share is None and lamp.level is None
    says(all_, 1, score=0, n=2, seconds=4, at=at)
    assert lamp.share == 0.0 and lamp.level == 0.0


def test_a_share_of_a_third_is_the_limit():
    all_ = lines(Sender(1, LAMP, 0, True))
    says(all_, 1, score=28, seconds=3)
    assert all_.with_number(1).share == pytest.approx(EDGE)


def test_a_silent_device_is_not_measured_and_never_calm():
    all_ = lines(Sender(1, LAMP, 0, True))
    says(all_, 1, seconds=10)
    assert all_.telling()
    all_.until(14.0)
    assert not all_.telling() and all_.with_number(1).level is None


def test_the_line_of_the_router_comes_from_the_newer_lines_when_they_are_there():
    all_ = lines()
    old = protocol.Motion(9, 5, ROUTER, -50)
    assert all_.router_only(old, 0.0) == [] and all_.all["router"].got
    all_.who(Who((Sender(0, ROUTER, 0, True),)), BOOK, HOME, {}, 1.0)
    says(all_, 0, at=1.0)
    before = len(all_.all["router"].got)
    all_.router_only(old, 2.0)
    assert len(all_.all["router"].got) == before


def test_another_access_point_is_another_line():
    all_ = lines(Sender(0, ROUTER, 0, True), Sender(1, LAMP, 0, True))
    before = all_.all["router"]
    all_.moved_on(THEIRS)
    all_.router(5.0, "Access point", "192.0.2.1")
    all_.who(Who((Sender(0, ROUTER, 0, True), Sender(7, THEIRS, 7, True))), BOOK, HOME, {}, 5.0)
    assert all_.with_number(7) is all_.all["router"] is not before
    assert all_.all["router"].ident == THEIRS.lower() != before.ident
    assert all_.with_number(0).kind == "fixed" and all_.order()[0] == "router"


def test_devices_that_are_switched_off_stay_off_when_they_come_back():
    all_ = lines()
    all_.off = {LAMP.lower()}
    all_.who(Who((Sender(1, LAMP, 0, True),)), BOOK, HOME, {}, 0.0)
    says(all_, 1, seconds=3)
    assert not all_.with_number(1).on and not all_.telling()


def test_who_has_a_line_now_keeps_its_key_whoever_asks_for_it():
    """The card tells what was noted under which key before a restart, and by then the lines may be there again."""
    all_ = lines(Sender(1, LAMP, 0, True), Sender(2, PLUG, 0, True))
    before = dict(all_.keys)
    assert sorted(before.values()) == ["d1", "d2"] and set(all_.all) == {"d1", "d2", "router"}
    for ident, key in before.items():
        assert all_.keep(ident, "d", key) == all_.keep(ident, "d", "d9") == all_.keep(ident, "d") == key
    assert all_.keys == before
    assert all_.keep("00:00:5e:00:53:77", "d", "d2") == "d3", "that key belongs to somebody"
    assert all_.keep("00:00:5e:00:53:78", "d", "d9") == "d9"


def test_a_device_of_another_place_keeps_its_name_but_not_its_address():
    book = Known((replace(BOOK.devices[0], here=False),), ready=True)
    lamp = lines(Sender(1, LAMP, 0, True), book=book).with_number(1)
    assert lamp.name == "lamp" and lamp.ip == ""


def test_a_second_own_access_point_that_becomes_the_router_is_not_there_twice():
    all_ = lines(Sender(0, ROUTER, 0, True), Sender(7, THEIRS, 7, True))
    all_.moved_on(THEIRS)
    all_.router(5.0, "Access point", "192.0.2.1")
    all_.who(Who((Sender(0, ROUTER, 0, True), Sender(7, THEIRS, 7, True))), BOOK, HOME, {}, 5.0)
    assert sorted(x.ident for x in all_.all.values()) == sorted([ROUTER.lower(), THEIRS.lower()])


# --- the flow -------------------------------------------------------------------------------------
def test_the_flow_only_grows_at_the_front():
    rows, seen = Rows(), None
    for i in range(1000):
        rows.add({"a": i / 1000, "b": None}, 100 + i / 4)
        now = rows.shown(["a", "b"])
        if seen:
            new = now["n"] - seen["n"]
            assert new == 1 and now["rows"][1:] == seen["rows"][:WAVES_KEPT - 1]
        seen = now
    assert len(seen["rows"]) == WAVES_KEPT and seen["rows"][0] == [1.0, None]


def test_a_hole_in_time_is_a_hole_in_the_flow():
    rows = Rows()
    rows.add({"a": .1}, 10.0)
    rows.add({"a": .2}, 11.0)
    assert rows.shown(["a"])["rows"] == [[.2], [None], [None], [None], [.1]]
    rows.add({"a": .3}, 11.01)                                 # a bit early: the next slot
    assert [r[0] for r in rows.shown(["a"])["rows"][:3]] == [.3, .2, None]
    for _ in range(50):                                        # a flood does not push the time on
        rows.add({"a": .4}, 11.02)
    assert rows.shown(["a"])["n"] <= 46
