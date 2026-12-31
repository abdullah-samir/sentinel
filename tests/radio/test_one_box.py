# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which entries are radios of one box: sure, perhaps, or nothing. Never two boxes by itself."""
from core.device_bonds import Bonds
from core.radio.one_box import Entry, doubt, findings, still_sure, stranger

CABLE = Entry("00:00:5e:00:53:01")


def radio(last, band="2.4", channel=None, name="Home", head="00:00:5e:00:53", **more):
    return Entry(f"{head}:{last:02x}", band, channel or (6 if band == "2.4" else 36), name, **more)


def said(*entries, **more):
    return [(set(f.keys), f.sure) for f in findings(entries, **more)]


def test_a_router_whose_numbers_follow_each_other_is_one_by_itself():
    a, b = radio(2), radio(3, "5", name="Home-5G")
    assert said(CABLE, a, b) == [({CABLE.key, a.key, b.key}, True)]


def test_one_changed_bit_of_the_first_number_and_a_name_for_guests():
    a = Entry("00:00:5e:00:53:01", "2.4", 6, "Home")
    b, guests = radio(1, "5", head="02:00:5e:00:53"), radio(1, name="Guests", head="06:00:5e:00:53")
    assert said(a, b, guests) == [({a.key, b.key, guests.key}, True)]


def test_radios_with_the_numbers_of_other_makers_are_asked_about_when_there_is_one_of_each():
    a, b = radio(0x20, head="02:00:00:77:10"), radio(0x91, "5", head="02:00:00:12:34")
    assert said(CABLE, a, b) == [({CABLE.key, a.key, b.key}, False)]


def test_the_same_name_twice_on_one_channel_is_never_put_together_and_never_asked():
    router, repeater = radio(1), radio(8, head="02:00:00:9a:44")
    assert said(router, repeater) == [] and said(radio(1), radio(2)) == []
    assert "channel 6. One box does that only once" in doubt([router, repeater])
    assert doubt([router, radio(2, "5")]) == ""


def test_a_set_of_three_with_numbers_side_by_side_is_only_asked_about_and_each_box_by_itself():
    boxes = [(radio(4 * i + 1), radio(4 * i + 2, "5")) for i in range(3)]
    got = said(*(x for box in boxes for x in box))
    assert sorted(map(sorted, (keys for keys, _ in got))) == [sorted((a.key, b.key)) for a, b in boxes]
    assert not any(sure for _, sure in got)


def test_an_office_with_blocks_of_sixteen():
    boxes = [(radio(0x40 * i, name="Office"), radio(0x40 * i + 16, "5", name="Office")) for i in range(4)]
    assert [sure for _, sure in said(*(x for box in boxes for x in box))] == [False] * 4


def test_what_they_say_themselves_counts_more_than_numbers():
    a, b = radio(0x20, head="02:00:00:77:10", wps="w1"), radio(0x91, "5", head="02:00:00:12:34", wps="w1")
    other = radio(8, head="02:00:00:9a:44", wps="w2")
    assert said(a, b, other) == [({a.key, b.key}, True)]
    near = radio(2, wps="w1"), radio(3, "5", wps="w2")
    assert said(*near) == []
    c, d = radio(1, beside=frozenset({"02:00:00:12:34:91"})), radio(0x91, "5", head="02:00:00:12:34")
    assert said(c, d) == [({c.key, d.key}, True)]


def test_who_has_been_taken_apart_is_never_found_again_also_not_through_a_third_one():
    a, b = radio(2), radio(3, "5")
    bonds = Bonds().bind([CABLE.key, a.key, b.key], "box")
    assert said(CABLE, a, b, may=bonds.may, bound=bonds.lead) == [], "it is done already"
    bonds = bonds.take_apart([b.key])
    assert said(CABLE, a, b, may=bonds.may, bound=bonds.lead) == []
    assert said(CABLE, a, b, may=bonds.may) == [({CABLE.key, a.key}, True)]


def test_a_new_radio_joins_the_bond_that_is_there():
    a, b = radio(2), radio(3, "5")
    bonds = Bonds().bind([CABLE.key, a.key])
    assert said(CABLE, a, b, may=bonds.may, bound=bonds.lead) == [({CABLE.key, a.key, b.key}, True)]


def test_odd_entries_do_no_harm():
    odd = [Entry(""), Entry("192.0.2.1"), Entry("zz:zz:zz:zz:zz:zz", "5"), Entry("x", "6", -1, "Home")]
    assert said() == [] and not any(sure for _, sure in said(*odd, radio(1)))


def test_which_of_two_with_one_name_does_not_belong_to_the_others():
    router, repeater = [CABLE, radio(1 + 1), radio(3, "5")], radio(8, head="02:00:00:9a:44")
    assert stranger([*router, repeater]) == stranger([repeater, *router]) == repeater.key
    assert stranger([radio(1), radio(2)]) == radio(2).key and stranger(router) == ""


def test_what_the_box_has_bound_is_only_sure_as_long_as_no_rival_is_there():
    """The list of the own radios grows: a set of three has numbers side by side."""
    a, b = radio(1), radio(2, "5")
    may = Bonds().may
    assert still_sure([a.key, b.key], [CABLE, a, b], may)
    assert still_sure([a.key, b.key, "02:00:00:00:00:77"], [a, b], may), "one of them is not here now"
    assert still_sure([a.key, b.key], [a], may) and still_sure([a.key, b.key], [], may), "in another network"
    assert not still_sure([a.key, b.key], [a, b, radio(5), radio(6, "5")], may)
