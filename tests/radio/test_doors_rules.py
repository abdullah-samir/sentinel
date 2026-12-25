# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Side doors, the rules: whose hotspot is this, how sure is that, and how bad is it?"""
import pytest

from core.radio.doors_rules import Door, Heard, Spot, address_rule, elsewhere, exact, hotspots, \
    index, name_fits, spot_of_asset
from core.radio.known import Device, Home, Point
from tests.radio.simboard import CAMERA, LAMP, LAMP_HOTSPOT, LAPTOP, NEIGHBOUR, PI, ROUTER

DAY = 86400.0
SECOND_AP, STRANGE = "00:00:5E:00:53:F1", "02:00:00:00:31:01"
MARKED = "02:00:5E:00:53:34"               # the lamp's address with the "local" bit
LOW, HIGH = "00:00:5E:00:53:60", "00:00:5E:00:53:61"       # two units out of one box


def own(points=None, **more):
    points = {ROUTER: 6} if points is None else points
    return Home({b: Point(b, "Lab-WiFi", c) for b, c in points.items()}, frozenset({"Lab-WiFi"}),
                ("192.0.2.1", ROUTER), frozenset({PI}), None, True, **more)


def device(mac, name="", kind="smart_device", vendor="Espressif Inc.", **more):
    return Device(mac.lower(), mac, "192.0.2.30", name, kind, vendor, **more)


HALL = device(LAMP, "hall-lamp")
PLUG = device("00:00:5E:00:53:45", "garage-plug")
CAM = device(CAMERA, "porch-camera", "camera", "Example")
PC = device(LAPTOP, "sam-laptop", "computer", "Example")


def judge(spots, heard=(), devices=(HALL, PLUG), home=None, there=None, **more):
    """``there``: the addresses that answered this scan, which had asked them all."""
    if there is not None:
        more["answered"] = {**{d.mac: False for d in devices}, **dict.fromkeys(there, True)}
    return hotspots(spots, list(heard), index(devices), home or own(), **more)


def the_door(*args, **more) -> Door:
    doors, _others = judge(*args, **more)
    assert len(doors) == 1, doors
    return doors[0]


# --------------------------------------------------------------------------- the address
def test_four_ways_in_which_a_hotspots_address_follows_from_the_devices():
    assert address_rule(LAMP_HOTSPOT, LAMP) == "next"          # ESP32
    assert address_rule(MARKED, LAMP) == "marked"              # ESP8266
    assert address_rule(LOW, HIGH) == "before"                 # Beken: an odd one goes down ...
    assert address_rule("00:00:5E:00:53:5F", LOW) == ""        # ... an even one does not
    assert address_rule(LAMP, LAMP) == "same"


def test_the_next_unit_of_the_box_and_other_radios_do_not_follow():
    assert not address_rule("00:00:5E:00:53:36", LAMP)         # Bluetooth of an ESP32
    assert not address_rule("00:00:5E:00:53:37", LAMP)         # ... and its cable
    assert not address_rule("02:00:5E:00:53:35", LAMP)         # the next ESP8266
    assert not address_rule("DE:00:00:00:00:10", "DA:00:00:00:00:10")


@pytest.mark.parametrize("odd", [None, "", 5, "x:y:z:1:2:3", "FF:FF:FF:FF:FF:FF", [1],
                                 "00:00:00:00:00:00", "A4-00", "0:0:5E:0:53:34",
                                 "00:00:5E:00:53:34:12"])
def test_what_is_no_address_fits_nothing(odd):
    assert address_rule(odd, LAMP) == address_rule(LAMP, odd) == address_rule(odd, odd) == ""


def test_only_two_rules_name_one_device_for_certain():
    assert exact("next", HALL) and exact("marked", HALL)
    assert not exact("next", device(LAMP, vendor="Example"))   # may be the next of the box
    assert not exact("next", PLUG)                             # an odd own number
    assert not exact("same", HALL) and not exact("before", HALL)


# --------------------------------------------------------------------------- is it still there?
def test_a_lamp_that_does_not_answer_and_an_open_hotspot_beside_its_address():
    door = the_door([Spot(LAMP_HOTSPOT, "Hall-Lamp Fallback", 1, True, -80)], there=[PLUG.mac])
    assert (door.device, door.sure, door.where, door.level) == (HALL, True, "left", "bad")
    assert door.signs == ("next", "named", "missing", "channel")


@pytest.mark.parametrize("open_", [False, None])
def test_with_a_password_or_not_known_it_is_a_warning_and_never_called_open(open_):
    door = the_door([Spot(LAMP_HOTSPOT, "x", 1, open_)], there=[PLUG.mac])
    assert door.level == "warn" and door.sure and door.spot.open is open_


def test_when_nobody_looked_for_the_device_it_is_only_probably_ours():
    other = the_door([Spot(LAMP_HOTSPOT, "x", 1, True)])
    assert (other.sure, other.where, other.level) == (False, "left", "warn")
    same = the_door([Spot(LAMP_HOTSPOT, "x", 6, True)])        # on the own channel: who knows
    assert same.where == "unknown" and not same.sure


def test_connected_and_a_hotspot_on_the_same_channel_is_beside():
    door = the_door([Spot(LAMP_HOTSPOT, "x", 6, True)], [Heard(LAMP, ROUTER, 57)], there=[LAMP])
    assert (door.where, door.sure, door.imitated, door.level) == ("beside", False, False, "warn")


def test_one_radio_cannot_be_on_two_channels():
    door = the_door([Spot(LAMP_HOTSPOT, "hall-lamp", 1, True)], [Heard(LAMP, ROUTER, 57)])
    assert door.imitated and not door.sure and door.level == "warn"


def test_a_device_that_answered_first_and_opened_its_hotspot_later():
    door = the_door([Spot(LAMP_HOTSPOT, "x", 1, True)], there=[LAMP])
    assert door.where == "left" and not door.sure and "answered" in door.signs


def test_asking_once_more_decides():
    spot = [Spot(LAMP_HOTSPOT, "x", 6, True)]
    assert the_door(spot, there=[LAMP], asked={LAMP: False}).sure
    back = the_door([Spot(LAMP_HOTSPOT, "x", 1, True)], there=[LAMP], asked={LAMP: True})
    assert (back.where, back.level, back.imitated) == ("back", "note", False)


def test_a_device_that_only_calls_for_a_network_is_not_connected():
    door = the_door([Spot(LAMP_HOTSPOT, "x", 6, True)], [Heard(LAMP, "", 2)])
    assert door.sure and "searching" in door.signs


@pytest.mark.parametrize("joined", [ROUTER, ""])
def test_twenty_decibels_apart_they_do_not_stand_in_one_place(joined):
    far = the_door([Spot(LAMP_HOTSPOT, "hall-lamp", 6, True, -45)],
                   [Heard(LAMP, joined, 57, -80)], there=[PLUG.mac])
    assert far.imitated and not far.sure and "strength" in far.signs
    near = the_door([Spot(LAMP_HOTSPOT, "hall-lamp", 6, True, -76)],
                    [Heard(LAMP, joined, 57, -80)], there=[PLUG.mac])
    assert not near.imitated and near.sure is (joined == "")


def test_the_channel_heard_in_this_look_counts_not_the_remembered_one():
    spots = [Spot(ROUTER, "Lab-WiFi", 11, False), Spot(LAMP_HOTSPOT, "x", 11, True)]
    assert not the_door(spots, [Heard(LAMP, ROUTER, 57)]).imitated
    assert "channel" not in the_door(spots).signs


def test_a_second_own_channel_or_an_unknown_one_proves_nothing():
    spot = [Spot(LAMP_HOTSPOT, "x", 1, True)]
    both = own({ROUTER: 6, SECOND_AP: 1})
    assert not the_door(spot, [Heard(LAMP, ROUTER, 9)], home=both).imitated
    assert the_door(spot, home=own({ROUTER: 6, SECOND_AP: None})).where == "unknown"


def test_a_printers_direct_hotspot_is_no_loss():
    printer = device(LAMP, "printer", "printer", "Example")
    door = the_door([Spot(MARKED, "DIRECT-ab-Print", 6, False)], devices=[printer], there=[])
    assert (door.where, door.sure, door.level) == ("beside", False, "note")


@pytest.mark.parametrize("kind", ["phone", "computer"])
def test_shared_internet_of_a_person_is_nobodys_alarm(kind):
    door = the_door([Spot(MARKED, "sam", 6, True)], devices=[device(LAMP, "sam", kind)],
                    there=[])
    assert door.level == "note"


def test_a_device_not_found_for_a_month_may_be_somebody_elses():
    old = device(LAMP, "hall-lamp", last_seen=100 * DAY)
    door = the_door([Spot(LAMP_HOTSPOT, "x", 1, True)], devices=[old], there=[],
                    now=140 * DAY)
    assert door.former and door.level == "warn"


def test_how_many_use_it():
    door = the_door([Spot(LAMP_HOTSPOT, "x", 1, True)], [Heard(STRANGE, LAMP_HOTSPOT, 40)])
    assert door.users == 1


# --------------------------------------------------------------------------- never a door
def test_the_own_network_and_the_box_itself_are_no_doors():
    assert judge([Spot(ROUTER, "Lab-WiFi", 6, False), Spot(LAMP_HOTSPOT, "Lab-WiFi", 6, False),
                  Spot(PI, "Setup", 6, True), Spot("02:00:5E:00:53:01", "Guests", 6, True)]
                 )[0] == []


def test_what_never_announced_itself_is_no_access_point():
    assert judge([Spot(LAMP, "", 0, None, None, False)]) == ([], 0)


def test_strangers_are_a_number_also_with_the_name_of_our_lamp():
    assert judge([Spot(NEIGHBOUR, "Kitchen Fallback", 1, True),
                  Spot(STRANGE, "hall-lamp", 1, True)]) == ([], 2)


def test_routers_and_devices_of_another_place_are_not_looked_for():
    for other in (device(LAMP, "x", "router"), device(LAMP, "hall-lamp", here=False)):
        assert judge([Spot(LAMP_HOTSPOT, "x", 1, True)], devices=[other]) == ([], 1)


# --------------------------------------------------------------------------- one box, many units
def test_two_neighbours_out_of_one_box():
    a, b = (device(m, "", vendor="Example") for m in (LOW, HIGH))
    both = dict(devices=[a, b])
    assert the_door([Spot(HIGH, "SmartLife-5360", 1, True)], there=[HIGH], **both).device is a
    assert the_door([Spot(HIGH, "SmartLife", 1, True)], there=[HIGH], **both).device is a
    nobody = the_door([Spot(HIGH, "SmartLife", 1, True)], **both)
    assert nobody.device is None and {d.mac for d in nobody.one_of} == {LOW, HIGH}
    assert not nobody.sure and nobody.level == "warn"


def test_the_devices_own_address_as_a_hotspot():
    b = device(HIGH, "", vendor="Example")
    assert judge([Spot(HIGH, "", 1, True)], [Heard(HIGH, ROUTER, 30)], [b]) == ([], 1)
    assert not the_door([Spot(HIGH, "SmartLife", 1, True)], devices=[b], there=[]).sure
    assert the_door([Spot(HIGH, "SmartLife-5361", 1, True)], devices=[b], there=[]).sure


def test_units_with_blocks_of_addresses_keep_their_own_hotspots():
    blocks = [device(f"00:00:5E:00:53:{i:02X}", f"room-{i}") for i in (0x60, 0x64, 0x68)]
    for d in blocks:
        ap = d.mac[:-1] + str(int(d.mac[-1]) + 1)
        assert the_door([Spot(ap, "x", 1, True)], devices=blocks).device is d
    row = [device(f"00:00:5E:00:53:{i:02X}") for i in (0x60, 0x61, 0x62)]
    for d in row:
        assert the_door([Spot("02" + d.mac[2:], "x", 1, True)], devices=row).device is d


# --------------------------------------------------------------------------- the name
def test_a_name_that_many_have_names_nobody():
    assert not name_fits("lamp hotspot", device(LAMP, "lamp"))
    assert not name_fits("WLED-AP", device(LAMP, "wled"))
    assert name_fits("Hall-Lamp Fallback Hotspot", HALL)
    assert name_fits("thing-005334", device(LAMP)) and name_fits("Smart-5334", device(LAMP))
    assert name_fits("مصباح Fallback", device(LAMP, "مصباح"))


@pytest.mark.parametrize("name", ['"><img src=x>', "\u202etohsdet", "\U0001f4a9" * 8, "", " ",
                                  "(", "[a-", "\\", "0" * 32, None, 5])
def test_hostile_names_raise_nothing(name):
    judge([Spot(LAMP_HOTSPOT, name, 1, True)])
    name_fits(name, HALL)
    name_fits("x", device(LAMP, name))


# --------------------------------------------------------------------------- on another Wi-Fi
NEAR = [Spot(NEIGHBOUR, "Next door", 6, False, -70)]


def away(spots, heard, devices=(CAM, PC, HALL), home=None, **more):
    doors, ask = elsewhere(spots, heard, list(devices), home or own(), **more)
    return [d.device for d in doors], ask


def test_a_camera_that_exchanges_data_with_the_neighbour():
    assert away(NEAR, [Heard(CAMERA, NEIGHBOUR, 30)]) == ([CAM], {})
    assert away(NEAR, [Heard(CAMERA, NEIGHBOUR, 2)]) == ([], {})       # a login that failed


def test_where_a_person_goes_is_only_listed_when_its_owner_named_the_device():
    named = device(LAPTOP, "sam-laptop", "computer", "Example", named=True)
    assert away(NEAR, [Heard(LAPTOP, NEIGHBOUR, 30)]) == ([], {})
    assert away(NEAR, [Heard(LAPTOP, NEIGHBOUR, 30)], [named]) == ([named], {})


def test_an_access_point_that_several_of_ours_use_is_a_question_and_no_accusation():
    many = [device(f"00:00:5E:00:53:{i:02X}") for i in range(0x60, 0x74, 4)]
    heard = [Heard(d.mac, NEIGHBOUR, 30) for d in many]
    assert away(NEAR, heard, many) == ([], {NEIGHBOUR: 5})
    assert away(NEAR, [Heard(CAMERA, NEIGHBOUR, 30)], answered=[CAMERA]) == ([], {NEIGHBOUR: 1})
    # Its owner has said no: then they are elsewhere, but not one that answers here.
    no = own(not_mine=frozenset({NEIGHBOUR}))
    assert away(NEAR, heard, many, no) == (many, {})
    assert away(NEAR, heard, many, no, answered=[many[0].mac]) == (many[1:], {})


@pytest.mark.parametrize("spots, home", [
    ([], None),                                                # it was not heard itself
    ([Spot(NEIGHBOUR, "Lab-WiFi", 6, False)], None),           # it has our name
    (NEAR, own({}))])                                          # we do not know our own
def test_nothing_is_elsewhere_when_that_is_not_certain(spots, home):
    assert away(spots, [Heard(CAMERA, NEIGHBOUR, 30)], home=home)[0] == []


def test_a_camera_on_the_lamps_hotspot_is_one_story_not_two():
    assert away([Spot(LAMP_HOTSPOT, "hall-lamp", 6, True)],
                [Heard(CAMERA, LAMP_HOTSPOT, 30)])[0] == []


# --------------------------------------------------------------------------- the records of a scan
def row(by="airodump-ng", beacons=None, **asset):
    extra = {"observed_by": by, **({} if beacons is None else {"beacons": beacons})}
    return spot_of_asset({"kind": "wifi_ap", "ip": LAMP_HOTSPOT, "mac": LAMP_HOTSPOT,
                          "extra": extra, **asset})


def test_open_is_only_believed_with_beacons():
    full = dict(ssid="x", channel="1", encryption="OPEN", signal="-80")
    assert row(beacons=9, **full) == Spot(LAMP_HOTSPOT, "x", 1, True, -80, True)
    assert row(**full).open is None and row(beacons=0, **full).open is None
    nameless = row(channel="7", encryption="OPEN")
    assert nameless.open is None and not nameless.beacon
    assert row(ssid="x", encryption="WPA2").open is False and row(ssid="x").open is None


def test_kismets_channel_is_not_the_access_points():
    spot = row(by="kismet", ssid="x", channel="9", encryption="WPA2-PSK")
    assert spot.channel == 0 and spot.open is False and spot.beacon
    assert not row(by="kismet").beacon                         # a client in an old result


@pytest.mark.parametrize("asset", [
    {}, {"extra": 5}, {"signal": "x", "channel": None}, {"signal": "-999", "channel": "²"},
    {"mac": None, "ip": 7}, {"extra": {"beacons": "x"}}, {"ssid": 5, "encryption": ["x"]}])
def test_odd_records_raise_nothing(asset):
    spot = spot_of_asset(asset)
    assert not spot.beacon and spot.rssi is None and spot.channel == 0
