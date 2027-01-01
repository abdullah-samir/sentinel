# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Why one router stood there three times, and that it does not any more. Two homes with invented addresses.

The usual one: the router's radio on 2.4 GHz has its address on the cable, the one on 5 GHz the number beside it.
The other one: both have numbers of another maker, one after the other, so nothing leads to the address on the
cable, under which the scans know the router and its owner has named it. In both of them a second access point calls the
same name on the same channel: a repeater, most likely."""
from dataclasses import replace

import pytest

from core import device_names
from core.radio import one_box, places
from core.radio.known import Home, Point
from core.radio.part_motion import MotionPart
from tests.radio import simboard as sim, simwaves  # noqa: F401
from tests.radio.helpers import Lab
from tests.radio.simfive import Radio as Five
from tests.radio.test_motion_five import calm

CABLE = sim.ROUTER                         # what a scan finds: the router's address in the network
LOW, HIGH = "02:00:00:77:10:20", "02:00:00:77:10:21"               # its radios: another maker's numbers
SECOND = "02:00:00:9A:44:08"               # a repeater, or a second router


BESIDE = "00:00:5E:00:53:00"               # the usual case: the 5 GHz radio is one number beside the router's


@pytest.fixture
def usual(tmp_path) -> Lab:
    """The router's 2.4 GHz radio HAS its cable address, and the box is connected to the other access point."""
    lab = Lab(tmp_path, MotionPart, addition=True)
    lab.air.radios[SECOND] = replace(lab.air.radios[CABLE], mac=SECOND, rssi=-63)
    lab.air.radios[sim.PI].bssid = SECOND
    lab.home = replace(lab.home, points={
        **lab.home.points, SECOND: Point(SECOND, sim.OWN_NAME, lab.home.points[CABLE].channel, "linked"),
        BESIDE: Point(BESIDE, sim.OWN_NAME + "-5G", 36, "router")}, link=replace(lab.home.link, bssid=SECOND))
    lab.reading = replace(lab.reading, bssid=SECOND)
    lab.five.there, lab.five.radios = True, {BESIDE: Five(10, -52, True)}
    lab.signals.says = calm
    device_names.save(lab.engine.config, CABLE, "Hall router")
    places.set_place(lab.engine.config, CABLE, "Hall", 1.0)
    lab.run(8)
    assert lab.ask("motion", "on").ok
    return lab.run(30)


def access_points(v):
    return [(p["name"], p["kind"], p["band"], p["room"]) for p in v["map"]["points"]
            if p["kind"] != "light" and p["name"] not in ("lamp", "camera", "laptop", "Sam's phone")]


def below(v, name):
    """The lines that stand below this device: what each one calls, and its band."""
    return next(([(x["name"], x["band"]) for x in p.get("one", {}).get("lines", ())]
                 for p in v["map"]["points"] if p["name"] == name))


def asks(v) -> bool:
    """Is it asked whether some are one device, or two?"""
    return (v["question"] or {"id": ""})["id"].startswith(("one:", "two:"))


def test_without_anybodys_doing_the_router_is_one_device_with_the_name_and_the_room_of_its_owner(usual):
    """The box puts its two radios together by itself. The row "Access point" stays: that is another box."""
    v = usual.view("motion")
    assert access_points(v) == [("Access point", "router", "2.4", ""), ("Hall router", "router", "2.4", "Hall")]
    assert below(v, "Hall router") == [(sim.OWN_NAME, "2.4"), (sim.OWN_NAME + "-5G", "5")]
    assert next(p["one"]["by"] for p in v["map"]["points"] if "one" in p) == "box"
    assert v["watch"]["say"] == "Watching all 8 devices" and v["alike"] == [] and not asks(v)


def test_a_router_whose_radio_the_box_is_not_connected_to_is_never_asked(usual):
    """A ping to the router comes back through the access point of the box: it would measure that one, and the page
    would say that it is the router."""
    part = usual.engine.parts["motion"]
    lines = {x.ident: x for x in part.run.lines.all.values()}
    assert lines[CABLE.lower()].ip == lines[BESIDE.lower()].ip == "" and lines[SECOND.lower()].ip == "192.0.2.1"
    assert [k for k, ip, _ in part.asker.wishes if ip == "192.0.2.1"] == ["router"]
    row = next(p for p in usual.view("motion")["map"]["points"] if p["name"] == "Hall router")
    assert row["more"]["cannot"].startswith("The box is connected to another access point")
    assert not usual.ask("motion", "more", key=row["key"], on=True).ok


def test_all_three_can_be_one_device_when_their_owner_says_so_and_knows_what_speaks_against_it(usual):
    keys = [p["key"] for p in usual.view("motion")["map"]["points"] if p["kind"] == "router"]
    said = usual.ask("motion", "one", keys=keys)
    assert not said.ok and said.data == {"ask": "two", "rooms": [], "say": said.words}
    assert said.words == f"Both call the name {sim.OWN_NAME} on channel 6. One box does that only once."
    said = usual.ask("motion", "one", keys=keys, sure=True)
    assert said.ok and said.words == "Hall router is one device now, with 3 lines."
    v = usual.run(2).view("motion")
    assert access_points(v) == [("Hall router", "router", "2.4", "Hall")] and len(below(v, "Hall router")) == 3
    assert not asks(v), "he knows it"
    assert usual.ask("motion", "one_apart", key=said.data["key"]).ok
    assert {n for n, *_ in access_points(usual.run(2).view("motion"))} == {
        "Access point", "Hall router", sim.OWN_NAME + "-5G"}, "each has what it had"


def test_of_these_three_the_box_may_put_two_together_by_itself(usual):
    """The router's two radios, and it does not even ask about the third: one box calls a name once on a channel."""
    band = {k: "2.4" if p.channel < 15 else "5" for k, p in usual.home.points.items()}
    entries = [one_box.Entry(k.lower(), band[k], p.channel, p.ssid) for k, p in usual.home.points.items()]
    found = one_box.findings(entries)
    assert [(set(f.keys), f.sure) for f in found] == [({CABLE.lower(), BESIDE.lower()}, True)]
    assert "only once" in one_box.doubt(entries)


@pytest.fixture
def lab(tmp_path) -> Lab:
    lab = Lab(tmp_path, MotionPart, addition=True)
    router = lab.air.radios.pop(CABLE)
    lab.air.radios[LOW] = replace(router, mac=LOW)
    lab.air.radios[SECOND] = replace(router, mac=SECOND, rssi=-63)
    for x in lab.air.radios.values():
        if x.bssid == CABLE:
            x.bssid = LOW
    point = lab.home.points[CABLE]
    lab.home = replace(lab.home, points={
        LOW: replace(point, bssid=LOW), SECOND: Point(SECOND, sim.OWN_NAME, point.channel, "heard"),
        HIGH: Point(HIGH, sim.OWN_NAME + "-5G", 36, "router")},
        link=replace(lab.home.link, bssid=LOW) if lab.home.link else None)
    lab.five.there, lab.five.radios = True, {HIGH: Five(10, -52, True)}
    lab.signals.says = calm
    device_names.save(lab.engine.config, CABLE, "Hall router")     # what the owner calls it on Assets
    places.set_place(lab.engine.config, CABLE, "Hall", 1.0)
    lab.run(8)
    assert lab.ask("motion", "on").ok
    return lab.run(30)


def test_radios_with_other_numbers_are_one_router_that_is_only_called_so(lab):
    """Their addresses follow each other, so they are one box. That it is the one that the scans know nobody can tell."""
    v = lab.view("motion")
    assert access_points(v) == [("Router", "router", "2.4", ""), (sim.OWN_NAME, "fixed", "2.4", "")]
    assert below(v, "Router") == [(sim.OWN_NAME, "2.4"), (sim.OWN_NAME + "-5G", "5")]


def test_the_owner_can_say_that_it_is_his_router(lab):
    """Then its address on the cable, which has no line, belongs to it, and with it the name and the room."""
    rows = {p["name"]: p["key"] for p in lab.view("motion")["map"]["points"]}
    said = lab.ask("motion", "one", keys=[rows["Router"]], router=True)
    assert said.ok and said.words == "Hall router is one device now, with 2 lines."
    assert access_points(lab.run(1).view("motion"))[0] == ("Hall router", "router", "2.4", "Hall")


def test_all_that_there_is_of_ones_own_network_can_only_be_the_router(lab):
    rows = {p["name"]: p["key"] for p in lab.view("motion")["map"]["points"]}
    said = lab.ask("motion", "one", keys=[rows["Router"], rows[sim.OWN_NAME]], sure=True)
    assert said.ok and access_points(lab.run(1).view("motion")) == [("Hall router", "router", "2.4", "Hall")]
