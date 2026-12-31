# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Why one router stands there three times: the case with invented addresses, on the program as it is.

The router's cable address is ...:01. Its radio on 2.4 GHz has the address of quite another maker, its
radio on 5 GHz that number plus one, and a second access point calls the same name on the same channel.
A builder turns the last test round: bound, they are one row."""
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


def test_even_a_radio_that_has_the_routers_own_address_does_not_get_its_name(usual):
    """Today. The room arrives (motion_walk.Homes joins neighbouring numbers), the name does not."""
    assert access_points(usual.view("motion")) == [
        ("Access point", "router", "2.4", ""), (sim.OWN_NAME, "fixed", "2.4", "Hall"),
        (sim.OWN_NAME + "-5G", "fixed", "5", "Hall")]


def test_of_these_three_the_box_may_put_two_together_by_itself(usual):
    """The router's two radios, and it does not even ask about the third: one box calls a name once on a channel."""
    band = {k: "2.4" if p.channel < 15 else "5" for k, p in usual.home.points.items()}
    entries = [one_box.Entry(k.lower(), band[k], p.channel, p.ssid) for k, p in usual.home.points.items()]
    found = one_box.findings(entries)
    assert [(set(f.keys), f.sure) for f in found] == [({CABLE.lower(), BESIDE.lower()}, True)]
    assert "two boxes" in one_box.doubt(entries)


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


def test_one_router_is_three_rows_and_the_owners_name_reaches_none_of_them(lab):
    """As it is on 31 December 2026: two rows for the router itself, one for the other access point."""
    v = lab.view("motion")
    assert access_points(v) == [("Access point", "router", "2.4", ""), (sim.OWN_NAME, "fixed", "2.4", ""),
                    (sim.OWN_NAME + "-5G", "fixed", "5", "")]
    assert v["watch"]["say"] == "Watching all 9 lines"
    assert not any(p["name"] == "Hall router" or p["room"] == "Hall" for p in v["map"]["points"])
