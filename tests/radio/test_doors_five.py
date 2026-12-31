# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Side doors on 5 GHz: which scan could have heard a hotspot there, what a module does when
nobody has listened there, and two ears that hear at the same time."""
from types import SimpleNamespace

import pytest

from core import airsearch, bands, ears_words
from core.radio import doors_runs, protocol
from core.radio.doors_rules import Heard, Spot, far_apart, spot_of_asset
from core.radio.known import Device, Known, Point
from plugins.blue import side_doors
from tests.radio import simboard as sim
from tests.radio import test_doors_live as live
from tests.radio import test_doors_scan as scans
from tests.radio.helpers import START, home
from tests.radio.test_doors_live import DAY, HOUR, OWN, ROUTER_ROW, events, lab_with, result
from tests.radio.test_doors_scan import scan  # noqa: F401 - a fixture

ROUTER_5 = "00:00:5E:00:53:0D"             # the second radio of the own router, one further on
FIVE = [36, 40, 44, 48, 149, 153, 157, 161]
BOTH = {"bands": {"2.4": "listened", "5": "listened"},
        "channels": {"2.4": list(range(1, 14)), "5": FIVE}, "seconds": 90}
SEARCHED = {**BOTH, "bands": {"2.4": "listened", "5": "searched"}}
LAMP_5 = live.access_point(sim.LAMP_HOTSPOT, "lamp fallback", 149, "OPEN", -70)


def heard(at, *assets, wifi=None, **more):
    run = result(at, *assets, searched=False, **more)
    if wifi:
        run["stats"]["wifi"] = wifi
    return run


def told(*runs):
    return doors_runs.stories(live.looks(*runs), live.BOOK, home())


# --------------------------------------------------------------------------- the saved scans
def test_a_scan_that_was_not_on_5_ghz_has_missed_nothing_there():
    """Three old scans, or three with the 2.4 GHz stick alone, close no door on channel 149."""
    later = [heard(START - i * HOUR, OWN) for i in range(5)]
    (story,), _ = told(heard(START - DAY, OWN, LAMP_5, wifi=BOTH), *later)
    assert (story.seen, story.looks, story.misses, story.current) == (1, 1, 0, True)
    for wifi in (BOTH, SEARCHED):
        later = [heard(START - i * HOUR, OWN, wifi=wifi) for i in range(3)]
        (story,), _ = told(heard(START - DAY, OWN, LAMP_5, wifi=BOTH), *later)
        assert (story.looks, story.misses, story.current) == (4, 3, False)
    elsewhere = {**BOTH, "channels": {"2.4": list(range(1, 14)), "5": [36, 40, 44, 48]}}
    later = [heard(START - i * HOUR, OWN, wifi=elsewhere) for i in range(3)]
    (story,), _ = told(heard(START - DAY, OWN, LAMP_5, wifi=BOTH), *later)
    assert (story.looks, story.misses) == (1, 0)


def test_a_door_whose_channel_nobody_knows_is_missed_only_by_those_who_were_on_both_bands():
    hidden = live.access_point(sim.LAMP_HOTSPOT, "lamp fallback", "", "OPEN", -70)
    first = heard(START - DAY, OWN, hidden, wifi=BOTH)
    only = [heard(START - i * HOUR, OWN) for i in range(3)]
    assert told(first, *only)[0][0].misses == 0
    both = [heard(START - i * HOUR, OWN, wifi=BOTH) for i in range(3)]
    assert told(first, *both)[0][0].misses == 3
    # ... and one that only 2.4 GHz has ever heard is missed there, as ever.
    assert told(heard(START - DAY, OWN, hidden), *only)[0][0].misses == 3


def test_what_a_scan_says_about_the_bands():
    look = doors_runs.look_of(heard(START, OWN, wifi=SEARCHED))
    assert (look.channels, look.five, look.seconds) == ("all", tuple(FIVE), 90)
    assert look.bands == {"2.4": "listened", "5": "searched"}
    part = {"bands": {"2.4": "searched", "5": "searched"},
            "channels": {"2.4": list(range(1, 12)), "5": [36, "x", None, 999]}}
    look = doors_runs.look_of(heard(START, OWN, wifi=part))
    assert (look.channels, look.five, look.seconds) == (list(range(1, 12)), (36,), 60)
    for odd in ("x", [], {"bands": 5, "channels": "all"}, {"bands": {"5": "loud"}}):
        look = doors_runs.look_of(heard(START, OWN, wifi=odd))
        assert look.listened and look.five == ()


def test_a_search_that_found_nothing_was_a_look_and_no_failure():
    run = heard(START, steps=[{"module": "red.wifi_scan", "status": "skipped",
                               "reason": "no USB Wi-Fi adapter"}],
                wifi={"bands": {"2.4": "none", "5": "searched"}, "channels": {"5": [36]}})
    assert doors_runs.look_of(run).listened is True
    del run["stats"]["wifi"]
    assert doors_runs.look_of(run).listened is False


def test_kismets_channel_counts_on_5_ghz_only():
    def spot(channel, by):
        return spot_of_asset(live.access_point(sim.NEIGHBOUR, "x", channel, by=by))
    assert [spot(c, "kismet").channel for c in (6, 36, 14, 200)] == [0, 36, 0, 0]
    assert [spot(c, "airodump-ng").channel for c in (6, 36, 200)] == [6, 36, 0]
    hidden = live.access_point(sim.NEIGHBOUR, "", 36, "OPEN", by="search")
    hidden["extra"].pop("beacons")
    assert spot_of_asset(hidden).beacon and spot_of_asset(hidden).open is True


def test_strengths_are_compared_only_within_one_band_and_one_ear():
    lamp = SimpleNamespace(mac=sim.LAMP)
    near = Spot(sim.LAMP_HOTSPOT, "lamp", 149, True, -40)
    assert not far_apart(lamp, near, [Heard(sim.LAMP, sim.ROUTER, 9, -80, "2.4")])
    assert far_apart(lamp, near, [Heard(sim.LAMP, sim.ROUTER, 9, -80, "5")])
    assert far_apart(lamp, near, [Heard(sim.LAMP, sim.ROUTER, 9, -80)])       # an old record
    found = Spot(sim.LAMP_HOTSPOT, "lamp", 149, True, -40, searched=True)
    assert not far_apart(lamp, found, [Heard(sim.LAMP, sim.ROUTER, 9, -80, "5")])


# --------------------------------------------------------------------------- the module
class Air:
    """What the search of the Pi's chip would find."""

    def __init__(self, monkeypatch, *found, channels=FIVE, why=""):
        self.asked, self.found, self.channels, self.why = [], found, channels, why
        monkeypatch.setattr(airsearch, "search", self.search)

    def search(self, config, channels=(), stopping=lambda: False, *, first=False):
        assert first, "a scan goes before the radio features"
        self.asked.append(tuple(channels))
        been = tuple(c for c in self.channels if c in channels)
        return airsearch.Search(tuple(f for f in self.found if f.channel in been), "wlan2",
                                tuple(b for b in bands.BANDS if bands.split(been)[b]), "",
                                self.why, been)


def network(bssid, ssid="", channel=36, security="WPA2", dbm=-60, wps=None):
    return airsearch.Found(bssid, ssid, channel, bands.mhz(channel), dbm, security, wps)


def test_a_lamps_hotspot_on_5_ghz_is_found_by_the_search(scan, monkeypatch):  # noqa: F811
    air = Air(monkeypatch, network(sim.LAMP_HOTSPOT, "lamp fallback", 149, "OPEN", -70),
              network(sim.NEIGHBOUR, "Next door", 36, wps=True),
              network(ROUTER_5, sim.OWN_NAME, 36))
    s = scan().router()
    s.run()
    assert air.asked == [bands.on("5")]                        # 2.4 GHz was listened to
    door, = s.doors
    assert (door["channel"], door["sure"], door["where"], door["level"]) == (
        149, True, "left", "bad")
    assert s.found[0].evidence == "device=lamp; channel=149; heard_by=search"
    checked = s.record["checked"]
    assert checked["bands"] == {"2.4": "listened", "5": "searched"} and checked["five"] == FIVE
    assert (checked["channels"], checked["seconds"], checked["networks"]) == ("all", 120, 4)
    wifi = s.store.annotation("wifi")
    assert wifi == {"bands": checked["bands"], "seconds": 120,
                    "channels": {"2.4": list(bands.on("2.4")), "5": FIVE},
                    "each": {"2.4": round(120 / len(bands.on("2.4")), 1), "5": 0.0}}
    rows = {a.mac: a for a in s.store.assets() if a.kind == "wifi_ap"}
    assert rows[sim.NEIGHBOUR].extra == {"observed_by": "search", "network": "neighbour",
                                         "wps": "on"}
    assert rows[ROUTER_5].extra["network"] == "own" and rows[ROUTER_5].channel == "36"
    # The page reads the saved run and judges it in the same way.
    look = doors_runs.look_of(s.saved())
    assert (look.channels, list(look.five), look.bands) == ("all", FIVE, checked["bands"])
    assert "looked for networks on 5 GHz" in str(s.block()["facts"])
    notes = " ".join(s.block()["notes"])
    assert "hotspots on 5 GHz" not in notes and "not who uses them" in notes
    assert ", channel 149 (5 GHz)" in s.block()["rows"][0][1]


def test_what_another_step_has_done_is_not_done_again(scan, monkeypatch):  # noqa: F811
    air = Air(monkeypatch)
    s = scan().lamp()
    s.store.annotate("wifi", {**SEARCHED, "seconds": 90})
    s.run()
    assert air.asked == [] and s.record["checked"]["seconds"] == 90
    assert s.record["checked"]["five"] == FIVE


def test_without_a_stick_the_search_alone_finds_a_door(scan, monkeypatch):  # noqa: F811
    air = Air(monkeypatch, network(sim.ROUTER, sim.OWN_NAME, 6),
              network(sim.LAMP_HOTSPOT, "lamp fallback", 1, "OPEN"), channels=[1, 6, 11, 36])
    s = scan()
    for step in s.steps:
        if step["module"] in scans.BOTH:
            step.update(status="skipped", reason="no USB Wi-Fi adapter was free")
    s.run()
    assert air.asked == [(*bands.on("2.4"), *bands.on("5"))]
    assert len(s.doors) == 1 and s.record["state"] == "ok"
    assert s.record["checked"]["bands"] == {"2.4": "searched", "5": "searched"}
    assert dict(s.block()["facts"])["How"] == ("Looked for networks on 2.4 and 5 GHz, but could "
                                               "not listen")


def test_with_nothing_that_can_search_all_is_as_before(scan, monkeypatch):  # noqa: F811
    Air(monkeypatch, channels=[], why="No free Wi-Fi adapter here can look for networks on 5 GHz.")
    s = scan().lamp().run()
    assert s.store.annotation("wifi") is None and len(s.doors) == 1
    assert s.record["checked"]["bands"] == {"2.4": "listened", "5": "none"}
    assert "hotspots on 5 GHz" in " ".join(s.block()["notes"])


# --------------------------------------------------------------------------- two ears at once
PRINTER_ROW = protocol.Station(sim.LAMP, False, -60, 6, sim.ROUTER, "", None, 25, True)
FIVE_ROW = protocol.Station(sim.LAMP_HOTSPOT, True, -75, 149, "", "lamp fallback", True, 290)
ROUTER_ROW_5 = protocol.Station(ROUTER_5, True, -60, 149, "", sim.OWN_NAME, False, 290)


@pytest.fixture
def ear(monkeypatch):
    """Whose line it is, and which ears there are: what the engine says."""
    from core.radio.engine import Box
    said = SimpleNamespace(now="2.4", there={})
    monkeypatch.setattr(Box, "ear", property(lambda box: said.now), raising=False)
    monkeypatch.setattr(Box, "ears", lambda box: said.there, raising=False)
    return said


def both(lab, ear, seconds, two=(), five=()):
    """Every 30 seconds each ear says whom it hears, one 15 seconds after the other."""
    part = lab.engine.parts["doors"]
    for _ in range(round(seconds / 30)):
        for band, rows in (("2.4", two), ("5", five)):
            for passed, said in ((14, protocol.Roster(tuple(rows))), (1, None)):
                lab.time, lab.steady = lab.time + passed, lab.steady + passed
                lab.engine.said, ear.now = said, band
                if said:
                    part.frame({}, lab.time)
                part.tick(lab.time)
        lab.engine.board.last = lab.steady
    lab.engine._publish(lab.time, lab.steady)


def test_the_adapter_on_5_ghz_hears_a_door_that_the_board_cannot(tmp_path, ear):
    lab = lab_with(tmp_path).run(60)
    both(lab, ear, 300, [ROUTER_ROW], [ROUTER_ROW_5, FIVE_ROW])
    assert events(lab) == [("door_open", "warn")]
    door, = lab.view("doors")["doors"]
    assert (door["channel"], door["now"], door["rssi"]) == (149, True, -75)
    both(lab, ear, 120, [ROUTER_ROW, PRINTER_ROW], [ROUTER_ROW_5])       # back, on 2.4 GHz
    assert events(lab)[-1] == ("door_closed", "good") and lab.view("doors")["doors"] == []


def test_connected_on_one_band_with_a_hotspot_on_the_other_is_beside(tmp_path, ear):
    """A printer: it is in the network, and its hotspot never closes. That is no news either
    way, however often the two ears take turns."""
    lab = lab_with(tmp_path).run(60)
    both(lab, ear, 900, [ROUTER_ROW, PRINTER_ROW], [ROUTER_ROW_5, FIVE_ROW])
    door, = lab.view("doors")["doors"]
    assert (door["where"], door["imitated"]) == ("beside", False)
    assert [kind for kind, _ in events(lab)].count("door_closed") == 0
    assert len(events(lab)) <= 1


def test_the_router_is_away_only_when_no_ear_hears_it(tmp_path, ear):
    lab = lab_with(tmp_path).run(60)
    lab.home = lab.home.__class__(**{**vars(lab.home), "link": None, "points": {
        **lab.home.points, ROUTER_5: Point(ROUTER_5, sim.OWN_NAME, 149)}})
    lab.run(5)
    watch = lab.engine.parts["doors"]._watch
    both(lab, ear, 300, [], [ROUTER_ROW_5])
    assert watch.away_since is None
    both(lab, ear, 120, [], [])
    assert watch.away_since is not None and watch.away(lab.steady)


def test_the_page_says_who_listens_on_5_ghz(tmp_path, ear):
    lab = lab_with(tmp_path).run(60)
    assert lab.view("doors")["live"]["words"].endswith("plug in a USB stick for 5 GHz.")
    ear.there = {"5": SimpleNamespace(on=False, channel=None, why="A scan has it now.")}
    lab.run(5)
    assert lab.view("doors")["live"]["words"].endswith(" A scan has it now.")
    ear.there = {"5": SimpleNamespace(on=True, channel=149, why="")}
    lab.run(5)
    said = lab.view("doors")["live"]
    assert said["five"] == 149
    assert said["words"].endswith("On 5 GHz a USB adapter listens on channel 149 only.")
