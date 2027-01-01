# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The own network on both bands: which access points it has, on which channels, how that stays
true when the router moves, and that nothing of 5 GHz passes for something the board can hear."""
from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from core import bands
from core.config import Config
from core.radio import air_box, doors_rules, history, known
from core.radio.far_ear import Ear
from core.radio.find_list import FindList
from core.radio.known import Device, Home, Known, Link, Point, parse_link
from core.radio.link import Reading
from core.radio.part_guard import GuardPart
from core.radio.part_jam import JamPart
from core.radio.part_proof import ProofPart
from core.radio.part_reach import ReachPart
from core.radio.part_rollcall import RollcallPart
from tests.radio import simboard as sim
from tests.radio.helpers import START, Lab, home

HIGH = "00:00:5E:00:53:05"                 # the router's radio on 5 GHz, beside its other one
ROUTER = ("192.0.2.1", sim.ROUTER)
LINK = ("Connected to 00:00:5e:00:53:05 (on wlan9)\n\tSSID: Lab-WiFi\n\tfreq: {}\n"
        "\tsignal: -58 dBm\n")


def both(channel: int = 36, low: int = 6) -> Home:
    """The box is connected on 5 GHz; the router is on 2.4 as well."""
    return replace(
        home(low), link=Link("wlan9", HIGH, sim.OWN_NAME, channel, bands.mhz(channel), -58, True),
        points={HIGH: Point(HIGH, sim.OWN_NAME, channel, "linked"),
                sim.ROUTER: Point(sim.ROUTER, sim.OWN_NAME, low, "router")})


# --------------------------------------------------------------------------- #
# what a channel means
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("freq, channel, band, low", [
    ("2437.0", 6, "2.4", 6), ("2484", 14, "2.4", 14), ("5180.0", 36, "5", None),
    ("5825", 165, "5", None), ("5955.0", None, "6", None), ("2440", None, "2.4", None)])
def test_the_connection_has_its_real_channel(freq, channel, band, low):
    link = parse_link("wlan9", LINK.format(freq))
    assert (link.channel, link.band, link.low, link.high) == (channel, band, low,
                                                              band in ("5", "6"))


def test_a_channel_that_is_not_known_is_on_no_band():
    for thing in (Point(HIGH), Link("wlan9", HIGH)):
        assert thing.band is None and thing.low is None and not thing.high


def test_the_own_network_is_asked_by_band():
    far = Point(sim.ROUTER_2, sim.OWN_NAME, 44, "through")
    h = both()
    h = replace(h, points={sim.ROUTER_2: far, **h.points, sim.TWIN: Point(sim.TWIN, "x")})
    assert h.main(band="5").bssid == HIGH and h.main(band="2.4").bssid == sim.ROUTER
    assert h.main(6).bssid == sim.ROUTER and h.main(36).bssid == HIGH
    assert h.channels("5") == (36, 44) and h.channels("2.4") == (6,)
    assert [p.bssid for p in h.points_on("5")] == [HIGH, sim.ROUTER_2]
    assert h.main(None).bssid == sim.TWIN                  # its channel is not known
    assert Home().channels("5") == () and Home().main(band="5") is None
    only = replace(h, points={sim.ROUTER_2: far})
    assert only.main(band="5") is None, "no more than probable: it is no measure"


# --------------------------------------------------------------------------- #
# what is remembered, and what a search teaches
# --------------------------------------------------------------------------- #
def config_(tmp_path) -> Config:
    return Config(root=tmp_path)


def home_(config, now, *links, book=None):
    return known.home(config, book or Known(ready=True), now=now, links_=list(links),
                      router=ROUTER, own=[])


def found(bssid, channel, name="Lab-WiFi", mhz=None):
    return SimpleNamespace(bssid=bssid, ssid=name, channel=channel, dbm=-60,
                           mhz=mhz or bands.mhz(channel))


def test_an_access_point_on_5_ghz_keeps_its_channel_when_the_box_leaves(tmp_path):
    config = config_(tmp_path)
    known.remember(config, home_(config, START, parse_link("wlan9", LINK.format(5180))), START)
    kept = json.loads(known.points_path(config).read_text())["points"][HIGH]
    assert (kept["channel"], kept["mhz"], kept["how"], kept["heard"]) == (36, 5180, "joined",
                                                                          START)
    point = home_(config, START + 60).points[HIGH]
    assert (point.channel, point.band, point.how) == (36, "5", "joined")


def test_on_6_ghz_there_is_a_frequency_but_no_channel(tmp_path):
    config = config_(tmp_path)
    known.remember(config, home_(config, START, parse_link("wlan9", LINK.format(5955))), START)
    point = home_(config, START + 60).points[HIGH]
    assert (point.channel, point.mhz, point.band, point.high) == (None, 5955, "6", True)


def test_files_of_before_are_still_read(tmp_path):
    """There "no channel" stood for 5 GHz. Now it is what it says: not known."""
    config = config_(tmp_path)
    known.files.write_json(known.points_path(config), {"uplink": sim.PI, "points": {
        HIGH: {"ssid": "Lab-WiFi", "channel": None, "how": "joined", "at": START,
               "lan": sim.ROUTER},
        sim.ROUTER: {"ssid": "Lab-WiFi", "channel": 6, "how": "router", "at": START,
                     "lan": sim.ROUTER}}}, durable=True)
    points = home_(config, START + 60).points
    assert points[HIGH].band is None and points[sim.ROUTER].low == 6
    assert known.uplink_mac(config) == sim.PI
    # The connection says it at once.
    link = parse_link("wlan9", LINK.format(5180))
    assert home_(config, START + 60, link).points[HIGH].channel == 36


@pytest.mark.parametrize("wrong", [{"channel": 38}, {"channel": "36"}, {"channel": True},
                                   {"mhz": "far"}, {"mhz": float("inf")}, {"heard": "yes"}])
def test_a_damaged_file_says_nothing_wrong(tmp_path, wrong):
    config = config_(tmp_path)
    known.files.write_json(known.points_path(config), {"points": {HIGH: {
        "ssid": "Lab-WiFi", "channel": None, "how": "joined", "at": START, "lan": sim.ROUTER,
        **wrong}}}, durable=True)
    assert home_(config, START + 60).points[HIGH].band is None


def test_a_search_shows_the_routers_other_radio(tmp_path):
    """The box is connected on 2.4 GHz and has never been on 5."""
    config = config_(tmp_path)
    book = Known((Device("r", sim.ROUTER, "192.0.2.1", "router", "router", here=True),), ready=True)
    rows = [found(HIGH, 36), found(sim.ROUTER, 11), found(sim.TWIN, 44, name="Lab-WiFi"),
            found("", 40), found(sim.NEIGHBOUR, 36, name="Next door")]
    assert HIGH[:-2] == sim.ROUTER[:-2]
    learned = known.learn(config, rows, START, book, ROUTER)
    assert {(p.bssid, p.channel) for p in learned} == {(HIGH, 36), (sim.ROUTER, 11)}
    h = home_(config, START + 60, book=book)
    assert h.channels("5") == (36,) and h.channels("2.4") == (11,)
    assert h.points[HIGH].how == "router" and h.main(band="5").bssid == HIGH
    assert sim.TWIN not in h.points, "the own name alone makes nobody ours"


def test_nothing_is_learned_without_a_known_router_or_against_the_owners_word(tmp_path):
    config = config_(tmp_path)
    assert known.learn(config, [found(HIGH, 36)], START, Known(ready=True), ("192.0.2.1", "")) == []
    known.settings.is_mine(config, HIGH, False)
    assert known.learn(config, [found(HIGH, 36)], START, Known(ready=True), ROUTER) == []
    assert not known.points_path(config).exists()


def test_the_later_word_about_the_channel_counts(tmp_path):
    """A router moves by itself. The run of last night says 36; the search of now says 149."""
    config = config_(tmp_path)

    def book(at, channel):
        return Known(radios=((HIGH, "Lab-WiFi", channel, "router"),), ready=True,
                     channels={HIGH: (at, channel)})
    known.learn(config, [found(HIGH, 149)], START, book(START - 3600, 36), ROUTER)
    assert home_(config, START + 60, book=book(START - 3600, 36)).points[HIGH].channel == 149
    assert home_(config, START + 60, book=book(START + 30, 40)).points[HIGH].channel == 40
    link = parse_link("wlan9", LINK.format(5220))
    assert home_(config, START + 60, link, book=book(START + 30, 40)).points[HIGH].channel == 44


def test_the_card_is_spared(tmp_path, monkeypatch):
    config, writes, real = config_(tmp_path), [], known.files.write_json
    monkeypatch.setattr(known.files, "write_json",
                        lambda *a, **k: (writes.append(1), real(*a, **k)))
    for minute in range(120):
        known.learn(config, [found(HIGH, 36)], START + 60 * minute, Known(ready=True), ROUTER)
    assert len(writes) == 1
    known.learn(config, [found(HIGH, 40)], START + 9000, Known(ready=True), ROUTER)
    assert len(writes) == 2


def test_since_when_an_access_point_is_known_here_is_written_once(tmp_path):
    """The box puts nothing together as long as one of them may only just have come (``one_box.py``)."""
    config, day = config_(tmp_path), 86400.0
    link = parse_link("wlan9", LINK.format(5180))
    first = home_(config, START, link)
    assert first.points[HIGH].since == START, "nobody has noted it yet, so it has just come"
    known.remember(config, first, START)
    for later in (1, 2, 30):                               # it is written once a day, and when it goes elsewhere
        now = START + later * day
        known.remember(config, home_(config, now, link), now)
        known.learn(config, [found(HIGH, 36 + 4 * (later % 3))], now + 60, Known(ready=True), ROUTER)
        assert home_(config, now + 90).points[HIGH].since == START
    known.learn(config, [found(HIGH, 36), found(sim.ROUTER, 6)], START + 31 * day, Known((Device(
        "r", sim.ROUTER, "192.0.2.1", "router", "router", here=True),), ready=True), ROUTER)
    assert home_(config, START + 32 * day).points[sim.ROUTER].since == START + 31 * day


def test_one_that_was_noted_before_anybody_asked_has_been_here_for_long(tmp_path):
    config = config_(tmp_path)
    known.files.write_json(known.points_path(config), {"points": {HIGH: {
        "ssid": "Lab-WiFi", "channel": 36, "how": "joined", "at": START, "lan": sim.ROUTER}}}, durable=True)
    assert home_(config, START + 60).points[HIGH].since == 0.0
    known.remember(config, home_(config, START + 90000), START + 90000)
    assert home_(config, START + 90060).points[HIGH].since == 0.0
    known.settings.is_mine(config, sim.TWIN, True)
    assert home_(config, START + 60).points[sim.TWIN].since == 0.0, "its owner has said so himself"


def test_the_number_of_its_box_stays_when_it_is_not_said_the_next_time(tmp_path):
    config, book = config_(tmp_path), Known((Device("r", sim.ROUTER, "192.0.2.1", "router", "router", here=True),), ready=True)
    row = found(HIGH, 36)
    row.uuid = "8ddbbd1b-9ef3-5d6e-9a10-02000000500a"
    assert known.learn(config, [found(HIGH, 36)], START, book, ROUTER)[0].wps == ""
    assert known.learn(config, [row], START + 60, book, ROUTER)[0].wps == row.uuid
    known.learn(config, [found(HIGH, 40)], START + 120, book, ROUTER)
    assert home_(config, START + 180, book=book).points[HIGH].wps == row.uuid


def _saved(config, at: str, channel, by: str = "airodump-ng") -> None:
    config.results_dir.mkdir(parents=True, exist_ok=True)
    run = {"run_id": f"{at}_test", "started_at": f"2027-01-15T0{at}:00:00Z",
           "finished_at": f"2027-01-15T0{at}:09:00Z", "target": "192.0.2.0/24", "findings": [],
           "stats": {"network": {"gateway": "192.0.2.1", "lans": ["192.0.2.0/24"]}},
           "assets": [{"ip": "192.0.2.1", "mac": sim.ROUTER, "alive": True,
                       "device_type": "router", "open_ports": [53]},
                      {"ip": HIGH, "mac": HIGH, "kind": "wifi_ap", "ssid": "Lab-WiFi",
                       "channel": channel, "extra": {"observed_by": by}}]}
    (config.results_dir / f"{run['run_id']}.json").write_text(json.dumps(run))


def test_a_scan_that_heard_5_ghz_tells_the_channel_there(tmp_path):
    config = config_(tmp_path)
    _saved(config, "7", "36")
    _saved(config, "8", "149", by="kismet")                # where it happened to catch a frame
    book = known._Book().read(config, ROUTER)
    assert [(b, c) for b, _n, c, _h in book.radios] == [(HIGH, 36)]
    assert book.channels[HIGH][1] == 36
    _saved(config, "9", "44", by="search")
    assert known._Book().read(config, ROUTER).channels[HIGH][1] == 44


# --------------------------------------------------------------------------- #
# nothing of 5 GHz passes for something that the board hears
# --------------------------------------------------------------------------- #
def lab_(tmp_path, *parts, channel=36, low=6) -> Lab:
    lab = Lab(tmp_path, *parts, addition=True)
    lab.home = lab.engine.home = both(channel, low)
    return lab


def test_the_guard_does_not_call_5_ghz_a_wrong_channel(tmp_path):
    lab = lab_(tmp_path, GuardPart).run(200)
    said = json.dumps(lab.view("guard"))
    assert "36" not in said and "channel_moved" not in said


@pytest.mark.parametrize("part, key", [(ProofPart, "proof"), (JamPart, "jam"),
                                       (RollcallPart, "rollcall")])
def test_the_board_is_measured_by_the_radio_that_it_can_hear(tmp_path, part, key):
    """Exactly as before, when the channel of the connection was not known on 5 GHz."""
    seen = []
    for number, link in enumerate(({"channel": 36}, {"channel": None})):
        lab = lab_(tmp_path / str(number), part)
        points = dict(lab.home.points)
        points[HIGH] = replace(points[HIGH], channel=link["channel"])
        lab.home = lab.engine.home = replace(lab.home, points=points,
                                             link=replace(lab.home.link, **link))
        lab.run(200)
        seen.append(lab.view(key))
    assert json.dumps(seen[0], default=str) == json.dumps(seen[1], default=str)
    assert "Wrong channel" not in json.dumps(seen[0], default=str)


@pytest.mark.parametrize("reading, ours, high", [
    (Reading(True, HIGH, signal=-50), False, True),                          # known as one of ours
    (Reading(True, HIGH, signal=-50, mhz=5180), False, True),
    (Reading(True, sim.ROUTER, signal=-50, mhz=2437), True, False),
    (Reading(True, "02:00:00:00:77:01", signal=-50, mhz=5180), False, False)])  # somebody else's
def test_a_strength_at_5_ghz_is_not_taken_for_one_at_2_4(tmp_path, reading, ours, high):
    lab = lab_(tmp_path, ReachPart)
    lab.adapter = ""
    lab.run(2)
    assert lab.ask("reach", "begin").ok
    part = lab.engine.parts["reach"]
    lab.engine.home = replace(lab.home, link=None)         # it has just moved to this radio
    band = part._band_of(reading)
    assert (band == "2.4", band in ("5", "6")) == (ours, high)


def test_what_is_looked_for_is_looked_for_on_both_bands():
    box = SimpleNamespace(home=both, ears=lambda: {"5": Ear("5")})
    assert FindList(box).own_channels() == [6, 36]


def test_the_air_page_marks_the_channel_of_its_own_band():
    assert air_box.own_channel(both()) == 6 and air_box.channels(both()) == (6,)
    assert air_box.linked(both()) is None


def test_a_spot_is_only_compared_with_channels_of_its_own_band():
    lamp = SimpleNamespace(vendor="Espressif", kind="smart_device")
    spot = doors_rules.Spot(sim.LAMP, "lamp", 11)
    assert doors_rules.cannot_be_both(lamp, spot, {6})
    for own in ({6, 36}, {36}, {6, None}, set()):          # it may be connected on the other one
        assert not doors_rules.cannot_be_both(lamp, spot, own)


def test_each_band_has_its_own_diary(tmp_path):
    """Two ears listen at the same time; one row for each and each slot."""
    config = config_(tmp_path)
    low, high = history.DiaryWriter(config), history.DiaryWriter(config, "5")
    high.own_channels = frozenset({36})
    for second in range(0, 1300, 5):
        for ear, channel in ((low, 6), (low, 36), (high, 36), (high, 6)):    # no ear changes bands
            ear.frame({"t": "heartbeat", "channel": channel, "frames_seen": second * 100},
                      START + second)
    for band, channel in (("2.4", 6), ("5", 36)):
        rows = history.diary(config, band=band)
        assert len(rows) == 2 and {r["ch"] for r in rows} == {channel}
        assert all(r["own_s"] > 500 for r in rows) == (band == "5"), "only there it is ours"
    history.forget_before(config, START + 9999)
    assert history.diary(config, band="5") == []
