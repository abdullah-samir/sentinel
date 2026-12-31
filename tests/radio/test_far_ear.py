# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The standing ear for 5 GHz: where it stands and how it follows the router (with a clock that
the test turns), and whether it only has to be plugged in (with threads, pipes and invented
adapters)."""
from __future__ import annotations

from dataclasses import replace

import pytest

from core import bands
from core.config import Config
from core.radio import adapter, far_ear, files, protocol, settings
from core.radio.engine import Engine
from core.radio.far_lines import Lines
from core.radio.known import Home, Known, Link, Point
from core.radio.parts import Part
from core.state import get_interface_registry, interface_safety_check
from tests.core.iw_world import CHIP, NANO, STICK_24
from tests.radio import simboard as sim
from tests.radio.far_world import FarWorld, holders, quick, until
from tests.radio.five_frames import ROUTER_5, beacon, data, radio

ELSE, TWIN = "02:00:00:00:77:01", "02:00:00:00:88:01"
FIVE = tuple(c for c in bands.on("5") if 36 <= c <= 165 and c not in (68, 96))
WALL = 1_800_000_000.0


class Place:
    """The air on 5 GHz, a stick in it, and a clock that the test turns."""

    def __init__(self, own=(ROUTER_5,), names=("Lab-WiFi",), wish=36, learned=()) -> None:
        self.at, self.here, self.tuned, self.said = 100.0, 36, [], []
        self.air = {}                                  # channel -> [(frame, dBm)]
        self.learned, self.found = tuple(learned), []
        self.deaf = ()                                 # channels that the stick refuses
        self.stay = far_ear.Stay(FIVE, Lines(lambda line, at: self.said.append(line)),
                                 self.tune, self.learn, lambda: self.at)
        self.stay.own, self.stay.names, self.stay.wish = frozenset(own), frozenset(names), wish

    def tune(self, channel: int) -> bool:
        self.tuned.append(channel)
        self.at += .03
        if channel in self.deaf:
            return False
        self.here = channel
        return True

    def learn(self, rows) -> list:
        self.found = rows
        return [r.bssid for r in rows if r.bssid in self.learned]

    def router(self, channel, mac=ROUTER_5, name=b"Lab-WiFi", dbm=-60, **more) -> None:
        """It is on this channel now and nowhere else; None: it is silent."""
        self.air = {c: [f for f in frames if f[2] != mac] for c, frames in self.air.items()}
        if channel:
            self.air.setdefault(channel, []).append(
                (beacon(mac, channel, name, **more), dbm, mac))

    def run(self, seconds: float) -> "Place":
        end = self.at + seconds
        while self.at < end:
            self.at += .1
            for frame, dbm, _ in self.air.get(self.here, ()):
                packet = radio(self.here, dbm, rate=12) + frame
                self.stay.take(packet, self.at + .01, len(packet), WALL + self.at)
            self.stay.turn()
        return self

    @property
    def stands(self):
        return self.stay.channel if self.stay.mode == "stand" else None


# --------------------------------------------------------------------------- where it stands
def test_it_stands_on_the_own_channel_and_stays_there():
    p = Place()
    p.router(36)
    p.run(120)
    assert p.stands == 36 and p.stay.found and p.stay.stretch == 1 and p.tuned == [36]
    assert {type(line) for line in p.said} == {protocol.Count, protocol.Beacons, protocol.Roster}


def test_when_the_channel_is_not_known_it_looks_for_the_router_by_its_address():
    p = Place(own=(), wish=None, learned=(ROUTER_5,))
    p.router(108, dbm=-70)
    p.router(44, ELSE, b"Next door", -40)
    p.run(15)
    assert p.stands == 108 and not p.stay.guess and set(p.tuned) == set(FIVE)
    assert {(r.bssid, r.channel, r.mhz, r.dbm) for r in p.found} == {
        (ROUTER_5, 108, 5540, -70), (ELSE, 44, 5220, -40)}


def test_a_name_alone_makes_no_router_ours_but_it_listens_there_and_asks():
    p = Place(own=(), wish=None)
    p.router(48, TWIN)
    p.run(15)
    assert p.stands == 48 and p.stay.guess == TWIN
    p.stay.own = frozenset({TWIN})                     # its owner says: it is mine
    p.run(1)
    assert p.stands == 48 and not p.stay.guess


def test_when_its_owner_says_that_it_is_not_theirs_it_looks_on_and_gives_the_stick_back():
    p = Place(own=(), wish=None)
    p.router(48, TWIN)
    p.run(15)
    p.stay.refused = frozenset({TWIN})
    with pytest.raises(far_ear.Nowhere):
        p.run(15)


def test_without_an_own_network_on_5_ghz_it_gives_the_stick_back():
    p = Place(own=(), wish=None)
    p.router(48, ELSE, b"Next door")
    with pytest.raises(far_ear.Nowhere):
        p.run(15)


def test_a_stick_that_hears_nothing_at_all_is_started_again():
    with pytest.raises(RuntimeError, match="nothing at all"):
        Place(own=(), wish=None).run(30)


# --------------------------------------------------------------------------- the router moves
def test_when_the_router_says_where_it_goes_the_ear_goes_along_at_once():
    p = Place()
    p.router(36)
    p.run(30)
    p.router(36, moves_to=149)
    p.run(.6)
    assert p.stands == 36, "it still calls here"
    p.router(149)
    p.run(1)
    assert p.stands == 149 and p.tuned == [36, 149]


def test_nobody_can_send_the_ear_away_in_the_name_of_the_router():
    p = Place()
    p.router(36)
    p.air[36].append((beacon(ROUTER_5, 36, moves_to=165), -80, "forged"))
    p.run(60)
    assert p.stands == 36 and p.tuned == [36]


def test_a_router_that_leaves_without_a_word_is_found_again():
    p = Place()
    p.router(100)
    p.stay.wish = 100
    p.run(60)
    p.router(36)                                       # it has heard a radar
    p.run(far_ear.QUIET_S + 1)
    assert p.stay.mode == "search"
    p.run(12)
    assert p.stands == 36 and p.stay.stretch == 2
    p.run(60)
    assert p.stands == 36


def test_on_a_channel_with_radar_the_router_may_be_silent_for_a_minute():
    p = Place()
    p.router(36)
    p.run(30)
    p.router(36, moves_to=52)
    p.run(.6)
    p.router(None)
    p.run(65)
    assert p.stands == 52 and p.tuned == [36, 52], "it waits there and does not look elsewhere"
    p.router(52)
    p.run(60)
    assert p.stands == 52 and p.tuned == [36, 52]


def test_when_it_is_nowhere_the_ear_waits_where_it_was_and_looks_less_and_less_often():
    p = Place()
    p.router(36)
    p.router(44, ELSE, b"Next door")
    p.run(30)
    p.router(None)
    rounds = []
    for _ in range(3600):
        p.run(1)
        if p.stay.mode == "search" and (not rounds or p.at - rounds[-1] > 20):
            rounds.append(p.at)
    pauses = [b - a for a, b in zip(rounds, rounds[1:])]
    assert 6 <= len(rounds) <= 10 and pauses[-1] > 550
    assert all(b > a - 5 for a, b in zip(pauses, pauses[1:]))
    assert p.stands == 36
    p.router(36)
    p.run(5)
    assert p.stay.lines.own_at > p.at - 1


def test_what_others_say_about_its_channel_counts_only_when_it_is_not_heard_here():
    p = Place()
    p.router(36)
    p.run(30)
    p.stay.wish = 149                                  # another own access point, or old news
    p.run(10)
    assert p.stands == 36
    p.router(None)
    p.run(5)
    p.stay.wish = 153
    p.run(1)
    assert p.stands == 153


def test_a_channel_that_the_stick_refuses_is_left_out():
    p = Place(wish=None)
    p.deaf = (36, 40)
    p.router(149)
    p.run(15)
    assert p.stands == 149
    p = Place(wish=36)
    p.deaf = (36,)
    with pytest.raises(RuntimeError, match="channel 36"):
        p.run(5)


# --------------------------------------------------------------------------- only plug it in
class Deaf(Part):
    """A part of today, which knows nothing about bands."""
    key, title = "jam", "Old part"

    def __init__(self, box) -> None:
        super().__init__(box)
        self.got = []

    def frame(self, f, at) -> None:
        self.got.append((self.box.ear, f.get("t")))

    def view(self, now) -> dict:
        return {"state": "ok"}


class Hearing(Deaf):
    key, title, ears = "guard", "New part", ("2.4", "5")


class Bridge:
    """The board is not connected."""

    def port_state(self):
        return False, ""

    def send_guard(self, line):
        return False


class TestEngine(Engine):
    """The real engine with its threads, in an invented place."""
    __test__ = False
    place = Home({ROUTER_5: Point(ROUTER_5, "Lab-WiFi", 36, "router")}, frozenset({"Lab-WiFi"}),
                 ("192.0.2.1", sim.ROUTER), frozenset(), None, True)
    a_scan = None

    def _facts(self):
        return Known(ready=True), self.place

    def _running_scan(self):
        return self.a_scan


@pytest.fixture
def pi(tmp_path, monkeypatch):
    quick(monkeypatch)
    world = FarWorld(tmp_path, monkeypatch)
    world.plug("wlan0", CHIP, linked=True)
    world.on(36, beacon(ROUTER_5, 36), data(sim.PHONE)[:1] + b"\x41" + data(sim.PHONE)[2:])
    return world


@pytest.fixture
def engine(tmp_path, pi, monkeypatch):
    monkeypatch.setattr("core.radio.far_lines.FIRST_S", .3)
    monkeypatch.setattr("core.radio.far_lines.COUNT_S", .2)
    config = Config(root=tmp_path / "box")
    e = TestEngine(config, Bridge(), parts=(Deaf, Hearing))
    e.start()
    yield e
    e.stop()
    assert not holders(config), "it was left with an adapter"


def ear5(engine):
    return engine.ears()["5"]


def test_only_plug_it_in(pi, engine):
    until(lambda: ear5(engine).state == "none")
    assert "plug in a USB stick" in ear5(engine).why and not ear5(engine).on
    pi.plug("wlan2", NANO)
    until(lambda: ear5(engine).on)
    ear = ear5(engine)
    assert (ear.channel, ear.iface, ear.why, pi.mode("wlan2")) == (36, "wlan2", "", "monitor")
    assert holders(engine.config) == {"wlan2": "radio-ear5"}
    until(lambda: sim.PHONE in engine.presence.seen)
    pi.unplug("wlan2")
    until(lambda: "plug in" in ear5(engine).why)
    assert not ear5(engine).on and not ear5(engine).iface
    pi.plug("wlan1", NANO)                             # another socket, another name
    until(lambda: ear5(engine).iface == "wlan1" and ear5(engine).on)


def test_a_part_that_cannot_tell_the_bands_apart_gets_no_line_of_5_ghz(pi, engine):
    pi.plug("wlan2", NANO)
    old, new = engine.parts["jam"], engine.parts["guard"]
    until(lambda: sim.PHONE in engine.presence.seen and len(new.got) > 3)
    assert old.got == [] and set(new.got) == {("5", "far")} and new.box.ear == "2.4"
    assert sim.PHONE in new.box.presence.seen and sim.PHONE not in old.box.presence.seen
    phone = new.box.presence.seen[sim.PHONE]
    assert phone.band == "5" and phone.channel == 36 and phone.connected


def test_it_never_takes_an_adapter_that_the_box_needs_or_that_hears_only_2_4_ghz(pi, engine):
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan2", NANO, linked=True)                # the box itself is connected over it
    until(lambda: engine.far._mark and engine.far._state == "busy")
    assert "connection" in ear5(engine).why and not holders(engine.config)
    assert not any("monitor" in a for a in pi.done)


def test_a_scan_gets_the_stick_at_once_and_the_ear_goes_on_afterwards(pi, engine):
    pi.plug("wlan2", NANO)
    until(lambda: ear5(engine).on)
    engine.a_scan = {"id": "scan"}
    until(lambda: engine.scan)
    assert ear5(engine).on and pi.mode("wlan2") == "monitor", "a scan that needs it not"
    ok, why = interface_safety_check("wlan2", "run-1", config=engine.config, wait=10,
                                     route_fn=lambda: None, ssh_fn=lambda: "")
    registry = get_interface_registry(engine.config)
    assert ok and registry.claim("wlan2", "run-1", label="Wi-Fi scan")[0]
    assert pi.mode("wlan2") == "managed"
    until(lambda: ear5(engine).state == "scan")
    assert "scan" in ear5(engine).why
    registry.release("wlan2", "run-1")
    engine.a_scan = None
    until(lambda: ear5(engine).on)


def test_a_person_who_looks_for_a_device_goes_first(pi, engine):
    pi.plug("wlan2", NANO)
    until(lambda: ear5(engine).on)
    got = []

    def work(iface):
        got.append((iface, holders(engine.config), ear5(engine).state))
        return 7
    result = []
    box = engine.parts["guard"].box
    assert box.adapter("find", work, lambda r, e: result.append((r, e)), channel=36)
    until(lambda: result)
    assert result == [(7, None)]
    iface, held, _state = got[0]
    assert (iface, held) == ("wlan2", {"wlan2": "radio-find"})
    until(lambda: ear5(engine).on)


def test_who_wants_2_4_ghz_gets_the_other_stick_and_the_ear_goes_on(pi, engine):
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan2", NANO)
    until(lambda: ear5(engine).on)
    result = []
    engine.parts["guard"].box.adapter("find", lambda iface: iface,
                                      lambda r, e: result.append((r, e)), channel=6)
    until(lambda: result)
    assert result == [("wlan1", None)] and ear5(engine).stretch == 1


def test_the_switch_in_the_settings_ends_it_and_begins_it_again(pi, engine):
    pi.plug("wlan2", NANO)
    until(lambda: ear5(engine).on)
    settings.save(engine.config, far_ear=False)
    until(lambda: ear5(engine).state == "off" and not holders(engine.config))
    assert "switched off" in ear5(engine).why and pi.mode("wlan2") == "managed"
    settings.save(engine.config, far_ear=True)
    until(lambda: ear5(engine).on)


def test_without_a_connection_the_ear_goes_on(pi, engine):
    pi.plug("wlan2", NANO)
    until(lambda: ear5(engine).on)
    pi.linked.clear()
    until(lambda: engine.far.frames > 40)
    assert ear5(engine).on


def test_when_it_never_heard_anything_there_are_no_gaps_and_no_file(pi, engine):
    until(lambda: ear5(engine).state == "none")
    engine.stop()
    assert ear5(engine).gaps == () and ear5(engine).begun is None
    assert not (files.folder(engine.config) / "ear5.json").exists()
    assert not list(files.folder(engine.config).glob("diary-5*"))


# --------------------------------------------------------------------------- what it writes down
class Quiet:
    """An engine for the deciding half alone."""

    def __init__(self, root, at=WALL, mono=100.0) -> None:
        self.config, self.time, self.steady = Config(root=root), at, mono
        self.settings, self.scan, self.wanted = settings.Settings(), None, frozenset()
        self.home, self.known = Home(), Known()

    def now(self):
        return self.time

    def mono(self):
        return self.steady


def test_the_gaps_are_remembered_with_their_reasons(tmp_path, monkeypatch):
    monkeypatch.setattr(far_ear, "_plugged", lambda: ())
    e = Quiet(tmp_path)
    ear = far_ear.FarEar(e)

    def go(seconds, listens=True, state="none"):
        for _ in range(int(seconds / 5)):
            e.time, e.steady = e.time + 5, e.steady + 5
            ear._state = state
            if listens:
                ear.heard(protocol.Count(5000, 36, 50, 60, 10, uptime_ms=int(e.steady * 1000)),
                          e.steady)
            ear.turn(e.steady)
    go(600, False)
    assert ear.gaps() == [], "nobody misses what was never there"
    go(1200)
    begun = ear.ear().begun
    assert abs(begun - (WALL + 600)) <= 5 and ear.gaps() == [] and ear.ear().since is not None
    go(300, False, "scan")
    go(600)
    assert [(g["why"], round(g["to"] - g["from"], -1)) for g in ear.gaps()] == [("scan", 300)]
    go(120, False, "none")
    assert ear.gaps()[-1]["to"] is None and ear.gaps()[-1]["why"] == "no_stick"
    ear.close()

    later = Quiet(tmp_path, e.time + 3600, 50.0)       # the dashboard starts an hour later
    e, ear = later, far_ear.FarEar(later)
    go(600)
    assert [g["why"] for g in ear.gaps()] == ["scan", "no_stick"]
    assert ear.ear().begun == begun and round(ear.gaps()[-1]["to"] - ear.gaps()[-1]["from"], -2) \
        == 3700
    ear.close()
    e = Quiet(tmp_path, e.time + 7200, 50.0)
    ear = far_ear.FarEar(e)
    go(60)
    assert ear.gaps()[-1]["why"] == "engine" and len(ear.gaps()) == 3


def test_a_damaged_file_is_none(tmp_path):
    e = Quiet(tmp_path)
    path = files.folder(e.config) / "ear5.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    for text in ("", "[]", '{"v": 1, "gaps": 3, "begun": "x"}', '{"v": 1, "gaps": [{"from": 1}]}'):
        path.write_text(text)
        assert far_ear.FarEar(e).ear().begun is None


def test_a_link_on_5_ghz_names_the_first_access_point():
    linked = Link("wlan0", ROUTER_5, "Lab-WiFi", 36, 5180, -50, True)
    home = replace(TestEngine.place, link=linked)
    assert home.channels("5") == (36,) and adapter.has(Config(), "ear5") is False
