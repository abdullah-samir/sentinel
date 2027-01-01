# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The pieces that several radio features share: whose is it, who is heard, beacons, sweeps,
the borrowed adapter, the listeners, and one question at a time for the board."""
import json
import subprocess

import pytest

from core import airodump, ear, esp_link, state
from core.config import Config
from core.radio import (adapter, band, beacons, heat, known, link, places, protocol, record,
                        settings)
from core.radio.presence import Presence
from tests.core.iw_world import CHIP, NANO, STICK_24, World
from tests.radio import simboard as sim
from tests.radio.helpers import START, Lab, home
from tests.radio.test_base_engine import Listener

ROUTER = ("192.0.2.1", sim.ROUTER)


# --------------------------------------------------------------------------- #
# the lines
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("frame", [
    None, [], {}, {"t": None}, {"t": ["guard_status"]}, {"t": "guard_count"},
    {"t": "guard_count", "ms": -5}, {"t": "guard_count", "ms": True},
    {"t": "guard_proof"}, {"t": "guard_track", "m": "FF:FF:FF:FF:FF:FF"},
    {"t": "guard_motion", "score": "high"}, {"t": "guard_motion", "score": 1e400}])
def test_what_makes_no_sense_is_no_line(frame):
    assert protocol.parse(frame) is None


def test_hostile_fields_are_dropped_one_by_one():
    said = protocol.parse({"t": "wifi_roster", "part": 9, "of": 2, "stations": [
        {"mac": sim.LAMP, "rssi": 400, "n": -1, "ssid": "a\x00\x1b[31m\nb", "channel": 99},
        {"mac": "01:00:5e:00:00:01"}, {"mac": 7}, "x", {"mac": sim.LAMP.lower(), "ap": True,
                                                        "open": "yes", "ssid": "ü" * 99}]})
    lamp, point = said.stations
    assert (lamp.mac, lamp.rssi, lamp.frames, lamp.ssid, lamp.channel) == (
        sim.LAMP, None, None, "a [31m b", None)
    assert point.ap and point.open is None and len(point.ssid) == 32 and said.part == 1
    count = protocol.parse({"t": "guard_count", "ms": 5000, "data": 7})
    assert count.beacon is None and count.frames == 7      # not said is not none


def test_ten_lines_a_second_say_what_was_heard_just_now():
    said = protocol.parse({"t": "guard_live", "up": 65_092, "ms": 100, "m": 3, "d": 12, "c": 5,
                           "b": 8123, "k": 1})
    assert (said.ms, said.frames, said.bytes, said.kicks, said.uptime_ms) == (
        100, 20, 8123, 1, 65_092)
    assert protocol.parse({"t": "guard_live", "ms": 100, "d": -4, "b": "x"}).frames == 0
    assert protocol.parse({"t": "guard_live", "m": 3}) is None      # over which time?
    assert "guard_live" in esp_link.PASSING                         # never on the card


def test_the_blocks_that_the_board_gave_back():
    said = protocol.parse({"t": "guard_blocks", "up": 5000, "short": 3, "last": [1, "c003e8a4"], "odd": 2})
    assert (said.short, said.odd, said.uptime_ms) == (3, 2, 5000)
    assert protocol.parse({"t": "guard_blocks", "short": -1, "odd": "x", "up": None}) == protocol.Blocks()


@pytest.mark.parametrize("value, seen", [(53, 53), (-3, -3), (125, 125), (126, None), (-273, None),
                                         (None, None), ("53", None), (True, None), (1e400, None)])
def test_the_temperature_of_the_chip(value, seen):
    assert protocol.parse({"t": "guard_status", "v": 1, "temp": value}).temp == seen
    assert protocol.parse({"t": "guard_count", "ms": 5000, "temp": value}).temp == seen


def test_what_a_temperature_means():
    assert [heat.level(t) for t in (None, "hot", True, -5, 53, 74.9, 75, 89, 90, 125)] == [
        "", "", "", "ok", "ok", "ok", "warm", "warm", "hot", "hot"]


def test_a_kept_frame_is_what_the_judge_reads():
    from core import deauth
    air = sim.Air()
    board = sim.SimBoard(air, addition=True)
    board.until(60)
    board.command("guard on")
    air.scene("attack")
    lines = [f for _, f in board.until(70) if f["t"] == "guard_proof"]
    rows = [r for f in lines for r in protocol.parse(f).rows]
    assert len(rows) == 64
    assert deauth.judge(rows)[sim.ROUTER].verdict == deauth.FORGED


def test_commands():
    assert protocol.command("motion", "on", sim.ROUTER.lower()) == f"guard motion on {sim.ROUTER}"
    assert protocol.is_command(f"guard motion on {sim.ROUTER}")
    assert len(f"guard motion on {sim.ROUTER}") <= 47
    assert protocol.is_command(protocol.command("quick"))
    for wrong in (("motion", "on"), ("motion", "off", sim.ROUTER), ("on", "x"), ("scan", "5"),
                  ("track", "")):
        with pytest.raises(ValueError):
            protocol.command(*wrong)


# --------------------------------------------------------------------------- #
# beacons and sweeps
# --------------------------------------------------------------------------- #
def _beacons(up, *points, more=0):
    return protocol.parse({"t": "guard_beacons", "up": up, "ch": 6, "more": more, "aps": [
        {"b": b, "n": n, "want": want} for b, n, want in points]})


def test_the_boards_own_time_says_how_many_beacons_there_were():
    meter = beacons.Meter()
    assert meter.feed(_beacons(10_000, (sim.ROUTER, 97, 98))) == {}
    said = meter.feed(_beacons(20_000, (sim.ROUTER, 97, 5000)))[sim.ROUTER]
    assert (said.heard, said.sent) == (97, 98) and said.share == pytest.approx(.99, abs=.01)
    assert meter.feed(_beacons(30_000, (sim.ROUTER, 190, 190)))[sim.ROUTER].double
    assert meter.feed(_beacons(40_000))[sim.ROUTER].share == 0        # it is silent now
    assert sim.ROUTER not in meter.feed(_beacons(50_000, more=3))     # there was no room
    assert meter.feed(_beacons(900)) == {}                            # the board began again


def test_a_round_in_several_lines_counts_once_and_a_lost_line_makes_nobody_silent():
    def line(up, part, more, *points):
        return protocol.parse({"t": "guard_beacons", "up": up, "part": part, "of": 2, "more": more,
                               "aps": [{"b": b, "n": n} for b, n in points]})
    meter, a, b, c = beacons.Meter(), sim.ROUTER, sim.NEIGHBOUR, sim.TWIN
    for up in (10_000, 20_000, 30_000):
        assert meter.feed(line(up, 0, 1, (a, 97), (b, 90))) == {}
        said = meter.feed(line(up, 1, 2, (c, 80)))
    assert {k: t.heard for k, t in said.items()} == {a: 97, b: 90, c: 80}
    meter.feed(line(40_000, 1, 2, (c, 80)))                # the first line got lost
    assert meter.feed(line(50_000, 0, 1, (a, 97), (b, 90))) == {}
    said = meter.feed(line(50_000, 1, 2, (c, 80)))
    assert (said[a].heard, said[a].sent) == (97, 195)      # its time is counted, so not silent


def test_a_sweep_is_read_module_by_module_and_unheard_is_not_quiet():
    board = sim.SimBoard(sim.Air())
    board.air.scene("ghost_energy")
    board.command("scan 10")
    frame = board.until(1)[0][1]
    sweep = band.read(frame)
    assert sweep.whole and len(sweep.modules) == 2 and sweep.mean() > .5
    assert len(sweep.row()) == 84 and sweep.apart() < .4
    frame["modules"][0]["ok"] = False
    assert len(band.read(frame).working) == 1 and band.read(frame).apart() is None
    frame["modules"][1]["ok"] = False
    assert band.read(frame) is None and band.read({"t": "heartbeat"}) is None
    narrow = {"t": "scan_result", "passes": 5, "channels_total": 4, "mode": "w",
              "modules": [{"id": 1, "ok": True, "hits": [{"ch": 12, "freq": 2412, "hits": 5}]}]}
    said = band.read(narrow)
    assert said is None or (not said.whole and None in said.row())


# --------------------------------------------------------------------------- #
# who is heard now
# --------------------------------------------------------------------------- #
def _roster(*stations, more=0):
    return protocol.parse({"t": "wifi_roster", "stations": list(stations), "more": more})


def test_only_who_is_really_connected_is_on_the_own_network():
    p, h = Presence(), home()
    p.feed(_roster({"mac": sim.LAMP, "bssid": sim.ROUTER, "rssi": -70, "n": 5, "d": 4, "to": 9},
                   {"mac": sim.UNINVITED, "bssid": sim.ROUTER, "rssi": -60, "n": 9, "d": 0,
                    "to": 6},
                   {"mac": sim.CAMERA, "bssid": sim.ROUTER, "n": 1, "d": 1, "to": 40},
                   {"mac": sim.PI, "bssid": sim.ROUTER, "rssi": -20, "n": 99, "d": 90, "to": 9},
                   {"mac": sim.LAPTOP, "bssid": sim.NEIGHBOUR, "n": 9, "d": 9, "to": 9},
                   {"mac": sim.ROUTER, "ap": True, "ssid": "x", "n": 99, "rssi": -50}), 100.0)
    assert [(s.mac, s.rssi) for s in p.own(h, 100.0)] == [(sim.LAMP, -70), (sim.CAMERA, None)]
    assert [s.mac for s in p.points(100.0)] == [sim.ROUTER]
    assert p.others(h, 100.0) == 2                        # the uninvited one and the laptop
    p.feed(_roster({"mac": sim.GUEST_PHONE, "bssid": "00:00:5E:00:53:02", "n": 5, "d": 5}), 101.0)
    assert len(p.own(h, 101.0)) == 2 and p.beside(h, 101.0) == 1     # the guest network


def test_a_row_alone_is_no_sign_of_life():
    p, h = Presence(), home()
    lamp = {"mac": sim.LAMP, "bssid": sim.ROUTER, "rssi": -70, "n": 5, "d": 4, "to": 9}
    p.feed(_roster(lamp), 0.0)
    for i in range(1, 32):
        p.feed(_roster({**lamp, "n": 0, "d": 0, "to": 0, "ago": 30 * i}), 30.0 * i)
    assert p.own(h, 930.0) == [] and p.seen[sim.LAMP].rosters == 1
    p.feed(_roster({"mac": sim.LAMP, "bssid": sim.ROUTER, "rssi": -70}), 1000.0)
    assert [s.mac for s in p.own(h, 1000.0)] == [sim.LAMP]  # a board that says less


def test_a_crowd_does_not_grow_without_end():
    p = Presence()
    for i in range(2000):
        p.feed(_roster({"mac": f"DA:00:00:00:{i >> 8:02X}:{i & 255:02X}", "n": 1}), float(i))
    assert len(p.seen) == 600


# --------------------------------------------------------------------------- #
# whose is it
# --------------------------------------------------------------------------- #
def _host(ip, mac, name="", ap="", **more):
    wifi = {"wifi": {"role": "client", "ap": ap, "signal": "-61", "seen_by": "airodump-ng"}} \
        if ap else {}
    return {"ip": ip, "mac": mac, "hostname": name, "alive": True, "kind": "host",
            "open_ports": [80], "extra": wifi, **more}


def _save(config, n, hosts, *, day=0, done=True, target="192.0.2.0/24", stats=None, aps=()):
    config.results_dir.mkdir(parents=True, exist_ok=True)
    at = f"2027-01-{10 + day:02d}T0{n}:00:00Z"
    run = {"schema_version": 1, "run_id": f"2027-01-{10 + day:02d}_0{n}-00_x_{n:06d}",
           "workflow": "quick_recon", "target": target, "started_at": at,
           "finished_at": at.replace(":00:00Z", ":20:00Z") if done else "", "findings": [],
           "assets": [*hosts, *({"ip": b, "mac": b, "kind": "wifi_ap", "ssid": s, "channel": "6",
                                 "extra": {"observed_by": "airodump-ng"}} for b, s in aps)],
           "stats": {"status": "complete" if done else "", "recon": {"hosts_alive": len(hosts)},
                     "network": {"gateway": "192.0.2.1", "scanner_ips": ["192.0.2.9"],
                                 "lans": ["192.0.2.0/24"]}, **(stats or {})}}
    (config.results_dir / f"{run['run_id']}.json").write_text(json.dumps(run))
    return run["run_id"]


ROUTER_HOST = _host("192.0.2.1", sim.ROUTER, "router.lan", device_type="Router / gateway")


def test_the_address_book_joins_the_runs(tmp_path):
    config = Config(root=tmp_path)
    first = _save(config, 1, [ROUTER_HOST, _host("192.0.2.30", sim.LAMP, "lamp", sim.ROUTER),
                              _host("192.0.2.40", sim.CAMERA, "camera", sim.ROUTER)])
    second = _save(config, 2, [ROUTER_HOST, _host("192.0.2.31", sim.LAMP)], day=1)
    _save(config, 3, [_host("192.0.2.77", sim.LAPTOP)], day=2, done=False)      # still runs
    (config.results_dir / "2027-01-13_00-00_x_1.json").write_text("{damaged")
    places.set_place(config, sim.LAMP.lower(), "cupboard")
    book = known.known(config, ROUTER)
    lamp = book.exact(sim.LAMP)
    assert (lamp.name, lamp.ip, lamp.place, lamp.in_last_run, lamp.here) == (
        "lamp", "192.0.2.31", "cupboard", True, True)
    assert lamp.air.ap == sim.ROUTER and lamp.air.rssi == -61 and lamp.first_seen < lamp.last_seen
    assert not book.exact(sim.CAMERA).in_last_run
    assert book.newest["id"] == book.census["id"] == second != first and book.ready
    assert book.exact(sim.LAMP_HOTSPOT) is None and book.by_mac(sim.LAMP_HOTSPOT) is lamp


def test_a_scan_of_one_address_is_no_census_whatever_it_was_allowed_to_ask(tmp_path):
    config = Config(root=tmp_path)
    whole = _save(config, 1, [ROUTER_HOST])
    _save(config, 2, [ROUTER_HOST], target="192.0.2.1", stats={"scope": ["192.0.2.0/24"]})
    assert known.known(config, ROUTER).census["id"] == whole             # and not behind the router of this Pi


def test_a_scan_of_one_address_is_no_census(tmp_path):
    config = Config(root=tmp_path)
    whole = _save(config, 1, [ROUTER_HOST])
    one = _save(config, 2, [ROUTER_HOST], target="192.0.2.1")
    _save(config, 3, [ROUTER_HOST], target="192.0.2.0/28")
    _save(config, 4, [ROUTER_HOST], stats={"status": "stopped"})
    book = known.known(config, ROUTER)
    assert book.census["id"] == whole and book.newest["id"] not in (whole, one)


def test_at_another_place_the_devices_of_home_are_not_here(tmp_path):
    config = Config(root=tmp_path)
    _save(config, 1, [ROUTER_HOST, _host("192.0.2.30", sim.LAMP, "lamp")],
          aps=[(sim.ROUTER, sim.OWN_NAME)])
    there = known.known(config, ("192.0.2.1", sim.NEIGHBOUR))
    assert there.exact(sim.LAMP).here is False and there.census == {} and there.radios == ()


def test_the_own_access_points_and_how_we_know(tmp_path):
    config = Config(root=tmp_path)
    second = sim.ROUTER_2
    _save(config, 1, [ROUTER_HOST, _host("192.0.2.30", sim.LAMP, "lamp", second),
                      _host("192.0.2.40", sim.CAMERA, "camera", second),
                      _host("192.0.2.50", sim.LAPTOP, "laptop", sim.NEIGHBOUR)],
          aps=[(sim.ROUTER, sim.OWN_NAME), (second, sim.OWN_NAME), (sim.TWIN, sim.OWN_NAME),
               (sim.NEIGHBOUR, "Next door")])
    here = known.Link("wlan9", sim.ROUTER, sim.OWN_NAME, 6, 2437, -53, True)
    h = known.home(config, now=START, links_=[here], router=ROUTER, own=[sim.PI])
    assert {b: p.how for b, p in h.points.items()} == {sim.ROUTER: "linked", second: "through"}
    assert [h.tie(b) for b in (sim.ROUTER, second, "00:00:5E:00:53:02", sim.TWIN,
                               sim.NEIGHBOUR)] == ["own", "through", "beside", "", ""]
    assert h.main(6).bssid == sim.ROUTER and h.main(11) is None
    known.remember(config, h, START)
    for path in config.results_dir.glob("*.json"):         # the old runs are deleted
        path.unlink()
    later = known.home(config, now=START + 86400, links_=[], router=ROUTER, own=[])
    assert {b: p.how for b, p in later.points.items()} == {sim.ROUTER: "joined",
                                                           second: "through"}
    away = known.home(config, now=START, links_=[], router=("198.51.100.1", sim.TWIN), own=[])
    assert away.points == {} and away.elsewhere == {sim.ROUTER, second}
    settings.is_mine(config, second, False)
    settings.is_mine(config, sim.TWIN, True)
    said = known.home(config, now=START, links_=[here], router=ROUTER, own=[])
    assert set(said.points) == {sim.ROUTER, sim.TWIN} and said.points[sim.TWIN].how == "marked"


def test_the_newest_record_of_a_feature_needs_no_hosts(tmp_path):
    config = Config(root=tmp_path)
    run = _save(config, 1, [], stats={"radio": {"ears": {"state": "ok", "headline": "97"}}})
    _save(config, 2, [], done=False, stats={"radio": {"ears": {"state": "ok"}}})
    found = record.newest(config, "ears")
    assert found[0] == run and found[2]["headline"] == "97"
    assert record.newest(config, "jam") is None


def test_places_follow_their_device(tmp_path):
    config = Config(root=tmp_path)
    places.set_place(config, "192.0.2.30", "  under\nthe roof ")
    assert places.move(config, {"192.0.2.30": sim.LAMP.lower()}) == places.places(config)
    assert places.places(config)[sim.LAMP.lower()]["place"] == "under the roof"
    places.set_place(config, sim.LAMP, "")
    assert places.places(config) == {}
    with pytest.raises(ValueError):
        places.set_place(config, "", "x")


# --------------------------------------------------------------------------- #
# the borrowed adapter
# --------------------------------------------------------------------------- #
@pytest.fixture
def adapters(tmp_path, monkeypatch):
    """Two USB adapters: wlan0 carries the connection, wlan2 is free. The built-in wlan1 cannot
    listen."""
    config = Config(root=tmp_path)
    config.pi, config.modes, config.refused = World(tmp_path, monkeypatch), [], set()
    config.mine = config.pi.plug("wlan0", STICK_24, linked=True)
    config.pi.plug("wlan1", CHIP)
    config.pi.plug("wlan2", STICK_24)

    def root(*args):
        if args[:2] == ("iw", "dev"):
            if args[2] in config.refused or not (config.pi.net / args[2]).exists():
                return 1, "command failed: No such device (-19)"
            config.modes.append((args[2], " ".join(args[5:])))
            if args[4] == "type":
                config.pi.listens(args[2], args[5] == "monitor")
        return 0, ""
    monkeypatch.setattr(adapter, "_root", root)
    return config


def test_the_free_adapter_is_lent_and_put_back_also_after_an_error(adapters):
    reg = state.get_interface_registry(adapters)
    held = adapter.borrow(adapters, "find", "Find it", lambda i: (i, reg.holder_label(i)))
    assert held == ("wlan2", "Find it")
    with pytest.raises(ZeroDivisionError):
        adapter.borrow(adapters, "find", "Find it", lambda i: 1 / 0)
    assert adapters.modes == [("wlan2", "monitor"), ("wlan2", "managed")] * 2
    assert reg.reservations() == {}


def test_the_adapter_of_the_connection_is_never_lent(adapters, monkeypatch):
    # behind a cable the Wi-Fi connection has no default route, and yet it is one
    adapters.pi.linked = ["eth0", "wlan0"]
    assert adapter.choose(adapters)[0] == ["wlan2"]
    # the connection is lost: its adapter is trying to come back
    adapters.pi.linked = []
    assert adapter.choose(adapters)[0] == []                       # nobody knows which it is
    monkeypatch.setattr(known, "uplink_mac", lambda c: adapters.mine.upper())
    assert adapter.choose(adapters)[0] == ["wlan2"]


def test_the_next_one_is_taken_when_one_fails(adapters):
    """The first is broken; the second can do more than is needed, but it works."""
    adapters.pi.plug("wlan3", NANO)
    assert adapter.choose(adapters, [6])[0] == ["wlan2", "wlan3"]
    adapters.refused.add("wlan2")
    assert adapter.borrow(adapters, "find", "Find it", lambda i: i, 6) == "wlan3"
    assert adapters.modes == [("wlan3", "monitor"), ("wlan3", "2437"), ("wlan3", "managed")]
    assert state.get_interface_registry(adapters).reservations() == {}
    adapters.refused.add("wlan3")
    with pytest.raises(adapter.NoAdapter, match="could not be switched to listening .*No such dev"):
        adapter.borrow(adapters, "find", "Find it", lambda i: i, 6)
    adapters.refused.clear()
    state.get_interface_registry(adapters).claim("wlan2", "run-1", label="Wi-Fi scan")
    assert adapter.borrow(adapters, "find", "Find it", lambda i: i, 6) == "wlan3"


def test_an_ear_for_5_ghz_is_the_one_that_can_hear_it(adapters):
    with pytest.raises(adapter.NoAdapter, match="5 GHz is only searched for networks") as said:
        adapter.borrow(adapters, "find", "Find it", lambda i: i, 36)
    assert said.value.band == "5" and adapters.modes == []
    adapters.pi.plug("wlan3", NANO)
    assert adapter.borrow(adapters, "find", "Find it", lambda i: i, 36) == "wlan3"
    assert adapters.modes[1] == ("wlan3", "5180")
    assert adapter.borrow(adapters, "find", "Find it", lambda i: i) == "wlan2", "as ever"
    # Pulled out while it listens: whoever works with it hears of it, and nothing is left behind.
    with pytest.raises(OSError):
        adapter.borrow(adapters, "find", "Find it", lambda i: adapters.pi.unplug(i) or open(
            adapters.pi.net / i / "type"), 36)
    assert state.get_interface_registry(adapters).reservations() == {}
    adapters.pi.unplug("wlan1")
    assert adapter.free(adapters, "find", [36]) == (
        False, "", "No ear for 5 GHz. To listen there, plug in a USB stick for 5 GHz.")


def test_nobody_is_disturbed_who_listens_without_having_said_so(adapters):
    adapters.pi.listens("wlan2")
    assert adapter.choose(adapters) == ([], "The USB Wi-Fi adapter is listening already.")
    state.get_interface_registry(adapters).claim("wlan2", f"{state.LOAN}find", label="Find it")
    assert adapter.choose(adapters) == (["wlan2"], "")             # that one gives it back
    assert adapter.free(adapters, "find") == (True, "", "")
    assert adapter.free(adapters, "reach") == (
        False, "Find it", "The USB Wi-Fi adapter is in use: Find it.")


@pytest.mark.parametrize("channel, width, asked", [
    (6, 20, "2437"), (36, 20, "5180"), (36, 40, "5180 40 5190"), (161, 80, "5805 80 5775"),
    (6, 40, None), (32, 80, None), (38, 20, None), (None, 20, None)])
def test_an_adapter_is_put_on_a_frequency(adapters, channel, width, asked):
    assert adapter.tune("wlan2", channel, width) is (asked is not None)
    assert adapters.modes == ([("wlan2", asked)] if asked else [])
    adapters.refused.add("wlan2")
    assert not adapter.tune("wlan2", channel, width)


def test_a_scan_waits_for_a_lent_adapter_and_asks_for_it(adapters):
    reg = state.get_interface_registry(adapters)
    reg.claim("wlan2", f"{state.LOAN}find", label="Find it")
    slept = []

    def sleep(seconds):
        slept.append(seconds)
        if len(slept) == 4:
            reg.release("wlan2", f"{state.LOAN}find")
    check = dict(run_id="run-1", reg=reg, route_fn=lambda: "wlan0", ssh_fn=lambda: "",
                 sleep=sleep)
    assert state.interface_safety_check("wlan2", lent_is_free=True, **check)[0]
    assert not state.interface_safety_check("wlan2", **check)[0] and slept == []
    assert not reg.claim("wlan2", "hotspot", mode="ap")[0] and adapter.wanted_back(adapters)
    assert state.interface_safety_check("wlan2", wait=20, **check) == (True, "")
    assert len(slept) == 4


def test_an_adapter_that_a_killed_dashboard_left_listening_goes_back(adapters):
    reg = state.get_interface_registry(adapters)
    reg.claim("wlan2", f"{state.LOAN}find")
    reg.claim("wlan1", "run-1")
    reg._res["wlan2"]["boot"] = "an earlier start"
    adapters.pi.listens("wlan2")
    assert adapter.put_back_strays(adapters) == ["wlan2"]
    assert adapters.modes == [("wlan2", "managed")] and set(reg.reservations()) == {"wlan1"}


# --------------------------------------------------------------------------- #
# the listeners
# --------------------------------------------------------------------------- #
CSV = """
BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
00:00:5E:00:53:01, 2027-01-15 09:00:00, 2027-01-15 09:00:05, 6, 130, WPA2, CCMP, PSK, -53, 47, 3, 0.0.0.0, 8, Lab, WiFi,

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
00:00:5E:00:53:34, 2027-01-15 09:00:00, 2027-01-15 09:00:05, -71, 12, 00:00:5E:00:53:01,
"""


class _Program:
    """airodump-ng, as far as the listener can tell."""
    ends_with = None

    def __init__(self, args, **_more):
        self.args, self.signals = args, []
        prefix = args[args.index("-w") + 1]
        with open(f"{prefix}-01.csv", "w", encoding="utf-8") as fh:
            fh.write(CSV)
        _Program.last = self

    def poll(self):
        return self.ends_with if not self.signals else 0

    def send_signal(self, how):
        self.signals.append(how)

    def wait(self, timeout):
        return 0


def test_listening_brings_the_table_and_only_listens():
    clock, seen = [0.0], []
    aps, devices = airodump.listen("wlan2", 5, [6], each=seen.append, start=_Program,
                                   sleep=lambda s: clock.__setitem__(0, clock[0] + s),
                                   mono=lambda: clock[0])
    assert aps[0]["beacons"] == 47 and aps[0]["essid"] == "Lab, WiFi" and len(seen) >= 4
    assert devices[0]["packets"] == 12
    words = _Program.last.args
    assert words[words.index("airodump-ng" if "airodump-ng" in words else words[2]):][-1] == "wlan2"
    assert not {"--deauth", "-0", "--inject"} & set(words)


def test_broken_off_is_not_the_same_as_nothing_heard():
    clock = [0.0]
    with pytest.raises(airodump.Stopped) as said:
        airodump.listen("wlan2", 6, [6], stopping=lambda: clock[0] >= 1, start=_Program,
                        sleep=lambda s: clock.__setitem__(0, clock[0] + s),
                        mono=lambda: clock[0])
    assert said.value.seconds == pytest.approx(1) and said.value.table[0]


def _radio(body, dbm=-61, present=0x20):
    head = bytes(2) + (9 if present else 8).to_bytes(2, "little") + present.to_bytes(4, "little")
    return head + (dbm.to_bytes(1, "little", signed=True) if present else b"") + body


def _pcap(*packets):
    out = b"\xd4\xc3\xb2\xa1" + bytes(16) + (127).to_bytes(4, "little")
    for p in packets:
        out += bytes(8) + len(p).to_bytes(4, "little") * 2 + p
    return out


def test_the_ear_hands_over_every_frame_of_a_device_with_its_own_strength(tmp_path):
    beacon = sim._frame(0x80, sim.ROUTER, sim.EVERYBODY, 77, 0) + (123456).to_bytes(8, "little") \
        + (100).to_bytes(2, "little") + (0x11).to_bytes(2, "little") + b"\x00\x08Lab-WiFi\x03\x01\x06"
    data = sim._frame(0x08, sim.LAMP, sim.ROUTER, 5, 0)
    file = tmp_path / "out"
    file.write_bytes(_pcap(_radio(beacon), _radio(data, -72), _radio(data, 0), _radio(data[:9]),
                           b"junk"))
    heard, asked = [], []

    def start(args, **more):
        asked.extend(args)
        return subprocess.Popen(["cat", str(file)], **more)
    with pytest.raises(RuntimeError, match="ended by itself"):
        ear.tap("wlan2", heard.append, lambda: False, senders=[sim.LAMP, sim.ROUTER],
                start=start, mono=lambda: 5.0)
    assert [(f.sender, f.receiver, f.dbm) for f in heard] == [
        (sim.ROUTER, sim.EVERYBODY, -61), (sim.LAMP, sim.ROUTER, -72), (sim.LAMP, sim.ROUTER, None)]
    about = heard[0].beacon
    assert (about.ssid, about.channel, about.protected, about.clock_us, about.number) == (
        "Lab-WiFi", 6, True, 123456, 77)
    assert asked[asked.index("-f") + 1] == \
        f"wlan addr2 {sim.LAMP.lower()} or wlan addr2 {sim.ROUTER.lower()}"
    assert ear._filter([], True) == "type mgt subtype beacon"
    for wrong in (((), False), (["any"], False), (["any"], True)):
        with pytest.raises(ValueError):
            ear._filter(*wrong)


def test_the_link_is_read_and_a_missing_counter_is_not_zero():
    said = link.parse_station("Station x (on wlan0)\n\tinactive time:\t84 ms\n\trx packets:\t5\n"
                              "\ttx failed:\t0\n\tsignal:  \t-62 dBm\n")
    assert said["signal"] == -62 and said["tx_failed"] == 0 and said["beacon_rx"] is None
    now = known.parse_link("wlan0", f"Connected to {sim.ROUTER.lower()} (on wlan0)\n"
                                    "\tSSID: Lab\\x20WiFi\n\tfreq: 2437.0\n\tsignal: -62 dBm\n")
    assert (now.bssid, now.ssid, now.channel, now.signal) == (sim.ROUTER, "Lab WiFi", 6, -62)
    assert known.parse_link("wlan0", "Not connected.") is None


# --------------------------------------------------------------------------- #
# one question at a time for the board
# --------------------------------------------------------------------------- #
def test_a_question_from_the_same_process_leaves_no_trace(tmp_path):
    sent, got = [], []
    config = Config(root=tmp_path)
    publisher = esp_link.LinkPublisher(config, "/dev/x", lambda c: (sent.append(c), True)[1])
    assert not publisher.ask("scan 5", None)               # the port is closed
    publisher.connected()
    assert publisher.ask("scan 5", lambda *a: got.append(a)) and sent == ["scan 5"]
    assert not publisher.ask("scan 5", None)               # one at a time
    assert not publisher.ask("start", None) and sent == ["scan 5"]
    publisher.frame({"t": "heartbeat", "uptime_ms": 1})
    publisher.frame({"t": "scan_result", "passes": 5, "modules": []})
    assert got == [(True, "ok", {"t": "scan_result", "passes": 5, "modules": []})]
    kinds = [r.frame["t"] for r in esp_link.read_frames(config, 0).records]
    assert kinds == ["heartbeat"]
    assert "scan_result" not in publisher._latest


def test_pings_go_only_where_they_may_and_end_with_the_scan(tmp_path):
    lab = Lab(tmp_path, Listener).run(1)
    box = lab.engine.parts["guard"].box
    assert box.ping("guard", "192.0.2.30") == (True, "") and box.pinging("guard") == "192.0.2.30"
    assert not box.ping("guard", "198.51.100.7")[0] and box.pinging("guard") == ""
    box.ping("guard", "192.0.2.1", 20)
    assert lab.air.pings == 20
    lab.scan = {"workflow": "quick_recon"}
    lab.run(1)
    assert lab.air.pings == 0 and not box.ping("guard", "192.0.2.1", 20)[0]


def test_pings_come_in_short_pieces_and_stop_when_nobody_answers():
    from core.radio.asking import UNANSWERED, Pinger
    calls, code, clock = [], [None], [0.0]

    class Program:
        def __init__(self, args, **_more):
            calls.append(args)

        def poll(self):
            return code[0]

        def terminate(self):
            code[0] = 0

        def wait(self, timeout):
            return 0
    pinger = Pinger(Program, lambda: clock[0])
    assert pinger.begin("motion", "192.0.2.1", 500) == "" == pinger.begin("motion", "192.0.2.1", 500)
    assert calls == [["ping", "-n", "-q", "-i", "0.040", "-s", "8", "-c", "125", "-w", "10",
                      "192.0.2.1"]]
    pinger.turn(1.0)
    assert len(calls) == 1
    code[0] = 0
    pinger.turn(10.0)
    assert len(calls) == 2 and pinger.target("motion") == "192.0.2.1"
    code[0] = 1                                            # hardly any answers, twice
    pinger.turn(20.0)
    pinger.turn(30.0)
    assert pinger.target("motion") == "" and pinger.begin("motion", "192.0.2.1", 20) == UNANSWERED
    clock[0] = 400.0
    assert pinger.begin("motion", "192.0.2.1", 20) == ""
    pinger.end()
    assert pinger.target("motion") == ""


def test_a_program_may_have_the_port_for_a_while(tmp_path):
    from dashboard.esp_bridge import EspBridge
    config, opened = Config(root=tmp_path, esp_serial_port="/dev/fake"), []

    def factory(**_more):
        opened.append(1)
        raise OSError("no board in this test")
    bridge = EspBridge(config, serial_factory=factory)
    bridge._session()
    assert opened == [1] and "USB port" in bridge.port_state()[1]
    state.want_serial("/dev/fake", "the installer", config)
    bridge._session()
    assert len(opened) == 2                                # its own process is no stranger
    path = state._wanted_path(config)
    held = json.loads(path.read_text())
    held["/dev/fake"]["pid"] = 1
    path.write_text(json.dumps(held))
    bridge._session()
    assert len(opened) == 2 and bridge.port_state()[1] == "The board is lent to: the installer."
    held["/dev/fake"]["boot"] = "an earlier start"         # it has died, or the power went
    path.write_text(json.dumps(held))
    bridge._session()
    assert len(opened) == 3
    state.drop_serial("/dev/fake", config)
    assert state.serial_wanted("/dev/fake", config) == ""


def test_the_board_is_told_which_access_points_are_ours_one_command_at_a_time(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True).run(3)
    assert lab.board.commands == ["guard on", f"guard own {sim.ROUTER}"]
    box = lab.engine.parts["guard"].box
    lab.board.silent = True                                # it does not answer
    for _ in range(3):
        box.board.send(protocol.command("proof"))
        box.board.send(protocol.command("status"))
    before = len(lab.board.commands)
    assert before == 3
    lab.run(3.5)
    assert lab.board.commands[2:] == ["guard proof", "guard status"]


def test_a_program_on_trial_is_left_alone(tmp_path):
    lab = Lab(tmp_path, Listener).run(2)
    lab.board.say(t="guard_status", v=1, on=False, trial=True, up=lab.board.uptime)
    lab.run(20)
    assert lab.board.commands == []


def test_the_old_consoles_complaint_about_the_addition_is_nobodys_business(tmp_path):
    from dashboard.esp_bridge import EspBridge
    bridge, told = EspBridge(Config(root=tmp_path)), []
    bridge.add_tap(told.append)
    bridge._route_line('{"t":"cmd_error","cmd":"guard on","msg":"unknown command"}')
    bridge._route_line('{"t":"cmd_error","cmd":"scna","msg":"unknown command"}')
    assert [f["cmd"] for f in told] == ["scna"] and len(bridge.recent_logs()) == 1


def test_the_parts_share_what_the_board_follows(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True).run(5)
    box = lab.engine.parts["guard"].box
    assert box.track("find", sim.LAMP) and not box.track("reach", sim.ROUTER)
    lab.run(1)
    assert lab.board.track == sim.LAMP
    lab.board.restart()                                    # and it goes on afterwards
    lab.run(20)
    assert lab.board.track == sim.LAMP
    assert box.track("find", "") and box.track("reach", sim.ROUTER)
    lab.run(5)
    assert lab.board.track == sim.ROUTER


def test_the_laboratory_can_be_carried_around(tmp_path):
    lab, got = Lab(tmp_path, Listener).run(1), []
    box = lab.engine.parts["guard"].box
    for shift in (0, -20, -45):
        lab.walk((1, shift))
        box.look_at_link(got.append)
        box.adapter("reach", lambda i: airodump.listen(i, 5, [6])[0],
                    lambda r, e: got.append([a["signal"] for a in r if a["bssid"] == sim.ROUTER]))
        lab.run(.5)
    assert [r.signal for r in got[::2]] == [-53, -73, None]
    assert len(got[1]) == 1 and got[5] == []


def test_a_number_of_hundreds_of_digits_is_no_number():
    from core.radio import files
    assert files.number(10 ** 400, 7) == 7 and files.number(-3) == -3


def test_the_width_of_a_text_is_the_width_of_its_picture():
    from display import gfx
    for face in ("text", "strong"):
        for size in (10, 12, 15):
            for words in ("", "fj1f", "Kitchen lamp", "Ünï 网络 مقهى", "12:04 · 100 %", "W" * 40):
                assert gfx.text_width(words, face, size) == gfx._stamp(words, face, size)[3]
    assert gfx.wrap("a word", -5, "text", 10) is not None       # comes back at all


def test_one_radio_feature_does_not_take_the_adapter_from_another(tmp_path):
    from core import state
    book = state.InterfaceRegistry(tmp_path / "interfaces.json")
    assert book.claim("wlan8", f"{state.LOAN}reach")[0]
    assert not book.claim("wlan8", f"{state.LOAN}ears")[0]
    assert not book.reservations()["wlan8"].get("wanted")
    assert not book.claim("wlan8", "a-scan")[0]
    assert book.reservations()["wlan8"]["wanted"]          # a scan still gets it


def test_a_few_pings_to_a_weak_device_never_take_a_rest():
    from core.radio.asking import Pinger

    class Failed:
        def __init__(self, args, **_more):
            pass

        def poll(self):
            return 1
    pinger = Pinger(Failed, lambda: 0.0)
    assert pinger.begin("find", "192.0.2.40", 4) == ""
    for at in range(10, 100, 10):
        pinger.turn(float(at))
    assert pinger.target("find") == "192.0.2.40"
