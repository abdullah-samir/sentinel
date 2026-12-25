# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The pieces that several radio features share: whose is it, who is heard, beacons, sweeps,
the borrowed adapter, the listeners, and one question at a time for the board."""
import json
import subprocess

import pytest

from core import airodump, esp_link, state
from core.config import Config
from core.radio import adapter, band, beacons, known, link, places, protocol, record, settings
from core.radio.presence import Presence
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
                    "to": 0},
                   {"mac": sim.CAMERA, "bssid": sim.ROUTER, "n": 0, "d": 0, "to": 40},
                   {"mac": sim.PI, "bssid": sim.ROUTER, "rssi": -20, "n": 99, "d": 90, "to": 9},
                   {"mac": sim.LAPTOP, "bssid": sim.NEIGHBOUR, "n": 9, "d": 9, "to": 9},
                   {"mac": sim.ROUTER, "ap": True, "ssid": "x", "n": 99, "rssi": -50}), 100.0)
    assert [(s.mac, s.rssi) for s in p.own(h, 100.0)] == [(sim.LAMP, -70), (sim.CAMERA, None)]
    assert [s.mac for s in p.points(100.0)] == [sim.ROUTER]
    assert p.others(h, 100.0) == 2                        # the uninvited one and the laptop


def test_a_row_alone_is_no_sign_of_life():
    p, h = Presence(), home()
    lamp = {"mac": sim.LAMP, "bssid": sim.ROUTER, "rssi": -70, "n": 5, "d": 4, "to": 9}
    p.feed(_roster(lamp), 0.0)
    for i in range(1, 12):
        p.feed(_roster({**lamp, "n": 0, "d": 0, "to": 0, "ago": 30 * i}), 30.0 * i)
    assert p.own(h, 330.0) == [] and p.seen[sim.LAMP].rosters == 1
    p.feed(_roster({"mac": sim.LAMP, "bssid": sim.ROUTER, "rssi": -70}), 400.0)
    assert [s.mac for s in p.own(h, 400.0)] == [sim.LAMP]  # a board that says less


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
    """Two USB adapters: wlan0 carries the connection, wlan2 is free."""
    modes = []
    config = Config(root=tmp_path)
    monkeypatch.setattr(adapter, "wifi_adapters", lambda: {
        "wlan0": {"mac": "00:00:5e:00:53:70", "usb": True},
        "wlan1": {"mac": "00:00:5e:00:53:71", "usb": False},
        "wlan2": {"mac": "00:00:5e:00:53:72", "usb": True}})
    monkeypatch.setattr(adapter, "_set_mode", lambda i, m: (modes.append((i, m)), (0, ""))[1])
    monkeypatch.setattr(adapter, "default_route_iface", lambda: "wlan0")
    monkeypatch.setattr(adapter, "self_link_reason", lambda i: "the uplink" if i == "wlan0" else "")
    monkeypatch.setattr(adapter.known, "links", lambda: [known.Link("wlan0", sim.ROUTER)])
    config.modes = modes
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
    monkeypatch.setattr(adapter, "default_route_iface", lambda: "eth0")
    monkeypatch.setattr(adapter, "self_link_reason", lambda i: "")
    assert adapter.choose(adapters)[0] == ["wlan2"]
    # the connection is lost: its adapter is trying to come back
    monkeypatch.setattr(adapter, "default_route_iface", lambda: None)
    monkeypatch.setattr(adapter.known, "links", lambda: [])
    assert adapter.choose(adapters)[0] == []                       # nobody knows which it is
    monkeypatch.setattr(adapter.known, "uplink_mac", lambda c: "00:00:5E:00:53:70")
    assert adapter.choose(adapters)[0] == ["wlan2"]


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


def test_an_adapter_that_a_killed_dashboard_left_listening_goes_back(adapters, monkeypatch,
                                                                     tmp_path):
    reg = state.get_interface_registry(adapters)
    reg.claim("wlan2", f"{state.LOAN}find")
    reg.claim("wlan1", "run-1")
    reg._res["wlan2"]["boot"] = "an earlier start"
    (tmp_path / "net" / "wlan2").mkdir(parents=True)
    (tmp_path / "net" / "wlan2" / "type").write_text("803\n")
    monkeypatch.setattr(adapter, "SYS_NET", tmp_path / "net")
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


def test_following_one_device_reads_its_own_frames_only():
    script = "import sys,time\nprint('1700000000.5\\t-61,-64',flush=True)\nprint('x',flush=True)\n" \
             "print('1700000001.0\\t-58',flush=True)\ntime.sleep(9)"
    heard, asked = [], []

    def start(args, **more):
        asked.extend(args)
        return subprocess.Popen([__import__("sys").executable, "-c", script], **more)
    airodump.follow("wlan2", sim.LAMP, lambda: len(heard) >= 2,
                    lambda at, dbm: heard.append((at, dbm)), start=start)
    assert heard == [(1700000000.5, -61), (1700000001.0, -58)]
    assert f"wlan addr2 {sim.LAMP.lower()}" in asked
    with pytest.raises(ValueError):
        airodump.follow("wlan2", "any", lambda: True, print)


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
