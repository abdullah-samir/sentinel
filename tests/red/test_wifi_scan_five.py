"""red.wifi_scan on both bands: two adapters at once, one for both, a search where nobody can
listen, and one that fails without spoiling the other. Invented adapters and answers only."""
from __future__ import annotations

import threading

import pytest

from core import airsearch, ears_words
from core.airsearch import Found, Search
from core.baseline import RunRecord
from core.state import get_interface_registry
from plugins.red import wifi_scan as mod
from plugins.red.wifi_scan import WifiScan
from tests.core.iw_world import CHIP, NANO, STICK_24, World
from tests.red.test_wifi_scan import _core, make_ctx

LOW, HIGH, HIDDEN = "02:AA:00:00:00:01", "02:AA:00:00:00:05", "02:AA:00:00:00:09"
PHONE, LAMP = "02:CC:00:00:00:01", "02:CC:00:00:00:02"
_HEAD = ("BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, "
         "Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key")
_STATIONS = "Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs"


def table(aps=(), stations=()):
    """What airodump-ng writes. ``aps``: (bssid, channel, privacy, power, beacons, name);
    ``stations``: (mac, power, packets, bssid)."""
    at = "2026-12-30 10:00:00"
    return "\r\n".join([
        "", _HEAD, *(f"{b}, {at}, {at}, {c}, 54, {p}, , , {s}, {n}, 0, 0.0.0.0, 7, {e}, "
                     for b, c, p, s, n, e in aps),
        "", _STATIONS, *(f"{m}, {at}, {at}, {s}, {n}, {b}, " for m, s, n, b in stations), ""])


ON_LOW = table([(LOW, 6, "WPA2", -40, 200, "Lab-WiFi")],
               [(PHONE, -50, 3, "(not associated)"), (LAMP, -60, 40, LOW)])
ON_HIGH = table([(HIGH, 36, "WPA2", -48, 90, "Lab-WiFi")], [(PHONE, -55, 70, HIGH)])


@pytest.fixture
def pi(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    world.commands, world.runs, world.searches = [], {}, []
    world.csv, world.ends, world.found = {}, {}, ()
    monkeypatch.delenv("SENTINEL_WIFI_IFACE", raising=False)
    monkeypatch.setattr(mod, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(mod, "_sys_net", lambda: world.net)
    monkeypatch.setattr(mod, "_default_route_iface", lambda: world.linked[0])
    monkeypatch.setattr(mod, "_ssh_iface", lambda: "")
    monkeypatch.setattr(mod, "_run_cmd", lambda args, timeout=10: (
        world.commands.append(_core(list(args))) or (0, "")))
    both = threading.Barrier(2)

    def airodump(self, ctx, iface, outdir, duration, channel):
        world.runs[iface] = (duration, channel)
        if world.meet:
            both.wait(timeout=20)                      # both adapters listen at the same time
        (outdir / "scan-01.csv").write_text(world.csv.get(iface, table()), encoding="utf-8")
        said = world.ends.get(iface, "")
        if isinstance(said, Exception):
            raise said
        return said

    def search(config, channels=(), stopping=lambda: False, **how):
        world.searches.append(list(channels))
        hit = tuple(f for f in world.found if f.channel in channels)
        return Search(hit, "wlan2", tuple(b for b in ("2.4", "5") if any(
            (c < 15) == (b == "2.4") for c in channels)), "", channels=tuple(channels))
    world.meet = False
    monkeypatch.setattr(WifiScan, "_run_airodump", airodump)
    monkeypatch.setattr(airsearch, "search", search)
    world.plug("wlan0", STICK_24, linked=True)
    world.plug("wlan2", CHIP)
    return world


def scan(tmp_path, **cfg):
    ctx = make_ctx(tmp_path, **cfg)
    WifiScan().run(ctx)
    assert get_interface_registry(ctx.config).reservations() == {}
    return ctx.store


def _by_ip(store):
    return {a.ip: a for a in store.assets()}


FOUND = (Found(HIGH, "Lab-WiFi", 36, 5180, -47, "WPA3 WPA2", False, "CCMP", "PSK SAE"),
         Found(HIDDEN, "", 149, 5745, -80, "OPEN", True))


def test_without_a_stick_2_4_is_as_before_and_5_is_searched(tmp_path, pi):
    pi.plug("wlan1", STICK_24)
    pi.csv["wlan1"], pi.found = ON_LOW, FOUND
    store = scan(tmp_path)
    assert pi.runs == {"wlan1": (30, "")}              # the time and the words of before
    assert len(pi.searches) == 1 and min(pi.searches[0]) == 36
    here = _by_ip(store)
    assert set(here) == {LOW, HIGH, HIDDEN, PHONE, LAMP}
    assert here[HIGH].channel == "36" and here[HIGH].signal == "-47"
    assert here[HIGH].extra["observed_by"] == "search" and "beacons" not in here[HIGH].extra
    assert here[HIDDEN].encryption == "OPEN" and here[HIDDEN].extra["wps"] == "on"
    assert here[LOW].extra["observed_by"] == "airodump-ng" and here[LOW].extra["beacons"] == 200
    said = store.annotation("wifi")
    assert said["bands"] == {"2.4": "listened", "5": "searched"} and said["seconds"] == 30
    assert said["channels"]["2.4"] == list(range(1, 14)) and 36 in said["channels"]["5"]
    assert {f.type for f in store.findings()} == {"wifi_neighbours"}      # nothing about the gap


def test_two_adapters_listen_at_the_same_time(tmp_path, pi):
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan3", NANO)
    pi.csv, pi.meet = {"wlan1": ON_LOW, "wlan3": ON_HIGH}, True
    store = scan(tmp_path)
    assert pi.runs["wlan1"] == (60, "") and pi.runs["wlan3"][0] == 60
    assert pi.runs["wlan3"][1].split(",")[:2] == ["36", "40"] and "165" in pi.runs["wlan3"][1]
    assert pi.searches == []
    here = _by_ip(store)
    assert here[PHONE].extra["bssid"] == HIGH and here[PHONE].signal == "-55"
    assert here[LAMP].extra["bssid"] == LOW
    said = store.annotation("wifi")
    assert said["bands"] == {"2.4": "listened", "5": "listened"} and said["seconds"] == 60
    for iface in ("wlan1", "wlan3"):
        assert ["iw", "dev", iface, "set", "type", "managed"] in pi.commands


def test_one_adapter_for_both_takes_turns(tmp_path, pi):
    pi.plug("wlan3", NANO)
    pi.csv["wlan3"] = table([(LOW, 6, "WPA2", -40, 200, "Lab-WiFi"),
                             (HIGH, 36, "WPA2", -48, 90, "Lab-WiFi")])
    store = scan(tmp_path)
    (seconds, channels), = pi.runs.values()
    assert seconds == 90 and channels.startswith("1,2,3") and channels.endswith("161,165")
    assert store.annotation("wifi")["bands"] == {"2.4": "listened", "5": "listened"}
    assert {LOW, HIGH} == set(_by_ip(store))


@pytest.mark.parametrize("ends", ["airodump-ng ended by itself", RuntimeError("gone"), ""])
def test_a_5_ghz_ear_that_fails_leaves_the_other_band_alone(tmp_path, pi, ends):
    """Whether it gives up, breaks, or hears nobody: what was heard on 2.4 GHz counts as ever."""
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan3", NANO)
    pi.csv["wlan1"], pi.ends["wlan3"] = ON_LOW, ends
    store = scan(tmp_path)
    assert {LOW, LAMP} <= set(_by_ip(store))
    assert store.annotation("wifi")["bands"] == {"2.4": "listened", "5": "none"}
    (told,) = [f for f in store.findings() if f.type != "wifi_neighbours"]
    assert told.target == "wlan3" and "5 GHz" in told.title
    run = {**store.to_dict(), "stats": {"steps": [{"module": "red.wifi_scan", "status": "ran"}]}}
    assert RunRecord(run).module_checked("red.wifi_scan") is True


def test_when_the_adapter_is_busy_networks_are_still_searched_for(tmp_path, pi):
    pi.plug("wlan1", STICK_24)
    pi.found = (Found(LOW, "Lab-WiFi", 6, 2437, -40, "WPA2", False), *FOUND)
    ctx = make_ctx(tmp_path)
    get_interface_registry(ctx.config).claim("wlan1", "mgmt", mode="ap", label="Hotspot")
    WifiScan().run(ctx)
    assert pi.runs == {} and not any("set" in c for c in pi.commands)    # it is not touched
    assert set(_by_ip(ctx.store)) == {LOW, HIGH, HIDDEN}
    (told,) = [f for f in ctx.store.findings() if f.type == "module_status"]
    assert told.title == "Wi-Fi scan only searched for networks"
    assert "Hotspot" in told.detail and "no devices" in told.detail
    assert ctx.store.annotation("wifi")["bands"] == {"2.4": "searched", "5": "searched"}


def test_a_search_that_hears_nothing_either_is_a_skipped_scan(tmp_path, pi, monkeypatch):
    monkeypatch.setattr(airsearch, "search", lambda *a, **k: Search((), "", (), "", "busy"))
    store = scan(tmp_path)
    (told,) = store.findings()
    assert told.title == "Wi-Fi scan skipped" and "own connection" in told.detail
    assert store.annotation("wifi")["bands"] == {"2.4": "none", "5": "none"}


def test_only_2_4_leaves_the_other_band_alone(tmp_path, pi):
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan3", NANO)
    pi.csv["wlan1"] = ON_LOW
    scan(tmp_path, wifi_bands="2.4")
    assert pi.runs == {"wlan1": (30, "")} and pi.searches == []


def test_a_fixed_channel_on_5_ghz(tmp_path, pi):
    pi.plug("wlan1", STICK_24)
    pi.found = FOUND
    store = scan(tmp_path, wifi_scan_channel="36")      # no ear for it: that channel is searched
    assert pi.runs == {} and pi.searches == [[36]] and set(_by_ip(store)) == {HIGH}
    pi.plug("wlan3", NANO)
    pi.csv["wlan3"] = ON_HIGH
    store = scan(tmp_path, wifi_scan_channel="36")
    assert pi.runs == {"wlan3": (30, "36")}
    assert ["iw", "dev", "wlan3", "set", "channel", "36"] in pi.commands
    assert store.annotation("wifi")["channels"] == {"2.4": [], "5": [36]}


def test_a_channel_that_does_not_exist(tmp_path, pi):
    pi.plug("wlan1", STICK_24)
    (told,) = scan(tmp_path, wifi_scan_channel="200").findings()
    assert "no Wi-Fi channel 200" in told.detail and pi.runs == {}


def test_a_band_that_kismet_has_listened_to_is_not_searched(tmp_path, pi):
    pi.plug("wlan1", STICK_24)
    pi.csv["wlan1"] = ON_LOW
    ctx = make_ctx(tmp_path)
    ears_words.note(ctx.store, [36, 40], ears_words.LISTENED, 90)
    WifiScan().run(ctx)
    assert pi.searches == [] and ctx.store.annotation("wifi")["bands"]["5"] == "listened"


def test_an_own_open_network_on_5_ghz_is_a_finding(tmp_path, pi):
    pi.plug("wlan1", STICK_24)
    pi.csv["wlan1"] = ON_LOW
    pi.found = (Found(HIGH, "Lab-WiFi", 36, 5180, -47, "OPEN", True, locked=True),)
    store = scan(tmp_path, wifi_own_networks=HIGH)
    found = {f.type: f for f in store.findings() if f.target == HIGH}
    assert set(found) == {"wifi_open", "wifi_wps"} and "ch 36" in found["wifi_open"].evidence
    assert "(locked)" in found["wifi_wps"].title
