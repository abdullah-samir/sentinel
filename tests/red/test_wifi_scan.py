"""Tests for red.wifi_scan — airodump-ng output and interface detection are
mocked; NO live radio, no real monitor-mode changes, no subprocess to a radio."""
from __future__ import annotations

import logging
import re
import struct
import subprocess

import pytest

from core import registry
from core.baseline import RunRecord
from core.config import Config
from core.context import RunContext
from core.events import EventBus
from core.hardware import build_hardware
from core.log import get_logger
from core.radio import settings
from core.schema import RunResult, utcnow_iso
from core.state import get_interface_registry
from core.store import Store
from core.workflows import load_workflows
from plugins.red import wifi_scan as mod
from plugins.red.wifi_scan import WifiScan, _parse_airodump_csv


# A realistic airodump-ng CSV: an AP table then a station table. One WPA2, one
# OPEN, one WEP, another WPA2, plus two clients (one unassociated). WPS is not in
# this file format (the scan reads it from the captured beacons).
SAMPLE_CSV = (
    "\r\n"
    "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, "
    "Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\r\n"
    "AA:AA:AA:AA:AA:01, 2026-10-28 10:00:00, 2026-10-28 10:05:00, 6, 54, WPA2, CCMP, "
    "PSK, -40, 120, 0, 0.0.0.0, 7, HomeNet, \r\n"
    "AA:AA:AA:AA:AA:02, 2026-10-28 10:00:00, 2026-10-28 10:05:00, 11, 54, OPN, , , "
    "-55, 80, 0, 0.0.0.0, 8, FreeWiFi, \r\n"
    "AA:AA:AA:AA:AA:03, 2026-10-28 10:00:00, 2026-10-28 10:05:00, 1, 11, WEP, WEP, , "
    "-60, 40, 12, 0.0.0.0, 6, OldNet, \r\n"
    "AA:AA:AA:AA:AA:04, 2026-10-28 10:00:00, 2026-10-28 10:05:00, 6, 54, WPA2, CCMP, "
    "PSK, -45, 95, 0, 0.0.0.0, 7, RouterX, \r\n"
    "\r\n"
    "Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\r\n"
    "CC:CC:CC:CC:CC:01, 2026-10-28 10:01:00, 2026-10-28 10:05:00, -50, 22, "
    "AA:AA:AA:AA:AA:01, HomeNet\r\n"
    "CC:CC:CC:CC:CC:02, 2026-10-28 10:02:00, 2026-10-28 10:05:00, -70, 6, "
    "(not associated), SomeProbe\r\n"
)


def make_ctx(tmp_path, **cfg_over):
    cfg = Config(root=tmp_path)
    for k, v in cfg_over.items():
        setattr(cfg, k, v)
    run = RunResult(run_id="t", workflow="wifi_scan", target="", started_at=utcnow_iso())
    store = Store(run, tmp_path / "t.json")
    ctx = RunContext(target="", workflow="wifi_scan", config=cfg, store=store,
                     log=get_logger("sentinel.test"), hw=build_hardware(cfg),
                     events=EventBus())
    return ctx


def wire(monkeypatch, iface="wlan1", default_if="wlan0", ssh_if="",
         driver="rtl8188eus", monitor=True, airodump=None, as_root=False):
    """Patch all host-touching helpers so run()/is_available() are hermetic.
    `as_root` controls _priv(): non-root (default) prepends `sudo -n`.
    Returns the list that records every iw/ip command issued."""
    cmds = []
    monkeypatch.setattr(mod.os, "geteuid", lambda: 0 if as_root else 1000)
    monkeypatch.setattr(mod, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(mod, "detect_adapter", lambda cfg: iface)
    monkeypatch.setattr(mod, "_default_route_iface", lambda: default_if)
    monkeypatch.setattr(mod, "_ssh_iface", lambda: ssh_if)
    monkeypatch.setattr(mod, "_iface_driver", lambda i: driver)
    monkeypatch.setattr(mod, "_supports_monitor", lambda i: monitor)
    monkeypatch.setattr(mod, "_run_cmd", lambda args, timeout=10: (cmds.append(list(args)) or (0, "")))
    if airodump is not None:
        monkeypatch.setattr(WifiScan, "_run_airodump", airodump)
    return cmds


def _core(cmd):
    """Drop a leading `sudo -n` so assertions focus on the real command."""
    return cmd[2:] if cmd[:2] == ["sudo", "-n"] else cmd


def _fake_airodump(csv_text, capture):
    """Return a _run_airodump replacement that writes `csv_text` to the outdir
    (so the real _read_csv parses it) and records the outdir for cleanup asserts."""
    def _run(self, ctx, iface, outdir, duration, channel):
        capture["outdir"] = outdir
        (outdir / "scan-01.csv").write_text(csv_text, encoding="utf-8")
        # a .kismet.csv and .cap are also written by real airodump; _read_csv must skip them
        (outdir / "scan-01.kismet.csv").write_text("ignore me", encoding="utf-8")
        (outdir / "scan-01.cap").write_bytes(b"\0\0")
    return _run


# --- parser ---------------------------------------------------------------
def test_parse_airodump_csv():
    aps, clients = _parse_airodump_csv(SAMPLE_CSV)
    assert len(aps) == 4 and len(clients) == 2
    by_bssid = {a["bssid"]: a for a in aps}
    assert by_bssid["AA:AA:AA:AA:AA:01"]["encryption"] == "WPA2"
    assert by_bssid["AA:AA:AA:AA:AA:01"]["essid"] == "HomeNet"
    assert by_bssid["AA:AA:AA:AA:AA:01"]["channel"] == "6"
    assert by_bssid["AA:AA:AA:AA:AA:01"]["signal"] == "-40"
    assert by_bssid["AA:AA:AA:AA:AA:02"]["encryption"] == "OPEN"   # OPN normalised
    assert by_bssid["AA:AA:AA:AA:AA:03"]["encryption"] == "WEP"
    assert clients[0]["mac"] == "CC:CC:CC:CC:CC:01"
    assert clients[0]["bssid"] == "AA:AA:AA:AA:AA:01"


def test_parse_empty_is_safe():
    assert _parse_airodump_csv("") == ([], [])
    assert _parse_airodump_csv("garbage\nlines\n") == ([], [])


def test_name_with_commas_and_control_characters_is_put_together():
    csv = SAMPLE_CSV.replace("HomeNet, \r\n", "Cafe, Bar, \"Best\"\x07, \r\n")
    aps, _ = _parse_airodump_csv(csv)
    assert aps[0]["essid"] == 'Cafe, Bar, "Best"' and aps[1]["essid"] == "FreeWiFi"


def test_unknown_encryption_is_not_open():
    # airodump leaves Privacy empty for a network it only overheard traffic of
    aps, _ = _parse_airodump_csv(SAMPLE_CSV.replace("54, OPN, , ,", "-1, , , ,"))
    assert aps[1]["encryption"] == ""


def _with_beacons(csv: str, bssid: str, count: int) -> str:
    """The table with another number of beacons for one access point."""
    lines = csv.splitlines()
    at = next(i for i, x in enumerate(lines) if x.startswith("BSSID")) + 1
    column = [h.strip() for h in lines[at - 1].split(",")].index("# beacons")
    for i, x in enumerate(lines):
        if x.startswith(bssid) and i >= at:
            cells = x.split(",")
            cells[column] = f" {count}"
            lines[i] = ",".join(cells)
            break
    return "\n".join(lines)


def test_without_a_single_beacon_nobody_is_called_open():
    aps, _ = _parse_airodump_csv(_with_beacons(SAMPLE_CSV, "AA:AA:AA:AA:AA:02", 0))
    assert aps[1]["encryption"] == "" and aps[2]["encryption"] == "WEP"
    aps, _ = _parse_airodump_csv(_with_beacons(SAMPLE_CSV, "AA:AA:AA:AA:AA:02", 1))
    assert aps[1]["encryption"] == "OPEN"


# --- WPS from the captured beacons ----------------------------------------
def _beacon(bssid, *, wps=None, locked=False, subtype=8):
    mac = bytes.fromhex(bssid.replace(":", ""))
    ies = b"\x00\x03Lab" + b"\xdd\x05\x00\x50\xf2\x02\x01"         # SSID, then a WMM element
    if wps is not None:
        attrs = struct.pack("!HHB", 0x104A, 1, 0x10) + struct.pack("!HHB", 0x1044, 1, wps)
        if locked:
            attrs += struct.pack("!HHB", 0x1057, 1, 1)
        ies += bytes([221, 4 + len(attrs)]) + b"\x00\x50\xf2\x04" + attrs
    return bytes([subtype << 4, 0]) + b"\0\0" + b"\xff" * 6 + mac + mac + b"\0\0" \
        + b"\0" * 12 + ies


def _pcap(*frames, link=105, order="<"):
    head = struct.pack(order + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)
    return head + b"".join(struct.pack(order + "IIII", 0, 0, len(f), len(f)) + f for f in frames)


@pytest.mark.parametrize("link,order,wrap", [
    (105, "<", b""), (105, ">", b""), (127, "<", b"\x00\x00\x0c\x00" + b"\0" * 8)])
def test_wps_is_read_from_beacons(tmp_path, link, order, wrap):
    cap = tmp_path / "x.cap"
    cap.write_bytes(_pcap(
        wrap + _beacon("02:00:00:00:00:01", wps=2),
        wrap + _beacon("02:00:00:00:00:02", wps=1, locked=True, subtype=5),
        wrap + _beacon("02:00:00:00:00:03"),
        wrap + b"\x08\x42" + _beacon("02:00:00:00:00:04", wps=2)[2:],     # a data frame
        link=link, order=order))
    assert mod._wps_from_capture(cap) == {"02:00:00:00:00:01": {"locked": False},
                                          "02:00:00:00:00:02": {"locked": True}}


def test_damaged_capture_yields_what_was_readable(tmp_path):
    cap = tmp_path / "x.cap"
    good = _pcap(_beacon("02:00:00:00:00:01", wps=2))
    cap.write_bytes(good + b"\0" * 9)
    assert set(mod._wps_from_capture(cap)) == {"02:00:00:00:00:01"}
    cap.write_bytes(good + struct.pack("<IIII", 0, 0, 0xFFFFFFFF, 0))
    assert set(mod._wps_from_capture(cap)) == {"02:00:00:00:00:01"}
    for junk in (b"", b"BSSID, not a pcap at all......", _pcap(b"\x80", b"", link=105),
                 _pcap(_beacon("02:00:00:00:00:01", wps=2), link=1)):
        cap.write_bytes(junk)
        assert mod._wps_from_capture(cap) == {}
    assert mod._wps_from_capture(tmp_path / "absent.cap") == {}
    # an element that claims to be longer than the frame
    cap.write_bytes(_pcap(_beacon("02:00:00:00:00:01") + b"\xdd\xff\x00\x50\xf2\x04\x10"))
    assert mod._wps_from_capture(cap) == {}


# --- whose network is it? --------------------------------------------------
LAB_CSV = SAMPLE_CSV.replace("AA:AA:AA:AA:AA:0", "02:AA:00:00:00:0").replace(
    "CC:CC:CC:CC:CC:0", "02:CC:00:00:00:0")
AP = "02:AA:00:00:00:0"


def _scan(tmp_path, monkeypatch, *, csv=LAB_CSV, cap=b"", hosts=(), link="", discovery=None,
          own_macs=(), **cfg):
    """One wifi_scan.run() over a canned capture. Returns the store."""
    def airodump(self, ctx, iface, outdir, duration, channel):
        (outdir / "scan-01.csv").write_text(csv, encoding="utf-8")
        (outdir / "scan-01.cap").write_bytes(cap)
    wire(monkeypatch, airodump=airodump)
    monkeypatch.setattr(mod, "_wifi_interfaces", lambda: ["wlan0", "wlan1"])
    monkeypatch.setattr(mod, "_own_macs", lambda: set(own_macs))
    monkeypatch.setattr(mod, "_run_cmd", lambda args, timeout=10: (
        0, link if args == ["iw", "dev", "wlan0", "link"] else ""))
    ctx = make_ctx(tmp_path, wifi_scan_seconds=1, **cfg)
    for h in hosts:
        ctx.store.add_asset(**h)
    if discovery is not None:
        ctx.store.annotate("discovery", discovery)
    WifiScan().run(ctx)
    assert not any(f.type == "module_error" for f in ctx.store.findings())
    return ctx.store


def _by_type(store):
    out = {}
    for f in store.findings():
        out.setdefault(f.type, []).append(f)
    return out


def test_neighbours_are_surroundings_not_findings(tmp_path, monkeypatch):
    store = _scan(tmp_path, monkeypatch, cap=_pcap(_beacon(AP + "4", wps=2)))
    note, = store.findings()                         # open, WEP and WPS ones: one line
    assert (note.type, note.severity) == ("wifi_neighbours", "info")
    assert note.title.startswith("4 Wi-Fi network(s)") and "2 of them" in note.detail
    aps = {a.ip: a for a in store.assets() if a.kind == "wifi_ap"}
    assert len(aps) == 4                             # still listed, with what was seen
    assert aps[AP + "2"].encryption == "OPEN"
    assert aps[AP + "2"].extra["network"] == "neighbour" and aps[AP + "4"].extra["wps"] == "on"
    assert aps[AP + "1"].ssid == "HomeNet" and aps[AP + "1"].signal == "-40"


def test_listed_networks_are_assessed(tmp_path, monkeypatch):
    # by name and by BSSID, in any spelling
    store = _scan(tmp_path, monkeypatch, cap=_pcap(_beacon(AP + "4", wps=2)),
                  wifi_own_networks="FreeWiFi, 02-aa-00-00-00-03 ,RouterX")
    found = _by_type(store)
    assert [(f.severity, f.target) for f in found["wifi_open"]] == [("medium", AP + "2")]
    assert [(f.severity, f.target) for f in found["wifi_wep"]] == [("medium", AP + "3")]
    assert [(f.severity, f.target) for f in found["wifi_wps"]] == [("low", AP + "4")]
    assert "own_network" in found["wifi_open"][0].tags
    assert found["wifi_neighbours"][0].title.startswith("1 ")


def test_locked_wps_is_only_noted(tmp_path, monkeypatch):
    store = _scan(tmp_path, monkeypatch, wifi_own_networks="RouterX",
                  cap=_pcap(_beacon(AP + "4", wps=2, locked=True)))
    found, = _by_type(store)["wifi_wps"]
    assert found.severity == "info" and "locked" in found.title


def test_the_network_the_appliance_is_on_is_the_labs(tmp_path, monkeypatch):
    link = "Connected to 02:aa:00:00:00:01 (on wlan0)\n\tSSID: FreeWiFi\n\tfreq: 2437\n"
    store = _scan(tmp_path, monkeypatch, link=link)
    aps = {a.ip: a.extra["network"] for a in store.assets() if a.kind == "wifi_ap"}
    # the very access point, and another one using the same name (a second one, or a fake)
    assert aps == {AP + "1": "own", AP + "2": "own", AP + "3": "neighbour",
                   AP + "4": "neighbour"}
    assert _by_type(store)["wifi_open"][0].target == AP + "2"


def _iw_shows(name):
    """What `iw dev X link` prints for a network name (its print_ssid_escaped)."""
    raw = name.encode()
    return "".join(chr(c) if 0x21 <= c <= 0x7e and c != 0x5c
                   or c == 0x20 and 0 < i < len(raw) - 1 else f"\\x{c:02x}"
                   for i, c in enumerate(raw))


@pytest.mark.parametrize("name", ["Café-Lab", "شبكة المعمل", "Lab\\Net", "Lab Net", " Lab "])
def test_the_labs_network_is_known_by_name_whatever_its_letters(tmp_path, monkeypatch, name):
    # iw escapes what is not ASCII, airodump does not: such names never matched, and an open
    # access point of the lab was counted as a neighbour's
    link = f"Connected to 02:aa:00:00:00:01 (on wlan0)\n\tSSID: {_iw_shows(name)}\n\tfreq: 2437\n"
    store = _scan(tmp_path, monkeypatch, link=link, csv=LAB_CSV.replace("FreeWiFi", name))
    second = next(a for a in store.assets() if a.ip == AP + "2")
    assert second.extra["network"] == "own" and second.ssid == name.strip()
    assert [f.target for f in _by_type(store)["wifi_open"]] == [AP + "2"]


def test_an_access_point_that_is_a_scanned_host_is_the_labs(tmp_path, monkeypatch):
    # a router numbers its LAN port and its radios in a row (core.device_kinds.same_device)
    store = _scan(tmp_path, monkeypatch, hosts=[
        {"ip": "10.0.0.1", "mac": "00:AA:00:00:00:09"}, {"ip": "10.0.0.2", "mac": ""},
        {"ip": "10.0.0.3", "mac": "00:AB:00:00:00:02"}])
    aps = {a.ip: a for a in store.assets() if a.kind == "wifi_ap"}
    assert aps[AP + "2"].extra["network"] == "own"
    assert "10.0.0.1" in aps[AP + "2"].extra["own_because"]


def _points(store):
    return {a.ip: a for a in store.assets() if a.kind == "wifi_ap"}


def test_an_open_network_is_reported_only_with_a_beacon(tmp_path, monkeypatch):
    store = _scan(tmp_path, monkeypatch, wifi_own_networks="FreeWiFi",
                  csv=_with_beacons(LAB_CSV, AP + "2", 0))
    assert "wifi_open" not in _by_type(store)
    assert _points(store)[AP + "2"].extra["beacons"] == 0


def test_it_says_how_it_knows_whose_access_point_it_is(tmp_path, monkeypatch):
    link = "Connected to 02:aa:00:00:00:01 (on wlan0)\n\tSSID: RouterX\n\tfreq: 2437\n"
    store = _scan(tmp_path, monkeypatch, link=link, hosts=[
        {"ip": "10.0.0.1", "mac": "00:AA:00:00:00:09"}])
    said = {ip[-1]: a.extra.get("own_by") for ip, a in _points(store).items()}
    assert said["1"] == "address" and said["4"] == "host"
    store = _scan(tmp_path, monkeypatch, link=link)
    said = {ip[-1]: a.extra.get("own_by") for ip, a in _points(store).items()}
    assert said == {"1": "address", "2": None, "3": None, "4": "name"}


def test_the_owners_answers_count_in_every_scan(tmp_path, monkeypatch):
    settings.save(Config(root=tmp_path), mine=[AP + "3"], not_mine=[AP + "4"])
    link = "Connected to 02:aa:00:00:00:01 (on wlan0)\n\tSSID: RouterX\n\tfreq: 2437\n"
    points = _points(_scan(tmp_path, monkeypatch, link=link))
    assert points[AP + "3"].extra["own_by"] == "address"
    assert points[AP + "4"].extra["network"] == "neighbour"          # it only has our name
    points = _points(_scan(tmp_path, monkeypatch, link=link, radio_enabled=False))
    assert points[AP + "3"].extra["network"] == "neighbour"
    assert points[AP + "4"].extra["network"] == "own"


def test_a_finding_about_the_access_point_of_a_host_names_the_host(tmp_path, monkeypatch):
    hosts = [{"ip": "10.0.0.1", "mac": "00:AA:00:00:00:09"}]
    found, = _by_type(_scan(tmp_path, monkeypatch, hosts=hosts))["wifi_open"]
    assert "asset:10.0.0.1" in found.tags
    found, = _by_type(_scan(tmp_path, monkeypatch, wifi_own_networks="FreeWiFi"))["wifi_open"]
    assert not any(t.startswith("asset:") for t in found.tags)


# --- clients and the hosts recon found -------------------------------------
def test_client_that_is_a_known_host_is_that_host(tmp_path, monkeypatch):
    store = _scan(tmp_path, monkeypatch, hosts=[
        {"ip": "10.0.0.7", "mac": "02:cc:00:00:00:01", "alive": True,
         "extra": {"identity": {"names": []}}}])
    host = next(a for a in store.assets() if a.ip == "10.0.0.7")
    assert host.extra["wifi"] == {"role": "client", "ap": AP + "1", "ssid": "HomeNet",
                                  "channel": "6", "signal": "-50", "seen_by": "airodump-ng"}
    assert "identity" in host.extra
    assert [a.ip for a in store.assets() if a.kind == "wifi_client"] == ["02:CC:00:00:00:02"]


def test_a_second_ear_does_not_wipe_what_the_first_one_noted(tmp_path, monkeypatch):
    kismet = {"role": "client", "ap": AP + "1", "signal": "-61", "seen_by": "kismet",
              "first": 100, "last": 160}
    store = _scan(tmp_path, monkeypatch, hosts=[
        {"ip": "10.0.0.7", "mac": "02:cc:00:00:00:01", "alive": True, "extra": {"wifi": kismet}}])
    wifi = next(a for a in store.assets() if a.ip == "10.0.0.7").extra["wifi"]
    assert wifi["heard"] == {"kismet": -61, "airodump-ng": -50}
    assert (wifi["seen_by"], wifi["signal"], wifi["first"], wifi["last"]) == (
        "airodump-ng", "-50", 100, 160)


def test_client_keeps_the_access_point_it_is_on(tmp_path, monkeypatch):
    store = _scan(tmp_path, monkeypatch)
    one, two = [a for a in store.assets() if a.kind == "wifi_client"]
    assert one.extra["bssid"] == AP + "1" and one.ssid == "HomeNet" and one.signal == "-50"
    assert one.extra["network"] == "neighbour" and one.extra["private_mac"] is True
    assert "bssid" not in two.extra and two.ssid == ""          # "(not associated)"


def test_repeater_mac_is_not_pinned_on_one_of_its_hosts(tmp_path, monkeypatch):
    mac = "02:CC:00:00:00:01"
    store = _scan(tmp_path, monkeypatch, hosts=[{"ip": "10.0.0.7", "mac": mac},
                                                {"ip": "10.0.0.8", "mac": mac}])
    radio = next(a for a in store.assets() if a.ip == mac)
    assert radio.extra["answers_for"] == ["10.0.0.7", "10.0.0.8"]
    assert not any("wifi" in a.extra for a in store.assets())


def test_a_repeater_stays_an_access_point(tmp_path, monkeypatch):
    """It is also a station of the router it repeats."""
    line = next(x for x in LAB_CSV.splitlines() if x.startswith("02:CC:00:00:00:0"))
    csv = LAB_CSV + line.replace(line[:17], AP + "4").replace(line.split(",")[5].strip(), AP + "1")
    kinds = {a.ip: a for a in _scan(tmp_path, monkeypatch, csv=csv).assets()}
    assert kinds[AP + "4"].kind == "wifi_ap" and kinds[AP + "4"].extra["uplink"] == AP + "1"


def test_unknown_signal_is_left_out(tmp_path, monkeypatch):
    csv = "\n".join(re.sub(r", *-\d+,", ", -1,", x, count=1) if x.startswith("02:CC") else x
                    for x in LAB_CSV.splitlines())
    clients = [a for a in _scan(tmp_path, monkeypatch, csv=csv).assets() if a.kind == "wifi_client"]
    assert clients and all(a.signal == "" for a in clients)


def test_the_appliances_own_radio_is_not_a_device(tmp_path, monkeypatch):
    store = _scan(tmp_path, monkeypatch, own_macs=["02:CC:00:00:00:01"])
    assert [a.ip for a in store.assets() if a.kind == "wifi_client"] == ["02:CC:00:00:00:02"]


def test_known_host_that_did_not_answer_but_is_on_air_is_named(tmp_path, monkeypatch):
    silent = {"known_unresponsive": [
        {"ip": "10.0.0.60", "mac": "02:cc:00:00:00:02"},
        {"ip": "10.0.0.61", "mac": "02:cc:00:00:00:44"}, "junk", {"ip": "10.0.0.62"}]}
    store = _scan(tmp_path, monkeypatch, discovery=silent, radio_enabled=False)
    found, = _by_type(store)["wifi_known_host_on_air"]
    assert found.severity == "info" and "10.0.0.60" in found.evidence
    assert "10.0.0.61" not in found.evidence
    radio = next(a for a in store.assets() if a.ip == "02:CC:00:00:00:02")
    assert radio.extra["known_as"] == "10.0.0.60"
    # with the radio features the roll call tells it, with names and reasons
    store = _scan(tmp_path, monkeypatch, discovery=silent)
    assert "wifi_known_host_on_air" not in _by_type(store)
    assert next(a for a in store.assets() if a.ip == radio.ip).extra["known_as"] == "10.0.0.60"


# --- monitor enable/restore + cleanup + no airmon-ng ----------------------
def test_monitor_enable_and_restore_called(tmp_path, monkeypatch):
    cap = {}
    cmds = wire(monkeypatch, iface="wlan1", airodump=_fake_airodump(SAMPLE_CSV, cap))
    WifiScan().run(make_ctx(tmp_path, wifi_scan_seconds=2))
    cores = [_core(c) for c in cmds]
    assert ["iw", "dev", "wlan1", "set", "type", "monitor"] in cores     # enabled
    assert ["iw", "dev", "wlan1", "set", "type", "managed"] in cores     # restored
    assert not cap["outdir"].exists()                                    # temp files cleaned


def test_restore_runs_even_when_scan_raises(tmp_path, monkeypatch):
    cap = {}

    def boom(self, ctx, iface, outdir, duration, channel):
        cap["outdir"] = outdir
        (outdir / "scan-01.csv").write_text("partial", encoding="utf-8")
        raise RuntimeError("radio exploded")

    cmds = wire(monkeypatch, iface="wlan1", airodump=boom)
    ctx = make_ctx(tmp_path, wifi_scan_seconds=2)
    WifiScan().run(ctx)                                 # must NOT propagate
    assert ["iw", "dev", "wlan1", "set", "type", "managed"] in [_core(c) for c in cmds]
    assert not cap["outdir"].exists()                                   # cleaned on error
    assert any(f.type == "module_error" for f in ctx.store.findings())


# --- privilege: iw/ip run via `sudo -n` when not root (dashboard runs as sentinel)
def test_priv_prepends_sudo_when_nonroot(monkeypatch):
    monkeypatch.setattr(mod.os, "geteuid", lambda: 1000)
    assert mod._priv(["iw", "dev", "wlan1", "set", "type", "monitor"]) == \
        ["sudo", "-n", "iw", "dev", "wlan1", "set", "type", "monitor"]


def test_priv_bare_when_root(monkeypatch):
    monkeypatch.setattr(mod.os, "geteuid", lambda: 0)
    assert mod._priv(["ip", "link", "set", "wlan1", "up"]) == \
        ["ip", "link", "set", "wlan1", "up"]


def test_monitor_enable_sudo_wrapped_when_nonroot(tmp_path, monkeypatch):
    cap = {}
    cmds = wire(monkeypatch, iface="wlan1", as_root=False,
                airodump=_fake_airodump(SAMPLE_CSV, cap))
    WifiScan().run(make_ctx(tmp_path, wifi_scan_seconds=2))
    assert ["sudo", "-n", "iw", "dev", "wlan1", "set", "type", "monitor"] in cmds
    assert ["sudo", "-n", "iw", "dev", "wlan1", "set", "type", "managed"] in cmds


def test_monitor_enable_bare_when_root(tmp_path, monkeypatch):
    cap = {}
    cmds = wire(monkeypatch, iface="wlan1", as_root=True,
                airodump=_fake_airodump(SAMPLE_CSV, cap))
    WifiScan().run(make_ctx(tmp_path, wifi_scan_seconds=2))
    assert ["iw", "dev", "wlan1", "set", "type", "monitor"] in cmds      # no sudo prefix
    assert not any(c[:2] == ["sudo", "-n"] for c in cmds)


def test_monitor_enable_failure_mentions_privilege(tmp_path, monkeypatch):
    # iw returns non-zero (as it does for a non-root caller without the sudoers rule)
    cmds = []
    monkeypatch.setattr(mod.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(mod, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(mod, "detect_adapter", lambda cfg: "wlan1")
    monkeypatch.setattr(mod, "_default_route_iface", lambda: "wlan0")
    monkeypatch.setattr(mod, "_ssh_iface", lambda: "")

    def fake_run(args, timeout=10):
        cmds.append(list(args))
        # the `set type monitor` call fails like a real unprivileged attempt
        rc = 255 if "monitor" in args else 0
        return rc, "Operation not permitted" if rc else ""

    monkeypatch.setattr(mod, "_run_cmd", fake_run)
    ctx = make_ctx(tmp_path, wifi_scan_seconds=1)
    WifiScan().run(ctx)
    errs = [f for f in ctx.store.findings() if f.type == "module_error"]
    assert errs and "monitor mode" in errs[0].detail and "sudoers" in errs[0].detail


def test_never_invokes_airmon_ng(tmp_path, monkeypatch):
    cap = {}
    cmds = wire(monkeypatch, airodump=_fake_airodump(SAMPLE_CSV, cap))
    WifiScan().run(make_ctx(tmp_path, wifi_scan_seconds=2))
    flat = " ".join(tok for c in cmds for tok in c)
    assert "airmon-ng" not in flat and "check kill" not in flat


class _FakeProc:
    """Mimics airodump running until we signal it at the duration boundary."""
    def __init__(self):
        self._stopped = False

    def wait(self, timeout=None):
        if not self._stopped:
            raise subprocess.TimeoutExpired("airodump-ng", timeout)
        return 0

    def send_signal(self, sig):
        self._stopped = True

    def terminate(self):
        self._stopped = True

    def kill(self):
        self._stopped = True


def test_airodump_args_are_passive(tmp_path, monkeypatch):
    """The real _run_airodump must build a PASSIVE airodump-ng command — no
    deauth/injection, no airmon/aireplay — writing only its CSV and what it heard."""
    recorded = {}

    def fake_popen(args, **kw):
        recorded["args"] = list(args)
        return _FakeProc()

    monkeypatch.setattr(mod.os, "geteuid", lambda: 0)        # root -> bare command
    monkeypatch.setattr(mod.subprocess, "Popen", fake_popen)
    ctx = make_ctx(tmp_path)
    WifiScan()._run_airodump(ctx, "wlan1", tmp_path, duration=1, channel="6")
    args = recorded["args"]
    assert args[0] == "airodump-ng" and args[-1] == "wlan1"
    assert args[args.index("--output-format") + 1] == "pcap,csv"
    assert args[args.index("-c") + 1] == "6"                 # channel lock passed through
    # Scan the COMMAND flags for forbidden tokens, excluding the -w output-prefix
    # value (a filesystem path the operator doesn't control — it can legitimately
    # contain substrings like "-0", e.g. a pytest tmp dir named "pytest-0").
    scanned = [a for i, a in enumerate(args)
               if not (i > 0 and args[i - 1] == "-w")]
    flat = " ".join(scanned)
    for forbidden in ("--deauth", "-0", "aireplay", "airmon", "--inj", "attack"):
        assert forbidden not in flat


def test_airodump_sudo_wrapped_when_nonroot(tmp_path, monkeypatch):
    recorded = {}

    def fake_popen(args, **kw):
        recorded["args"] = list(args)
        return _FakeProc()

    monkeypatch.setattr(mod.os, "geteuid", lambda: 1000)     # non-root
    monkeypatch.setattr(mod.subprocess, "Popen", fake_popen)
    WifiScan()._run_airodump(make_ctx(tmp_path), "wlan1", tmp_path, duration=1, channel="")
    args = recorded["args"]
    assert args[:3] == ["sudo", "-n", "airodump-ng"] and args[-1] == "wlan1"


class _DeadProc(_FakeProc):
    """airodump that gives up at once (adapter unplugged, capture not permitted)."""
    def wait(self, timeout=None):
        return 1


def test_airodump_that_ends_by_itself_is_reported(tmp_path, monkeypatch):
    wire(monkeypatch, iface="wlan1")
    monkeypatch.setattr(mod.subprocess, "Popen", lambda args, **kw: _DeadProc())
    ctx = make_ctx(tmp_path, wifi_scan_seconds=30)
    WifiScan().run(ctx)
    found, = ctx.store.findings()                  # and no advice to change the driver
    assert found.type == "module_error" and "exit code 1" in found.detail


def test_operator_stop_ends_the_capture(tmp_path, monkeypatch):
    proc = _FakeProc()
    monkeypatch.setattr(mod.subprocess, "Popen", lambda args, **kw: proc)
    ctx = make_ctx(tmp_path)
    ctx.should_stop = lambda: True
    assert WifiScan()._run_airodump(ctx, "wlan1", tmp_path, duration=3600, channel="") == ""
    assert proc._stopped


def test_capture_that_grows_too_large_ends_early(tmp_path, monkeypatch):
    proc = _FakeProc()
    monkeypatch.setattr(mod.subprocess, "Popen", lambda args, **kw: proc)
    monkeypatch.setattr(mod, "_MAX_CAPTURE_BYTES", 10)
    (tmp_path / "scan-01.cap").write_bytes(b"x" * 11)
    assert WifiScan()._run_airodump(make_ctx(tmp_path), "wlan1", tmp_path, 3600, "") == ""
    assert proc._stopped


def test_zero_frames_emits_diagnostic(tmp_path, monkeypatch):
    """A scan that enables monitor but captures nothing emits an actionable
    diagnostic (the rtl8xxxu monitor-RX limitation), not a silent empty result."""
    empty_csv = ("\r\nBSSID, First time seen, Last time seen, channel, Speed, Privacy, "
                 "Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, "
                 "ESSID, Key\r\n\r\nStation MAC, First time seen, Last time seen, Power, "
                 "# packets, BSSID, Probed ESSIDs\r\n")
    cap = {}
    wire(monkeypatch, iface="wlan1", driver="rtl8xxxu",
         airodump=_fake_airodump(empty_csv, cap))
    ctx = make_ctx(tmp_path, wifi_scan_seconds=3)
    WifiScan().run(ctx)
    diags = [f for f in ctx.store.findings()
             if f.type == "module_status" and "no frames" in f.title.lower()]
    assert diags and "rtl8xxxu" in diags[0].detail
    assert not [a for a in ctx.store.assets()]      # genuinely zero assets
    # Nobody listened, so an open network that an earlier scan found is not repaired by this one.
    run = {**ctx.store.to_dict(), "stats": {"steps": [{"module": "red.wifi_scan", "status": "ran"}]}}
    assert RunRecord(run).module_checked("red.wifi_scan") is False

    # Stopped by the operator before anything was heard: that says nothing about the driver.
    ctx = make_ctx(tmp_path, wifi_scan_seconds=3)
    ctx.should_stop = lambda: True
    WifiScan().run(ctx)
    assert ctx.store.findings() == []


# --- self-lockout guard ---------------------------------------------------
def test_refuses_default_route_interface(tmp_path, monkeypatch):
    cmds = wire(monkeypatch, iface="wlan1", default_if="wlan1")      # adapter == uplink
    ctx = make_ctx(tmp_path)
    WifiScan().run(ctx)
    # refused before any monitor-mode change
    assert not any("monitor" in c for c in cmds)
    skips = [f for f in ctx.store.findings() if f.type == "module_status"]
    assert skips and "default route" in skips[0].detail


def test_refuses_ssh_interface(tmp_path, monkeypatch):
    cmds = wire(monkeypatch, iface="wlan1", default_if="wlan0", ssh_if="wlan1")
    ctx = make_ctx(tmp_path)
    WifiScan().run(ctx)
    assert not any("monitor" in c for c in cmds)
    skips = [f for f in ctx.store.findings() if f.type == "module_status"]
    assert skips and "SSH" in skips[0].detail


# --- is_available: driven by actual monitor capability, not a driver name -----
def test_is_available_true_rtl8188eus(tmp_path, monkeypatch):
    # out-of-tree driver, monitor supported -> available
    wire(monkeypatch, iface="wlan1", default_if="wlan0", driver="rtl8188eus", monitor=True)
    ok, reason = WifiScan().is_available(make_ctx(tmp_path))
    assert ok and reason == ""


def test_is_available_true_rtl8xxxu(tmp_path, monkeypatch):
    # in-kernel rtl8xxxu (kernel 6.13+) also accepted when monitor mode works
    wire(monkeypatch, iface="wlan1", default_if="wlan0", driver="rtl8xxxu", monitor=True)
    ok, reason = WifiScan().is_available(make_ctx(tmp_path))
    assert ok and reason == ""


def test_is_available_unknown_driver_but_monitor_ok(tmp_path, monkeypatch):
    # verified via iw, not a hardcoded name: any monitor-capable driver is accepted
    wire(monkeypatch, iface="wlan1", default_if="wlan0", driver="somedriver", monitor=True)
    ok, reason = WifiScan().is_available(make_ctx(tmp_path))
    assert ok and reason == ""


def test_is_available_no_monitor_support(tmp_path, monkeypatch):
    # a driver (even rtl8xxxu) that does NOT advertise monitor mode -> unavailable
    wire(monkeypatch, iface="wlan1", default_if="wlan0", driver="rtl8xxxu", monitor=False)
    ok, reason = WifiScan().is_available(make_ctx(tmp_path))
    assert not ok and "monitor mode" in reason and "rtl8xxxu" in reason


def test_is_available_no_airodump(tmp_path, monkeypatch):
    wire(monkeypatch)
    monkeypatch.setattr(mod, "which", lambda name: None)
    ok, reason = WifiScan().is_available(make_ctx(tmp_path))
    assert not ok and "airodump-ng" in reason


def test_is_available_no_adapter(tmp_path, monkeypatch):
    wire(monkeypatch, iface=None)
    ok, reason = WifiScan().is_available(make_ctx(tmp_path))
    assert not ok and "no RTL8188EUS" in reason


def test_is_available_refuses_self_link(tmp_path, monkeypatch):
    wire(monkeypatch, iface="wlan1", default_if="wlan1")
    ok, reason = WifiScan().is_available(make_ctx(tmp_path))
    assert not ok and "self-lockout" in reason


# --- wifi_check: ready on either monitor-capable driver -----------------------
def _wire_check(monkeypatch, driver, monitor, iface="wlan1", default_if="wlan0"):
    monkeypatch.setattr(mod, "detect_adapter", lambda cfg: iface)
    monkeypatch.setattr(mod, "_wifi_interfaces", lambda: [default_if, iface])
    monkeypatch.setattr(mod, "_default_route_iface", lambda: default_if)
    monkeypatch.setattr(mod, "_iface_driver", lambda i: driver)
    monkeypatch.setattr(mod, "_supports_monitor", lambda i: monitor)
    monkeypatch.setattr(mod, "_dkms_has_rtl", lambda: False)
    monkeypatch.setattr(mod, "_module_loaded", lambda: "")


def test_wifi_check_ready_on_rtl8188eus(tmp_path, monkeypatch):
    _wire_check(monkeypatch, "rtl8188eus", True)
    r = mod.wifi_check(make_ctx(tmp_path).config)
    assert r["ready"] is True and r["monitor_ok"] is True and r["known_driver"] is True


def test_wifi_check_ready_on_rtl8xxxu(tmp_path, monkeypatch):
    _wire_check(monkeypatch, "rtl8xxxu", True)
    r = mod.wifi_check(make_ctx(tmp_path).config)
    assert r["ready"] is True and r["known_driver"] is True
    assert r["notes"] == [] or all("does not" not in n for n in r["notes"])


def test_wifi_check_not_ready_without_monitor(tmp_path, monkeypatch):
    _wire_check(monkeypatch, "rtl8xxxu", False)
    r = mod.wifi_check(make_ctx(tmp_path).config)
    assert r["ready"] is False and r["monitor_ok"] is False
    assert any("monitor mode" in n for n in r["notes"])


# --- detection never assumes wlan1 by name --------------------------------
def test_detect_adapter_ignores_default_pin_without_chipset(tmp_path, monkeypatch):
    # wlan1 present but NOT an RTL8188EUS, and only the baked-in default names it:
    monkeypatch.delenv("SENTINEL_WIFI_IFACE", raising=False)
    monkeypatch.setattr(mod, "_wifi_interfaces", lambda: ["wlan0", "wlan1"])
    monkeypatch.setattr(mod, "_default_route_iface", lambda: "wlan0")
    monkeypatch.setattr(mod, "_is_rtl8188eus", lambda i: False)
    cfg = Config(root=tmp_path)                       # wifi_iface defaults to "wlan1"
    assert mod.detect_adapter(cfg) is None            # not assumed by name

    # but a real RTL8188EUS (by chipset) IS detected, skipping the uplink
    monkeypatch.setattr(mod, "_is_rtl8188eus", lambda i: i == "wlan1")
    assert mod.detect_adapter(cfg) == "wlan1"


def test_explicit_env_pin_wins(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_WIFI_IFACE", "wlan7")
    monkeypatch.setattr(mod, "_wifi_interfaces", lambda: ["wlan0", "wlan7"])
    monkeypatch.setattr(mod, "_is_rtl8188eus", lambda i: False)
    assert mod.detect_adapter(Config(root=tmp_path)) == "wlan7"


def test_while_the_connection_is_lost_its_adapter_is_left_alone(tmp_path, monkeypatch):
    macs = {"wlan1": "02:00:00:00:00:31", "wlan2": "02:00:00:00:00:32"}
    for iface, mac in macs.items():
        (tmp_path / "net" / iface / "phy80211").mkdir(parents=True)
        (tmp_path / "net" / iface / "phy80211" / "macaddress").write_text(mac)
    monkeypatch.setattr(mod, "_sys_net", lambda: tmp_path / "net")
    monkeypatch.setattr(mod, "_is_rtl8188eus", lambda iface: True)
    monkeypatch.setattr(mod, "_default_route_iface", lambda: None)
    monkeypatch.delenv("SENTINEL_WIFI_IFACE", raising=False)
    config = Config(root=tmp_path)
    assert mod.detect_adapter(config) == "wlan1"          # nobody knows which one it was
    monkeypatch.setattr(mod.known, "uplink_mac", lambda config: "02:00:00:00:00:31")
    assert mod.detect_adapter(config) == "wlan2"
    monkeypatch.setattr(mod, "_default_route_iface", lambda: "wlan0")
    assert mod.detect_adapter(config) == "wlan1"          # connected some other way


def test_waiting_for_a_borrowed_adapter_is_said_in_the_log(tmp_path, monkeypatch, caplog):
    wire(monkeypatch, iface="wlan1", airodump=_fake_airodump(SAMPLE_CSV, {}))
    monkeypatch.setattr(mod, "interface_safety_check", lambda *a, **k: (False, "still lent"))
    ctx = make_ctx(tmp_path, wifi_scan_seconds=1)
    get_interface_registry(ctx.config).claim("wlan1", "radio-find", mode="monitor",
                                             label="Find it")
    with caplog.at_level("INFO"):
        ctx.log = logging.getLogger("test.wifi")
        WifiScan().run(ctx)
    assert "the Wi-Fi adapter is lent to Find it; it comes back in a moment" in caplog.text


# --- interface reservation registry integration ---------------------------
def test_wifi_scan_claims_during_run_and_releases_after(tmp_path, monkeypatch):
    """The monitor interface is reserved for the duration of the scan and freed
    afterwards; the holder sees it as its own (not busy), others see it busy."""
    from core.state import get_interface_registry
    seen = {}

    def airodump(self, ctx, iface, outdir, duration, channel):
        reg = get_interface_registry(ctx.config)
        seen["busy_to_others"] = reg.busy_reason(iface, "someone-else")
        seen["busy_to_self"] = reg.busy_reason(iface, "t")   # make_ctx run_id == "t"
        (outdir / "scan-01.csv").write_text(SAMPLE_CSV, encoding="utf-8")

    wire(monkeypatch, iface="wlan1", airodump=airodump)
    ctx = make_ctx(tmp_path, wifi_scan_seconds=2)
    WifiScan().run(ctx)

    # busy state is attributed to a friendly holder label, not a raw run_id
    assert seen["busy_to_others"] != "" and "Wi-Fi scan" in seen["busy_to_others"]
    assert seen["busy_to_self"] == ""                        # owner is never "busy"
    reg = get_interface_registry(ctx.config)
    assert reg.busy_reason("wlan1", "anyone") == ""          # released after the run


def test_wifi_scan_refuses_busy_interface(tmp_path, monkeypatch):
    """If the adapter is already reserved by another live run, wifi_scan skips
    without touching monitor mode and leaves the other reservation intact."""
    from core.state import get_interface_registry
    cmds = wire(monkeypatch, iface="wlan1", default_if="wlan0")
    ctx = make_ctx(tmp_path)
    reg = get_interface_registry(ctx.config)
    reg.claim("wlan1", "other-run", "monitor")              # held by a live run

    WifiScan().run(ctx)

    assert not any("monitor" in c for c in cmds)            # never changed mode
    skips = [f for f in ctx.store.findings() if f.type == "module_status"]
    assert skips and "busy" in skips[0].detail
    assert reg.busy_reason("wlan1", "t") != ""              # other reservation kept


def test_wifi_scan_ok_when_adapter_already_in_monitor(tmp_path, monkeypatch):
    """After discovery leaves (or a prior run left) the adapter in monitor mode,
    a later scan re-acquires normally: `iw set type monitor` is idempotent (rc 0)
    so enabling monitor on an already-monitor adapter does NOT error."""
    cap = {}
    # every iw/ip returns rc 0 — i.e. 'set type monitor' succeeds even though the
    # adapter is already monitor (the real-world idempotent behaviour).
    cmds = wire(monkeypatch, iface="wlan1", airodump=_fake_airodump(SAMPLE_CSV, cap))
    ctx = make_ctx(tmp_path, wifi_scan_seconds=2)
    WifiScan().run(ctx)
    assert ["iw", "dev", "wlan1", "set", "type", "monitor"] in [_core(c) for c in cmds]
    assert not any(f.type == "module_error" for f in ctx.store.findings())  # no error
    assert [a for a in ctx.store.assets() if a.kind == "wifi_ap"]           # scan worked


def test_wifi_scan_releases_interface_on_error(tmp_path, monkeypatch):
    """A scan that raises mid-capture still releases its reservation."""
    from core.state import get_interface_registry

    def boom(self, ctx, iface, outdir, duration, channel):
        raise RuntimeError("radio exploded")

    wire(monkeypatch, iface="wlan1", airodump=boom)
    ctx = make_ctx(tmp_path, wifi_scan_seconds=2)
    WifiScan().run(ctx)                                      # must not propagate
    reg = get_interface_registry(ctx.config)
    assert reg.busy_reason("wlan1", "anyone") == ""         # freed despite the error


# --- registration / workflow ----------------------------------------------
def test_module_registered_and_workflow_references_it(tmp_path):
    mods = registry.discover(force=True)
    assert "red.wifi_scan" in mods
    assert mods["red.wifi_scan"].manifest.category == "red"
    assert mods["red.wifi_scan"].manifest.requires_hw == ["wifi_monitor"]
    assert mods["red.wifi_scan"].manifest.offensive is False      # passive, not gated
    wfs = load_workflows(Config())
    assert "wifi_scan" in wfs and wfs["wifi_scan"]["steps"] == ["red.wifi_scan"]
