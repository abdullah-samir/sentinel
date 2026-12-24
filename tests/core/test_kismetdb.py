"""kismetdb parser (S3): wifi_ap facts, client observations, alert severity —
from a committed kismetdb SQLite fixture. Read-only; no live REST server."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from core.kismetdb import parse_kismetdb

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "kismet" / "sample.kismet"


def test_parse_aps_and_clients():
    r = parse_kismetdb(FIX)
    aps = {a["bssid"]: a for a in r.wifi_aps}
    assert "AA:BB:CC:DD:EE:FF" in aps
    ap = aps["AA:BB:CC:DD:EE:FF"]
    assert ap["ssid"] == "CorpWiFi"
    assert ap["channel"] == "6"
    assert "WPA2" in ap["encryption"]
    # the Bluetooth device is filtered out (non-802.11 phy)
    assert "00:11:22:33:44:55" not in aps
    macs = {c["mac"] for c in r.clients}
    assert "11:22:33:44:55:66" in macs


def test_alert_severity_map():
    r = parse_kismetdb(FIX)
    assert any(f["type"] == "wireless_alert" and "DEAUTHFLOOD" in f["title"]
               and f["severity"] == "medium" and "deauth:unclear" in f["tags"]
               for f in r.findings)                    # it has no recorded frames to judge by


def _db(path, devices):
    """A kismetdb with the columns and device-JSON field names current Kismet writes."""
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE devices (first_time INT, last_time INT, devkey TEXT, "
                 "phyname TEXT, devmac TEXT, strongest_signal INT, type TEXT, device BLOB)")
    for mac, dtype, dev in devices:
        conn.execute("INSERT INTO devices VALUES (1, 2, ?, 'IEEE802.11', ?, -40, ?, ?)",
                     (mac, mac, dtype, json.dumps({
                         "kismet.device.base.type": dtype, "kismet.device.base.commonname": mac,
                         "kismet.device.base.channel": "11", **dev}).encode()))
    conn.commit()
    conn.close()
    return path


def _beacon(ssid, **more):
    return {"dot11.device": {"dot11.device.last_beaconed_ssid_record": {
        "dot11.advertisedssid.ssid": ssid, **more}}}


def test_only_access_points_are_access_points(tmp_path):
    kinds = ["Wi-Fi AP", "Wi-Fi WDS AP", "Wi-Fi Client", "Wi-Fi Device", "Wi-Fi Bridged",
             "Wi-Fi Ad-Hoc", "Wi-Fi WDS", "Wi-Fi Device (Inferred)", ""]
    r = parse_kismetdb(_db(tmp_path / "k.kismet", [
        (f"02:00:00:00:00:{i:02X}", kind, {}) for i, kind in enumerate(kinds, 1)]))
    assert [a["type"] for a in r.wifi_aps] == kinds[:2]
    assert [c["type"] for c in r.clients] == kinds[2:]


def test_ssid_and_encryption_come_from_the_real_fields(tmp_path):
    ap = "02:00:00:00:00:0"
    r = parse_kismetdb(_db(tmp_path / "k.kismet", [
        (ap + "1", "Wi-Fi AP", {"kismet.device.base.crypt": "WPA2-PSK",
                                "kismet.device.base.commonname": "stale name",
                                "kismet.device.base.manuf": "Example Corp",
                                "kismet.device.base.signal": {
                                    "kismet.common.signal.last_signal": -61},
                                **_beacon("LabNet")}),
        (ap + "2", "Wi-Fi AP", {"kismet.device.base.crypt": "Open", **_beacon("Guest")}),
        (ap + "3", "Wi-Fi AP", {"kismet.device.base.crypt": "Unknown",
                                "kismet.device.base.commonname": "Named elsewhere"}),
        # hidden network: Kismet puts the MAC where the name would be
        (ap + "4", "Wi-Fi AP", _beacon("", **{"dot11.advertisedssid.cloaked": 1,
                                             "dot11.advertisedssid.crypt_string": "WPA3-SAE"})),
        (ap + "5", "Wi-Fi AP", {})]))
    got = [(a["ssid"], a["encryption"]) for a in r.wifi_aps]
    assert got == [("LabNet", "WPA2-PSK"), ("Guest", "OPEN"), ("Named elsewhere", ""),
                   ("", "WPA3-SAE"), ("", "")]
    assert (r.wifi_aps[0]["vendor"], r.wifi_aps[0]["signal"], r.wifi_aps[0]["channel"]) \
        == ("Example Corp", "-61", "11")


def test_client_carries_the_ap_it_uses(tmp_path):
    r = parse_kismetdb(_db(tmp_path / "k.kismet", [
        ("02:00:00:00:00:07", "Wi-Fi Client",
         {"dot11.device": {"dot11.device.last_bssid": "02:00:00:00:00:01"}}),
        ("02:00:00:00:00:08", "Wi-Fi Client",
         {"dot11.device": {"dot11.device.last_bssid": "00:00:00:00:00:00"}}),
        ("00:00:00:00:00:00", "Wi-Fi Client", {})]))
    assert [(c["mac"], c["bssid"]) for c in r.clients] == [
        ("02:00:00:00:00:07", "02:00:00:00:00:01"), ("02:00:00:00:00:08", "")]


def test_missing_db_is_empty():
    r = parse_kismetdb("/nonexistent/path.kismet")
    assert r.wifi_aps == [] and r.findings == [] and r.clients == []
