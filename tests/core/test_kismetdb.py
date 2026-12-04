"""kismetdb parser (S3): wifi_ap facts, client observations, alert severity —
from a committed kismetdb SQLite fixture. Read-only; no live REST server."""
from __future__ import annotations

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
               and f["severity"] == "high" for f in r.findings)


def test_missing_db_is_empty():
    r = parse_kismetdb("/nonexistent/path.kismet")
    assert r.wifi_aps == [] and r.findings == [] and r.clients == []
