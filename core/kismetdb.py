# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pure kismetdb (SQLite) reader (Scan Engine v3, Phase S3).

Reads a ``.kismet`` SQLite file AFTER a Kismet run (never the live REST server)
and turns it into wifi_ap facts, client observations, and findings from Kismet
alerts (deauth floods, spoofed APs, …). Tolerant of missing tables/columns and
of both the real (dotted) Kismet device-JSON keys and a simplified flat form (so
fixtures stay small). Caps records; deterministic order; opened READ-ONLY.

Only a device Kismet itself classed as an access point is one. Kismet also lists
phones, laptops, sensors and wired machines it saw behind an AP; those are clients.
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List

from core import deauth

log = logging.getLogger("sentinel.kismetdb")

# Kismet alert header → Sentinel severity (documented). Unknown → "low".
ALERT_SEVERITY: Dict[str, str] = {
    "DEAUTHFLOOD": "high",
    "BCASTDISCON": "medium",
    "DISASSOCTRAFFIC": "medium",
    "APSPOOF": "high",
    "DOT11D": "low",
    "CHANCHANGE": "low",
    "NULLPROBERESP": "low",
    "BSSTIMESTAMP": "low",
    "CRYPTODROP": "medium",
    "NETSTUMBLER": "medium",
    "KARMAOUI": "high",
}
DEFAULT_ALERT_SEVERITY = "low"
# Alerts that only count disconnect frames, which access points send themselves too: how
# serious one is depends on who sent them (core.deauth).
_DISCONNECT_ALERTS = frozenset({"DEAUTHFLOOD", "BCASTDISCON", "DISASSOCTRAFFIC"})
_DISCONNECT_SEVERITY = {deauth.OWN: "low", deauth.FORGED: "high", deauth.UNCLEAR: "medium"}
_MAX_PACKETS = 200_000


# Kismet's device types that beacon a network. "Wi-Fi WDS" alone is a bridge link, and
# "Wi-Fi Device" is a radio whose role was never seen.
_AP_TYPES = frozenset({"wi-fi ap", "wi-fi wds ap"})
_MAC_RE = re.compile(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}")
_ZERO_MACS = frozenset({"00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"})


@dataclass
class KismetResult:
    wifi_aps: List[dict] = field(default_factory=list)
    clients: List[dict] = field(default_factory=list)
    findings: List[dict] = field(default_factory=list)
    deauth: Dict[str, deauth.Verdict] = field(default_factory=dict)      # by sender


def _columns(conn, table: str) -> set:
    try:
        return {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
    except sqlite3.Error:
        return set()


def _loads(blob) -> dict:
    if blob is None:
        return {}
    if isinstance(blob, (bytes, bytearray)):
        try:
            blob = blob.decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            return {}
    if isinstance(blob, str):
        try:
            obj = json.loads(blob)
            return obj if isinstance(obj, dict) else {}
        except ValueError:
            return {}
    return blob if isinstance(blob, dict) else {}


def _dev_get(dev: dict, *keys, default=""):
    """Look up the first present key (flat simplified key OR dotted Kismet key)."""
    for k in keys:
        if k in dev and dev[k] not in (None, ""):
            return dev[k]
    # nested dot11.device block (real Kismet)
    d11 = dev.get("dot11.device")
    if isinstance(d11, dict):
        for k in keys:
            if k in d11 and d11[k] not in (None, ""):
                return d11[k]
    return default


def _record(dev: dict, name: str) -> dict:
    value = _dev_get(dev, name, default=None)
    return value if isinstance(value, dict) else {}


def _ssid(dev: dict) -> str:
    """The network name an AP beacons, or '' for a hidden one. The device's common name
    is only a stand-in: without a name Kismet puts the MAC address there."""
    beacon = _record(dev, "dot11.device.last_beaconed_ssid_record")
    name = beacon.get("dot11.advertisedssid.ssid")
    if not name and not beacon.get("dot11.advertisedssid.cloaked"):
        old = _dev_get(dev, "ssid", "dot11.device.last_beaconed_ssid")
        name = old if isinstance(old, str) and old else \
            _dev_get(dev, "kismet.device.base.commonname", "kismet.device.base.name")
    name = str(name or "").strip()
    return "" if _MAC_RE.fullmatch(name) else name


def _encryption(dev: dict) -> str:
    """The AP's encryption as Kismet words it ("WPA2-PSK", …), "OPEN" for none, or ''
    when it does not know: unknown must never read as open."""
    beacon = _record(dev, "dot11.device.last_beaconed_ssid_record")
    text = str(_dev_get(dev, "crypt", "encryption", "kismet.device.base.crypt")
               or beacon.get("dot11.advertisedssid.crypt_string") or "").strip()
    if text.lower() in ("open", "none"):
        return "OPEN"
    return "" if text.lower() == "unknown" else text


def _signal(dev: dict) -> str:
    signal = _record(dev, "kismet.device.base.signal")
    for key in ("kismet.common.signal.last_signal", "kismet.common.signal.max_signal"):
        value = signal.get(key)
        if isinstance(value, (int, float)) and value < 0:
            return str(int(value))
    return ""


def parse_kismetdb(path, *, scope=(), max_records: int = 5000) -> KismetResult:
    """Read a kismetdb file into a :class:`KismetResult`. Never raises on a
    malformed/absent DB — returns whatever was readable."""
    res = KismetResult()
    p = Path(path)
    if not p.exists():
        return res
    try:
        conn = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
    except sqlite3.Error as e:
        log.debug("kismetdb: cannot open %s: %s", p, e)
        return res
    try:
        conn.row_factory = sqlite3.Row
        _read_devices(conn, res, max_records)
        res.deauth = _read_disconnects(conn)
        _read_alerts(conn, res, max_records)
    finally:
        conn.close()

    res.wifi_aps.sort(key=lambda a: str(a.get("bssid", "")))
    res.clients.sort(key=lambda c: str(c.get("mac", "")))
    res.findings.sort(key=lambda f: (str(f.get("target", "")), str(f.get("title", ""))))
    return res


def _read_devices(conn, res: KismetResult, max_records: int) -> None:
    cols = _columns(conn, "devices")
    if not cols:
        return
    sel = [c for c in ("devmac", "phyname", "type", "device", "first_time", "last_time")
           if c in cols]
    if "devmac" not in sel:
        return
    try:
        rows = conn.execute(f"SELECT {', '.join(sel)} FROM devices").fetchall()
    except sqlite3.Error:
        return
    n = 0
    for r in rows:
        if max_records and n >= max_records:
            break
        phy = str(r["phyname"] if "phyname" in sel else "")
        if phy and "80211" not in phy.replace(".", "").replace(" ", "") \
                and "wi-fi" not in phy.lower() and "wifi" not in phy.lower():
            continue                      # not a Wi-Fi device
        n += 1
        dev = _loads(r["device"]) if "device" in sel else {}
        mac = str(r["devmac"] or "").upper()
        if not mac or mac in _ZERO_MACS:
            continue
        dtype = str(r["type"] if "type" in sel else "") or str(
            _dev_get(dev, "kismet.device.base.type"))
        row = {
            "type": dtype, "channel": str(_dev_get(dev, "channel",
                                                   "kismet.device.base.channel")),
            "vendor": _vendor(dev), "signal": _signal(dev),
            "first_seen": r["first_time"] if "first_time" in sel else "",
            "last_seen": r["last_time"] if "last_time" in sel else ""}
        if dtype.strip().lower() in _AP_TYPES:
            res.wifi_aps.append({"bssid": mac, "ssid": _ssid(dev),
                                 "encryption": _encryption(dev), **row})
        else:
            joined = str(_dev_get(dev, "dot11.device.last_bssid")).upper()
            res.clients.append({
                "mac": mac, "bssid": "" if joined in _ZERO_MACS or joined == mac else joined,
                **row})


def _vendor(dev: dict) -> str:
    name = str(_dev_get(dev, "kismet.device.base.manuf")).strip()
    return "" if name.lower() in ("unknown", "randomized") else name


def _read_disconnects(conn) -> Dict[str, deauth.Verdict]:
    """Who sent the recorded disconnect frames. {} without a recording of the frames."""
    if not {"ts_sec", "dlt", "packet"} <= (cols := _columns(conn, "packets")):
        return {}
    usec = "ts_usec" if "ts_usec" in cols else "0"
    signal = "signal" if "signal" in cols else "NULL"
    try:
        rows = conn.execute(f"SELECT ts_sec, {usec}, {signal}, dlt, packet FROM packets "
                            f"ORDER BY ts_sec, 2 LIMIT {_MAX_PACKETS}")
        return deauth.judge((r[0] + (r[1] or 0) / 1e6, r[2], r[3], r[4]) for r in rows)
    except (sqlite3.Error, TypeError, ValueError) as e:
        log.warning("kismetdb: the recorded frames could not be read: %s", e)
        return {}


def _read_alerts(conn, res: KismetResult, max_records: int) -> None:
    cols = _columns(conn, "alerts")
    if not cols:
        return
    sel = [c for c in ("header", "devmac", "json", "phyname", "ts_sec") if c in cols]
    if "header" not in sel:
        return
    try:
        rows = conn.execute(f"SELECT {', '.join(sel)} FROM alerts").fetchall()
    except sqlite3.Error:
        return
    n = 0
    for r in rows:
        if max_records and n >= max_records:
            break
        n += 1
        header = str(r["header"] or "").upper()
        sev = ALERT_SEVERITY.get(header, DEFAULT_ALERT_SEVERITY)
        info = _loads(r["json"]) if "json" in sel else {}
        text = str(info.get("kismet.alert.text") or info.get("text") or header)
        devmac = str(r["devmac"] if "devmac" in sel else "") or \
            str(info.get("kismet.alert.transmitter_mac") or "")
        said = []
        if header in _DISCONNECT_ALERTS:
            who = res.deauth.get(devmac.upper()) or deauth.Verdict(devmac.upper())
            sev, said = _DISCONNECT_SEVERITY[who.verdict], [f"deauth:{who.verdict}"]
            text = f"{text.rstrip('.')}. {who.words()}"
        res.findings.append({
            "type": "wireless_alert", "severity": sev,
            "target": devmac or header,
            "title": f"Kismet alert: {header}",
            "detail": text[:600],
            "evidence": f"header={header} devmac={devmac} {text}"[:1024],
            "tags": ["wireless", "kismet", "alert", f"alert:{header}", *said]
                    + ([f"mac:{devmac}"] if devmac else [])})
