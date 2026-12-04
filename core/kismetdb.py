# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pure kismetdb (SQLite) reader (Scan Engine v3, Phase S3).

Reads a ``.kismet`` SQLite file AFTER a Kismet run (never the live REST server)
and turns it into wifi_ap facts, client observations, and findings from Kismet
alerts (deauth floods, spoofed APs, …). Tolerant of missing tables/columns and
of both the real (dotted) Kismet device-JSON keys and a simplified flat form (so
fixtures stay small). Caps records; deterministic order; opened READ-ONLY.
"""
from __future__ import annotations

import json
import logging
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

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


@dataclass
class KismetResult:
    wifi_aps: List[dict] = field(default_factory=list)
    clients: List[dict] = field(default_factory=list)
    findings: List[dict] = field(default_factory=list)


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
        bssid = str(r["devmac"] or "")
        dtype = str(r["type"] if "type" in sel else "") or str(
            _dev_get(dev, "kismet.device.base.type"))
        ssid = str(_dev_get(dev, "ssid", "dot11.device.last_beaconed_ssid",
                            "kismet.device.base.name"))
        channel = str(_dev_get(dev, "channel", "kismet.device.base.channel"))
        crypt = str(_dev_get(dev, "crypt", "encryption",
                            "dot11.device.last_bssid_crypt"))
        first_seen = r["first_time"] if "first_time" in sel else ""
        last_seen = r["last_time"] if "last_time" in sel else ""
        if "client" in dtype.lower() or "station" in dtype.lower():
            res.clients.append({"mac": bssid, "type": dtype, "channel": channel,
                                "first_seen": first_seen, "last_seen": last_seen})
        else:
            res.wifi_aps.append({
                "bssid": bssid, "ssid": ssid, "channel": channel,
                "encryption": crypt, "type": dtype or "Wi-Fi AP",
                "first_seen": first_seen, "last_seen": last_seen})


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
        res.findings.append({
            "type": "wireless_alert", "severity": sev,
            "target": devmac or header,
            "title": f"Kismet alert: {header}",
            "detail": text[:400],
            "evidence": f"header={header} devmac={devmac} {text}"[:1024],
            "tags": ["wireless", "kismet", "alert", f"alert:{header}"]
                    + ([f"mac:{devmac}"] if devmac else [])})
