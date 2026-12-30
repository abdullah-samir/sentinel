# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pure kismetdb (SQLite) reader (Scan Engine v3, Phase S3).

Reads a ``.kismet`` SQLite file AFTER a Kismet run (never the live REST server)
and turns it into wifi_ap facts, client observations, and findings from Kismet
alerts (deauth floods, spoofed APs, …). Tolerant of missing tables/columns and
of both the real (dotted) Kismet device-JSON keys and a simplified flat form (so
fixtures stay small). Caps records; deterministic order; opened READ-ONLY.

Only a device Kismet itself classed as an access point is one. Kismet also lists
phones, laptops, sensors and wired machines it saw behind an AP; those are clients.

The recording also says how well the adapter heard: a router sends about ten beacons a second,
so :class:`OwnBeacons` counts how many of the own ones arrived while it was on their channel.
"""
from __future__ import annotations

import json
import logging
import math
import re
import sqlite3
import struct
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from statistics import median
from typing import Dict, Iterator, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from core import bands, deauth
from core.oui import mac_key
from core.radio.ears_math import TOO_MANY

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
# Bytes of a frame that are read: radio header, addresses, and of a beacon up to its channel,
# which on 5 GHz stands far behind.
_HEAD = 512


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
    beacons: Dict[str, dict] = field(default_factory=dict)      # see OwnBeacons.result
    counting: str = ""                                          # how they were counted
    recorded: Optional[Tuple[float, float]] = None              # first and last frame, epoch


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


def _channel(dev: dict) -> str:
    """The channel an access point names in its beacons. Kismet's own field is the one that the
    receiver was tuned to when it caught the last frame, often a neighbour of the real one."""
    named = str(_record(dev, "dot11.device.last_beaconed_ssid_record").get(
        "dot11.advertisedssid.channel") or "").strip()
    return named if named.isascii() and named.isdigit() and int(named) else \
        str(_dev_get(dev, "channel", "kismet.device.base.channel"))


def parse_kismetdb(path, *, scope=(), own: Optional[Mapping[str, Optional[int]]] = None,
                   max_records: int = 5000) -> KismetResult:
    """Read a kismetdb file into a :class:`KismetResult`. Never raises on a
    malformed/absent DB — returns whatever was readable. ``own``: the own access points and
    their channels, whose beacons are to be counted."""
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
        count = OwnBeacons(own or {})
        res.deauth = _read_frames(conn, count)
        res.recorded = count.recorded
        res.beacons = count.result(_sources(conn))
        res.counting = count.how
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
            "type": dtype, "channel": _channel(dev),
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


def _read_frames(conn, count: "OwnBeacons") -> Dict[str, deauth.Verdict]:
    """Who sent the recorded disconnect frames; {} without a recording of the frames. The same
    pass hands every frame to ``count``: a file of a long scan takes seconds to read."""
    if not {"ts_sec", "dlt", "packet"} <= (cols := _columns(conn, "packets")):
        return {}
    if not {"ts_usec", "frequency"} <= cols:
        count.forget()                               # when, or on which channel: not known

    def column(name: str, without: str) -> str:
        return name if name in cols else without

    def frames() -> Iterator[tuple]:
        for sec, usec, signal, dlt, packet, khz, error in rows:
            at = sec + (usec or 0) / 1e6
            if not error:                            # one that arrived damaged proves nothing
                count.feed(at, khz, signal, dlt, packet)
            yield at, signal, dlt, packet
    try:
        rows = conn.execute(
            f"SELECT ts_sec, {column('ts_usec', '0')}, {column('signal', 'NULL')}, dlt, "
            f"substr(packet, 1, {_HEAD}), {column('frequency', 'NULL')}, {column('error', '0')} "
            f"FROM packets ORDER BY ts_sec, 2 LIMIT {_MAX_PACKETS}")
        return deauth.judge(frames())
    except (sqlite3.Error, TypeError, ValueError) as e:
        log.warning("kismetdb: the recorded frames could not be read: %s", e)
        return {}


class Source(NamedTuple):
    """One of Kismet's adapters: the channels between which it changed (one that it visits more
    often is there more often), and whether it did change."""
    hops: List[str] = []
    hopping: bool = True


def _sources(conn) -> List[Source]:
    """All of them: one can be for 2.4 GHz and another one for 5."""
    try:
        rows = conn.execute("SELECT json FROM datasources").fetchall()
    except sqlite3.Error:
        rows = []
    out = []
    for source in map(_loads, (r[0] for r in rows)):
        hops = source.get("kismet.datasource.hop_channels")
        out.append(Source([str(h) for h in hops] if isinstance(hops, list) else [],
                          bool(source.get("kismet.datasource.hopping", True))))
    return out or [Source()]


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


# --------------------------------------------------------------------------- #
# how well the adapter heard
# --------------------------------------------------------------------------- #
_UNIT_S = 0.001024          # beacon intervals are counted in this
_USUAL = 100                # of these units between two beacons
_VISIT_S = 0.25             # Kismet stays 0.2 s on a channel and is away for at least 0.8 s
_ENOUGH = 30                # beacons that were due; a share of fewer is worth nothing
_STALLED_S = 20.0           # frames go on, beacons of anybody do not: that is the adapter


def _beacon(dlt: int, packet: bytes) -> Optional[Tuple[str, int, Optional[int]]]:
    """(sender, interval, the channel it names) of a beacon, else None. On 5 GHz the channel
    stands in the field about 802.11n (61), the one of its own (3) is mostly missing."""
    if dlt == deauth.DLT_RADIOTAP and len(packet) >= 4:
        packet = packet[struct.unpack_from("<H", packet, 2)[0]:]
    elif dlt != deauth.DLT_RAW:
        return None
    if len(packet) < 36 or packet[0] != 0x80:
        return None
    interval, channel, at = struct.unpack_from("<H", packet, 32)[0], None, 36
    while at + 3 <= len(packet):
        kind, size = packet[at], packet[at + 1]
        if kind == 3 and size == 1:
            channel = packet[at + 2]
            break
        if kind == 61 and size:
            channel = packet[at + 2]
        at += 2 + size
    return (":".join(f"{b:02X}" for b in packet[10:16]),
            interval if 20 <= interval <= 1000 else _USUAL, channel)


def _between(mine: Sequence[float], others: Sequence[float], interval_s: float,
             gap: float) -> Tuple[int, float]:
    """(heard, due) of the beacons at ``mine`` within the visits that ``others`` prove."""
    heard, due, i = 0, 0.0, 0
    while i < len(others):
        j = i
        while j + 1 < len(others) and others[j + 1] - others[j] <= gap:
            j += 1
        a, b, i = others[i], others[j], j + 1
        got = bisect_right(mine, b) - bisect_left(mine, a)
        if mine:                                     # the nearest one heard gives the rhythm
            near = bisect_left(mine, a)
            ref = min(mine[max(0, near - 1):near + 1], key=lambda t: abs(t - a))
            fit = math.floor((b - ref) / interval_s) - math.ceil((a - ref) / interval_s) + 1
        else:
            fit = (b - a) / interval_s
        heard, due = heard + got, due + fit
    return heard, due


def _hop_channel(entry: str) -> Optional[int]:
    """6 of "6", "6HT40+", "6HT40-"."""
    number = re.match(r"\d{1,3}(?!\d)", entry)
    return int(number[0]) if number else None


class OwnBeacons:
    """How many beacons of the own access points did the adapter hear while it was on their
    channel? It hops, so the time it spent there has to be found first. Two frames of OTHER
    senders on that channel, a quarter of a second apart at most, prove that it was there in
    between, and every beacon due between them should have been heard. The own beacons must not
    serve as that proof: a visit would then be found only where one was heard, and the most
    deaf adapter would hear 100 of 100. On a quiet channel, where the others prove too little,
    the time comes from Kismet's list of channels, which does not know what a change costs."""

    def __init__(self, own: Mapping[str, Optional[int]]) -> None:
        self._own = {mac_key(bssid): channel for bssid, channel in own.items()}
        self._air: Dict[int, List[Tuple[float, str]]] = defaultdict(list)     # by MHz
        self._mine: Dict[str, List[Tuple[float, int, Optional[int]]]] = defaultdict(list)
        self._said: Dict[str, Counter] = defaultdict(Counter)    # (interval, channel)
        self._frames = 0
        self._last_beacon: Optional[float] = None                # of anybody
        self.recorded: Optional[Tuple[float, float]] = None
        self.how = ""

    def forget(self) -> None:
        """Nothing can be counted in this recording."""
        self._own = {}

    def feed(self, at: float, khz, signal, dlt, packet) -> None:
        """One frame; they come in the order of time."""
        self.recorded = (self.recorded or (at, at))[0], at
        if not self._own:
            return
        self._frames += 1
        mhz = round(khz / 1000) if isinstance(khz, (int, float)) and 0 < khz < 1e8 else 0
        beacon = _beacon(dlt, packet) if isinstance(packet, bytes) else None
        sender = ""
        if beacon:
            self._last_beacon = at
            if beacon[0] in self._own:
                sender = beacon[0]
                self._mine[sender].append((at, mhz, signal))
                self._said[sender][beacon[1:]] += 1
        self._air[mhz].append((at, sender))

    def result(self, sources: Sequence[Source]) -> Dict[str, dict]:
        """``{BSSID: {"channel", "heard", "wanted", "seconds" (on that channel, about),
        "signal", "about" (True: from the list of channels alone)}}``. An access point about
        which the recording is too short is not in it: that is not the same as 0."""
        if not self.recorded or self._last_beacon is None:
            return {}
        begin, end = self.recorded
        if end - self._last_beacon > _STALLED_S:
            end = self._last_beacon
        out, told = {}, []
        for bssid, channel in self._own.items():
            said = self._said[bssid].most_common(1)
            interval, named = said[0][0] if said else (_USUAL, None)
            channel = named or channel
            if bands.valid(channel):
                there = [(n, len(s.hops)) for s in sources if s.hopping
                         and (n := sum(1 for h in s.hops if _hop_channel(h) == channel))]
                hopping = bool(there) or all(s.hopping for s in sources)
                row, way = self._count(bssid, channel, interval * _UNIT_S, begin, end, hopping,
                                       min(1.0, sum(n / of for n, of in there)))
                out.update({bssid: row} if row else {})
                visits = sum(n for n, _ in there)
                told.append(f"own access point on channel {channel} ({visits} of "
                            f"{sum(of for _, of in there) or sum(len(s.hops) for s in sources)} "
                            f"entries of the list): beacons in each tenth {self._tenths(bssid)}, "
                            + (f"{row['heard']} of {row['wanted']} {way}" if row else
                               "not counted"))
        self.how = (f"{self._frames} frames in {end - begin:.0f} s; " + "; ".join(told[:4])
                    if told else "")
        return out

    def _count(self, bssid: str, channel: int, interval_s: float, begin: float, end: float,
               hopping: bool, part: float) -> Tuple[Optional[dict], str]:
        """The row of one access point, and by which way it was counted."""
        mhz = bands.mhz(channel)
        mine = [(at, dbm) for at, on, dbm in self._mine[bssid] if on == mhz]
        others = [at for at, who in self._air.get(mhz, ()) if who != bssid and at <= end]
        if not hopping:
            part = 1.0 if mhz in self._air else 0.0  # it stood still, here or elsewhere
        heard, due = _between([at for at, _ in mine], others, interval_s,
                              _VISIT_S if hopping else math.inf)
        way = "between other frames"
        if due < _ENOUGH:
            way = "by the list of channels" if hopping else "in the whole time"
            heard, due = len(mine), part * (end - begin) / interval_s
        if due < _ENOUGH or heard > TOO_MANY * due + 3:
            return None, way                         # too short, or two senders use the address
        due = max(heard, round(due))
        strengths = [dbm for _, dbm in mine if isinstance(dbm, (int, float)) and dbm < 0]
        return {"channel": channel, "heard": heard, "wanted": due,
                "seconds": round(part * (end - begin)) or round(due * interval_s),
                "signal": round(median(strengths)) if strengths else None,
                "about": way == "by the list of channels"}, way

    def _tenths(self, bssid: str) -> str:
        """For the log: does the adapter hand over beacons until the end? Nobody has looked at
        a real recording yet."""
        begin, end = self.recorded
        n = Counter(min(9, int(10 * (at - begin) / ((end - begin) or 1)))
                    for at, _, _ in self._mine[bssid])
        return " ".join(str(n[i]) for i in range(10))
