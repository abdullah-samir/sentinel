# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Whose is it? The two answers every radio feature needs.

:func:`known`: the address book. A radio hears only hardware addresses; the scans know which
device each one is, what the owner calls it, and where it stands. Read from the saved runs,
one small digest per file, so asking again costs next to nothing.

:func:`home`: the own network as it is now: its access points, its router, the Pi's own
connection. An access point is the network's own only if its *address* says so: the Pi is or
was connected to it (that needs the password), the settings list it, or it is a radio of the
router or of a scanned access point. Its name says nothing, because an impostor announces the
same one. And a lamp that opens a hotspot of its own is no access point of the network: that
is what the feature "Side doors" is about.

A router has an address for each band, and a channel on each. The numbers tell the bands apart
(``core.bands``); a channel of None means "not known" and nothing else. What the board hears is
2.4 GHz: whoever compares something with *its* channel asks :attr:`Link.low` or :attr:`Point.low`.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple

from core import bands, device_names, vantage
from core.baseline import RunRecord
from core.device_kinds import ROUTERS, called, kind_of, radio_owner, same_device, short_name
from core.oui import is_private_mac, mac_key
from core.provisioning_iface import stable_mac
from core.radio import files, places as _places, protocol, record, settings
from core.schema import NO_TIME, host_assets, is_up, moment, run_end, run_networks
from core.state import default_route_iface
from core.this_device import own_macs, router as _router

log = logging.getLogger("sentinel.radio")

RUNS_MAX = 300                             # the newest files that are read
POINT_DAYS = 60                            # how long an own access point is remembered
_WHOLE = 28                                # a scan of at least so big a network asked them all


def private(mac) -> bool:
    """An address that a phone or laptop makes up, a new one for every network."""
    return is_private_mac(mac)


# --------------------------------------------------------------------------- #
# the address book
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Heard:
    """What the newest scan that heard a device on Wi-Fi noted."""
    at: float
    ap: str = ""                           # the access point it was connected to
    rssi: Optional[int] = None
    by: str = ""                           # the program that heard it


@dataclass(frozen=True)
class Device:
    key: str                               # as in the inventory: its MAC, else its address
    mac: str = ""                          # upper case, "" when no scan has learned it
    ip: str = ""                           # the last one it had
    name: str = ""                         # what to call it; never empty
    kind: str = "unknown"                  # a key of core.device_kinds.KINDS
    vendor: str = ""
    place: str = ""                        # where its owner says it stands
    first_seen: float = 0.0                # epoch of the first saved scan that found it
    last_seen: float = 0.0                 # ... and of the last one
    in_last_run: bool = False              # the newest finished scan that found hosts had it
    answered: Optional[bool] = None        # it answered the scan that saw it last; False: it
    #                                        was only overheard; None: that scan did not say
    named: bool = False                    # the name was given by the owner
    here: Optional[bool] = None            # was it found behind the router we are behind now?
    #                                        None: that scan did not say. The box is portable
    air: Optional[Heard] = None
    net: str = ""                          # the hardware address of the router behind which that scan was


@dataclass(frozen=True)
class Known:
    devices: Tuple[Device, ...] = ()       # the ones seen last come first
    # {"id", "at", "end"} of the newest finished run that found hosts, and of the newest one
    # that asked the whole own network; {} when there is none
    newest: Mapping[str, object] = field(default_factory=dict)
    census: Mapping[str, object] = field(default_factory=dict)
    radios: Tuple[Tuple[str, str, Optional[int], str], ...] = ()     # (BSSID, name, channel,
    #                                        "router" or "through"): access points of this
    #                                        network, as earlier runs found them
    ready: bool = False                    # False: not read yet, so it says nothing at all
    # BSSID -> (when, channel) of the newest run that heard on which channel it is
    channels: Mapping[str, Tuple[float, int]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        by = {"_mac": {}, "_ip": {}, "_key": {}, "_near": {}}
        for d in self.devices:
            by["_key"].setdefault(d.key, d)
            if d.ip:
                by["_ip"].setdefault(d.ip, d)
            if d.mac:
                by["_mac"].setdefault(d.mac, d)
                by["_near"].setdefault(d.mac[3:14], []).append(d)
        for name, value in by.items():
            object.__setattr__(self, name, value)

    def exact(self, mac) -> Optional[Device]:
        """The device with exactly this address."""
        return self._mac.get(mac_key(mac))

    def by_mac(self, mac) -> Optional[Device]:
        """The device with this address, or the one whose other radio it most likely is. The
        second is a guess: never use it to decide whether a device is new."""
        mac = mac_key(mac)
        found = self._mac.get(mac)
        if found or not mac:
            return found
        near = self._near.get(mac[3:14], ())
        return self._key.get(radio_owner(mac, [(d.key, d.mac) for d in near],
                                         [d.key for d in near if d.kind in ROUTERS]))

    def by_ip(self, ip) -> Optional[Device]:
        return self._ip.get(str(ip or ""))

    def by_key(self, key) -> Optional[Device]:
        return self._key.get(str(key or "").lower())


@dataclass(frozen=True)
class Digest:
    """What one run says about devices, and about the radio features."""
    id: str
    at: float
    end: float = 0.0                       # when it ended; 0 when it did not (yet)
    whole: bool = False                    # it asked a whole network, not some addresses
    lan: Tuple[str, str] = ("", "")        # the router then: (address, MAC)
    hosts: Tuple[dict, ...] = ()
    radios: Tuple[Tuple[str, str, Optional[int], str], ...] = ()
    radio: Mapping[str, dict] = field(default_factory=dict)      # stats["radio"]


def _digest(run: dict) -> Digest:
    hosts = {str(a.get("ip")): a for a in host_assets(run) if isinstance(a, dict) and is_up(a)}
    own, _said = vantage.own_addresses(run)
    stats = run.get("stats") if isinstance(run.get("stats"), dict) else {}
    network = stats.get("network") if isinstance(stats.get("network"), dict) else {}
    gateway = str(network.get("gateway") or "")
    shared, rows, radios = device_names.shared_in(hosts), [], {}
    users: Dict[str, set] = {}
    aps = {mac_key(a.get("mac") or a.get("ip")): a for a in run.get("assets") or ()
           if isinstance(a, dict) and a.get("kind") == "wifi_ap"}
    for ip, a in hosts.items():
        if ip in own:
            continue
        mac, vendor = mac_key(a.get("mac")), str(a.get("vendor") or "")
        kind = kind_of(a.get("device_type"), vendor, a.get("open_ports") or (), mac=mac,
                       reasoning=a.get("device_reasoning") or "",
                       confidence=a.get("device_confidence") or "",
                       os_guess=a.get("os_guess") or "", is_gateway=ip == gateway)
        row = {"key": device_names.key_of(ip, a, shared=shared), "ip": ip,
               "mac": "" if mac.lower() in shared else mac, "vendor": vendor, "kind": kind,
               "host": short_name(a.get("hostname")), "air": None, "answered": _answered(a)}
        wifi = (a.get("extra") or {}).get("wifi") if isinstance(a.get("extra"), dict) else None
        if isinstance(wifi, dict):
            ap = mac_key(wifi.get("ap"))
            if wifi.get("role") == "access point":
                if kind in ROUTERS and ap:
                    radios[ap] = "router"
            else:
                row["air"] = (ap, _dbm(wifi.get("signal")), str(wifi.get("seen_by") or ""))
                if ap and row["mac"]:
                    users.setdefault(ap, set()).add(row["key"])
        rows.append(row)
    by_mac = {r["mac"]: r for r in rows if r["mac"]}
    routers = [r["mac"] for r in rows if r["kind"] in ROUTERS and r["mac"]]
    for bssid in aps:
        if any(_beside(bssid, m) for m in routers):
            radios.setdefault(bssid, "router")
    for a in run.get("assets") or ():
        row = by_mac.get(mac_key(a.get("mac"))) if isinstance(a, dict) \
            and a.get("kind") == "wifi_client" else None
        extra = a.get("extra") if row and isinstance(a.get("extra"), dict) else {}
        if row and row["air"] is None:
            row["air"] = (mac_key(extra.get("bssid")), _dbm(a.get("signal")),
                          str(extra.get("observed_by") or ""))
    for ap, devices in users.items():
        if len(devices) >= 2:                  # hosts that answered this scan came through it
            radios.setdefault(ap, "through")
    at, end = moment(run.get("started_at")), moment(run.get("finished_at"))
    gateway_mac = next((r["mac"] for r in rows if r["ip"] == gateway), "")
    return Digest(str(run.get("run_id") or ""), at, end if end != NO_TIME else 0.0,
                  _asked_all(run, network.get("lans")),
                  (gateway, gateway_mac), tuple(rows),
                  tuple((b, protocol.text((aps.get(b) or {}).get("ssid")),
                         _announced(aps.get(b)), how) for b, how in radios.items() if b),
                  record.of(run))


def _answered(asset: dict) -> Optional[bool]:
    """Did it answer the scan (True), or was it only overheard (False)? None: an older run
    that does not say."""
    if asset.get("open_ports"):
        return True
    found = (asset.get("extra") or {}).get("discovery") if isinstance(asset.get("extra"), dict) \
        else None
    said = found.get("confirmed") if isinstance(found, dict) else None
    return said if isinstance(said, bool) else None


def _asked_all(run: dict, lans) -> bool:
    """Did this run look for every device of its network, and come to an end? One that only
    listened, asked a part, or was stopped says nothing about who was not found."""
    if run_end(run)[0] not in ("complete", "") or not RunRecord(run).looked_for_hosts:
        return False
    # Only what it was sent to: the scope that a run declares is what it was allowed to ask.
    asked = [n for n in run_networks({"target": run.get("target")}) if n.version == 4]
    own = []
    for lan in lans if isinstance(lans, list) else ():
        try:
            own.append(ipaddress.ip_network(str(lan)))
        except ValueError:
            continue
    if not own:                                # an older run does not name its network
        return any(n.prefixlen <= _WHOLE for n in asked)
    return all(any(lan.version == 4 and lan.subnet_of(n) for n in asked) for lan in own)


def _dbm(value) -> Optional[int]:
    try:
        return protocol.strength(int(str(value).strip()))
    except ValueError:
        return None


def _announced(ap: Optional[dict]) -> Optional[int]:
    """An access point's channel, but only from airodump-ng or an ordinary search: Kismet stores
    the one on which it caught the last frame, which is often a neighbour of the real one."""
    extra = ap.get("extra") if ap and isinstance(ap.get("extra"), dict) else {}
    text = str((ap or {}).get("channel") or "").strip()
    number = int(text) if text.isascii() and text.isdigit() and len(text) < 5 else None
    return number if extra.get("observed_by") in ("airodump-ng", "search") \
        and bands.valid(number) else None


def _beside(radio: str, mac: str) -> bool:
    """Two radios of one router or access point, whichever was counted from."""
    return bool(radio and mac) and (same_device(radio, mac, router=True)
                                    or same_device(mac, radio, router=True))


class _Book:
    """The address book of one installation, with what it has read already."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.digests: Dict[str, Tuple[tuple, Optional[Digest]]] = {}
        self.runs: List[Digest] = []       # the newest first
        self.signature: Optional[tuple] = None
        self.known = Known()

    def read(self, config, router: Tuple[str, str]) -> Known:
        folder = Path(config.results_dir)
        signature = (router, *(_changed(p) for p in (folder, device_names.path(config))),
                     _places.stamp(config))            # a room may have got another name
        with self.lock:
            if signature != self.signature:
                self.runs = self._read(folder)
                self.known = _join(self.runs, device_names.load(config),
                                   _places.places(config), router)
                self.signature = signature
            return self.known

    def _read(self, folder: Path) -> List[Digest]:
        found = []
        try:
            for entry in os.scandir(folder):
                if entry.name.endswith(".json") and not entry.name.startswith((".", "_")):
                    st = entry.stat()
                    found.append((st.st_mtime_ns, st.st_size, entry.path))
        except OSError:
            pass
        found.sort(reverse=True)
        kept = {}
        for mtime, size, path in found[:RUNS_MAX]:
            old = self.digests.get(path)
            if old is None or old[0] != (mtime, size):
                old = ((mtime, size), _load(path))
            kept[path] = old
        self.digests = kept
        runs = [d for _, d in kept.values() if d is not None and d.at != NO_TIME]
        return sorted(runs, key=lambda d: (d.at, d.id), reverse=True)


def _changed(path: Path) -> Optional[int]:
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return None


def _load(path: str) -> Optional[Digest]:
    run = files.read_json(Path(path), limit=64_000_000)
    if not isinstance(run, dict):
        return None
    try:
        return _digest(run)
    except Exception as e:  # noqa: BLE001 - one odd file must not cost the address book
        log.debug("a scan result does not fit the address book (%s): %s", type(e).__name__, path)
        return None


def _same_lan(then: Tuple[str, str], now: Tuple[str, str]) -> Optional[bool]:
    if not then[0] or not now[0]:
        return None
    return then[1] == now[1] if then[1] and now[1] else then[0] == now[0]


def _join(runs: Sequence[Digest], names: Dict[str, str], stand: Dict[str, dict],
          router: Tuple[str, str]) -> Known:
    """One entry per device from the newest run that saw it; what that run did not learn (a
    name, a maker, its radio) comes from an older one."""
    rows: Dict[str, dict] = {}
    done = [r for r in runs if r.hosts and r.end]
    here = [r for r in done if _same_lan(r.lan, router) is not False]
    newest = next(iter(done), None)
    census = next((r for r in here if r.whole), None)
    radios: Dict[str, Tuple[str, str, Optional[int], str]] = {}
    channels: Dict[str, Tuple[float, int]] = {}
    for run in runs:
        if _same_lan(run.lan, router) is not False:
            for bssid, ssid, channel, how in run.radios:
                old = radios.get(bssid, (bssid, "", None, how))
                radios[bssid] = (bssid, old[1] or ssid, old[2] or channel,
                                 "router" if "router" in (old[3], how) else how)
                if channel:
                    channels.setdefault(bssid, (run.at, channel))
        for host in run.hosts:
            row = rows.setdefault(host["key"], {
                "at": run.at, "runs": set(), "here": _same_lan(run.lan, router), **host,
                "air": None, "net": run.lan[1]})
            row["first"] = run.at
            row["runs"].add(run.id)
            if row["air"] is None and host["air"]:
                row["air"] = Heard(run.at, *host["air"])
            for field_, empty in (("host", ""), ("vendor", ""), ("mac", ""), ("kind", "unknown")):
                if row[field_] == empty:
                    row[field_] = host[field_]
    taken = {r["ip"] for r in rows.values() if r["mac"]}
    devices = []
    for key, r in rows.items():
        last = newest is not None and newest.id in r["runs"]
        if not r["mac"] and (r["ip"] in taken or not last):
            continue                       # an address alone says nothing about later days
        name = names.get(key, "")
        devices.append(Device(key, r["mac"], r["ip"], name or r["host"]
                              or called(r["kind"], r["vendor"]), r["kind"], r["vendor"],
                              stand.get(key, {}).get("place", ""), r["first"], r["at"], last,
                              r["answered"], bool(name), r["here"], r["air"], r["net"]))
    devices.sort(key=lambda d: (-d.last_seen, d.name.lower(), d.key))
    return Known(tuple(devices), _about(newest), _about(census), tuple(radios.values()), True,
                 channels)


def _about(run: Optional[Digest]) -> dict:
    return {"id": run.id, "at": run.at, "end": run.end} if run else {}


_books: Dict[str, _Book] = {}
_books_lock = threading.Lock()


def _book(config) -> _Book:
    with _books_lock:
        return _books.setdefault(str(Path(config.root).resolve()), _Book())


def known(config, router: Optional[Tuple[str, str]] = None) -> Known:
    """The address book. The first call reads the saved runs, later ones only what is new.
    ``router`` is for tests: (address, MAC) of the one we are behind now."""
    ip, mac = _router() if router is None else router
    return _book(config).read(config, (ip, mac_key(mac)))


def runs(config) -> List[Digest]:
    """What each saved run says, the newest first."""
    known(config)
    return _book(config).runs


# --------------------------------------------------------------------------- #
# the own network now
# --------------------------------------------------------------------------- #
class _Placed:
    """Something that has a ``channel`` (of 2.4 or 5 GHz) and a frequency, ``mhz``."""
    channel: Optional[int]
    mhz: Optional[int]

    @property
    def band(self) -> Optional[str]:
        """"2.4", "5", or "6" (which has no channel here). None: not known."""
        return bands.band(self.channel) or bands.band(frequency=self.mhz)

    @property
    def low(self) -> Optional[int]:
        """Its channel where the sensor board can hear it, on 2.4 GHz; None: on another band, or
        not known."""
        return protocol.channel(self.channel)

    @property
    def high(self) -> bool:
        """Is it surely where no ear for 2.4 GHz hears it?"""
        return self.band in ("5", "6")


@dataclass(frozen=True)
class Link(_Placed):
    """The Pi's own Wi-Fi connection."""
    iface: str
    bssid: str
    ssid: str = ""
    channel: Optional[int] = None          # on either band; None: not known
    mhz: Optional[int] = None
    signal: Optional[int] = None
    uplink: bool = False                   # it carries the way to the internet


@dataclass(frozen=True)
class Point(_Placed):
    """An access point of the own network: one radio, on one band. ``how`` we know: "linked" (the
    Pi is connected to it now), "marked" (its owner has said so), "listed" (in the
    configuration), "joined" (the Pi was connected before), "router" (a radio of a router or
    access point that was scanned), "through" (devices that answered a scan were connected
    through it)."""
    bssid: str
    ssid: str = ""
    channel: Optional[int] = None          # on either band; None: not known
    how: str = "linked"
    mhz: Optional[int] = None              # only where no channel says it: 6 GHz
    since: float = 0.0                     # epoch: when it was noted here first; 0: long ago
    wps: str = ""                          # the number of the box that it is a radio of, "" when it never said

    @property
    def linked(self) -> bool:
        return self.how == "linked"

    @property
    def why(self) -> str:
        return _WHY.get(self.how, "")


_WHY = {"linked": "The Pi is connected to it.",
        "marked": "You have marked it as yours.",
        "listed": "It is listed in the settings as one of the own access points.",
        "joined": "The Pi has been connected to it before.",
        "router": "Earlier scans found it to be a radio of the router or of an access point in "
                  "this network.",
        "through": "Devices that answered a scan were connected through it."}
_CERTAIN = ("linked", "marked", "listed", "joined", "router")


@dataclass(frozen=True)
class Home:
    """The own network, where the box is now. What it knows of other places is in
    ``elsewhere``. ``link`` is up to half a minute old: good for "which", never for a
    measurement (that is ``core/radio/link.py``)."""
    points: Mapping[str, Point] = field(default_factory=dict)
    names: FrozenSet[str] = frozenset()    # the names the own network goes by
    router: Tuple[str, str] = ("", "")     # (address, MAC)
    own: FrozenSet[str] = frozenset()      # the Pi's hardware addresses
    link: Optional[Link] = None
    ready: bool = False                    # False: not read yet, so it says nothing at all
    elsewhere: FrozenSet[str] = frozenset()    # own access points of other places
    not_mine: FrozenSet[str] = frozenset()     # its owner has said: not one of ours

    def main(self, channel: Optional[int] = None, *, band: str = "") -> Optional[Point]:
        """The one access point to measure how well the own network can be heard on this
        channel, or anywhere on this ``band``: the one the Pi is connected to, else the first
        that is surely ours."""
        here = [p for p in self.points.values() if p.how in _CERTAIN
                and (p.band == band if band else p.channel == channel)]
        return next((p for p in here if p.linked), here[0] if here else None)

    def points_on(self, band: str) -> List[Point]:
        """The own access points on this band: the one the Pi is connected to first, then those
        that are surely ours."""
        return sorted((p for p in self.points.values() if p.band == band),
                      key=lambda p: (not p.linked, p.how not in _CERTAIN))

    def channels(self, band: str) -> Tuple[int, ...]:
        """The channels of the own network on this band, the most important one first. () when
        none is known, which is not the same as "it has none there"."""
        return tuple(dict.fromkeys(p.channel for p in self.points_on(band) if p.channel))

    def tie(self, bssid) -> str:
        """``"own"``: certainly one of the own access points. ``"through"``: devices of ours use
        it. ``"beside"``: its address is next to an own one, so most likely another radio of
        the same box, but an impostor could choose such an address. ``""``: none of these."""
        bssid = mac_key(bssid)
        point = self.points.get(bssid)
        if point is not None:
            return "own" if point.how in _CERTAIN else "through"
        return "beside" if bssid not in self.not_mine and any(
            _beside(bssid, p.bssid) for p in self.points.values()) else ""

    def is_own(self, bssid) -> bool:
        return bool(self.tie(bssid))


# A service's PATH often lacks the folders for administrators.
IW = shutil.which("iw") or "/usr/sbin/iw"


def wifi_ifaces(net: Path = Path("/sys/class/net")) -> List[str]:
    try:
        return sorted(d.name for d in net.iterdir()
                      if (d / "phy80211").exists() or (d / "wireless").exists())
    except OSError:
        return []


def unescape(name: str) -> str:
    """iw prints a network name byte by byte: anything but plain ASCII appears as \\xNN."""
    raw = re.sub(rb"\\x([0-9A-Fa-f]{2})", lambda m: bytes([int(m[1], 16)]),
                 name.encode("utf-8", "replace"))
    return raw.decode("utf-8", "replace")


def parse_link(iface: str, said: str) -> Optional[Link]:
    """What ``iw dev <iface> link`` prints; None when it is not connected."""
    def find(pattern: str) -> str:
        m = re.search(pattern, said or "", re.M)
        return m.group(1) if m else ""
    bssid = mac_key(find(r"^Connected to (\S+)"))
    if not bssid:
        return None
    mhz, signal = find(r"^\s*freq: ([0-9]+)"), find(r"^\s*signal: (-?[0-9]+)")
    return Link(iface, bssid, protocol.text(unescape(find(r"^\s*SSID: (.*)$"))),
                bands.channel(mhz) if mhz else None, int(mhz) if mhz else None,
                protocol.strength(int(signal)) if signal else None)


def links() -> List[Link]:
    """The Pi's Wi-Fi connections, the one with the way to the internet first. Asks the
    kernel; nothing is sent. Takes some hundredths of a second."""
    way, out = default_route_iface(), []
    for iface in wifi_ifaces():
        try:
            p = subprocess.run([IW, "dev", iface, "link"], capture_output=True, text=True,
                               errors="replace", timeout=5, check=False)
        except (OSError, subprocess.SubprocessError):
            continue
        link = parse_link(iface, p.stdout)
        if link:
            out.append(replace(link, uplink=iface == way))
    return sorted(out, key=lambda li: not li.uplink)


def points_path(config) -> Path:
    return files.folder(config) / "points.json"


def _remembered(config, now: float) -> dict:
    """``{"points": {BSSID: {"ssid", "channel", "mhz", "how", "at", "lan", "heard"}}, "uplink":
    MAC}``: the own access points of the last weeks, also when the runs that found them are gone,
    each with the router they belong to; and the adapter that last carried the Pi's connection.
    ``heard``: when the connection or a search has told the channel. Files of before 5 GHz have
    neither this nor ``mhz``, and there an access point on 5 GHz has no channel. ``since``: when it was noted
    first, missing for one that was there before anybody asked; ``wps``: the number of its box."""
    data = files.read_json(points_path(config), {})
    data = data if isinstance(data, dict) else {}
    points = data.get("points") if isinstance(data.get("points"), dict) else {}
    return {"points": {mac_key(b): v for b, v in points.items() if mac_key(b)
                       and isinstance(v, dict) and v.get("how") in _WHY
                       and -86400 < now - files.number(v.get("at"), 0.0) < POINT_DAYS * 86400},
            "uplink": mac_key(data.get("uplink"))}


def uplink_mac(config) -> str:
    """The address of the adapter that carried the Pi's own connection last, "" when unknown.
    Names like wlan0 change at every start."""
    return _remembered(config, time.time())["uplink"]


def learn(config, found: Iterable, now: float, book: Optional[Known] = None,
          router: Optional[Tuple[str, str]] = None) -> List[Point]:
    """What a search (``core.airsearch``, its rows) tells about the own network: the other radios
    of our router and access points, and where they are now. Only the address counts, by the rule
    that holds for scans: it stands beside that of a router of the address book, or was ours
    before. A name alone never makes one ours. Returns those that were recognised; :func:`home`
    knows them from its next call on."""
    ip, mac = _router() if router is None else router
    book = known(config, (ip, mac)) if book is None else book
    mac = mac_key(mac) or (book.by_ip(ip).mac if book.by_ip(ip) else "")
    old = _remembered(config, now)
    points, said, out, new = dict(old["points"]), settings.load(config), [], False
    routers = {mac, *(d.mac for d in book.devices if d.kind in ROUTERS and d.here)} - {""}
    ours = {b: how for b, _ssid, _channel, how in book.radios}
    ours.update((b, v["how"]) for b, v in points.items() if v.get("lan") == mac)
    for row in found if mac else ():
        bssid = mac_key(row.bssid)
        if not bssid or bssid in said.not_mine or not (
                bssid in ours or any(_beside(bssid, m) for m in routers)):
            continue
        before, how = points.get(bssid, {}), ours.get(bssid, "router")
        ssid = protocol.text(row.ssid) or str(before.get("ssid") or "")
        more = _about_it(before, now, getattr(row, "uuid", ""))
        out.append(Point(bssid, ssid, row.channel, how, row.mhz, more.get("since", 0.0), more.get("wps", "")))
        if (before.get("ssid"), before.get("channel"), before.get("mhz"), before.get("wps", "")) != (
                ssid, row.channel, row.mhz, more.get("wps", "")) \
                or now - files.number(before.get("heard"), 0.0) > 86400:
            points[bssid], new = {"ssid": ssid, "channel": row.channel, "mhz": row.mhz, "how": how,
                                  "at": now, "lan": mac, "heard": now, **more}, True
    if new:
        _keep(config, points, old["uplink"])
    return out


def _about_it(before: Mapping[str, object], now: float, wps: str = "") -> dict:
    """What is written once about an access point and then stays: since when it is known here, and the number of
    its box. One that was noted before anybody asked has been here for long."""
    since, wps = files.number(before.get("since")) if before else now, wps or protocol.text(before.get("wps"), 40)
    return {**({} if since is None else {"since": since}), **({"wps": wps} if wps else {})}


def _keep(config, points: Dict[str, dict], uplink: str) -> None:
    try:
        files.write_json(points_path(config), {"points": points, "uplink": uplink}, durable=True)
    except OSError as e:
        log.warning("the own access points could not be remembered: %s", e)


def remember(config, home_: Home, now: float) -> None:
    """Keep the own access points and the adapter of the connection. Writes only when
    something is new, or once a day, to spare the card."""
    old = _remembered(config, now)
    points, new = dict(old["points"]), False
    lan = home_.router[1]
    for bssid, p in home_.points.items():
        how = "joined" if p.linked else p.how
        if how in ("listed", "marked") or not lan:
            continue                           # the settings remember the first two
        before = points.get(bssid, {})
        if before.get("how") == "joined":
            how = "joined"
        if (before.get("ssid"), before.get("channel"), before.get("how"), before.get("lan")) \
                != (p.ssid, p.channel, how, lan) \
                or now - files.number(before.get("at"), 0.0) > 86400:
            points[bssid], new = {
                "ssid": p.ssid, "channel": p.channel, "mhz": bands.mhz(p.channel) or p.mhz,
                "how": how, "at": now, "lan": lan,
                "heard": now if p.linked else files.number(before.get("heard"), 0.0), **_about_it(before, now)}, True
    uplink = old["uplink"]
    if home_.link and home_.link.uplink:
        uplink = stable_mac(home_.link.iface).upper() or uplink
    if new or uplink != old["uplink"]:
        _keep(config, points, uplink)


def _place(kept: dict) -> Tuple[Optional[int], Optional[int]]:
    """(channel, MHz where no channel says it) of a remembered access point."""
    channel, mhz = kept.get("channel"), protocol.whole(kept.get("mhz"))
    return (channel, None) if bands.valid(channel) else (bands.channel(mhz), mhz)


def home(config, book: Optional[Known] = None, *, now: Optional[float] = None,
         links_: Optional[List[Link]] = None, router: Optional[Tuple[str, str]] = None,
         own: Optional[Iterable[str]] = None) -> Home:
    """The own network as it is now. The last four arguments are for tests."""
    now = time.time() if now is None else now
    ip, mac = _router() if router is None else router
    book = known(config, (ip, mac)) if book is None else book
    connected = links() if links_ is None else links_
    if not mac and ip:
        device = book.by_ip(ip)
        mac = device.mac if device else ""
    points: Dict[str, Point] = {}
    names, said = set(), settings.load(config)

    def add(how: str, bssid: str, ssid: str = "", channel: Optional[int] = None,
            mhz: Optional[int] = None) -> None:
        if bssid in said.not_mine:
            return
        old = points.get(bssid)
        if bssid:                              # the surest way to know it comes first
            points[bssid] = Point(bssid, ssid, channel, how, mhz) if old is None else \
                replace(old, ssid=old.ssid or ssid, channel=old.channel or channel,
                        mhz=old.mhz or mhz)
        if ssid and how != "through":
            names.add(ssid)

    for link in connected:
        add("linked", link.bssid, link.ssid, link.channel, None if link.channel else link.mhz)
    for bssid in said.mine:
        add("marked", bssid)
    for entry in str(getattr(config, "wifi_own_networks", "") or "").split(","):
        if mac_key(entry):
            add("listed", mac_key(entry))
        elif protocol.text(entry.strip()):
            names.add(protocol.text(entry.strip()))
    mac, before = mac_key(mac), _remembered(config, now)["points"]
    known_before = [(str(v["how"]), b, protocol.text(v.get("ssid")),
                     *_place(v))
                    for b, v in before.items() if not mac or v.get("lan") == mac]
    from_runs = [(how, b, ssid, channel, None) for b, ssid, channel, how in book.radios]
    for how in ("joined", "router", "through"):
        for row in (*from_runs, *known_before):
            if row[0] == how:
                add(*row)
    # Routers move. Of what a run has heard and what a search or the connection has told since
    # then, the later one is true.
    for b, v in before.items():
        channel, _mhz = _place(v)
        if b in points and not points[b].linked and channel \
                and files.number(v.get("heard"), 0.0) > book.channels.get(b, (0.0, 0))[0]:
            points[b] = replace(points[b], channel=channel, mhz=None)
    for b, p in points.items():
        v = before.get(b)                      # what is not written down yet has just been found
        since = files.number(v.get("since"), 0.0) if v else 0.0 if p.how in ("marked", "listed") else now
        points[b] = replace(p, since=since, wps=protocol.text(v.get("wps"), 40) if v else "")
    return Home(points, frozenset(names), (ip, mac),
                frozenset(own_macs() if own is None else own),
                connected[0] if connected else None, True,
                frozenset(before) - frozenset(points), frozenset(said.not_mine))
