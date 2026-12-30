# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Side doors: whose hotspot is this, is it open, and is the device still in the network?

Pure functions; nothing raises on odd input. The live part and the scan module give them the
same things: what was heard (``Spot``, ``Heard``), the address book (``core.radio.known``:
``Device``) and the own network (``Home``).

Address, name and "open" of a hotspot all come out of its own beacon, and its sender chooses
them. So alone they only make a door "probably" ours. It is surely ours when somebody looked
for the device in the network at that time, and it was not there.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from core import bands
from core.oui import mac_key
from core.radio import files, protocol

FORMER = 30 * 86400.0      # not found by a scan for so long: it may be somebody else's by now
FEW_FRAMES = 3             # fewer are a failed login, not a connection
MANY = 3                   # so many of our devices on one access point: then it is ours, too
APART = 20                 # dB; a device and its own hotspot are equally strong (real: 0 to 4)
PEOPLE = ("phone", "computer", "unknown", "")      # where they go is nobody's business
THERE = {"joined", "answers", "answered"}  # signs that the device is in the own network
LEVELS = ("bad", "warn", "note")           # of a door, the worst first
NETWORK = ("router", "access_point", "switch", "appliance")      # a network is their job
# A name that many devices have does not tell which one it is.
_PLAIN = frozenset("""esp esp32 esp8266 espressif esphome wled tasmota shelly sonoff tuya
    smartlife device host light lamp plug switch socket sensor camera printer speaker phone
    android iphone galaxy laptop desktop computer server router gateway repeater extender home
    house room fallback hotspot setup config direct wifi wlan network guest smart""".split())


@dataclass(frozen=True, slots=True)
class Spot:
    """An access point as it was heard. ``channel``: the one its beacon names, 0 = not known (on
    2.4 GHz never Kismet's, which is only where it caught a frame, maybe three channels away).
    ``open``: None = not known. ``searched``: an adapter that only looks for networks found it."""
    bssid: str
    ssid: str = ""
    channel: int = 0
    open: Optional[bool] = None
    rssi: Optional[int] = None
    beacon: bool = True                    # it announced itself; False: only traffic of it
    at: float = 0.0
    searched: bool = False


@dataclass(frozen=True, slots=True)
class Heard:
    """A station. ``joined``: the access point it exchanged data with, "" when it was only
    heard looking for one. ``frames``: None = the ear does not say. ``band``: where that was, ""
    when nobody wrote it down."""
    mac: str
    joined: str = ""
    frames: Optional[int] = None
    rssi: Optional[int] = None
    band: str = ""


@dataclass(frozen=True, slots=True)
class Door:
    kind: str                              # hotspot | elsewhere
    device: Optional[object]               # None when the address fits several: ``one_of``
    spot: Spot
    sure: bool = False
    where: str = "unknown"                 # left | back | beside | unknown (in our network?)
    imitated: bool = False                 # the signs contradict each other: rather a copy
    signs: Tuple[str, ...] = ()
    one_of: Tuple[object, ...] = ()
    users: int = 0                         # stations connected to this hotspot
    former: bool = False

    @property
    def level(self) -> str:
        """bad = do something now, warn = look after it, note = good to know."""
        if self.kind == "elsewhere" or self.where == "back":
            return "note"
        if getattr(self.device, "kind", "") in PEOPLE[:2]:         # somebody shares the internet
            return "note"
        if self.spot.open:
            return "bad" if self.sure and not self.former else "warn"
        return "warn" if self.imitated or self.where == "left" and self.sure else "note"


# --------------------------------------------------------------------------- the address
def octets(mac) -> Tuple[int, ...]:
    """The six numbers of a device's address, () for anything else (also for groups)."""
    return _octets(mac) if isinstance(mac, str) else ()


@lru_cache(maxsize=4096)                   # the same addresses come with every roster
def _octets(mac: str) -> Tuple[int, ...]:
    parts = mac.split(":")
    try:
        nums = tuple(int(p, 16) for p in parts if len(p) == 2)
    except ValueError:
        return ()
    return nums if len(nums) == len(parts) == 6 and any(nums) and not nums[0] & 1 else ()


def address_rule(radio, mac) -> str:
    """How a hotspot's address follows from the device's own one, "" when it does not.

    next    last number + 1: the ESP32 family (base address + 1)
    marked  first number + 2, the rest equal: ESP8266, second interfaces under Linux
    before  an odd last number - 1: Beken chips turn the lowest bit round
    same    the very same address: a device that switches its only radio over
    """
    a, b = octets(radio), octets(mac)
    if not a or not b or a[1:5] != b[1:5]:
        return ""
    if a[5] == b[5]:
        return "same" if a == b else "marked" if a[0] == b[0] | 2 else ""
    if a[0] != b[0]:
        return ""
    return "next" if a[5] == b[5] + 1 else "before" if b[5] & 1 and a[5] == b[5] - 1 else ""


def _espressif(device) -> bool:
    return "espressif" in str(getattr(device, "vendor", "") or "").lower()


def exact(rule: str, device) -> bool:
    """Can only this device have made this address? Yes when it is made from the whole own one,
    and where the maker gives every chip a block of numbers (Espressif; its own is even). Else
    the next number may be the next unit out of the same box. The very same address is no
    proof either: the hotspot of a Beken chip has the address of its neighbour from the box."""
    return rule == "marked" or (
        rule == "next" and _espressif(device) and not octets(device.mac)[5] & 1)


# --------------------------------------------------------------------------- the name
def _letters(text) -> str:
    return "".join(c for c in str(text or "").casefold() if c.isalnum())


def name_fits(ssid, device) -> bool:
    """Is the hotspot named like the device, or does its name end like the device's address?"""
    said = _letters(ssid)
    if not said:
        return False
    first = str(getattr(device, "name", "") or "").split(".")[0]
    words = {w for w in re.split(r"[\W_]+", first.casefold()) if w}
    if len(_letters(first)) >= 4 and not words <= _PLAIN and _letters(first) in said:
        return True
    tail = _letters(getattr(device, "mac", ""))[-6:]
    return len(tail) == 6 and (tail in said or said.endswith(tail[-4:]))


# --------------------------------------------------------------------------- is it there?
def presence(device, heard: Sequence[Heard], home,
             answered: Optional[Mapping[str, bool]] = None,
             asked: Optional[Mapping[str, bool]] = None) -> Tuple[Optional[bool], str]:
    """Is the device in the own network now? (True | False | None = nobody looked, the sign).
    ``asked``: who was asked in this moment, and did it answer; ``answered``: whom the host
    search of this scan asked, which may be hours ago, and did it answer. Who is in neither was
    not asked."""
    mac = device.mac
    mine = [h for h in heard if h.mac == mac]
    if any(h.joined and home.tie(h.joined) for h in mine):
        return True, "joined"                  # in the very look that heard the hotspot
    if asked and mac in asked:
        return bool(asked[mac]), "answers" if asked[mac] else "silent"
    if (answered or {}).get(mac) is False:
        return False, "missing"
    if (answered or {}).get(mac):              # connected devices look around, too
        return None, "answered"
    return (False, "searching") if mine and not any(h.joined for h in mine) else (None, "")


def tied(spots: Iterable[Spot], home) -> Set[str]:
    """The addresses of those that belong to the own network."""
    near = {octets(b)[1:5] for b in home.points}       # asking home is slow, so only for these
    return {s.bssid for s in spots if octets(s.bssid)[1:5] in near and home.tie(s.bssid)}


def own_channels(spots: Iterable[Spot], own: Set[str], home) -> Set[Optional[int]]:
    """The channels of the own access points: as heard in this look, else as remembered (a
    router moves at night, and then an old number would prove nonsense). None = not known."""
    now = {s.bssid: s.channel for s in spots if s.channel and s.bssid in own}
    return {now.get(b, p.channel) for b, p in home.points.items()} | set(now.values())


def cannot_be_both(device, spot: Spot, channels: Set[Optional[int]]) -> bool:
    """A small chip has one radio, and one radio has one channel: while it is connected to an
    access point, its own hotspot is on that channel too. Is this one on another? Where the
    own network is on both bands, nobody can say it: a bigger device has a radio for each."""
    return bool(spot.channel and channels
                and {bands.band(c) for c in channels} == {bands.band(spot.channel)}
                and spot.channel not in channels
                and (_espressif(device) or getattr(device, "kind", "") == "smart_device"))


def far_apart(device, spot: Spot, heard: Sequence[Heard]) -> bool:
    """Are the device and the hotspot, heard in the same look, so differently strong that they
    must stand in two places? The one thing about a beacon that its sender cannot choose. Only
    what one ear heard on one band can be compared: 5 GHz is weaker in the same place."""
    if spot.searched or spot.rssi is None:
        return False
    here = bands.band(spot.channel)
    own = [abs(spot.rssi - h.rssi) for h in heard if h.mac == device.mac and h.rssi is not None
           and (not h.band or not here or h.band == here)]
    return bool(own) and min(own) >= APART


# --------------------------------------------------------------------------- the doors
Index = Dict[Tuple[int, ...], List[object]]


def index(devices: Iterable) -> Index:
    """The address book by the four middle numbers, which no rule changes. Make it once per
    ``Known``: a roster comes every 30 seconds, and reading 300 addresses takes a millisecond."""
    out: Index = {}
    for d in devices:
        if octets(d.mac) and d.kind not in NETWORK and getattr(d, "here", None) is not False:
            out.setdefault(octets(d.mac)[1:5], []).append(d)
    return out


def hotspots(spots: Sequence[Spot], heard: Sequence[Heard], book: Index, home,
             answered: Optional[Mapping[str, bool]] = None,
             asked: Optional[Mapping[str, bool]] = None,
             now: float = 0.0) -> Tuple[List[Door], int]:
    """(the hotspots of our devices, how many access points belong to others)."""
    doors: List[Door] = []
    others, own = 0, tied(spots, home)
    channels = own_channels(spots, own, home)
    for spot in spots:
        middle = octets(spot.bssid)[1:5]
        if not middle or not spot.beacon or spot.bssid in home.own or spot.bssid in own:
            continue
        fits = [(d, rule, *presence(d, heard, home, answered, asked))
                for d in book.get(middle, ()) if (rule := address_rule(spot.bssid, d.mac))]
        # An address that a device uses in our network now is not its hotspot's as well: that
        # is the next unit out of the same box.
        fits = [f for f in fits if not (f[1] == "same" and f[2])]
        if not fits or spot.ssid in home.names:    # our name: a case for "Alarm with proof"
            others += 1
            continue
        users = len({h.mac for h in heard if h.joined == spot.bssid})
        fits = _the_one(fits, spot)
        if len(fits) == 1:
            doors.append(_door(spot, *fits[0], heard, channels, users, now))
        else:
            doors.append(Door("hotspot", None, spot, signs=(fits[0][1],), users=users,
                              where="beside" if all(f[2] for f in fits) else "unknown",
                              one_of=tuple(f[0] for f in fits)))
    doors.sort(key=lambda x: (LEVELS.index(x.level), x.spot.bssid))
    return doors, others


def _the_one(fits: list, spot: Spot) -> list:
    """Units out of one box have neighbouring addresses, so one hotspot can fit two of them:
    the one with the exact address, the one it is named after, or the one that is gone."""
    for few in ([f for f in fits if exact(f[1], f[0]) and f[1] != "same"],
                [f for f in fits if name_fits(spot.ssid, f[0])],
                [f for f in fits if f[2] is False]):
        if len(few) == 1:
            return few
    return fits


def _door(spot: Spot, device, rule: str, here: Optional[bool], sign: str,
          heard: Sequence[Heard], channels: Set[Optional[int]], users: int, now: float) -> Door:
    named = name_fits(spot.ssid, device)
    other_channel = cannot_be_both(device, spot, channels)
    apart = far_apart(device, spot, heard)
    beside = bool(here) or str(spot.ssid).startswith("DIRECT-")      # Wi-Fi Direct: no loss
    # Heard connected in the same look, that is a contradiction. Asked later, it is just back.
    back = here and other_channel and sign != "joined"
    last = float(getattr(device, "last_seen", 0) or 0)
    return Door(
        "hotspot", device, spot,
        sure=here is False and not beside and not apart and (exact(rule, device) or named),
        where="back" if back else "beside" if beside else
        "left" if here is False or other_channel else "unknown",
        imitated=apart or sign == "joined" and other_channel,
        signs=tuple(filter(None, (rule, "named" if named else "", sign,
                                  "channel" if other_channel else "",
                                  "strength" if apart else ""))),
        users=users, former=bool(now and last and now - last > FORMER and not here))


def elsewhere(spots: Iterable[Spot], heard: Sequence[Heard], devices: Iterable, home,
              answered: Iterable[str] = ()) -> Tuple[List[Door], Dict[str, int]]:
    """(our things that use somebody else's access point, {access point: how many of ours are
    on it} for one that is more likely ours, only nobody has told us). Phones and computers
    only when their owner gave them a name. What answered in our network is not elsewhere, by
    whatever way it came."""
    known = {s.bssid: s for s in spots if s.beacon and s.ssid}
    book = {d.mac: d for d in devices if d.mac and getattr(d, "here", None) is not False}
    there, users = set(answered), {}
    for h in heard:
        if h.mac in book and h.joined and home.points and not home.tie(h.joined) \
                and h.joined not in home.own and (h.frames is None or h.frames >= FEW_FRAMES):
            users.setdefault(h.joined, set()).add(h.mac)
    doors: List[Door] = []
    ours: Dict[str, int] = {}
    for point, macs in users.items():
        spot = known.get(point)
        # Whoever answers in our network came through this access point: it leads there. Only
        # its owner can say that it is not ours all the same.
        if point not in home.not_mine and (
                len(macs) >= MANY or macs & there or spot and spot.ssid in home.names):
            ours[point] = len(macs)
        elif spot and not any(address_rule(point, mac) for mac in book):
            doors += [Door("elsewhere", book[m], spot, where="left", signs=("other",))
                      for m in sorted(macs - there) if book[m].kind not in NETWORK and (
                          getattr(book[m], "named", False) or book[m].kind not in PEOPLE)]
    return doors, ours


# --------------------------------------------------------------------------- the records of a scan
def spot_of_asset(asset: Mapping, at: float = 0.0) -> Spot:
    """A ``wifi_ap`` record of a scan. It announced itself when its name is known, when WPA2 or
    WPA3 was read (only a beacon says that) or when beacons were counted. "OPEN" without that
    only means that one unprotected frame was caught; and rows without anything are clients
    that old versions of Kismet's reader took for access points."""
    extra = asset.get("extra") if isinstance(asset.get("extra"), Mapping) else {}
    said = str(asset.get("encryption") or "").upper()
    ssid = protocol.text(asset.get("ssid") or asset.get("hostname"))
    text = str(asset.get("channel") or "")
    counted = files.number(extra.get("beacons"), 0) > 0
    by = extra.get("observed_by")
    beacon = bool(ssid or "WPA2" in said or "WPA3" in said or counted or by == "search")
    # airodump-ng says OPEN after ONE unprotected frame, also of a protected network: there
    # the counted beacons decide, and without a count it is not known.
    loose = said == "OPEN" and (not beacon or not counted and by == "airodump-ng")
    channel = int(text) if re.fullmatch(r"[0-9]{1,3}", text) and bands.valid(int(text)) else 0
    return Spot(mac_key(asset.get("mac")) or mac_key(asset.get("ip")), ssid,
                channel if by != "kismet" or bands.band(channel) == "5" else 0,
                None if not said or loose else said == "OPEN", dbm(asset.get("signal")),
                beacon, at, by == "search")


def dbm(said) -> Optional[int]:
    """The strength in a record of a scan: "-80", and "-1" when it was not measured."""
    text = str(said or "").split(".")[0]
    value = int(text) if re.fullmatch(r"-[0-9]{1,3}", text) else 0
    return value if -120 <= value < -1 else None
