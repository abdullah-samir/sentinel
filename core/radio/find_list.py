# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Whom Find it may look for, by which address and on which channel, and which places are
written down.

Only devices of the address book that are here, no phones and no made-up addresses: a phone
follows its person. The list is made anew only when something it is made of has changed,
because it is asked for every second, day and night.
"""
from __future__ import annotations

import ipaddress
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

from core import bands, device_kinds, device_names
from core.device_kinds import ROUTERS, same_device
from core.radio import find_words as words, known, places, presence, protocol
from core.radio.far_ear import own_channels

MOST = 64
ROSTER_S = 60.0                            # they come every 30 s


def names(d: known.Device) -> Tuple[str, str]:
    """(its name, "" when neither the owner nor the device gave one; what it is)."""
    what = device_kinds.called(d.kind, d.vendor)
    named = d.named or d.name != what
    return device_names.clean(d.name) if named else "", device_names.clean(what)


def _written(config) -> int:
    """When the places were last written down, 0 for never: the time stamp of their file."""
    try:
        return places.path(config).stat().st_mtime_ns
    except OSError:
        return 0


def _number(ip: str) -> Tuple[int, int]:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return 9, 0
    return address.version, int(address)


class FindList:
    def __init__(self, box) -> None:
        self._box = box
        self._made_of: tuple = ()
        self.rows: List[dict] = []                     # the candidates, by name, then address
        self.radios: Dict[str, str] = {}               # device key -> the address to listen to
        self.linked: Set[str] = set()                  # devices whose radio the Pi is connected to
        self.points: Dict[str, int] = {}               # access points: device key -> their channel
        self.places: List[dict] = []                   # by place, then name
        self.used: List[str] = []                      # different places, the newest first

    def place_of(self, key: str) -> str:
        return next((p["place"] for p in self.places if p["key"] == key), "")

    def renew(self) -> None:
        self._made_of = ()

    def refresh(self) -> None:
        book, home, heard = self._box.known(), self._box.home(), self._box.presence
        mono, listening = self._box.mono(), self._listening()
        made_of = (book, home, heard.at, listening, _written(self._box.config))
        if self._made_of and made_of[2:] == self._made_of[2:] and all(
                a is b for a, b in zip(made_of[:2], self._made_of)):
            return
        stand = places.places(self._box.config)
        on_air = any(d.air for d in book.devices)
        rows, radios, linked, points, placed = [], {}, set(), {}, []
        for d in book.devices:                         # the ones seen last come first
            name, what = names(d)
            place = stand.get(d.key)
            if place and d.here is not False:
                placed.append({"key": d.key, "name": name or d.ip or what, **place})
            if len(rows) >= MOST or self.refusal(d):
                continue
            mac = radios[d.key] = self.radio(d)
            if self.linked_radio(d):
                linked.add(d.key)
            channel = self.channel(d)
            if d.kind in ROUTERS and channel:
                points[d.key] = channel
            seen = heard.seen.get(mac)
            now = seen is not None and mono - seen.last <= presence.WINDOW \
                if listening else None
            if now is False and (channel or self._box.board.channel) not in listening:
                now = None                             # no ear could hear it there
            rows.append({"key": d.key, "name": name, "what": what, "ip": d.ip,
                         "place": place["place"] if place else "", "heard": now,
                         "rssi": seen.rssi if now else None,
                         "cable": on_air and d.air is None and seen is None
                         and d.kind not in ROUTERS})
        self.rows = sorted(rows, key=lambda r: (not r["name"], r["name"].casefold(),
                                                _number(r["ip"]), r["key"]))
        self.places = sorted(placed, key=lambda p: (p["place"].casefold(), p["name"].casefold(),
                                                    p["key"]))[:MOST]
        self.radios, self.linked, self.points = radios, linked, points
        self.used, self._made_of = places.used(stand), made_of

    def _listening(self) -> FrozenSet[Optional[int]]:
        """The channels on which an ear listens now, so that silence there says something."""
        heard, mono, board = self._box.presence.ears, self._box.mono(), self._box.board
        far = self._box.ears()["5"]
        on = {"2.4": (bool(board.addition and board.addition.on), board.channel),
              "5": (far.on and far.channel is not None, far.channel)}
        return frozenset(channel for band, (listens, channel) in on.items() if listens
                         and heard[band].at is not None and mono - heard[band].at <= ROSTER_S)

    # --- one device -----------------------------------------------------------
    def refusal(self, d: known.Device) -> str:
        """Why nobody may look for this device, "" when one may."""
        if d.mac in self._box.home().own or d.kind == "appliance":
            return words.NOT_LISTED
        if d.kind == "phone":
            return words.PHONE
        if known.private(d.mac):
            return words.MADE_UP
        return "" if d.here is not False and self.radio(d) else words.NOT_LISTED

    def radio(self, d: known.Device) -> str:
        """The address it sends with, "" when that is not known. Of a router that of a radio on
        2.4 GHz, if there is one: that reaches further, and every ear hears it."""
        if d.kind not in ROUTERS:
            return d.mac
        own = self._points(d)
        return min(own, key=lambda p: (p.low is None, not p.linked)).bssid if own else ""

    def linked_radio(self, d: known.Device) -> bool:
        """Is the Pi connected to a radio of this router, whichever?"""
        link = self._box.home().link
        return bool(link and d.kind in ROUTERS
                    and any(p.bssid == link.bssid for p in self._points(d)))

    def _points(self, d: known.Device) -> List[known.Point]:
        """The radios of this router. They have other addresses than its cable."""
        points = self._box.home().points
        own = [p for p in points.values() if same_device(p.bssid, d.mac, router=True)
               or same_device(d.mac, p.bssid, router=True)]
        if not own and d.mac and d.mac == self._box.home().router[1] and len(points) == 1:
            own = list(points.values())
        return own

    def channel(self, d: known.Device) -> Optional[int]:
        """That of its access point, on either band; None when that is not known. Never what a
        scan noted beside the device: there stands the channel on which a receiver happened to
        be."""
        seen = self._box.presence.seen.get(d.mac)
        ap = self.radio(d) if d.kind in ROUTERS else seen.bssid if seen and seen.bssid \
            else d.air.ap if d.air else ""
        point = self._box.home().points.get(ap)
        return point.channel if point else None

    def own_channels(self) -> List[int]:
        """Of both bands: a device may use either."""
        return sorted({*self._box.home().channels("2.4"), *own_channels(self._box)})

    def heard_on(self, d: known.Device) -> Set[str]:
        """The bands on which this device was heard lately, or by the scan that noted it."""
        seen = self._box.presence.seen.get(d.mac)
        point = self._box.home().points.get(d.air.ap) if d.air else None
        return {*(seen.bands if seen else ()), *((point.band,) if point and point.band else ())}

    def door(self, key: str) -> Tuple[str, Optional[int]]:
        """(address, channel) of the hotspot that this device has surely opened itself, as Side
        doors says; ("", None) when there is none."""
        for door in self._box.view_of("doors").get("doors") or ():
            if door.get("kind") == "hotspot" and door.get("sure") is True \
                    and (door.get("device") or {}).get("key") == key:
                channel = door.get("channel")
                return protocol.address(door.get("bssid")), \
                    channel if bands.valid(channel) else None
        return "", None
