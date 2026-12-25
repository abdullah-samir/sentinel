# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Whom Find it may look for, by which address and on which channel, and which places are
written down.

Only devices of the address book that are here, no phones and no made-up addresses: a phone
follows its person. The list is made anew only when something it is made of has changed,
because it is asked for every second, day and night.
"""
from __future__ import annotations

import ipaddress
from typing import Dict, List, Optional, Tuple

from core import device_kinds, device_names
from core.device_kinds import ROUTERS, same_device
from core.radio import find_words as words, known, places, protocol

MOST = 64
ROSTER_S, HEARD_S = 60.0, 300.0            # rosters come every 30 s; "heard" is five minutes


def names(d: known.Device) -> Tuple[str, str]:
    """(its name, "" when neither the owner nor the device gave one; what it is)."""
    what = device_kinds.called(d.kind, d.vendor)
    named = d.named or d.name != what
    return device_names.clean(d.name) if named else "", device_names.clean(what)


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
        self.places: List[dict] = []                   # by place, then name
        self.used: List[str] = []                      # different places, the newest first

    @property
    def count(self) -> int:
        """How many devices there are, for "3 of 23 have a place": those that can be looked
        for, and the others that have one."""
        return len(self.rows) + sum(p["key"] not in self.radios for p in self.places)

    def place_of(self, key: str) -> str:
        return next((p["place"] for p in self.places if p["key"] == key), "")

    def renew(self) -> None:
        self._made_of = ()

    def refresh(self) -> None:
        book, home, heard = self._box.known(), self._box.home(), self._box.presence
        addition, mono = self._box.board.addition, self._box.mono()
        listening = bool(addition and addition.on) and heard.at is not None \
            and mono - heard.at <= ROSTER_S
        made_of = (book, home, heard.at, listening)
        if self._made_of and all(a is b for a, b in zip(made_of, self._made_of)):
            return
        stand = places.places(self._box.config)
        on_air = any(d.air for d in book.devices)
        rows, radios, placed = [], {}, []
        for d in book.devices:                         # the ones seen last come first
            name, what = names(d)
            place = stand.get(d.key)
            if place and d.here is not False:
                placed.append({"key": d.key, "name": name or d.ip or what, **place})
            if len(rows) >= MOST or self.refusal(d):
                continue
            mac = radios[d.key] = self.radio(d)
            seen = heard.seen.get(mac)
            now = seen is not None and mono - seen.last <= HEARD_S if listening else None
            rows.append({"key": d.key, "name": name, "what": what, "ip": d.ip,
                         "place": place["place"] if place else "", "heard": now,
                         "rssi": seen.rssi if now else None,
                         "cable": on_air and d.air is None and seen is None
                         and d.kind not in ROUTERS})
        self.rows = sorted(rows, key=lambda r: (not r["name"], r["name"].casefold(),
                                                _number(r["ip"]), r["key"]))
        self.places = sorted(placed, key=lambda p: (p["place"].casefold(), p["name"].casefold(),
                                                    p["key"]))[:MOST]
        self.radios, self.used, self._made_of = radios, places.used(stand), made_of

    # --- one device -----------------------------------------------------------
    def refusal(self, d: known.Device) -> str:
        """Why nobody may look for this device, "" when one may."""
        if d.mac in self._box.home().own or d.kind == "appliance":
            return words.NOT_LISTED
        if d.kind == "phone" or known.private(d.mac):
            return words.PHONE
        return "" if d.here is not False and self.radio(d) else words.NOT_LISTED

    def radio(self, d: known.Device) -> str:
        """The address it sends with, "" when that is not known. A router's radios have other
        addresses than its cable."""
        if d.kind not in ROUTERS:
            return d.mac
        points = self._box.home().points
        own = [p for p in points.values() if same_device(p.bssid, d.mac, router=True)
               or same_device(d.mac, p.bssid, router=True)]
        if not own and d.mac and d.mac == self._box.home().router[1] and len(points) == 1:
            own = list(points.values())
        return min(own, key=lambda p: (not p.linked, p.channel is None)).bssid if own else ""

    def channel(self, d: known.Device) -> Optional[int]:
        """That of its access point. Never what a scan noted beside the device: there stands
        the channel on which a receiver happened to be."""
        seen = self._box.presence.seen.get(d.mac)
        ap = self.radio(d) if d.kind in ROUTERS else seen.bssid if seen and seen.bssid \
            else d.air.ap if d.air else ""
        point = self._box.home().points.get(ap)
        return point.channel if point else None

    def own_channels(self) -> List[int]:
        return sorted({p.channel for p in self._box.home().points.values() if p.channel})

    def door(self, key: str) -> Tuple[str, Optional[int]]:
        """(address, channel) of the hotspot that this device has surely opened itself, as Side
        doors says; ("", None) when there is none."""
        for door in self._box.view_of("doors").get("doors") or ():
            if door.get("kind") == "hotspot" and door.get("sure") is True \
                    and (door.get("device") or {}).get("key") == key:
                return protocol.address(door.get("bssid")), protocol.channel(door.get("channel"))
        return "", None
