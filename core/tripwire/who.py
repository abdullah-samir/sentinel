# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Whose is it? A visitor's hardware address, as a name the owner knows.

Only the exact hardware address names a device. The network address alone is a hint at most, and
is told as one: it can belong to somebody else today. A phone that makes up its address is "a
device with a changing address", never a guess.
"""
from __future__ import annotations

from typing import Any, Optional

from core import device_names
from core.device_kinds import ROUTERS, called, describe, maker
from core.oui import is_private_mac, mac_key, maker_for
from core.radio.protocol import text

CHANGING = "A device with a changing address"
UNKNOWN = "An unknown device"


def who(config, book: Optional[Any], ip: str, mac: str) -> dict:
    """``name``: for the page; ``plain``: for a message that leaves the box, without a name that
    the device has given itself; ``key``: of its page in Assets, "" without one; ``about``: where it
    stands, and what it is; ``hint``: a sentence, or ""; ``known``: a scan has met it; ``router``."""
    mac = mac_key(mac)
    device = book.exact(mac) if book and mac else None
    if device is not None:
        called_ = called(device.kind, device.vendor)
        return {"name": text(device.name, 60) or called_, "key": device.key, "known": True,
                "plain": text(device.name, 60) if device.named else called_, "hint": "",
                "about": " · ".join(filter(None, (text(device.place, 60), ", ".join(filter(None, (
                    "" if device.kind == "unknown" else describe(device.kind).label,
                    maker(device.vendor))))))),
                "router": device.kind in ROUTERS}
    made, hint = maker(maker_for(mac, config)) if mac else "", ""
    given = device_names.load(config).get(mac.lower(), "") if mac else ""
    if given:                            # such as an extra ear of the radar, from its first day
        return {"name": given, "plain": given, "key": "", "known": True, "about": made,
                "hint": "No saved scan has met it, but it has this name on the box.",
                "router": False}
    if mac and is_private_mac(mac):
        name = CHANGING
        hint = ("Phones and computers make up such an address for each network, some a new one "
                "from time to time. So nobody can say which one it is.")
    elif mac:
        name = f"{UNKNOWN} made by {made}" if made else UNKNOWN
        hint = "No saved scan has met it."
    else:
        name, hint = UNKNOWN, "Its hardware address could not be read."
    same = book.by_ip(ip) if book and ip else None
    if same is not None:
        hint += f" In a scan the address {ip} belonged to {text(same.name, 60)}, which proves " \
                "little: addresses change hands."
    return {"name": name, "plain": name, "key": "", "known": False, "about": made, "hint": hint,
            "router": False}
