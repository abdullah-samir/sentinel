# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The block "Where the devices stand": the places that people wrote down ("Kitchen, in a
cupboard"), after "Find it" had led them to a device or because they knew.

A scan cannot walk, so "Find it" has no module and leaves no record in a run. A place is like a
name that the owner gives: kept by the key of the device (``core.radio.places``) and looked up
when the report is drawn. So an old report shows the place of today, with the day on which it was
written down. When no device of the scan has a place there is no block.
"""
from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Optional

from core.device_kinds import kind_of
from core.device_match import SELF
from core.device_names import clean
from core.oui import is_private_mac, mac_key
from core.schema import SEVERITY_RANK, is_up

ALWAYS = True                    # asked for every run, because no run has a record of it
NAMES_MAX = 5                    # the note names so many devices


def view(data: dict, run: dict, extra: Optional[dict] = None) -> Optional[dict]:
    extra = extra or {}
    places = extra.get("places") or {}
    devices: Dict[str, List[dict]] = {}         # by key: one device can have two addresses
    for card in extra.get("hosts") or ():
        if is_up(card) and card["key"] != SELF:
            devices.setdefault(card["key"], []).append(card)
    rows = [_row(cards[0], places[key]) for key, cards in devices.items() if key in places]
    if not rows:
        return None
    rows.sort(key=lambda row: (row[2].casefold(), row[0].casefold()))
    return {"title": "Where the devices stand", "level": "none",
            "lead": f"{_share(len(rows), len(devices))} a place. A person wrote it down, so it "
                    "can be out of date.",
            "columns": ["Device", "Address", "Place", "Written down"], "rows": rows,
            "notes": [_to_find([c for key, c in devices.items() if key not in places])]}


def _row(card: dict, place: dict) -> List[str]:
    return [_name(card) or card["device"]["text"] or card["target"], card["target"],
            place["place"], day(place["at"])]


def _name(card: dict) -> str:
    """The first name on the card of the device, as one short line; "" when it has none."""
    return clean(card["names"][0]["name"]) if card["names"] else ""


def _share(some: int, total: int) -> str:
    if total == 1:
        return "The one device of this scan has"
    return f"{some} of the {total} devices of this scan {'has' if some == 1 else 'have'}"


def day(at: float) -> str:
    """"14 Mar 2026", in the time zone of this appliance; "" when no real time was kept."""
    try:
        day = datetime.fromtimestamp(at)
    except (OverflowError, OSError, ValueError):
        return ""
    return f"{day.day} {day:%b %Y}" if at > 0 else ""


def _to_find(devices: List[List[dict]]) -> str:
    """Which of these devices, given by their cards, are worth a walk; "" for none. The names
    stand last, so that none of them can change what the sentence says."""
    names = [_name(cards[0]) or cards[0]["target"] for cards in devices
             if any(_needs_a_look(card) for card in cards) and _can_be_followed(cards[0])]
    if not names:
        return ""
    who = "This device needs a look and has" if len(names) == 1 \
        else f"These {len(names)} devices need a look and have"
    more = f" and {len(names) - NAMES_MAX} more" if len(names) > NAMES_MAX else ""
    return ("\u201cFind it\u201d (front panel, or dashboard, page Radio) can lead to "
            "devices on Wi-Fi, not to one on a cable; on 5 GHz it needs a USB stick that "
            "listens there. "
            f"{who} no place yet: {', '.join(names[:NAMES_MAX])}{more}")


def _needs_a_look(card: dict) -> bool:
    """The same limit as on the pages Assets and Overview of the dashboard."""
    return any(f["rank"] >= SEVERITY_RANK["medium"] for f in card["main_findings"])


def _can_be_followed(card: dict) -> bool:
    """"Find it" listens for a hardware address, but never for a made-up one or a phone's. The
    key is that address, unless the device has none or shares it with others."""
    mac = mac_key(card["key"])
    return bool(mac) and not is_private_mac(mac) and kind_of(
        card["device_type"], card["vendor"], card["open_ports"], mac=mac,
        reasoning=card["device_reasoning"], confidence=card["device_confidence"],
        os_guess=card["os_guess"]) != "phone"
