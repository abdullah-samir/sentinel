# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The switches of the radio features, in ``data/state/radio/settings.json``.

The dashboard's settings page and the panel change them; the engine notices within a second.
A file that cannot be read counts as not there: then the defaults hold.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, fields, replace
from pathlib import Path
from typing import Any, Tuple

from core.bands import BANDS
from core.oui import mac_key
from core.radio import files

_HOURS = re.compile(r"([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d")


@dataclass(frozen=True)
class Settings:
    guard: bool = True              # listen day and night
    # ... on 5 GHz too, when a stick is plugged in that can (core/radio/far_ear.py)
    far_ear: bool = True
    jam: bool = True                # watch for something that stops the radio
    # Tell of alarms through the channels that are set up. Off until the owner has seen a week
    # of counts (core/radio/notices.py would_have_sent).
    notify: bool = False
    find_ping: bool = True          # ask a quiet device to speak while Find it looks for it
    keep_days: int = 7              # how long the history is kept
    quiet_hours: str = ""           # "22:00-07:00": no notification then
    # The movement radar: may the board's simple score help out where the signal processing cannot
    # judge a line yet? That brings more false movement.
    radar_simple: bool = False
    # ... and which of its ears count: "both", "2.4" (the sensor board) or "5" (the Pi's own chip)
    radar_bands: str = "both"
    # What the owner has answered to "is this access point yours?": addresses
    mine: Tuple[str, ...] = ()
    not_mine: Tuple[str, ...] = ()
    # Devices that the movement radar never pings: addresses, 192.0.2.7 or 02:00:00:00:00:01
    leave_alone: Tuple[str, ...] = ()


def path(config) -> Path:
    return files.folder(config) / "settings.json"


def _is_ip(text: str) -> bool:
    try:
        return str(ipaddress.ip_address(text)) == text
    except ValueError:
        return False


def _valid(name: str, value: Any) -> bool:
    if name == "keep_days":
        return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 90
    if name == "radar_bands":
        return value in ("both", *BANDS)
    if name in ("mine", "not_mine"):
        return isinstance(value, (list, tuple)) and len(value) <= 64 and all(
            isinstance(v, str) and mac_key(v) == v for v in value)
    if name == "leave_alone":
        return isinstance(value, (list, tuple)) and len(value) <= 64 and all(
            isinstance(v, str) and (mac_key(v) == v != "" or _is_ip(v)) for v in value)
    if name == "quiet_hours":
        # The same beginning and end would be no time at all, not the whole day.
        return isinstance(value, str) and (not value or bool(
            _HOURS.fullmatch(value) and value[:5] != value[6:]))
    return isinstance(value, bool)


def load(config) -> Settings:
    data = files.read_json(path(config), {})
    data = data if isinstance(data, dict) else {}
    return Settings(**{f.name: tuple(v) if isinstance(v, list) else v for f in fields(Settings)
                       if f.name in data and _valid(f.name, v := data[f.name])})


def save(config, **changes: Any) -> Settings:
    """Change these and keep the others. ``ValueError`` for a name or value that does not
    exist, ``OSError`` when it could not be saved."""
    names = {f.name for f in fields(Settings)}
    for name, value in changes.items():
        if name not in names or not _valid(name, value):
            raise ValueError(f"not a setting: {name}")
    now = replace(load(config), **changes)
    files.write_json(path(config), asdict(now), durable=True)
    return now


def is_mine(config, bssid: str, mine: bool) -> Settings:
    """The owner says that this access point belongs to the own network, or that it does not."""
    bssid, now = mac_key(bssid), load(config)
    if not bssid:
        raise ValueError("not an address")
    yes, no = (tuple(b for b in have if b != bssid) for have in (now.mine, now.not_mine))
    return save(config, mine=(*yes, bssid)[-64:] if mine else yes,
                not_mine=no if mine else (*no, bssid)[-64:])
