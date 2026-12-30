# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the owner has chosen, in ``data/state/tripwire/settings.json``.

The dashboard, the front panel and the command line write it; the service looks at it twice a
second. No root and no restart is needed to switch it. A file that cannot be read counts as not
there: then the Tripwire is off.
"""
from __future__ import annotations

import fcntl
import os
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any, Dict, Iterator, Mapping, Tuple

from core.oui import mac_key
from core.radio import files
from core.radio.protocol import text
from core.state import make_folder, to_folder_owner
from core.tripwire.table import DOORS

SEARCH, ALL = "search", "all"               # beside the doors: what a device may do
EXPECTED_MOST = 200
NAME_MOST = 60


@dataclass(frozen=True)
class Expected:
    """The owner says: that this device does this is all right."""
    mac: str
    what: str                               # a door, SEARCH or ALL
    name: str = ""                          # what the device was called then
    at: float = 0.0


@dataclass(frozen=True)
class Settings:
    on: bool = False
    doors: Mapping[str, bool] = field(default_factory=dict)      # only where it differs
    notify: bool = True                     # tell of alarms, where alerts are set up
    expected: Tuple[Expected, ...] = ()
    seen: float = 0.0                       # alarms up to this moment have been looked at

    def door(self, key: str) -> bool:
        return self.doors.get(key, DOORS[key].first)

    def allows(self, mac: str) -> frozenset:
        """What this device may do without an alarm."""
        return frozenset(e.what for e in self.expected if mac and e.mac == mac)


def folder(config) -> Path:
    return Path(config.root) / "data" / "state" / "tripwire"


def path(config) -> Path:
    return folder(config) / "settings.json"


def _expected(value: Any) -> Tuple[Expected, ...]:
    out = {}
    for e in value if isinstance(value, list) else ():
        if isinstance(e, dict) and mac_key(e.get("mac")) and allowed(e.get("what")):
            mac = mac_key(e["mac"])
            out[mac, e["what"]] = Expected(mac, e["what"], text(e.get("name"), NAME_MOST),
                                           files.number(e.get("at"), 0.0))
    return tuple(out.values())[-EXPECTED_MOST:]


def allowed(what: Any) -> bool:
    return isinstance(what, str) and (what in (SEARCH, ALL) or what in DOORS)


def load(config) -> Settings:
    data = files.read_json(path(config))
    if not isinstance(data, dict):
        return Settings()
    doors = data.get("doors") if isinstance(data.get("doors"), dict) else {}
    return Settings(data.get("on") is True,
                    {k: v for k, v in doors.items() if k in DOORS and isinstance(v, bool)},
                    data.get("notify") is not False, _expected(data.get("expected")),
                    files.number(data.get("seen"), 0.0))


@contextmanager
def _alone(config) -> Iterator[None]:
    """The panel and the dashboard may both change something at the same moment."""
    make_folder(folder(config))
    fd = os.open(folder(config) / ".settings.lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC
                 | os.O_NOFOLLOW, 0o600)
    try:
        to_folder_owner(fd, folder(config))             # "sudo sentinel tripwire on" made it
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _change(config, change) -> Settings:
    """Raises ``OSError`` when it could not be saved; the old settings then still hold."""
    with _alone(config):
        now = change(load(config))
        files.write_json(path(config), {**asdict(now), "doors": dict(now.doors)}, durable=True)
    return now


def switch(config, on: bool) -> Settings:
    return _change(config, lambda s: replace(s, on=bool(on)))


def switch_door(config, key: str, on: bool) -> Settings:
    if key not in DOORS:
        raise ValueError("There is no such door.")
    return _change(config, lambda s: replace(s, doors={**s.doors, key: bool(on)}))


def tell(config, on: bool) -> Settings:
    return _change(config, lambda s: replace(s, notify=bool(on)))


def looked(config, at: float) -> Settings:
    """Somebody has seen the alarms up to this moment: the newest one that was shown. A page that
    was open for longer takes nothing back."""
    def change(s: Settings) -> Settings:
        ahead = s.seen > time.time() + 60               # the clock was set back since
        return replace(s, seen=float(at) if ahead else max(float(at), s.seen))
    return _change(config, change)


def expect(config, mac: str, what: str, name: str, at: float) -> Settings:
    """That is all right: this device may do this."""
    mac = mac_key(mac)
    if not mac or not allowed(what):
        raise ValueError("That cannot be marked: the hardware address of the device is not known.")
    new = Expected(mac, what, text(name, NAME_MOST), at)

    def change(s: Settings) -> Settings:
        # "all" says everything that a single door or "search" would say
        rest = [e for e in s.expected if e.mac != mac or what not in (ALL, e.what)]
        return replace(s, expected=(*rest, new)[-EXPECTED_MOST:])
    return _change(config, change)


def forget(config, mac: str, what: str = "") -> Settings:
    """Take that back; without ``what``, everything about this device."""
    mac = mac_key(mac)
    return _change(config, lambda s: replace(s, expected=tuple(
        e for e in s.expected if e.mac != mac or (what and e.what != what))))


def as_rows(s: Settings) -> list:
    rows: Dict[str, dict] = {}
    for e in s.expected:
        row = rows.setdefault(e.mac, {"mac": e.mac, "name": e.name, "what": [], "at": e.at})
        row["what"].append(e.what)
        row["name"], row["at"] = e.name or row["name"], max(e.at, row["at"])
    return sorted(rows.values(), key=lambda r: r["name"].lower())
