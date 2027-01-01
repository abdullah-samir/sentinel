# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The names the owner gives to devices ("Sam's phone"), in ``data/state``.

A scan can only repeat what a device says about itself, and a phone says nothing. The
owner knows, so their name comes first wherever a device is shown. Kept by the device's
key in the inventory (:func:`key_of`), apart from the scan results: deleting a scan does
not lose a name. Reading never raises; writing is atomic, and a list that cannot be read is
put aside, never written over.
"""
from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Dict, Iterable

from core.device_match import (SELF, UNKNOWN_TIME, Sighting, clean_ip, clean_mac,
                               shared_macs)
from core.radio import files

log = logging.getLogger("sentinel.names")

MAX_LENGTH = 40
_MAX_NAMES = 2000
_lock = threading.Lock()


def path(config) -> Path:
    return Path(config.root) / "data" / "state" / "device_names.json"


def shared_in(hosts: Dict[str, dict]) -> set:
    """The hardware addresses that speak for several devices of one scan (`hosts`: address
    -> asset)."""
    return shared_macs([Sighting(0, UNKNOWN_TIME, ip, clean_mac(a.get("mac")), asset=a)
                        for ip, a in hosts.items()])


def key_of(ip: str, asset: dict, own: bool = False, shared: Iterable[str] = ()) -> str:
    """The key of a device, as far as one scan can tell (``core.device_match.assign`` knows
    more: it sees all scans): :data:`SELF` for the appliance (`own`); its MAC, because its
    address may be another device's tomorrow; its address when it has no MAC of its own
    (`shared`: see :func:`shared_in`)."""
    mac = clean_mac(asset.get("mac"))
    return SELF if own else mac if mac and mac not in shared else clean_ip(ip)


def clean(name) -> str:
    """One line of printable text, or "" for no name."""
    text = "".join(c if c.isprintable() else " " for c in str(name or ""))
    return " ".join(text.split())[:MAX_LENGTH].rstrip()


def load(config) -> Dict[str, str]:
    """key -> name."""
    try:
        data = json.loads(path(config).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        log.warning("device names cannot be read: %s", e)
        return {}
    if not isinstance(data, dict):
        return {}
    named = ((str(k).lower(), clean(v)) for k, v in data.items() if isinstance(v, str))
    return {k: v for k, v in named if v}


def _write(config, names: Dict[str, str]) -> None:
    """On the card before this returns. In lines, because people read this file, too."""
    files.spare(path(config), names)
    files.write_raw(path(config), json.dumps(names, indent=1, ensure_ascii=False, sort_keys=True).encode(),
                    durable=True)


def save(config, key: str, name: str) -> str:
    """Give a device a name; an empty one takes it away. Returns the name as stored.
    Raises ``OSError`` when it could not be stored and ``ValueError`` for no device."""
    save_all(config, {key: name})
    return clean(name)


def save_all(config, given: Dict[str, str]) -> None:
    """The same for several entries at once (``core/device_bonds.py``): all of them, or none."""
    said = {str(k or "").strip().lower(): clean(name) for k, name in given.items()}
    if any(not k or len(k) > 200 for k in said):
        raise ValueError("no such device")
    with _lock:
        before = load(config)
        names = {**{k: v for k, v in before.items() if k not in said}, **{k: name for k, name in said.items() if name}}
        if len(names) > max(_MAX_NAMES, len(before)):
            raise ValueError(f"{_MAX_NAMES} devices have a name already")
        _write(config, names)


def follow(names: Dict[str, str], moves: Dict[str, str]) -> Dict[str, str]:
    """`names` with every one kept at its device: `moves` maps the key a device used to
    have (only its address was known) to the one it has now (its MAC). A name given under
    the new key stays."""
    out = {k: v for k, v in names.items() if k not in moves}
    for old, new in moves.items():
        if old in names:
            out.setdefault(str(new).lower(), names[old])
    return out


def move(config, moves: Dict[str, str]) -> Dict[str, str]:
    """:func:`follow` for the stored names. Returns them; never raises."""
    with _lock:
        names = load(config)
        now = follow(names, moves)
        if now != names:
            try:
                _write(config, now)
            except OSError as e:
                log.warning("device names could not be moved: %s", e)
    return now
