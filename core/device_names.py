# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The names the owner gives to devices ("Sam's phone"), in ``data/state``.

A scan can only repeat what a device says about itself, and a phone says nothing. The
owner knows, so their name comes first wherever a device is shown. Kept by the device's
key in the inventory (:func:`key_of`), apart from the scan results: deleting a scan does
not lose a name. Reading never raises; writing is atomic.
"""
from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
from pathlib import Path
from typing import Dict, Iterable

from core.device_match import (SELF, UNKNOWN_TIME, Sighting, clean_ip, clean_mac,
                               shared_macs)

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
    target = path(config)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".names-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(names, f, indent=1, ensure_ascii=False, sort_keys=True)
        os.replace(tmp, target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def save(config, key: str, name: str) -> str:
    """Give a device a name; an empty one takes it away. Returns the name as stored.
    Raises ``OSError`` when it could not be stored and ``ValueError`` for no device."""
    key, name = str(key or "").strip().lower(), clean(name)
    if not key or len(key) > 200:
        raise ValueError("no such device")
    with _lock:
        names = load(config)
        names.pop(key, None)
        if name:
            if len(names) >= _MAX_NAMES:
                raise ValueError(f"{_MAX_NAMES} devices have a name already")
            names[key] = name
        _write(config, names)
    return name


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
