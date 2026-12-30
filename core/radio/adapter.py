# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Lends a free Wi-Fi adapter to a radio feature, as an ear only.

Which one can listen on the wanted channel is asked in ``core.adapters``, never by its name. It
is claimed like for a scan, put into monitor mode, and put back whatever happens. Three
things it must never do: take the adapter that carries the Pi's own connection (also while
that connection is lost: the adapter is trying to come back), keep it from a scan, or leave it
in monitor mode, where nobody finds it any more. After a crash :func:`put_back_strays` repairs
the last one at the next start.
"""
from __future__ import annotations

import logging
import os
import subprocess
from pathlib import Path
from typing import Any, Callable, FrozenSet, List, NamedTuple, Optional, Sequence, Tuple

from core import adapters, bands
from core.state import LOAN, get_interface_registry

log = logging.getLogger("sentinel.radio")

SYS_NET = Path("/sys/class/net")
STANDING = "ear5"                          # the standing ear (far_ear.py) gives way to everybody
_MONITOR = "803"                           # /sys/class/net/<name>/type in monitor mode


class NoAdapter(RuntimeError):
    """There is no Wi-Fi adapter that may be used now; the text says why. ``band``: "2.4" or "5"
    when it was wanted for a channel there, else ""."""

    def __init__(self, why: str = "", band: str = "") -> None:
        super().__init__(why)
        self.band = band


def _root(*args: str) -> Tuple[int, str]:
    command = list(args) if os.geteuid() == 0 else ["sudo", "-n", *args]
    try:
        p = subprocess.run(command, capture_output=True, text=True, timeout=10, check=False)
        return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()
    except (OSError, subprocess.SubprocessError) as e:
        return 127, str(e)


def _set_mode(iface: str, mode: str) -> Tuple[int, str]:
    _root("ip", "link", "set", iface, "down")
    result = _root("iw", "dev", iface, "set", "type", mode)
    _root("ip", "link", "set", iface, "up")
    return result


def _listening(iface: str) -> bool:
    try:
        return (SYS_NET / iface / "type").read_text(encoding="ascii").strip() == _MONITOR
    except (OSError, ValueError):
        return False


def choose(config, channels: Sequence[int] = ()) -> Tuple[List[str], str]:
    """The adapters that may be borrowed to listen on all of these channels, also those that
    somebody has at the moment, the best one first; and why there is none. One that listens for
    somebody who has not said so (a person at the command line) is left alone."""
    usable, why = adapters.pick(config, "listen", channels, in_use=True)
    held = get_interface_registry(config).reservations()
    out = [i for i in usable if held.get(i, {}).get("alive") or not _listening(i)]
    return out, why if out or not usable else "The USB Wi-Fi adapter is listening already."


class Free(NamedTuple):
    ok: bool
    holder: str = ""                       # who has it
    why: str = ""                          # a sentence, when it is not free


def free(config, key: str, channels: Sequence[int] = ()) -> Free:
    """Could an adapter listen on these channels now? What this feature has itself counts as
    free: it is on its way back. So does what the standing ear has: ``Box.adapter`` gets that one
    from it. Runs programs: a job for a worker."""
    usable, why = choose(config, channels) if channels else choose(config)
    registry = get_interface_registry(config)
    held = registry.reservations()
    busy = [i for i in usable if held.get(i, {}).get("alive")
            and held[i].get("run_id") not in (f"{LOAN}{key}", f"{LOAN}{STANDING}")]
    if len(busy) < len(usable):
        return Free(True)
    if not busy:
        return Free(False, "", why)
    holder = registry.holder_label(busy[0])
    return Free(False, holder, f"The USB Wi-Fi adapter is in use: {holder}.")


def borrow(config, key: str, title: str, work: Callable[[str], Any],
           channel: Optional[int] = None) -> Any:
    """``work(interface)`` with a free adapter in monitor mode, and on this channel when one is
    given. One that is in use, or that cannot be switched, is passed over for the next one.
    ``NoAdapter`` when none is left, else whatever ``work`` returns or raises."""
    registry, run_id = get_interface_registry(config), f"{LOAN}{key}"
    usable, why = choose(config, (channel,)) if channel else choose(config)
    for iface in usable:
        got, busy = registry.claim(iface, run_id, mode="monitor", label=title)
        if not got:
            why = f"The USB Wi-Fi adapter is in use: {busy}."
            continue
        try:
            code, said = _set_mode(iface, "monitor")
            if code:
                why = "The USB Wi-Fi adapter could not be switched to listening" \
                    + (f" ({said[:120]})." if said else ".")
            elif channel and not tune(iface, channel):
                why = f"The USB Wi-Fi adapter cannot listen on channel {channel}."
            else:
                return work(iface)
            log.warning("radio: %s is passed over: %s", iface, why)
        finally:
            code, said = _set_mode(iface, "managed")
            if code and (SYS_NET / iface).exists():    # else it was pulled out
                log.error("radio: %s could not be put back: %s", iface, said)
            registry.release(iface, run_id)
    raise NoAdapter(why, bands.band(channel) or "")


def tune(iface: str, channel: int, width: int = 20) -> bool:
    """Put a borrowed adapter on one channel; False when it did not go there.
    ``core.airodump.listen`` does it by itself, ``core.ear.tap`` does not. ``width`` (MHz): what
    is sent wider than the ear listens is only heard in part, beacons are always 20."""
    mhz = bands.mhz(channel)
    middle = bands.block(channel, width) if width in (40, 80) else None
    if mhz is None or (width != 20 and middle is None):
        return False
    wide = [str(width), str(middle)] if middle else []
    return _root("iw", "dev", iface, "set", "freq", str(mhz), *wide)[0] == 0


def wanted(config) -> FrozenSet[str]:
    """The radio features that have an adapter for which somebody else has asked."""
    return frozenset(str(held["run_id"])[len(LOAN):]
                     for held in get_interface_registry(config).reservations().values()
                     if held.get("wanted") and str(held.get("run_id") or "").startswith(LOAN))


def wanted_back(config) -> bool:
    """Has anybody else asked for an adapter while we had it?"""
    return bool(wanted(config))


def has(config, key: str) -> bool:
    """Does this feature have an adapter now?"""
    return any(held["alive"] and held.get("run_id") == f"{LOAN}{key}"
               for held in get_interface_registry(config).reservations().values())


def put_back_strays(config) -> List[str]:
    """Adapters that a killed dashboard has left in monitor mode under one of our names go
    back to normal. Nobody else's are touched. Returns them."""
    registry, out = get_interface_registry(config), []
    for iface, held in registry.reservations().items():
        run_id = str(held.get("run_id") or "")
        if not run_id.startswith(LOAN) or (held["alive"] and held.get("pid") != os.getpid()):
            continue
        if _listening(iface) and _set_mode(iface, "managed")[0] == 0:
            out.append(iface)
        registry.release(iface, run_id)
    return out


__all__ = ["Free", "NoAdapter", "STANDING", "borrow", "choose", "free", "has", "put_back_strays",
           "tune", "wanted", "wanted_back"]
