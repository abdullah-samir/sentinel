# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Lends the free USB Wi-Fi adapter to a radio feature, as an ear only.

It is claimed like for a scan, put into monitor mode, and put back whatever happens. Three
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
from typing import Any, Callable, List, Tuple

from core.provisioning_iface import wifi_adapters
from core.radio import known
from core.state import LOAN, default_route_iface, get_interface_registry, self_link_reason

log = logging.getLogger("sentinel.radio")

SYS_NET = Path("/sys/class/net")
_MONITOR = "803"                           # /sys/class/net/<name>/type in monitor mode


class NoAdapter(RuntimeError):
    """There is no USB Wi-Fi adapter that may be used now; the text says why."""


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


def choose(config) -> Tuple[List[str], str]:
    """The USB adapters that may be borrowed, and why there is none."""
    out, why = [], "There is no second USB Wi-Fi adapter."
    way, mine = default_route_iface(), known.uplink_mac(config)
    joined = {link.iface for link in known.links()}        # also one beside a cable
    for iface, about in wifi_adapters().items():
        if not about["usb"]:
            continue
        if iface in joined or self_link_reason(iface) \
                or (not way and mine and about["mac"].upper() == mine):
            why = "The USB Wi-Fi adapter carries the Pi's own connection."
            continue
        if not way and not mine:
            why = "The Pi has no connection now, and its adapter must stay free for that."
            continue
        out.append(iface)
    return out, why


def borrow(config, key: str, title: str, work: Callable[[str], Any]) -> Any:
    """``work(interface)`` with a free adapter in monitor mode. ``NoAdapter`` when there is
    none, else whatever ``work`` returns or raises."""
    registry, run_id = get_interface_registry(config), f"{LOAN}{key}"
    free, why = choose(config)
    for iface in free:
        got, busy = registry.claim(iface, run_id, mode="monitor", label=title)
        if not got:
            why = f"The USB Wi-Fi adapter is in use: {busy}."
            continue
        try:
            code, said = _set_mode(iface, "monitor")
            if code:
                raise NoAdapter("The USB Wi-Fi adapter could not be switched to listening"
                                + (f" ({said[:120]})." if said else "."))
            return work(iface)
        finally:
            code, said = _set_mode(iface, "managed")
            if code:
                log.error("radio: %s could not be put back: %s", iface, said)
            registry.release(iface, run_id)
    raise NoAdapter(why)


def tune(iface: str, channel: int) -> bool:
    """Put a borrowed adapter on one channel. ``core.airodump.listen`` does it by itself,
    ``core.airodump.follow`` does not."""
    return _root("iw", "dev", iface, "set", "channel", str(int(channel)))[0] == 0


def wanted_back(config) -> bool:
    """Has anybody else asked for an adapter while we had it?"""
    return any(held.get("wanted") and str(held.get("run_id") or "").startswith(LOAN)
               for held in get_interface_registry(config).reservations().values())


def put_back_strays(config) -> List[str]:
    """Adapters that a killed dashboard has left in monitor mode under one of our names go
    back to normal. Nobody else's are touched. Returns them."""
    registry, out = get_interface_registry(config), []
    for iface, held in registry.reservations().items():
        run_id = str(held.get("run_id") or "")
        if not run_id.startswith(LOAN) or (held["alive"] and held.get("pid") != os.getpid()):
            continue
        try:
            stray = (SYS_NET / iface / "type").read_text(encoding="ascii").strip() == _MONITOR
        except OSError:
            stray = False
        if stray and _set_mode(iface, "managed")[0] == 0:
            out.append(iface)
        registry.release(iface, run_id)
    return out


__all__ = ["NoAdapter", "borrow", "choose", "put_back_strays", "tune", "wanted_back"]
