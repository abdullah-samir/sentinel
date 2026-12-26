# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the kernel knows about this appliance's own place in the network: its hardware
addresses and its router. Reads files only; nothing is sent."""
from __future__ import annotations

import socket
import struct
from pathlib import Path
from typing import Set, Tuple

from core.oui import mac_key

_NONE = {"", "00:00:00:00:00:00"}


def own_macs(net: Path = Path("/sys/class/net")) -> Set[str]:
    """The addresses of this appliance's interfaces."""
    out = set()
    for f in net.glob("*/address"):
        try:
            out.add(mac_key(f.read_text(encoding="ascii", errors="replace").strip()))
        except OSError:
            continue
    return out - _NONE


def default_route(proc: Path = Path("/proc/net")) -> Tuple[str, str]:
    """(interface, IP of the router) of the way to the internet, ("", "") without one."""
    try:
        rows = [r.split() for r in (proc / "route").read_text().splitlines()[1:]]
        # destination and mask 0, flag 2 (goes through a gateway); the lowest metric wins
        routes = sorted((int(r[6]), r[2], r[0]) for r in rows
                        if len(r) > 7 and r[1] == r[7] == "00000000" and int(r[3], 16) & 2)
        if routes:
            return routes[0][2], socket.inet_ntoa(struct.pack("=I", int(routes[0][1], 16)))
    except (OSError, ValueError, struct.error):
        pass
    return "", ""


def router(proc: Path = Path("/proc/net")) -> Tuple[str, str]:
    """(IP, hardware address) of the router this appliance uses, ("", "") when unknown."""
    iface, ip = default_route(proc)
    if not ip:
        return "", ""
    try:
        for r in (proc / "arp").read_text().splitlines()[1:]:
            entry = r.split()
            if len(entry) > 5 and entry[0] == ip and entry[5] == iface:
                mac = mac_key(entry[3])
                return (ip, mac) if mac not in _NONE else ("", "")
    except (OSError, ValueError, struct.error):
        pass
    return "", ""
