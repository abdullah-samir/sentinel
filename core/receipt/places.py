# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Is an address inside the network that the scan may work in?

Inside means the effective scope of the run, exactly as the trigger engine holds its follow-ups
to it (``core/triggers.py``). A run without any scope (a scan of the air, say) was allowed in the
networks that the box is plugged into.
"""
from __future__ import annotations

import ipaddress
import socket
import struct
from pathlib import Path
from typing import Dict, Iterable, List, Set

from core.triggers import scope_edges

INSIDE, EVERYBODY, OUTSIDE = "inside", "everybody", "outside"
_KNOWN = 50_000                             # addresses whose answer is kept


def _networks(entries: Iterable[str]) -> List:
    out = []
    for entry in entries:
        try:
            out.append(ipaddress.ip_network(str(entry).strip(), strict=False))
        except ValueError:                  # a name: its addresses are in the list as well
            continue
    return out


class Places:
    def __init__(self, scope: Iterable[str], connected: Iterable[str] = ()) -> None:
        connected = list(connected)
        entries = [str(e) for e in scope if e] or connected
        self._networks = _networks(entries)
        self._edges = scope_edges(entries, connected)
        self._known: Dict[str, str] = {}

    def of(self, address: str) -> str:
        """``INSIDE``, ``OUTSIDE``, or ``EVERYBODY`` for what is meant for no single device: a
        broadcast, a multicast, the first and last address of a network, or no address."""
        place = self._known.get(address)
        if place is None:
            place = self._place(address)
            if len(self._known) < _KNOWN:
                self._known[address] = place
        return place

    def _place(self, address: str) -> str:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return EVERYBODY
        if ip.is_multicast or ip.is_unspecified or address == "255.255.255.255" \
                or ip in self._edges:
            return EVERYBODY
        return INSIDE if any(ip in network for network in self._networks) else OUTSIDE


def routers(proc: Path = Path("/proc/net")) -> Set[str]:
    """The addresses of the routers this box uses just now, on every way out."""
    found = set()
    try:
        for line in (proc / "route").read_text().splitlines()[1:]:
            row = line.split()
            if len(row) > 3 and int(row[3], 16) & 2:                    # goes through a router
                found.add(socket.inet_ntoa(struct.pack("=I", int(row[2], 16))))
    except (OSError, ValueError, struct.error):
        pass
    try:
        for line in (proc / "ipv6_route").read_text().splitlines():
            row = line.split()
            if len(row) > 8 and int(row[8], 16) & 2:
                found.add(socket.inet_ntop(socket.AF_INET6, bytes.fromhex(row[4])))
    except (OSError, ValueError):
        pass
    return found
