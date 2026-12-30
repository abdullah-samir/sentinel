# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Where the home network is: the one address the false doors may stand on.

It is the network behind which this box finds its router. Never a tunnel or VPN, never a hotspot
of the box itself (there the box is the router, so no way leads out through it), never a public
address. When that is not clear there is no answer, and why. Reads files of the kernel and asks
it for the address; nothing is sent.
"""
from __future__ import annotations

import fcntl
import ipaddress
import socket
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Optional, Set, Tuple

from core.oui import mac_key
from core.scope import _is_lan

_ADDRESS, _MASK = 0x8915, 0x891B                    # SIOCGIFADDR, SIOCGIFNETMASK
_LISTENS = "0A"


@dataclass(frozen=True)
class Home:
    ip: str
    iface: str
    net: ipaddress.IPv4Network
    router: str = ""

    def has(self, ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip) in self.net
        except ValueError:
            return False


def _ask(iface: str, what: int) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        said = fcntl.ioctl(s.fileno(), what, struct.pack("256s", iface.encode()[:15]))
    return socket.inet_ntoa(said[20:24])


def address_of(iface: str) -> Tuple[str, str]:
    """(address, mask) of an interface, ("", "") while it has none."""
    try:
        return _ask(iface, _ADDRESS), _ask(iface, _MASK)
    except (OSError, ValueError):
        return "", ""


def find(proc: Path = Path("/proc/net"),
         address: Callable[[str], Tuple[str, str]] = address_of) -> Tuple[Optional[Home], str]:
    """(the home network, "") or (None, why not)."""
    try:
        rows = [r.split() for r in (proc / "route").read_text(encoding="ascii").splitlines()[1:]]
        ways = sorted((int(r[6]), r[0], r[2]) for r in rows
                      if len(r) > 7 and r[1] == r[7] == "00000000" and int(r[3], 16) & 1)
    except (OSError, ValueError):
        return None, "The box cannot read its own network settings."
    if not ways:
        return None, "The box is in no network."
    best = [w for w in ways if w[0] == ways[0][0]]
    if len({w[1] for w in best}) > 1:
        return None, "The box is in two networks at once, and it is not clear which is yours."
    _metric, iface, gateway = best[0]
    ip, mask = address(iface)
    if not ip:
        return None, "The box has no address in the network yet."
    try:
        net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
        router = socket.inet_ntoa(struct.pack("=I", int(gateway, 16)))
    except (ValueError, struct.error):
        return None, "The box cannot read its own network settings."
    if not _is_lan(iface, str(net)):
        return None, "The way out leads through a VPN or straight to the internet, not through " \
                     "a home network."
    if router in ("0.0.0.0", ip):
        return None, "There is no router in this network, so it may be a hotspot of the box."
    return Home(ip, iface, net, router), ""


def neighbours(iface: str, proc: Path = Path("/proc/net")) -> Dict[str, str]:
    """address -> hardware address, as far as the kernel knows them."""
    out = {}
    try:
        for line in (proc / "arp").read_text(encoding="ascii").splitlines()[1:]:
            r = line.split()
            if len(r) > 5 and r[5] == iface and mac_key(r[3]) not in ("", "00:00:00:00:00:00"):
                out[r[0]] = mac_key(r[3])
    except (OSError, ValueError):
        pass
    return out


def open_ports(ip: str, proc: Path = Path("/proc/net")) -> Set[int]:
    """The TCP ports on which some program of the box answers at this address, our own false
    doors too."""
    out = set()
    try:
        ours = {"00000000", f"{struct.unpack('=I', socket.inet_aton(ip))[0]:08X}"}
    except OSError:
        return out
    for name, any_ in (("tcp", ours), ("tcp6", {"0" * 32})):
        try:
            for line in (proc / name).read_text(encoding="ascii").splitlines()[1:]:
                r = line.split()
                at, _, port = r[1].partition(":")
                if r[3] == _LISTENS and at in any_:
                    out.add(int(port, 16))
        except (OSError, ValueError, IndexError):
            continue
    return out
