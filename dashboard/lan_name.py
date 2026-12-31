# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The name of the box, said aloud where no question for it arrives.

Whoever opens http://sentinel.local asks everybody in the network who that is, and Avahi answers
(``dashboard.lan``). Some routers stop passing on what is for everybody, often on one band only and
until somebody restarts them; the Wi-Fi of a hotel may never do it. Then no question reaches the
box, though what the box says to everybody can still reach the devices on a cable or on the other
band.

So it listens for what others tell everybody: their names, and what they offer. In a network with
people in it that is something every few seconds. When there is nothing at all for a while, it
says its name unasked until it hears somebody again. (The rules for such names, RFC 6762, want no
announcement without a reason. This is one.) A name alone opens no page: the other device also
needs the hardware address of the box, and calls for it by a question to everybody, too. So the
box reminds those it has been in touch with.

Avahi loses nothing by this: the system gives a packet for a group to every program that has
joined it. Of what is heard only the sender's address is looked at, and none is kept.
"""
from __future__ import annotations

import logging
import socket
import struct
from pathlib import Path
from typing import Collection, List

from core.oui import mac_key
from core.tripwire.home import address_of

log = logging.getLogger("sentinel.dashboard")

NAMES, OFFERS = ("224.0.0.251", 5353), ("239.255.255.250", 1900)       # mDNS; SSDP, as of televisions
SILENT_S = 90.0                            # nothing was heard for so long: it says its name
SURE_S = 600.0                             # ... and this is no chance any more
REMIND_S, REMIND_MOST = 60.0, 64           # between two reminders; so many devices at most
TTL_S = 120                                # so long a device may believe what it has heard
DISCARD = 9                                # the port for what is to be thrown away
ARP = Path("/proc/net/arp")
_OWN_GROUPS_ONLY = 49                      # IP_MULTICAST_ALL: 0, else also what other programs joined


def announcement(name: str, ip: str) -> bytes:
    """``name`` has the address ``ip``: an answer that nobody has asked for."""
    words = b"".join(bytes([len(w)]) + w for w in name.encode("ascii").split(b"."))
    return struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0) + words + b"\0" \
        + struct.pack("!HHIH", 1, 0x8001, TTL_S, 4) + socket.inet_aton(ip)


def is_own(ip: str) -> bool:
    """Is it an address of this machine? Only then can it be taken."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind((ip, 0))
        except OSError:
            return False
    return True


def in_touch(ip: str, alone: Collection[str] = ()) -> List[str]:
    """Whom the box has had to do with in the network of its address ``ip``, by the kernel's table.
    ``alone``: addresses and hardware addresses of those who are to be left alone."""
    adapter = next((i for _, i in socket.if_nameindex() if address_of(i)[0] == ip), "")
    try:
        rows = [r.split() for r in ARP.read_text(encoding="ascii", errors="replace").splitlines()[1:]]
    except OSError:
        return []
    return [r[0] for r in rows if len(r) == 6 and r[5] == adapter and r[3] != "00:00:00:00:00:00"
            and r[0] not in alone and mac_key(r[3]) not in alone]


class Name:
    """At one address of the box, from the moment that it is there. ``now``: steady seconds."""

    def __init__(self, ip: str, now: float) -> None:
        self.ip, self.heard = ip, now
        self.others: List[str] = []                # who was reminded last
        self.due = now                             # when that is to be done again
        self._own = {ip}
        self._ears: List[socket.socket] = []
        for group in (NAMES, OFFERS):              # with the first it also speaks
            try:
                self._ears.append(self._ear(*group))
            except OSError as e:
                log.info("at %s it cannot listen for %s: %s", ip, group[0], e.strerror or e)
                break

    def _ear(self, group: str, port: int) -> socket.socket:
        ear, here = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), socket.inet_aton(self.ip)
        try:
            ear.setblocking(False)
            ear.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)            # beside Avahi
            ear.bind((group, port))
            for option, value in ((_OWN_GROUPS_ONLY, 0), (socket.IP_MULTICAST_LOOP, 0),
                                  (socket.IP_MULTICAST_TTL, 255), (socket.IP_MULTICAST_IF, here),
                                  (socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + here)):
                ear.setsockopt(socket.IPPROTO_IP, option, value)
        except OSError:
            ear.close()
            raise
        return ear

    def silent(self, now: float) -> float:
        """For so many seconds nobody else was heard. 0 where it cannot listen."""
        return max(0.0, now - self.heard) if self._ears else 0.0

    def listen(self, now: float) -> None:
        for ear in self._ears:
            for _ in range(500):                   # a flood must not hold up the pages
                try:
                    who = ear.recvfrom(1)[1][0]
                except OSError:                    # nothing more, or the network is gone
                    break
                if who in self._own:
                    continue
                if is_own(who):                    # Avahi, or another adapter in the same network
                    self._own.add(who)
                else:
                    self.heard = now

    def say(self, name: str) -> None:
        try:
            for voice in self._ears[:1]:
                voice.sendto(announcement(name, self.ip), NAMES)
        except (OSError, ValueError):              # the network is gone for a moment
            pass

    def remind(self, alone: Collection[str], now: float) -> None:
        """An empty packet for each of the others. The kernel has not heard of that device for
        a while, so it asks it directly whether it is still there, and by this question the device
        learns the hardware address of the box."""
        self.due, self.others = now + REMIND_S, in_touch(self.ip, alone)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as line:
            line.setblocking(False)
            for ip in self.others[:REMIND_MOST]:
                try:
                    line.sendto(b"", (ip, DISCARD))
                except OSError:
                    continue

    def close(self) -> None:
        for ear in self._ears:
            ear.close()
        self._ears = []
