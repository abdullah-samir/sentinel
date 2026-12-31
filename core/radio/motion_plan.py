# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: who is asked how often, and how an address is found without a scan.

Everybody of the network that the box is on is asked, as far as the pings go round (``Pace`` in
``motion_ask.py`` says how many there are). A line needs about four a second. Are there more
devices than that, the strongest and calmest lines in different directions come first, and the
others wait: one of them after the other is tried for some seconds, so that a better one gets in.
Who is not watched (``motion_watch.py``) is not asked: his pings go to the others. When that depends
on how strong he is and nobody knows it yet, he gets one a second for a short time.

A device that the board hears but no scan has ever seen has no address that could be asked. Then
the box asks round its own network, two addresses a second, and reads in the kernel's own table who
has which.
"""
from __future__ import annotations

import ipaddress
from pathlib import Path
from types import MappingProxyType
from typing import Callable, Dict, List, Mapping, Tuple

from core.oui import mac_key
from core.radio.motion_ask import BEAM_MAX, ONE_MAX, Wish
from core.radio.motion_lines import ROUTER, Line
from core.radio.motion_map import apart

FULL, PHONE = 4.0, 2.0                     # pings a second: a line, a phone
ROUTER_ALONE, ROUTER_AMONG = 20.0, 5.0     # every ping of another device makes it send, too
PHONES_MAX = .25                           # share of all pings that goes to phones
WANTED_MAX, WELL = .6, 10.0                # ... and to the lines that the signal chain wants; so
#                                            many a second leave the others well measured
PER_PING = 2                               # waves of the router for each ping to it, at least
TRY_S, REST_S = 20.0, 120.0                # a line that brings nothing after so long rests so long
WORTH_IT = 3.0                             # samples a second
FOR_EARS = 3.0                             # pings a second that are enough for a line while extra
#                                            ears listen: each ear hears the same answer, but in
#                                            every 2.5 seconds there must be five of them
TURN_S = 5.0                               # so long one of the waiting ones is tried
LOOK = 1.0                                 # pings to a device of which only the strength is wanted
BESIDE = 20                                # degrees: two lines so close say nearly the same
ARP = Path("/proc/net/arp")
AGAIN_S = 600.0                            # seconds until the network is asked through again


class Turns:
    """Remembers who was asked in vain."""

    def __init__(self) -> None:
        self._since: Dict[str, float] = {}         # since when it has had full pings
        self._rests: Dict[str, float] = {}         # ... and brought nothing: none until then
        self._looked: Dict[str, float] = {}        # since when somebody's strength is wanted
        self.waits = 0                             # so many wait for their turn
        self.asked: List[str] = []

    def share_out(self, lines: Mapping[str, Line], may_ask: Callable[[str], bool], pace: float,
                  angles: Mapping[str, float], at: float, full: float = FULL,
                  wants: Mapping[str, float] = MappingProxyType({}), wide: bool = False,
                  ears: bool = False) -> List[Wish]:
        """Who gets how many pings a second, in the order round the picture. ``angles``: where
        the devices stand in the picture, by key. ``full``: what one line needs. ``wants``: lines
        that the signal chain wants to see more closely, and with how many waves a second.
        ``wide``: every wave is used, so all lines get as many as the pace allows. ``ears``: extra
        ears listen, too; then it matters more that nobody waits than that each line gets many."""
        full = min(full, FOR_EARS) if ears else full
        router = lines.get(ROUTER)
        ask = [x for x in lines.values() if x.key != ROUTER and x.watched and x.ip
               and may_ask(x.ip)]
        phones = [x for x in ask if x.kind == "phone"]
        fixed = [x for x in ask if x.kind != "phone"]
        if router is not None and not (router.watched and router.ip and may_ask(router.ip)):
            router = None
        left = pace - (ROUTER_AMONG if router else 0)
        wishes = {x.key: min(PHONE, PHONES_MAX * pace / len(phones)) for x in phones}
        wishes.update({x.key: LOOK for x in lines.values() if x.waits and x.on and x.ip
                       and x.key != ROUTER and self._may_look(x.key, at) and may_ask(x.ip)})
        left -= sum(wishes.values())
        room = max(1, int(left // full))
        here = {x.key for x in fixed}
        more = [k for k in wants if k in here]
        if more:                                   # what the others need stays theirs
            others = len(fixed) - len(more)
            spare = max(left - WELL * others, min(left - full * others, WANTED_MAX * pace))
            for i, k in enumerate(more):           # one line with many waves tells more than two
                rest = full * (len(more) - i - 1)
                wishes[k] = min(BEAM_MAX, wants[k], max(full, spare - rest))
                spare -= wishes[k]
            left -= sum(wishes[k] for k in more)
            fixed = [x for x in fixed if x.key not in more]
            room = max(1, int(left // full))
        if len(fixed) > room:                      # one place is for those who wait
            room = max(1, room - 1)
        chosen = self._chosen(fixed, room, at, angles, full / 2 if ears else WORTH_IT)
        taken = {x.key for x in chosen}
        waiting = [x for x in fixed if x.key not in taken]
        self.waits = len(waiting)
        if waiting:                                # one after the other, some seconds each
            wishes[waiting[int(at / TURN_S) % len(waiting)].key] = full
        each = min(ONE_MAX, max(full, left / max(1, len(chosen) + bool(waiting))))
        for x in chosen:
            wishes[x.key] = min(each, ONE_MAX if wide else 2 * FULL)
        self._since = {x.key: self._since.get(x.key, at) for x in chosen}
        if router is not None:
            wishes[ROUTER] = max(ROUTER_AMONG, ROUTER_ALONE - sum(wishes.values()),
                                 min(wants.get(ROUTER, 0) / PER_PING, WANTED_MAX * pace))
        self.asked = sorted(wishes, key=lambda k: (angles.get(k, 0.0), k))
        return [(k, lines[k].ip, wishes[k]) for k in self.asked]

    def _may_look(self, key: str, at: float) -> bool:
        since = self._looked.setdefault(key, at)
        if at - since > TRY_S + REST_S:
            self._looked[key] = since = at
        return at - since < TRY_S

    def _chosen(self, fixed: List[Line], room: int, at: float, angles: Mapping[str, float],
                worth_it: float) -> List[Line]:
        if len(fixed) <= room:
            return fixed
        for x in fixed:
            if at - self._since.get(x.key, at) > TRY_S and x.measured < worth_it:
                self._rests[x.key] = at + REST_S
        out: List[Line] = []

        def worth(x: Line) -> float:
            w = -90.0 if x.rssi is None else float(x.rssi)
            w += 6 if x.key in self._since else 0          # who is in stays in
            w -= .5 * max(0.0, x.fit.limit - 28)
            close = any(apart(angles[x.key], angles[o.key]) < BESIDE for o in out
                        if o.key in angles) if x.key in angles else False
            return w - (12 if close else 0)
        rest = [x for x in fixed if at >= self._rests.get(x.key, 0.0)]
        while rest and len(out) < room:
            best = max(rest, key=lambda x: (worth(x), x.key))
            rest.remove(best)
            out.append(best)
        return out


def neighbours(path: Path = ARP) -> Dict[str, str]:
    """``{address: hardware address}`` of everybody the Pi has talked to: the kernel's table."""
    out: Dict[str, str] = {}
    try:
        rows = path.read_text(encoding="ascii", errors="replace").splitlines()[1:]
    except OSError:
        return out
    for row in rows:
        words = row.split()
        mac = mac_key(words[3]) if len(words) >= 4 else ""
        if mac and mac != "00:00:00:00:00:00":
            out[words[0]] = mac
    return out


def addresses(router: str) -> List[str]:
    """Every address around the router: a home or a laboratory has 254 of them."""
    try:
        net = ipaddress.ip_network(f"{router}/24", strict=False)
    except ValueError:
        return []
    return [str(ip) for ip in net.hosts()] if net.version == 4 else []


def nameless_of(lines: Mapping[str, Line]) -> List[Line]:
    """Devices of the own network whose address nobody knows."""
    return [x for x in lines.values() if x.kind in ("fixed", "phone") and not x.point and not x.ip]


__all__: Tuple[str, ...] = ("Turns", "addresses", "nameless_of", "neighbours")
