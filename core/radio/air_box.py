# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the box knows besides the picture of the air: how much it is sending itself, and on
which Wi-Fi channels another ear has heard an access point.

Both decide what a name is worth. The Pi's own Wi-Fi sends centimetres beside the two small
radios, so a lit band may be nothing but the box. And energy alone never proves Wi-Fi: only
where an access point was read as well may the picture call it sure.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from core.radio.air_rules import own_share
from core.radio.known import wifi_ifaces

STALE = 5.0                                # seconds; older counters say nothing about one row
LOOK = 30.0                                # ... between two looks at which adapters there are


class Sending:
    """The share of its time in which this box was on the air, from the kernel's counters. Asked
    for every row on the engine's thread, so it looks only now and then which adapters there are."""

    def __init__(self, net: Path = Path("/sys/class/net")) -> None:
        self._net = net
        self._ifaces: Optional[List[str]] = None
        self._looked = 0.0
        self._last: Optional[Tuple[float, int, int]] = None        # when, frames, bytes

    def share(self, mono: float) -> Optional[float]:
        """Since the last call. None at the first one, after a pause, or when the counters say
        nothing: an adapter came or went, or one began again."""
        if self._ifaces is None or not 0 <= mono - self._looked < LOOK:
            self._looked, there = mono, wifi_ifaces(self._net)
            if there != self._ifaces:
                self._ifaces, self._last = there, None
        frames, octets = (sum(self._counter(i, name) for i in self._ifaces)
                          for name in ("tx_packets", "tx_bytes"))
        before, self._last = self._last, (mono, frames, octets)
        if before is None or not 0 < mono - before[0] <= STALE \
                or frames < before[1] or octets < before[2]:
            return None
        return own_share(frames - before[1], octets - before[2], mono - before[0])

    def _counter(self, iface: str, name: str) -> int:
        try:
            with open(f"{self._net}/{iface}/statistics/{name}", "rb") as fh:
                return int(fh.read(32))
        except (OSError, ValueError):
            return 0


def _in_band(channel: Any) -> Optional[int]:
    return channel if type(channel) is int and 1 <= channel <= 13 else None


def _here(home) -> Tuple[Any, ...]:
    """The own access points of this place. Without any connection the box may be anywhere, and
    what it remembers is from everywhere."""
    return tuple(home.points.values()) if home.link or home.router[1] else ()


def channels(home, points: Iterable = ()) -> Tuple[int, ...]:
    """The Wi-Fi channels on which an access point was really heard here: the own ones, and
    those of ``points`` (``box.presence.points``, only with the addition). Networks of earlier
    runs do not count: the box is carried around."""
    return tuple(sorted({ch for p in (*_here(home), *points)
                         if (ch := _in_band(p.channel))}))


def linked(home) -> Optional[int]:
    """The 2.4 GHz channel on which this box itself sends to its network, None when it is on
    5 GHz, on a cable or not connected."""
    return _in_band(home.link.channel) if home.link else None


def beside(home, share: Optional[float]) -> Optional[float]:
    """What of the box's own sending the two small radios can hear: nothing of it on 5 GHz."""
    return None if home.link and linked(home) is None else share


def own_channel(home) -> Optional[int]:
    """The 2.4 GHz channel of the own network: that of the Pi's connection, else that of the
    first access point that is certainly ours. None when it is not known."""
    return linked(home) or next((ch for p in _here(home) if home.tie(p.bssid) == "own"
                                 and (ch := _in_band(p.channel))), None)


def stations(home, points: Iterable = ()) -> List[Dict[str, Any]]:
    """The access points on each channel: the own ones by the name of their network, those of
    others only as a number. Channels without any are left out."""
    own: Dict[int, List[str]] = {}
    others: Dict[int, int] = {}
    for p in _here(home):
        if channel := _in_band(p.channel):
            own.setdefault(channel, []).append(p.ssid)
    for p in points:
        channel = _in_band(p.channel)
        if channel and p.mac not in home.own and not home.is_own(p.mac):
            others[channel] = others.get(channel, 0) + 1
    return [{"channel": ch, "own": sorted(set(filter(None, own.get(ch, ())))) or
             (["your network"] if ch in own else []), "others": others.get(ch, 0)}
            for ch in sorted({*own, *others})]
