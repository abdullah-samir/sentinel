# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The arithmetic of the reach test: from the beacons heard at one spot to its strength, and
from the spots of a walk to one piece of advice. (The words for a strength are those of
``core.radio.words``, the same on every page.)

An access point announces itself about ten times a second (a beacon). The middle of all its
beacons in the six seconds in which the person turns round once is the value of the spot.
Turning matters more than time: waves add up or cancel within centimetres, and the own body
takes some dB, so a box that is held still measures its few centimetres and not the room.
Only beacons count: fast data frames are sent several dB weaker, and with them a download
would make every room look worse.

Pure functions and a small memory: no I/O, and no clock of its own. Times are steady seconds.
Of other people's access points nothing is kept but a number.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from statistics import median
from typing import (TYPE_CHECKING, Callable, Deque, Dict, List, Mapping, Optional, Sequence,
                    Tuple)

if TYPE_CHECKING:
    from core.ear import Frame             # .at .sender .dbm .beacon(.ssid .channel .protected)

SPOT_S, MORE_S = 6.0, 4.0                  # one turn; once more when hardly anything was heard
HOP_S = 0.5                                # on each channel when the own network has several
ENOUGH = 5                                 # beacons that make a value (58 are sent in 6 s)
NEAR = -78                                 # whoever was this strong does not fade in a second
SUDDEN_S = 20.0
# the advice, in dBm and dB
FINE, WEAK = -67, -78                      # calls and video work; devices may drop out
BASE = -70                                 # a second access point must hear the router so well
DEEP, STEPS = 10, 2                        # a real fall; spots apart that are neighbours


# --------------------------------------------------------------------------- #
# what was heard
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Heard:
    bssid: str
    dbm: int                               # the middle of its beacons
    n: int                                 # how many
    open: bool = False                     # it asks for no password


class Ear:
    """The beacons of the own access points in the last minutes, and on which channel the
    adapter was when. ``own(bssid)``: one of ours? ``named(ssid)``: does it use our name?"""

    KEEP_S = 90.0

    def __init__(self, own: Callable[[str], bool], named: Callable[[str], bool]) -> None:
        self.own, self.named = own, named
        self._mine: Deque[Frame] = deque(maxlen=5000)
        self._others: Dict[int, int] = {}                 # half second -> their beacons
        self._namesakes: Dict[str, float] = {}            # not ours, but with our name
        self._tuned: Deque[Tuple[float, int]] = deque(maxlen=600)
        self.company = 0.0                 # neighbours' beacons a second when ours came last

    @property
    def ever(self) -> bool:
        """Was one of ours heard at all in this walk? Before that, silence means nothing."""
        return bool(self._mine)

    def tune(self, at: float, channel: int) -> None:
        """From now on it listens to this channel; 0: it does not listen any more."""
        if not self._tuned or self._tuned[-1][1] != channel:
            self._tuned.append((at, channel))

    def add(self, f: "Frame") -> None:
        """What ``core.ear.tap(..., beacons=True)`` hands over."""
        if f.beacon is None or f.dbm is None:
            return
        slot = int(f.at * 2)
        if self.own(f.sender):
            if not self._mine or slot != int(self._mine[-1].at * 2):
                self.company = self.others(f.at - 5, f.at)
            self._mine.append(f)
            while f.at - self._mine[0].at > self.KEEP_S:
                self._mine.popleft()
            return
        if slot not in self._others:
            self._others = {s: n for s, n in self._others.items()
                            if slot - s < 2 * self.KEEP_S}
        self._others[slot] = self._others.get(slot, 0) + 1
        if self.named(f.beacon.ssid) and len(self._namesakes) < 200:
            self._namesakes[f.sender] = f.at

    def listened(self, start: float, end: float) -> float:
        """Seconds between the two times in which it listened at all."""
        total, tuned = 0.0, list(self._tuned)
        for (at, on), (until, _) in zip(tuned, tuned[1:] + [(end, 0)]):
            if on:
                total += max(0.0, min(end, until) - max(start, at))
        return total

    def window(self, start: float, end: float) -> List[Heard]:
        """The own access points heard between the two times, the strongest first."""
        by: Dict[str, List[Frame]] = {}
        for f in self._mine:
            if start <= f.at < end:
                by.setdefault(f.sender, []).append(f)
        out = []
        for bssid, heard in by.items():
            out.append(Heard(bssid, round(median(f.dbm for f in heard)), len(heard),
                             not heard[-1].beacon.protected))
        return sorted(out, key=lambda h: (-h.dbm, h.bssid))

    def others(self, start: float, end: float) -> float:
        """Beacons of other people's access points a second."""
        n = sum(self._others.get(slot, 0) for slot in range(int(start * 2), int(end * 2)))
        return n / max(0.5, end - start)

    def namesakes(self, since: float) -> int:
        """How many access points that we do not know as ours have used our network's name."""
        return sum(1 for at in self._namesakes.values() if at >= since)

    def last(self, before: float) -> Optional[Tuple[float, int]]:
        """(when an own access point was heard last before this time, how strong its last ten
        beacons were); None when none was."""
        one, at, strengths = "", 0.0, []
        for f in reversed(self._mine):
            if f.at < before and (not one or f.sender == one):
                one, at = one or f.sender, at or f.at
                strengths.append(f.dbm)
                if len(strengths) == 10:
                    break
        return (at, round(median(strengths))) if strengths else None

    def named_channels(self, start: float) -> Tuple[int, ...]:
        """The channels that the own access points have named since then."""
        out = set()
        for f in reversed(self._mine):
            if f.at < start:
                break
            out.add(f.beacon.channel)
        return tuple(sorted(c for c in out if c))


def spot_seconds(channels: int) -> float:
    """How long a spot takes: one turn, and three seconds on every channel."""
    return max(SPOT_S, 3.0 * channels)


class Tuner:
    """Which channel next? Ask every HOP_S. Usually the channels of the own access points, half
    a second each. When these are nowhere to be heard although they should be (at the start,
    or when a strong one ended all at once: a router that restarts may choose another
    channel), all of them in turn; but never while a spot is being measured."""

    def __init__(self, plan: Sequence[int], since: float) -> None:
        self.plan, self._since, self._turn = tuple(sorted(set(plan))), since, -1

    def next(self, ear: Ear, now: float, measuring: bool) -> int:
        self.plan = tuple(sorted(set(self.plan) | set(ear.named_channels(now - 5))))
        last = ear.last(now + 1)
        lost = now - self._since > 8 if last is None else \
            now - last[0] > 5 and last[1] >= NEAR
        ring = self.plan if self.plan and (measuring or not lost) else tuple(range(1, 14))
        self._turn += 1
        return ring[self._turn % len(ring)]

    def seconds(self) -> float:
        return spot_seconds(len(self.plan))


# --------------------------------------------------------------------------- #
# one spot
# --------------------------------------------------------------------------- #
def _result(signal: Optional[int] = None, ap: str = "", why: str = "", more: int = 0,
            open_: bool = False) -> dict:
    """Three kinds: ``signal`` = measured; neither ``signal`` nor ``why`` = an ear listened and
    heard nothing; ``why`` = not measured, because our network was "unheard" so far, the
    "router" fell silent, the listening was "cut" off, or the box is "offline". A spot where
    nobody could listen is not a weak spot."""
    return {"signal": signal, "why": why, "ap": ap, "more": more, "open": open_}


def by_adapter(ear: Ear, start: float, end: float) -> dict:
    """One spot, from the adapter that listens. Ask right at its end."""
    heard, seconds, more = ear.window(start, end), ear.listened(start, end), ear.namesakes(start)
    best = next((h for h in heard if h.n >= ENOUGH), None)
    if seconds < SPOT_S / 2 or best is None and seconds < 0.9 * SPOT_S:
        return _result(why="cut")
    if best is not None:
        return _result(best.dbm, best.bssid, more=more, open_=best.open)
    if not ear.ever:
        return _result(why="unheard", more=more)
    silent = heard[0].dbm >= NEAR if heard else _router_silent(ear, start, end)
    return _result(why="router" if silent else "", more=more)


def _router_silent(ear: Ear, start: float, end: float) -> bool:
    """Nothing of our own was heard: has the router fallen silent, rather than being too far
    away? Then it was strong when it was heard last, and the neighbours go on as before.
    Where there are none to compare with, only a sudden end counts."""
    last = ear.last(end)
    if last is None or last[1] < NEAR:
        return False
    if ear.company >= 3:
        return ear.others(start, end) >= ear.company / 2
    return start - last[0] < SUDDEN_S


def by_link(now: Optional[Tuple[str, int]], before: Optional[Tuple[float, int]]) -> dict:
    """The same from the box's own connection, when there is no second adapter. ``now``: its
    (access point, dBm) at the end of the spot, None when it has none or heard nothing for a
    second; it needs six seconds to follow. ``before``: (seconds between its last contact and
    OK, how strong it was then)."""
    if now is not None and now[1] > -95:
        return _result(now[1], now[0])
    # Lost because it was weak: that is a result. Lost out of the blue: the router. Not back
    # yet since an earlier spot: that says nothing about this one.
    return _result(why="offline" if before is None or before[0] > SUDDEN_S else
                   "router" if before[1] >= NEAR else "")


# --------------------------------------------------------------------------- #
# the whole walk
# --------------------------------------------------------------------------- #
def advice(spots: Sequence[Mapping]) -> dict:
    """``spots`` in the order of the walk: {"n", "signal", "why"}. Returns {"kind", "from",
    "to", "also"}, numbers of spots, for the sentence:
    few     fewer than two spots were measured
    fine    all are good enough for calls and video
    fair    none is weak; ``to`` is the lowest
    nowhere not one spot could carry a second access point: begin beside the router
    fall    between ``from`` and ``to`` it falls: a second one there, nearer to ``from``, may help
    gap     ``to`` is weak, and no spot near it is strong enough: measure one on the way"""
    s = [(x["n"], -100.0 if x["signal"] is None else float(x["signal"]))
         for x in spots if not x["why"]]
    out = {"kind": "few", "from": 0, "to": 0, "also": []}
    if len(s) < 2:
        return out
    high, (low, lowest) = max(v for _, v in s), min((v, n) for n, v in s)
    if low >= WEAK:
        return {**out, "kind": "fine" if low >= FINE else "fair", "to": lowest}
    if high < BASE:
        return {**out, "kind": "nowhere", "to": lowest}
    # Neighbours in the walk are neighbours in the house, as far as we can know. The strongest
    # spot is where the router stands: a second access point there would help nobody.
    pairs = [(abs(i - j), b, m, n) for i, (m, a) in enumerate(s) for j, (n, b) in enumerate(s)
             if abs(i - j) <= STEPS and BASE <= a < high and b < WEAK and a - b >= DEEP]
    _, _, near, weak = min(pairs) if pairs else (0, 0, 0, lowest)
    return {**out, "kind": "fall" if pairs else "gap", "from": near, "to": weak,
            "also": [n for n, v in s if v < WEAK and n != weak]}
