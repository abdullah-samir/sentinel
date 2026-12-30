# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The rules of the radio guard: how long the board really listened and when it was deaf, who
is new on the own network, and whether the board sits on the router's channel.

Clocks are passed in. ``mono`` is a steady clock in seconds; lengths never come from the time
of day, because this Pi has no clock of its own: it starts with the time of its last shutdown
and jumps forward by minutes as soon as it has reached a time server.

15 s, 5 frames a second and 4 lists come from the real board's record and from simulations;
24 hours, 3 an hour and 15 minutes were set by hand.
"""
from __future__ import annotations

import json
from collections import deque
from itertools import islice
from pathlib import Path
from statistics import median
from typing import Any, Callable, Deque, Dict, Iterable, List, NamedTuple, Optional, Tuple

from core.oui import mac_key
from core.radio import files

BEAT_MAX = 15.0            # s between two heartbeats (one comes every 5 s, two may get lost)
MIN_RATE = 5.0             # frames a second; the own router alone sends 10 beacons a second
GAP_S = 60.0               # a shorter pause is no gap: a restart of the board costs seconds
DEAF_S = 120.0             # so long without frames before it is said
WRAP = 2 ** 32             # the board counts its milliseconds in 32 bits
LEARN_S = 86400.0          # of listening at an own access point, before "new" is said there
LISTS = 4                  # signs of life in so many lists, when nothing tells who is joined
NEW_PER_HOUR, CROWD_S = 3, 6 * 3600.0
POINT_S = 120.0            # an own access point sends 10 beacons a second
UNHEARD_S = 600.0          # none of them for so long: the own network is not here
MOVED_S = 120.0            # so long on another channel before it is said
KEEP = 500                 # addresses
GAPS_MAX = 500             # a loose cable makes many a day, and each one counts


# --------------------------------------------------------------------------- #
# how long the board listened
# --------------------------------------------------------------------------- #
class Gap(NamedTuple):
    start: float                             # steady seconds
    end: Optional[float]                     # None: it goes on
    why: str                                 # a key of guard_words.GAPS


class _Pause:
    """One time without listening. Its reason can change while it lasts (the board was silent,
    and now the router is on another channel); it is called by the one that held longest."""

    def __init__(self, start: float, why: str) -> None:
        self.start = self.at = start         # ``at``: since when the present reason holds
        self.why = why
        self._spent: Dict[str, float] = {}

    def turn(self, why: str, at: float) -> None:
        self._spent[self.why] = self._spent.get(self.why, 0.0) + at - self.at
        self.why, self.at = why, at

    def main(self, end: float) -> str:
        spent = {**self._spent, self.why: self._spent.get(self.why, 0.0) + end - self.at}
        return max(spent, key=lambda why: spent[why])


class Listening:
    """Told every heartbeat; ``tick`` now and then. ``heard``: seconds of proven listening,
    ``first``: when they began (None: nothing is proven yet), ``since``: begin of the present
    stretch, which only a listed gap ends."""

    def __init__(self, mono: float = 0.0) -> None:
        """``mono``: now. Until the first proof the board counts as not heard."""
        self.heard = 0.0
        self.first: Optional[float] = None
        self.since: Optional[float] = None
        self._gaps: Deque[Gap] = deque(maxlen=GAPS_MAX)
        self._rates: Deque[float] = deque(maxlen=6)
        self._up: Optional[int] = None
        self._count = 0
        self._at = mono
        self._now: Optional[_Pause] = _Pause(mono, "silent")

    def heartbeat(self, up_ms: int, count: int, mono: float, block: str = "",
                  blocked: Optional[float] = None) -> float:
        """``count``: the frames that the board has heard since its start. ``block``: why this
        listening is worth nothing ("off": nobody wants it, "channel": the own network is on
        another one, "unheard": it is not heard any more), ``blocked``: since when, if that
        shows only later. Returns the seconds that this heartbeat proves, 0 for none."""
        up, seen, before = self._up, self._count, self._at
        self._up, self._count, self._at = up_ms, count, mono
        if up is None:
            return 0.0
        step = (up_ms - up) % WRAP / 1000    # by the board's own clock: a late reader costs nothing
        if block == "off":
            why = "off"
        elif up_ms < up < WRAP - 60_000:
            why = "restart"
        elif not 0 < step <= BEAT_MAX:
            why = "silent"
        else:
            why = "nothing" if (count - seen) / step < MIN_RATE else block
        if why:
            self._pause(before if why != block or blocked is None else min(before, blocked),
                        why, mono)
            return 0.0
        self._rates.append((count - seen) / step)
        self._resume(before)
        self.heard += step
        return step

    def tick(self, mono: float, last_line: Optional[float], quiet: str,
             block: str = "") -> None:
        """``last_line``: when the board said something last, ``quiet``: why nothing comes, if
        nothing comes ("silent", "closed": no board, "unlinked": somebody has cut the link)."""
        if block == "off":
            self._pause(mono, "off", mono)
        elif last_line is None or mono - last_line > BEAT_MAX:
            self._pause(mono if last_line is None else last_line, quiet, mono)

    @property
    def why(self) -> str:
        """Why nothing is heard now, "" while it listens."""
        return self._now.why if self._now else ""

    @property
    def why_since(self) -> Optional[float]:
        """Since when this is the reason."""
        return self._now.at if self._now else None

    def deaf_for(self, mono: float) -> float:
        return mono - self._now.start if self._now else 0.0

    @property
    def frames_s(self) -> Optional[int]:
        return round(median(self._rates)) if self._rates and not self._now else None

    def listed(self, mono: float) -> List[Gap]:
        """The gaps so far, the oldest first; a present one has no end."""
        now = [Gap(self._now.start, None, self._now.main(mono))] \
            if self._now and self.deaf_for(mono) >= GAP_S else []
        return [*self._gaps, *now]

    def _pause(self, start: float, why: str, mono: float) -> None:
        """``start``: when it began, if it begins only now."""
        now = self._now
        if now is None:
            self._now = _Pause(start, why)
            self._rates.clear()
        elif why == "restart" and now.why == "silent" and self._at - now.at < 180:
            now.why = why                    # it was silent because it restarted
        elif why != now.why:
            now.turn(why, mono)

    def _resume(self, at: float) -> None:
        now, self._now = self._now, None
        if now and at - now.start >= GAP_S:
            self._gaps.append(Gap(now.start, at, now.main(at)))
            self.since = at
        if self.first is None:
            self.first = self.since = at


def epoch(moment: float, now: float, mono: float) -> float:
    """A steady time as the time of day, asked for when it is shown: so a jump of the clock
    puts all of them right."""
    return now - (mono - moment)


def previous_end(spool: Path, tail: int = 100_000) -> Optional[float]:
    """When the last line of the process before this one arrived (``frames.jsonl`` of
    ``core.esp_link``; its line numbers begin again with every process). Ask some seconds after
    the first line of this one, and believe the difference to the own start only once the clock
    has been set."""
    try:
        with open(spool, "rb") as fh:
            fh.seek(max(0, spool.stat().st_size - tail))
            lines = fh.read().splitlines()
    except OSError:
        return None
    rows = []
    for line in lines:
        try:
            r = json.loads(line)
            rows.append((float(r["at"]), int(r["seq"])))
        except (ValueError, TypeError, KeyError, RecursionError):
            continue                         # cut off at the front, or zeros after a power cut
    return next((a[0] for a, b in reversed(list(zip(rows, rows[1:]))) if b[1] < a[1]), None)


# --------------------------------------------------------------------------- #
# gaps by the time of day: {"from", "to" (None: it goes on), "why"}
# --------------------------------------------------------------------------- #
def join(gaps: Iterable[dict]) -> List[dict]:
    """These gaps, the oldest first, with those as one between which less than a minute lies;
    the longest piece gives the reason. Damaged and reversed ones are left out."""
    good = []
    for g in gaps:
        start, end = (files.number(g.get("from")), g.get("to")) if isinstance(g, dict) \
            else (None, None)
        end = float("inf") if end is None else files.number(end)
        if start is not None and end is not None and end > start:
            good.append((start, end, str(g.get("why") or "")))
    out: List[list] = []                     # [from, to, why, length of the longest piece]
    for start, end, why in sorted(good):
        if out and start - out[-1][1] < GAP_S:
            last = out[-1]
            last[1] = max(last[1], end)
            if end - start > last[3]:
                last[2:] = why, end - start
        else:
            out.append([start, end, why, end - start])
    return [{"from": a, "to": None if b == float("inf") else b, "why": why}
            for a, b, why, _ in out]


def heard(gaps: Iterable[dict], since: float, until: float) -> Tuple[float, List[dict]]:
    """How many seconds of this time the box listened, and the gaps cut to it. The one place
    where hours are counted, so number, strip and list always agree."""
    cut = []
    for g in join(gaps):
        start, end = max(since, g["from"]), until if g["to"] is None else min(until, g["to"])
        if end > start:
            cut.append({"from": start, "to": end, "why": g["why"]})
    return max(0.0, until - since - sum(g["to"] - g["from"] for g in cut)), cut


# --------------------------------------------------------------------------- #
# somebody new
# --------------------------------------------------------------------------- #
def times(value: Any, most: int = KEEP) -> Dict[str, float]:
    """A stored ``{address: number}`` without what does not belong there."""
    return {k: v for k, v in list(value.items())[-most:]
            if mac_key(k) == k and files.number(v) is not None} if isinstance(value, dict) else {}


def young_ones(value: Any) -> Dict[str, str]:
    """The same for ``{address: access point}``."""
    return {k: v for k, v in list(value.items())[-KEEP:]
            if mac_key(k) == k and isinstance(v, str) and mac_key(v) == v} \
        if isinstance(value, dict) else {}


class Newcomers:
    """Notices devices on the own access points that no scan and no earlier day has met.
    ``met`` (address -> epoch), ``learned`` (access point -> seconds listened) and ``young``
    must outlast a restart.

    ``young``: who was heard first at an access point on 5 GHz while that one was still being
    learned (address -> that access point). It is not new there later. But when it comes to one
    that has long been learned, it is as new there as without the ear for 5 GHz."""

    def __init__(self, met: Any = None, learned: Any = None, young: Any = None) -> None:
        self.met, self.learned = times(met), times(learned, 64)
        self.young = young_ones(young)
        self._told: Deque[float] = deque(maxlen=NEW_PER_HOUR)
        self._crowd: Optional[float] = None

    def listened(self, points: Iterable[str], seconds: float) -> None:
        """The own access points of the latest list, and the seconds listened since the one
        before."""
        for bssid in points:
            self.learned[bssid] = min(LEARN_S, self.learned.get(bssid, 0.0) + seconds)

    def look(self, mac: str, bssid: str, now: float, mono: float, *, joined: bool,
             in_book: bool, book: bool, private: bool, keep: Callable[[str], bool],
             far: bool = False) -> str:
        """A device was heard on an own access point. ``joined``: it is on the network, as far
        as anybody can tell; ``in_book``: the address book knows exactly this address, ``book``:
        there is an address book at all; ``keep``: whose place must not be taken when the
        memory is full. ``far``: the access point is on 5 GHz. Says "new", "crowd" (many at
        once: once, not for each) or ""."""
        if private or mac in self.met or not (joined or in_book):
            return ""
        if far and book and not in_book and self.learned.get(bssid, 0.0) < LEARN_S \
                and max(self.learned.values(), default=0.0) >= LEARN_S:
            if len(self.young) < KEEP:
                self.young.setdefault(mac, bssid)
            return ""
        if self.young.pop(mac, "") == bssid:
            self.met[mac] = now
            return ""
        self.met[mac] = now                  # also from the book: deleted scans make nobody new
        if len(self.met) > KEEP:
            self._make_room(keep)
        if in_book or not book or self.learned.get(bssid, 0.0) < LEARN_S:
            return ""
        if len(self._told) < NEW_PER_HOUR or mono - self._told[0] >= 3600:
            self._told.append(mono)
            return "new"
        if self.crowded(mono):
            return ""
        self._crowd = mono
        return "crowd"

    def crowded(self, mono: float) -> bool:
        """Was "many at once" said lately?"""
        return self._crowd is not None and mono - self._crowd < CROWD_S

    def _make_room(self, keep: Callable[[str], bool]) -> None:
        """The oldest go first. Fifty at a time, so that a flood does not cost this for each."""
        gone = list(islice((m for m in self.met if not keep(m)), 50)) or list(self.met)[:50]
        for mac in gone:
            del self.met[mac]


# --------------------------------------------------------------------------- #
# the right channel?
# --------------------------------------------------------------------------- #
class Channel(NamedTuple):
    right: Optional[bool]                    # None: cannot be said
    own: Optional[int]                       # the channel of the own network
    why: str                                 # link, heard, moved, adjacent, unheard, unknown


def channel(board: Optional[int], link: Optional[int], link_bssid: str,
            points: Dict[str, float], mono: float, missed: float,
            named: Dict[str, int]) -> Channel:
    """``link``: the 2.4 GHz channel of the Pi's own connection, None on a cable, on 5 GHz or
    without one. ``points``: own access point -> when the board heard it last. ``missed``:
    how long the board has been listening without any of them. ``named``: own access point ->
    the channel that its beacons name: slow ones can be read up to two channels away, so hearing
    one proves nothing when it names another channel."""
    near = [b for b, at in points.items() if mono - at <= POINT_S]
    here = [b for b in near if named.get(b, board) == board]
    if board is None:
        return Channel(None, link, "unknown")
    if link == board:
        return Channel(True, link, "link")
    if link is not None:
        # The one that the Pi uses is elsewhere, whatever its beacons said last.
        if any(b != link_bssid for b in here):
            return Channel(True, board, "heard")
        return Channel(False, link, "adjacent" if near else "moved")
    if here:
        return Channel(True, board, "heard")
    if near:
        return Channel(False, min(named[b] for b in near), "adjacent")
    return Channel(None, None, "unheard" if missed >= UNHEARD_S else "unknown")


class Steady:
    """Says a change once, and only when it has lasted: a router that restarts may try another
    channel for a minute."""

    def __init__(self, seconds: float) -> None:
        self.seconds, self.value = seconds, None
        self.since: Optional[float] = None   # when the accepted value was there first
        self._new: Any = None
        self._at = 0.0

    def feed(self, value: Any, mono: float) -> bool:
        """True in the moment in which another value is accepted. None changes nothing."""
        if value is None or value == self.value:
            self._new = None
            return False
        if value != self._new:
            self._new, self._at = value, mono
        if mono - self._at < self.seconds:
            return False
        first, self.value, self.since, self._new = self.value is None, value, self._at, None
        return not first
