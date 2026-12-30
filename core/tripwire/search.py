# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who searches? Counts how many different things one device asks for in a sliding window:
addresses of the network, or closed ports of this box.

Pure: it is told what was asked and when (a steady clock), and answers with a :class:`Found` as
soon as and as long as that is a search. Three windows, because a search can be quick or patient.
What a device asked for on its first day raises its own limit a little (a router and a smart
home hub ask for many), but never so far that a search of the whole network would pass.
"""
from __future__ import annotations

from collections import OrderedDict
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Set, Tuple

from core.tripwire import limits

THINGS = 1024                               # so many are remembered for one device


class Found(NamedTuple):
    n: int                                  # different things ...
    seconds: float                          # ... within so long
    usual: bool = False                     # on its first day, and not more than a router may:
    #                                         it can be what this device always does


class _Asker:
    __slots__ = ("asked", "begin", "grown", "last")

    def __init__(self) -> None:
        self.asked: "OrderedDict[Any, float]" = OrderedDict()   # thing -> when last, oldest first
        self.begin: Optional[float] = None  # of the search that goes on
        self.grown = self.last = 0.0        # when something new came last, and when it searched


class Search:
    """``lines``: (seconds, how many) as in :mod:`limits`; ``most``: up to where a device's own
    first day can raise them; ``size``: how many things there are to ask for."""

    def __init__(self, lines: Sequence[Tuple[int, int]],
                 most: Optional[Sequence[Tuple[int, int]]] = None, size: int = 254) -> None:
        self.windows = [seconds for seconds, _n in lines]
        self.base = [min(n, max(limits.SHARE_LEAST, int(limits.SHARE * size))) for _s, n in lines]
        self.most = [max(b, min(n, max(b + 1, int(.9 * size)))) for b, (_s, n) in
                     zip(self.base, most)] if most else list(self.base)
        self._askers: "OrderedDict[str, _Asker]" = OrderedDict()

    def limits(self, usual: Optional[Sequence[int]] = None, router: bool = False) -> List[int]:
        """What this device may ask for in each window."""
        if router:
            return list(self.most)
        if usual is None:
            return list(self.base)
        return [min(m, max(b, int(limits.USUAL * u))) for b, m, u in
                zip(self.base, self.most, usual)]

    def ask(self, who: str, thing: Any, t: float, *, usual: Optional[Sequence[int]] = None,
            router: bool = False, learning: bool = False) -> Tuple[Optional[Found], List[int]]:
        """(the search, if it is one, how many different things in each window). ``learning``:
        this is the device's first day."""
        a = self._askers.get(who)
        if a is None:
            a = self._askers[who] = _Asker()
            while len(self._askers) > limits.ASKERS:
                self._askers.popitem(last=False)
        self._askers.move_to_end(who)
        if a.begin is not None and t - a.last > limits.GAP:
            a.asked.clear()                 # that one is over and told
            a.begin = None
        before = a.asked.pop(thing, None)
        a.asked[thing] = t
        while a.asked and (len(a.asked) > THINGS
                           or t - next(iter(a.asked.values())) > self.windows[-1]):
            a.asked.popitem(last=False)
        counts = self._counts(a, t)
        allowed = self.limits(usual, router)
        # Asked again within the window, it is nothing new: a device that searched and now only
        # talks to its router does not search any more.
        over = [i for i, seconds in enumerate(self.windows)
                if counts[i] >= allowed[i] and (before is None or t - before > seconds)]
        if not over:
            return None, counts
        if a.begin is None:
            a.begin = self._begin(a, t, self.windows[over[0]])
        a.last = t
        if before is None or before < a.begin:
            a.grown = t
        n = sum(1 for at in a.asked.values() if at >= a.begin)
        surely = any(counts[i] >= self.most[i] for i in over)
        return Found(n, max(0.0, a.grown - a.begin), learning and not surely), counts

    def _counts(self, a: _Asker, t: float) -> List[int]:
        counts, i = [0] * len(self.windows), 0
        for n, at in enumerate(reversed(a.asked.values())):
            while t - at > self.windows[i]:
                counts[i] = n
                i += 1
        for rest in range(i, len(counts)):
            counts[rest] = len(a.asked)
        return counts

    @staticmethod
    def _begin(a: _Asker, t: float, window: int) -> float:
        """When it began: back from now as long as no pause is longer than a sixth of the
        window. What the device asked for before that belongs to its ordinary day."""
        begin = t
        for at in reversed(a.asked.values()):
            if begin - at > window / 6:
                break
            begin = at
        return begin


class Usual:
    """What is usual for each device: the most it asked for in each window on its first day.
    Times are those of the clock on the wall: the first day goes on after a restart."""

    def __init__(self, stored: Any = None) -> None:
        self.rows: Dict[str, dict] = {}
        self._new: Set[str] = set()         # devices whose first day began in this process
        self.changed = False
        for mac, row in stored.items() if isinstance(stored, dict) else ():
            if isinstance(row, dict) and isinstance(row.get("since"), (int, float)) \
                    and isinstance(row.get("most"), list) and len(row["most"]) == 3 \
                    and all(isinstance(n, int) and 0 <= n < 1e6 for n in row["most"]):
                self.rows[str(mac)] = {"since": row["since"], "most": list(row["most"]),
                                       "last": row.get("last") or row["since"]}

    def learning(self, mac: str, wall: float) -> bool:
        row = self.rows.get(mac)
        if row is None or wall < row["since"] - limits.HOUR:        # the clock was set back
            if row is None and len(self.rows) >= limits.ASKERS:
                self._make_room(wall)
            self._new.add(mac)
            self.rows[mac] = {"since": wall, "most": (row or {}).get("most") or [0, 0, 0],
                              "last": wall}
            self.changed = True
            return True
        return wall - row["since"] < limits.LEARN

    def _make_room(self, wall: float) -> None:
        """Whoever is still on its first day and asked for least goes first: a flood of invented
        devices must not make it forget the real ones."""
        def worth(mac: str) -> tuple:
            row = self.rows[mac]
            known = wall - row["since"] >= limits.LEARN
            return known, 0 if known else sum(row["most"]), row["last"]
        gone = min(self.rows, key=worth)
        del self.rows[gone]
        self._new.discard(gone)

    def shift(self, by: float) -> None:
        """The clock was set: a first day that began by the wrong one begins by the right one."""
        for mac in self._new:
            self.rows[mac]["since"] += by
            self.rows[mac]["last"] += by
            self.changed = True

    def of(self, mac: str) -> Optional[List[int]]:
        row = self.rows.get(mac)
        return row["most"] if row else None

    def note(self, mac: str, counts: Sequence[int], wall: float, learning: bool) -> None:
        row = self.rows[mac]
        if wall - row["last"] > limits.HOUR:
            row["last"], self.changed = wall, True
        if learning and any(n > m for n, m in zip(counts, row["most"])):
            row["most"] = [max(n, m) for n, m in zip(counts, row["most"])]
            self.changed = True
