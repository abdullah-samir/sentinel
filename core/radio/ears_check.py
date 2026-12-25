# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""One check of all ears: the same minute, the same place, the same router. The free USB
adapter hands over every beacon with its time; the board says every ten seconds how many it
heard. So the adapter's beacons are cut at the moments when the board's lines arrived, and
both ears are compared piece by piece: one lucky moment makes no ear the better one.
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
from statistics import median, mode
from typing import Any, Dict, List, Optional, Sequence, Tuple

from core import ear                       # called as ear.tap: the tests put another one there
from core.radio import hearing, protocol
from core.radio.beacons import Tally
from core.radio.ears_math import TOO_MANY
from core.radio.files import number

SECONDS = 60.0
LONGEST = 80.0                             # until the board has sent its seventh line
PIECES = 6                                 # of ten seconds
AHEAD, WINS = 0.10, 5                      # so far ahead, and ahead in five of six pieces
SENDERS_MAX = 300                          # somebody could invent thousands
_USUAL_S = .1024
Pairs = List[Tuple[int, int]]              # (heard, sent)


def better(a: Sequence[Tuple[int, int]], b: Sequence[Tuple[int, int]]) -> str:
    """"a", "b" or "" (about the same, or cut short). The same pieces of ten seconds of both."""
    pairs = [(x[0] / x[1], y[0] / y[1]) for x, y in zip(a, b) if x[1] and y[1]]
    if len(pairs) < PIECES:
        return ""
    ahead = sum(x - y for x, y in pairs) / len(pairs)
    for name, by, wins in (("a", ahead, sum(x > y for x, y in pairs)),
                           ("b", -ahead, sum(y > x for x, y in pairs))):
        if by >= AHEAD and wins * PIECES >= WINS * len(pairs):
            return name
    return ""


@dataclass
class Check:
    """``listen`` runs on the adapter's thread, everything else on the engine's; what they
    share is only ever added to."""
    bssid: str                             # the access point whose beacons count
    channel: int
    by: str = ""
    board: bool = False                    # does the big antenna count along?
    lines: List[Tuple[float, Dict[str, Tally]]] = field(default_factory=list)
    full: bool = False                     # the board's list had no room for all
    begun: Optional[float] = None          # steady seconds
    ended: Optional[float] = None
    stop: bool = False                     # somebody has ended it
    _heard: Dict[str, List[float]] = field(default_factory=dict)
    _dbm: List[int] = field(default_factory=list)
    _beat: List[float] = field(default_factory=list)

    # --- the adapter's thread --------------------------------------------------
    def listen(self, iface: str, box) -> None:
        self.begun = box.mono()
        try:
            ear.tap(iface, self._take, lambda: box.stopping() or self._over(box.mono()),
                    beacons=True)
        finally:
            self.ended = box.mono()

    def _take(self, f: ear.Frame) -> None:
        if f.beacon is None or (f.sender not in self._heard and f.sender != self.bssid
                                and len(self._heard) >= SENDERS_MAX):
            return
        self._heard.setdefault(f.sender, []).append(f.at)
        if f.sender == self.bssid:
            self._beat.append(round(f.beacon.interval_s, 6))
            if f.dbm is not None:
                self._dbm.append(f.dbm)

    def _over(self, mono: float) -> bool:
        took = mono - self.begun
        return self.stop or took >= LONGEST or took >= SECONDS and (
            not self.board or sum(at >= self.begun for at, _ in list(self.lines)) > PIECES)

    # --- the engine's ------------------------------------------------------------
    def left(self, mono: float) -> int:
        """Seconds; 0 while it only waits for the board's last line."""
        return round(max(0.0, SECONDS - (mono - self.begun))) if self.begun is not None \
            else round(SECONDS)

    def rows(self, mono: float) -> List[dict]:
        """What each ear has heard so far: the big antenna first, if it counts along."""
        if self.begun is None:
            return []
        end = self.ended if self.ended is not None else mono
        took, out = end - self.begun, []
        mine, inside = self._heard.get(self.bssid, []), self._inside(end)
        if len(inside) > 1:
            tallies = [t[self.bssid] for _, t in inside[1:] if self.bssid in t]
            loud = [t.rssi for t in tallies if t.heard and t.rssi is not None]
            points: Dict[str, List[int]] = {}
            for _, t in inside[1:]:
                for bssid, one in t.items():
                    pair = points.setdefault(bssid, [0, 0])
                    pair[0], pair[1] = pair[0] + one.heard, pair[1] + one.sent
            out.append(_row("board", sum(t.heard for t in tallies),
                            sum(t.sent for t in tallies), loud,
                            sum(h >= s / 2 for h, s in points.values() if s)))
        beat = mode(self._beat) if self._beat else _USUAL_S
        beat = beat if .02 <= beat <= 1.03 else _USUAL_S
        out.append(_row("adapter", len(mine), round(took / beat), list(self._dbm),
                        sum(len(at) >= took / _USUAL_S / 2 for at in list(self._heard.values()))))
        if self.full:                      # then its number of networks says nothing
            for row in out:
                row["networks"] = None
        return out

    def best(self) -> str:
        """The key of the ear that is clearly better, "" when there is none."""
        inside, mine = self._inside(self.ended or 0.0), self._heard.get(self.bssid, [])
        a, b = [], []
        for (t0, _), (t1, tallies) in zip(inside, inside[1:]):
            t = tallies.get(self.bssid)
            if t is not None:
                a.append((t.heard, t.sent))
                b.append((bisect_right(mine, t1) - bisect_right(mine, t0), t.sent))
        return {"a": "board", "b": "adapter"}.get(better(a, b), "")

    @property
    def deaf_adapter(self) -> bool:
        """It heard nobody at all, not even neighbours."""
        return self.ended is not None and not self._heard

    def _inside(self, end: float) -> List[Tuple[float, Dict[str, Tally]]]:
        return [x for x in self.lines if self.begun <= x[0] <= end]


def kept_checks(kept: Any, most: int) -> List[dict]:
    """The checks from the file of before the last restart. ``ValueError`` (or ``TypeError``,
    ``KeyError``) when it is damaged."""
    if not isinstance(kept, list) or len(kept) > most:
        raise ValueError("not the last checks")
    out = []
    for check in kept:
        rows = []
        for r in check["rows"]:
            whole = {k: protocol.whole(r[k]) for k in ("heard", "wanted")}
            if r["key"] not in ("board", "adapter") or None in whole.values() or (
                    r["share"] is not None and hearing.of_100(r["share"]) is None):
                raise ValueError("not the row of an ear")
            rows.append({"key": r["key"], **whole, "share": r["share"],
                         "signal": protocol.strength(r["signal"]),
                         "networks": protocol.whole(r["networks"])})
        at = number(check["at"])
        if at is None or not 1 <= len(rows) <= 2 or check["best"] not in ("", "board", "adapter"):
            raise ValueError("not a check")
        out.append({"at": at, "rows": rows, "best": check["best"],
                    "channel": protocol.channel(check["channel"])})
    return out


def _row(key: str, heard: int, wanted: int, loud: Sequence[int], networks: int) -> dict:
    true = wanted >= 50 and heard <= TOO_MANY * wanted + 3
    return {"key": key, "heard": heard, "wanted": wanted,
            "share": round(min(1.0, heard / wanted), 3) if true else None,
            "signal": round(median(loud)) if loud else None, "networks": networks}
