# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Jamming alarm: the disturbances, from their beginning to their end, and what the history
gets of them: ``jam`` once for each that is proven, ``jam_over`` when it has stayed away.

Pauses under a quarter of an hour belong to the same disturbance, also over a restart of the
dashboard, so one that comes and goes all night is one, not a hundred. Lengths are measured with
the steady clock; the time of day is only a label, put right when the clock is set.
"""
from __future__ import annotations

from typing import List, Optional, Tuple

from core.radio import jam_words as W

MERGE = 900.0                              # a pause this short belongs to the same one
KEEP = 600.0                               # one that lasts is written down this often
AWAY = MERGE + KEEP                        # after a start: was the box off for longer?
PROVEN = ("strong", "reserved")            # verdicts with a measured cause


class Spells:
    """``rows`` are those of the file (see ``jam_book``), changed in place."""

    def __init__(self, box, rows: List[dict], written: float) -> None:
        """``written``: when the file was. What lasted then has an unknown end."""
        self.box, self.rows = box, rows
        self.open: Optional[dict] = None       # the one that lasts
        mono = box.mono()
        self._ended = mono                     # steady: when the last one ended
        self._old_from, self._old_to = list(rows), list(rows)     # times from before this start
        self._old_pauses = [p for s in rows for p in s["pauses"]]
        self._due: List[Tuple[float, dict]] = []       # (steady time, spell) for "jam_over"
        for s in rows:
            if s["to"] is None:
                s["to"], s["cut"] = max(s["from"], written), True
            if s["told"] and not s["over"]:
                self._due.append((mono + MERGE, s))

    def last(self) -> Optional[dict]:
        """The newest with a measured cause that is over."""
        return next((s for s in reversed(self.rows) if s["to"] is not None
                     and s["verdict"] in PROVEN), None)

    def begin(self, verdict: str, ago: float, scan: bool, signs: List[dict]) -> None:
        """Something is wrong, and was already ``ago`` seconds before."""
        now, s = self.box.now(), self.rows[-1] if self.rows else None
        if s and self._goes_on(s, verdict, now):
            if not s["cut"]:                   # else nobody knows whether there was a pause
                s["pauses"].append([s["to"], max(s["to"], round(now - ago, 1))])
            s.update(to=None, cut=False, over=False)
            self._old_to = [o for o in self._old_to if o is not s]
            self._due = [d for d in self._due if d[1] is not s]
        else:
            s = {"from": round(now - ago, 1), "to": None, "verdict": verdict, "cut": False,
                 "told": False, "over": False, "scan": scan, "pauses": [], "signs": signs}
            self.rows.append(s)
        self.open = s

    def _goes_on(self, s: dict, verdict: str, now: float) -> bool:
        """Is it the last one that has come back? Strong signals need not be measured again:
        that takes a while. Reserved air is measured all the time, so a silence without it is
        something else."""
        if s["verdict"] != verdict and (s["verdict"], verdict) != ("strong", "unclear"):
            return False
        if any(o is s for o in self._old_to) and abs(now - s["to"]) > AWAY:
            return False                       # the box was off for longer than a pause
        return self.box.mono() - self._ended < MERGE

    def change(self, verdict: str, signs: List[dict]) -> None:
        """Its cause was found."""
        if self.open and self.open["verdict"] not in PROVEN:
            self.open.update(verdict=verdict, signs=signs)

    def end(self, ago: float = 0.0, cut: bool = False) -> None:
        """It has been over for ``ago`` seconds. ``cut``: we have only stopped to watch."""
        s, self.open = self.open, None
        if s is None:
            return
        self._ended = self.box.mono() - ago
        s["to"], s["cut"] = max(s["from"], round(self.box.now() - ago, 1)), cut
        if s["told"]:
            self._due.append((self._ended + MERGE, s))

    @property
    def untold(self) -> bool:
        """Do strong signals disturb now, and the history does not know it yet?"""
        return bool(self.open) and self.open["verdict"] == "strong" and not self.open["told"]

    def tell(self, signs: List[dict], link: Optional[bool]) -> None:
        """``jam`` into the history. ``signs`` as in the view, ``link``: does the box's own
        connection work?"""
        s = self.open
        s["told"] = True
        self.box.event("jam", "jam", "bad", W.STATES["strong"][2],
                       " ".join(x["text"] for x in signs if x["bad"]),
                       **{"verdict": "strong", "from": s["from"], "link": link, "signs": [
                           {k: x[k] for k in ("key", "value", "usual")} for x in signs]})

    def tell_ends(self) -> bool:
        """``jam_over`` for those that have stayed away long enough. True when there was one."""
        mono = self.box.mono()
        ripe = [s for due, s in self._due if mono >= due]
        if ripe:
            self._due = [d for d in self._due if mono < d[0]]
        for s in ripe:
            s["over"] = True
            title = W.JAM_OVER_CUT if s["cut"] else W.JAM_OVER.format(
                took=W.took(s["to"] - s["from"], bool(s["pauses"])))
            self.box.event("jam", "jam_over", "note", title,
                           **{"from": s["from"], "to": s["to"], "cut": s["cut"]})
        return bool(ripe)

    def clock_moved(self, seconds: float) -> bool:
        """The time of day was set: put right what was noted since this start. True when there
        was something. A clock that stood still while the box was off jumps by more than a
        pause: then the part before the start says nothing about how long it took."""
        moved = False
        for s in self.rows:
            old_from, old_to = (any(o is s for o in old) for old in
                                (self._old_from, self._old_to))
            for p in s["pauses"]:
                if not any(o is p for o in self._old_pauses) or not old_to and abs(seconds) > AWAY:
                    p[:], moved = [round(t + seconds, 1) for t in p], True
            if not old_from or not old_to and abs(seconds) > AWAY:
                s["from"], moved = round(s["from"] + seconds, 1), True
            if not old_to and s["to"] is not None:
                s["to"], moved = max(s["from"], round(s["to"] + seconds, 1)), True
        return moved
