# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The guard's side for 5 GHz: what the stick there (``far_ear.py``) has listened to, since when,
and which own access points it hears.

The stick keeps its own record of when it was deaf (``ear5.json``), so the guard only shows it.
What was learned on 2.4 GHz stays as it is; an access point on 5 GHz is learned anew, and before
that has ended nobody is called new there.
"""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Tuple

from core.radio import files, guard_words as words
from core.radio.far_ear import KEY, Ear, Past
from core.radio.guard_rules import LEARN_S, POINT_S, heard

DAY = 86400.0
ROSTER_S = 45.0                            # the lists come every 30 s
VIEW_S = 5.0                               # the gaps are put together again at most so often
MISSED_S, MISSED_DAYS = 600.0, 7           # a stick that was there: so long, so many days
GAPS_SHOWN = 64


class FarSide:
    def __init__(self) -> None:
        self.points: Dict[str, float] = {}             # own access point -> heard last
        self.lists_since: Optional[float] = None       # steady: its first list came then
        self._list_at: Optional[float] = None
        self._view: Optional[dict] = None
        self._key: tuple = ()
        self._due = 0.0

    def listed(self, mono: float) -> float:
        """A list has come. The seconds listened since the one before, 0 after a pause."""
        before, self._list_at = self._list_at, mono
        if before is None or mono - before > 2 * ROSTER_S:
            self.lists_since = mono
            return 0.0
        return min(mono - before, POINT_S)

    def listing(self, mono: float, seconds: float = 2 * ROSTER_S) -> bool:
        """Do its lists say who is there now? ``seconds``: or did they lately?"""
        return self._list_at is not None and mono - self._list_at <= seconds

    def near(self, mono: float) -> List[str]:
        return [b for b, at in self.points.items() if mono - at <= ROSTER_S]

    def view(self, ear: Ear, learned: Mapping[str, float], now: float, mono: float
             ) -> Optional[dict]:
        """What the pages show of it; None when there has never been a stick."""
        key = ear.on, ear.state, ear.why, ear.channel, ear.begun
        if key != self._key or mono >= self._due:
            self._key, self._due = key, mono + VIEW_S
            self._view = None if ear.begun is None and not ear.on else shown(ear, now)
        if self._view is None:
            return None
        return {**self._view, "learned_h": self.hours(learned)}

    def hours(self, learned: Mapping[str, float]) -> Optional[int]:
        """Whole hours of the first 24 at the access point on 5 GHz that it knows best; None:
        it has learned enough, or has not heard any yet."""
        best = max((learned.get(b, 0.0) for b in self.points), default=LEARN_S)
        return None if best >= LEARN_S else int(best // 3600)


def shown(ear: Ear, now: float) -> dict:
    window = 0.0 if ear.begun is None else min(DAY, now - ear.begun)
    gaps = list(ear.gaps)
    return {"on": ear.on, "state": ear.state, "channel": ear.channel, "said": ear.said,
            "since": ear.since, "begun": ear.begun,
            "heard_day": None if window < 3600 else
            int(heard(gaps, now - window, now)[0] / window * 100 + 1e-9) / 100,
            "gaps": [{**g, "words": words.gap(g["why"], "5")} for g in reversed(gaps)][:GAPS_SHOWN]}


def missed(ear: Ear, now: float) -> bool:
    """Has it listened in the last days, and is it gone now? A scan that has the stick for some
    minutes is no loss."""
    last = ear.gaps[-1] if ear.gaps else None
    return ear.begun is not None and not ear.on and last is not None and last["to"] is None \
        and ear.state not in ("off", "scan", "lent", "") \
        and MISSED_S <= now - last["from"] <= MISSED_DAYS * DAY


def past(config, view: Any, until: float) -> Optional[Tuple[float, List[dict]]]:
    """For a scan: ``(when it began to listen for the first time, its gaps)``, None when it never
    has. ``view``: the guard's present ``far``; without it the file tells."""
    kept = Past.read(files.read_json(files.folder(config) / f"{KEY}.json"))
    if isinstance(view, dict) and files.number(view.get("begun")) is not None:
        return view["begun"], [*kept.gaps, *(g for g in view.get("gaps") or ()
                                             if isinstance(g, dict))]
    if kept.begun is None:
        return None
    end = kept.alive if kept.alive is not None and kept.alive <= until else until
    return kept.begun, [*kept.gaps, {"from": end, "to": None, "why": kept.why or "engine"}]


__all__ = ["FarSide", "missed", "past", "shown"]
