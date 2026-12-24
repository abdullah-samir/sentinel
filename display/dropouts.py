# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The record of the times without internet: when, how long, and what was missing. It has no name
or address of any network, and is kept as display/records.py describes: written when a dropout
has begun, every five minutes while it lasts, and when it is over.
"""
from __future__ import annotations

import math
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from display import records
from display.model import Dropout

KINDS = ("link", "address", "router", "internet", "names", "sign in")
MOST = 50                                   # dropouts that are kept
SHORTEST_S = 20.0                           # what is over sooner is no dropout; a pause that is
                                            # shorter belongs to the same one
START_S = 120.0                             # after the start of the Pi the Wi-Fi may take so long
LENGTH_S = 300.0                            # how often the length of one that lasts is noted
RESUME_S = 900.0                            # ... since it was last seen: it still is the same one


def _entry(said) -> Optional[dict]:
    """One line of the file, None when it makes no sense."""
    try:
        since, seconds = records.time_of(said["since"]), float(said["seconds"])
        kinds = said.get("kinds")
        if since is None or not math.isfinite(seconds) or seconds < 0:
            return None
        return {"since": since, "seconds": seconds, "open": said.get("open") is True,
                "kinds": {k: v for k, v in kinds.items() if k in KINDS and math.isfinite(v)}
                if isinstance(kinds, dict) else {}}
    except (TypeError, KeyError, ValueError, AttributeError, OverflowError):
        return None


class Record:
    """``look`` is told every few seconds what is missing. The last entry of ``entries`` is
    ``open`` while its dropout lasts. Those that have ``began``, on the steady clock, began since
    the start of the Pi: their time of day can still be put right."""

    def __init__(self, config, t: float, now: datetime) -> None:
        self.file = records.File(config, "dropouts", "the record of dropouts")
        said = self.file.read().get("dropouts")
        found = [e for e in map(_entry, said if isinstance(said, list) else ()) if e]
        self.entries: List[dict] = found[-MOST:]
        for early in self.entries[:-1]:
            early["open"] = False
        self.began: Optional[float] = None      # since when something is missing, steady clock
        self.back: Optional[float] = None       # ... and since when it is there again
        self.kinds: Dict[str, float] = {}       # seconds without each of these
        self.seen = t                           # the last look, ...
        self.lacked = t                         # ... and the last that found something missing
        self.noted = t                          # when the length of the open one was
        last = self.entries[-1] if self.entries else None
        if last is not None and last["open"]:
            gap = (now - last["since"]).total_seconds() - last["seconds"]
            if abs(gap) <= RESUME_S:            # the panel or the Pi was started again meanwhile
                self.began = t - last["seconds"] - max(0.0, gap)
                self.kinds = dict(last["kinds"])
                if self.began >= 0:             # only the panel: this clock starts with the Pi
                    last["began"] = self.began
            else:
                last["open"] = False            # its end was not seen

    def look(self, missing: Optional[str], t: float, now: datetime, *,
             expected: bool = False) -> None:
        """``missing``: one of :data:`KINDS`, "" when the internet is there, None when nobody
        knows. ``expected``: somebody restarts the network just now, which is no dropout."""
        passed, self.seen = max(0.0, t - self.seen), t
        lasts = self.entries[-1] if self.entries and self.entries[-1]["open"] else None
        if missing:
            self.back, self.lacked = None, t
            if self.began is None:
                self.began, self.kinds, passed = t, {}, 0.0
            self.kinds[missing] = self.kinds.get(missing, 0.0) + passed
            if lasts is None and not expected and t >= START_S and t - self.began >= SHORTEST_S:
                lasts = {"began": self.began, "since": None, "open": True}
                self.entries = [*self.entries, lasts][-MOST:]
                self.noted = -math.inf
            if lasts is not None:
                self._measure(lasts, t)
                if t - self.noted >= LENGTH_S:
                    self.noted, self.file.changed = t, True
        elif missing == "" and self.began is not None:
            self.back = t if self.back is None else self.back
            if lasts is None:
                self.began = None
            elif t - self.back >= SHORTEST_S:
                self._close(lasts, self.back)
        elif missing is None and lasts is not None and t - self.lacked > RESUME_S:
            self._close(lasts, self.lacked)     # nobody can tell when it was over
        self._settle(t, now)
        self.file.save(t, self._content)

    def _measure(self, entry: dict, end: float) -> None:
        entry.update(seconds=max(0.0, end - self.began), kinds=dict(self.kinds))

    def _close(self, entry: dict, end: float) -> None:
        self._measure(entry, end)
        entry["open"], self.began, self.file.changed = False, None, True

    def _settle(self, t: float, now: datetime) -> None:
        """Put the times of day right. The clock is often set only after a dropout is over,
        because the time comes from the internet."""
        for entry in self.entries:
            if "began" in entry:
                since = records.put_right(entry["since"], t - entry["began"], now)
                if since != entry["since"]:
                    entry["since"], self.file.changed = since, True

    def _content(self) -> dict:
        return {"dropouts": [
            {"since": e["since"].isoformat(timespec="seconds"), "seconds": round(e["seconds"]),
             "open": e["open"], "kinds": {k: round(v) for k, v in e["kinds"].items()}}
            for e in self.entries]}

    def shown(self) -> Tuple[Dropout, ...]:
        """For the model, the newest first."""
        return tuple(Dropout(e["since"], None if e["open"] else round(e["seconds"]),
                             tuple(sorted(e["kinds"], key=e["kinds"].get, reverse=True)))
                     for e in reversed(self.entries))
