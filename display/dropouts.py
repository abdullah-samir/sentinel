# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The record of the times without internet: when, how long, and what was missing. Kept in
``data/state/panel_dropouts.json``, without the name or address of any network.

The SD card is spared: a dropout is written when it has begun, every five minutes while it lasts,
and when it is over. Lengths are measured with the steady clock, because the Pi has no clock of
its own and the wall clock can jump when the internet is back.
"""
from __future__ import annotations

import json
import logging
import math
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from display.model import Dropout

log = logging.getLogger("sentinel.panel.dropouts")

KINDS = ("link", "address", "router", "internet", "names", "sign in")
MOST = 50                                   # dropouts that are kept
SHORTEST_S = 20.0                           # what is over sooner is no dropout; a pause that is
                                            # shorter belongs to the same one
START_S = 120.0                             # after the start of the Pi the Wi-Fi may take so long
SAVE_S = 300.0
RESUME_S = 900.0                            # ... since it was last seen: it still is the same one


def path(config) -> Path:
    return Path(config.root) / "data" / "state" / "panel_dropouts.json"


def _entry(said) -> Optional[dict]:
    """One line of the file, None when it makes no sense."""
    try:
        at = datetime.fromisoformat(said["since"])
        seconds, kinds = float(said["seconds"]), said.get("kinds")
        at = (at if at.tzinfo else at.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
        if not math.isfinite(seconds) or seconds < 0:
            return None
        return {"since": at, "seconds": seconds, "open": said.get("open") is True,
                "kinds": {k: float(v) for k, v in kinds.items() if k in KINDS}
                if isinstance(kinds, dict) else {}}
    except (TypeError, KeyError, ValueError, AttributeError, OverflowError):
        return None


class Record:
    """``look`` is told every few seconds what is missing. The last entry of ``entries`` is
    ``open`` while its dropout lasts."""

    def __init__(self, config, t: float, now: datetime) -> None:
        self.path = path(config)
        self.entries: List[dict] = self._load()
        self.began: Optional[float] = None      # since when something is missing, steady clock
        self.back: Optional[float] = None       # ... and since when it is there again
        self.kinds: Dict[str, float] = {}       # seconds without each of these
        self.seen = t                           # the last look, ...
        self.lacked = t                         # ... and the last that found something missing
        self.saved = t
        self._told = False                      # the log knows that it cannot be written
        last = self.entries[-1] if self.entries else None
        if last is not None and last["open"]:
            gap = (now - last["since"]).total_seconds() - last["seconds"]
            if abs(gap) <= RESUME_S:            # the panel or the Pi was started again meanwhile
                self.began = t - last["seconds"] - max(0.0, gap)
                self.kinds = dict(last["kinds"])
            else:
                last["open"] = False            # its end was not seen

    def _load(self) -> List[dict]:
        try:
            said = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []
        except (OSError, ValueError, RecursionError) as e:
            log.warning("the record of dropouts cannot be read (%s)", type(e).__name__)
            return []
        said = said.get("dropouts") if isinstance(said, dict) else None
        found = [e for e in map(_entry, said if isinstance(said, list) else ()) if e]
        for early in found[:-1]:
            early["open"] = False
        return found[-MOST:]

    def _save(self, t: float) -> None:
        self.saved = t
        rows = [{"since": e["since"].isoformat(timespec="seconds"),
                 "seconds": round(e["seconds"]), "open": e["open"],
                 "kinds": {k: round(v) for k, v in e["kinds"].items()}} for e in self.entries]
        new = self.path.with_suffix(".new")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            new.write_text(json.dumps({"version": 1, "dropouts": rows}), encoding="utf-8")
            os.replace(new, self.path)
            self._told = False
        except OSError as e:
            if not self._told:
                log.error("the record of dropouts cannot be saved: %s", type(e).__name__)
            self._told = True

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
                lasts = {"open": True}
                self.entries = [*self.entries, lasts][-MOST:]
                self.saved = -math.inf
            if lasts is not None:
                self._measure(lasts, t, t, now)
                if t - self.saved >= SAVE_S:
                    self._save(t)
        elif missing == "" and self.began is not None:
            self.back = t if self.back is None else self.back
            if lasts is None:
                self.began = None
            elif t - self.back >= SHORTEST_S:
                self._close(lasts, self.back, t, now)
        elif missing is None and lasts is not None and t - self.lacked > RESUME_S:
            self._close(lasts, self.lacked, t, now)     # nobody can tell when it was over

    def _close(self, entry: dict, end: float, t: float, now: datetime) -> None:
        self._measure(entry, end, t, now)
        entry["open"], self.began = False, None
        self._save(t)

    def _measure(self, entry: dict, end: float, t: float, now: datetime) -> None:
        """Write down what is known about it so far. Its start follows from its length, so it
        is right as soon as the clock is; it keeps still while the two agree."""
        since = now.astimezone(timezone.utc) - timedelta(seconds=t - self.began)
        if "since" not in entry or abs((since - entry["since"]).total_seconds()) > 60:
            entry["since"] = since
        entry.update(seconds=max(0.0, end - self.began), kinds=dict(self.kinds))

    def shown(self) -> Tuple[Dropout, ...]:
        """For the model, the newest first."""
        return tuple(Dropout(e["since"].replace(microsecond=0),
                             None if e["open"] else round(e["seconds"]),
                             tuple(sorted(e["kinds"], key=e["kinds"].get, reverse=True)))
                     for e in reversed(self.entries))
