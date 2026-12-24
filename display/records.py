# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How the panel writes down what has happened: the times without internet (display/dropouts.py)
and what the firmware has told of the power supply (display/facts_supply.py).

Each record is one small JSON file in ``data/state``, written as a whole, and seldom: an SD card
wears out. What happens is timed with the steady clock and gets its time of day from that. The Pi
has no clock of its own, so its wall clock can jump by months when it reaches the internet.
"""
from __future__ import annotations

import json
import logging
import math
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Optional

log = logging.getLogger("sentinel.panel.records")

SAVE_S = 60.0                               # a file is written at most so often
CLOCK_S = 90.0                              # a time of day that is off by more is put right


def path(config, name: str) -> Path:
    return Path(config.root) / "data" / "state" / f"panel_{name}.json"


def time_of(value) -> Optional[datetime]:
    """A time from a file. None: there is none, or it is one that nobody can have noted."""
    try:
        at = datetime.fromisoformat(str(value or ""))
    except ValueError:
        return None
    at = at if at.tzinfo else at.replace(tzinfo=timezone.utc)
    return at if 2000 < at.year < 3000 else None


def put_right(noted: Optional[datetime], passed: float, now: datetime) -> datetime:
    """The time of day of what was ``passed`` seconds ago by the steady clock. What is ``noted``
    for it stays while the two about agree, so that it does not waver: the wall clock may have
    been set since."""
    at = (now - timedelta(seconds=passed)).astimezone(timezone.utc).replace(microsecond=0)
    return at if noted is None or abs((at - noted).total_seconds()) > CLOCK_S else noted


class File:
    """The file of one record. ``what`` is its name in the log. Whoever keeps the record says
    with ``changed`` that there is something to write."""

    def __init__(self, config, name: str, what: str) -> None:
        self.path, self.what = path(config, name), what
        self.changed = False
        self._tried = -math.inf             # when it was written last, or could not be
        self._failing = False               # the log knows that it cannot be written

    def read(self) -> dict:
        """What was written last; {} when that is nothing, or makes no sense."""
        try:
            said = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, RecursionError) as e:
            log.warning("%s cannot be read (%s): it starts anew", self.what, type(e).__name__)
            return {}
        return said if isinstance(said, dict) else {}

    def save(self, t: float, content: Callable[[], dict]) -> None:
        """For after every look: writes if something has changed, once a minute at most. What
        cannot be written is tried again a minute later."""
        if not self.changed or t - self._tried < SAVE_S:
            return
        self._tried = t
        try:
            self._write(content())
            self.changed = self._failing = False
        except OSError as e:
            if not self._failing:
                log.error("%s cannot be saved (it is tried again): %s", self.what,
                          type(e).__name__)
            self._failing = True

    def _write(self, content: dict) -> None:
        """All of it or nothing: whoever reads the file never finds half of it."""
        new = self.path.with_suffix(".new")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        new.write_text(json.dumps({"version": 1, **content}), encoding="utf-8")
        os.replace(new, self.path)
