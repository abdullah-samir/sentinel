# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How often the firmware has noticed low voltage, a throttled or capped processor, or too much
heat, and when that was last. The firmware itself only tells "now" and "since the start", and
forgets both when the Pi restarts, so the panel writes it down in ``data/state/supply.json``.

The source "power" (display/facts.py) asks the firmware now and then; a dip of a moment between
two of its looks would be seen once and never again. The kernel looks at the voltage every two
seconds and says in a file whether it was low since its look before. Reading that file as often
costs next to nothing, so every dip is counted. For the other three nothing like it exists.
"""
from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Optional

from display import facts as F
from display.facts import Facts, Source
from display.model import SIGNS, Seen, Supply

log = logging.getLogger("sentinel.panel.supply")

HWMON = Path("/sys/class/hwmon")
BOOT = Path("/proc/sys/kernel/random/boot_id")
APART_S = 5.0                                   # moments closer together than this are one
SAVE_S = 60.0                                   # the file is written at most so often
CLOCK_S = 90.0                                  # a time that is off by more is put right


def path(config) -> Path:
    return Path(config.root) / "data" / "state" / "supply.json"


def _day(value) -> Optional[datetime]:
    """A time from the file. None: there is none, or it is one that nobody can have noted."""
    at = F._time(value)
    return at if at and 2000 < at.year < 3000 else None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _alarm_file() -> Optional[Path]:
    """Where the kernel says whether the voltage was low. None: this one does not."""
    try:
        for name in HWMON.glob("*/name"):
            if name.read_text(encoding="ascii").strip() == "rpi_volt":
                return name.with_name("in0_lcrit_alarm")
    except OSError:
        pass
    return None


def _low(alarm: Optional[Path]) -> Optional[bool]:
    try:
        return alarm.read_text(encoding="ascii").strip() == "1" if alarm else None
    except OSError:
        return None


@dataclass
class _Sign:
    seen: Seen = Seen()
    up: Optional[float] = None                  # when it was last noticed, in seconds after the
                                                # start; None = not since then
    on: bool = False                            # it was so at the last look


class Record:
    """The counts, from the file and since. Times are kept in seconds after the start as long
    as that start lasts: the Pi has no clock of its own, and most dips come while it starts,
    when the time of day may still be that of the last shutdown."""

    def __init__(self, file: Path, boot: str) -> None:
        self.file, self.boot = file, boot
        self.since: Optional[datetime] = None
        self.began: Optional[float] = None      # when that was, if it was since the start
        self.signs: Dict[str, _Sign] = {sign: _Sign() for sign in SIGNS}
        self.changed, self.saved, self.failing = False, float("-inf"), False
        self._load()

    def _load(self) -> None:
        try:
            said = json.loads(self.file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return
        except (OSError, ValueError, RecursionError) as e:
            log.warning("the record of the power supply cannot be read (%s): it starts anew",
                        type(e).__name__)
            return
        said = said if isinstance(said, dict) else {}
        self.since = _day(said.get("since"))
        here, signs = said.get("boot") == self.boot != "", said.get("signs")
        for sign, now in self.signs.items():
            old = signs.get(sign) if isinstance(signs, dict) else None
            if not isinstance(old, dict) or not F._count(old.get("times")):
                continue
            up = old.get("up")
            now.up = float(up) if here and type(up) in (int, float) else None
            now.seen = Seen(F._count(old["times"]), F._count(old.get("here")) if here else 0,
                            _day(old.get("last")))

    def note(self, sign: str, on: bool, earlier: bool, up: float) -> None:
        """One look at one sign. ``on``: it is so now. ``earlier``: it was so at some time since
        the start, which counts when nobody has noticed it."""
        s = self.signs[sign]
        new = on and not s.on and (s.up is None or up - s.up > APART_S) \
            or earlier and not s.seen.here
        if new:
            s.seen = replace(s.seen, times=s.seen.times + 1, here=s.seen.here + 1)
        if new or on != s.on:                   # it has begun, or ended
            s.up, s.on, self.changed = up, on, True
            s.seen = replace(s.seen, last=None)         # settle() knows the time of day

    def settle(self, up: float, now: datetime) -> None:
        """Put the times of day right: the clock may have been set since."""
        if self.since is None:
            self.began = up
        if self.began is not None:
            since = now - timedelta(seconds=up - self.began)
            if self.since is None or abs((since - self.since).total_seconds()) > CLOCK_S:
                self.since, self.changed = since.replace(microsecond=0), True
        for s in self.signs.values():
            if s.up is None:
                continue
            at = now - timedelta(seconds=up - s.up)
            if s.seen.last is None or abs((at - s.seen.last).total_seconds()) > CLOCK_S:
                s.seen, self.changed = replace(s.seen, last=at.replace(microsecond=0)), True

    def save(self, up: float) -> None:
        """Seldom: a supply that is too weak dips again and again, and an SD card wears out."""
        if not self.changed or up - self.saved < SAVE_S:
            return
        self.saved = up
        new = self.file.with_suffix(".new")
        try:
            self.file.parent.mkdir(parents=True, exist_ok=True)
            new.write_text(json.dumps({
                "version": 1, "since": self.since.isoformat(), "boot": self.boot, "signs": {
                    sign: {"times": s.seen.times, "here": s.seen.here, "up": s.up,
                           "last": s.seen.last.isoformat() if s.seen.last else None}
                    for sign, s in self.signs.items() if s.seen.times}}), encoding="utf-8")
            os.replace(new, self.file)
            self.changed = self.failing = False
        except OSError as e:
            if not self.failing:
                log.warning("the record of the power supply cannot be saved (it is tried again): "
                            "%s", type(e).__name__)
            self.failing = True


def read_supply(facts: Facts) -> dict:
    if "supply" not in facts.cache:
        try:
            boot = BOOT.read_text(encoding="ascii").strip()
        except OSError:
            boot = ""
        facts.cache["supply"] = (Record(path(facts.config), boot), _alarm_file())
    record, alarm = facts.cache["supply"]
    up = facts.clock()                          # it counts from the start of the Pi
    bits, low = facts.values("power").get("throttled"), _low(alarm)
    was = record.signs["voltage"].on
    for sign, bit in SIGNS.items():
        on = bool((bits or 0) & bit)
        if sign == "voltage" and low is not None:
            on = low                            # newer than what the firmware last said
        record.note(sign, on, bool((bits or 0) & bit << 16), up)
    if low is not None and record.signs["voltage"].on != was:
        facts.soon("power")                     # the pages show what the firmware says
    record.settle(up, _now())
    record.save(up)
    return {"supply": Supply(record.since, {
        sign: s.seen for sign, s in record.signs.items() if s.seen.times})}


SOURCES = (Source("supply", read_supply, 2, 2, direct=True),)
