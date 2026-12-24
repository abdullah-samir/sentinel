# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How often the firmware has noticed low voltage, a throttled or capped processor, or too much
heat, and when that was last. The firmware itself only tells "now" and "since the start", and
forgets both when the Pi restarts, so the panel writes it down (display/records.py).

The source "power" (display/facts.py) asks the firmware now and then; a dip of a moment between
two of its looks would be seen once and never again. The kernel looks at the voltage every two
seconds and says in a file whether it was low since its look before. Reading that file as often
costs next to nothing, so every dip is counted. For the other three nothing like it exists.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

from core.state import boot_id
from display import facts as F
from display import records
from display.facts import Facts, Source
from display.model import SIGNS, Seen, Supply

HWMON = Path("/sys/class/hwmon")
APART_S = 5.0                                   # moments closer together than this are one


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
    as that start lasts: most dips come while the Pi starts, when the time of day may still be
    that of the last shutdown."""

    def __init__(self, config, boot: str) -> None:
        self.file = records.File(config, "supply", "the record of the power supply")
        self.boot = boot
        self.since: Optional[datetime] = None
        self.began: Optional[float] = None      # when that was, if it was since the start
        self.signs: Dict[str, _Sign] = {sign: _Sign() for sign in SIGNS}
        self._load()

    def _load(self) -> None:
        said = self.file.read()
        self.since = records.time_of(said.get("since"))
        here, signs = said.get("boot") == self.boot != "", said.get("signs")
        for sign, now in self.signs.items():
            old = signs.get(sign) if isinstance(signs, dict) else None
            if not isinstance(old, dict) or not F._count(old.get("times")):
                continue
            up = old.get("up")
            now.up = up if here and type(up) in (int, float) and 0 <= up < 10**9 else None
            now.seen = Seen(F._count(old["times"]), F._count(old.get("here")) if here else 0,
                            records.time_of(old.get("last")))

    def note(self, sign: str, on: bool, earlier: bool, up: float) -> None:
        """One look at one sign. ``on``: it is so now. ``earlier``: it was so at some time since
        the start, which counts when nobody has noticed it."""
        s = self.signs[sign]
        new = on and not s.on and (s.up is None or up - s.up > APART_S) \
            or earlier and not s.seen.here
        if new:
            s.seen = replace(s.seen, times=s.seen.times + 1, here=s.seen.here + 1)
        if new or on != s.on:                   # it has begun, or ended
            s.up, s.on, self.file.changed = up, on, True
            s.seen = replace(s.seen, last=None)         # settle() knows the time of day

    def settle(self, up: float, now: datetime) -> None:
        """Put the times of day right: the clock may have been set since."""
        if self.since is None:
            self.began = up
        if self.began is not None:
            since = records.put_right(self.since, up - self.began, now)
            if since != self.since:
                self.since, self.file.changed = since, True
        for s in self.signs.values():
            if s.up is not None:
                last = records.put_right(s.seen.last, up - s.up, now)
                if last != s.seen.last:
                    s.seen, self.file.changed = replace(s.seen, last=last), True

    def save(self, up: float) -> None:
        self.file.save(up, lambda: {
            "since": self.since.isoformat(), "boot": self.boot, "signs": {
                sign: {"times": s.seen.times, "here": s.seen.here, "up": s.up,
                       "last": s.seen.last.isoformat() if s.seen.last else None}
                for sign, s in self.signs.items() if s.seen.times}})


def read_supply(facts: Facts) -> dict:
    if "supply" not in facts.cache:
        facts.cache["supply"] = (Record(facts.config, boot_id()), _alarm_file())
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
