# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: devices that somebody wants to hear more often, and when the box steps back.

The owner chooses a device, and it is asked up to :data:`MOST` times a second instead of its usual
share. More than that the sensor board does not hand on of one line without being told to. The
router is not among them: every question to anybody makes it send, so it is heard most of all.
Whether a device bears it nobody knows beforehand, so the box goes up in three steps and looks at
every one: are its answers later than usual, do they stay away, do more waves arrive at all? At the
first bad sign it goes back to the usual share, rests, and tries again with one step less, each time
after a longer rest; so it finds what the device bears. A device that falls silent while it is asked
more is left at its usual share for a day.

No clock, no network and no words of its own. ``motion_ask`` says how each device answers,
``motion_plan`` shares the pings out, ``motion_watch`` keeps the choice."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Mapping, Optional, Tuple

MOST = 25.0                                # pings a second to a chosen device. The board keeps one
#                                            wave each 30 ms: asked 25 times 21 of them come through,
#                                            asked 30 or 40 times no more than that
OF_PHONE = 10.0                            # ... to something that is carried and has a battery
STEPS, STEP_S = 3, 5.0                     # it goes up in so many steps, each so long at least
LATER = 1.5                                # times the usual answer: too much for it
SLEEPER_MS = 50.0                          # ... and for who sleeps so much later as well: it answers
#                                            when the access point calls, about every 100 ms
AWAY, SILENT_S = 5, 2.0                    # of its last forty answers stay away; none for so long
LOOK_S = 20.0                              # so long at the top, then: do more waves arrive?
WORTH, ROOM = .6, 1.25                     # share of the questions that bring a wave; else it is
#                                            asked so many times what arrives
ASLEEP_MS = 25.0                           # who usually needs longer sleeps between answers
AGAIN_S = 300.0                            # ... and after so long it is tried again
RESTS_S = (60.0, 300.0, 1800.0)            # after the first bad sign, the second ...
PAUSE_S = 10.0                             # so long not asked for, and the way up begins anew
DAY_S = 86400.0                            # it fell silent; or a day without a bad sign
AFTER_FALL_S = 60.0                        # after a fall of the board: 7 of 24 falls came then
FULL, FREE, FREE_S = 1200.0, 1000.0, 10.0  # frames a second that the addition sees: somebody
#                                            floods the air (200 pings make 800 at most), few
#                                            enough again, and for so long
CALM_S = 30.0                              # after everybody answered late
SAME_S = 20.0                              # what one showed so long before all others was the air


@dataclass(frozen=True)
class Seen:
    """How a device answers now, by ``motion_ask`` (``Round.seen``)."""
    later: Optional[float] = None          # times its usual answer; None: not known yet
    away: int = 0                          # so many of its last forty answers stayed away
    silent: float = 0.0                    # seconds since the last answer, while it was asked
    waves: float = 0.0                     # a second that arrive, at the ear that hears it best
    usual: Optional[float] = None          # ms until its usual answer
    asked: float = 0.0                     # pings a second that it really gets


def is_late(s: Seen) -> bool:
    """Does it answer so much later than usual that something is too much?"""
    if s.later is None or s.later <= LATER:
        return False
    return s.usual is None or s.usual <= ASLEEP_MS or (s.later - 1) * s.usual > SLEEPER_MS


@dataclass
class _One:
    step: int = 0                          # 0: usual, STEPS: all of it
    since: float = 0.0                     # when it came to this step
    rest: float = 0.0                      # until then the usual share
    bad: int = 0                           # signs on end
    last: float = -1e9                     # ... the last one
    why: str = ""                          # "late", "away", "silent"
    most: Optional[float] = None           # more than this brings nothing
    tried: float = 0.0                     # when that was found
    bears: Optional[float] = None          # it answered badly when it was asked more than this
    before: Tuple[int, Optional[float]] = (0, None)        # ``bad`` and ``bears`` until that


class More:
    def __init__(self) -> None:
        self._all: Dict[str, _One] = {}
        self._held, self.why = 0.0, ""     # nobody gets more until then, and why
        self._last: Optional[float] = None             # when it was asked for last

    def forget(self, key: str) -> None:
        """Somebody chose again: what was bad before counts no more."""
        self._all.pop(key, None)

    def fell(self, at: float) -> None:
        """The board has fallen."""
        self._hold(at + AFTER_FALL_S, "fall", at)

    def air(self, frames: Optional[float], at: float, everybody: bool = False) -> None:
        """``frames``: so many a second the addition saw between its last reports. ``everybody``: the
        others answer badly as well; then no single one is to blame."""
        if everybody:
            self._hold(at + CALM_S, "full", at)
            for x in self._all.values():   # who is asked more shows it first, and was no worse
                if x.why != "silent" and at - x.last < SAME_S and at < x.rest:
                    (x.bad, x.bears), x.rest = x.before, at
        elif frames is not None and frames > FULL:
            self._hold(at + FREE_S, "full", at)
        elif frames is not None and frames > FREE and self.why == "full" and at < self._held:
            self._held = at + FREE_S

    def _hold(self, until: float, why: str, at: float) -> None:
        if until >= self._held or at >= self._held:
            self._held, self.why = until, why
        for x in self._all.values():       # the way up begins anew
            x.step, x.since = 0, at

    def held(self, at: float) -> str:
        return self.why if at < self._held else ""

    def turn(self, at: float, chosen: Mapping[str, float], seen: Mapping[str, Seen],
             usual: float) -> Dict[str, float]:
        """key -> pings a second that each chosen device is to get now. ``chosen``: the most for
        each; ``usual``: the share of all others. Who is missing in the answer gets that."""
        if self._last is not None and at - self._last > PAUSE_S:       # a scan, or it was off
            for x in self._all.values():
                x.step, x.since = 0, at
        self._last = at
        self._all = {k: x for k, x in self._all.items() if k in chosen}
        out = {}
        for key, most in chosen.items():
            x = self._all.setdefault(key, _One(since=at - STEP_S))
            if most <= usual:              # it gets as much as that already
                x.step, x.since = 0, at - STEP_S
                continue
            if x.bears is not None and at - x.last > DAY_S:
                x.bears, x.bad = None, 0
            top = min(v for v in (most, x.most, x.bears) if v is not None)
            self._one(x, at, top, usual, seen.get(key) or Seen())
            rate = usual + (top - usual) * x.step / STEPS
            if x.step and at >= self._held and rate > usual:
                out[key] = rate
        return out

    def _one(self, x: _One, at: float, top: float, usual: float, s: Seen) -> None:
        if at < x.rest or at < self._held:
            return
        bad = "silent" if s.silent > SILENT_S else "away" if s.away >= AWAY else \
            "late" if is_late(s) else ""
        if bad and x.step:
            x.before = x.bad, x.bears
            x.bad += 1
            rest = DAY_S if bad == "silent" and x.bad > 1 else \
                RESTS_S[min(x.bad, len(RESTS_S)) - 1]
            x.bears = usual + max(0.0, top - usual) * (x.step - 1) / STEPS
            x.why, x.last, x.rest, x.step, x.since = bad, at, at + rest, 0, at + rest - STEP_S
            return
        if bad or at - x.since < STEP_S:   # it is not well before it is asked more: wait
            return
        if x.step < STEPS:
            x.step, x.since = x.step + 1, at
        elif x.most is None and at - x.since >= LOOK_S:
            if s.waves < WORTH * s.asked:  # it may get less than it was to: no room
                x.most, x.tried = ROOM * s.waves, at
            else:
                x.since = at               # looked at again after as long
        elif x.most is not None and at - x.tried >= AGAIN_S:
            x.most, x.since = None, at

    def state(self, key: str, at: float) -> Dict[str, object]:
        """For the page. ``is``: "more" (it is asked more), "up" (on the way), "rests" (``why``,
        ``left`` seconds), "held" (all of them, ``why``), "little" (no more waves arrive), "bears" (it
        answered badly when it was asked more), "usual"."""
        x = self._all.get(key)
        if x is None:
            return {"is": "usual", "why": "", "left": 0}
        if at < x.rest:
            return {"is": "rests", "why": x.why, "left": round(x.rest - at)}
        if at < self._held:
            return {"is": "held", "why": self.why, "left": round(self._held - at)}
        if x.most is not None or x.bears is not None and x.step in (0, STEPS):
            return {"is": "little" if x.most is not None else "bears", "why": "", "left": 0}
        return {"is": "more" if x.step == STEPS else "up" if x.step else "usual", "why": "",
                "left": 0}


__all__ = ["ASLEEP_MS", "MOST", "More", "OF_PHONE", "Seen", "is_late"]
