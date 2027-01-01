# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: from the board's lines to quiet, movement or "cannot tell".

Four times a second the board says how much the shape of the router's waves changed (a score
from 0 to 1000) and from how many samples it knows that. Here lines become seconds, the quietest
seconds of the last minutes become a limit that fits this place, and seconds above or below the
limit become an answer. What was not measured is None all the way through and never turns into
"quiet".

Pure functions: no clock, no files, no numpy. Every time is a steady second that the caller
hands in, so a clock that jumps cannot disturb it. The numbers come from the only two minutes that
were recorded with this board (26 December 2026): a second had 10 to 102, in the middle 34, while
somebody was about, and 0 to 18, in the middle 7, when it was calm. On another day calm was 0 to 8.
"""
from __future__ import annotations

import math
from collections import deque
from statistics import median
from typing import Deque, List, Optional, Sequence, Tuple

ENOUGH = 8                                 # samples in one second; the pings bring about 18
LINE_ENOUGH, BOARD_MIN = 3, 5              # ... for one line of many; the board itself wants 5
HOLE_MAX = 60                              # seconds that are told of a longer silence
MINUTE_MIN = 30                            # seconds with an answer, else the minute is a hole

# The limit. It begins where the measured walk and the measured calm lie apart, and then follows
# the quietest fifth of the last minutes: that fifth is calm air also where somebody is about most
# of the time. It never leaves LOW to HIGH: below 18 calm air passes it, and above 40 somebody who
# walks about all the time would be missed.
START, LOW, HIGH = 28, 18, 40
EACH = 2                                   # so much higher for each point of the quietest fifth
FIT_S = 300                                # the measured seconds that it looks back on
FIT_FROM, RISE_FROM = 20, 180              # so many before it falls, and before it may rise
FALL, RISE = 1.0, .1                       # at most, in one second
# It knows the place after so many seconds, when their quietest fifth is calm, or lies close to the
# others and still below that of the measured walk, which was 22.
KNOWN_FROM, CALM, CALM_MAX = 60, 8, 20

YES_S, NO_S, FIRST_S = 2, 5, 2             # seconds in a row for movement, quiet, a first "quiet"
STRONG = 1.5                               # limits: so high, and one second is enough
MUCH, MUCH_S = 1.75, 5                     # limits: so high in the last seconds is much movement
NONE_S, NONE_OF = 3, 10                    # so many of the last not measured: no answer
# All lines together: one line alone needs so many limits, for so many seconds, one more for every
# ten lines; and one more line at the same time for every twenty.
ALONE, ALONE_S, LONGER_EACH, MORE_EACH = 1.5, 3, 10, 20

Line = Tuple[int, int, Optional[int]]      # score, samples since the last line, dBm


class Seconds:
    """Gathers the board's lines into one value for each second."""

    def __init__(self, enough: int = ENOUGH) -> None:
        self._enough = enough
        self._at: Optional[int] = None     # the second that is being filled
        self._lines: List[Line] = []

    def line(self, at: float, score: int, n: int, rssi: Optional[int]) -> list:
        """The seconds that ended before this line: ``(second, value or None, dBm or None)``."""
        out = self.until(at)
        self._lines.append((score, n, rssi))
        return out

    def until(self, at: float) -> list:
        """The same without a line. Ask it all the time: the seconds of a board that has
        fallen silent must become None, not go missing. A very long silence is cut short."""
        now, out = int(at), []
        if self._at is None or now < self._at:
            self._at, self._lines = now, []
        while self._at < now and len(out) < HOLE_MAX:
            out.append((self._at, *second(self._lines, self._enough)))
            self._at, self._lines = self._at + 1, []
        self._at = now
        return out


def second(lines: Sequence[Line], enough: int = ENOUGH
           ) -> Tuple[Optional[float], Optional[int]]:
    """One second: the middle score and strength of its lines, None when too little was
    measured. The samples decide that, never the score: 0 is a real value of calm air, but only
    from BOARD_MIN samples on, below that the board says 0 because it cannot tell."""
    good = [(score, rssi) for score, n, rssi in lines if n > 0]
    n = sum(n for _, n, _ in lines)
    if n < enough or n < BOARD_MIN and not any(score for score, _ in good):
        return None, None
    heard = [rssi for _, rssi in good if rssi is not None]
    return median(score for score, _ in good), int(median(heard)) if heard else None


class Fit:
    """The limit above which something moves, fitted to this place while the radar runs.

    Nobody has to step away: it takes the quiet seconds as they come. It falls quickly, because
    a quiet second is a quiet second. It rises slowly, and only while the seconds lie close
    together, as those of a noisy place or of a fan do. Those of a person never did."""

    def __init__(self) -> None:
        self.limit = float(START)
        self.known = False                                 # has it seen what calm is here?
        self._seconds: Deque[Tuple[float, Optional[int]]] = deque(maxlen=FIT_S)
        self._usual: Tuple[bool, Optional[int]] = (False, None)        # is ``rssi`` known since the last second, and what is it?

    def second(self, value: Optional[float], rssi: Optional[int] = None) -> None:
        if value is None:
            return
        self._seconds.append((value, rssi))
        self._usual = (False, None)
        n = len(self._seconds)
        if n < FIT_FROM:
            return
        seen = sorted(v for v, _ in self._seconds)
        quiet, busy = seen[n // 5], seen[4 * n // 5]
        even = busy <= 1.5 * quiet + 6
        goal = min(HIGH, LOW + EACH * quiet)
        if goal < self.limit:
            self.limit = max(goal, self.limit - FALL)
        elif even and n >= RISE_FROM:
            self.limit = min(goal, self.limit + RISE)
        self.known = self.known or n >= KNOWN_FROM and (
            quiet <= CALM or even and quiet <= CALM_MAX)

    @property
    def rssi(self) -> Optional[int]:
        """The usual strength, to notice a box that was moved. None: not known yet. Several ask for it in each second, for every
        line, and it is the middle of some minutes."""
        if not self._usual[0]:
            heard = [rssi for _, rssi in self._seconds if rssi is not None]
            self._usual = True, int(median(heard)) if len(heard) >= KNOWN_FROM else None
        return self._usual[1]


class Judge:
    """Does something move? True, False, or None for "cannot tell".

    It answers quickly and does not flicker: two seconds above the limit are movement, or one far
    above it, and five below it are quiet. Seconds that were not measured break both rows, and
    three of the last ten take the answer away."""

    def __init__(self) -> None:
        self.moving: Optional[bool] = None
        self._last: Deque[Optional[float]] = deque(maxlen=NONE_OF)     # in limits
        self._waits, self._held = False, None          # since again(); the answer before it

    def again(self) -> None:
        """The board has begun again. Until something is measured nothing is said, and the seconds
        until then break nothing: the first one that is measured goes on with the answer of before."""
        if not self._waits:
            self._held = self.moving
        self.moving, self._waits = None, True

    def second(self, value: Optional[float], limit: float, at_once: bool = True
               ) -> Optional[bool]:
        """The answer after one more second. ``at_once``: may one second far above the limit be
        enough? Not where many lines are judged together, which one crash on the air spoils all
        at once."""
        if value is None and (self._waits or not self._last):
            return self.moving                             # it has not begun yet
        if self._waits:
            self._waits = False
            self.moving = self._held if self.moving is None else self.moving
        self._last.append(None if value is None else value / limit)
        if sum(x is None for x in self._last) >= NONE_S:
            self.moving = None
        elif self._row(YES_S, True) or at_once and value is not None and value > STRONG * limit:
            self.moving = True
        elif self._row(NO_S if self.moving else FIRST_S, False):
            self.moving = False
        return self.moving

    def sees(self) -> None:
        """The signal chain is sure that something moves: nothing has to be counted."""
        self.moving = True

    def _row(self, seconds: int, above: bool) -> bool:
        """Were the last seconds all above the limit, or all not above it?"""
        last = list(self._last)[-seconds:]
        return len(last) == seconds and all(x is not None and (x > 1) == above for x in last)

    @property
    def much(self) -> bool:
        """About as much as somebody who walks. Else about as much as a shift on a chair."""
        return bool(self.moving) and any(
            x is not None and x > MUCH for x in list(self._last)[-MUCH_S:])


def together(lines: Sequence[Sequence[Optional[float]]]) -> Optional[float]:
    """One second of all lines as one number, 1 = the limit; ``lines``: the last seconds of each
    line in its own limits, the newest last. None when nothing was measured.

    Each line passes its limit by chance now and then, and among twenty lines somebody does so
    twenty times as often. So several must do it in the same second, or one alone for longer and
    clearly: the more lines there are, the more is asked for."""
    now = sorted((x[-1] for x in lines if x and x[-1] is not None), reverse=True)
    n = len(now)
    if n < 2:
        return now[0] if now else None
    many = now[1 + n // MORE_EACH]
    # The judge wants two seconds in a row, so this window is one shorter than what is meant.
    seconds = 1 if n == 2 else ALONE_S - 1 + n // LONGER_EACH
    alone = max((min(last) for x in lines if len(last := list(x)[-seconds:]) == seconds
                 and None not in last), default=0.0)
    return max(many, min(STRONG, alone / ALONE))


class Hour:
    """The last 60 minutes, only as the share of each one's seconds with movement."""

    def __init__(self) -> None:
        self._minutes: Deque[Optional[float]] = deque(maxlen=60)
        self._now: List[Optional[bool]] = []

    def second(self, moving: Optional[bool]) -> None:
        self._now.append(moving)
        if len(self._now) == 60:
            told = [m for m in self._now if m is not None]
            self._minutes.append(sum(told) / len(told) if len(told) >= MINUTE_MIN else None)
            self._now = []

    def minutes(self) -> List[Optional[float]]:
        """The minutes that are over, up to 60, the newest last: 0 to 1, None for a hole."""
        return list(self._minutes)

    def running(self) -> float:
        """The minute that goes on, as soon as something has moved in it, else 0: nobody is told that there was no movement
        while it stands in the list beside it. In quarters, or it would be another one in every second."""
        told = [x for x in self._now if x is not None]
        return math.ceil(4 * sum(told) / len(told)) / 4 if any(told) else 0.0
