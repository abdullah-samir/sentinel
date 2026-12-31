# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The shift of a line: all that has changed in its waves within the last 2.5 seconds, and what is usual
for it.

``movers.py`` asks *whether* something moves. For that it leaves out whatever is slower than .7 Hz,
because a breath lies there. But the shadow of somebody who walks past is slow, too, and it is just
what tells on which line he is. So here everything counts, less the noise of the same waves, beside
the strength of the whole wave, in dB. Measured on a stranger's recording of one room (Ghostline,
2026): with this number the place of a walker was found clearly better than by always naming the middle
of the room, with that of ``movers.py`` it was not.

What is told comes from the last 1.5 seconds where a line has waves enough in them; what is learned comes
always from 2.5 (tried in invented flats: the right room in 4 of 100 seconds more with extra ears).

Every line is loud in its own way, so a shift says something only beside what is usual. Nobody
teaches that. Two memories learn it by themselves, second by second:

* :class:`Usual`, *for the place*: the middle and the spread over the seconds in which any line shows
  more than its own noise. Then somebody walks, most of the time, somewhere.
* :class:`Loudest`, *for the doubt*: the middle over the loudest hundred seconds of all lines
  together. "The loudest fifth" would not do: on a quiet day that is nothing but noise.

**The doubt.** ``movers.py`` finds a movement by how unlike noise it is, and on a line that is very
clear even a curtain behind the wall is that. Whoever walks through the home makes some line nearly as
loud as walking usually does. When not a single one is, the movement is doubted (:meth:`Shift.doubts`).
It needs to know the loud seconds first, and when it is not sure, it does not doubt.

**It is only told, not used** (``DOUBTS`` in ``motion_signals.py``). In the empty room of that one
recording it takes away nearly all false movement: 37 and 65 of 100 seconds become 1, and the walk
stays. But on 30 December 2026 it also doubted real walks. Four boards that heard the same walk three
times lost up to 8 of 100 looks at it, and with one line alone up to 30. At most 1 was allowed.

Both memories outlast the run (``shelf.py``) and count in days. They go when the picture of a line had
to be learned from nothing: then the room, the device or the box is not where it was. Nothing of them
is a time of day or says who was there. Phones have none: they are carried.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Tuple

import numpy as np

from core.radio.signals.front import Stream, bend
from core.radio.signals.rows import CARRIERS
from core.radio.signals.shelf import BOARD, ODD, Shelf, Thing

WINDOW_S, WAVES_MIN = 2.5, 5               # of so many seconds; with fewer waves nothing is said
QUICK_S, QUICK_MIN = 1.5, 4                # what is told, where a line has so many waves in it: it names
#                                            the room sooner after somebody went into another one
UNDER = 4.0                                # dB below its noise a line could not show anything
SHOWS = 4.0                                # dB above its noise: it shows something
LEAST = 1e-6                               # of the whole wave: less is nothing

LOW, STEP, BINS = -70.0, .5, 180           # dB of the counted steps, from -70 to 20
USUAL_MIN, USUAL_MOST = 20, 20_000         # seconds: until it says something; from there on the old
#                                            ones fade. Somebody walks an hour or two a day, so that
#                                            is most of a week
USUAL_EACH = 30                            # seconds after which it is worked out again at the latest

LOUD = 100                                 # seconds that are remembered as the loudest
LOUD_AGE = 7 * 86_400                      # so many seconds of listening one of them counts
LOUD_KNOWN = 50                            # of them a line must have been heard in
BELOW = 5.0                                # dB below its usual: nobody walks near this line
LINES_MIN = 3                              # that can judge. One line alone is as loud as somebody is
#                                            near to it


@dataclass(frozen=True)
class Now:
    """One line now, in dB beside its whole wave."""
    shift: float
    floor: float                           # less than that it could not show

    @property
    def much(self) -> float:
        return max(self.shift, self.floor)

    @property
    def shows(self) -> bool:
        """Is it clearly more than its noise?"""
        return self.shift > self.floor + UNDER + SHOWS


def _power(x: np.ndarray) -> float:
    """The sum of all squares."""
    x = x.ravel()
    return float(np.vdot(x, x).real)


def shift(s: Stream, seconds: float = WINDOW_S, least: int = WAVES_MIN) -> Optional[Now]:
    """All change within the window. Of a sender with two pictures both count, each around its own
    middle. None: too few waves."""
    size = noise = whole = 0.0
    waves = free = 0
    for one in (s, s.other):
        if one is None or one.a is None:
            continue
        a = one.a[int(np.searchsorted(one.t, one.now - seconds, "right")):]
        bent, uneven = bend(a - one.still)
        good = uneven < one.most
        if not good.all():
            a, bent = a[good], bent[good]
        if len(a) < 2:
            continue
        d, bent = a - a.mean(axis=0), bent - bent.mean(axis=0)
        size += _power(d) / CARRIERS
        noise += _power(bent) / (6 * bent.shape[1])                # 2 * rough(d), all waves together
        whole += len(a) * float(np.mean(np.abs(one.still) ** 2))
        waves, free = waves + len(a), free + len(a) - 1
    if waves < least or whole <= 0:
        return None
    size, noise, whole = size / free, noise / waves, whole / waves
    return Now(10 * math.log10(max((size - noise) / whole, LEAST)),
               10 * math.log10(max(noise / whole, LEAST)) - UNDER)


# --- what is usual -----------------------------------------------------------------------
class Usual:
    """How loud one line is while somebody walks somewhere: counted in steps of half a dB."""

    def __init__(self) -> None:
        self._counts = np.zeros(BINS, np.float32)
        self.seconds = 0.0
        self._old = 0                      # seconds since the middle was worked out
        self.middle: Optional[float] = None
        self.spread: Optional[float] = None

    def add(self, much: float) -> None:
        self._counts[min(BINS - 1, max(0, int((much - LOW) / STEP)))] += 1
        self.seconds += 1
        if self.seconds > USUAL_MOST:
            self._counts *= USUAL_MOST / self.seconds
            self.seconds = USUAL_MOST
        self._old += 1
        if self._old * 20 >= self.seconds or self._old >= USUAL_EACH:              # else it is the same
            self._work_out()

    def _work_out(self) -> None:
        self._old = 0
        if self.seconds < USUAL_MIN:
            return
        at = LOW + STEP * (np.arange(BINS) + .5)
        self.middle = float(at[np.searchsorted(np.cumsum(self._counts), self.seconds / 2)])
        mean = float(self._counts @ at) / self.seconds
        self.spread = math.sqrt(max(0.0, float(self._counts @ (at - mean) ** 2) / self.seconds))

    def put_by(self) -> Optional[Thing]:
        return {"counts": self._counts} if self.seconds >= USUAL_MIN else None

    def go_on(self, was: Thing) -> None:
        counts = was["counts"].astype(np.float32)
        if counts.shape != (BINS,) or counts.min() < 0:
            raise ValueError("no counts")
        self._counts, self.seconds = counts.copy(), float(counts.sum())
        self._work_out()


class Loudest:
    """The hundred seconds in which all lines together were loudest, and how loud each line was."""

    def __init__(self) -> None:
        self.clock = 0                     # seconds of listening in all, over all runs
        self._at = np.zeros(0, np.int64)   # when each was, by that clock
        self._loud = np.zeros(0)           # how far the lines were above what they can show, on average
        self._had = np.zeros(0, np.int64)  # how many lines that were ...
        self._lost = np.zeros(0, np.int64)                         # ... and of them stand elsewhere now
        self._of: Dict[str, np.ndarray] = {}                       # of each line, nan: not heard then
        self._usual: Optional[Dict[str, float]] = None             # None: to be worked out again

    def __len__(self) -> int:
        return len(self._at)

    def __contains__(self, key: str) -> bool:
        return key in self._of

    @property
    def known(self) -> bool:
        return len(self) >= LOUD

    def add(self, now: Mapping[str, Now]) -> None:
        self.clock += 1
        fresh = self._at > self.clock - LOUD_AGE
        if not fresh.all():
            self._keep(fresh)
        loud = sum(x.much - x.floor for x in now.values()) / len(now)
        if self.known:
            least = int(np.argmin(self._loud))
            if loud <= self._loud[least]:
                return
            self._keep(np.arange(len(self)) != least)
        self._at, self._loud = np.append(self._at, self.clock), np.append(self._loud, loud)
        self._had = np.append(self._had, len(now))
        self._lost = np.append(self._lost, 0)
        for key in {*self._of, *now}:
            old = self._of.get(key, np.full(len(self) - 1, np.nan))
            self._of[key] = np.append(old, now[key].much if key in now else np.nan)
        self._usual = None

    def _keep(self, which: np.ndarray) -> None:
        self._at, self._loud = self._at[which], self._loud[which]
        self._had, self._lost = self._had[which], self._lost[which]
        self._of = {k: v[which] for k, v in self._of.items()}
        self._usual = None

    @property
    def usual(self) -> Dict[str, float]:
        """The middle of each line that was heard often enough."""
        if self._usual is None:
            self._usual = {}
            for key, values in self._of.items():
                known = np.sort(values[np.isfinite(values)])
                n = len(known)
                if n >= LOUD_KNOWN:
                    self._usual[key] = float(known[(n - 1) // 2] + known[n // 2]) / 2
        return self._usual

    def drop(self, key: str) -> None:
        """What this line did then says nothing any more. A second of which more than half has gone
        so was in another home."""
        if (values := self._of.pop(key, None)) is not None:
            self._lost = self._lost + np.isfinite(values)
            self._keep(2 * self._lost <= self._had)

    def leave(self, key: str) -> None:
        """Somebody has gone. That says nothing about the home."""
        self._of.pop(key, None)
        self._usual = None

    # --- on the shelf: the seconds are the box's, the values belong to each device ---------
    def put_by(self) -> Optional[Thing]:
        return {"clock": self.clock, "at": self._at, "loud": self._loud, "had": self._had,
                "lost": self._lost} if len(self) else None

    def of(self, key: str) -> Optional[Thing]:
        """The part of one device. By the moments it finds its seconds again."""
        values = self._of.get(key)
        there = np.isfinite(values) if values is not None else np.zeros(0, bool)
        return {"at": self._at[there], "much": values[there].astype(np.float32)} \
            if there.any() else None

    def go_on(self, was: Thing) -> None:
        at, loud, had, lost = (np.asarray(was[k]).reshape(-1)
                               for k in ("at", "loud", "had", "lost"))
        if not len(at) == len(loud) == len(had) == len(lost) <= LOUD \
                or len(set(at.tolist())) < len(at):
            raise ValueError("no seconds")
        self.clock = max(int(was["clock"]), int(at.max(initial=0)))
        self._at, self._loud = at.astype(np.int64), loud.astype(float)
        self._had, self._lost = had.astype(np.int64), lost.astype(np.int64)

    def take_up(self, key: str, was: Thing) -> None:
        values = dict(zip(was["at"].astype(np.int64).tolist(), was["much"].astype(float).tolist()))
        self._of[key] = np.array([values.get(at, np.nan) for at in self._at.tolist()], float)
        self._usual = None


# --- all lines ----------------------------------------------------------------------------
@dataclass
class _Line:
    usual: Usual
    anew: Dict[str, Optional[float]]       # of each kind of its frames, see Stream


PLACE, DOUBT = "shift", "loud"             # how its things are called on the shelf


class Shift:
    """All lines, at every look; what is usual learns once a second. ``ident``: as in ``front.py``."""

    def __init__(self, ident: Callable[[str], str] = lambda key: "") -> None:
        self.shelf, self.ident = Shelf(), ident
        self.now: Dict[str, Now] = {}
        self._quick: Dict[str, Now] = {}   # of the shorter window
        self.loudest = Loudest()
        self._lines: Dict[str, _Line] = {}
        self._second: Optional[int] = None

    def look(self, now: float, streams: Mapping[str, Stream], who: Mapping[str, Any],
             machines: Iterable[str] = (), learns: bool = True) -> None:
        """``machines``: where something turns steadily, so what changes there is nobody.
        ``learns``: False while somebody turns round with the box, or a scan disturbs."""
        standing = {k: s for k, s in streams.items() if not _carried(who.get(k))}
        for key in [k for k in self._lines if k not in standing and not self.ident(k)]:
            del self._lines[key]
            self.loudest.leave(key)
        for key, s in standing.items():
            self._same(key, s)
        # Told is always the newest, or a room would be named half a second later than it could be.
        heard = {k: s for k, s in standing.items() if s.rate}
        self._quick = {k: x for k, s in heard.items()
                       if (x := shift(s, QUICK_S, QUICK_MIN)) is not None}
        if int(now) == self._second:       # to learn, once a second is enough
            self.now = {k: x for k, x in self.now.items() if k in standing}
            for k in heard.keys() - self._quick.keys():            # too few waves in the short window
                self.now.pop(k, None)
                if (x := shift(heard[k])) is not None:
                    self.now[k] = x
            return
        self.now = {k: x for k, s in heard.items() if (x := shift(s)) is not None}
        self._second = int(now)
        if not learns:
            return
        machines = set(machines)
        telling = {k: x for k, x in self.now.items() if k not in machines}
        if telling:
            self.loudest.add(telling)
        if any(x.shows for x in telling.values()):
            for key, x in telling.items():
                self._lines[key].usual.add(x.much)

    def _same(self, key: str, s: Stream) -> None:
        """Is it still the line that it was? When its picture had to be learned from nothing, what was
        usual goes, too."""
        line = self._lines.get(key)
        if line is None:
            line = self._lines[key] = _Line(Usual(), {})
            # A kind of frame of which no picture was kept says nothing against the others.
            if s.anew is None or self.shelf.of(self.ident(key), f"line {s.how}") is None:
                self._take_up(key, line)
            else:
                self._forget(key)
        elif s.anew is not None and line.anew.get(s.how, s.anew) != s.anew:
            line.usual = Usual()
            self._forget(key)
        line.anew[s.how] = s.anew

    def _forget(self, key: str) -> None:
        if key not in self.loudest:
            self._recall(key)              # so that its seconds go with it
        self.loudest.drop(key)
        for what in (PLACE, DOUBT):
            self.shelf.drop(self.ident(key), what)

    def _take_up(self, key: str, line: _Line) -> None:
        self._recall(key)
        try:
            if (was := self.shelf.of(self.ident(key), PLACE)) is not None:
                line.usual.go_on(was)
        except ODD:
            line.usual = Usual()

    def _recall(self, key: str) -> None:
        try:
            if (was := self.shelf.of(self.ident(key), DOUBT)) is not None:
                self.loudest.take_up(key, was)
        except ODD:
            pass

    # --- what others ask ------------------------------------------------------------------
    def told(self, key: str) -> Optional[Dict[str, Optional[float]]]:
        """One line in numbers, all in dB: its shift, what it can show, what is usual, the spread of
        that, and what is usual in the loudest seconds. None: too few waves now."""
        now, line = self._quick.get(key) or self.now.get(key), self._lines.get(key)
        if now is None or line is None:
            return None
        return {k: None if v is None else round(v, 1) for k, v in (
            ("now", now.shift), ("floor", now.floor), ("usual", line.usual.middle),
            ("spread", line.usual.spread), ("loud", self.loudest.usual.get(key)))}

    def doubts(self, on: Iterable[str], machines: Iterable[str] = ()) -> bool:
        """Is a movement ``on`` these lines too faint for anybody who walks? A line can judge that
        when it clearly shows something in the loudest seconds. All on which the movement was seen
        must be able to, and some more, and none may be nearly as loud as usual. A line that cannot
        judge speaks against the doubt as soon as it shows anything itself."""
        machines, usual = set(machines), self.loudest.usual
        told = {k: x for k, x in self.now.items() if k not in machines}
        judges = {k for k, x in told.items() if usual.get(k, LOW) > x.floor + UNDER + SHOWS}
        return self.loudest.known and len(judges) >= LINES_MIN \
            and all(k in judges for k in on if k not in machines) \
            and not any(x.much > usual[k] - BELOW if k in judges else x.shows
                        for k, x in told.items())

    # --- what outlasts the run --------------------------------------------------------------
    def load(self, shelf: Shelf) -> None:
        """Another place, or the same one after a pause: only what is kept of it counts."""
        self.shelf, self.loudest = shelf, Loudest()
        self._lines.clear()
        try:
            if (was := shelf.of(BOARD, DOUBT)) is not None:
                self.loudest.go_on(was)
        except ODD:
            self.loudest = Loudest()

    def put_by(self) -> None:
        self.shelf.put(BOARD, DOUBT, self.loudest.put_by())
        for key in self._lines:
            self._put_by(key)

    def _put_by(self, key: str) -> None:
        self.shelf.put(self.ident(key), PLACE, self._lines[key].usual.put_by())
        self.shelf.put(self.ident(key), DOUBT, self.loudest.of(key))


def _carried(told: Any) -> bool:
    return isinstance(told, Mapping) and told.get("kind") == "phone"


__all__ = ["Loudest", "Now", "Shift", "Usual", "shift"]
