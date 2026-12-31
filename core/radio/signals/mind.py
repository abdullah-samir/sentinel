# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Puts together what the others found: who moves, who keeps still, how many at least.

``movers.py`` and ``still.py`` look at the same clean streams and hand in what they found in the
shapes below. Each says how sure he is, and by which chance noise alone would have looked like
that. Here the two become one answer that the radar can show, the lowest number of people that
explains it, and the wish for more waves from the lines on which something is going on.

It also watches itself (:class:`Watch`): in calm times a chance of one in a hundred must come up in
one look of a hundred. Where it comes more often, that line is more restless than the theory
knows, and its chances are taken for less than they say, by as much as it was seen here.
"""
from __future__ import annotations

import importlib
import logging
import math
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

import numpy as np

from core.radio.signals.ears import Ear, Moments
from core.radio.signals.front import GONE, Front, Stream
from core.radio.signals.letters import letters
from core.radio.signals.pipe import DOUBT, LEARNS, SHIFT, parted
from core.radio.signals.rows import WAVE, Row, length
from core.radio.signals.shelf import ODD, Shelf, Thing
from core.radio.signals.shift import Shift
from core.radio.signals.whose import NAMELESS, PI, Whose

log = logging.getLogger("sentinel.radio")

PRINTS_S = 5.0                             # the pictures of the devices are drawn again
PIECE = 120                                # looks of a line that are judged together: a minute
PIECES, PIECES_MIN = 60, 9                 # an hour is remembered; so many before it judges
WANTED = 1e-5                              # chance of a line above which nobody is sure of it
APART_S = 12.0                             # so long still while another one moves: two people
AFTER_S = 45.0                             # so long after a movement a breath may be its trace
STILL_S = 24.0                             # his breath is looked for in so many seconds at most
STANDS_OUT, CLEARER = 3.5, 3.0             # sigmas of it in them; times what lies beside it
KNOWN_S, SAME_RATE = 600.0, 2.5            # he was found in calm so long ago; breaths a minute
CALM_S = 30.0                              # so long nothing moved: that was no walker's rhythm
WALKS, WALKS_S = 3, 8.0                    # so many looks of so many seconds show a person's speed
ASK_S = 5.0                                # a wish for more waves lasts so long
BEAMS, BEAM, CLOSER = 2, 90, 30            # lines at once; waves a second: moves; may breathe
OF_MACHINE = .012                          # so near to a multiple of its pace
NEW_CLOCK_S = 5.0                          # so far back: the board has begun again
LEARN = 4                                  # so many lines that do not know their noise yet
LISTEN, OF_BEST, TURN_S = 3, 9, 120.0      # so many lines are listened to for a breath at a time,
#                                            of so many that see best; then the next ones


# --- what the two hand in ---------------------------------------------------------------
@dataclass
class Moving:
    """One line, by ``movers.py``."""
    move: int = 0                          # 0 to 99: how much moves
    sure: float = 0.0                      # 0 to 1: that something moves at all
    chance: float = 1.0                    # by which chance noise alone looks like this or more
    speed: Optional[str] = None            # "slow", "walk", "quick"; None: too few waves for it
    machine: bool = False                  # something turns steadily
    period: Optional[float] = None         # ... once in so many seconds, when that is known


@dataclass
class Movement:
    """All lines, by ``movers.py``."""
    lines: Dict[str, Moving] = field(default_factory=dict)
    least: int = 0                         # so many move at the same time, at least
    sure: float = 0.0
    groups: List[List[str]] = field(default_factory=list)      # which lines belong to whom
    chance: float = 1.0                    # by which chance noise alone looks like all of this
    board: Optional[float] = None          # ... like the lines of the board; None: there are no others


@dataclass
class Breath:
    """Somebody who keeps still, by ``still.py``."""
    rate: float                            # breaths a minute
    sure: float
    lines: List[str]
    swing: List[float]                     # the measured movement of the last 20 s
    chance: float = 1.0


# --- does chance keep its word? ---------------------------------------------------------
class Watch:
    """One line's chances over the last hour, against theory."""

    def __init__(self) -> None:
        self._now: List[float] = []
        self._pieces: Deque[Tuple[float, float]] = deque(maxlen=PIECES)
        self.keeps = 1.0                   # 1: as theory says. 0.5: 1 in 10,000 is 1 in 100 here

    def add(self, chance: float) -> None:
        self._now.append(-math.log10(max(chance, 1e-300)))
        if len(self._now) < PIECE:
            return
        last = sorted(self._now)
        self._pieces.append((last[int(.9 * PIECE)], last[int(.99 * PIECE)]))
        self._now = []
        self._work_out()

    def put_by(self) -> Optional[Thing]:
        return {"pieces": np.array(self._pieces, np.float32)} if self._pieces else None

    def go_on(self, was: Thing) -> None:
        self._pieces.extend((a, b) for a, b in was["pieces"].astype(float).tolist())
        self._work_out()

    def _work_out(self) -> None:
        if len(self._pieces) < PIECES_MIN:
            return
        # Somebody may have been there for most of the hour. The calmest third was calm if any was.
        calm = sorted(self._pieces)[:len(self._pieces) // 3]
        tenth = sum(p[0] for p in calm) / len(calm)               # by theory 1 ...
        rare = sum(p[1] for p in calm) / len(calm)                # ... and 2
        self.keeps = min(1.0, 1 / max(tenth, .1), 2 / max(rare, .1))

    def fair(self, chance: float) -> float:
        """The chance as it is here."""
        return chance ** self.keeps


def of_board(line: str, wave: float) -> bool:
    """Is this a line of the box's own board? How often a movement is true in percent was counted on
    such lines only: not on 5 GHz, and not at an extra ear."""
    return wave == WAVE and not parted(line)[0]


def _evidence(by_chance: float) -> float:
    """The number of zeros of it."""
    return round(-math.log10(max(by_chance, 1e-99)), 1)


def goes_on(s: Stream, hz: float, seconds: float) -> float:
    """Sigmas by which a swing of this frequency stands out of the noise in the last seconds, in the
    directions in which something that moves can lie. 0 when the frequencies beside it are nearly
    as loud: then it is no breath."""
    from core.radio.signals.movers import directions, sigmas       # it loads this file
    t, x, n = s.slow(seconds)
    there = n > 0
    if there.sum() < 4 * seconds:
        return 0.0
    w = np.sqrt(n[there])[:, None]
    x = x[there] * w
    z = x @ directions(s.still, s._back)
    slow = np.cos(np.pi / seconds * np.outer(t[there] - t[0], np.arange(1 + int(.2 * seconds))))
    slow, _ = np.linalg.qr(slow * w)

    def much(f: float) -> float:
        turn = 2 * np.pi * f * t[there]
        swing = np.stack([np.cos(turn), np.sin(turn)], axis=1) * w
        swing, _ = np.linalg.qr(swing - slow @ (slow.T @ swing))
        return float(np.sum((swing.T @ z) ** 2))

    beside = [f for f in np.arange(1.5, .7 * seconds) / seconds
              if min(abs(f - hz), abs(f - 2 * hz)) > 1.4 / seconds]
    a, b = 2 * z.shape[1], x.shape[0] * (x.shape[1] - z.shape[1] - GONE)
    noise = max(float(np.sum(x * x) - np.sum(z * z)) / b, 1e-9)
    here = much(hz)
    if beside and here < CLEARER * max(np.mean([much(f) for f in beside]), a * noise):
        return 0.0
    return sigmas(here / a / noise, a, b)


# --- one answer -------------------------------------------------------------------------
class Mind:
    def __init__(self, ident: Callable[[str], str] = lambda key: "") -> None:
        self.shelf, self.ident = Shelf(), ident                    # as in front.py
        self.watches: Dict[str, Watch] = {}
        self.aside: FrozenSet[str] = frozenset()                   # see Chain
        self._moved: Dict[str, float] = {}                         # when each line moved last
        self._walked: Dict[str, Deque[float]] = {}                 # ... as quickly as a person
        self._sat: Deque[Tuple[float, Breath]] = deque(maxlen=20)   # found while nothing moved
        self._since: Optional[float] = None                        # something moves since then
        self._last = -1e9
        self._wishes: Dict[str, Tuple[int, float]] = {}            # rate, until when

    def put(self, now: float, streams: Mapping[str, Stream], movement: Movement,
            breaths: Sequence[Breath]) -> Dict[str, Any]:
        """One answer, as the radar gets it."""
        movement = self._doubted(streams, movement)
        maybe = [b for b in breaths if not self._of_machine(b, movement)]
        breaths = [b for b in maybe if not self._of_walker(now, b, movement)]
        lines = {}
        for key, s in streams.items():
            m = movement.lines.get(key, Moving())
            if m.sure > .5 and m.move and not m.machine:
                self._moved[key] = now
                if m.speed in ("walk", "quick"):
                    self._walked.setdefault(key, deque(maxlen=WALKS)).append(now)
            lines[key] = {"move": m.move, "sure": round(m.sure, 2), "speed": m.speed,
                          "machine": m.machine, "learned": round(s.learned, 2),
                          "good": round(s.good, 2), "rate": round(s.rate, 1)}
        least, why = self._least(now, streams, movement, breaths)
        learned = [s.learned for s in streams.values() if s.rate]
        return {"at": round(now, 2), "lines": lines,
                "still": [{"rate": round(b.rate, 1), "sure": round(b.sure, 2), "lines": b.lines,
                           "swing": [round(x, 3) for x in b.swing]} for b in breaths],
                "movers": {"least": movement.least, "sure": round(movement.sure, 2),
                           "groups": movement.groups,
                           "evidence": _evidence(movement.chance),
                           **({} if movement.board is None else
                              {"board": _evidence(movement.board)})},
                "least": least, "why": why, "ask": self._ask(now, streams, movement, maybe),
                "learned": round(max(learned, default=0.0), 2)}

    def _doubted(self, streams: Mapping[str, Stream], said: Movement) -> Movement:
        """What a line says that is restless in calm times, too, counts only when it is far more
        than that."""
        for key in [k for k in self.watches if k not in streams and k not in self.aside]:
            self._put_by(key)
            del self.watches[key]
        lines, doubted = dict(said.lines), set()
        for key, m in said.lines.items():
            if key not in streams or not streams[key].rate:
                continue
            watch = self.watches.get(key) or self._watch(key)
            if not m.machine:
                watch.add(m.chance)
            fair = watch.fair(m.chance)
            if watch.keeps < 1 and m.sure > .5 and fair > WANTED:
                lines[key] = Moving(0, round(WANTED / (WANTED + fair), 3), fair)
                doubted.add(key)
        if not doubted:
            return said
        groups = [g for g in ([k for k in g if k not in doubted] for g in said.groups) if g]
        board = said.board
        if board is not None and not any(of_board(k, streams[k].wave) for g in groups for k in g):
            board = 1.0
        return Movement(lines, min(said.least, len(groups)), said.sure if groups else 0.0, groups,
                        said.chance if groups else 1.0, board)

    def _watch(self, key: str) -> Watch:
        watch = self.watches[key] = Watch()
        was = self.shelf.of(self.ident(key), "watch")
        try:
            if was is not None:
                watch.go_on(was)
        except ODD:
            watch = self.watches[key] = Watch()
        return watch

    def load(self, shelf: Shelf) -> None:
        self.shelf = shelf
        for key in [k for k, x in self.watches.items() if x.put_by() is None]:
            del self.watches[key]

    def put_by(self) -> None:
        for key in self.watches:
            self._put_by(key)

    def _put_by(self, key: str) -> None:
        self.shelf.put(self.ident(key), "watch", self.watches[key].put_by())

    def _least(self, now: float, streams: Mapping[str, Stream], movement: Movement,
               breaths: Sequence[Breath]) -> Tuple[int, str]:
        """The lowest number of people that explains it.

        Who moves and who breathes are two only when nothing else explains it. A breath is measured
        over a minute, so who moves now may be he who sat there: it must still be found in the
        seconds since the movement began, on a line that has been calm all the time. And what
        moves may be a curtain or a fan: it must have been as quick as somebody who walks, which
        only a line with many waves shows. A cat that runs is as quick, and counts.

        Somebody who paces up and down swings on far lines, too. So a breath counts beside a
        movement only when it was there before it, in calm, at about the same rate."""
        moves, still = movement.least, len(breaths)
        if moves:
            if self._since is None or now - self._last > 3.0:
                self._since = now
            self._last = now
        else:
            if now - self._last >= CALM_S and (not self._sat or now - self._sat[-1][0] >= 5):
                self._sat.extend((now, b) for b in breaths)
            return still, "still" if still else ""
        apart = 0
        if any(self._walks(k, now) for g in movement.groups for k in g):
            apart = sum(self._still_there(now, streams, movement, b) for b in breaths)
        if apart:
            return moves + apart, "move+still"
        return (moves, "move") if moves >= still else (still, "still")

    @staticmethod
    def _of_machine(b: Breath, movement: Movement) -> bool:
        """A fan that turns its head swings at two, three, four times its own pace, too, and all
        lines see it a little. So nobody breathes where that is seen best on the line of a
        machine, or at such a rate."""
        if b.lines and movement.lines.get(b.lines[0], Moving()).machine:
            return True
        for m in movement.lines.values():
            if m.machine and m.period:
                times = b.rate * m.period / 60
                if round(times) and abs(times / round(times) - 1) < OF_MACHINE:
                    return True
        return False

    def _of_walker(self, now: float, b: Breath, movement: Movement) -> bool:
        """Who paces up and down sways the far lines as evenly as somebody breathes. So while
        something moves, and as long as that is in the minute that is looked at, only he is told
        who was found before, in calm."""
        return (movement.least > 0 or now - self._last < AFTER_S) and not self._known(now, b)

    def _known(self, now: float, b: Breath) -> bool:
        return any(now - at < KNOWN_S and abs(b.rate - a.rate) <= SAME_RATE
                   and set(a.lines) & set(b.lines) for at, a in self._sat)

    def _walks(self, key: str, now: float) -> bool:
        last = self._walked.get(key, ())
        return len(last) == WALKS and now - last[0] < WALKS_S

    def _still_there(self, now: float, streams: Mapping[str, Stream], movement: Movement,
                     b: Breath) -> bool:
        """Does he keep still and breathe while somebody else moves?"""
        since = max([now if self._since is None else self._since]
                    + [self._moved.get(k, -1e9) for k in b.lines]) + 1
        if now - since < APART_S or any(
                k in movement.lines and movement.lines[k].machine for k in b.lines):
            return False
        if not self._known(now, b):
            return False
        return any(goes_on(streams[k], b.rate / 60, min(STILL_S, now - since)) > STANDS_OUT
                   for k in b.lines if k in streams)

    def _listens(self, now: float, streams: Mapping[str, Stream], movement: Movement) -> List[str]:
        if movement.least or now - self._last < CALM_S:
            return []
        best = sorted((k for k, s in streams.items() if s.rate and s.learned >= 1),
                      key=lambda k: -streams[k].good)[:OF_BEST]
        first = int(now / TURN_S) * LISTEN
        return [k for i, k in enumerate(sorted(best)) if (i - first) % max(len(best), 1) < LISTEN]

    def _ask(self, now: float, streams: Mapping[str, Stream], movement: Movement,
             breaths: Sequence[Breath]) -> List[Dict[str, Any]]:
        """More waves from the lines that see most of what goes on: many where something moves,
        because only they tell how quickly and whether it is a machine; some where somebody seems
        to breathe, and where the noise is not known yet: in recordings of weak lines on which
        somebody walked from the beginning, he was seen in 35 to 68 percent of the time with 10
        waves a second and in 99 with 33. More than that adds little to the seeing itself.

        While nothing moves, the best lines get many in turns: of 31 people who sat there with one
        line, a breath was found in 2 percent of the time with 10 waves a second, 12 with 20 and
        14 with 30. For movement four a second are enough."""
        moving = sorted((k for k, m in movement.lines.items()
                         if m.sure > .5 and k in streams and not m.machine),
                        key=lambda k: -streams[k].good * (1 + movement.lines[k].move))
        # The best line of each group, then those whose movement was not looked at closely yet.
        first = [next((k for k in moving if k in g), None) for g in movement.groups]
        new = [k for k in moving if not self._walks(k, now)]
        beams = list(dict.fromkeys([k for k in first if k] + new[:1] + moving))[:BEAMS]
        held = [k for k, (rate, until) in self._wishes.items() if rate == BEAM and until > now + 1]
        for key in beams:
            if key in held or len(held) < BEAMS:
                self._wishes[key] = (BEAM, now + ASK_S)
                held += [key] if key not in held else []
        new = sorted((k for k, s in streams.items() if s.rate and s.learned < 1),
                     key=lambda k: -streams[k].good)[:LEARN]
        for key in {k for b in breaths for k in b.lines if k in streams} | set(new) \
                | set(self._listens(now, streams, movement)):
            if self._wishes.get(key, (0, 0.0))[1] <= now:
                self._wishes[key] = (CLOSER, now + ASK_S)
        self._wishes = {k: w for k, w in self._wishes.items() if w[1] > now and k in streams}
        best = sorted(self._wishes, key=lambda k: (-self._wishes[k][0], -self._wishes[k][1], k))
        beams = [k for k in best if self._wishes[k][0] == BEAM][:BEAMS]
        return [{"line": k, "rate": self._wishes[k][0]} for k in best
                if k in beams or self._wishes[k][0] != BEAM]


# --- all together -----------------------------------------------------------------------
class Chain:
    """Waves in, an answer out. A part that stumbles is left out for that look: the others go on.

    A second ear may hear on 5 GHz. Its waves come with the names of their senders, are shorter
    (:func:`~core.radio.signals.rows.length`) and look like none of the board's. So they are
    never given to ``whose.py``, and go through the front by themselves: what is found on the
    lines of the board is to the last digit what it is without them.

    Extra ears may stand in other rooms (``ears.py``). Their lines have the letter of the ear before
    the key (``pipe.parted``), and each ear a front of its own. From the movers on all lines are
    looked at together."""

    def __init__(self) -> None:
        self.lines: Dict[str, Dict[str, Any]] = {}
        self.other: FrozenSet[str] = frozenset()   # those of the second ear
        self.ears: Dict[str, Ear] = {}     # the extra ones, by their letter
        self.asked = ""                    # the line of which somebody wants to see the inside
        self.aside: FrozenSet[str] = frozenset()   # lines that nobody watches: known, but silent
        # What shift.py finds comes only when it is asked for; without that no answer is another one.
        # SHIFT: the numbers of each line, and whether it would doubt a movement; LEARNS: what is
        # heard now counts for what is usual; DOUBT: a movement that is doubted is none.
        self.more: FrozenSet[str] = frozenset()
        self._told: set = set()
        self.shelf = Shelf()               # what was learned of each device, see shelf.py
        self._begin()

    def _begin(self) -> None:
        """At first, and when the clock begins again. All that is remembered has moments of the old
        clock, which would lie in the future for hours; only what is on the shelf has none."""
        self._now = -1e9
        self.front = Front(self.ident, self.wave)
        self.mind, self.whose = Mind(self.ident), Whose(self.ident)
        self.movers = _part("movers", "Movers", self.ident)
        self.still = _part("still", "Still")
        self.shift = Shift(self.ident)
        self.heard: Counter = Counter()    # waves of each line, since it was there
        self.prints: Dict[str, str] = {}
        self._printed = -1e9
        self.ears, self.moments = {}, Moments()
        self.load(self.shelf)
        self._who_hears()

    # --- what outlasts the run --------------------------------------------------------------
    def ident(self, key: str) -> str:
        """Who is this line? "": somebody whom nobody finds again."""
        who = (self.lines.get(key) or {}).get("id")
        return who if isinstance(who, str) else ""

    def wave(self, key: str) -> float:
        """How long the waves of this line are, in metres."""
        return length(self.lines.get(key))

    def _keepers(self) -> List[Any]:
        return [x for x in (self.front, self.mind, self.whose, self.movers, self.shift)
                if x is not None] + [x for e in self.ears.values() for x in (e.front, e.whose)]

    def load(self, shelf: Shelf) -> None:
        """What was learned before: each device goes on with it as soon as it is heard."""
        self.shelf = shelf
        for x in self._keepers():
            x.load(shelf)

    def put_by(self) -> Shelf:
        for x in self._keepers():
            x.put_by()
        return self.shelf

    @property
    def knew(self) -> int:
        """So many devices went on where they had stopped."""
        return len(self.front.knew.union(*(e.front.knew for e in self.ears.values())))

    def who(self, who: Any) -> None:
        """What the lines are; None instead: it is gone."""
        if isinstance(who, dict) and any(self.ident(key) for key, what in who.items()
                                         if not isinstance(what, dict)):
            self.put_by()                  # as long as it is known who that was
        for key, what in who.items() if isinstance(who, dict) else ():
            if isinstance(what, dict):
                self.lines[key] = what
            else:
                self.lines.pop(key, None)
                ear = self.ears.get(parted(key)[0])
                (ear.front if ear else self.front).forget(key)
        self.other = frozenset(key for key in self.lines if self.wave(key) != WAVE)
        self.whose.news = True
        self._who_hears()

    def _who_hears(self) -> None:
        """The ears of which a line is told. One with another number is another ear."""
        there = {parted(key)[0]: str(what.get("ear") or "") for key, what in self.lines.items()}
        there.pop("", None)
        for letter in [k for k, e in self.ears.items() if there.get(k) != e.number]:
            del self.ears[letter]
        for letter, number in there.items():
            if letter not in self.ears:
                ear = self.ears[letter] = Ear(letter, number, self.ident, self.wave, self.moments)
                ear.front.load(self.shelf)
                ear.whose.load(self.shelf)
            self.ears[letter].whose.news = True

    def pings(self, said: Mapping[str, Any]) -> None:
        """The answers of the devices that were asked, for the names."""
        if isinstance(said.get("asked"), list):
            asked = [p for p in said["asked"] if p[0] not in self.other] if self.other \
                else said["asked"]
            if said.get("lag") is not None or "ears" not in said:
                self._try("pings", None, self.whose.told, asked, said.get("lag"), said.get("to"))
            for ear in self.ears.values() if "ears" in said else ():
                self._try("pings", None, ear.whose.told, asked, said["ears"], said.get("to"))

    def look(self, rows: Sequence[Row], now: float) -> Dict[str, Any]:
        if now < self._now - NEW_CLOCK_S:
            self._begin()
        self._now = now
        far: Dict[str, List[Row]] = {}
        if self.ears:
            for r in rows:
                far.setdefault(parted(r.line)[0], []).append(r)
            rows = far.pop("", [])
        self.whose.who, self.whose.aside = self.lines, self.aside
        named: List[Row] = []
        if self.other:
            self.whose.who = {k: v for k, v in self.lines.items() if k not in self.other}
            named = [r for r in rows if r.line in self.other]
            rows = [r for r in rows if r.line not in self.other]
        if self.ears:
            self.whose.who = {k: v for k, v in self.whose.who.items() if not parted(k)[0]}
        rows = self._try("whose", [r for r in rows if r.how != NAMELESS and r.line != PI],
                         self.whose.sort, rows, now, self.front.gains.believed)
        for key in self.whose.leave():
            self.front.forget(key)
        self._try("front", None, self.front.add, rows)
        self._try("front", None, self.front.add, named)
        rows = [*rows, *named] if named else rows
        rows = [*rows, *self._from_ears(far, now)] if self.ears else rows
        self.heard.update(r.line for r in rows)
        known = self._try("front", {}, self.front.streams, now)
        for ear in self.ears.values():
            known = {**known, **self._try(f"ear {ear.letter}", {}, ear.front.streams, now)}
        streams, self.mind.aside = {k: s for k, s in known.items() if k not in self.aside}, self.aside
        movement = self._try("movers", Movement(), self.movers.look, now, streams, self.lines) \
            if self.movers else Movement()
        breaths = self._try("still", [], self.still.look, now, streams, movement) \
            if self.still else []
        said = self.mind.put(now, streams, movement, breaths)
        for key, line in said["lines"].items():
            line["heard"] = self.heard[key]
        if SHIFT in self.more:
            said = self._try("shift", said, self._shifts, now, streams, said)
        said["prints"] = self._try("prints", {}, self._look_like, now, known)
        if self.whose.works(now):
            said["whose"] = self._try("whose", None, self.whose.answer)
        if self.ears:
            said["ears"] = {k: round(e.whose.kept / max(1.0, e.whose.kept + e.whose.lost), 3)
                            if e.whose.works(now) else None for k, e in self.ears.items()}
        if self.asked:
            said["inside"] = self._try("inside", None, self._inside, now, streams, rows)
        return said

    def _from_ears(self, rows: Mapping[str, List[Row]], now: float) -> List[Row]:
        """The waves of all extra ears, each with its owner. Another one begins at each look: what
        the first one finds out helps those behind it."""
        order, out = sorted(self.ears), []
        first = int(2 * now) % len(order)
        by: Dict[str, Dict[str, Any]] = {letter: {} for letter in order}
        for key, what in self.lines.items():
            letter, plain = parted(key)
            if letter:
                by[letter][plain] = what
        for letter in order[first:] + order[:first]:
            ear, name = self.ears[letter], f"ear {letter}"
            aside = {parted(k)[1] for k in self.aside if parted(k)[0] == letter}
            got = self._try(name, [], ear.hear, rows.get(letter, []), now, by[letter], aside)
            self._try(name, None, ear.front.add, got)
            out += got
        return out

    def _shifts(self, now: float, streams: Mapping[str, Stream], said: Dict[str, Any]
                ) -> Dict[str, Any]:
        """The answer with what shift.py has to say. ``movers.py`` knows nothing of a doubt, and
        neither does what is concluded from its movements, like whose breath may be trusted."""
        lines, movers = said["lines"], said["movers"]
        machines = [k for k, x in lines.items() if x["machine"]]
        self.shift.look(now, streams, self.lines, machines, LEARNS in self.more)
        doubts = bool(movers["least"]) and self.shift.doubts(
            [k for k, x in lines.items() if x["sure"] > .5], machines)
        out = {**said, "lines": {k: {**x, "shift": self.shift.told(k)} for k, x in lines.items()},
               "doubt": {"now": doubts, "on": DOUBT in self.more,
                         "loud": len(self.shift.loudest)}}
        return doubted(out) if doubts and DOUBT in self.more else out

    def _look_like(self, now: float, streams: Mapping[str, Stream]) -> Dict[str, str]:
        """The still picture of every line, by which its waves are known: how strong each of the 52
        carriers is, as a letter. It changes slowly, so it is drawn seldom."""
        if now - self._printed >= PRINTS_S:
            self._printed = now
            self.prints = {k: letters(a := np.abs(s.still), 0, max(float(a.max()), 1e-9))
                           for k, s in streams.items() if s.learned > 0}
        return self.prints

    def _inside(self, now: float, streams: Mapping[str, Stream], rows: Sequence[Row]
                ) -> Dict[str, Any]:
        from core.radio.signals.inside import inside               # seldom needed; loads this file
        key = self.asked
        return inside(key, now, streams.get(key), [r for r in rows if r.line == key], self.movers,
                      self.still)

    def _try(self, what: str, otherwise: Any, work: Any, *more: Any) -> Any:
        try:
            return work(*more)
        except Exception:                                          # noqa: BLE001
            if what not in self._told:                             # once is enough
                self._told.add(what)
                log.exception("radar: %s failed", what)
            return otherwise


def doubted(said: Dict[str, Any]) -> Dict[str, Any]:
    """An answer without its movement. Whoever keeps still in it does so all the same."""
    still = len(said["still"])
    movers = {**said["movers"], "least": 0, "sure": 0.0, "groups": [], "evidence": 0.0}
    if "board" in movers:
        movers["board"] = 0.0
    return {**said, "movers": movers, "least": still, "why": "still" if still else "",
            "lines": {k: {**x, "move": 0, "sure": min(x["sure"], .5), "speed": None}
                      for k, x in said["lines"].items()}}


def _part(file: str, name: str, *more: Any) -> Any:
    """``movers`` and ``still``: None when it is not there or does not work."""
    try:
        return getattr(importlib.import_module(f"core.radio.signals.{file}"), name)(*more)
    except Exception as e:                                         # noqa: BLE001
        log.warning("radar: the part %s cannot be used: %s", file, e)
        return None


__all__ = ["Breath", "Chain", "Mind", "Movement", "Moving", "Watch", "doubted", "goes_on",
           "of_board"]
