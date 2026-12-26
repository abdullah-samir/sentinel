# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the live picture remembers: the last minute as text, and the names beside it.

:class:`Watch` gets one row after the other with the steady second in which it was asked for. It
has no clock, no radio and no file, and it never holds more than :data:`PICTURE` rows. The rules
(``air_rules``) judge a window of rows; here is what makes their answers fit to be looked at: a
name comes and goes only when two of three judgements agree, and while it stays its word and its
place do not wobble.
"""
from __future__ import annotations

from collections import deque
from dataclasses import replace
from typing import Any, Deque, Dict, List, Optional, Sequence, Set, Tuple

from core.radio import air_model, air_rules
from core.radio.air_closer import Closer
from core.radio.air_rules import CHANNELS, Label, Row

LETTERS = "0123456789ABCDEFGHIJK"          # one for each 5 % of the looks; 20 looks make a row
NOT_HEARD = "-"
PICTURE = 60                               # seconds that are shown
WINDOW = 30                                # rows that are judged ("deaf" needs so many)
FIRST = 20                                 # rows after the start that "new" is measured against
NAMED = air_rules.MIN_ROWS + 4             # rows until a name can show: three judgements
HOLE = 2.5                                 # seconds without a row: nobody listened meanwhile
PAUSE = 1.6                                # ... from one judgement to the next; else every 2nd row
MOVED = 4                                  # MHz by which the place of a name must change

_Key = Tuple[str, int]                     # kind and Wi-Fi channel: one name
_NEW = "new"


# --------------------------------------------------------------------------- rows as text
def _text(shares: Sequence[Optional[float]]) -> str:
    return "".join(NOT_HEARD if v is None else LETTERS[round(20 * v)] for v in shares)


def text(row: Row) -> str:
    """The row for the picture, one letter for each MHz from 2400 on."""
    return _text([None if v is None else v / 100 for v in air_rules.shares(row)])


def louder(a: str, b: str) -> str:
    """Two rows as text in one: the larger value for each channel."""
    return "".join(map(max, a, b)) if a and b else a or b


def packed(row: Row) -> List[Any]:
    """The row for a saved example: what this box sent, and the hits of each radio."""
    return [None if row.own is None else round(row.own, 4),
            *("".join(NOT_HEARD if v is None else LETTERS[v] for v in side)
              for side in (row.a, row.b))]


def unpacked(value: Any, passes: int, channels: int) -> Optional[Row]:
    """The row that :func:`packed` made, None when the file is damaged there."""
    if not isinstance(value, list) or len(value) != 3:
        return None
    own, sides = value[0], []
    if own is not None and not (type(own) in (int, float) and 0 <= own <= 1):
        return None
    for side in value[1:]:
        if not isinstance(side, str) or len(side) != CHANNELS:
            return None
        hits = [None if c == NOT_HEARD else LETTERS.find(c) for c in side]
        if any(v is not None and not 0 <= v <= passes for v in hits):
            return None
        sides.append(hits)
    return Row(passes, channels, *sides, own)


# --------------------------------------------------------------------------- over time
class Watch:
    """The picture and its names. ``labels``: what may be shown now; ``new``: the first and last
    channel that are busier than in the first rows; ``reason``: as ``air_rules.verdict``."""

    def __init__(self) -> None:
        self._picture: Deque[str] = deque(maxlen=PICTURE)      # the newest first
        self.last: Optional[float] = None                      # when the newest row was there
        self._drawn = 0.0                                      # until then the picture has lines
        self._forget()

    def _forget(self) -> None:
        """What belongs to one start."""
        self.closer = Closer()
        self._first: List[Row] = []
        self._usual: Optional[air_rules.Window] = None         # ... added up, when complete
        self._then: Set[_Key] = set()                          # names of the first rows ...
        self._settled = False                                  # ... which had time to show
        self.start = ""                                        # their mean, as text
        self._again()

    def _again(self) -> None:
        """What belongs to one unbroken window."""
        self._rows: Deque[Row] = deque(maxlen=WINDOW)
        self._count = 0
        self._names = air_rules.Names()
        self.closer.end()
        self._shown: Dict[_Key, Label] = {}
        self._moving: Dict[_Key, int] = {}                     # judgements that saw it elsewhere
        self._judged = ""                                      # the reason of the last judgement
        self._judged_at: Optional[float] = None
        self.reason = ""
        self.signals = False                                   # anything strong at all?

    def begin(self, at: float) -> None:
        """Somebody has started the picture. What is on the screen still stays for its minute."""
        self._forget()
        if self.last is not None and at - self.last > PICTURE:
            self.wipe()

    def wipe(self) -> None:
        self._picture.clear()
        self.last = None

    def add(self, row: Row, at: float, known: Sequence[int] = (),
            model: Optional[air_model.Model] = None, lasted: float = 0.0) -> None:
        """``at``: when it was asked for. ``lasted``: seconds until it was there."""
        gap = 0.0 if self.last is None else at - self.last
        if gap > HOLE:
            missed = max(0, round(at + lasted - self._drawn) - max(1, round(lasted)))
            self._picture.extendleft([""] * min(PICTURE, missed))
            self._drawn += missed
            self._again()
        if self._first and _setting(row) != _setting(self._first[-1]):
            self._forget()                                     # rows that cannot be compared
        self._draw(text(row), at, at + lasted)
        self._rows.append(row)
        self._count += 1
        oven = self.closer.add(row, known, model, at)
        if oven:
            self._names.vouch(oven)
        if len(self._first) < FIRST:
            self._first.append(row)
            if len(self._first) == FIRST:
                w = self._usual = air_rules.add_up(self._first)
                self.start = _text([s if n else None for s, n in zip(w.share, w.looks)])
        self.closer.suspect(list(self._rows), known, at)
        late = self._judged_at is None or at - self._judged_at >= PAUSE
        if self._count >= air_rules.MIN_ROWS and (self._count % 2 == 0 or late or oven):
            self._judged_at = at
            self._judge(known, model)

    def _draw(self, line: str, at: float, until: float) -> None:
        """A line for each second, however long a row takes: ten single sweeps need up to four
        seconds in busy air, and whole ones back to back less than one."""
        if self.last is None:
            self._drawn = min(at, until - 1)
        self.last, seconds = until, round(until - self._drawn)
        if seconds < 1 and self._picture and self._picture[0]:
            self._picture[0] = louder(self._picture[0], line)  # two rows in one second
            return
        self._picture.extendleft([line] * min(PICTURE, max(1, seconds)))
        self._drawn += max(1, seconds)

    # --- judging --------------------------------------------------------------
    def _judge(self, known: Sequence[int], model: Optional[air_model.Model]) -> None:
        rows = list(self._rows)
        if air_rules.was_everything(rows):
            self._again()                                      # judge what came after it
            self._rows.extend(rows[-air_rules.GONE:])
            self._count = len(self._rows)
            return
        reason, found = air_rules.verdict(rows, known, beat=self.closer.beat)
        self.signals = air_rules.signals(rows[-air_rules.MAX_ROWS:])
        found = air_model.settle(found, rows, model)
        if any(r.split for r in rows[-air_rules.MAX_ROWS:]):
            # what is being looked at gets no first name before the look is over
            found = [x for x in self.closer.settle(found)
                     if _key(x) in self._shown or not self.closer.open(x)]
        found = self._one_each(found)
        busier = self._busier(rows) if reason in ("", "one", "full") else None
        if busier:
            found.append(Label(_NEW, air_rules.MAYBE, *busier))
        if reason == self._judged:
            self.reason = reason
        self._judged = reason
        stay = {_key(x): x for x in self._names.update(found)}
        there = {_key(x) for x in found}
        self._shown = {k: self._steady(k, x, k in there) for k, x in stay.items()}
        self._moving = {k: n for k, n in self._moving.items() if k in self._shown}
        # a hole among the first rows keeps their names back until after them
        if rows[-1] is self._first[-1] or not self._settled:
            self._then |= set(self._shown)
        self._settled = self._settled or self.names_in == 0

    def _one_each(self, found: Sequence[Label]) -> List[Label]:
        """Two patches of one name are one line: the patch that it stands for already, else the
        higher one, which the rules name first."""
        out: Dict[_Key, Label] = {}
        for x in found:
            old, other = self._shown.get(_key(x)), out.get(_key(x))
            if other is None or old and _apart(x, old) < _apart(other, old):
                out[_key(x)] = x
        return list(out.values())

    def _steady(self, key: _Key, x: Label, there: bool) -> Label:
        """The name as it is shown: with the best word that it has had, and at its old place
        until two judgements in a row (``there``: this one saw it) have seen it elsewhere."""
        old = self._shown.get(key)
        if old is None:
            return x
        if there:
            self._moving[key] = self._moving.get(key, 0) + 1 if _apart(x, old) > MOVED else 0
        if self._moving.get(key, 0) < 2:
            x = replace(x, lo=old.lo, hi=old.hi)
        else:
            self._moving[key] = 0
        return replace(x, sure=max(x.sure, old.sure))

    def _busier(self, rows: Sequence[Row]) -> Optional[Tuple[int, int]]:
        """The widest part of the band that is clearly busier than in the first rows."""
        if self._usual is None or rows[-1] is self._first[-1]:
            return None
        more = air_rules.more_than(air_rules.add_up(rows[-air_rules.MIN_ROWS:]), self._usual)
        return more[0] if more else None

    # --- what is shown -----------------------------------------------------------
    @property
    def labels(self) -> List[Label]:
        return [x for x in self._shown.values() if x.kind != _NEW] \
            if self.reason in ("", "one") else []

    @property
    def new(self) -> Optional[Tuple[int, int]]:
        """Where something is new, unless a name that came since then says what it is."""
        x = self._shown.get((_NEW, 0))
        if x is None or self.reason not in ("", "one", "full"):
            return None
        for name in self.labels:
            both = min(x.hi, name.hi) - max(x.lo, name.lo) + 1
            if _key(name) not in self._then and name.kind not in ("beacons", "hopping") \
                    and 2 * both >= x.hi - x.lo + 1:
                return None
        return x.lo, x.hi

    @property
    def names_in(self) -> int:
        """Rows, which are seconds, until names can come."""
        return max(0, NAMED - self._count)

    @property
    def beat_lost(self) -> bool:
        """In this setting of the board no microwave oven can be told (``beat_shows``)."""
        return bool(self._rows) and not air_rules.beat_shows(self._rows[-1].n,
                                                             self._rows[-1].channels)

    @property
    def picture(self) -> List[str]:
        """The newest row first; "" is a second in which nobody listened."""
        return list(self._picture)


def _key(x: Label) -> _Key:
    return x.kind, x.wifi


def _apart(x: Label, y: Label) -> int:
    return max(abs(x.lo - y.lo), abs(x.hi - y.hi))


def _setting(row: Row) -> Tuple[Any, ...]:
    """What must be alike in all rows of a window: how many channels, and which."""
    return (row.n, row.channels, *(a is None and b is None for a, b in zip(row.a, row.b)))
