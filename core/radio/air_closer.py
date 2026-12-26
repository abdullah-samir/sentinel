# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A closer look: has a patch the beat of the mains, as a microwave oven has?

The beat shows only in whole sweeps of ten passes. While the picture is fast its rows are added
up from single sweeps, which meet the beat at moments that nobody planned. So when a patch would
be called an oven if it had the beat, the picture asks for whole sweeps for some seconds, and
those are judged by the same rules as ever. What came of it is kept for this patch while it
stays, so that its name does not change when the picture is fast again.

No clock in here: ``at`` is the steady second of a row.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import List, Optional, Sequence

from core.radio import air_model, air_rules
from core.radio.air_rules import Block, Label, Row

EARLY, SHORT = 4, 6                        # split rows from which on a patch can be suspected, and
#                                            how many of the newest are looked at for it
MOST = 18                                  # whole rows for one answer
CLEAR = .45                                # an even beat needs one judgement, any other answer two
PAUSE = 5                                  # so many of them without the patch, and the look rests:
#                                            an oven at half power is off for seconds
KEPT = 60.0                                # seconds: so long an answer holds at least, and so long
#                                            after its patch was seen last
AGAIN = 300.0                              # ... and so long at most: something else may be there


@dataclass
class Answer:
    lo: int
    hi: int
    top: float
    at: float                              # when it was found
    seen: float                            # when the patch was there last
    beat: Optional[float] = None           # as in whole rows; None: it could not be judged
    oven: Optional[Label] = None


class Closer:
    def __init__(self) -> None:
        self._answers: List[Answer] = []
        self.looking = False
        self._patch: Optional[Block] = None    # what the look is about ...
        self._rows: List[Row] = []             # ... the whole rows in which it was there ...
        self._votes: List[Answer] = []
        self._idle = 0                         # ... and those in which it was not, on end
        self._at = self._seen = 0.0

    def end(self) -> None:
        """This look is over, or nobody listened for a while. The answers stay."""
        self.looking, self._patch, self._rows, self._votes = False, None, [], []

    def _begin(self, b: Block) -> None:
        """Also goes on with one that rests, when its patch has come back."""
        if self._patch is None or not _same_place(self._patch, b) or self._at - self._seen > KEPT:
            self._patch, self._rows, self._votes = b, [], []
        self.looking, self._idle, self._seen = True, 0, self._at

    # --- while the rows are split -----------------------------------------------
    def suspect(self, rows: Sequence[Row], known: Sequence[int], at: float) -> None:
        """Something new in the newest rows? Earlier than the names, because a look takes
        time."""
        self._at = at
        if len(rows) >= EARLY and rows[-1].split and not self.looking:
            for b in air_rules.patches(rows[-SHORT:]):
                self.beat(b, known, len(rows))

    def beat(self, b: Block, known: Sequence[int], rows: int) -> Optional[float]:
        """The beat of this patch as far as it is known from whole rows. Begins a look when that
        would matter."""
        a = self._answer(b)
        if a is not None:
            a.seen = self._at
        if not self.looking and _matters(b, known, rows) and self._ask_again(a, b):
            self._begin(b)
        return a.beat if a else None

    def open(self, x: Label) -> bool:
        """Is this a name for the patch that is being looked at, of which nothing is known?"""
        return self.looking and _same_place(self._patch, x) and self._answer(self._patch) is None

    def settle(self, labels: Sequence[Label]) -> List[Label]:
        """What the owner's model has said about whole rows holds as well."""
        out = []
        for x in labels:
            a = self._answer(x)
            if a and a.oven and x.kind in ("oven", "unknown"):
                x = replace(a.oven, lo=x.lo, hi=x.hi)
            out.append(x)
        return out

    def _answer(self, b) -> Optional[Answer]:
        return next((a for a in self._answers if _same_place(a, b)), None)

    def _ask_again(self, a: Optional[Answer], b: Block) -> bool:
        if a is None or self._at - a.at >= AGAIN:
            return True
        other = a.beat is None or not .5 <= b.top / max(a.top, .01) <= 2
        return other and self._at - a.at >= KEPT

    # --- while the rows are whole -------------------------------------------------
    def add(self, row: Row, known: Sequence[int], model: Optional[air_model.Model],
            at: float) -> Optional[Label]:
        """One more row. The oven when this one has decided that it is one."""
        self._at = at
        self._answers = [a for a in self._answers if at - a.seen < KEPT]
        if row.split or not self.looking:
            return None
        if not self._there(row):
            self._idle += 1
            self.looking = self._idle < PAUSE
            return None
        self._idle, self._seen = 0, at
        self._rows.append(row)
        if len(self._rows) >= air_rules.MIN_ROWS and len(self._rows) % 2 == 0:
            self._vote(known, model)
        yes = sum(a.oven is not None for a in self._votes)
        clear = any(a.oven is not None and (a.beat or 1.0) <= CLEAR for a in self._votes)
        if not clear and max(yes, len(self._votes) - yes) < 2 and len(self._rows) < MOST:
            return None
        oven = clear or yes >= 2
        b = self._patch
        answer = next((a for a in reversed(self._votes) if (a.oven is not None) == oven),
                      Answer(b.lo, b.hi, b.top, at, at))
        self._answers = [a for a in self._answers if not _same_place(a, answer)] + [answer]
        self.end()
        return answer.oven

    def _there(self, row: Row) -> bool:
        b = self._patch
        hits = [v for side in (row.a, row.b) for v in side[b.lo:b.hi + 1] if v is not None]
        return sum(hits) >= .3 * b.top * row.n * len(hits) > 0

    def _vote(self, known: Sequence[int], model: Optional[air_model.Model]) -> None:
        rows = self._rows[-air_rules.MAX_ROWS:]
        j = air_rules.judge(rows, known)
        there = [b for b in j.blocks if _same_place(b, self._patch)] if j else []
        if not there:
            return
        b = there[0]
        ovens = [x for x in air_model.settle(j.labels, rows, model)
                 if x.kind == "oven" and _same_place(x, b)]
        self._votes.append(Answer(b.lo, b.hi, b.top, self._at, self._at, b.beat,
                                  ovens[0] if ovens else None))


def _matters(b: Block, known: Sequence[int], rows: int) -> bool:
    """Would it be called an oven if it had the beat, and is it not without?"""
    kinds = [air_rules.name_block(replace(b, beat=beat), known, rows).kind
             for beat in (.2, None)]
    return kinds[0] == "oven" != kinds[1]


def _same_place(a, b) -> bool:
    """Do the two cover half of each other? Patches, names and answers all have ``lo``, ``hi``."""
    both = min(a.hi, b.hi) - max(a.lo, b.lo) + 1
    return 2 * both >= max(a.hi - a.lo, b.hi - b.lo) + 1
