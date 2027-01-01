# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: many lines, one device. The step after ``motion_many.py`` (many ears, one line).

A router with two radios is heard twice, and a second name for guests is a third line. Each of them is measured,
learned and written down by itself, always. But a device is one row on the page and one point on the picture, and
wherever something counts devices, all lines of one device are one witness. Which lines belong together is what
``core/device_bonds.py`` says.

:class:`Rows` knows which lines are one device now, under which key the page has it, and which of its lines speaks
for it: the surest while something moves, else its own. Never a mixture of two, or the page would show a number that
nobody has measured. It is asked many times a second, so all of it is remembered until a line has come or gone, or
somebody has put something together.

A line is meant by its key, a device by its lead: the entry under which its name, its place and its switches are kept.
Nothing here knows the clock, a file or the page.
"""
from __future__ import annotations

import operator
from itertools import zip_longest
from typing import (Any, Callable, Dict, Iterable, List, Mapping, MutableMapping, NamedTuple, Optional, Sequence,
                    Tuple)

from core.device_bonds import Bonds
from core.radio import motion_many as many
from core.radio.motion_lines import EDGE, ROUTER, SHOWN_S, Line, Lines


class Row(NamedTuple):
    key: str                               # under which the page knows the device: that of one of its lines
    lines: Tuple[str, ...]                 # the keys of all of them, that one first
    lead: str                              # under this entry its name, its place and its switches are kept
    stands: str                            # the key of the line that speaks for it now


class Whole(NamedTuple):
    """A device of several entries, for the picture and the words: what a ``Line`` is for one that has only one."""
    key: str
    idents: Tuple[str, ...]                # something may stand about it under each of them, the lead first
    name: str
    kind: str
    ring: Optional[int]                    # the nearest of its lines
    room: str                              # where its owner says it stands
    share: Optional[float]                 # of the line that speaks for it


class Rows:
    """``bonds``: gives what is bound now. ``kept``: gives the table lead -> key, under which the page has known each
    bound device last; it outlasts a restart (``motion_place.Place.rows``). ``gone``: gives the key of the device
    of a line that is not there now."""

    def __init__(self, bonds: Callable[[], Bonds] = Bonds, kept: Optional[Callable[[], MutableMapping[str, str]]] = None,
                 gone: Callable[[str], str] = str) -> None:
        own: Dict[str, str] = {}
        self._bonds, self._kept, self._gone = bonds, kept or (lambda: own), gone
        self._run: Optional[Lines] = None              # those of the run that is on
        self._who: Tuple[Line, ...] = ()               # the lines for which this was worked out
        self._with: Optional[Bonds] = None
        self._rows: Tuple[Row, ...] = ()
        self._of: Dict[str, Row] = {}                  # key of a line -> its row
        self._leads: Dict[str, Row] = {}               # the rows of all bound devices, by their lead
        self._past: Dict[str, str] = {}                # what was asked about lines that are not there

    def rows(self, lines: Lines) -> Tuple[Row, ...]:
        """One for each device, in the order of its first line: that of the picture and of the list."""
        if lines is not self._run:
            self.forget()                              # another run: they come one after the other again
            self._run = lines
        who, bonds = tuple(lines.all.values()), self._bonds()
        if bonds is not self._with or len(who) != len(self._who) or any(map(operator.is_not, who, self._who)):
            self._make(lines, bonds)
            self._who, self._with = who, bonds
        return self._rows

    def _make(self, lines: Lines, bonds: Bonds) -> None:
        of: Dict[str, List[str]] = {}
        for key in lines.order():                      # a light has no address: it is always alone
            of.setdefault(bonds.lead(lines.all[key].ident), []).append(key)
        was, there, out = self._leads, self._of, []
        self._leads, self._of, self._past = {}, {}, {}
        for lead, keys in of.items():
            bond, row = bonds.bond(lead), Row(keys[0], tuple(keys), lead, keys[0])
            if bond is not None:
                old = next((r for k in keys if (r := there.get(k)) is not None and r.lead in was), None)
                key = self._key(bond.of, keys, old, there)
                row = self._leads[lead] = Row(key, (key, *(k for k in keys if k != key)), lead,
                                              old.stands if old is not None and old.stands in keys else key)
            out.append(row)
            self._of.update(dict.fromkeys(keys, row))
        self._rows = tuple(out)
        kept = self._kept()
        for lead in [k for k in kept if bonds.lead(k) != k or bonds.bond(k) is None]:
            del kept[lead]                             # it was taken apart, or another entry leads

    def _key(self, entries: Sequence[str], keys: Sequence[str], before: Optional[Row], there: Mapping[str, Row]) -> str:
        """A row keeps its key as long as that line is there, or everything that somebody has chosen on the page would
        jump. After a restart its lines come one after the other: until that one is there again another one lends its
        key, and that is not written down."""
        kept, lead = self._kept(), entries[0]
        known = next((kept[k] for k in entries if k in kept), "")
        key = known if known in keys else before.key if before is not None and before.key in keys else \
            ROUTER if ROUTER in keys else min(keys, key=age)
        if known in keys or not known or known in there:       # else it was never there since the start
            kept[lead] = key
        return key

    def row_of(self, key: str) -> str:
        """The key of the row under which the page shows this line, also of one that is not there now."""
        row = self._of.get(key)
        if row is not None:
            return row.key
        if key not in self._past:
            self._past[key] = self._gone(key)
        return self._past[key]

    def of(self, key: str) -> Optional[Row]:
        """The row of this line, None when it is not there now."""
        return self._of.get(key)

    def of_lead(self, lead: str) -> Optional[Row]:
        """The row of this bound device, None when none of its lines is there now."""
        return self._leads.get(lead)

    @property
    def bound(self) -> Iterable[Row]:
        """The rows of devices with several entries: mostly none, seldom more than some."""
        return self._leads.values()

    def speak(self, lines: Mapping[str, Line], said: Mapping[str, Mapping[str, Any]]) -> Tuple[Row, ...]:
        """Once a turn: who speaks for each device now? ``said``: what the signal chain says of each line. Gives the
        rows as they are then."""
        new = {lead: now for lead, row in self._leads.items() if len(row.lines) > 1
               and (now := stands(row, said, lines)) != row.stands}
        for lead, now in new.items():
            row = self._leads[lead] = self._leads[lead]._replace(stands=now)
            self._of.update(dict.fromkeys(row.lines, row))
        if new:
            self._rows = tuple(self._leads[r.lead] if r.lead in new else r for r in self._rows)
        return self._rows

    def forget(self) -> None:
        """The run is over."""
        self._run, self._who, self._with, self._rows = None, (), None, ()
        self._of, self._leads, self._past = {}, {}, {}


def age(key: str) -> Tuple[int, str]:
    """"d2" is older than "d10"."""
    return int(key[1:]) if key[1:].isdigit() else 0, key


def stands(row: Row, said: Mapping[str, Mapping[str, Any]], lines: Mapping[str, Line]) -> str:
    """Which of its lines speaks for the device now? By the answer of the signal chain the surest while something
    moves, else its own as long as it is heard well; as of several ears (``many.stands``), and who has done it goes
    on while it is as good. Where the chain says nothing of any of them the loudest, else its own, else the one that
    was heard last."""
    heard = {"" if k == row.key else k: said[k] for k in row.lines if k in said}
    if heard:
        return many.stands(heard, "" if row.stands == row.key else row.stands) or row.key
    there = [k for k in row.lines if k in lines]
    here = [k for k in there if lines[k].share is not None] or there
    loud = [k for k in here if (lines[k].share or 0) > EDGE]
    if loud:
        return row.stands if row.stands in loud else max(loud, key=lambda k: lines[k].share or 0)
    last = max(here, key=lambda k: lines[k].heard, default=row.key)
    return row.key if row.key in here and lines[last].heard - lines[row.key].heard < SHOWN_S else last


def as_one(series: Sequence[Sequence[Optional[float]]]) -> List[Optional[float]]:
    """The last seconds of all lines of one device as those of one, the newest at the end: the larger value counts.
    Three lines of a restless router are one witness, not three."""
    out = [max((v for v in second if v is not None), default=None) for second in zip_longest(*map(reversed, series))]
    return out[::-1]


__all__ = ["Row", "Rows", "Whole", "age", "as_one", "stands"]
