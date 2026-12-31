# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what a person has chosen, and what an older program does not know.
``data/state/radio/motion-more.json``.

    {"v": 1, "nets": {"02:00:00:00:00:01": {"more": ["02:00:00:00:00:0a"]}},
     "homes": {"h1a2b3c": {"rooms": ["r0c4d1e"], "likely": false}},
     "later": {"walk": 1767186000.0}}

Three things, each kept by what it belongs to: whom the radar asks more often (``motion_more.py``), by network
and by the entry of the device; which rooms are watched (``motion_told.py``), by home; and the questions of
the box that somebody has put away (``motion_run.Question``), for thirty days.

They have a file of their own because an older program may run again one day, and it throws away whatever it
does not know as soon as it writes one of its files. The choice of lines, which it does know, is in
``motion_watch.py``.

Nothing counts before it is on the card: every change says whether it could be written, and when it could
not, all is as it was."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any, Dict, FrozenSet, Iterable, List, Mapping, NamedTuple, Tuple

from core.radio import files
from core.radio.room_book import is_home_id, is_id

if TYPE_CHECKING:
    from core.radio.engine import Box

FILE, VERSION = "motion-more", 1           # for box.load and box.store
LATER_S = 30 * 86400.0                     # a question that was put away comes again after so long
NETS_MAX, HOMES_MAX, LATER_MAX = 24, 24, 50
EACH_MAX, KEY_MAX = 200, 64                # entries of one network, letters of one


class Watched(NamedTuple):
    """The rooms of one home that somebody watches."""
    rooms: Tuple[str, ...] = ()            # ids, as they were chosen; (): the whole home
    likely: bool = False                   # tell also what is only likely there


class Said(NamedTuple):
    """The whole file. The newest of each table is the last one."""
    more: Mapping[str, FrozenSet[str]]     # network -> entries
    homes: Mapping[str, Watched]
    later: Mapping[str, float]             # id of a question -> when it was put away, epoch


class Kept:
    def __init__(self, box: "Box") -> None:
        self._box, self._said = box, read(box.load(FILE))

    def _change(self, **what: Any) -> bool:
        new = self._said._replace(**what)
        if new != self._said:
            if not self._box.store(FILE, written(new)):
                return False
            self._said = new
        return True

    # --- who is asked more often ------------------------------------------------------------------
    def more(self, net: str) -> FrozenSet[str]:
        return self._said.more.get(net, frozenset())

    def ask_more(self, net: str, entries: Iterable[str], on: bool) -> bool:
        """These devices, or not any longer. Is it on the card?"""
        had, these = self.more(net), {e.lower() for e in entries}
        return self._change(more=_last(self._said.more, net, frozenset(had | these if on else had - these),
                                       NETS_MAX))

    def moved(self, moves: Mapping[str, str]) -> bool:
        """Devices that were known by their network address have a hardware address now: the wish goes along, in
        every network. Is it on the card?"""
        return self._change(more={net: frozenset(moves.get(k, k) for k in who) for net, who in self._said.more.items()})

    def copy(self, old: str, new: str) -> bool:
        """The network behind the router ``new`` is one of the same home: it begins with the choice that was made
        behind ``old``. Who has chosen something there already keeps that."""
        return bool(self.more(new)) or self.ask_more(new, self.more(old), True)

    # --- which rooms are watched --------------------------------------------------------------------
    def watched(self, home: str) -> Watched:
        return self._said.homes.get(home, Watched())

    def watch(self, home: str, rooms: Iterable[str], likely: bool) -> bool:
        """Only these rooms, () for the whole home. Is it on the card?"""
        return self._change(homes=_last(self._said.homes, home, Watched(tuple(dict.fromkeys(rooms)), likely),
                                        HOMES_MAX))

    # --- questions that somebody has put away ---------------------------------------------------------
    def put_away(self, question: str) -> bool:
        now = self._box.now()
        still = {k: at for k, at in self._said.later.items() if 0 <= now - at < LATER_S}
        return self._change(later=_last(still, question, now, LATER_MAX))

    def rests(self, question: str) -> bool:
        """Was it put away less than thirty days ago? As long as nobody knows the time of day it rests: a Pi
        begins in the past, and what is of tomorrow would seem to be over."""
        at = self._said.later.get(question)
        return at is not None and (not self._box.clock_ok() or 0 <= self._box.now() - at < LATER_S)


def _last(table: Mapping[str, Any], key: str, value: Any, most: int) -> Dict[str, Any]:
    """The table with this at its end; what says nothing is not kept."""
    out = {k: v for k, v in table.items() if k != key}
    if value not in (frozenset(), Watched()):
        out[key] = value
    return dict(list(out.items())[-most:])


def written(said: Said) -> Dict[str, Any]:
    return {"v": VERSION, "nets": {net: {"more": sorted(who)[:EACH_MAX]} for net, who in said.more.items()},
            "homes": {home: {"rooms": list(w.rooms), "likely": w.likely} for home, w in said.homes.items()},
            "later": {k: round(at, 1) for k, at in said.later.items()}}


def read(said: Any) -> Said:
    """Whatever the file held; what makes no sense is left out."""
    said = said if isinstance(said, dict) and files.number(said.get("v"), 0) <= VERSION else {}
    more = {net: frozenset(who) for net, x in _table(said, "nets") if (who := _texts(x, "more"))}
    homes = {home: Watched(tuple(rooms), x.get("likely") is True) for home, x in _table(said, "homes")
             if is_home_id(home) and (rooms := [r for r in _texts(x, "rooms") if is_id(r)])}
    later = said.get("later") if isinstance(said.get("later"), dict) else {}
    return Said(dict(list(more.items())[-NETS_MAX:]), dict(list(homes.items())[-HOMES_MAX:]),
                {k: at for k, at in list(later.items())[-LATER_MAX:] if k and files.number(at) is not None})


def _table(said: Mapping[str, Any], name: str) -> List[Tuple[str, Dict[str, Any]]]:
    table = said.get(name)
    return [(k, v) for k, v in table.items() if 0 < len(k) <= KEY_MAX and isinstance(v, dict)] \
        if isinstance(table, dict) else []


def _texts(said: Mapping[str, Any], name: str) -> List[str]:
    value = said.get(name)
    return [x for x in value[:EACH_MAX] if isinstance(x, str) and 0 < len(x) <= KEY_MAX] \
        if isinstance(value, list) else []


__all__ = ["FILE", "Kept", "LATER_S", "Said", "Watched", "read", "written"]
