# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: which lines are watched. A person chooses them, by the rings or one by one.

Whoever does not count is not asked and is not in any answer, but everybody goes on being known: his
waves must not be taken for somebody else's, and when he is taken back nothing begins anew.

When the wishes meet: who was left out by hand stays out. Else, if single lines were chosen, only
they count. Else the rings decide; a device whose strength is not known yet waits.

``data/state/radio/motion-watch.json`` keeps it for each network, because the box is portable: named
by the router's hardware address, and in it the devices as in the address book. Lights of other
networks have a number that ends with the run, so they are not kept."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Set, Tuple

from core.radio.motion_lines import Line
from core.radio.motion_map import is_stranger

FILE = "motion-watch"                      # for box.load and box.store
EVERY = frozenset((1, 2, 3))               # the rings: near, middle, far
NONE: FrozenSet[int] = frozenset()
NETS_MAX, LINES_MAX, IDENT_MAX = 12, 200, 64
# What the panel's one row goes through, before the lines that were chosen one by one.
STEPS = (EVERY, frozenset((1,)), frozenset((1, 2)))


@dataclass
class Choice:
    """In one network. Lines are meant by ``Line.ident``."""
    rings: FrozenSet[int] = EVERY
    only: bool = False                     # do only the chosen ones count?
    chosen: Tuple[str, ...] = ()           # one by one; kept while the rings decide
    off: Set[str] = field(default_factory=set)             # left out by hand

    def takes(self, x: Line) -> Optional[bool]:
        """Does it count? None: that cannot be said before its strength is known. Leaving out by
        hand is not asked here: that is ``Line.on``."""
        if self.only:
            return x.ident in self.chosen
        if self.rings in (EVERY, NONE):
            return self.rings == EVERY
        ring = x.lies or x.ring
        return None if ring is None else ring in self.rings

    @property
    def every(self) -> bool:
        return not self.only and self.rings == EVERY

    def ask(self, args: Mapping[str, Any], lines: Mapping[str, Line]) -> bool:
        """What a page or the panel wants. False when that makes no sense; then nothing changes."""
        rings, only, hand = (args.get(k) for k in ("rings", "only", "hand"))
        if args.get("next") is True:
            self._next(lines)
            return True
        if rings is None and only is None and hand is None or hand not in (None, []):
            return False
        if rings is not None and not (isinstance(rings, list) and len(rings) <= len(EVERY) and all(
                type(r) is int and r in EVERY for r in rings)):
            return False
        there: List[str] = []
        if only is not None:
            if not isinstance(only, list) or len(only) > LINES_MAX:
                return False
            there = [lines[k].ident for k in only if isinstance(k, str) and k in lines]
            if only and not there:
                return False
        if rings is not None:
            self.rings = frozenset(rings)
        if only is not None:
            self.only = bool(there)
            self.chosen = tuple(dict.fromkeys(there)) or self.chosen
        if hand is not None:
            self.off.clear()
        return True

    def _next(self, lines: Mapping[str, Line]) -> None:
        at = STEPS.index(self.rings) if not self.only and self.rings in STEPS else len(STEPS)
        if at + 1 < len(STEPS):
            self.rings = STEPS[at + 1]
        elif at + 1 == len(STEPS) and any(x.ident in self.chosen for x in lines.values()):
            self.only = True
        else:
            self.rings, self.only = EVERY, False

    def without_strangers(self) -> None:
        """For the next run: another light has the same number then."""
        self.chosen = tuple(k for k in self.chosen if not is_stranger(k))
        self.only = self.only and bool(self.chosen)


class Watch:
    """The choice of every network that the box has been in."""

    def __init__(self, stored: Any = None) -> None:
        nets = stored.get("nets") if isinstance(stored, dict) else None
        self._nets: Dict[str, Choice] = {}
        for net, said in list(nets.items())[-NETS_MAX:] if isinstance(nets, dict) else ():
            if isinstance(said, dict) and len(net) <= IDENT_MAX:
                self._nets[net] = _read(said)
        self.net: Optional[str] = None     # the one that the box is in
        self.now = Choice()

    def enter(self, net: str) -> None:
        self.net, self.now = net, self._nets.get(net) or Choice()

    def copy(self, old: str, new: str) -> None:
        """The network behind the router ``new`` is one of the same home: it begins with the choice that was made
        behind ``old``. Where somebody has chosen already, that stays."""
        if new in self._nets or old not in self._nets:
            return
        c = self._nets[old]
        self._nets[new] = replace(c, off=set(c.off))
        if self.net == new:
            self.now = self._nets[new]

    def written(self) -> Dict[str, Any]:
        """After a change: the network where it was made is the newest."""
        now = self.now
        self._nets.pop(self.net or "", None)
        if not now.every or now.chosen or now.off:
            self._nets[self.net or ""] = now
        while len(self._nets) > NETS_MAX:
            del self._nets[next(iter(self._nets))]
        return {"nets": {net: _written(c) for net, c in self._nets.items()}}


def _written(c: Choice) -> Dict[str, Any]:
    kept = [k for k in c.chosen if not is_stranger(k)]
    return {"rings": sorted(c.rings), "only": c.only and bool(kept), "chosen": kept,
            "off": sorted(c.off)[:LINES_MAX]}


def _read(said: Mapping[str, Any]) -> Choice:
    """Whatever the file held. What makes no sense is as if nobody had chosen."""
    rings, chosen = said.get("rings"), tuple(_idents(said.get("chosen")))
    good = isinstance(rings, list) and all(type(r) is int and r in EVERY for r in rings)
    return Choice(frozenset(rings) if good else EVERY, said.get("only") is True and bool(chosen),
                  chosen, set(_idents(said.get("off"))))


def _idents(value: Any) -> List[str]:
    return [k for k in value[:LINES_MAX] if isinstance(k, str) and 0 < len(k) <= IDENT_MAX
            and not is_stranger(k)] if isinstance(value, list) else []


__all__ = ["Choice", "EVERY", "FILE", "Watch"]
