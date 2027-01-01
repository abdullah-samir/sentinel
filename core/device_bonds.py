# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Entries that are one device: a router stands there once with its address on the cable and once more with
the address of each of its radios. ``data/state/device_bonds.json``, beside the names of the devices.

    {"v": 1,
     "one": [{"of": ["00:00:5e:00:53:01", "02:00:00:77:10:20", "02:00:00:77:10:21"], "by": "you", "at": 1767186000.0}],
     "not": [["02:00:00:77:10:20", "02:00:00:9a:44:08"]]}

``"sure": true`` stands in a bond of somebody who was told that these look like two boxes, and wants it all the same.

The entries are meant by the key that their name and their place have, too (``device_names.key_of``): the hardware
address, or the network address of a device that has none. An access point's radio goes by its own address.

**Nothing is copied and nothing is thrown away.** The first of a bond is its lead: what somebody writes about the
device is written there, and what is read is what the first one of them has (:meth:`Bonds.first`). So the others keep
the name and the place that they had, and get them back when the bond is taken apart.

``not``: two that somebody has taken apart, or did not want together. The box never puts them together again and never
asks; only the owner can. Reading never raises; writing is atomic. No network, no clock, nothing of the radar.
"""
from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field, replace
from itertools import combinations
from pathlib import Path
from typing import (Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple,
                    TypeVar)

from core.device_match import SELF
from core.radio import files

log = logging.getLogger("sentinel.names")

VERSION = 1
YOU, BOX = "you", "box"                    # who has put them together
MOST, EACH_MOST, NOT_MOST, KEY_MAX = 200, 40, 2000, 200
TWO = "Choose at least two."
ITSELF = "That is the box itself. It stays by itself."
FULL = f"{MOST} devices of several entries are the most."
MANY = f"One device can have {EACH_MOST} entries at most."
CHANGED = "It was changed somewhere else meanwhile."
T = TypeVar("T")
Pair = FrozenSet[str]
_lock = threading.RLock()


@dataclass(frozen=True)
class Bond:
    of: Tuple[str, ...]                    # keys, the lead first
    by: str = YOU
    at: float = 0.0
    sure: bool = False                     # he knows that they look like two boxes: never ask him again


@dataclass(frozen=True)
class Bonds:
    """What is one device, at one moment."""
    one: Tuple[Bond, ...] = ()
    apart: FrozenSet[Pair] = frozenset()   # never one device
    _of: Mapping[str, Bond] = field(default_factory=dict, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_of", {k: b for b in self.one for k in b.of})

    # --- reading -------------------------------------------------------------------------------------
    def bond(self, key: str) -> Optional[Bond]:
        return self._of.get(key.lower())

    def of(self, key: str) -> Tuple[str, ...]:
        """All entries of this device, the lead first; only itself when it is not bound."""
        bond = self._of.get(key.lower())
        return bond.of if bond else (key.lower(),)

    def lead(self, key: str) -> str:
        """Under this key everything is written that somebody says of the device."""
        return self.of(key)[0]

    def first(self, table: Mapping[str, T], key: str) -> Optional[T]:
        """What the table (names, places, spots on the plan ...) has of this device: of its lead, else of the
        first entry that is in it."""
        return next((table[k] for k in self.of(key) if table.get(k)), None)

    def differ(self, table: Mapping[str, T], keys: Iterable[str]) -> List[T]:
        """The different things that the table says of these entries. More than one: ask which."""
        return list(dict.fromkeys(table[k] for key in keys if table.get(k := key.lower())))

    def may(self, keys: Iterable[str]) -> bool:
        """May the box put these together by itself, or ask? Not when somebody has said no."""
        return not any(frozenset(p) in self.apart for p in combinations({k.lower() for k in keys}, 2))

    # --- changing: each gives the new state ---------------------------------------------------------------
    def bind(self, keys: Sequence[str], by: str = YOU, at: float = 0.0,
             scanned: Iterable[str] = (), sure: bool = False) -> "Bonds":
        """These are one device, with all that they are bound to already. The one that the scans know leads
        (``scanned``: under that key it stands on Assets), and of several the one that did so before; else the lead of
        before, else the first. ValueError with a sentence when that cannot be."""
        wanted = list(dict.fromkeys(k.strip().lower() for k in keys if isinstance(k, str) and k.strip()))
        if len(wanted) < 2:
            raise ValueError(TWO)
        if SELF in wanted:
            raise ValueError(ITSELF)
        known, had = set(scanned), [b for b in self.one if set(b.of) & set(wanted)]
        leads = [b.of[0] for b in had]
        all_ = list(dict.fromkeys(m for k in wanted for m in self.of(k)))
        lead = next((k for k in (*leads, *all_) if k in known), leads[0] if leads else all_[0])
        all_ = [lead, *(k for k in all_ if k != lead)]
        if len(all_) > EACH_MOST:
            raise ValueError(MANY)
        rest = tuple(b for b in self.one if not set(b.of) & set(all_))
        if len(rest) >= MOST:
            raise ValueError(FULL)
        pairs = {frozenset(p) for p in combinations(all_, 2)}
        # The time as the file will say it: what is read again must be the same.
        return Bonds((*rest, Bond(tuple(all_), by, round(at, 1), sure or any(b.sure for b in had))),
                     self.apart - pairs if by == YOU else self.apart)

    def take_apart(self, keys: Sequence[str]) -> "Bonds":
        """These leave their bond. What is left goes on when it is still two; one key alone: when that was the lead,
        the next one leads. Nobody puts them together again but the owner."""
        out, one, apart = {k.lower() for k in keys}, [], set(self.apart)
        for b in self.one:
            left = tuple(k for k in b.of if k not in out)
            apart |= {frozenset((a, c)) for a in b.of if a in out for c in b.of if c != a}
            if len(left) > 1:
                one.append(replace(b, of=left))
        return Bonds(tuple(one), _newest(apart, self.apart))

    def loosen(self, bond: Bond) -> "Bonds":
        """The box takes back what it has put together itself: nobody has said that they are two, so it may ask."""
        return Bonds(tuple(b for b in self.one if b != bond), self.apart)

    def known_as_two(self, bond: Bond) -> "Bonds":
        """He was told that they look like two boxes, and leaves them together."""
        return Bonds(tuple(replace(b, sure=True) if b == bond else b for b in self.one), self.apart)

    def never(self, keys: Sequence[str]) -> "Bonds":
        """"No, these are not one device": never ask again. A bond that is there stays."""
        new = {frozenset(p) for p in combinations({k.lower() for k in keys}, 2)}
        new = {p for p in new if self.lead(min(p)) != self.lead(max(p))}
        return Bonds(self.one, _newest(self.apart | new, self.apart))

    def follow(self, moves: Mapping[str, str]) -> "Bonds":
        """A device whose key has changed keeps its bond: ``moves`` as in ``device_names.follow``."""
        new = {k.lower(): str(v).lower() for k, v in moves.items()}
        if not any(k in new for k in (*self._of, *(k for p in self.apart for k in p))):
            return self
        one: List[Bond] = []
        for b in self.one:
            b = replace(b, of=tuple(dict.fromkeys(new.get(k, k) for k in b.of)))
            for x in [x for x in one if set(x.of) & set(b.of)]:        # it was in two bonds, under two keys
                one.remove(x)
                b = Bond(tuple(dict.fromkeys((*x.of, *b.of))), YOU if YOU in (x.by, b.by) else BOX, max(x.at, b.at),
                         x.sure or b.sure)
            one.append(b)
        apart = {frozenset(new.get(k, k) for k in p) for p in self.apart}
        return Bonds(tuple(b for b in one if len(b.of) > 1), frozenset(p for p in apart if len(p) == 2))

    def undone(self, before: "Bonds", after: "Bonds") -> "Bonds":
        """What led from ``before`` to ``after`` is taken back, and nothing else. ValueError with a sentence when one
        of these entries has been bound or taken apart once more since then."""
        old, new = set(before.one) - set(after.one), set(after.one) - set(before.one)
        mine = {k for b in (*old, *new) for k in b.of}
        if {b for b in self.one if mine & set(b.of)} != new:
            raise ValueError(CHANGED)
        return Bonds((*(b for b in self.one if b not in new), *(b for b in before.one if b in old)),
                     (self.apart - (after.apart - before.apart)) | (before.apart - after.apart))

    def written(self) -> Dict[str, Any]:
        return {"v": VERSION, "one": [{"of": list(b.of), "by": b.by, "at": b.at,
                                       **({"sure": True} if b.sure else {})} for b in self.one],
                "not": sorted(sorted(p) for p in self.apart)}


def _newest(all_: Iterable[Pair], old: FrozenSet[Pair]) -> FrozenSet[Pair]:
    """Never more than ``NOT_MOST``; what was said just now counts more than what is old."""
    pairs = sorted(all_, key=lambda p: (p in old, sorted(p)))
    return frozenset(pairs[:NOT_MOST])


def read(said: Any) -> Bonds:
    """Whatever the file held; what makes no sense is left out."""
    said = said if isinstance(said, dict) and said.get("v") == VERSION else {}
    one: List[Bond] = []
    taken: set = set()
    for x in said.get("one") if isinstance(said.get("one"), list) else ():
        of = x.get("of") if isinstance(x, dict) else None
        keys = tuple(k for k in _keys(of) if k not in taken)[:EACH_MOST]
        if len(keys) > 1 and len(one) < MOST:
            taken |= set(keys)
            at = x.get("at")
            one.append(Bond(keys, BOX if x.get("by") == BOX else YOU,
                            float(at) if type(at) in (int, float) else 0.0, x.get("sure") is True))
    pairs = (_keys(p) for p in said.get("not") if isinstance(said.get("not"), list)) \
        if isinstance(said.get("not"), list) else ()
    return Bonds(tuple(one), frozenset([frozenset(p) for p in pairs if len(p) == 2][:NOT_MOST]))


def _keys(value: Any) -> List[str]:
    return list(dict.fromkeys(k.lower() for k in value if isinstance(k, str) and 0 < len(k) <= KEY_MAX
                              and k != SELF)) if isinstance(value, list) else []


# --- the file ----------------------------------------------------------------------------------------
def path(config) -> Path:
    return Path(config.root) / "data" / "state" / "device_bonds.json"


def stamp(config) -> tuple:
    """Changes when the file does: whoever remembers something made with it looks at this, too."""
    try:
        st = path(config).stat()
        return st.st_mtime_ns, st.st_size, st.st_ino
    except OSError:
        return ()


def load(config) -> Bonds:
    return read(files.read_json(path(config)))


def readable(config) -> bool:
    """False: there is a file, but nobody can read what stands in it. Then nothing may be bound that a person
    has not asked for: he may have said no."""
    return files.readable(path(config), {"v": VERSION})


def put_aside(config) -> bool:
    """Was there one that nobody could read, on whichever day (``files.spare``)? What stands in it still counts for
    him who wrote it."""
    there = path(config)
    return any(there.parent.glob(f"{there.stem}.damaged*"))


def step(config, how, *args: Any, **more: Any) -> Tuple[Bonds, Bonds]:
    """``step(config, Bonds.bind, keys)``: read, change, write. What was before and what is now, for whoever may want
    to take it back (:meth:`Bonds.undone`). OSError when it could not be written and ValueError with a sentence when it
    makes no sense; then nothing has changed."""
    with _lock:
        now = load(config)
        new = how(now, *args, **more)
        if new != now:
            files.keep(path(config), new.written())            # one that cannot be read is put aside
        return now, new


def change(config, how, *args: Any, **more: Any) -> Bonds:
    """The same, and only what is now."""
    return step(config, how, *args, **more)[1]


def move(config, moves: Mapping[str, str]) -> Bonds:
    """As ``device_names.move`` and ``places.move``, and called beside them. Never raises."""
    try:
        return change(config, Bonds.follow, moves)
    except OSError as e:
        log.warning("which entries are one device could not be moved: %s", e)
        return load(config).follow(moves)


__all__ = ["BOX", "Bond", "Bonds", "CHANGED", "ITSELF", "YOU", "change", "load", "move", "path", "put_aside", "read",
           "readable", "stamp", "step"]
