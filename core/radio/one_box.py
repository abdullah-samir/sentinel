# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which entries are radios of one router or access point? What their addresses and their calls say.

Three answers for a group of entries: **sure**, then the box puts them together by itself and says so; **perhaps**,
then it asks once; nothing. Never silently wrong matters more than finding all of them:

* Makers count the addresses of one box one after the other, or change one bit of the first number. But the boxes of
  a set stand beside each other in the maker's list, too. So it is only sure when no RIVAL is there: another radio with
  an address as near, that calls the same name on the same band and could be the partner just as well.
* One box calls a name once on a channel. The same name twice on one channel is two boxes, whatever else speaks for
  one: a repeater and its router look like that. That is never asked and never done, only the owner can do it. And one
  box has one radio on 2.4 GHz: two channels there are two boxes, or one of them has changed and nobody has heard the
  other name since. So that is not asked either.
* What access points say about themselves counts when it is there: the same WPS number on two bands, or a list of the
  radios in the same box. It is there seldom, because the box only listens.

Only for radios of the own network and the addresses that a scan has found for the router and the access points. Other
devices are never put together by their addresses: a pack of lamps has numbers one after the other. Pure functions.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from itertools import combinations
from typing import Callable, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple, Union

NEAR, AROUND = 8, 32                       # numbers apart: one box; so near a rival is looked for
BIT = "bit"                                # the other way of counting: one bit of the first number
STEPS: Tuple[Union[int, str], ...] = (*range(-NEAR, 0), *range(1, NEAR + 1), -16, 16, BIT)
CABLE = ""                                 # the band of an address that no radio has

SAYS_SO = "They say themselves that they are in one box."
NUMBERS = "Their addresses follow each other, and they are on different bands."
BESIDE = "Their addresses follow each other."
EXTRA_NAME = "Their addresses follow each other, and they are on one channel."
ONE_WAY = "Their addresses are counted in the same way in every box here."
ONLY_ONES = "There is one radio of yours on each band."
TWICE = "Both call the name {name} on channel {channel}. One box does that only once."


@dataclass(frozen=True)
class Entry:
    key: str                               # its address, lower case
    band: str = CABLE                      # "2.4", "5", "6"
    channel: Optional[int] = None
    name: str = ""                         # the network that it calls
    wps: str = ""                          # the number of the box in what it calls, "" not heard
    beside: FrozenSet[str] = frozenset()   # radios that it says are in the same box


@dataclass(frozen=True)
class Finding:
    keys: Tuple[str, ...]
    sure: bool
    why: str


@lru_cache(4096)
def _number(key: str) -> Optional[int]:
    parts = key.split(":")
    try:
        return int("".join(parts), 16) if len(parts) == 6 and all(len(p) == 2 for p in parts) else None
    except ValueError:
        return None


def _step(a: str, b: str) -> Optional[int]:
    """How far b's address is from a's, None when more than the last of the six numbers differs."""
    x, y = _number(a), _number(b)
    return y - x if x is not None and y is not None and x >> 8 == y >> 8 else None


def _bit(a: str, b: str) -> bool:
    """The same address but for the first number. Its last bit means "to several" and never differs."""
    x, y = _number(a), _number(b)
    return x is not None and y is not None and x != y and not (x ^ y) & ((1 << 40) - 1) \
        and not (x ^ y) >> 40 & 1


def near(a: Entry, b: Entry, far: int = NEAR) -> bool:
    """Could one maker have given these two numbers to one box?"""
    step = _step(a.key, b.key)
    return step is not None and abs(step) <= far or _bit(a.key, b.key)


def twice(a: Entry, b: Entry) -> bool:
    """The same name on the same channel: two boxes."""
    return bool(a.name) and a.name == b.name and a.band == b.band and a.channel == b.channel is not None


def _two(a: Entry, b: Entry) -> bool:
    """Can these not be one box?"""
    return twice(a, b) or a.band == b.band == "2.4" and None not in (a.channel, b.channel) and a.channel != b.channel


def _say_so(a: Entry, b: Entry) -> bool:
    return bool(a.wps) and a.wps == b.wps and a.band != b.band or b.key in a.beside or a.key in b.beside


def _rival(a: Entry, b: Entry, all_: Sequence[Entry]) -> bool:
    return any(c.band == x.band and c.name == x.name and (near(c, a, AROUND) or near(c, b, AROUND))
               for c in all_ if c not in (a, b) for x in (a, b))


def _way(all_: Sequence[Entry]) -> Optional[Union[int, str]]:
    """The one way of counting that gives every radio on 2.4 GHz a partner on 5 GHz and leaves none over. None: there
    is none, or two of them."""
    low, high = [x for x in all_ if x.band == "2.4"], [x for x in all_ if x.band == "5"]
    many = {s: sum(any(_by(s, x, y) for y in high) for x in low) for s in STEPS}
    best = [s for s, n in many.items() if n == len(low) == len(high) and n]
    return best[0] if len(best) == 1 else None


def _by(step: Union[int, str], low: Entry, high: Entry) -> bool:
    return _bit(low.key, high.key) if step == BIT else _step(low.key, high.key) == step


def _pair(a: Entry, b: Entry, all_: Sequence[Entry], way: Optional[Union[int, str]], boxes: int
          ) -> Tuple[Optional[bool], str]:
    """Sure (True), perhaps (False) or nothing (None), and why."""
    if _two(a, b):
        return None, ""
    if _say_so(a, b):
        return True, SAYS_SO
    if a.wps and b.wps and a.wps != b.wps:
        return None, ""
    if near(a, b) and not _rival(a, b, all_):
        if a.band != b.band:
            return True, NUMBERS
        if a.channel == b.channel is not None:
            return True, EXTRA_NAME        # one radio that calls two names, one for guests
        return False, BESIDE               # two radios on one band: three bands, or two boxes of a set
    if {a.band, b.band} == {"2.4", "5"}:
        low, high = (a, b) if a.band == "2.4" else (b, a)
        if boxes > 1:
            return (False, ONE_WAY) if way is not None and _by(way, low, high) else (None, "")
        if boxes == 1 and sum(x.band == "5" for x in all_) == 1:
            return False, ONLY_ONES
    if CABLE in (a.band, b.band) and boxes == 1 and all(
            n == 1 for n in Counter(x.band for x in all_).values()):
        return False, ONLY_ONES
    return None, ""


def findings(entries: Iterable[Entry], may: Callable[[Sequence[str]], bool] = lambda keys: True,
             bound: Callable[[str], str] = lambda key: key) -> List[Finding]:
    """The groups that are one box, the sure ones first. ``may``: has nobody said no to these (``Bonds.may``)?
    ``bound``: the lead of a bond that is there already (``Bonds.lead``); what is bound is not found again."""
    all_ = sorted({x.key: x for x in entries}.values(), key=lambda x: (x.band, x.key))
    way, boxes = _way(all_), sum(x.band == "2.4" for x in all_)
    said = [(sure, why, a, b) for a, b in combinations(all_, 2)
            if (sure := (got := _pair(a, b, all_, way, boxes))[0]) is not None and (why := got[1])
            and may((a.key, b.key))]
    out: List[Finding] = []
    group: Dict[str, List[Entry]] = {}
    for x in all_:                                     # what is one already
        group.setdefault(bound(x.key), []).append(x)
    of = {x.key: xs for xs in group.values() for x in xs}
    begun = {id(xs): len(xs) for xs in group.values()}
    for wanted in (True, False):
        why_: Dict[int, str] = {}
        for sure, why, a, b in said:
            one, other = of[a.key], of[b.key]
            if sure is not wanted or one is other or any(_two(x, y) for x in one for y in other) \
                    or not may([x.key for x in (*one, *other)]):
                continue
            one += other
            for x in other:
                of[x.key] = one
            why_.setdefault(id(one), why)
        done = {id(xs): xs for xs in of.values() if id(xs) in why_ and len(xs) > begun.get(id(xs), 1)}
        out += [Finding(tuple(x.key for x in xs), wanted, why_[i]) for i, xs in done.items()]
        begun = {id(xs): len(xs) for xs in of.values()}
    return out


def doubt(entries: Iterable[Entry]) -> str:
    """Before somebody puts these together by hand: what speaks against it, "" for nothing. They may do it all the
    same: a router and a repeater that stand side by side are one place, too."""
    return next((TWICE.format(name=a.name, channel=a.channel) for a, b in combinations(entries, 2) if twice(a, b)), "")


def stranger(entries: Sequence[Entry]) -> str:
    """Of the two that call one name on one channel (:func:`doubt`): which one is it that does not belong to the
    others? The one with fewer numbers beside its own, else the later one. "" when there are no such two."""
    pair = next(((a, b) for a, b in combinations(entries, 2) if twice(a, b)), None)
    if pair is None:
        return ""
    beside = [sum(near(x, y) for y in entries if y not in pair) for x in pair]
    return pair[0 if beside[0] < beside[1] else 1].key


def still_sure(of: Iterable[str], entries: Sequence[Entry]) -> bool:
    """Is what the box has put together itself as sure as it was? The list of the own radios may have grown since:
    then there may be a rival. That one of them is on another channel now says nothing: they are not all heard
    at the same time. ``of``: those of them that are not here now are not asked about."""
    keys = set(of)
    here = [x for x in entries if x.key in keys]
    return not any(twice(a, b) or near(a, b) and not _say_so(a, b) and _rival(a, b, entries)
                   for a, b in combinations(here, 2))


__all__ = ["CABLE", "Entry", "Finding", "doubt", "findings", "near", "still_sure", "stranger", "twice"]
