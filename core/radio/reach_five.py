# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The second value of a spot: how strong the own Wi-Fi is there on 5 GHz.

A router has one radio for each band, and 5 GHz loses more in walls. So a room can be good on one
band and dead on the other. The ear of the walk (``reach_listen``) hears 2.4 GHz; 5 GHz is
measured beside it by whatever is there, and that stays the same for the whole walk, because two
antennas would make a step that is none:

* ``search``: another adapter, usually the Pi's own chip, looks for networks on the channel of the
  own access point, three times while the person turns round. The first choice: it takes nothing
  away from anybody;
* ``link``: the box is connected on 5 GHz itself, and the driver says how strong that is;
* ``adapter``: the only ear hears both bands and goes back and forth between the two.

Everything here takes seconds and runs programs: work for a thread.
"""
from __future__ import annotations

import time
from statistics import median
from typing import (Callable, Collection, Dict, Iterable, List, NamedTuple, Optional, Sequence,
                    Tuple)

from core import adapters, airsearch, bands
from core.radio import known
from core.radio.known import Home, Point

ROUNDS, PAUSE_S = 3, 1.4                   # looks at a spot, and the turning between them
NOW_S = 2.5                                # the kernel remembers what it heard in the last room
SURE = 2                                   # so many looks without it: it cannot be heard here
FIRST = 36                                 # a channel that every adapter for 5 GHz has


class Choice(NamedTuple):
    ear: str                               # "search" | "link" | "adapter" | "": nothing can
    why: str = ""                          # then a key of reach_words.WHY_5


class Look(NamedTuple):
    looked: bool                           # False: nobody could, so silence says nothing
    signal: Optional[int] = None           # dBm, the strongest of ours
    points: Tuple[Point, ...] = ()         # ours on 5 GHz now, after a look at all channels


def choose(config, low: Sequence[int], high: Sequence[int], linked: bool) -> Choice:
    """Who measures 5 GHz in this walk? ``low``, ``high``: the own channels on the two bands;
    ``linked``: the box is connected on 5 GHz."""
    if adapters.pick(config, "search", list(high) or [FIRST])[0]:
        return Choice("search")
    if linked:
        return Choice("link")
    if high and adapters.pick(config, "listen", [*(low or [1]), *high], in_use=True)[0]:
        return Choice("adapter")
    return Choice("", "busy" if adapters.able("search", [FIRST]) else "none")


def on_5(points: Iterable[Point]) -> Tuple[Point, ...]:
    """Those of them that can be looked for: on 5 GHz, and the channel is known."""
    return tuple(p for p in points if p.band == "5" and p.channel)


def look(config, points: Collection[Point], ours: Callable[[Home], List[Point]], wide: bool,
         stopping: Callable[[], bool], *, rounds: int = ROUNDS,
         sleep: Callable[[float], None] = time.sleep) -> Look:
    """How strong are the own access points on 5 GHz here? ``points``: those that are known,
    ``ours(home)`` picks them out of what is known now. ``wide``: look at all channels first,
    because none is known or nothing of ours was heard lately: a router has to leave some
    channels at once when a radar uses them. That takes some seconds more."""
    points, learnt = on_5(points), ()
    heard: Dict[str, List[int]] = {}
    looks = 0
    for turn in range(rounds):
        if turn:
            sleep(PAUSE_S)
        everywhere = wide and turn == 0
        if stopping() or not points and not everywhere:
            break
        channels = {p.channel for p in points}
        found = airsearch.search(config, bands.on("5") if everywhere else sorted(channels),
                                 stopping)
        if everywhere and found.rows:          # the search has told it where ours are now
            learnt = on_5(ours(known.home(config)))
            points = learnt or points
            channels = {p.channel for p in points}
        looks += bool(channels) and channels <= set(found.channels)
        _note(found.rows, {p.bssid for p in points}, heard)
    if heard:
        return Look(True, max(round(median(rows)) for rows in heard.values()), learnt)
    return Look(looks >= SURE, None, learnt)


def _note(rows: Sequence[airsearch.Found], own: Collection[str],
          heard: Dict[str, List[int]]) -> None:
    for f in rows:
        if f.bssid in own and f.dbm is not None and f.ago <= NOW_S:
            heard.setdefault(f.bssid, []).append(f.dbm)


__all__ = ["Choice", "Look", "ROUNDS", "choose", "look", "on_5"]
