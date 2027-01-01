# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: which rooms are lit in this second. What the page draws bright, what the words name, what
the watching goes by and what the card remembers all come from here, so they never say two things.

The room model (``motion_rooms.py``) gives a chance for every room, and it is far too sure of itself. So its
chances are made honest first: each one is raised to the power 1/T and divided by the sum. T is learned from
the examination of the walk (:func:`temper`), where it is known in which room somebody really was. Then the
likeliest rooms are lit until 80 of 100 are reached, three at most: the right one is among them in about 9 of
10 seconds, while the named one alone is right in 6 to 8 of 10 (invented flats).

* **Who is named is not decided here.** That is ``Rooms.now``, by the limit of the examination. Here the named
  room is only put first; the others are "or here".
* **Never all rooms.** "It is somewhere in the flat" is nothing to be drawn.
* **A deleted room is nowhere.** Somebody moves there now and then, and the model knows it. Its chance counts,
  so that no other room is lit in its place, but it is never lit itself. Is it the likeliest, nothing is.
* **A room that was not walked may be lit**, though never named. With the box alone a short walk often misses
  one, and as "nowhere" it would keep the plan dark in half of the seconds in which no room is named.

Pure arithmetic: no files, no clock and no numpy, because the dashboard's process loads this.
"""
from __future__ import annotations

import math
from typing import Collection, Dict, Iterable, Mapping, NamedTuple, Tuple

UNTIL, MOST = .8, 3                        # lit until so much of the chances is reached, so many rooms at most
# The values that T can have. None is smaller: a walk with taps is easier than life, so what it teaches is too
# sure, and with less than 2.2 the right room is lit in 84 of 100 seconds instead of 88 (invented flats).
TEMPERS = (2.2, 3.0, 4.0, 5.5, 7.5)
USUAL, WEIGHT = 3.0, 6.0                   # T without any look, and how much weight that has beside some
_LEAST, _TRUE_LEAST = 1e-9, 1e-6           # no chance is smaller, so that one look alone decides nothing
_NEAR = 1e-12


class Lit(NamedTuple):
    """Ids of rooms as they are now."""
    named: str = ""                        # "likely", "" when none may be named
    also: Tuple[str, ...] = ()             # "or here", the likelier one first


def temper(looks: Iterable[Tuple[str, Mapping[str, float]]]) -> float:
    """T, from ``Proof.looks``: where he was, and the chances of all rooms then. The one with which the true
    rooms get the largest chances. Takes some hundredths of a second after a long walk: for a job."""
    seen = []
    for here, chances in looks:
        if chances:
            logs = [math.log(max(p, _LEAST)) for p in chances.values()]
            seen.append((math.log(max(chances[here], _LEAST)) if here in chances else None, logs))

    def cost(t: float) -> float:
        out = WEIGHT * abs(math.log(t / USUAL))
        for true, logs in seen:
            whole = sum(math.exp(x / t) for x in logs)
            out -= math.log(max(_TRUE_LEAST, math.exp(true / t) / whole if true is not None else 0.0))
        return out
    return min(TEMPERS, key=cost)


def honest(chances: Mapping[str, float], t: float) -> Dict[str, float]:
    """The chances as they may be believed."""
    soft = {k: max(p, _LEAST) ** (1 / t) for k, p in chances.items()}
    whole = sum(soft.values())
    return {k: p / whole for k, p in soft.items()}


def lit(chances: Mapping[str, float], t: float, into: Mapping[str, str], rooms: Collection[str],
        named: str = "") -> Lit:
    """``chances``: of all rooms of the model, as it learned them (``Rooms.all_chances``). ``into``: which
    room each of them is now, "" for a deleted one; who is not in it is itself. ``rooms``: all that may be lit,
    walked or not. ``named``: the one that ``Rooms.now`` names in this second, "" for none."""
    if len(rooms) < 2 or not chances:                  # in a single room the lines say where
        return Lit()
    share: Dict[str, float] = {}                       # "" is nowhere
    for room, p in honest(chances, t).items():
        now = into.get(room, room)
        now = now if now in rooms else ""
        share[now] = share.get(now, 0.0) + p
    named = named if named in share else ""
    order = sorted(share, key=lambda r: (not named or r != named, -share[r], r))
    if not order[0]:
        return Lit()
    some, whole = [], 0.0
    for room in order:
        if whole >= UNTIL - _NEAR or len(some) == MOST:
            break
        whole += share[room]
        if room:
            some.append(room)
    if len(some) == len(rooms):
        if not named:
            return Lit()
        some.pop()
    return Lit(named, tuple(some[bool(named):]))


__all__ = ["Lit", "TEMPERS", "USUAL", "honest", "lit", "temper"]
