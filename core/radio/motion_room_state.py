# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: how the box stands to a room. One word for the plan, one sentence, and what would help.

Two things are asked of a room, and only the walk through this home can answer them:

* **Is movement there noticed at all?** So many seconds somebody walked about in it, in so many of them the
  radar told movement.
* **Is the room told apart from the others?** In so many looks he was there, so often it was the likeliest
  room; and so often it was right when it was. The smaller of the two shares counts: a room that is always
  named is found in every look, and says nothing.

Where the bars lie was set before anybody had looked, and in invented flats they held afterwards for somebody who
walks about: a room noticed "well" on the walk was noticed in 92 of 100 seconds later, "weakly" in 59, "hardly" in
23. In a room told apart "well" it was the likeliest one in 81 of 100, "weakly" in 60, "not" in 45.

Before a walk only a guess is possible, by how strong the nearest device of the room arrives, and it says that
it is one. Numbers go in, words come out; nothing here knows a file, a line or a clock.
"""
from __future__ import annotations

from typing import Any, Collection, Dict, Iterable, Mapping, NamedTuple, Optional, Tuple

from core.radio import motion_room_words as words

SEEN = ((.8, "well"), (.4, "weakly"), (0.0, "hardly"))
APART = ((.6, "well"), (.35, "weakly"), (0.0, "not"))
Share = Optional[Tuple[int, int]]          # so many, of so many; None: not known
MANY_VISITS = 20                           # of all rooms: with fewer another walk is worth it


class Walked(NamedTuple):
    """What the walk has shown of a room."""
    seen: Share = None                     # seconds in which movement was told, of those that he was in it
    apart: Share = None                    # looks in which it was the likeliest, of those that he was in it
    told: Share = None                     # ... in which it was right, of those in which it was the likeliest


class State(NamedTuple):
    word: str                              # "here", "well", "weakly", "hardly", "unknown", "not walked"
    say: str
    help: str = ""
    apart: str = ""                        # "well", "weakly", "not"; "" not known


def grade(share: Share, bars: Tuple[Tuple[float, str], ...]) -> str:
    if share is None or share[1] <= 0:
        return ""
    return next(word for least, word in bars if share[0] / share[1] >= least)


def told_apart(walked: Walked) -> str:
    """By the worse of its two shares."""
    both = [g for g in (grade(walked.apart, APART), grade(walked.told, APART)) if g]
    return max(both, key=[word for _, word in APART].index) if grade(walked.apart, APART) else ""


def state(room: str, box: bool, things: int, ear: bool, near: Optional[int], walked: Optional[Walked],
          none: str = "", visits: int = MANY_VISITS) -> State:
    """``room``: its name; ``box``: does the box stand in it; ``things``, ``ear``: what else does; ``near``: the
    ring of its nearest device, None: none is heard; ``none``: why no walk counts here now, "" when one does;
    ``walked``: None, the room was not on it; ``visits``: so many stays in a room it had."""
    if none:
        guess = none != words.ONE_MOMENT               # in a moment it is known
        word, say = {1: "well", 3: "hardly"}.get(near, "unknown") if guess else "unknown", \
            words.PROBABLY.get(near, none) if guess else none
        return State("here", words.STANDS_HERE) if box else State(word, say)
    if walked is None:
        return State("here", f"{words.STANDS_HERE} {words.NOT_WALKED}") if box else \
            State("not walked", words.NOT_WALKED)
    seen, apart = grade(walked.seen, SEEN), told_apart(walked)
    say = words.noticed(*walked.seen) if seen else words.NOT_COUNTED
    say += f" {words.HARDLY_APART}" if apart == "not" else f" {words.TOO_LITTLE}" if not apart else ""
    better = ""
    if seen not in ("", "well") or apart != "well":
        better = words.device_helps(room) if not things and not ear else words.ear_helps(room) if not ear else \
            words.ONCE_MORE if visits < MANY_VISITS else ""
    if box:
        return State("here", f"{words.STANDS_HERE} {say}", better, apart)
    return State(seen or "unknown", say, better, apart)


def single(box: bool) -> State:
    """The only room of a home: there is nothing to tell apart, so nothing is graded."""
    return State("here", words.STANDS_HERE) if box else State("unknown", "")


def shown(s: State, walked: Optional[Walked]) -> Dict[str, Any]:
    """Its fields for the view."""
    known = walked if walked is not None else Walked()
    return {"word": s.word, "say": s.say, "help": s.help,
            "seen": list(known.seen) if known.seen and known.seen[1] else None,
            "apart": [*known.apart, s.apart] if known.apart and s.apart else None, "walk": walked is not None}


def on_walk(looks: Iterable[Tuple[str, Mapping[str, float]]], limit: Optional[float], into: Mapping[str, str],
            walked: Collection[str], rooms: Collection[str]) -> Optional[Tuple[Tuple[int, int], Tuple[int, int]]]:
    """How often one of these ``rooms`` was named on the walk: in so many looks, of so many there; and of so many
    elsewhere. ``looks``, ``limit``: of the examination; ``into``: the rooms as they are now, "" for a deleted
    one; ``walked``: only these are ever named. None: there is nothing to say. Ten milliseconds after a long walk."""
    if limit is None or not rooms:
        return None
    others = [(k, v) for k, v in into.items() if k != v]
    there = at = wrong = off = 0
    for here, chances in looks:
        now, here = dict(chances), into.get(here, here)
        for room, other in others:
            if room in now:
                now[other] = now.get(other, 0.0) + now.pop(room)
        top = max(now, key=now.__getitem__, default="")
        named = top in rooms and top in walked and now[top] >= limit
        if here in rooms:
            there, at = there + named, at + 1
        elif here:                                     # nobody asks for looks in a room that was deleted
            wrong, off = wrong + named, off + 1
    return (there, at), (wrong, off)


__all__ = ["MANY_VISITS", "State", "Walked", "grade", "on_walk", "shown", "single", "state", "told_apart"]
