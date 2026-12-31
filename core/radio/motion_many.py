# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: many ears, one answer.

The same device can be heard by the box (its board on 2.4 GHz, or the Pi's own chip on 5 GHz) and by
every extra ear. In the signal chain each of these ways is a line of its own, because somebody who
walks past disturbs one and not the other. On the page a device is one line. This file goes from the
one to the other, and knows nothing of the chain or the radar around it.

**Which ear stands for a device?** The one that is surest at this moment, with all that it says: how
much moves, how sure that is, how quickly. Never a mixture of two, or the page would show a line
that nobody has measured. While nothing moves it is the box, as long as it hears the device well
enough, and else the ear that hears it best; and who stood for it a moment ago goes on when it is as
good.

**One time for all ears** (:class:`RouterClock`). An ear's moments are brought to the Pi's clock by
the quickest packet, and that is right to some thousandths of a second only. But the same frame has
the same time on the access point's clock at every ear that hears it, to some millionths. So the
waves get their times from there, and it can be seen that two ears have heard the same receipt.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from core.radio.signals.pipe import KEY_MAX, parted

SURE = .5                                  # above that a line says that something moves
WELL, KNOWS = 1.4, .9                      # waves a second and share of its noise that is known: as
#                                            ENOUGH and LEARNED in motion_signals.py
MORE = 10                                  # another ear takes over when it is as sure and shows so
#                                            much more of 99: 5 dB
NEAR_S, OLD_S, FOLLOW_S = .05, 60.0, 30.0           # see RouterClock
CLOCKS = 8                                 # access points at once
APART_S, APART_MAX = .03, .1               # see Enough


def name(ear: str, key: str) -> str:
    """What a line of this ear is called in the chain, "" when it does not fit there."""
    whole = ear + key
    return whole if len(whole) <= KEY_MAX and parted(whole) == (ear, key) \
        and not parted(key)[0] else ""


class RouterClock:
    """The moment of a wave, by the clock of its access point, on that of the Pi.

    How far the two are apart is measured with every wave and followed slowly, so it is the same for
    waves that come together, and still right when one clock is a little quicker than the other.
    Ears on different access points have different clocks, and nobody says which one it is; but two
    of them that agree to a twentieth of a second are the same one. What an ear claims moves its
    waves by no more than that."""

    def __init__(self) -> None:
        self._known: List[List[float]] = []        # Pi's less the access point's, when, how many

    def of(self, at: float, router: int) -> float:
        if not router:
            return at
        there = router / 1e6
        for x in self._known:
            if abs(at - there - x[0]) < NEAR_S:
                part = max(at - x[1], 0.0) / FOLLOW_S
                x[1], x[2] = max(at, x[1]), x[2] + 1
                x[0] += (at - there - x[0]) * min(1.0, max(part, 1 / x[2]))
                return there + x[0]
        self._known = [x for x in self._known if at - x[1] < OLD_S][1 - CLOCKS:]
        self._known.append([at - there, at, 1])
        return at


class Enough:
    """Which waves of the ears the chain gets. Three ears that hear a device which is asked 90 times
    a second would need one and a half cores, and say no more than with some of them. So with
    several ears a line of an ear brings one wave in each ``APART_S`` for every ear, and never less
    than ten a second. The moments are the same for all of them, so all keep the same receipts."""

    def __init__(self) -> None:
        self._last: Dict[str, int] = {}

    def takes(self, line: str, at: float, ears: int) -> bool:
        if ears < 2:
            return True
        part = int(at / min(APART_MAX, APART_S * ears))
        if self._last.get(line) == part:
            return False
        self._last[line] = part
        return True


# --- one line for each device ---------------------------------------------------------------
def _moves(x: Mapping[str, Any]) -> bool:
    return x["sure"] > SURE and not x["machine"]


def _well(x: Mapping[str, Any]) -> bool:
    return x["rate"] >= WELL and x["learned"] >= KNOWS


def stands(heard: Mapping[str, Mapping[str, Any]], before: Optional[str] = None) -> str:
    """Which of these ears (letter -> what it says of the device) stands for it now?"""
    moving = {k: x for k, x in heard.items() if _moves(x)}
    if moving:
        best = max(sorted(moving), key=lambda k: (moving[k]["sure"], moving[k]["move"]))
        old, new = moving.get(before), moving[best]
        return before if old is not None and old["sure"] >= new["sure"] \
            and old["move"] > new["move"] - MORE else best
    turns = sorted(k for k, x in heard.items() if x["machine"])
    if turns:
        return before if before in turns else turns[0]
    if "" in heard and _well(heard[""]):
        return ""
    best = max(sorted(heard), key=lambda k: (_well(heard[k]), heard[k]["rate"] > 0,
                                             heard[k]["good"]))
    old = heard.get(before)
    return before if old is not None and (_well(old), old["rate"] > 0) == (
        _well(heard[best]), heard[best]["rate"] > 0) and old["good"] > heard[best]["good"] - .1 \
        else best


def _keys(lines: Iterable[str]) -> List[str]:
    """The devices of these lines, each one once."""
    return list(dict.fromkeys(parted(k)[1] for k in lines))


def together(said: Mapping[str, Any], before: Mapping[str, str]
             ) -> Tuple[Dict[str, Any], Dict[str, str]]:
    """An answer of the chain with one line for each device, and which ear stands for it.
    ``before``: who did so in the last answer."""
    by: Dict[str, Dict[str, Mapping[str, Any]]] = {}
    for line, x in (said.get("lines") or {}).items():
        ear, key = parted(line)
        by.setdefault(key, {})[ear] = x
    who = {key: stands(heard, before.get(key)) for key, heard in by.items()}
    out = {**said, "lines": {key: heard[who[key]] for key, heard in by.items()}}
    prints: Dict[str, str] = {}
    for line in sorted(said.get("prints") or (), key=lambda k: parted(k)):         # the box first
        prints.setdefault(parted(line)[1], said["prints"][line])
    if "prints" in said:
        out["prints"] = prints
    if "still" in said:
        out["still"] = [{**b, "lines": _keys(b["lines"]),
                         "ears": all(parted(k)[0] for k in b["lines"])} for b in said["still"]]
    if said.get("movers"):
        movers = said["movers"]
        out["movers"] = {**movers, "groups": [_keys(g) for g in movers.get("groups") or ()]}
    if "ask" in said:
        most: Dict[str, float] = {}
        for w in said["ask"]:
            key = parted(w["line"])[1]
            most[key] = max(w["rate"], most.get(key, 0))
        out["ask"] = [{"line": k, "rate": rate} for k, rate in most.items()]
    if said.get("inside"):
        ear, key = parted(said["inside"]["line"])
        out["inside"] = {**said["inside"], "line": key, "ear": ear}
    return out, who


def shown_at(said: Mapping[str, Any]) -> List[str]:
    """The ears whose lines show a movement now, the surest first; "" is the box. ``said``: an
    answer with all lines."""
    best: Dict[str, Tuple[float, float]] = {}
    for line, x in (said.get("lines") or {}).items():
        if _moves(x):
            ear = parted(line)[0]
            best[ear] = max(best.get(ear, (0.0, 0.0)), (x["sure"], x["move"]))
    return sorted(best, key=lambda k: (-best[k][0], -best[k][1], k))


def everywhere(keys: Set[str], ears: Iterable[str]) -> Set[str]:
    """The names of these devices at the box and at all ears."""
    return keys | {ear + key for ear in ears for key in keys}


__all__ = ["RouterClock", "everywhere", "name", "shown_at", "stands", "together"]
