# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What a recording of 5 GHz shows, in numbers and in plain words.

Much less than on 2.4 GHz (``air_study``) can be said, and nothing is made up for it: how much of
the time each channel was used, how wide, by which of the own devices, and whether the second half
was clearly different from the first. No oven, no Bluetooth: those are not there. Each number is
"at least". An adapter was on a channel for a quarter of a second in every round, so something that
came between two visits is not in here.

Pure functions; ``air_study`` calls them in its own program.
"""
from __future__ import annotations

import math
from statistics import fmean, pvariance
from typing import Any, Dict, List, Mapping, Optional, Sequence

from core.radio import air_range
from core.radio.air_five import Column, Visit, columns, shares_of
from core.radio.air_five_record import visits as visits_of
from core.radio.air_five_words import percent, pieces, span

VERSION = 1
LEAST = .05                                # of the time: a smaller difference is not told
SHORT = 15                                 # seconds that say little
ANYBODY = ((36, 48), (149, 161))           # pieces that every router may use without watching
#                                            for radar


def study(recording: Dict[str, Any]) -> Dict[str, Any]:
    visits = visits_of(recording)
    cols, own = columns(visits), recording["own_channel"]
    networks = {c: (names, others, width) for c, names, others, width in recording["networks"]}
    rounds: Dict[int, List[Visit]] = {}
    for v in visits:
        rounds.setdefault(v.round, []).append(v)
    worst: Dict[int, float] = {}
    for part in rounds.values():
        for c in columns(part):
            worst[c.channel] = max(worst.get(c.channel, 0.0), c.busy)
    middle = 500 * recording["seconds"] / 1000
    halves = differences([v for v in visits if v.began < middle],
                         [v for v in visits if v.began >= middle])
    out = {
        "v": VERSION, "band": "5", "id": recording["id"], "level": "none",
        "channels": [{"channel": c.channel, "busy": round(c.busy, 4), "shares": list(c.shares),
                      "worst": round(worst[c.channel], 4), "more": c.more, "frames": c.frames,
                      "own": list(networks.get(c.channel, ((), 0, 20))[0]),
                      "others": networks.get(c.channel, ((), 0, 20))[1],
                      "wide": networks.get(c.channel, ((), 0, 20))[2]} for c in cols],
        "who": [w for w in shares_of(visits, recording["senders"], {own}) if w["frames"]][:50],
        "halves": halves, "rounds": len(rounds), "visits": len(visits),
        "seconds": round(recording["seconds"])}
    return {**out, **_told(out, cols, own, recording)}


def _told(out: Mapping[str, Any], cols: Sequence[Column], own: Optional[int],
          recording: Mapping[str, Any]) -> Dict[str, Any]:
    more: List[str] = []
    there = [p for p in pieces(cols) if p[1] >= .01]
    if not there:
        top = "Hardly anything was heard on 5 GHz" + (
            ", but the recording is very short." if out["seconds"] < SHORT else ".")
    else:
        channels, busy = there[0]
        top = f"Most was sent on {span(channels)}: at least {percent(busy)} of the time."
        if own in channels:
            top += " Your Wi-Fi is there."
        else:
            mine = next((c for c in cols if c.channel == own), None)
            if mine is not None:
                more.append(f"On your channel {own} it was at least {percent(mine.busy)}.")
        if len(there) > 1:
            more.append(f"Next: {span(there[1][0])}, at least {percent(there[1][1])}.")
    more += _changed([r for r in out["halves"] if r["clear"]], "in the second half")
    if out["who"] and out["who"][0]["share"] >= .01:
        more.append("Of your devices, " + ", ".join(
            f"{w['name']} used {percent(w['share'])} on channel {w['channel']}"
            for w in out["who"][:3] if w["share"] >= .01) + ".")
    calm = calmest(cols)
    if calm:
        more.append(calm)
    blind = [c.channel for c in cols if c.more]
    if blind:
        more.append("More than that was sent on " + _joined(blind) + ", in a way that this "
                    "adapter cannot read.")
    more.append(f"The adapter went round {len(cols)} channels {out['rounds']} times, about a "
                "quarter of a second on each. What came between two visits is not in here.")
    if recording["note"]:
        more.append(recording["note"])
    return {"sentence": top, "more": more}


def calmest(cols: Sequence[Column]) -> str:
    """Of the pieces that everybody may use, where was clearly less? "" when that is not so."""
    busy = {}
    for first, last in ANYBODY:
        inside = [c for c in cols if first <= c.channel <= last]
        if len(inside) == 4:
            busy[first, last] = max(c.busy for c in inside)
    if len(busy) < 2:
        return ""
    (low, a), (high, b) = sorted(busy.items(), key=lambda x: x[1])
    if b - a < LEAST or b < 2 * a:
        return ""
    return (f"Channels {low[0]} to {low[1]} were calmer than {high[0]} to {high[1]}: "
            f"{percent(a)} against {percent(b)}.")


def _joined(channels: Sequence[int]) -> str:
    return f"channel {channels[0]}" if len(channels) == 1 else \
        "channels " + ", ".join(map(str, channels[:-1])) + f" and {channels[-1]}"


# --------------------------------------------------------------------------- two of them
def differences(first: Sequence[Visit], second: Sequence[Visit]) -> List[Dict[str, Any]]:
    """Channel by channel: how much before, how much after, and is that more than chance?"""
    a, b = _each(first), _each(second)
    return [{"channel": c, "before": round(fmean(a[c]), 4), "after": round(fmean(b[c]), 4),
             "clear": _clear(a[c], b[c])} for c in sorted(a) if c in b]


def _each(visits: Sequence[Visit]) -> Dict[int, List[float]]:
    out: Dict[int, List[float]] = {}
    for v in visits:
        if v.seconds > 0:
            out.setdefault(v.channel, []).append(min(1.0, sum(v.us) / 1e6 / v.seconds))
    return out


def _clear(x: Sequence[float], y: Sequence[float]) -> bool:
    step, low, high = fmean(y) - fmean(x), *sorted((fmean(x), fmean(y)))
    if min(len(x), len(y)) < air_range.FEWEST or abs(step) < LEAST or high < 1.5 * low:
        return False
    a, b = pvariance(x) / (len(x) - 1), pvariance(y) / (len(y) - 1)
    free = (a + b) ** 2 / (a * a / (len(x) - 1) + b * b / (len(y) - 1)) if a + b else 1.0
    return air_range.beyond_chance(step, math.sqrt(a + b), free, air_range.IN_2000)


def _changed(rows: Sequence[Mapping[str, Any]], when: str) -> List[str]:
    """Neighbours that changed alike are one sentence: one wide sender changes four."""
    said = []
    for busier in (True, False):
        group = [r for r in rows if (r["after"] > r["before"]) == busier]
        if group:
            top = max(group, key=lambda r: abs(r["after"] - r["before"]))
            where = _joined([r["channel"] for r in group])
            said.append(
                f"{where[0].upper()}{where[1:]} {'was' if len(group) == 1 else 'were'} clearly "
                f"{'busier' if busier else 'calmer'} {when}: channel {top['channel']} went from "
                f"{percent(top['before'])} to {percent(top['after'])}.")
    return said


def compare(first: Dict[str, Any], second: Dict[str, Any]) -> Dict[str, Any]:
    """Two recordings of 5 GHz beside each other."""
    rows = differences(visits_of(first), visits_of(second))
    said, (a, b) = [], (first["own_channel"], second["own_channel"])
    if a and b and a != b:
        said.append(f"Your Wi-Fi was on channel {a} in the first recording and on channel {b} in "
                    "the second.")
    said += _changed([r for r in rows if r["clear"]], "in the second recording")
    if not any(r["clear"] for r in rows):
        said.append("No channel was clearly busier or calmer in the second recording.")
    lengths = [round(x["seconds"]) for x in (first, second)]
    return {"wifi": rows, "sentence": said[0], "more": [
        *said[1:], f"This compares {lengths[0]} and {lengths[1]} seconds. Other minutes can be "
                   "different."]}


__all__ = ["calmest", "compare", "differences", "study"]
