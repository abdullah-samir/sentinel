# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Jamming alarm: what a scan writes down about it, ``stats["radio"]["jam"]``.

The alarm runs in the dashboard and keeps its disturbances in a file; this puts together which
of them fell into a scan, or between the last scan and this one, and which steps were hit. Only
files are read: nothing is asked for, nothing is sent, and it works without the dashboard as
well. Times are epoch seconds.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Tuple

from core import registry
from core.ears_words import LISTENED, NONE
from core.radio import client, files, history, jam_book, jam_far, record
from core.radio import jam_words as words

DAY = 86400.0
BACK = 7 * DAY                             # nothing older than this belongs to a scan
SHORT = 60                                 # seconds of silence, or of listening, that say little
SPELLS = 20                                # in the record; the newest
STILL = ("strong", "reserved")             # something disturbed ("unclear": it was only silent)


def spells(config, since: float, until: float, name: str = jam_book.NAME) -> List[dict]:
    """The disturbances that touch this time (``until`` is now), the oldest first, each with its
    true ``from`` and ``to``. ``lasts``: it is not over, and ``to`` is ``until``. When the
    alarm ended in the middle of one (a power cut), nobody knows how long it went on: then
    ``to`` is when it was last written down, and ``cut`` says so."""
    book = jam_book.clean(files.read_json(jam_book.path(config, name)))
    runs = client.live(config, until).fresh
    out = []
    for s in book["spells"]:
        open_ = s["to"] is None
        to = s["to"] if not open_ else until if runs else max(s["from"], book["at"])
        if s["from"] < until and to >= since:
            out.append({**s, "to": to, "lasts": open_ and runs, "cut": s["cut"] or
                        open_ and not runs})
    return sorted(out, key=lambda s: s["from"])


def step_times(steps: Sequence[dict], began: float, now: float) -> List[Tuple[str, float, float]]:
    """(module, from, to) of every step of a run that has begun, from ``stats["steps"]``. A row
    says only how long a step and its follow-ups took; added up, that was right to 6 s in a
    scan of 104 minutes."""
    out, at = [], began
    for s in steps or ():
        if not isinstance(s, dict):
            continue
        name = str(s.get("module") or "")
        took = sum(max(0.0, files.number(s.get(k), 0.0)) for k in ("seconds", "chain_seconds"))
        if s.get("status") == "running":
            out.append((name, at, max(at, now)))
        elif took:
            out.append((name, at, at + took))
        at += took
    return out


def _shared(a: float, b: float, c: float, d: float) -> float:
    """How many seconds the times from a to b and from c to d have in common."""
    return max(0.0, min(b, d) - max(a, c))


def _disturbed(s: dict, a: float, b: float) -> float:
    """How many seconds of the time from a to b this one disturbed, without its pauses."""
    return max(0.0, _shared(a, b, s["from"], s["to"])
               - sum(_shared(a, b, *p) for p in s["pauses"]))


def steps_hit(times: Sequence[Tuple[str, float, float]], found: Sequence[dict],
              least: float = 5.0) -> List[str]:
    """The modules that ran for at least ``least`` seconds during one of these spells."""
    out = [module for module, a, b in times
           if sum(_disturbed(s, a, b) for s in found) >= least]
    return list(dict.fromkeys(out))


def _named(module: str) -> str:
    cls = registry.all_modules().get(module)
    return cls.manifest.display or cls.manifest.title if cls else module


def _listened(rows: Sequence[dict], since: float, until: float) -> int:
    """How many seconds of this time the board was heard, by the listening diary. Of a slot
    that is only partly in it, as much as may have been."""
    heard: Dict[float, float] = {}
    for r in rows:
        at = files.number(r.get("at"))
        if at is not None:
            heard[at] = heard.get(at, 0.0) + max(0.0, files.number(r.get("heard_s"), 0.0))
    return round(sum(min(s, _shared(at, at + history.SLOT, since, until))
                     for at, s in heard.items()))


def _since(config, began: float) -> float:
    """How far the newest record of a step speaks (what the orchestrator noted in a quick look has
    told nobody about the night before it), else a day before this scan. That is a while before the
    end of its scan: what happened in between nobody has told yet."""
    last = record.newest(config, "jam", noted=False)
    if not last:
        return began - DAY
    told = min(last[1], files.number(last[2].get("until"), last[1]))
    return min(began, max(told, began - BACK))


def _head(view: dict, inside: Sequence[dict], found: Sequence[dict], lasted: Dict[str, float],
          listened: float, lasts: float, now: float) -> dict:
    """State, level, headline and reason of the record. The view cannot give them: while a scan
    runs it only says that the alarm is paused by it. The levels are those of the report
    (``reporting/radio/jam.py``), the words those of the alarm. {} when nobody listened: then
    the view is right."""
    def say(name: str, level: str, why: str = "", state: str = "ok", **values) -> dict:
        return {"state": state, "level": level, "why": why,
                "headline": words.STATES[name][2].format(**values)}

    if view["state"] != "waiting" or view["headline"] != words.STATES["scan"][2]:
        return {}
    disturbed = sum(lasted[v] for v in STILL)
    if round(disturbed) > 0:
        return {**say("strong", "bad"), "headline": words.JAM_OVER.format(
            took=words.took(disturbed))}
    quiet = files.number(view.get("quiet_since"))
    least = SHORT if quiet else 1          # what still lasts is told however short it is
    for name in ("unclear", "router_off"):
        if round(lasted[name]) >= least:
            return say(name, "warn")
    earlier = [s for s in found if s not in inside]
    disturbances = [s for s in earlier if s["verdict"] in STILL]
    if listened < min(SHORT, lasts / 2):
        return {}
    level = "warn" if disturbances else "none"
    learned, need = (int(files.number(view.get(k), 0)) for k in ("learned_h", "need_h"))
    if learned < need:
        return say("learning", level, words.LEARN, "learning", n=learned, need=need)
    if view.get("hindered"):
        why = str(view["hindered"])
        return say("partly" if why == words.STATES["partly"][3] else "few",
                   "warn" if disturbances else "note", why)
    if disturbances:
        return say("over", level, day=words.clock(disturbances[-1]["from"], now, "today"))
    if sum(s["to"] - s["from"] for s in earlier if s["verdict"] == "unclear") >= SHORT:
        return say("unclear", "warn", "That was before this scan.")
    return say("nothing", "none") if quiet else {}


def _far(config, live, view: dict, since: float, began: float, now: float) -> Optional[dict]:
    """The same about 5 GHz, much shorter; None on a box where nobody ever listened there. The
    stick notes its hours every ten minutes, and how long it has listened now without a gap."""
    said, ear = view.get("far"), live.far
    said = said if isinstance(said, dict) else {}
    if not said and not jam_book.path(config, jam_far.NAME).is_file():
        return None
    found = spells(config, since, now, jam_far.NAME)
    inside = [s for s in found if s["to"] > began]
    steady = files.number(ear.get("since")) if ear.get("on") is True else None
    diary = history.diary(config, since, "5")
    listened = [max(_listened(diary, a, now), round(now - max(a, steady)) if steady else 0)
                for a in (began, since)]
    lasted = {v: round(sum(_disturbed(s, began, now) for s in inside if s["verdict"] == v))
              for v in jam_book.VERDICTS}
    return {**{k: said.get(k) for k in ("state", "headline", "why", "channel", "learned_h",
                                        "need_h", "quiet_since")},
            "listened_s": listened, "silent_s": lasted["unclear"] + lasted["router_off"],
            "reserved_s": lasted["reserved"],
            "before_s": round(sum(s["to"] - s["from"] for s in found if s not in inside)),
            "spells": [{k: s[k] for k in ("from", "to", "cut", "verdict", "lasts")}
                       for s in found[-SPELLS:]]}


def during(config, began: float, now: float, steps: Sequence[dict] = ()) -> dict:
    """The record of a run that began at ``began``. ``steps``: its ``stats["steps"]``."""
    live = client.live(config, now)
    view, since = live.part("jam"), _since(config, began)
    found = spells(config, since, now)
    inside = [s for s in found if s["to"] > began]
    diary = [*history.diary(config, since), live.slot]
    lasted = {v: sum(_disturbed(s, began, now) for s in inside if s["verdict"] == v)
              for v in jam_book.VERDICTS}
    listened = [_listened(diary, began, now), _listened(diary, since, now)]
    far = _far(config, live, view, since, began, now)
    return {
        "bands": {"2.4": LISTENED if listened[0] else NONE,
                  "5": LISTENED if far and far["listened_s"][0] else NONE},
        "far": far,
        **{k: view[k] for k in ("state", "why", "headline", "level")},
        **_head(view, inside, found, lasted, listened[0], now - began, now),
        "since": since, "until": now,
        **{k: view.get(k) for k in ("verdict", "channel", "learned_h", "need_h",
                                 "quiet_since")},
        "hindered": view.get("hindered") or "",
        "signs": view.get("signs") or [], "not_measured": view.get("not_measured") or "",
        "began": began,
        "listened_s": listened,
        "disturbed_s": round(sum(lasted[v] for v in STILL)),
        "silent_s": round(lasted["unclear"]), "off_s": round(lasted["router_off"]),
        "spells": [{**{k: s[k] for k in ("from", "to", "cut", "verdict", "lasts", "signs")},
                    "again": bool(s["pauses"]), "in_run": s["to"] > began,
                    "pauses": [p for p in s["pauses"] if p[1] > began]}
                   for s in found[-SPELLS:]],
        "steps": [_named(m) for m in steps_hit(step_times(steps, began, now), inside)]}
