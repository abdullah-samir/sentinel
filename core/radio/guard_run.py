# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the radio guard has to say to a scan: the time since the scan before.

A scan is a process of its own. When the dashboard runs, its guard is asked through
``client.live``; when not, ``guard.json`` tells the same up to the moment it ended, and the
rest is one more gap. Nothing here raises, asks a device or sends anything.
"""
from __future__ import annotations

import logging
from typing import Any, List, Optional, Tuple

from core import esp_link
from core.device_kinds import maker
from core.ears_words import LISTENED, NONE
from core.oui import maker_for
from core.radio import client, files, guard_far, guard_store, guard_words as words, history, \
    known, protocol, record, settings
from core.radio.guard_rules import LEARN_S, heard

log = logging.getLogger("sentinel.radio")

GAPS, NEW, ATTACKS, FAR_GAPS = 20, 10, 10, 5           # rows in the record ...
BYTES = 4000                               # ... which stays small
DEAF = ("silent", "closed", "restart", "nothing", "channel")     # Sentinel ran, but in vain. Not
#   here: "unheard" (a router may be switched off at night) and "unlinked" (somebody wanted it)


def has_run(config) -> bool:
    """Has the guard ever listened here, on any band? Reads two small files."""
    return guard_store.load(config).begun is not None \
        or guard_far.past(config, None, 0.0) is not None


def since_last(config, until: float) -> Optional[dict]:
    """The record of the report, from the scan before (its ``until``) to ``until``, the start of
    this one; None when the guard has never heard anything. Beside the fields of the record it
    has ``devices``: those that are heard now, only when the dashboard runs. Take them out
    before you store it."""
    try:
        return _since_last(config, until)
    except Exception:  # noqa: BLE001 - a scan goes on without the guard
        log.exception("radio guard: the time before this scan could not be read")
        return None


def headline(rec: dict) -> Tuple[str, str]:
    """(headline, level) of a record. Ask again when new devices were taken out of it."""
    attacks, new = len(rec.get("attacks") or ()), rec.get("new_n") or 0
    if attacks:
        return f"{words.many(attacks, 'attack')} on your Wi-Fi", "bad"
    if new:
        return at_least(rec) + words.many(new, "unknown device"), "warn"
    listened, window = rec["heard_s"], rec["window_s"]
    unit, name = (1, "seconds") if window < 120 else (60, "minutes") if window < 6 * 3600 \
        else (3600, "hours")
    whole = window // unit if listened >= window else round(window / unit)
    # It is good only when somebody new could have been noticed for most of the time.
    noticed = rec.get("noticed_s")
    good = rec.get("mode") == "full" and rec.get("learning") is not True \
        and (listened if noticed is None else noticed) >= window / 2 \
        and (rec.get("counts") or {}).get("now") != 0
    level = "none" if not listened else "good" if good else "note"
    return f"Listened {listened // unit} of {whole} {name}", level


def at_least(rec: dict) -> str:
    """Of many at once only the first are told, so their number is a lower limit."""
    return "At least " if rec.get("crowd") is True else ""


def _since_last(config, until: float) -> Optional[dict]:
    kept, live = guard_store.load(config), client.live(config)
    view = live.part("guard") if live.fresh else {}
    asked = files.number(view.get("begun")) is not None      # a guard that works has answered
    begun = view["begun"] if asked else kept.begun
    far = guard_far.past(config, view.get("far"), until)       # the stick for 5 GHz
    # The view has only the latest gaps, and the file ends some minutes ago.
    gaps = [*(g for g in kept.gaps if g["to"] is not None), *(view.get("gaps") or ())] \
        if asked else list(kept.gaps)
    only_5 = begun is None and far is not None                 # no board was ever here
    if only_5:
        begun, gaps = far
        asked = asked or live.fresh and view.get("mode") == "full"
    elif begun is None:
        return None
    elif not live.fresh:
        # A line from the future was written before the clock was set back: it proves nothing.
        ends = (kept.alive, esp_link.last_recorded(config), begun)
        gaps.append({"from": max((t for t in ends if t and t <= until), default=until),
                     "to": None, "why": "engine"})
    before = record.newest(config, "guard")
    last = files.number(before[2].get("until")) if before else None
    since = begun if last is None else last
    oldest = until - settings.load(config).keep_days * 86400
    cut, since = since < oldest, min(until, max(since, oldest))
    if begun > since:      # the file was lost meanwhile, or the time of day is not set yet
        gaps.append({"from": since, "to": begun, "why": "other"})
    seconds, gaps = heard(gaps, since, until)
    new = sorted(((n["first"], mac, n) for mac, n in kept.new.items()
                  if since <= n["first"] < until), reverse=True)
    full = _full(view, kept)
    learning = full and (view.get("learned_h") is not None if asked else
                         max(kept.learned.values(), default=0.0) < LEARN_S)
    learned = max(kept.learned.values(), default=0.0)
    if cut:
        taught = 0.0                       # it learned before this time, as far as anybody knows
    else:
        taught = max(0.0, learned - (files.number(before[2].get("learned_s"), LEARN_S)
                                     if before else 0.0))
    watched = seconds - _basic(config, live, gaps, since, until, seconds)
    rec = {
        "state": "ok", "why": str(view.get("why") or "") if asked else live.why,
        "since": round(since, 1), "until": round(until, 1), "first": last is None, "cut": cut,
        "live": asked, "mode": "full" if full else "basic", "channel": view.get("channel"),
        "net": str(view.get("net") or ""), "window_s": round(until - since),
        "heard_s": round(seconds),
        "deaf_s": round(sum(g["to"] - g["from"] for g in gaps if g["why"] in DEAF)),
        "gaps": [{"from": round(g["from"]), "to": round(g["to"]), "why": g["why"],
                  "words": words.gap(g["why"])} for g in reversed(gaps)][:GAPS],
        "counts": {"now": view["devices_now"], "hidden": view.get("hidden_now"),
                   "others": view.get("neighbours_now")}
        if full and view.get("devices_now") is not None else None,
        "new": [{"mac": mac, "maker": maker(maker_for(mac, config)), "first": round(first),
                 "joined": n["joined"], "ssid": n["ssid"]} for first, mac, n in new[:NEW]],
        "new_n": len(new), "attacks": _attacks(config, since, until, full and live.part(
            "proof")["state"] == "ok" and not _short(watched, seconds)),
        "learning": learning, "learned_s": round(learned),
        # What was done on each band, as in every record, and how long on 5 GHz.
        "bands": {"2.4": LISTENED if seconds and not only_5 else NONE, "5": NONE},
        "far": None if far is None else {
            "channel": (view.get("far") or {}).get("channel"), **_on_5(far, since, until)},
        # Seconds in which a new device could be noticed; None: all of them, or (while it
        # learns, or without the addition) none, which has its own words.
        "noticed_s": round(max(0.0, watched - taught)) if full and not learning
        and _short(watched - taught, seconds) else None,
        "crowd": any(e["kind"] == "new_crowd" for e in history.events(
            config, since, until, "guard"))}
    if rec["far"] and rec["far"]["heard_s"]:
        rec["bands"]["5"] = LISTENED
    if not rec["heard_s"]:
        rec["state"] = view["state"] if asked and view["state"] != "ok" else "unavailable"
        rec["why"] = rec["why"] or (rec["gaps"][0]["words"] if rec["gaps"] else "")
    rec["headline"], rec["level"] = headline(rec)
    while len(files.dumps(rec)) > BYTES and (rec["gaps"] or rec["attacks"]):
        (rec["gaps"] or rec["attacks"]).pop()
    rec["devices"] = [d for d in view.get("devices") or () if d.get("now")]
    return rec


def _on_5(far: Tuple[float, List[dict]], since: float, until: float) -> dict:
    """How long the stick has listened in this time. Before it was there for the first time
    nobody missed it, but it did not listen either."""
    begun, gaps = far
    if begun > since:
        gaps = [*gaps, {"from": since, "to": min(begun, until), "why": "no_stick"}]
    seconds, gaps = heard(gaps, since, until)
    return {"heard_s": round(seconds), "gaps": [
        {"from": round(g["from"]), "to": round(g["to"]), "why": g["why"],
         "words": words.gap(g["why"], "5")} for g in reversed(gaps)][:FAR_GAPS]}


def _full(view: dict, kept: guard_store.Kept) -> bool:
    """Did the guard have the radio addition? While the board is silent the view cannot tell,
    but only with it the guard ever learns."""
    if view.get("state") in ("ok", "learning"):
        return view.get("mode") == "full"
    return bool(kept.learned)


def _short(part: float, heard_s: float) -> bool:
    """Is so much missing of the time listened that "none" would claim too much?"""
    return heard_s - part >= min(3600.0, heard_s / 2) > 0


def _basic(config, live: client.Live, gaps: List[dict], since: float, until: float,
           seconds: float) -> float:
    """Of the ``seconds`` listened, those without the radio addition: nobody could be named
    and no attack judged then. The listening diary knows it."""
    rows = [*history.diary(config, since), *([live.slot] if live.slot else ())]
    without = [{"from": r["at"], "to": r["at"] + history.SLOT, "why": "basic"}
               for r in rows if r["mode"] != "full"]
    return seconds - heard([*gaps, *without], since, until)[0] if without else 0.0


def _attacks(config, since: float, until: float, judged: bool) -> Optional[List[dict]]:
    """The proven attacks of this time, the newest first. Those that touch a scan which judged
    attacks itself are left out: that one has told of them. None: nobody judged."""
    found = [e for e in history.events(config, since, until, "proof", limit=1000)
             if e["kind"] == "attack" and e["at"] < until]
    if not found:
        return [] if judged else None
    told = [(run.at, run.end) for run in known.runs(config) if run.end and "proof" in run.radio]
    out = []
    for e in reversed(found):
        first = files.number(e["data"].get("first"), e["at"])
        last = max(first, files.number(e["data"].get("last"), e["at"]))
        if not any(first <= end and last >= begin for begin, end in told):
            out.append({"source": protocol.address(e["data"].get("source")),
                        "first": round(first), "last": round(last),
                        "band": "5" if e["data"].get("band") == "5" else "2.4",
                        "signs": _signs(e["data"].get("signs"))})
    return out[:ATTACKS]


def _signs(value: Any) -> List[str]:
    return [s for s in (protocol.text(v, 160) for v in value[:4]) if s] \
        if isinstance(value, list) else []
