# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Roll call: what the screens and the report say about a comparison.

:func:`facts_of` counts and names, :func:`finish` adds the headline and the sentences. What
comes out is the live view and ``stats["radio"]["rollcall"]`` of a scan alike, so the panel,
the page and the report only draw it and cannot disagree.

What the words must not do: call a device lost, say that all is well, or say "here": it was
heard, perhaps hours ago. And one that was not heard may be here all the same.
"""
from __future__ import annotations

import time
from itertools import zip_longest
from typing import Any, Callable, Collection, Dict, List, Mapping, Optional

from core import ears_words
from core.device_kinds import describe
from core.radio import protocol
from core.radio.files import number
from core.radio.known import Device, Home, Known
from core.radio.rollcall_match import (ASK_MAX, DAY_S, HERE, UNKNOWN, Call, Heard, Host,
                                       one_cause)
from core.radio.rollcall_run import Lists, dicts, reasons
from core.radio.words import signal_word

LEARN_S = 600                              # so long the board has to listen first
OLD_S = 7 * DAY_S                          # from here on the age of the scan comes first
ROWS_MAX, UNKNOWN_MAX = 64, 5
CROWD = 20                                 # more unknown devices at once are hard to believe

EARS = {"board": "big antenna", "adapter": "USB adapter", "both": "antenna + adapter"}

# guess -> (in the row, in full)
GUESS = {
    "overheard": ("only overheard",
                  "Its calls were overheard on the network, but it answered no question."),
    "moved": ("other address now",
              "Another device has its old address now. It probably has a new one."),
    "rare": ("perhaps asleep",
             "It is heard rarely: it may be asleep. Wake it, then call again."),
    "weak": ("weak signal",
             "Its signal is weak: the question or its answer may have got lost."),
    "often": ("awake, but silent",
              "It speaks often, but did not answer. Some devices refuse."),
    "": ("did not answer", "It did not answer."),
}
ASKED_TWICE = ("asked twice, silent", "It was asked twice and did not answer.")
ASKED_AGAIN = ("asked again, silent", "It did not answer when it was asked again.")
NEVER = "never scanned"                    # an unknown device, in the row
RUNNING = "A scan is running: this is the one before."
APART = "Your access point seems to keep devices apart, so a scan cannot reach them."

# Everything the view holds besides state, why, headline, level, at, run, source, running and
# notes. None: there was nothing to compare.
_NUMBERS = ("answered", "heard", "both", "unheard")
_PARTS = ("only_spoken", "hinted", "points", "overheard", "since_run", "private", "behind",
          "not_asked", "missing_n", "unmet", "later_scan")
_ROW = ("mac", "key", "name", "kind", "ip", "signal", "guess", "short", "why", "band")


def _nothing() -> Dict[str, Any]:
    return {**dict.fromkeys(_NUMBERS), **dict.fromkeys(_PARTS, 0), "apart": False,
            "listened": {"seconds": 0, "by": ""}, "bands": ears_words.of(None),
            "more": False, "missing": [],
            "unknown": {"n": 0, "proven": True, "list": []},
            "names": {"both": [], "unheard": []}, "asked": {"n": 0, "left": 0, "back": []}}


# --------------------------------------------------------------------------- #
# counting and naming
# --------------------------------------------------------------------------- #
def facts_of(call: Call, lists: Lists, known: Known, home: Home, *,
             asked: Collection[str] = (), back: Optional[Mapping[str, str]] = None,
             left: int = 0, now: Collection[str] = (), seconds: float = 0, by: str = "",
             more: bool = False, first: bool = False,
             maker: Callable[[str], str] = lambda mac: "",
             bands: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    """Numbers, lists and reasons; no state and no headline.

    ``asked``: the MACs that were asked a second time, ``back``: MAC -> address of those that
    answered then, ``left``: how many there was no time for. ``now``: the MACs heard in the
    last quarter of an hour (live only). ``seconds``, ``by``: how long the own channel was
    listened to, and by which ear ("" when nobody did: then there is nothing to compare).
    ``first``: no earlier scan has asked this network. Then every device that slept is unknown,
    so they are only counted (``unmet``). ``bands``: what was done on each band, as in every
    record (``core/ears_words.py``); without it only 2.4 GHz was listened to."""
    out = _nothing()
    out["bands"] = ears_words.of({"bands": bands})
    out["listened"] = {"seconds": int(seconds), "by": by}
    out["asked"] = {"n": len(asked), "left": left, "back": [
        {"mac": mac, **_named(known.exact(mac), ip, mac), "ip": ip}
        for mac, ip in list((back or {}).items())[:ROWS_MAX]]}
    if not by:
        return out
    rows, new = [], []
    for s, device, guess in reasons(call.silent, call, lists, known):
        if guess == "new":
            new.append(s)
        elif guess == "new_private":
            out["private"] += 1
        elif guess == "not_asked":
            out["not_asked"] += 1
        elif guess == "behind":
            out["behind"] += 1
        else:
            rows.append(_row(s, device, guess, call.places.get(s.mac, ""), s.mac in asked,
                             s.mac in now))
    rows.sort(key=lambda r: (r["name"].lower(), r["mac"]))
    apart = one_cause(len(rows) + len(new), call)
    if first:
        out["unmet"], new = len(new), []
    out.update(
        answered=call.answered, heard=call.heard, both=len(call.both),
        unheard=len(call.spoken) + len(call.unheard), only_spoken=len(call.spoken),
        hinted=sum(guess != "not_asked" for _s, _device, guess in reasons(
            call.hinted, call, lists, known)), points=call.points,
        overheard=call.overheard, since_run=len(call.later),
        behind=out["behind"] + call.unclear,
        not_asked=out["not_asked"] + call.guests, more=more, apart=apart,
        missing=[] if apart else rows[:ROWS_MAX], missing_n=len(rows),
        unknown={"n": len(new), "proven": all(s.proven for s in new),
                 "list": [] if apart else [
                     {"mac": s.mac, "maker": maker(s.mac), "signal": signal_word(s.rssi),
                      "band": s.band}
                     for s in sorted(new, key=lambda s: s.mac)[:UNKNOWN_MAX]]},
        names={"both": _names([h for _s, h in call.both], lists, known, home,
                              [s.band for s, _h in call.both]),
               "unheard": _names([*call.spoken, *call.unheard], lists, known, home)})
    return out


def _row(s: Heard, device: Optional[Device], guess: str, place: str, asked: bool, now: bool
         ) -> Dict[str, Any]:
    ip = place or (device.ip if device else "")
    named = _named(device, ip, s.mac)
    label = describe(device.kind).label if device and device.kind != "unknown" else ""
    short, why = GUESS[guess] if guess or not asked else \
        ASKED_TWICE if s.then in (HERE, UNKNOWN) else ASKED_AGAIN
    return {"mac": s.mac, **named, "kind": "" if label == named["name"] else label, "ip": ip,
            "signal": signal_word(s.rssi), "now": now, "guess": guess, "short": short,
            "why": why, "band": s.band, "scan": bool(ip) and guess != "moved"
            and (device is None or device.here is not False)}


def _named(device: Optional[Device], ip: str, mac: str) -> Dict[str, str]:
    name = protocol.text(device.name, 200) if device else ""       # a device can say anything
    return {"key": device.key if device else mac.lower() or ip, "name": name or ip or mac}


def _names(hosts: List[Host], lists: Lists, known: Known, home: Home,
           where: Collection[str] = ()) -> List[Dict[str, str]]:
    """``where``: the band of each."""
    out = []
    for h, band in zip_longest(hosts, where, fillvalue=""):
        # Behind a repeater that answers for several, only the address tells them apart.
        alone = h.mac and h.mac not in lists.shared
        device = known.exact(h.mac) if alone else known.by_ip(h.ip)
        named = _named(device, h.ip, h.mac if alone else "")
        if device is None and h.mac and h.mac == home.router[1]:
            named["name"] = describe("router").label
        out.append({**named, "band": band} if band else named)
    return sorted(out, key=lambda n: (n["name"].lower(), n["key"]))[:ROWS_MAX]


def facts_in(record: Any) -> Optional[Dict[str, Any]]:
    """The facts of a stored record, None when that scan had nothing to compare. The file may
    be damaged or from another version: what does not fit is left out."""
    if not isinstance(record, dict):
        return None
    out = _nothing()
    for k in _NUMBERS:
        out[k] = protocol.whole(record.get(k))
        if out[k] is None:
            return None
    for k in _PARTS:
        out[k] = protocol.whole(record.get(k)) or 0
    said = {k: record[k] if isinstance(record.get(k), dict) else {}
            for k in ("listened", "unknown", "names", "asked")}
    by = said["listened"].get("by")
    out["listened"] = {"seconds": int(number(said["listened"].get("seconds"), 0)),
                       "by": by if isinstance(by, str) and by in EARS else ""}
    out["apart"], out["more"] = record.get("apart") is True, record.get("more") is True
    rows = record.get("missing")
    out["missing"] = [{**row, "now": False, "scan": raw.get("scan") is True}
                      for row, raw in zip(_rows(rows, _ROW), dicts(rows))]
    out["unknown"] = {"n": protocol.whole(said["unknown"].get("n")) or 0,
                      "proven": said["unknown"].get("proven") is True,
                      "list": _rows(said["unknown"].get("list"), ("mac", "maker", "signal",
                                                                  "band"), UNKNOWN_MAX)}
    out["bands"] = ears_words.of(record)
    out["names"] = {k: _rows(said["names"].get(k), ("key", "name", "band"))
                    for k in ("both", "unheard")}
    out["asked"] = {"n": protocol.whole(said["asked"].get("n")) or 0,
                    "left": protocol.whole(said["asked"].get("left")) or 0,
                    "back": _rows(said["asked"].get("back"), ("mac", "key", "name", "ip"))}
    return out


# --- what has become known since -----------------------------------------------------------
def _come(facts: Dict[str, Any], answered: Callable[[str], bool]) -> tuple:
    """``(the rows of those without an answer who have given one since, the facts without
    them)``."""
    unknown = facts["unknown"]
    came = [r for r in facts["missing"] if answered(r["mac"])]
    met = [r for r in unknown["list"] if answered(r["mac"])]
    return [*came, *met], {
        **facts, "overheard": facts["overheard"] - sum(r["guess"] == "overheard" for r in came),
        "missing": [r for r in facts["missing"] if r not in came],
        "missing_n": facts["missing_n"] - len(came),
        "unknown": {**unknown, "n": unknown["n"] - len(met),
                    "list": [r for r in unknown["list"] if r not in met]}}


def by_now(facts: Dict[str, Any], lists: Lists) -> Dict[str, Any]:
    """A record is written before the follow-up checks. Held against the final hosts of its run:
    who has become one with an answer did answer."""
    there = {h.mac: h.ip for h in lists.hosts if h.mac and h.answered}
    came, out = _come(facts, there.__contains__)
    asked = facts["asked"]
    back = [*asked["back"], *(
        {"mac": r["mac"], "key": r.get("key") or r["mac"].lower(),
         "name": r.get("name") or there[r["mac"]], "ip": there[r["mac"]]} for r in came)]
    return {**out, "answered": out["answered"] + len(came), "both": out["both"] + len(came),
            "asked": {**asked, "n": max(asked["n"], len(back)), "back": back}}


def up_to_date(facts: Dict[str, Any], known: Known, end: float) -> Dict[str, Any]:
    """The facts of a scan that ended at ``end``, with the names of today, and without those who
    have answered a later scan (of one device, for example): they are only counted."""
    def answered(mac: str) -> bool:
        device = known.exact(mac)
        return device is not None and device.answered is True and device.last_seen > end

    def named(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        devices = [known.by_key(r["key"]) for r in rows]
        return [{**r, "name": protocol.text(d.name, 200) or r["name"]} if d else r
                for r, d in zip(rows, devices)]

    came, out = _come(facts, answered)
    return {**out, "later_scan": len(came), "missing": named(out["missing"]),
            "names": {k: named(rows) for k, rows in out["names"].items()}}


def _rows(value: Any, keys: Collection[str], most: int = ROWS_MAX) -> List[Dict[str, str]]:
    return [{k: protocol.text(r.get(k), 200) for k in keys} for r in dicts(value)[:most]]


# --------------------------------------------------------------------------- #
# the words around them
# --------------------------------------------------------------------------- #
def finish(facts: Dict[str, Any], now: float, *, run: Optional[Mapping[str, Any]] = None,
           source: str = "", deaf: str = "", guarded: bool = False, running: bool = False,
           nobody_asked: bool = False) -> Dict[str, Any]:
    """The complete view, or record. ``run``: {id, at, end, workflow} of the scan it compares
    with. ``source``: whose ears, "live" or "scan". ``deaf``: why nobody listens now
    (:func:`not_now`). ``guarded``: the radio guard reports unknown devices already, so here is
    only their number. ``nobody_asked``: this run looked for no hosts, so only what was heard
    counts."""
    out = {**_nothing(), **facts}
    if nobody_asked:
        out = {**_nothing(), **{k: out[k] for k in ("heard", "listened", "bands", "more")}}
    if guarded:
        out["unknown"] = {**out["unknown"], "list": []}
    ended = number((run or {}).get("end")) or now
    headline, level = _headline(out, now - ended, source == "live", guarded, deaf)
    return {**out, "state": "ok", "why": deaf, "headline": headline, "level": level,
            "at": ended if source == "scan" else now, "run": dict(run) if run else None,
            "source": source, "running": running, "where": where(out["bands"]),
            "notes": _notes(out, guarded)}


def without(state: str, headline: str, why: str, now: float, level: str = "none",
            running: bool = False) -> Dict[str, Any]:
    """The view when there is no result to show, and the reason."""
    return {**_nothing(), "state": state, "why": why, "headline": headline, "level": level,
            "at": now, "run": None, "source": "", "running": running, "where": where({}),
            "notes": []}


def where(bands: Mapping[str, str]) -> str:
    """Where a device may be that answered and was not heard. Only a band that was listened to
    all the time is ruled out, not one that was searched for a moment."""
    out = ["a cable"] + [f"{name}\u00a0GHz" for name in ("2.4", "5") if name in (bands or {})
                         and bands[name] != ears_words.LISTENED]
    return " or ".join(out) if bands else "a cable or 5\u00a0GHz"


def _headline(v: Mapping[str, Any], age: float, live: bool, guarded: bool, deaf: str) -> tuple:
    heard, both, new = v["heard"], v["both"], v["unknown"]["n"]
    silent = v["missing_n"] + v["unmet"]
    if v["answered"] is None or heard is None:
        return "Nothing to compare", "none"
    if not heard:
        return "No device heard", "none"
    if v["apart"]:
        return "Most did not answer", "note"
    if new and not guarded and (live or age <= OLD_S):         # else that is old news
        return f"{new} unknown device{'s' if new > 1 else ''} heard", \
            "warn" if v["unknown"]["proven"] else "note"
    if age > OLD_S:
        return f"The scan is {int(age // DAY_S)} days old", "note"
    if silent:
        return f"{silent} heard, no\u00a0answer", "note"
    if both < heard:                       # the notes say why the others are not to blame
        return f"{both} of {heard} we heard answered", "none"
    if v["points"] == heard:
        return only_points(heard), "none"
    # Green is earned: somebody listens now, long enough, still hears the Wi-Fi, and the scan is
    # of today.
    sure = live and not deaf and v["listened"]["seconds"] >= LEARN_S and not v["more"] \
        and not v["hinted"] and -60 <= age <= DAY_S
    return "The one we heard answered" if heard == 1 else f"All {heard} we heard answered", \
        "good" if sure else "none"


def only_points(n: int) -> str:
    return "Only your router was heard" if n == 1 else "Only your access points were heard"


def _notes(v: Mapping[str, Any], guarded: bool) -> List[str]:
    """What else has to be said, small and without colour."""
    if v["answered"] is None or v["heard"] is None:
        return []

    def say(n: int, one: str, many: str) -> None:
        if n:
            out.append(one if n == 1 else f"{n} {many}")

    out: List[str] = []
    unheard, spoken = v["unheard"], v["only_spoken"]
    place = f"on {where(v['bands'])}, too far away, or quiet."
    talks = "" if not spoken else " Your router talks to it." if unheard == 1 else \
        f" Your router talks to {spoken} of them."
    say(unheard, f"1 answered, but was not heard: {place}{talks}",
        f"answered, but were not heard: {place}{talks}")
    say(v["unmet"], "1 did not answer. This was the first scan here, so it is not known yet.",
        "did not answer. This was the first scan here, so they are not known yet.")
    say(v["hinted"], "1 gave no answer; only your router was heard speaking to it.",
        "gave no answer; only your router was heard speaking to them.")
    say(v["later_scan"], "1 has answered a later scan.", "have answered a later scan.")
    if v["missing_n"] <= len(v["missing"]):            # else nobody can see which those are
        say(v["overheard"] - sum(r["guess"] == "overheard" for r in v["missing"]),
            "1 more was only overheard on the network: it did not answer.",
            "more were only overheard on the network: they did not answer.")
    say(v["not_asked"], "1 was not asked: on another Wi-Fi of yours, or outside this scan.",
        "were not asked: on another Wi-Fi of yours, or outside this scan.")
    say(v["since_run"], "1 was perhaps not here when the scan asked.",
        "were perhaps not here when the scan asked.")
    say(v["private"], "1 uses a made-up address, as phones do.",
        "use made-up addresses, as phones do.")
    say(v["behind"], "1 behind your repeater cannot be told apart.",
        "behind your repeater cannot be told apart.")
    say(v["unknown"]["n"] if guarded else 0, "1 unknown device: see Radio guard.",
        "unknown devices: see Radio guard.")
    say(v["asked"]["left"], f"1 was not asked again: {ASK_MAX} at most in one scan.",
        f"were not asked again: {ASK_MAX} at most in one scan.")
    if v["more"]:
        out.append("There may be more devices than the board can list."
                   if v["bands"]["5"] == ears_words.NONE else
                   "There may be more devices than can be listed.")
    out.append("This appliance itself is not counted.")
    return out


def unknown_why(n: int, proven: bool) -> str:
    """The sentence about ``n`` unknown devices. ``proven``: all of them sent encrypted data, so
    they are really connected."""
    if n == 1:
        return "No saved scan has found it. " + (
            "If it is not yours, change the Wi-Fi password." if proven else
            "It talks to your access point, but it is not known whether it got in.")
    return "No saved scan has found them. " + (
        "If they are not yours, change the Wi-Fi password." if proven else
        "They talk to your access point, but it is not known whether they got in.") + (
        " So many at once: somebody may be making them up." if n > CROWD else "")


def not_now(why: str, installed: bool) -> str:
    """The small sentence under a result: why it says nothing about now."""
    return f"{why} So it is not known who is here now." if installed else \
        "Needs the radio addition on the board to say who is here now."


# --- why there is nothing to show: (state, headline, sentence, level) ---------------------
READING = ("waiting", "Reading", "The saved scans are being read.", "none")
NOT_CALLED = ("waiting", "Not called yet",
              "A roll call listens to your Wi-Fi and asks who is here.", "none")
NOT_READABLE = ("unavailable", "Scan not readable",
                "The saved scan cannot be read. A new roll call replaces it.", "note")
SWITCHED_OFF = ("off", "Switched off", "Listening all day is switched off in the settings.",
                "none")
NOT_LISTENING = ("waiting", "Waiting", "The board is not listening at the moment.", "none")
NOT_KNOWN = ("waiting", "Your Wi-Fi is not known", "The box does not know your Wi-Fi yet.",
             "none")


# --- the same under a result: for not_now -------------------------------------------------
NO_ROUTER = "Your router has not been heard for a while."
NO_DEVICE = "No device of yours has been heard for a while."
NOT_LONG = "The board has listened for less than 10 minutes."
NOT_LONG_5 = "The stick for 5\u00a0GHz has listened for less than 10 minutes."


def half_quiet(band: str) -> str:
    return f"Your router has not been heard on {band}\u00a0GHz for a while."


def only_on(band: str, why: str) -> str:
    """The other ear is deaf. ``why``: its reason."""
    return f"{why} So now only {band}\u00a0GHz is heard."


def learning(since: float) -> tuple:
    at = time.strftime("%H:%M", time.localtime(since))
    return "learning", f"Listening since {at}", "After 10 minutes it says who is here.", "none"


def other_channel(board: Optional[int], own: Optional[int]) -> tuple:
    return ("unavailable", "Other Wi-Fi channel", f"The board listens on channel {board}, "
            f"your network is on {f'channel {own}' if own else 'another one'}.", "note")


# --------------------------------------------------------------------------- #
# times
# --------------------------------------------------------------------------- #
def spell(seconds: float) -> str:
    """"9 s" under two minutes, "12 min", "2 h 25 min"."""
    s = int(seconds)
    if s < 120:
        return f"{s} s"
    hours, minutes = s // 3600, s // 60 % 60
    return f"{minutes} min" if not hours else f"{hours} h {minutes} min" if minutes else \
        f"{hours} h"


def heard_for(listened: Mapping[str, Any]) -> str:
    """How long somebody listened on the own channel. The adapter's time is partly calculated,
    so it is "about". "not known" for a run that does not say."""
    if listened["seconds"] <= 0:
        return "not known"
    return ("" if listened["by"] == "board" else "about ") + spell(listened["seconds"])


__all__ = ["APART", "ASKED_TWICE", "EARS", "GUESS", "LEARN_S", "NEVER", "RUNNING", "by_now",
           "facts_in", "facts_of", "finish", "half_quiet", "heard_for", "not_now",
           "only_on", "only_points", "spell", "unknown_why", "up_to_date", "where", "without"]
