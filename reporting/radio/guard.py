# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Radio guard in the report: what the board heard between the scan before and this one.

The hours come first, because "no new device" is worth as much as the time somebody listened.
Devices of the household are a number only: a list with times would be a diary of who was at
home. What nobody could judge is called "not judged", never "none".
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple

from core import ears_words
from core.device_kinds import called
from core.oui import mac_key
from core.radio import guard_run, guard_words as words
from core.radio.files import number
from core.schema import host_assets

COLUMNS = ["New device", "Address", "First heard", "Connected", "Found by this scan"]


def small_print(*heard: str) -> str:
    return f"{words.not_heard(heard)} {words.ONLY_LISTENS}"


SMALL_PRINT = small_print("2.4")
BASIC = ("Needs the radio addition on the board: without it the box counts hours, but cannot say "
         "who is on the Wi-Fi.")
# The same in every report: together.py.
LIMITS = (SMALL_PRINT, small_print("2.4", "5"), small_print("5"))


def view(data: dict, run: dict, extra: dict) -> dict:
    listened, window = number(data.get("heard_s"), 0.0), number(data.get("window_s"), 0.0)
    gaps, new = _gaps(data), _new(data, run, extra)
    # Counted in the record are those that nobody had found when the guard's step ran. A later
    # step of the same scan may have found one since.
    later = sum(1 for n in new if n["ip"] and not n["then"])
    unknown = max(0, int(number(data.get("new_n"), 0)) - later)
    attacks = data["attacks"] if isinstance(data.get("attacks"), list) else None
    said = [_listened(data, listened, window, gaps),
            *_what(data, listened, new, unknown, attacks),
            *_rest(data, listened, window, gaps)]
    counts = data["counts"] if isinstance(data.get("counts"), dict) else {}
    _headline, level = guard_run.headline({
        "attacks": attacks, "new_n": unknown, "heard_s": listened, "window_s": window,
        "noticed_s": number(data.get("noticed_s")), "counts": counts,
        "mode": data.get("mode"), "learning": data.get("learning")})
    full = data.get("mode") == "full"
    return {
        "level": level, "lead": " ".join(said[:3]),
        "facts": [("Listened", _share(listened, window)), ("Gaps", _gap_words(
            gaps, window - listened)), ("Channel", _channel(data)), *_on_5(data, window),
            *_people(data, counts),
            ("Attacks", _attack_words(attacks))],
        "columns": COLUMNS if new else [],
        "rows": [[n["name"], n["mac"], _at(n["first"]), "yes" if n["joined"] else "not known",
                  n["ip"] or "no"] for n in new],
        "notes": [*said[3:], f"Only the last {words.length(window)} are kept."
                  if data.get("cut") is True else "", small_print(*_bands(data)) if full
                  else BASIC]}


def _bands(data: dict) -> List[str]:
    """Where somebody listened. When nobody did, the words are those for the board."""
    return [b for b, done in ears_words.of(data).items() if done == ears_words.LISTENED] or ["2.4"]


def _ear(data: dict) -> str:
    return "the stick for 5 GHz" if _bands(data) == ["5"] else "the sensor board"


# --------------------------------------------------------------------------- #
# the sentences on top
# --------------------------------------------------------------------------- #
def _listened(data: dict, listened: float, window: float, gaps: List[dict]) -> str:
    """Scans without the guard's step may lie between: the time counts from the last with it."""
    since = _at(data.get("since"))
    if window < 60:
        return "The radio guard has only just begun to listen." if data.get("first") is True \
            else "The last scan with the radio guard was less than a minute ago."
    if listened < 1:
        worst = _longest(gaps)
        why = "" if worst is None else " The dashboard was not running, and the radio guard " \
            "runs in it." if worst["why"] == "engine" else f" {worst['words']}"
        return f"Since {since} {_ear(data)} did not listen to your Wi-Fi.{why}"
    long = f"all {words.length(window)}" if listened >= window else \
        f"{words.length(listened)} of {words.length(window)}"
    if data.get("first") is True:
        return ("This is the first scan with the radio guard. It has listened to your Wi-Fi for "
                f"{long}, since {since}.")
    if data.get("cut") is True:
        return f"Before this scan {_ear(data)} listened to your Wi-Fi for {long}."
    return (f"Since the last scan with the radio guard ({since}) {_ear(data)} listened to "
            f"your Wi-Fi for {long}.")


def _what(data: dict, listened: float, new: List[dict], unknown: int,
          attacks: Optional[list]) -> List[str]:
    """New devices and attacks. "None" is only said when somebody listened and could judge."""
    if attacks:
        hit = (f"{words.many(len(attacks), 'attack')} in the name of your access point "
               f"{'was' if len(attacks) == 1 else 'were'} proven")
    else:
        hit = "no attack was proven" if attacks is not None and listened >= 1 else ""
    noticed, many = number(data.get("noticed_s")), guard_run.at_least(data)
    if unknown:
        who = f"{many}{words.many(unknown, 'unknown device')} " \
              f"{'was' if unknown == 1 else 'were'} heard"
    elif new:
        who = f"{many}{words.many(len(new), 'new device')} " + (
            "was heard and found by this scan" if len(new) == 1 else
            "were heard and found by this scan")
    elif many:
        who = "Many new devices were heard at once"
    elif listened < 1:
        who = ""
    elif data.get("mode") != "full":
        return [*([f"{hit}."] if attacks else []), "It listened for attacks only: naming devices "
                "needs the radio addition on the board."]
    elif data.get("learning") is True:
        return [*([f"{hit}."] if attacks else []),
                "It is still learning who belongs here, so it calls nothing new yet."]
    elif noticed is not None and noticed < 60:
        who = "New devices could not be noticed in that time"
    else:
        who = "No new device with a fixed address was heard"
    both = ", and ".join(t for t in (who, hit) if t)
    if noticed is not None and noticed >= 60:
        both = (f"New devices could be noticed in {words.length(noticed)} of it only: "
                f"{both[0].lower()}{both[1:]}")
    return [f"{both[0].upper()}{both[1:]}."] if both else []


def _rest(data: dict, listened: float, window: float, gaps: List[dict]) -> List[str]:
    if listened < 1:
        return []
    last = gaps[0] if gaps else None                    # the newest one comes first
    if last and last["why"] == "engine" and last["to"] >= number(data.get("until"), 0.0) - 1:
        return [f"The dashboard was stopped ({_at(last['from'])}); since then nobody listened."]
    return ["What happened in the rest is not known."] if listened < window / 2 else []


# --------------------------------------------------------------------------- #
# the facts
# --------------------------------------------------------------------------- #
def _share(listened: float, window: float) -> str:
    if window < 1:
        return ""
    share = 100 if listened >= window else min(99, int(100 * listened / window))
    return f"{words.length(listened)} of {words.length(window)} ({share}%)"


def _gap_words(gaps: List[dict], missing: float) -> str:
    """The record has room for 20 gaps, and for fewer in a day full of attacks."""
    worst = _longest(gaps)
    if worst is None:
        return f"{words.length(missing)} in all" if missing >= 60 else "none"
    more = missing - sum(g["to"] - g["from"] for g in gaps) >= 60
    return (f"{'at least ' if more else ''}{len(gaps)}, "
            f"{'the longest ' if len(gaps) > 1 else ''}{words.length(worst['to'] - worst['from'])}"
            f": {worst['words'].rstrip('.')}")


def _on_5(data: dict, window: float) -> List[Tuple[str, str]]:
    """Nothing about a stick that has never been there, or when it is the only ear."""
    far = data.get("far")
    if not isinstance(far, dict) or _bands(data) == ["5"]:
        return []
    listened, gaps = number(far.get("heard_s"), 0.0), _gaps(far, "5")
    channel = number(far.get("channel"))
    said = [_share(listened, window)] if listened else ["not listened"]
    if channel is not None:
        said.append(f"channel {int(channel)}")
    if gaps:
        said.append(f"gaps: {_gap_words(gaps, window - listened)}")
    return [("On 5 GHz", ", ".join(s for s in said if s))]


def _channel(data: dict) -> str:
    channel, net = number(data.get("channel")), str(data.get("net") or "")
    return "" if channel is None else f"{int(channel)}" + (f" ({net})" if net else "")


def _people(data: dict, counts: dict) -> List[Tuple[str, str]]:
    now, hidden, others = (number(counts.get(k)) for k in ("now", "hidden", "others"))
    if now is None:
        why = str(data.get("why") or "")
        return [("Devices heard now", f"not known. {why}")] \
            if why and data.get("live") is True and data.get("mode") == "full" else []
    return [("Devices heard now", "none" if now < 1 else f"at least {int(now)}" + (
        f", {int(hidden)} of them {'hides its' if hidden == 1 else 'hide their'} address"
        if hidden else "")),
        ("Others nearby", "" if others is None else words.neighbours(int(others)))]


def _attack_words(attacks: Optional[list]) -> str:
    if attacks is None:
        return "not judged"
    when = [_at(a.get("first")) for a in attacks if isinstance(a, dict)]
    return f"{len(attacks)}: {', '.join(when)}" if attacks else "none proven"


# --------------------------------------------------------------------------- #
# reading the record: it may be old, damaged or from another version
# --------------------------------------------------------------------------- #
def _gaps(data: dict, band: str = "2.4") -> List[dict]:
    """The gaps of the record, the newest first."""
    out = []
    for g in data["gaps"] if isinstance(data.get("gaps"), list) else ():
        start, end = (number(g.get("from")), number(g.get("to"))) if isinstance(g, dict) \
            else (None, None)
        if start is not None and end is not None and end > start:
            why = str(g.get("why") or "")
            out.append({"from": start, "to": end, "why": why,
                        "words": words.gap(why, band)})
    return out


def _longest(gaps: List[dict]) -> Optional[dict]:
    return max(gaps, key=lambda g: g["to"] - g["from"], default=None)


def _new(data: dict, run: dict, extra: dict) -> List[dict]:
    """The new devices, held once more against the hosts that the scan has in the end."""
    names = extra.get("names") if isinstance(extra.get("names"), dict) else {}
    hosts: Dict[str, str] = {}
    for a in host_assets(run):
        if isinstance(a, dict) and mac_key(a.get("mac")):
            hosts.setdefault(mac_key(a["mac"]), str(a.get("ip") or ""))
    out = []
    for n in data["new"] if isinstance(data.get("new"), list) else ():
        mac = mac_key(n.get("mac")) if isinstance(n, dict) else ""
        if mac:
            then = str(n.get("ip") or "")
            out.append({"mac": mac, "first": n.get("first"), "joined": n.get("joined") is True,
                        "then": then, "ip": then or hosts.get(mac, ""),
                        "name": names.get(mac.lower())
                        or called("unknown", str(n.get("maker") or ""))})
    return out


def _at(value: Any) -> str:
    """"25 Dec 10:09", in the time zone of this appliance."""
    at = number(value)
    try:
        return "an unknown time" if at is None else time.strftime("%-d %b %H:%M",
                                                                  time.localtime(at))
    except (OverflowError, ValueError, OSError):
        return "an unknown time"
