# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The block "Wi-Fi alarms" of a report: were the disconnect alarms of this scan an attack, or
did the own router send those messages itself?

The record is written by ``blue.esp_sensor`` (``stats["radio"]["proof"]``). It holds what the
board and Kismet saw of the messages, already judged; here it only becomes sentences. What was
not checked is never called normal, and "no alarm" stands beside how long the board listened.
"""
from __future__ import annotations

import re
from typing import Any, List, Mapping, Optional, Tuple

from core.radio import proof_words, protocol, verdicts
from core.radio.files import number
from core.radio.proof_words import YOUR_POINT, YOUR_ROUTER, lasted, stamp

COLUMNS = ["When", "What", "In the name of", "Alarms", "Does it fit your router?"]
NOTES = ("An attack is only named when at least two signs do not fit your router.",
         "The board hears one channel from one place. A careful attacker can copy the numbers.",
         "This check was tried only with made-up messages, never with a real attack.")
BOTH_EARS = ("The board hears one channel from one place, and so does the stick for 5 GHz. A "
             "careful attacker can copy the numbers.")
# The same in every report: together.py.
LIMITS, COMMON = (*NOTES[:2], BOTH_EARS), NOTES[2:]
WITH_ADDITION = ("Needs the radio addition on the board: then alarms are checked, also "
                 "between scans.")


def view(data: Mapping[str, Any], run: Mapping[str, Any], extra: Optional[dict] = None) -> dict:
    cases = verdicts.cases(data.get("cases"))
    rows = _rows(data.get("rows"))
    until = number(data.get("until"), 0.0)
    why, more = str(data.get("why") or ""), protocol.whole(data.get("more")) or 0
    return {"title": "Wi-Fi alarms", "level": data.get("level"),
            "lead": _lead(data, cases, rows, until), "facts": _facts(data, rows),
            "columns": COLUMNS if cases else [],
            "rows": [_row(c, until) for c in cases],
            "notes": [f"{_count(more, 'more case')} not listed here." if more else "",
                      *_unchecked(data, rows), NOTES[0],
                      BOTH_EARS if verdicts.far(data.get("far")) else NOTES[1], NOTES[2],
                      WITH_ADDITION if why == proof_words.NEEDS_ADDITION else why]}


def _rows(value: Any) -> List[dict]:
    """Who the alarms name, without what is not as it should be."""
    return [r for r in value if isinstance(r, dict) and protocol.whole(r.get("alarms"), 1)
            and isinstance(r.get("source"), str) and isinstance(r.get("verdict"), str)] \
        if isinstance(value, list) else []


# --------------------------------------------------------------------------- #
# the one to three sentences at the top
# --------------------------------------------------------------------------- #
def _lead(data: Mapping[str, Any], cases: List[dict], rows: List[dict], until: float) -> str:
    case = verdicts.leading(cases, rows)
    if case is not None:
        if case["kind"] == "disconnect" and case["verdict"] == verdicts.ATTACK:
            return _attack([c for c in cases if c["kind"] == "disconnect"
                            and c["verdict"] == verdicts.ATTACK], until)
        return _second(case) if case["kind"] == "second" else \
            _gone(case, until) if case["kind"] == "gone" else case["words"]
    alarms = _count(sum(r["alarms"] for r in rows), "alarm")
    several = sum(1 for r in rows if r.get("source")) > 1
    who = "access points" if several else "router"
    sent = verdicts.sent_by(rows)
    if sent == verdicts.ATTACK:
        return ("Probably somebody nearby sent disconnect messages in the name of your router. "
                "Who or where it was, the box cannot say.")
    if sent == verdicts.OWN:
        return (f"The board raised {alarms} during this scan. The recorded messages show that "
                f"your own {who} sent them. That is normal.")
    if sent == "partly":
        return (f"The board raised {alarms} during this scan. The messages that were checked "
                f"came from your own {who}. Not all were checked.")
    if sent == "probably":
        them = "They send such messages themselves" if several else \
            "It sends such messages itself"
        return (f"The board raised {alarms} in the name of your own {who}. {them}, so this is "
                "probably normal, but it is not proven.")
    if sent:
        return (f"The board raised {alarms} without the name of a sender. It only counts such "
                "messages, so nobody can say who sent them.")
    return _quiet(data)


def _attack(attacks: List[dict], until: float) -> str:
    case = max(attacks, key=lambda c: c["last"])
    when = f"{_at(case['first'], until)} for {_long(case['last'] - case['first'])}"
    when = when if len(attacks) == 1 else f"{len(attacks)} times, the last time {when}"
    numbers = next((re.search(r"(\d+) of (\d+)", s["short"]) for s in case["signs"]
                    if s.get("key") == "numbers" and s.get("fits") is False), None)
    odd = f"{int(numbers[2]) - int(numbers[1])} of {numbers[2]}" if numbers else "The"
    return (f"Probably somebody nearby threw devices off your Wi-Fi {when}, in the name of "
            f"{_whose(case)}. {odd} recorded messages do not fit it. Who or where it was, the "
            "box cannot say.")


def _second(case: dict) -> str:
    if case["level"] == "note":                    # beside an own one, or used by many
        return case["words"]
    if case["verdict"] == verdicts.ATTACK:         # it wants no password, or it is a copy
        return f"{case['words']} Look who set it up."
    return ("An access point that is not known as yours uses the name of your Wi-Fi. If you did "
            "not set it up, look who did.")


def _gone(case: dict, until: float) -> str:
    if case["level"] == "note" and case.get("on") is True:      # only this one, not the Wi-Fi
        return case["words"]
    if case.get("on") is not True:                 # its words say how it came back, if it did
        long = f", for {_long(case['last'] - case['first'])}" if "is back" in case["words"] else ""
        return f"{case['words']} That was {_at(case['first'], until)}{long}."
    who = _whose(case)
    disturbed = any(s.get("key") == "jam" and s["short"].endswith("yes") for s in case["signs"])
    return f"{who[:1].upper()}{who[1:]} was not heard any more from " \
        f"{stamp(case['first'], until)} on. " + (
        "Something disturbed the Wi-Fi, so the box cannot say whether it was switched off."
        if disturbed else "It was probably switched off, or it used another channel.")


def _quiet(data: Mapping[str, Any]) -> str:
    heard, channel = _listened(data)
    own = protocol.channel(data.get("own_channel"))
    alone = _alone(data)
    if heard <= 0:
        return "Nothing can be said about attacks: the sensor board was not heard."
    if own and channel and own != channel:
        return (f"Nothing can be said about attacks: your Wi-Fi is on channel {own}, and the "
                f"board listened only on channel {channel}.")
    said = "The only alarms about your Wi-Fi came because two access points of yours share one " \
        "name. That is normal." if data.get("twins") else \
        "No alarm in the name of your router was raised while this scan ran."
    others = data.get("others") if isinstance(data.get("others"), dict) else {}
    devices = protocol.whole(others.get("devices")) or 0
    if devices:
        said += f" {devices:,} came in the name of your own devices. " \
            f"{'It was' if devices == 1 else 'They were'} not checked."
    return f"{said} The {'stick for 5 GHz' if alone else 'board'} listened for {_long(heard)}" \
        f"{f', on channel {channel} only' if channel else ''}."


def _listened(data: Mapping[str, Any]) -> Tuple[float, Optional[int]]:
    """By the board, or on a box without one by the stick."""
    alone = _alone(data)
    return number(data.get("heard_s"), 0.0), alone["channel"] if alone else \
        protocol.channel(data.get("channel"))


def _alone(data: Mapping[str, Any]) -> Optional[dict]:
    far = verdicts.far(data.get("far"))
    return far if far and far["alone"] else None


def _on_5(data: Mapping[str, Any]) -> str:
    far = verdicts.far(data.get("far"))
    if not far or far["alone"]:
        return ""
    if far["heard_s"] < 1:
        return "not listened"
    return _long(far["heard_s"]) + (f", on channel {far['channel']}" if far["channel"] else "") \
        + (". It still learns, so nothing there was an alarm" if far["learning"] else "")


def _whose(case: dict) -> str:
    return YOUR_POINT if YOUR_POINT in case["words"].lower() else YOUR_ROUTER


# --------------------------------------------------------------------------- #
# facts, table, notes
# --------------------------------------------------------------------------- #
def _facts(data: Mapping[str, Any], rows: List[dict]) -> List[tuple]:
    heard, channel = _listened(data)
    others = data.get("others") if isinstance(data.get("others"), dict) else {}
    twins = number(data.get("twins"), 0)
    return [("Listened", _long(heard) + (f", on channel {channel}" if channel else "")
             if heard > 0 else "not heard"),
            ("On 5 GHz", _on_5(data)),
            ("Alarms", f"{sum(r['alarms'] for r in rows):,}"),
            ("Two of yours share a name", _count(twins, "alarm") if twins else ""),
            ("Checked", _checked(data, rows) if rows else ""),
            ("In the name of your devices", others.get("devices") or ""),
            ("Other networks", others.get("networks") or "")]


def _checked(data: Mapping[str, Any], rows: List[dict]) -> str:
    """How often somebody looked at the messages themselves, whatever came of it."""
    checks = sum(r.get("checks") or 0 for r in rows)
    out = [f"{checks:,} times, by the board" if checks != 1 else "once, by the board"] \
        if checks else []
    kismet = data.get("kismet") if isinstance(data.get("kismet"), dict) else {}
    if any(r.get("source") in kismet or r.get("by") in ("Kismet", "both") for r in rows):
        seconds = _recorded(data)
        out.append("Kismet's recording" + (f", {seconds}" if seconds else ""))
    return "; ".join(out) or "never"


def _recorded(data: Mapping[str, Any]) -> str:
    rec = data.get("recorded") if isinstance(data.get("recorded"), dict) else {}
    begun, ended = number(rec.get("from"), 0.0), number(rec.get("to"), 0.0)
    return f"{round(ended - begun)} s" if ended > begun else ""


def _unchecked(data: Mapping[str, Any], rows: List[dict]) -> List[str]:
    """How much of what is called normal nobody has looked at."""
    own = [r for r in rows if r.get("verdict") == verdicts.OWN and r.get("source")]
    out = []
    if any(r.get("by") == "Kismet" for r in own):
        seconds = _recorded(data)
        out.append("Kismet recorded only a part of the scan" + (f", {seconds}" if seconds else "")
                   + ". Alarms outside of it were not checked.")
    missed = sum((r.get("stretches") or 0) - (r.get("covered") or 0) for r in own
                 if r.get("by") != "Kismet")
    if missed > 0:
        stretches = sum(r.get("stretches") or 0 for r in own if r.get("by") != "Kismet")
        out.append(f"In {missed} of {stretches} ten-minute stretches with alarms the board "
                   "checked none.")
    return out


def _row(case: dict, until: float) -> list:
    when = f"since {stamp(case['first'], until)}" if case.get("on") is True else \
        f"{stamp(case['first'], until)}, {lasted(case['last'] - case['first'])}"
    what = case["title"]
    if case["kind"] == "second" and case["source"]:
        what += f", address {case['source']}"
    if case.get("band") == "5":
        what += ", on 5 GHz"
    odd = [s["short"][:1].lower() + s["short"][1:] for s in case["signs"]
           if s.get("fits") is False]
    fits = "no: " + "; ".join(odd) if odd else \
        "yes" if any(s.get("fits") is True for s in case["signs"]) else "not known"
    return [when, what, case["name"], f"{case['count']:,}" if case["count"] else "",
            fits if case["kind"] in ("disconnect", "second") else ""]


# --------------------------------------------------------------------------- #
# numbers and times in a sentence
# --------------------------------------------------------------------------- #
def _count(n: int, what: str) -> str:
    return f"{n:,} {what}{'' if n == 1 else 's'}"


def _long(seconds: float) -> str:
    """"40 seconds", "14 minutes", "2 hours 5 minutes"."""
    seconds = max(1, int(seconds))
    if seconds < 60:
        return _count(seconds, "second")
    hours, minutes = divmod(seconds // 60, 60)
    return " ".join(_count(n, what) for n, what in ((hours, "hour"), (minutes, "minute")) if n)


def _at(epoch: float, until: float) -> str:
    said = stamp(epoch, until)
    return f"at {said}" if said[:1].isdigit() and ":" in said else f"on {said}"
