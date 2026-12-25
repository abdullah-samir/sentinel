# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Side doors in the report: hotspots that devices of the owner opened, as this scan heard them.

The sentences come ready-made from the record (``core.radio.doors_words``) and stay as they
were written; only the column with the devices shows the name that each one has today."""
from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Mapping, Optional

from core.radio import doors_words as words
from core.radio.words import signal_word

LIMITS = ("Missing here: hotspots on 5 GHz, those too weak or closed at that moment, and those "
          "of devices that no scan has ever found.")
_LOCK = {True: "none", False: "asks for one", None: "not known"}


def view(data: dict, run: dict, extra: dict) -> Optional[dict]:
    checked, doors, names = data.get("checked"), data.get("doors") or [], extra["names"]
    if not checked:
        return {"lead": f"Not checked in this scan. {data.get('why', '')}"}
    notes = _what_to_do(doors, names)
    if data.get("unknown_point"):
        notes.append(words.question(data["unknown_point"]["count"]))
    return {"lead": _lead(data, checked, doors),
            "facts": [("Listened", words.listening(checked).strip().removeprefix("for ")),
                      ("Compared with", _compared(data)),
                      ("Networks heard", _networks(checked, data.get("others") or 0))],
            "columns": ["Device", "What was heard", "Password", "Signal", "Heard", "In scans",
                        "Why yours"],
            "rows": [_row(d, names) for d in doors],
            "notes": [*notes, LIMITS, "Nobody tried a password.",
                      f"Hotspots of others are not listed: {data.get('others') or 0}."]}


def _lead(data: Mapping, checked: Mapping, doors: List[dict]) -> str:
    # Somebody else's Wi-Fi is a weak sign; it leads only when there is nothing else.
    first = [d for d in doors if d["kind"] == "hotspot"] or doors
    if len(first) == 1:
        return f"{first[0]['title']}. {first[0]['means']}"
    if first:
        return f"{words.headline(first)}, the worst first."
    if data.get("state") != "ok":                # no address book to compare with
        return data.get("why", "")
    if not checked["networks"]:
        return "This scan heard no Wi-Fi at all, so it says nothing about side doors. Unplug " \
               "the USB adapter and plug it in again."
    return " ".join(filter(None, (words.none_words(checked, data["known"]), data.get("why"))))


def _compared(data: Mapping) -> str:
    known, without = data.get("known") or 0, data.get("no_mac") or 0
    said = f"{known} known device{'' if known == 1 else 's'}"
    return f"{said}; {without} more {'has' if without == 1 else 'have'} no known radio " \
           "address" if without else said


def _networks(checked: Mapping, others: int) -> str:
    return f"{checked['networks']}, {others} of them not yours" if others \
        else str(checked["networks"])


def _name(door: Mapping, names: Mapping[str, str]) -> str:
    device = door["device"]
    return words.cut(names.get(device["key"]) or device["name"]) if device \
        else " or ".join(door["one_of"])


def _row(door: Mapping, names: Mapping[str, str]) -> list:
    said = f"“{door['ssid']}”" if door["ssid"] else "with a hidden name"
    what = f"own hotspot {said}" if door["kind"] == "hotspot" else f"on the Wi-Fi {said}"
    if door["channel"]:
        what += f", channel {door['channel']}"
    if door["guests"]:
        what += f". {door['guests']}"
    rssi, certain = door["rssi"], door["sure"] or door["where"] == "beside"
    who = _name(door, names)
    if door["kind"] == "hotspot" and door["device"] and not certain:
        who = f"Probably {who}"
    heard = _when(door["last"]) + (
        f", first on {_when(door['first'], '%b %Y')}" if door["seen"] > 1 else "")
    return [who, what, _LOCK[door["open"]], f"{signal_word(rssi)} ({rssi} dBm)" if rssi else "",
            heard, f"{door['seen']} of {door['looks']}", door["why"]]


def _when(at: float, how: str = "%b %Y, %H:%M") -> str:
    then = datetime.fromtimestamp(at)
    return f"{then.day} {then:{how}}"


def _what_to_do(doors: List[dict], names: Mapping[str, str]) -> List[str]:
    """Every different advice once, with the devices that it is for."""
    advice: Dict[str, List[str]] = {}
    for d in doors:
        advice.setdefault(d["todo"], []).append(_name(d, names))
    return [f"What to do with {', '.join(dict.fromkeys(who))}: {todo}"
            for todo, who in advice.items()]
