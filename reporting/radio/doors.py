# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Side doors in the report: hotspots that devices of the owner opened, as this scan heard them.

The sentences come ready-made from the record (``core.radio.doors_words``) and stay as they
were written; only the column with the devices shows the name that each one has today."""
from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Mapping, Optional, Tuple

from core import ears_words
from core.radio import doors_words as words
from core.radio.words import signal_word

_MISSING = ("Missing here: hotspots on 5 GHz, those too weak or closed at that moment, and those "
            "of devices that no scan has ever found.")
_MISSING_BOTH = _MISSING.replace("hotspots on 5 GHz, those too weak", "hotspots too weak")
_SEARCHED = "Where Sentinel only looks for networks, it hears hotspots, but not who uses them."
_NO_PASSWORD = "Nobody tried a password."
LIMITS = (_MISSING, _MISSING_BOTH, _SEARCHED, _NO_PASSWORD)    # the same everywhere: together.py
_LOCK = {True: "none", False: "asks for one", None: "not known"}


def view(data: dict, run: dict, extra: dict) -> Optional[dict]:
    checked, doors, names = data.get("checked"), data.get("doors") or [], extra["names"]
    if not checked:
        return {"lead": f"Not checked in this scan. {data.get('why', '')}"}
    notes, facts, point = _what_to_do(doors, names), [], data.get("unknown_point")
    others = data.get("others") or 0
    if point:
        notes.append(f"{words.question(point['count'])} Answer it in the dashboard, page Radio.")
        facts.append(("Is this yours?", ", ".join(filter(None, (
            f"“{point['ssid']}”" if point.get("ssid") else "",
            words.channel_words(point["channel"]) if point.get("channel") else "",
            point["bssid"])))))
    told = len({d["bssid"] for d in doors if d["kind"] == "elsewhere"}) + bool(point)
    return {"lead": _lead(data, checked, doors),
            "facts": [_how(checked),
                      ("Compared with", _compared(data)),
                      ("Networks heard", _networks(checked, others)), *facts],
            "columns": ["Device", "What was heard", "Password", "Signal", "Heard", "In scans",
                        "How we know"],
            "rows": [_row(d, names) for d in doors],
            "notes": [*notes, *_limits(checked), _NO_PASSWORD,
                      f"Other networks nearby, not listed: {max(0, others - told)}."]}


def _how(checked: Mapping) -> Tuple[str, str]:
    said = words.how(checked)
    for verb in ("Listened", "Looked"):
        if said.startswith(verb):
            return verb, said.removeprefix(verb).strip().removeprefix("for ")
    return "How", said


def _limits(checked: Mapping) -> List[str]:
    """What this look could not hear, by the bands that it was on."""
    state = ears_words.of(checked)
    return [_MISSING if state["5"] == ears_words.NONE else _MISSING_BOTH,
            *([_SEARCHED] if ears_words.SEARCHED in state.values() else [])]


def _lead(data: Mapping, checked: Mapping, doors: List[dict]) -> str:
    # Somebody else's Wi-Fi is a weak sign; it leads only when there is nothing else.
    first = [d for d in doors if d["kind"] == "hotspot"] or doors
    if len(first) == 1:
        return f"{first[0]['title']}. {first[0]['means']}"
    if first:
        return f"{words.headline(first)}, the worst first. {first[0]['title']}. " \
               f"{first[0]['means']}"
    if data.get("state") != "ok":                # no address book to compare with
        return data.get("why", "")
    if not checked["networks"]:
        return "This scan heard no Wi-Fi at all, so it says nothing about side doors." + (
            " Unplug the USB adapter and plug it in again."
            if ears_words.LISTENED in ears_words.of(checked).values() else "")
    return " ".join(filter(None, (words.none_words(checked, data["known"]), data.get("why"))))


def _compared(data: Mapping) -> str:
    known, without = data.get("known") or 0, data.get("no_mac") or 0
    said = f"{known} known device{'' if known == 1 else 's'}"
    return f"{said}; {without} more {'has' if without == 1 else 'have'} no known radio " \
           "address" if without else said


def _networks(checked: Mapping, others: int) -> str:
    return f"{checked['networks']}, {others} of them not known as yours" if others \
        else str(checked["networks"])


def _name(door: Mapping, names: Mapping[str, str]) -> str:
    device = door["device"]
    return words.cut(names.get(device["key"]) or device["name"]) if device \
        else " or ".join(door["one_of"])


def _row(door: Mapping, names: Mapping[str, str]) -> list:
    said = f"“{door['ssid']}”" if door["ssid"] else "with a hidden name"
    what = f"own hotspot {said}" if door["kind"] == "hotspot" else f"on the Wi-Fi {said}"
    if door["channel"]:
        what += f", {words.channel_words(door['channel'])}"
    if door["guests"]:
        what += f". {door['guests']}"
    rssi, who = door["rssi"], _name(door, names)
    if door["device"] and not words.certain(door):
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
