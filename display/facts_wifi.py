# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The Pi's own Wi-Fi: what it is connected to, which saved networks are in reach, and how a
change to another one goes.

The provisioning service knows all of this, because only it may change the network
(core/wifi_choice.py). It is asked over its local socket and answers from what it has; it never
begins to listen for networks because of this question. The panel waits four seconds at most, on
the thread that reads its data.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Optional

from core import wifi_choice
from core.radio.files import number
from display.facts import Facts, Source
from display.model import SavedWifi, Wifi, WifiChange

ASK_S = 4.0                                     # the longest the panel waits for an answer
STEPS = ("trying", "checking", "returning")
OPEN_S, MOVES_S, SILENT_S = 10.0, 1.5, 15.0     # between two questions while the page is open: as
                                                # a rule, while something goes on, without an answer


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _steady(facts: Facts, what: str, stamp: Optional[float]) -> float:
    """A time of day as time.monotonic() had it then. Worked out once for each: with the internet
    the Pi can get its first right time, and the clock then jumps."""
    known = facts.cache.get(what)
    if known is None or known[0] != stamp:
        passed = 0.0 if stamp is None else min(1e6, max(0.0, time.time() - stamp))
        known = facts.cache[what] = stamp, facts.clock() - passed
    return known[1]


def _change(facts: Facts, said: dict) -> Optional[WifiChange]:
    if not said:
        return None
    step = said.get("state") if said.get("state") in STEPS else ""
    return WifiChange(
        int(number(said.get("id"), 0)), _text(said.get("to")), _text(said.get("from")), step,
        _steady(facts, "wifi began", number(said.get("since"))),
        None if step else _steady(facts, "wifi ended", number(said.get("at"))),
        said.get("result") == "ok", said["back"] if isinstance(said.get("back"), bool) else None,
        _text(said.get("words")))


def _networks(said: dict, now: dict) -> tuple:
    """The saved ones that are in reach. The present one is always among them: a list from before
    the change may not have it."""
    uuid = _text(now.get("uuid"))
    rows = [n for n in said.get("networks") or () if isinstance(n, dict)] \
        if isinstance(said.get("networks"), list) else []
    # Where nothing is heard on 5 GHz the band goes without saying.
    told = ("2.4", "5", "6") if any("5" in _dict(n.get("bands")) for n in rows) else ()
    found = {}
    for n in [*rows, *([{**now, "saved": uuid}] if uuid else [])]:
        key, share = _text(n.get("saved")), number(n.get("signal"))
        if key and key not in found:
            found[key] = SavedWifi(key, _text(n.get("ssid")), round(min(100, max(0, share)))
                                   if share else None, key == uuid,     # 0: it was not heard
                                   tuple(b for b in told if b in _dict(n.get("bands"))),
                                   _text(n.get("with")))
    return tuple(sorted(found.values(), key=lambda n: (-(n.signal or 0), n.name, n.uuid)))


def read_wifi(facts: Facts) -> dict:
    said = wifi_choice.state(timeout=ASK_S)
    if said["ok"] is not True:
        return {"wifi": Wifi("no", blocked=_text(said["blocked"]) or wifi_choice.SILENT)}
    now, looked = _dict(said.get("now")), number(said.get("looked_at"))
    try:
        at = datetime.fromtimestamp(looked, timezone.utc) if looked else None
    except (OverflowError, ValueError, OSError):
        at = None
    return {"wifi": Wifi(
        "ok", _text(now.get("ssid")), _text(now.get("uuid")), _networks(said, now), at,
        said.get("busy") == "looking", said.get("busy") == "changing",
        _text(said.get("blocked")), _change(facts, _dict(said.get("change"))))}


def pace(facts: Facts) -> float:
    """Until the next question, while the page Network or its sheet is open."""
    w = facts.model().wifi
    return SILENT_S if w.state == "no" else \
        MOVES_S if w.looking or w.changing else OPEN_S


SOURCES = (
    # Nobody sees it elsewhere. While a change goes on, "dropouts" asks for it (facts_net.py).
    Source("wifi", read_wifi, 900, 900, ("network",), pace, late=True, direct=True),
)
