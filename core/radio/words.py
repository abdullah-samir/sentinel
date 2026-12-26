# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What every page, the panel and the report must say alike: the word for a radio strength, and
which of the features' news needs somebody now (:func:`alarms`, :func:`needs_look`)."""
from __future__ import annotations

from typing import Any, List, Mapping, NamedTuple, Optional

from core.radio import heat
from core.radio.files import number
from core.radio.protocol import text

RECENT = 900.0                             # an attack that is over is news for 15 minutes
DOOR = 86400.0                             # a hotspot that nobody has heard since, for a day
SILENT = 600.0                             # the board: a cable is pulled out and put back


def signal_word(dbm: Optional[int]) -> str:
    if dbm is None:
        return ""
    return "very strong" if dbm >= -50 else "strong" if dbm >= -65 else \
        "fair" if dbm >= -78 else "weak"


class Alarm(NamedTuple):
    part: str                              # the feature that knows more
    kind: str                              # attack | jam | door | second | hot | silent
    level: str                             # bad | warn
    title: str                             # the feature's own words
    name: str                              # our name of the device (door), else ""
    since: float
    until: Optional[float]                 # None: it goes on


def alarms(parts: Mapping[str, Any], now: float, board: Any = None) -> List[Alarm]:
    """What needs somebody now, the most urgent first: the one rule for the idle screen, the
    panel's pages and the dashboard's bar. ``parts`` and ``board`` as in ``client.Live``, of a
    moment ago: whoever has nothing fresh passes {}."""
    return [*_cases(parts, now, "disconnect"), *_jam(parts), *_doors(parts, now),
            *_cases(parts, now, "second"), *_hot(now, board), *_silent(parts, now, board)]


def needs_look(key: str, view: Any) -> bool:
    """Is this level a warning of the feature itself? Without the board every one of them says
    "No sensor board" in amber: then only the guard speaks for all. For records as well."""
    return isinstance(view, dict) and view.get("level") in ("warn", "bad") and (
        key == "guard" or view.get("state") in ("ok", "learning"))


def _view(parts: Any, key: str) -> dict:
    v = parts.get(key) if isinstance(parts, Mapping) else None
    return v if isinstance(v, dict) else {}


def _rows(value: Any) -> List[dict]:
    return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []


def _cases(parts: Any, now: float, kind: str) -> List[Alarm]:
    for c in _rows(_view(parts, "proof").get("incidents")):
        last, on = number(c.get("last"), 0.0), c.get("on") is True
        serious = c.get("verdict") == "attack" if kind == "disconnect" else \
            c.get("level") == "bad"
        if c.get("kind") == kind and serious and (on or 0 <= now - last < RECENT):
            return [Alarm("proof", "attack" if kind == "disconnect" else "second",
                          "bad" if kind == "disconnect" else "warn", text(c.get("title"), 60), "",
                          number(c.get("first"), last), None if on else last)]
    return []


def _jam(parts: Any) -> List[Alarm]:
    v = _view(parts, "jam")
    return [Alarm("jam", "jam", "bad", text(v.get("headline"), 60), "",
                  number(v.get("since"), 0.0), None)] if v.get("level") == "bad" else []


def _doors(parts: Any, now: float) -> List[Alarm]:
    for d in _rows(_view(parts, "doors").get("doors")):
        last = number(d.get("last"), 0.0)
        if d.get("level") == "bad" and 0 <= now - last < DOOR:
            whose = d.get("device") if isinstance(d.get("device"), dict) else {}
            return [Alarm("doors", "door", "bad", text(d.get("title"), 80),
                          text(whose.get("name")), number(d.get("first"), last),
                          None if d.get("now") is True else last)]
    return []


def _hot(now: float, board: Any) -> List[Alarm]:
    """``board.temp`` is only there while the board's last word about it is fresh, and
    ``hot_since`` until it has really cooled down."""
    temp = number(board.get("temp")) if isinstance(board, dict) else None
    if temp is None or temp < heat.COOLED or \
            temp < heat.HOT and number(board.get("hot_since")) is None:
        return []
    return [Alarm("guard", "hot", "warn", "The sensor board is hot", "",
                  number(board.get("hot_since"), now), None)]


def _silent(parts: Any, now: float, board: Any) -> List[Alarm]:
    v = _view(parts, "guard")
    since = number(v.get("since"))
    if v.get("on") is not True or v.get("level") != "warn" or since is None \
            or not isinstance(board, dict) or board.get("talking") is True \
            or now - since < SILENT:
        return []
    return [Alarm("guard", "silent", "warn", text(v.get("headline"), 60), "", since, None)]
