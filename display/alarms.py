# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An alarm of the radio features on the pages that are not theirs: the idle screen, System,
Overview. What an alarm is, ``core/radio/words.alarms`` decides for the panel and the dashboard;
here are the few words that a small screen has room for, and the row that leads to the feature.
"""
from __future__ import annotations

from datetime import datetime
from types import MappingProxyType
from typing import List, Mapping, Sequence

from core.radio.files import number
from core.radio.words import Alarm
from display import graphs, parts, radio_parts
from display.gfx import DANGER, WARN, Colour
from display.model import Model
from display.pages import Block, Clock
from display.words import moment

SHORT = {"attack": "Wi-Fi attack", "jam": "Wi-Fi disturbed", "door": "Open hotspot",
         "second": "Second Wi-Fi", "hot": "Sensor is hot", "silent": "Sensor silent"}
ALL = tuple(SHORT)
ICONS = {"door": "door", "hot": "heat"}


def colour(alarm: Alarm) -> Colour:
    return DANGER if alarm.level == "bad" else WARN


def when(alarm: Alarm, now: datetime, board: Mapping[str, object] = MappingProxyType({})) -> str:
    """The line below it: since when, or when it was. What helps more comes first: the name of a
    device, or how hot the ``board`` is."""
    if alarm.kind == "door" and alarm.name:
        return alarm.name
    if alarm.kind == "hot" and number(board.get("temp")) is not None:
        return graphs.BY_NAME["board"].words(board["temp"])
    if alarm.kind == "second":
        return "with your name"
    at = alarm.since if alarm.until is None else alarm.until
    try:
        said = moment(datetime.fromtimestamp(at, now.tzinfo), now) if at else ""
    except (ValueError, OverflowError, OSError):        # not a time of this world
        said = ""
    return said and f"{'since' if alarm.until is None else 'at'} {said}"


def rows(m: Model, clock: Clock, kinds: Sequence[str] = ALL, most: int = 2) -> List[Block]:
    """A row for each of the most urgent alarms; OK opens the feature that knows more."""
    return [parts.row(f"alarm-{a.kind}", SHORT[a.kind], sub=when(a, clock.now, m.radio.board),
                      edge=True, icon=ICONS.get(a.kind, "warning"), colour=colour(a),
                      on_ok=lambda app, alarm=a: _open(app, alarm))
            for a in [a for a in m.radio.alarms if a.kind in kinds][:most]]


def _open(app, alarm: Alarm) -> None:
    """The heat has no feature of its own: its graph says how long it has been so, and what to
    do."""
    if alarm.kind == "hot":
        app.open(graphs.GraphSheet(graphs.BY_NAME["board"]))
    else:
        radio_parts.open_part(app, alarm.part)
