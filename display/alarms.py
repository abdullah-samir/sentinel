# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An alarm of the radio features on the pages that are not theirs: the idle screen, System,
Overview. What an alarm is, ``core/radio/words.alarms`` decides for the panel and the dashboard;
here are the few words that a small screen has room for, and the row that leads to the feature.
"""
from __future__ import annotations

from datetime import datetime
from typing import List, Sequence

from core.radio.words import Alarm
from display import parts, radio_parts
from display.gfx import DANGER, WARN, Colour
from display.model import Model
from display.pages import Block, Clock
from display.words import moment

SHORT = {"attack": "Wi-Fi attack", "jam": "Wi-Fi disturbed", "door": "Open hotspot",
         "second": "Second Wi-Fi", "silent": "Sensor silent"}
ALL = tuple(SHORT)


def colour(alarm: Alarm) -> Colour:
    return DANGER if alarm.level == "bad" else WARN


def when(alarm: Alarm, now: datetime) -> str:
    """The line below it: since when, or when it was; of a device the name, which helps more."""
    if alarm.kind == "door" and alarm.name:
        return alarm.name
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
    return [parts.row(f"alarm-{a.kind}", SHORT[a.kind], sub=when(a, clock.now), edge=True,
                      icon="door" if a.kind == "door" else "warning", colour=colour(a),
                      on_ok=lambda app, key=a.part: radio_parts.open_part(app, key))
            for a in [a for a in m.radio.alarms if a.kind in kinds][:most]]
