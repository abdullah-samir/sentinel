# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The Tripwire on the panel: an alarm lights the screen up and names the device, a row on System
says whether it is on, and its sheet has the switch and "seen". The rest is on the dashboard."""
from __future__ import annotations

from datetime import datetime
from typing import Callable, List

from core.tripwire import settings
from display import parts
from display.actions import READONLY_WORDS, Answer
from display.gfx import DANGER, DIM, MUTED, OK, WARN, Colour
from display.model import Model, Trip
from display.overlays import Message
from display.pages import Block, Clock
from display.pi_sheets import BROKE
from display.sheets import Sheet
from display.words import moment

SHORT = {2: "Search noticed", 3: "Break-in tried"}
STATES = {"on": ("on", OK), "off": ("off", MUTED), "waiting": ("no network", WARN),
          "stopped": ("not running", WARN)}
MOST = 3


def colour(trip: Trip) -> Colour:
    return DANGER if trip.level >= 3 else WARN


def _open(app) -> None:
    app.open(TripwireSheet())


def alarm_rows(m: Model, clock: Clock) -> List[Block]:
    """The worst alarm; OK opens the sheet with all of them."""
    return [parts.row("alarm-tripwire", SHORT[t.level], sub=t.name, edge=True, icon="warning",
                      colour=colour(t), on_ok=_open) for t in m.tripwire.alarms[:1]]


def row(m: Model) -> List[Block]:
    if m.tripwire.state not in STATES:
        return []
    word, tint = STATES[m.tripwire.state]
    if m.tripwire.state == "on" and m.tripwire.why:
        word, tint = "partly", WARN
    return [parts.row("tripwire", "Tripwire", icon="door", value=word, value_colour=tint,
                      on_ok=_open)]


def look_up(app, m: Model) -> None:
    """A new alarm lights up a dark screen and shows itself. What was there when the panel began
    is not new; somebody who is using the panel is not interrupted, the row is there for them."""
    if not m.tripwire.state:
        return
    now = {(t.id, t.level) for t in m.tripwire.alarms}
    before, app.trips = app.trips, now
    if before is None or not now - before or not app.asleep or not app.prefs.wake:
        return
    app.light_up()
    app.go_home()
    if app.overlay is None:
        _open(app)


class TripwireSheet(Sheet):
    title = "Tripwire"

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        t, out = m.tripwire, []
        for trip in t.alarms[:MOST]:
            out.append(parts.text(f"trip {trip.id}", f"{_when(trip, clock.now)} {trip.title}.",
                                  sign="warning", colour=colour(trip), edge=True))
        if len(t.alarms) > MOST:
            out.append(parts.text("more", f"{len(t.alarms) - MOST} more on the dashboard."))
        if t.alarms and not m.readonly:
            newest = max(trip.at for trip in t.alarms)  # none that comes while you press
            out.append(_hold(m, "seen", "I have seen it", "ends the alarm", "check", OK,
                             lambda app: settings.looked(app.config, newest)))
        out.append(self._state(m))
        if m.readonly:
            return [*out, parts.text("readonly", READONLY_WORDS)]
        on = t.state != "off"
        out.append(_hold(m, "switch", "Switch off" if on else "Switch on",
                         "the false doors", "power", MUTED if on else OK,
                         lambda app: settings.switch(app.config, not on)))
        return [*out, parts.text("rest", "The doors, the whole story and what to do: dashboard, "
                                 "Tripwire.")]

    @staticmethod
    def _state(m: Model) -> Block:
        t = m.tripwire
        if t.state == "on" and t.why:
            return parts.warning("state", f"A search is not heard. {t.why}")
        if t.state == "on":
            n = len(t.open)
            return parts.text("state", f"{n} false {'door' if n == 1 else 'doors'} open."
                              + ("" if t.alarms else " No alarm."), sign="check", colour=OK)
        if t.state in ("", "off"):
            return parts.text("state", "Switched off." if t.state else "Not known.", colour=DIM)
        return parts.warning("state", t.why)


def _when(trip: Trip, now: datetime) -> str:
    try:
        return moment(datetime.fromtimestamp(trip.at, now.tzinfo), now)
    except (ValueError, OverflowError, OSError):
        return ""


def _hold(m: Model, name: str, title: str, sub: str, icon: str, tint: Colour,
          change: Callable) -> Block:
    """A row that writes one of the owner's choices; the service sees it within a second."""
    def start(app) -> None:
        def work() -> Answer:
            try:
                change(app)
            except OSError as e:
                return Answer(False, (f"That could not be saved: {e.strerror or e}.",))
            app.facts.refresh("tripwire")
            return Answer(True, ())

        def done(answer) -> None:
            answer = answer or BROKE
            if not answer.ok:
                app.tell(Message("Not changed", answer.lines))
        app.do("tripwire", work, done)
    return parts.hold(name, title, sub=sub, icon=icon, colour=tint, ok=name, on_ok=start,
                      busy=m.job.busy if m.job else "", about=m.tripwire.state)
