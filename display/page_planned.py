# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Planned: the scans that start by themselves. The dashboard keeps that list and starts them;
the panel shows it, and can start one of them now."""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from display import parts, scan_setup
from display import widgets as w
from display.gfx import CYAN, DIM, INK, MUTED, WARN, Canvas, Colour, choose
from display.model import Model, Planned
from display.page_history import moment
from display.pages import Block, Clock, Look, Page, page
from display.sheets import Sheet
from display.words import ago

LATE_S = 600                                # as in dashboard/schedule.py: then it is missed
WHERE = "Plan, change or delete scans in the dashboard, under Schedule."


def clock_time(at: datetime, now: datetime) -> str:
    """"Sat 14:55" for the coming week, else the date."""
    return at.astimezone(now.tzinfo).strftime("%a %H:%M") if (at - now).days in range(7) \
        else moment(at, now)


def until(at: Optional[datetime], now: datetime) -> str:
    """"in 12 min", "in 3 h", "in 6 d", "now", "overdue"."""
    if at is None:
        return "unknown"
    minutes = (at - now).total_seconds() / 60
    if minutes < 1:
        return "now" if minutes * 60 > -LATE_S else "overdue"
    if minutes < 60:
        return f"in {int(minutes)} min"
    return f"in {int(minutes // 60)} h" if minutes < 48 * 60 else f"in {int(minutes // 1440)} d"


def due(p: Planned, now: datetime) -> str:
    return "paused" if p.paused else "waiting" if p.waiting else until(p.next, now)


def colour(soon: str) -> Colour:
    return WARN if soon in ("overdue", "waiting", "paused") else CYAN


def standstill(m: Model) -> str:
    """Why none of them starts at the moment, "" when they do."""
    if any(p.paused for p in m.planned):
        return "The dashboard is read-only, so no planned scan starts."
    if m.planned and m.system.dashboard in ("inactive", "failed"):
        return "The dashboard is not running, so no planned scan starts."
    return ""


@page
class PlannedPage(Page):
    name, title, order, source = "planned", "Planned", 120, "planned"
    icon = "calendar"

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        if not m.planned:
            return [parts.text("none", "Nothing planned", size=12),
                    parts.text("how", "A scan can start by itself, every night for example. Set "
                               "that up in the dashboard: open Schedule, choose a scan and a "
                               "time.")]
        why = standstill(m)
        return ([parts.warning("why", why)] if why else []) + parts.some(
            m.planned, 30, lambda i, p: self._row(p, clock)) + [parts.text("where", WHERE)]

    @staticmethod
    def _row(p: Planned, clock: Clock) -> Block:
        """The title, when it starts next, how often. A sign: it did not start last time."""
        soon = due(p, clock.now)
        often = choose((p.when, p.when.removeprefix("weekly, ")), w.INNER, "text", 10)

        def paint(c: Canvas, box, look: Look) -> None:
            x0, y0, x1, y1 = box
            back = w.card(c, box, focused=look.focused)
            x, room = x0 + w.PAD, w.INNER - (16 if p.problem else 0)
            if p.problem:
                w.icon(c, "warning", x1 - 18, y0 + 4, WARN, back, size=11)
            c.text(x, y0 + 13, p.title, width=room, face="strong", colour=INK)
            c.text(x, y0 + 26, soon, width=w.INNER - 9, size=10, face="strong", colour=colour(soon))
            c.text(x, y0 + 38, often, width=w.INNER, size=10, colour=DIM)
            w.arrow(c, x1 - 10, y0 + 18, "right", CYAN if look.focused else MUTED, size=7)
        return Block(f"plan-{p.key}", 43, paint, ok="open",
                     on_ok=lambda app: app.open(PlannedSheet(p)))


class PlannedSheet(Sheet):
    """One planned scan."""

    def __init__(self, planned: Planned) -> None:
        super().__init__()
        self.key, self.title = planned.key, planned.title

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        p = next((p for p in m.planned if p.key == self.key), None)
        if p is None:
            return [parts.text("gone", "This scan is not planned any more.")]
        why, soon = standstill(m), due(p, clock.now)
        out = [parts.warning("why", why)] if why else []
        if p.waiting:
            out.append(parts.text("waiting", "It is due, and waits for the scan that is running "
                                  "now.", sign="clock", colour=WARN))
        out.append(parts.pairs("when", [
            ("Next", soon, colour(soon)),
            # while it waits that is already the time after this one
            *([("At", clock_time(p.next, clock.now))] if p.next and not p.waiting else []),
            ("When", p.when)]))
        if p.repeats and not m.readonly:
            out.append(parts.row("now", "Start it now", icon="play", on_ok=lambda app:
                                 scan_setup.open_setup(app, p.workflow, target=p.target,
                                                       depth=p.depth)))
        elif "," in p.target:
            out.append(parts.text("several", "It covers several networks. To start it now, use "
                                  "the dashboard."))
        if p.problem:
            out.append(parts.warning("problem", f"Last time: {p.problem}", limit=8))
        out.append(parts.pairs("what", [
            ("Target", p.target or "automatic"), ("Depth", p.depth.capitalize()),
            ("Last start", ago(p.last, clock.now) if p.last else "not yet"),
            *([("Missed", f"{p.missed} in total", WARN)] if p.missed else [])]))
        if p.repeats and not m.readonly:
            out.append(parts.text("rest", "Started by hand it takes this target and depth, not the "
                                  "plan's other settings."))
        return out + [parts.text("where", WHERE)]
