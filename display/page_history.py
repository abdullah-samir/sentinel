# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""History: the scans that are over, whoever started them. A row opens what that one found,
and it can be repeated from there."""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional, Sequence

from display import parts, report_sheets, scan_setup
from display import widgets as w
from display.gfx import (BG, CYAN, DIM, INK, MUTED, SEVERITIES, WARN, Canvas, choose,
                         grade_colour, mix)
from display.model import Model, Past, Scan
from display.pages import Block, Clock, Look, Page, page
from display.sheets import Sheet
from display.words import ago, duration, few, wait

GRADES = tuple("ABCDF")
BARS = 6                                    # more would not leave room for the numbers


def devices(n: int) -> str:
    return f"{few(n)} device{'' if n == 1 else 's'}"


def moment(at: Optional[datetime], now: datetime) -> str:
    """"14 Mar 13:56", in the panel's own time; with the year when it is not this one."""
    try:
        local = at.astimezone(now.tzinfo) if at else None
    except OverflowError:                       # the first or last day there is
        local = None
    if local is None:
        return "unknown"
    return local.strftime("%-d %b %H:%M" if local.year == now.year else "%-d %b %Y %H:%M")


def place(target: str) -> str:
    """The network or device; of a recording's path only the file's name."""
    return target.rsplit("/", 1)[-1] if target.startswith("/") else target


@page
class HistoryPage(Page):
    name, title, order, source = "history", "History", 110, "past"
    icon = "clock"

    def moving(self, m: Model) -> float:
        return 4.0 if "past" in m.late else 0.0

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        if "past" in m.late:
            return [parts.waiting()]
        if not m.history:
            return [parts.text("none", "No scan has ended yet. When one has, it is listed here.")]
        return [self._row(p, clock) for p in m.history] + [parts.text(
            "end", "Any older ones are in the dashboard, under Runs.")]

    @staticmethod
    def _row(p: Past, clock: Clock) -> Block:
        s, when = p.scan, ago(p.scan.at, clock.now)
        more = [s.trouble] if s.trouble else [devices(s.devices), f"{few(s.devices)} dev."] \
            if s.devices else []
        return parts.row(
            f"run-{p.run_id}", s.title, sub=choose((*(f"{when}, {text}" for text in more), when),
                                          w.INNER - 9, "text", 10),
            sub_colour=WARN if s.trouble else DIM, value=s.grade if s.grade in GRADES else "",
            value_colour=grade_colour(s.grade), on_ok=lambda app: app.open(PastSheet(p)))


class PastSheet(Sheet):
    """One scan of the history."""

    def __init__(self, past: Past) -> None:
        super().__init__()
        self.run_id, self.title = past.run_id, past.scan.title

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        p = next((p for p in m.history if p.run_id == self.run_id), None)
        if p is None:
            return [parts.text("gone", "This scan is not in the list any more: it was deleted, "
                               "or newer ones took its place.")]
        s = p.scan
        out = [parts.warning("reason", s.reason)] if s.reason else []
        out += [verdict(s, clock),
                parts.row("findings", "Findings", icon="list", on_ok=lambda app:
                          report_sheets.open_report(app, p.run_id))]
        if not p.repeats:
            out.append(parts.text("once", "A recording was analyzed here. That cannot be repeated "
                                  "on the panel." if p.workflow == "analyze" else
                                  "This kind of scan is not offered any more."))
        elif not m.readonly:
            out.append(parts.row("again", "Scan again", icon="again", on_ok=lambda app:
                                 scan_setup.open_setup(app, p.workflow, target=s.target,
                                                       depth=p.depth)))
        took = "unknown" if p.took is None else wait(p.took) if p.took < 120 else duration(p.took)
        out.append(parts.pairs("facts", [
            *([("Target", place(s.target))] if s.target else []),
            *([("Depth", p.depth.capitalize())] if p.depth else []),
            ("Start", moment(p.began, clock.now)), ("Took", took)]))
        before = same_kind(m.history, p)
        return out + ([trend(before)] if len(before) > 1 else [])


def verdict(s: Scan, clock: Clock) -> Block:
    """When, the grade, how many devices need attention, how many findings. Without a grade
    only what there is: a scan that listens to Wi-Fi has no devices to count problems for."""
    graded = s.grade in GRADES
    counted = graded or any(s.severities.get(name) for name in SEVERITIES[:4])
    height = 72 if graded else 60 if counted else 31

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        w.card(c, box)
        x, right = x0 + w.PAD, x1 - w.PAD
        room = right - x
        if graded:
            c.rect((right - 21, y0 + 6, right, y0 + 27), fill=grade_colour(s.grade), radius=4)
            c.text(right - 21, y0 + 23, s.grade, width=21, face="title", size=17, colour=BG,
                   align="center")
            room -= 26
        c.text(x, y0 + 14, ago(s.at, clock.now), width=room, face="strong", size=12)
        words = devices(s.devices) if s.devices else "No device scanned"
        c.text(x, y0 + 26, f"{words}, no grade" if s.devices and not graded else words,
               width=room, size=10, colour=DIM)
        if graded:
            verb = "need" if s.attention > 1 else "needs"
            c.text(x, y0 + 40, f"{few(s.attention) if s.attention else 'None'} {verb} attention",
                   width=right - x, size=10,
                   face="strong" if s.attention else "text", colour=WARN if s.attention else DIM)
        if counted:
            parts.numbers(c, x, y1 - 16, right - x, s.severities)
    return Block("verdict", height, paint, rows=[29, 43] if graded else [29] if counted else ())


def same_kind(history: Sequence[Past], p: Past) -> List[Past]:
    """``p`` and the scans before it that can be compared with it, the oldest first: the same
    scan of the same place at the same depth, complete and graded."""
    kind = (p.workflow, p.scan.target, p.depth)
    older = history[history.index(p):]
    same = [o for o in older if (o.workflow, o.scan.target, o.depth) == kind
            and not o.scan.trouble and o.scan.grade in GRADES]
    return same[:BARS][::-1] if same and same[0] is p else []


def trend(scans: Sequence[Past]) -> Block:
    """The devices that needed attention in each of these scans, as bars with their numbers and
    the grade below. The last bar is the scan that is open."""
    most = max(1, *(p.scan.attention for p in scans))

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box)
        c.text(x0 + w.PAD, y0 + 13, choose((f"Need attention, {len(scans)} scans",
                                            "Need attention"), w.INNER, "text", 10),
               width=w.INNER, size=10, colour=MUTED)
        step, floor = w.INNER // BARS, y1 - 17
        for i, p in enumerate(scans):
            here = i == len(scans) - 1
            x, n = x0 + w.PAD + step * i, p.scan.attention
            high = max(1, round(24 * n / most))
            c.rect((x + 3, floor - high, x + step - 3, floor),
                   fill=CYAN if here else mix(back, CYAN, .4))
            c.text(x, floor - high - 3, few(n), width=step, size=10, align="center",
                   face="strong" if here else "text", colour=INK if here else DIM)
            c.text(x, y1 - 5, p.scan.grade, width=step, size=10, align="center", face="strong",
                   colour=grade_colour(p.scan.grade))
    return Block("trend", 74, paint)
