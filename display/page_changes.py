# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Changes: what is different from the scan before. The comparison itself is made at the end of
each scan (core/baseline.py); this page only shows it. Good news is green."""
from __future__ import annotations

from typing import List, Optional

from display import parts
from display.gfx import CYAN, INK, MUTED, OK, WARN, severity_colour
from display.model import Change, Changes, Model, Report
from display.page_results import NO_SCAN, reading
from display.pages import Block, Clock, Page, page
from display.report_sheets import below, open_device, open_issue, origin, striped
from display.words import ago, few

# kind: (what it is called, its colour)
KINDS = {
    "problem": ("New problems", WARN),
    "device": ("New devices", CYAN),
    "gone": ("Did not answer", WARN),
    "solved": ("Solved", OK),
    "port": ("Ports changed", CYAN),
    "back": ("Back or moved", MUTED),
}
ROWS = 10                                   # of one kind; how many are left out is said


def compared(m: Model) -> Optional[Report]:
    """The newest scan, unless it has nothing to say while the last one of a network has: a
    look at the Wi-Fi in between does not hide what is new among the devices."""
    if m.report and m.hosts and not m.report.changes.items and m.hosts.changes.items:
        return m.hosts
    return m.report


@page
class ChangesPage(Page):
    name, title, order, source = "changes", "Changes", 90, "report"
    icon = "change"

    def moving(self, m: Model) -> float:
        return 4.0 if reading(m) else 0.0

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        r = compared(m)
        if r is None:
            return [parts.waiting() if reading(m) else parts.text("none", NO_SCAN, sign="radar")]
        found, out = r.changes, [origin("origin", r.scan, clock)]
        if found.reason:
            return [*out, parts.text("reason", found.reason, sign="change")]
        out.append(_overview(found, clock))
        if not found.items and not found.notes:
            out.append(parts.text("same", "Nothing has changed.", sign="check", colour=OK))
        for kind, (heading, _) in KINDS.items():
            rows = _rows(kind, [c for c in found.items if c.kind == kind], r)
            if rows:
                out += [below(rows[0].name, heading, rows[0]), *rows[1:]]
        out += [parts.text(f"note{i}", note) for i, note in enumerate(found.notes)]
        return out if found.items or not found.notes else [
            *out, parts.text("same", "Nothing else has changed.")]


def _overview(found: Changes, clock: Clock) -> Block:
    rows = [("Scan before", ago(found.before, clock.now))]
    for kind, (name, colour) in KINDS.items():
        n = sum(1 for c in found.items if c.kind == kind)
        if n:
            rows.append((name, few(n), INK if colour == MUTED else colour))
    return parts.pairs("overview", rows)


def _rows(kind: str, items: List[Change], r: Report) -> List[Block]:
    out = [_row(f"{kind}{i}", c, r) for i, c in enumerate(items[:ROWS])]
    left = len(items) - ROWS
    return out + ([parts.text(f"{kind}-more", f"{left} more in the dashboard")] if left > 0 else [])


def _row(name: str, c: Change, r: Report) -> Block:
    device = next((d for d in r.devices if c.address and d.address == c.address), None)
    issue = next((i for i in r.issues if c.kind == "problem" and i.title == c.title), None)
    colour = OK if c.good else severity_colour(c.severity) if c.severity else KINDS[c.kind][1]
    where = c.where or (device.kind or device.maker if device and c.kind == "device" else "")
    below = "" if where in c.title else where
    return striped(name, c.title, "\n".join(filter(None, (below, c.why))), colour,
                   on_ok=(lambda app: open_device(app, device, r)) if device else
                   (lambda app: open_issue(app, issue, r)) if issue else None)
