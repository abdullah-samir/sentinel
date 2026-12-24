# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""System: how the Pi is doing, where it can be reached, and the button set-up."""
from __future__ import annotations

from typing import List

from display import widgets as w
from display.gfx import (CYAN, DANGER, DIM, INK, MUTED, OK, WARN, Canvas, size_for, wrap)
from display.keys import stuck_words
from display.model import Model, System
from display.pages import Block, Clock, Look, Page, page, text_rows
from display.words import duration, size


def _heat(value: float) -> tuple:
    return DANGER if value >= 80 else WARN if value >= 70 else INK     # it slows down at 80


def _fill(share: float) -> tuple:
    return DANGER if share >= .95 else WARN if share >= .85 else CYAN


def _height(row: tuple) -> int:
    label, value, _, share = row                        # a gauge needs room below the text
    return 12 * w.pair_lines(label, value) + (1 if share is None else 6)


@page
class SystemPage(Page):
    name, title, order, source = "system", "System", 130, "health"
    icon = "gear"

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        s = m.system
        out = []
        if s.undervoltage:
            now = s.undervoltage == "now"
            text = ("Low voltage. Charge the battery or use a stronger supply." if now else
                    "The voltage was too low for a moment since the start.")
            out.append(self._message("power", text, "bolt", DANGER if now else WARN))
        if m.stuck:
            out.append(self._message("stuck", " ".join(stuck_words(m.stuck, m.keys)),
                                     "warning", WARN))
        rows, cuts, bottom = self._rows(s), [], 4
        for row in rows:
            bottom += _height(row)
            cuts.append(bottom)
        out.append(Block("health", bottom + 1, lambda c, box, look: self._health(c, box, rows),
                         rows=cuts[:-1]))
        count = len(s.addresses)
        out.append(Block("addresses", 5 + 26 * count if count else 19, lambda c, box, look:
                         self._addresses(c, box, s), rows=[3 + 26 * i for i in range(1, count)]))
        if m.buttons:
            out.append(Block("setup", 19, self._setup, ok="start",
                             on_ok=lambda panel: panel.start_setup()))
        return out

    def _rows(self, s: System) -> list:
        """(label, value, colour, share for a gauge or None)"""
        rows = []
        if s.temperature is not None:
            rows.append(("Temperature", f"{s.temperature:.0f} °C", _heat(s.temperature), None))
        if s.load is not None:
            rows.append(("Load", f"{s.load:.1f} of {s.cpus}",
                         WARN if s.load > s.cpus else INK, None))
        if s.memory is not None:
            rows.append(("Memory", f"{s.memory:.0%}", INK, s.memory))
        if s.disk is not None:
            rows.append(("Disk", f"{size(s.disk_free)} free", INK, s.disk))
        rows.append(("Uptime", duration(s.uptime), INK, None))
        good = s.dashboard == "active"
        rows.append(("Dashboard", {"active": "running", "": "unknown"}.get(
            s.dashboard, s.dashboard), OK if good else MUTED if not s.dashboard else WARN, None))
        return rows

    def _health(self, c: Canvas, box, rows) -> None:
        x0, y0, x1, y1 = box
        w.card(c, box)
        base = y0 + 13
        for row in rows:
            label, value, colour, share = row
            after = w.pair(c, x0 + w.PAD, base, label, value, colour=colour)
            if share is not None:
                w.bar(c, (x0 + w.PAD, after - 8, x1 - w.PAD, after - 6), share, _fill(share))
            base += _height(row)

    def _addresses(self, c: Canvas, box, s: System) -> None:
        x0, y0, x1, y1 = box
        w.card(c, box)
        if not s.addresses:
            c.text(x0 + w.PAD, y0 + 13, "No address", width=w.INNER, colour=WARN, size=10)
        for i, (interface, address) in enumerate(s.addresses):      # a line for each of them
            c.text(x0 + w.PAD, y0 + 13 + 26 * i, interface, width=w.INNER, size=10, colour=MUTED)
            c.text(x0 + w.PAD, y0 + 25 + 26 * i, address, width=w.INNER, face="mono",
                   size=size_for(address, w.INNER, "mono", (12, 10)))

    def _setup(self, c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box, focused=look.focused)
        w.icon(c, "pad", x0 + 6, y0 + 4, CYAN, back, size=11)
        c.text(x0 + 21, y0 + 13, "Set up buttons", width=85, face="strong",
               colour=INK if look.focused else DIM)
        w.arrow(c, x1 - 10, y0 + 6, "right", CYAN if look.focused else MUTED, size=7)

    def _message(self, name: str, text: str, sign: str, colour: tuple) -> Block:
        lines = wrap(text, w.INNER - 16, "text", 10)

        def paint(c: Canvas, box, look: Look) -> None:
            back = w.card(c, box, colour=colour)
            w.icon(c, sign, box[0] + 5, box[1] + 4, colour, back, size=11)
            c.lines(box[0] + 21, box[1] + 13, lines, width=w.INNER - 14, step=12, size=10)
        return Block(name, 9 + 12 * len(lines), paint, rows=text_rows(len(lines)))
