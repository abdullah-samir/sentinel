# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scan: the scan that is running, or the last one. Holding a button starts a quick scan, or
ends the one that is running. The scan itself is the project's own command line
(display/actions.py): it takes the appliance's one run slot and applies the scope and safety
rules."""
from __future__ import annotations

from typing import List, Optional

from display import widgets as w
from display.gfx import (BG, CYAN, DIM, INK, MUTED, OK, SEVERITIES, WARN, Canvas, choose,
                         grade_colour, mix, severity_colour, size_for, wrap)
from display.model import Model, Outcome, Request, Scan
from display.pages import Block, Clock, Look, Page, page, text_rows
from display.words import ago, elapsed, few

SHORT = {"critical": "crit", "medium": "med"}
MESSAGE_LINES = 6                           # of a message; it wraps, and ends in an ellipsis


def _count(s: Scan, severity: str) -> str:
    return few(int(s.severities.get(severity, 0) or 0))


def message(m: Model, busy: bool) -> Optional[Outcome]:
    """The one thing to say about how a scan went, None when there is nothing. What only the
    panel knows (it was refused, or killed) comes first, then the reason in the last scan's
    record, and "Finished." only without one. While a scan runs, how the one before it ended
    is of no interest."""
    said, s = m.outcome, m.scan
    if said is not None and not said.ok:
        return said
    if busy:
        return None
    return Outcome(False, s.reason) if s is not None and s.reason else said


@page
class ScanPage(Page):
    name, title, order, source = "scan", "Scan", 20, "scan"
    icon = "radar"

    def moving(self, m: Model) -> float:
        return 4.0 if m.running or (m.job and m.job.what == "scan") else 0.0

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        out = []
        starting = bool(m.job and m.job.what == "scan" and not m.running)
        if m.running or starting:
            out.append(Block("running", 71, lambda c, box, look: self._running(
                c, box, look, m, clock)))
            if m.running and not self._stopping(m) and not m.readonly:
                began = m.running.began
                out.append(Block("stop", 22, lambda c, box, look: self._stop(c, box, look, m),
                                 ok="" if m.job else "stop", hold=not m.job, about=began,
                                 on_ok=lambda panel: panel.stop_scan(began)))
        elif not m.readonly:
            out.append(Block("start", 32, lambda c, box, look: self._start(c, box, look, m),
                             ok="" if m.job else "scan", hold=not m.job, about=m.target,
                             on_ok=lambda panel: panel.start(
                                 Request("quick_recon", "Quick scan", m.target))))
        said = message(m, bool(m.running or starting))
        if said is not None:
            lines = wrap(said.text, w.INNER - 16, "text", 10)
            if len(lines) > MESSAGE_LINES:
                lines = (*lines[:MESSAGE_LINES - 1], f"{lines[MESSAGE_LINES - 1]}…")
            out.append(Block("message", 9 + 12 * len(lines), lambda c, box, look:
                             self._message(c, box, said.ok, lines), rows=text_rows(len(lines))))
        if m.scan:
            out.append(Block("last", 91, lambda c, box, look: self._last(c, box, m.scan, clock),
                             rows=[28, 40, 52, 64]))
        elif not (m.running or starting):
            out.append(Block("none", 24, self._none))
        return out

    @staticmethod
    def _stopping(m: Model) -> bool:
        return m.running.stopping or bool(m.job and m.job.what == "stop")

    # --- parts ----------------------------------------------------------------
    @staticmethod
    def _held_card(c: Canvas, box, look: Look, colour) -> tuple:
        """A row that OK has to be held on: a bar fills it meanwhile. Returns what is behind
        its left end."""
        x0, y0, x1, y1 = box
        back = w.card(c, box, focused=look.focused)
        filled = round((x1 - x0 - 4) * min(1.0, look.held))
        if filled > 3:
            back = mix(BG, colour, .45)
            c.rect((x0 + 2, y0 + 2, x0 + 2 + filled, y1 - 2), fill=back, radius=3)
        return back

    def _stop(self, c: Canvas, box, look: Look, m: Model) -> None:
        x0, y0, x1, y1 = box
        back = self._held_card(c, box, look, WARN)
        w.icon(c, "stop", x0 + 8, y0 + 6, MUTED if m.job else WARN, back, size=10)
        c.text(x0 + 28, y0 + 15, m.job.busy if m.job else "Keep holding" if look.held else
               "Stop scan", width=x1 - x0 - 32, face="text" if m.job else "strong",
               size=10 if m.job else 12, colour=DIM if m.job else INK)

    def _start(self, c: Canvas, box, look: Look, m: Model) -> None:
        x0, y0, x1, y1 = box
        back = self._held_card(c, box, look, CYAN)
        w.icon(c, "radar", x0 + 6, y0 + 7, MUTED if m.job else CYAN, back, size=18)
        x, room = x0 + 28, x1 - x0 - 32
        c.text(x, y0 + 14, "Keep holding" if look.held else "Quick scan", width=room,
               face="strong", size=12, colour=DIM if m.job else INK)
        # What will be scanned: the network the Pi is in, unless that is not clear. It stays
        # in view while OK is held, because that is what the user agrees to.
        words = m.job.busy if m.job else m.target or ("" if look.held else "Hold OK to start")
        c.text(x, y0 + 26, words, width=room, size=10, colour=INK if look.held else DIM)

    def _running(self, c: Canvas, box, look: Look, m: Model, clock: Clock) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box)
        left, x, room = x0 + w.PAD, x0 + 51, x1 - x0 - 57
        w.radar(c, (x0 + 5, y0 + 5, x0 + 43, y0 + 43), look.t, back)
        now = m.running
        if now is None:
            c.text(x, y0 + 22, "Starting", width=room, face="strong", colour=CYAN)
            w.dots(c, x, y0 + 29, look.t, back)
        else:
            stopping = self._stopping(m)
            c.text(x, y0 + 17, "Stopping" if stopping else "Scanning", width=room,
                   face="strong", colour=WARN if stopping else CYAN)
            since = elapsed(now.since, clock.now)
            short = ":" in since                    # from an hour on it is in words
            face = "mono" if short else "title"
            c.text(x, y0 + 36, since, width=room, face=face,
                   size=16 if short else size_for(since, room, face, (13, 12, 11, 10)))
        c.text(left, y1 - 17, now.title if now else "Quick scan", width=w.INNER, size=10)
        c.text(left, y1 - 5, now.target if now else m.target, width=w.INNER, size=10, colour=DIM)

    def _message(self, c: Canvas, box, ok: bool, lines) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box)
        w.icon(c, "check" if ok else "warning", x0 + 5, y0 + 4, OK if ok else WARN, back, size=11)
        c.lines(x0 + 21, y0 + 13, lines, width=w.INNER - 14, step=12, size=10, colour=DIM)

    def _last(self, c: Canvas, box, s: Scan, clock: Clock) -> None:
        x0, y0, x1, y1 = box
        w.card(c, box)
        x, right = x0 + w.PAD, x1 - w.PAD
        graded = s.grade in tuple("ABCDF")
        colour = grade_colour(s.grade)
        c.rect((right - 21, y0 + 6, right, y0 + 27), fill=colour if graded else w.LINE, radius=4)
        c.text(right - 21, y0 + 23, s.grade if graded else "–", width=21, face="title", size=17,
               colour=BG if graded else DIM, align="center")
        c.text(x, y0 + 13, s.title, width=right - x - 26, face="strong", size=12)
        c.text(x, y0 + 25, ago(s.at, clock.now), width=right - x - 26, size=10, colour=MUTED)
        c.text(x, y0 + 37, s.target, width=right - x, size=10, colour=DIM)
        n, room = few(s.devices), right - x
        said = s.trouble or f"{_count(s, 'info')} info"
        used = c.text(x, y0 + 49, said, width=room, size=10, align="right",
                      colour=WARN if s.trouble else MUTED)
        words = (f"{n} device", f"{n} host") if s.devices == 1 else (f"{n} devices", f"{n} hosts")
        c.text(x, y0 + 49, choose((*words, n), room - used - 6, "text", 10),
               width=room - used - 6, size=10)
        if graded:
            verb = "needs" if s.attention == 1 else "need"
            c.text(x, y0 + 61, f"{few(s.attention)} {verb} attention", width=room, size=10,
                   face="strong" if s.attention else "text", colour=WARN if s.attention else DIM)
        step = (right - x) // 4
        for i, name in enumerate(SEVERITIES[:4]):
            n, at = _count(s, name), x + step * i
            c.text(at, y0 + 75, n, width=step - 1, face="strong", size=12,
                   colour=severity_colour(name) if n != "0" else MUTED, align="center")
            c.text(at, y0 + 86, SHORT.get(name, name), width=step - 1, size=10, colour=MUTED,
                   align="center")

    def _none(self, c: Canvas, box, look: Look) -> None:
        w.card(c, box)
        c.text(box[0] + w.PAD, box[1] + 16, "No scan yet", width=w.INNER, colour=DIM)
