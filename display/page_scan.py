# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scan: the kinds of scan that can be started and the last one that ended; or, while one
runs, how far it is. Each kind opens a sheet of its own (display/scan_setup.py). The scan
itself is the project's own command line (display/actions.py): it takes the appliance's one
run slot and applies the scope and safety rules."""
from __future__ import annotations

from dataclasses import replace
from typing import List, Optional

from display import parts, receipt
from display import widgets as w
from display.gfx import (BG, CYAN, DIM, INK, MUTED, OK, WARN, Canvas, choose, grade_colour,
                         size_for, wrap)
from display.model import Model, Outcome, Scan
from display.pages import Block, Clock, Look, Page, page, text_rows
from display.scan_setup import MoreScans, open_setup, steps
from display.sheets import Text
from display.words import ago, elapsed, few

MESSAGE_LINES = 6                           # of a message; it wraps, and ends in an ellipsis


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
    name, title, order, source = "scan", "Scan", 30, "scan"
    icon = "radar"

    def moving(self, m: Model) -> float:
        return 4.0 if m.running or (m.job and m.job.what == "scan") or (
            not m.presets and "presets" in m.late) else 0.0

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        starting = bool(m.job and m.job.what == "scan" and not m.running)
        if m.running:
            out = self._progress(m, clock)
        elif starting:
            out = [Block("running", 71, lambda c, box, look: self._starting(c, box, look, m))]
        else:
            out = [] if m.readonly else self._kinds(m)
        said = message(m, bool(m.running or starting))
        if said is not None:
            # How the start went is what the user waits for; how the last scan ended belongs to
            # that scan. Below what is running, and the row that stops it, there is room.
            top = sum(b.name.startswith(("running", "sending", "stop")) for b in out)
            out.insert(top if said is m.outcome else len(out), self._message(said))
        if m.scan:
            out.append(Block("last", 91, lambda c, box, look: self._last(
                c, box, look, m.scan, clock), rows=[28, 40, 52, 64], ok="results",
                on_ok=lambda app: app.show_page("results")))
        elif not (m.running or starting):
            out.append(parts.text("none", "No scan yet"))
        return out

    def _kinds(self, m: Model) -> List[Block]:
        if not m.presets:
            return [parts.waiting()] if "presets" in m.late else [parts.warning(
                "no-kinds", "The kinds of scan cannot be read. The panel's log says why.")]
        out = [parts.row(f"kind-{p.workflow}", p.title, icon=p.icon, on_ok=lambda app,
                         name=p.workflow: open_setup(app, name)) for p in m.presets if p.goal]
        more = sum(not p.goal for p in m.presets)
        return out + ([parts.row("more", "More scans", icon="list", value=str(more),
                                 on_ok=lambda app: app.open(MoreScans()))] if more else [])

    def _progress(self, m: Model, clock: Clock) -> List[Block]:
        now = m.running
        out = [Block("running", 77, lambda c, box, look: self._running(c, box, look, m, clock))]
        above, below = receipt.sending(m)
        out += above
        if not self._stopping(m) and not m.readonly:
            out.append(parts.hold("stop", "Stop scan", about=now.began, icon="stop", colour=WARN,
                                  ok="stop", busy=m.job.busy if m.job else "",
                                  on_ok=lambda app: app.stop_scan(now.began)))
        out += below
        if now.steps:
            out.append(parts.row("steps", "Steps", icon="list", value="{} of {}".format(*now.place)
                                 if now.place[0] else "", on_ok=_open_steps))
        if now.said:
            out.append(parts.row("log", "Log", icon="clock", value=now.said[-1][:5],
                                 on_ok=lambda app: app.open(Text("Log", _log, shows="scan"))))
        if now.devices is not None:
            n = now.devices
            out += [parts.heading("found-title", f"Found: {few(n)} device{'' if n == 1 else 's'}"),
                    parts.counts("found", now.severities)]
        if now.place[0]:                        # else that is what the first card says
            out.append(parts.pairs("what", [("Scan", now.title)] + (
                [("Where", now.target)] if now.target else [])))
        return out

    @staticmethod
    def _stopping(m: Model) -> bool:
        return m.running.stopping or bool(m.job and m.job.what == "stop")

    # --- parts ----------------------------------------------------------------
    def _running(self, c: Canvas, box, look: Look, m: Model, clock: Clock) -> None:
        x0, y0, x1, y1 = box
        now, stopping = m.running, self._stopping(m)
        back = w.card(c, box)
        left, x, room = x0 + w.PAD, x0 + 50, x1 - x0 - 54
        w.radar(c, (x0 + 5, y0 + 4, x0 + 43, y0 + 42), look.t, back)
        c.text(x, y0 + 13, "Stopping" if stopping else "Scanning", width=room, face="strong",
               colour=WARN if stopping else CYAN)
        since = elapsed(now.since, clock.now)
        short = ":" in since                    # from an hour on it is in words
        face = "mono" if short else "title"
        c.text(x, y0 + 29, since, width=room, face=face,
               size=16 if short else size_for(since, room, face, (13, 12, 11, 10)))
        at, count = now.place
        if not at:                              # nothing is known but what it is
            c.text(left, y1 - 17, now.title, width=w.INNER, size=11, face="strong")
            c.text(left, y1 - 5, now.target, width=w.INNER, size=10, colour=DIM)
            return
        c.text(x, y0 + 42, choose((f"Step {at} of {count}", f"{at} of {count}"), room, "text", 10),
               width=room, size=10, colour=DIM)
        w.bar(c, (left, y0 + 47, x1 - w.PAD, y0 + 50), now.done, WARN if stopping else CYAN)
        title = now.steps[at - 1].title         # without the tool's name when it is too long
        c.text(left, y1 - 17, choose((title, title.partition(" (")[0]), w.INNER, "strong", 11),
               width=w.INNER, size=11, face="strong")
        c.text(left, y1 - 5, now.stage or now.target, width=w.INNER, size=10, colour=DIM)

    @staticmethod
    def _starting(c: Canvas, box, look: Look, m: Model) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box)
        x, room = x0 + 50, x1 - x0 - 54
        w.radar(c, (x0 + 5, y0 + 5, x0 + 43, y0 + 43), look.t, back)
        c.text(x, y0 + 22, "Starting", width=room, face="strong", colour=CYAN)
        w.dots(c, x, y0 + 29, look.t, back)
        c.text(x0 + w.PAD, y1 - 11, "Takes a few seconds.", width=w.INNER, size=10,
               colour=DIM)

    @staticmethod
    def _message(said: Outcome) -> Block:
        return parts.text("message", said.text, sign="check" if said.ok else "warning",
                          colour=OK if said.ok else WARN, limit=MESSAGE_LINES)

    def _last(self, c: Canvas, box, look: Look, s: Scan, clock: Clock) -> None:
        x0, y0, x1, y1 = box
        w.card(c, box, focused=look.focused)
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
        said = s.trouble or f"{few(int(s.severities.get('info', 0) or 0))} info"
        used = c.text(x, y0 + 49, said, width=room, size=10, align="right",
                      colour=WARN if s.trouble else MUTED)
        words = (f"{n} device", f"{n} host") if s.devices == 1 else (f"{n} devices", f"{n} hosts")
        c.text(x, y0 + 49, choose((*words, n), room - used - 6, "text", 10),
               width=room - used - 6, size=10)
        if graded:
            verb = "needs" if s.attention == 1 else "need"
            c.text(x, y0 + 61, f"{few(s.attention)} {verb} attention", width=room, size=10,
                   face="strong" if s.attention else "text", colour=WARN if s.attention else DIM)
        parts.numbers(c, x, y0 + 75, room, s.severities)


# --------------------------------------------------------------------------- #
# the sheets of the running scan
# --------------------------------------------------------------------------- #
def _over(m: Model) -> List[Block]:
    return [parts.text("over", "The scan has ended. LEFT goes back.")]


def _steps(m: Model, clock: Clock) -> List[Block]:
    now = m.running
    if not now or not now.steps:
        return _over(m)
    at = now.place[0] - 1                   # it may have run, and be followed up now
    return [steps("steps", tuple(
        replace(s, reason=f"Follow-up: {now.stage}") if i == at and s.status == "ran" and now.stage
        else s for i, s in enumerate(now.steps)))]


def _open_steps(app) -> None:
    """With the step at work in view, and the one before it."""
    sheet, now = Text("Steps", _steps, shows="scan"), app.model().running
    if now and now.place[0] > 2:
        sheet.view.offset = steps("steps", now.steps[:now.place[0] - 2]).height
    app.open(sheet)


def _log(m: Model, clock: Clock) -> List[Block]:
    """The newest line first, each with its time."""
    now = m.running
    return [_line(i, words) for i, words in enumerate(reversed(now.said))] \
        if now and now.said else _over(m)


def _line(i: int, words: str) -> Block:
    time, _, text = words.partition(" ")
    lines = wrap(text, w.INNER - 32, "text", 10) or ("",)

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0 = box[:2]
        c.text(x0 + 3, y0 + 10, time, width=30, size=10, colour=MUTED)
        c.lines(x0 + 35, y0 + 10, lines, width=w.INNER - 32, step=12, size=10,
                colour=INK if i == 0 else DIM)
    return Block(f"line{i}", 2 + 12 * len(lines), paint, rows=text_rows(len(lines), 10))
