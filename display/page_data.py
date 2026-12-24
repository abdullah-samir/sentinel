# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Data: what the scans rely on and how old it is, a refresh of it, and which of the engine's
tools could run now."""
from __future__ import annotations

from typing import List

from display import actions_pi, parts
from display import widgets as w
from display.gfx import INK, OK, WARN, Canvas
from display.model import Model
from display.overlays import Message
from display.pages import Block, Clock, Look, Page, page
from display.pi_sheets import BROKE, FeedsSheet, ToolsSheet, feed_age, updating
from display.words import duration


def start_update(app) -> None:
    def work() -> actions_pi.Answer:
        answer = actions_pi.update(app.config)
        app.facts.refresh("feeds", "updating", "tools")
        return answer

    def done(answer) -> None:
        answer = answer or BROKE
        app.tell(Message("Data updated" if answer.ok else "Not all updated", answer.lines,
                         good=answer.ok))
    app.do("update", work, done, background=True)


@page
class DataPage(Page):
    name, title, order, source = "data", "Data", 120, "feeds"
    icon = "data"

    def moving(self, m: Model) -> float:
        return 4.0 if updating(m) or {"feeds", "tools"} & set(m.late) else 0.0

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        out = [Block("updating", 34, lambda c, box, look: self._updating(
            c, box, look, m, clock))] if updating(m) else []
        if m.feeds:
            out += self._feeds(m)
        else:
            out.append(parts.waiting("feeds") if "feeds" in m.late else
                       parts.text("feeds", "Nothing is known about the data."))
        if not updating(m) and not m.readonly:
            out.append(self._update(m))
        out.append(self._tools(m))
        if m.feeds:
            out.append(parts.row("about", "What it is for", icon="list",
                                 on_ok=lambda app: app.open(FeedsSheet())))
        return out

    @staticmethod
    def _feeds(m: Model) -> List[Block]:
        gone, old = [f for f in m.feeds if not f.present], [f for f in m.feeds if f.old]
        said = "Some of it is missing. Scans check less." if gone else \
            "Some of it is old. Scans do not know what is newer." if old else \
            "Some of it is not complete. Scans can miss something." \
            if any(f.gaps for f in m.feeds) else ""
        out = [parts.warning("old", said)] if said else []
        return out + [parts.pairs("feeds", [(f.title, *feed_age(f)) for f in m.feeds])]

    @staticmethod
    def _update(m: Model) -> Block:
        busy = "A scan is running" if m.running else m.job.busy if m.job else \
            "No network now" if not m.online else ""
        return parts.hold("update", "Update now", sub="Takes a while", icon="again",
                          about="", ok="go", busy=busy, on_ok=start_update)

    @staticmethod
    def _updating(c: Canvas, box, look: Look, m: Model, clock: Clock) -> None:
        x0, y0, x1, _ = box
        back = w.card(c, box)
        used = c.text(x0 + w.PAD, y0 + 14, "Updating", width=80, face="strong", colour=parts.CYAN)
        w.dots(c, x0 + w.PAD + used + 6, y0 + 8, look.t, back)
        seconds = (clock.now - m.updating).total_seconds() if m.updating else 0
        c.text(x0 + w.PAD, y0 + 27, f"for {duration(int(seconds))}" if seconds >= 60 else
               "It has just begun", width=w.INNER, size=10, colour=parts.DIM)

    @staticmethod
    def _tools(m: Model) -> Block:
        ready, count = sum(t.ready for t in m.tools), len(m.tools)
        return parts.row(
            "tools", "Tools", icon="gear", value=f"{ready} of {count}" if count else "",
            value_colour=INK if ready == count else WARN,
            sub="All can run now" if count and ready == count else f"{count - ready} cannot run now"
            if count else "Checking" if "tools" in m.late else "Not known",
            colour=OK if count and ready == count else parts.CYAN,
            on_ok=lambda app: app.open(ToolsSheet()))
