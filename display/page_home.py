# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Home: the state of everything at a glance. The last scan's grade is the big thing,
or the scan that is running now; below it where the Pi can be reached and one mark each
for the two hotspot switches."""
from __future__ import annotations

from typing import Optional

from display import widgets as w
from display.gfx import (CYAN, DIM, INK, MUTED, WARN, WIDTH, Canvas, choose, fit, grade_colour,
                         level_colour, size_for, text_width)
from display.keys import stuck_words
from display.model import Hotspot, Model
from display.pages import Block, Clock, Look, Page, page
from display.words import ago, elapsed, few


def short_state(h: Hotspot) -> str:
    """The switch's state in a word or two; the details are on its own page."""
    if h.on is None:
        return "?"
    if not h.on:
        return "check" if h.lingers else "off"
    if h.up:
        return "up"
    return "ready" if h.level == "ok" else "check"


@page
class Home(Page):
    name, title, order = "home", "Sentinel", 10
    ok = "menu"

    def on_ok(self, app) -> None:
        app.open_menu()

    def heading(self, c: Canvas, m: Model, clock: Clock, place: Optional[tuple]) -> None:
        if m.system.undervoltage == "now":          # it matters most on battery
            w.icon(c, "bolt", 3, 2, WARN)
        else:
            w.icon(c, "shield", 3, 2, CYAN)
        time = clock.now.strftime("%H:%M")
        used = text_width(time, "mono", 13)
        c.text(18, 13, m.name or self.title, width=WIDTH - 4 - used - 6 - 18, face="title",
               size=13)
        c.text(WIDTH - 4 - used, 13, time, width=used, face="mono", size=13)

    def moving(self, m: Model) -> float:
        return 4.0 if m.running else 0.0

    def blocks(self, m: Model, clock: Clock) -> list:
        last = self._stuck if m.needs_setup and m.stuck else self._switches
        return [Block("scan", 66, lambda c, box, look: self._scan(c, box, look, m, clock)),
                Block("address", 16, lambda c, box, look: self._address(c, box, m)),
                Block("switches", 33, lambda c, box, look: last(c, box, m))]

    # --- the last scan, or the running one --------------------------------
    def _scan(self, c: Canvas, box, look: Look, m: Model, clock: Clock) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box)
        x, right = x0 + 6, x1 - 6
        if m.running:
            self._running(c, box, look, m, clock, back)
            return
        s = m.scan
        if s is None:
            w.icon(c, "radar", x, y0 + 10, MUTED, back, size=30)
            c.text(x + 40, y0 + 23, "No scan yet", width=right - x - 40, face="strong")
            c.text(x, y1 - 6, "See the Scan page", width=right - x, size=10, colour=DIM)
            return
        graded = s.grade in tuple("ABCDF")
        c.text(x, y0 + 46, s.grade if graded else "–", width=38, face="title",
               size=54 if graded else 40, colour=grade_colour(s.grade), align="center")
        left, n = x + 46, few(s.devices)
        used = 4 + c.text(left, y0 + 20, n, width=right - left, face="title", size=17)
        words = ("device", "host") if s.devices == 1 else ("devices", "hosts")
        c.text(left + used, y0 + 20, choose((*words, ""), right - left - used, "text", 10),
               width=right - left - used, size=10, colour=DIM)
        face, colour = ("strong", WARN) if s.attention else ("text", DIM)
        lines = (f"{few(s.attention)} {'needs' if s.attention == 1 else 'need'}",
                 "attention") if graded else ("not graded",)
        c.lines(left, y0 + 35, lines, width=right - left, step=12, face=face, colour=colour)
        # a long title is shortened, but never the time
        when = f", {ago(s.at, clock.now)}"
        what = fit(s.trouble.capitalize() or s.title,
                   right - x - text_width(when, "text", 10) - 2, "text", 10)
        c.text(x, y1 - 6, what + when, width=right - x, size=10,
               colour=WARN if s.trouble else MUTED)

    @staticmethod
    def _running(c: Canvas, box, look: Look, m: Model, clock: Clock, back) -> None:
        x0, y0, x1, y1 = box
        x, right, now = x0 + 6, x1 - 6, m.running
        at, count = now.place
        # with the step below the time, and a bar below everything, the rest moves up
        head, time, name = (13, 29, 12) if at else (20, 41, 6)
        w.radar(c, (x + 1, y0 + head - 10, x + 41, y0 + head + 30), look.t, back)
        left, room, colour = x + 49, right - x - 49, WARN if now.stopping else CYAN
        c.text(left, y0 + head, "Stopping" if now.stopping else "Scanning", width=room,
               face="strong", colour=colour)
        since = elapsed(now.since, clock.now)
        short = ":" in since                    # from an hour on it is in words
        face = "mono" if short else "title"
        c.text(left, y0 + time, since, width=room, face=face,
               size=17 if short else size_for(since, room, face, (13, 12, 11, 10)))
        c.text(x, y1 - name, now.title, width=right - x, size=10, colour=DIM)
        if at:
            c.text(left, y0 + 41, choose((f"Step {at} of {count}", f"{at} of {count}"), room,
                                         "text", 10), width=room, size=10, colour=DIM)
            w.bar(c, (x, y1 - 6, right, y1 - 3), now.done, colour)

    # --- where the Pi can be reached ---------------------------------------
    def _address(self, c: Canvas, box, m: Model) -> None:
        x0, y0, x1, y1 = box
        if not m.address:
            c.text(x0 + 3, y0 + 12, "No network connection", width=x1 - x0 - 6, size=10,
                   colour=WARN)
            return
        # the whole address, and the interface where there is room for it as well
        room = x1 - x0 - 6
        spare = room - text_width(m.interface, "text", 10) - 6
        size = size_for(m.address, spare, "mono", (12, 10))
        both = text_width(m.address, "mono", size) <= spare
        used = c.text(x0 + 3, y0 + 12, m.address, width=room, face="mono",
                      size=size if both else 12)
        if both:
            c.text(x0 + 3 + used + 6, y0 + 12, m.interface, width=room - used - 6, size=10,
                   colour=MUTED, align="right")

    # --- the two switches ---------------------------------------------------
    def _switches(self, c: Canvas, box, m: Model) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box)
        for i, (which, name, sign) in enumerate((("provisioning", "Provisioning", "wifi"),
                                                 ("mgmt", "Hotspot", "broadcast"))):
            h, base = m.hotspot(which), y0 + 12 + 15 * i
            colour = level_colour(h.level) if h.on or h.lingers else MUTED
            w.icon(c, sign, x0 + 5, base - 9, colour, back, size=11)
            state = short_state(h)
            lead = text_width(name, "text", 10)
            c.text(x0 + 20, base, name, width=lead, size=10, colour=INK if h.on else DIM)
            c.text(x0 + 22 + lead, base, state, width=x1 - x0 - 28 - lead, face="strong",
                   size=10, colour=colour, align="right")

    def _stuck(self, c: Canvas, box, m: Model) -> None:
        """In their place while the button set-up cannot be finished, and why it cannot."""
        x0, y0, x1, y1 = box
        back = w.card(c, box, colour=WARN)
        w.icon(c, "warning", x0 + 6, y0 + 4, WARN, back)
        c.lines(x0 + 23, y0 + 14, stuck_words(m.stuck, m.keys, short=True), width=x1 - x0 - 27,
                step=12, size=10)
