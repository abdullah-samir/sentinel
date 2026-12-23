# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The page of a master switch: the switch, what it amounts to, and the hotspot's data.

Shared by page_provisioning.py and page_hotspot.py. What is shown is what is on disk and
what the service behind the switch reports; the panel never assumes that a change it
asked for has happened."""
from __future__ import annotations

from typing import List, Optional, Tuple

from display import widgets as w
from display.gfx import (CYAN, DIM, INK, MUTED, OK, WARN, Canvas, level_colour, text_width,
                         wrap)
from display.model import ABSENT, Hotspot, Model
from display.pages import Block, Clock, Look, Page, text_rows
from display.words import ago, few

SLIDE_S = 0.2                               # the knob's way from one end to the other


def state_words(h: Hotspot) -> str:
    """The service's own words, without the "ON, BUT" the big switch already says."""
    return h.label.removeprefix("OFF, BUT ").removeprefix("ON, BUT ").removeprefix("ON, ")


class SwitchPage(Page):
    source = "switches"
    which = ""                              # "provisioning" or "mgmt"
    off_words = ""                          # what being switched off means

    def details(self, h: Hotspot) -> List[Tuple[str, str]]:
        """Further (label, value) lines, after the address and the adapter."""
        raise NotImplementedError

    def more(self, h: Hotspot, clock: Clock) -> List[Block]:
        """Further blocks, between the data and the notes."""
        return []

    def joined(self, h: Hotspot) -> Optional[int]:
        """How many devices use the hotspot now; None = not known, or not worth a word."""
        return None

    def moving(self, m: Model) -> float:
        return 5.0 if m.job and m.job.what == self.which else 0.0

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        h = m.hotspot(self.which)
        working = bool(m.job and m.job.what == self.which)
        # one thing at a time: while the panel is busy the row stays, but offers nothing
        out = [Block("switch", 58 if m.readonly else 46, lambda c, box, look: self._switch(
                         c, box, look, h, m, working),
                     on_ok=lambda panel: panel.ask_switch(self.which),
                     ok="" if m.job else "why" if m.readonly else "switch")]
        if h.on and h.password_set and not working:
            out.append(Block("code", 17, self._code, ok="show",
                             on_ok=lambda panel: panel.show_code(self.which)))
        out.append(self._data(h))
        out += self.more(h, clock)
        for i, note in enumerate(h.notes):
            lines = wrap(note, w.INNER - 5, "text", 10)
            out.append(Block(f"note{i}", 9 + 12 * len(lines), lambda c, box, look, lines=lines:
                             self._note(c, box, lines), rows=text_rows(len(lines))))
        return out

    # --- parts ----------------------------------------------------------------
    def _switch(self, c: Canvas, box, look: Look, h: Hotspot, m: Model, working: bool) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box, focused=look.focused)
        position = 1.0 if h.on else 0.0
        if m.slide is not None and m.slide[0] == self.which:
            done = min(1.0, max(0.0, (look.t - m.slide[1]) / SLIDE_S))
            position = done if h.on else 1.0 - done
        w.switch(c, x0 + 6, y0 + 5, position, back, faint=bool(m.job) or h.on is None)
        x, left, room, base = x0 + 61, x0 + w.PAD, w.INNER, y0 + 40
        if m.readonly:
            w.icon(c, "lock", left, y1 - 15, MUTED, back, size=11)
            c.text(left + 15, y1 - 6, "Read-only panel", width=room - 15, size=10, colour=MUTED)
        if working:
            c.text(x, y0 + 16, "Working", width=x1 - x - 6, face="strong", colour=CYAN)
            w.dots(c, x, y0 + 21, look.t, back)
            c.text(left, base, "Checking and saving", width=room, size=10, colour=DIM)
            return
        c.text(x, y0 + 24, "?" if h.on is None else "ON" if h.on else "OFF", width=x1 - x - 6,
               face="title", size=20, colour=DIM if m.job or not h.on else INK)
        if m.job:
            c.text(left, base, m.job.busy, width=room, size=10, colour=DIM)
            return
        words, colour = state_words(h), level_colour(h.level)
        if h.on is None or not h.label:
            words, colour = "Not known yet" if h.on is None else "Asking the service", MUTED
        elif not h.on and not h.lingers:
            words = self.off_words
        strong = h.on or h.lingers
        joined = self.joined(h)
        if joined is not None:
            n = few(joined)
            lead = text_width(n, "strong", 11)
            room -= lead + 15
            c.text(left + room + 15, base, n, width=lead, face="strong", size=11)
            w.icon(c, "phone", left + room + 3, base - 10, DIM, back, size=11)
        c.text(left, base, words, width=room, colour=colour, face="strong" if strong else "text",
               size=11 if strong else 10)

    def _code(self, c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box, focused=look.focused)
        w.icon(c, "code", x0 + 6, y0 + 3, CYAN, back, size=11)
        c.text(x0 + 21, y0 + 12, "Join code", width=70, face="strong",
               colour=INK if look.focused else DIM)
        w.arrow(c, x1 - 10, y0 + 5, "right", CYAN if look.focused else MUTED, size=7)

    def _data(self, h: Hotspot) -> Block:
        pairs = [("Address", h.address or "not set"), ("Adapter", self._adapter(h)),
                 *self.details(h)]
        rows, bottom = [], 17                           # below the network's name
        for label, value in pairs:
            rows.append(bottom)
            bottom += 12 * w.pair_lines(label, value)

        def paint(c: Canvas, box, look: Look) -> None:
            x0, y0, x1, y1 = box
            back = w.card(c, box)
            w.icon(c, "wifi" if self.which == "provisioning" else "broadcast", x0 + 6, y0 + 3,
                   MUTED, back, size=11)
            c.text(x0 + 21, y0 + 13, h.ssid or "no name set", width=x1 - x0 - 27, face="strong",
                   size=12, colour=INK if h.ssid else MUTED)
            base = y0 + 26
            for label, value in pairs:
                wrong = label == "Adapter" and not h.iface and (h.adapter_note or not h.adapter)
                base = w.pair(c, x0 + w.PAD, base, label, value, colour=WARN if wrong else INK)
        return Block("data", bottom + 2, paint, rows=rows)

    def _note(self, c: Canvas, box, lines) -> None:
        x0, y0, x1, y1 = box
        w.card(c, box)
        c.rect((x0 + 1, y0 + 5, x0 + 3, y1 - 5), fill=WARN)
        c.lines(x0 + w.PAD + 3, y0 + 13, lines, width=w.INNER - 4, step=12, size=10, colour=DIM)

    def _adapter(self, h: Hotspot) -> str:
        """The one the hotspot is on now, which can be another than the chosen one."""
        # A name says nothing about an adapter that is not there: the kernel hands wlan0,
        # wlan1, ... out in the order it finds them.
        return h.iface or ("unplugged" if h.adapter_note == ABSENT else
                           h.adapter_note or h.adapter or "not chosen")


def join_block(h: Hotspot, clock: Clock) -> Optional[Block]:
    """How the last attempt to join a network through the setup page ended."""
    if h.join is None:
        return None
    words, colour = {"success": ("Connected", OK), "wrong_credentials": ("Wrong password", WARN),
                     "joined_no_internet": ("No internet", WARN)}.get(h.join.kind,
                                                                      ("Failed", WARN))

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        w.card(c, box)
        x, when = x0 + w.PAD, ago(h.join.at, clock.now)
        c.text(x, y0 + 13, "Last join", width=41, size=10, colour=MUTED)
        c.text(x + 44, y0 + 13, when, width=w.INNER - 44, size=10, colour=MUTED, align="right")
        c.text(x, y0 + 26, words, width=w.INNER, face="strong", colour=colour)
        c.text(x, y0 + 39, h.join.ssid or "unnamed network", width=w.INNER)
    return Block("join", 45, paint, rows=[17, 30])
