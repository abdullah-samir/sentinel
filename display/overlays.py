# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What can lie over a page: the question before a switch moves, a message, the join
code, the button set-up. Also the two pictures without keys: the ambient page and the one
for a page that broke.

An overlay draws itself and says what a key does to it. It asks the panel
(:class:`display.app.App`) for everything else, so none of this touches the hardware, a
file or a thread.
"""
from __future__ import annotations

from typing import Dict, Optional, Sequence, Tuple

from core.hardware.gpio_buttons import pin_name
from display import widgets as w
from display.actions import NAMES, JoinCode, Question, question
from display.gfx import (BG, BLACK, CARD, CYAN, DIM, HEIGHT, INK, LINE, MUTED, OK, TOKENS, WARN,
                         WHITE, WIDTH, Canvas, grade_colour, level_colour, mix, size_for,
                         text_width, wrap)
from display.keys import KEYS, stuck_words
from display.model import Model
from display.pages import (HOLD_S, Block, Clock, Frame, Layout, Look, View, bottom_line,
                           scroll_window, text_rows)

DIALOG_S = 20.0                             # without a press: the question goes away
CODE_S = 60.0
SETUP_S = 60.0
START_AGAIN_S = 1.0


class Overlay:
    """``quiet_s``: it closes after so long without a press. ``app.fresh(at)`` tells whether
    a press began after the overlay had appeared; anything that changes something asks."""

    quiet_s: Optional[float] = None
    moving = 0.0                            # pictures per second it needs
    raw = False                             # wants pins (press_pin), not keys (press)

    def draw(self, m: Model, clock: Clock, held: float) -> Frame:
        raise NotImplementedError

    def press(self, app, key: str, at: float) -> None:
        raise NotImplementedError

    def quiet(self, app) -> None:
        """Nobody pressed anything for ``quiet_s``."""
        app.close()

    def news(self, app) -> None:
        """New data has arrived while it is open."""


# --------------------------------------------------------------------------- #
# the question before a switch moves
# --------------------------------------------------------------------------- #
class Dialog(Overlay):
    quiet_s = DIALOG_S
    BAR = (4, HEIGHT - 35, WIDTH - 4, HEIGHT - 16)

    def __init__(self, asked: Question) -> None:
        self.question = asked

    def draw(self, m: Model, clock: Clock, held: float) -> Frame:
        q, c = self.question, Canvas()
        w.title_bar(c, NAMES[q.which])
        way = "on" if q.turn_on else "off"
        title, room = "Not possible" if q.blocked else f"Turn {way}?", WIDTH - 12
        if q.warning or q.blocked:
            w.icon(c, "warning", WIDTH - 23, 19, WARN, size=17)
            room -= 21
        c.text(6, 33, title, width=room, face="title", colour=INK,
               size=size_for(title, room, "title", (16, 15, 14, 13)))
        texts = [(q.warning, WARN)] if q.warning else []
        bottom = HEIGHT - w.HINT_H - 3 if q.blocked else self.BAR[1] - 3
        w.paragraphs(c, (6, 41, WIDTH - 6, bottom), texts + [(text, DIM) for text in q.text])
        if q.blocked:
            w.key_hint(c, [("OK", "close")])
        else:
            w.hold_bar(c, self.BAR, "Keep holding" if held else f"Hold OK: turn {way}", held,
                       CYAN if q.turn_on else WARN)
            w.key_hint(c, [("l", "cancel")])
        return Frame(c.img, [c])

    def press(self, app, key: str, at: float) -> None:
        if key == "left" or self.question.blocked and app.fresh(at):
            app.close()
        elif key == "ok" and app.fresh(at):
            app.hold_for(HOLD_S, self._confirmed, shown=True)

    def _confirmed(self, app) -> None:
        if app.overlay is self:             # a question that has gone cannot be answered
            app.do_switch(self.question.which, self.question.turn_on)

    def news(self, app) -> None:
        """The network goes while "Turn off?" is open, and the answer would lock the owner
        out: the question says so at once, and wants a new answer."""
        now = question(self.question.which, app.model())
        if now.turn_on != self.question.turn_on:        # somebody else has moved the switch
            app.close()
        elif now != self.question:
            self.question = now
            app.ask_anew()


# --------------------------------------------------------------------------- #
# a message: why something was refused, or what to keep in mind
# --------------------------------------------------------------------------- #
class Message(Overlay):
    """Stays until a key closes it, so that somebody who walked away still finds it."""

    def __init__(self, title: str, lines: Sequence[str], *, good: bool = False) -> None:
        self.title, self.texts, self.good = title, [t for t in lines if str(t).strip()], good
        self.view = View()

    def _layout(self) -> Layout:
        """In the largest letters that need no scrolling, else in small ones."""
        for size in (12, 11, 10):
            layout = Layout([self._block(i, text, size) for i, text in enumerate(self.texts)])
            if layout.height <= layout.window:
                break
        return layout

    def _block(self, i: int, text: str, size: int) -> Block:
        lines, first, step = wrap(text, w.INNER, "text", size), size + 3, size + 2

        def paint(c: Canvas, box, look: Look) -> None:
            w.card(c, box)
            c.lines(box[0] + w.PAD, box[1] + first, lines, width=w.INNER, step=step, size=size)
        return Block(f"text{i}", first + step * (len(lines) - 1) + 8, paint,
                     rows=text_rows(len(lines), first, step))

    def draw(self, m: Model, clock: Clock, held: float) -> Frame:
        layout, c = self._layout(), Canvas()
        self.view.offset = layout.clamp(self.view.offset)
        column = scroll_window(c, layout, self.view.offset, lambda block: Look())
        w.icon(c, "check" if self.good else "warning", 3, 2, OK if self.good else WARN)
        c.text(19, 13, self.title, width=WIDTH - 23, face="title", size=13)
        ways = "".join(way for way, more in (("u", self.view.offset > 0),
                                             ("d", self.view.offset < layout.last)) if more)
        w.key_hint(c, [("OK", "close")] + ([(ways, "more")] if ways else []))
        return Frame(c.img, [c, column])

    def press(self, app, key: str, at: float) -> None:
        if key in ("up", "down"):
            layout = self._layout()
            self.view.offset = layout.scrolled(layout.clamp(self.view.offset),
                                               1 if key == "down" else -1)
        elif app.fresh(at):
            app.close()


# --------------------------------------------------------------------------- #
# the join code
# --------------------------------------------------------------------------- #
class Code(Overlay):
    """A QR code that joins a phone to the hotspot; the network's name below it."""

    quiet_s = CODE_S
    QUIET = 2                               # light modules around the code
    TEXT = 37                               # pixels for the three lines below it

    def __init__(self, code: JoinCode, which: str) -> None:
        self.code, self.which = code, which

    def draw(self, m: Model, clock: Clock, held: float) -> Frame:
        c = Canvas(colour=WHITE)
        rows, count = self.code.rows, len(self.code.rows)
        room = HEIGHT - self.TEXT
        scale = max(1, min(WIDTH, room) // (count + 2 * self.QUIET))
        size = count * scale
        left, top = (WIDTH - size) // 2, (room - size) // 2
        c.rect((left, top, left + size, top + size), fill=WHITE)
        for y, row in enumerate(rows):
            x = 0
            while x < count:                # one rectangle per run of dark modules
                end = x
                while end < count and row[end]:
                    end += 1
                if end > x:
                    c.rect((left + x * scale, top + y * scale, left + end * scale,
                            top + (y + 1) * scale), fill=BLACK)
                x = end + 1
        up = m.hotspot(self.which).up
        grey = mix(WHITE, BLACK, .68)
        c.text(1, HEIGHT - 29, "Scan with a phone to join" if up else "Works once it is up",
               width=WIDTH - 2, size=10, colour=grey if up else BLACK, align="center",
               face="text" if up else "strong")
        c.text(4, HEIGHT - 16, self.code.ssid, width=WIDTH - 8, face="strong", size=12,
               colour=BLACK, align="center")
        c.text(4, HEIGHT - 4, "Any key closes", width=WIDTH - 8, size=10, colour=grey,
               align="center")
        return Frame(c.img, [c])

    def press(self, app, key: str, at: float) -> None:
        if app.fresh(at):                   # not the second half of a double press
            app.close()

    def news(self, app) -> None:
        if app.model().hotspot(self.which).on is False:         # it leads nowhere any more
            app.close()


# --------------------------------------------------------------------------- #
# the button set-up
# --------------------------------------------------------------------------- #
PAD = {"up": (0, -1), "left": (-1, 0), "ok": (0, 0), "right": (1, 0), "down": (0, 1)}


def draw_pad(c: Canvas, cx: int, cy: int, states: Dict[str, str], step: int = 21) -> None:
    """The five keys around (cx, cy). ``states``: key -> "want", "done" or "lit"."""
    for key, (dx, dy) in PAD.items():
        x, y, half = cx + dx * step, cy + dy * step, 9
        state = states.get(key, "")
        fill = {"want": CYAN, "lit": CYAN, "done": mix(BG, OK, .3)}.get(state, CARD)
        edge = {"want": CYAN, "lit": CYAN, "done": OK}.get(state, LINE)
        c.rect((x - half, y - half, x + half + 1, y + half + 1), fill=fill, outline=edge,
               radius=4)
        ink = BG if state in ("want", "lit") else OK if state == "done" else MUTED
        if key == "ok":
            c.text(x - half, y + 4, "OK", width=2 * half + 1, face="strong", size=10, colour=ink,
                   align="center")
        else:
            wide = key in ("up", "down")
            w.arrow(c, x - (3 if wide else 1), y - (1 if wide else 3), key, ink, size=7)


class Setup(Overlay):
    """Asks for the five keys one after another, then lets the user try them."""

    quiet_s = SETUP_S
    raw = True

    def __init__(self) -> None:
        self.found: Dict[str, int] = {}
        self.refused = ""                   # the key a button already is
        self.lit = ""                       # try-out: the key that was pressed last
        self.failed = False                 # the result could not be saved

    @property
    def wanted(self) -> str:
        """The key that is asked for now, "" in the try-out."""
        return next((key for key in KEYS if key not in self.found), "")

    def draw(self, m: Model, clock: Clock, held: float) -> Frame:
        c, want = Canvas(), self.wanted
        w.title_bar(c, "Set up buttons" if want else "Try the buttons")
        if want:
            step = f"{len(self.found) + 1} of {len(KEYS)}"
            c.text(6, 30, "Press the button for", width=WIDTH - 12, size=11, colour=DIM)
            c.text(6, 48, want.upper(), width=70, face="title", size=17, colour=CYAN)
            c.text(80, 47, step, width=WIDTH - 86, size=10, colour=MUTED, align="right")
        else:
            c.text(6, 32, "Press each one to try", width=WIDTH - 12, size=10)
            c.text(6, 44, "it. All good? Save.", width=WIDTH - 12, size=10)
        states = {key: "done" for key in self.found}
        states[want or self.lit] = "want" if want else "lit"
        draw_pad(c, WIDTH // 2, 84, states)
        self._footer(c, m, held)
        return Frame(c.img, [c])

    def _footer(self, c: Canvas, m: Model, held: float) -> None:
        """Below the drawing: what went wrong, or the bar; then how this ends."""
        said = "Could not be saved" if self.failed else \
            f"That is {self.refused.upper()} already" if self.refused else ""
        bar = (4, HEIGHT - 44, WIDTH - 4, HEIGHT - 28)
        if held:
            w.hold_bar(c, bar, "Keep holding: save" if self.lit == "ok" else
                       "Keep holding: again", held, CYAN)
        elif said:
            c.rect(bar, fill=CARD, outline=WARN, radius=4)
            c.text(7, bar[3] - 5, said, width=WIDTH - 14, size=10, colour=WARN, align="center")
        c.line([(0, HEIGHT - 26), (WIDTH - 1, HEIGHT - 26)], TOKENS["border"])
        if self.wanted and m.stuck:         # pressing that one does nothing: say why
            w.icon(c, "warning", 3, HEIGHT - 20, WARN)
            c.lines(19, HEIGHT - 15, stuck_words(m.stuck, self.found, short=True),
                    width=WIDTH - 21, step=12, size=10, colour=WARN)
        elif self.wanted:
            c.lines(4, HEIGHT - 15, ("Stops after 60 s", "without a press."), width=WIDTH - 8,
                    step=12, size=10, colour=MUTED)
        else:
            w.key_hint(c, [("hold OK", "save")], base=HEIGHT - 15, rule=False)
            w.key_hint(c, [("hold l", "start again")], rule=False)

    def press_pin(self, app, pin: int, at: float) -> None:
        if not app.fresh(at):
            return
        owner = next((key for key, p in self.found.items() if p == pin), "")
        if self.wanted:
            self.refused = owner
            if not owner:
                self.found[self.wanted] = pin
                app.ask_anew()              # for the next key, which needs a new press
            return
        self.lit, self.failed = owner, False
        if owner == "ok":
            app.hold_for(HOLD_S, self._save, shown=True)
        elif owner == "left":
            app.hold_for(START_AGAIN_S, self._again, shown=True)

    def _save(self, app) -> None:
        self.failed = not app.set_mapping(self.found)
        if not self.failed:
            app.go_home()

    def _again(self, app) -> None:
        self.found, self.lit, self.refused = {}, "", ""
        app.ask_anew()

    def quiet(self, app) -> None:
        app.leave_setup()

    def __repr__(self) -> str:
        return "Setup(" + ", ".join(f"{k}={pin_name(p)}" for k, p in self.found.items()) + ")"


# --------------------------------------------------------------------------- #
# pictures without keys
# --------------------------------------------------------------------------- #
_SHIFTS = ((0, 0), (3, -7), (-3, 9), (5, 4), (-5, -11), (2, 12), (-2, -4), (4, -14), (-4, 6))


def ambient(m: Model, clock: Clock) -> Frame:
    """After three minutes without a press: the time, and a mark for each thing that is on.
    Nearly all black, and never in the same place for long."""
    c = Canvas(colour=BLACK)
    dx, dy = _SHIFTS[(clock.now.hour * 60 + clock.now.minute) % len(_SHIFTS)]
    time, day = clock.now.strftime("%H:%M"), clock.now.strftime("%a %-d %b")
    used = text_width(time, "title", 38)
    c.text((WIDTH - used) // 2 + dx, 82 + dy, time, width=used, face="title", size=38,
           colour=mix(BLACK, INK, .62))
    c.text(14 + dx, 99 + dy, day, width=WIDTH - 28, size=12, colour=mix(BLACK, DIM, .55),
           align="center")
    marks = [(sign, level_colour(h.level)) for sign, h in
             (("wifi", m.provisioning), ("broadcast", m.mgmt)) if h.on or h.lingers]
    if m.running:
        marks.append(("radar", CYAN))
    if m.system.undervoltage == "now":
        marks.append(("bolt", WARN))
    graded = bool(m.scan) and m.scan.grade in tuple("ABCDF")
    wide = 20 * len(marks) + (12 if graded else 0) - (0 if graded else 8)
    x = (WIDTH - wide) // 2 + dx
    if graded:
        c.text(x, 121 + dy, m.scan.grade, width=12, face="title", size=14,
               colour=mix(BLACK, grade_colour(m.scan.grade), .6))
        x += 20
    for sign, colour in marks:
        w.icon(c, sign, x, 110 + dy, mix(BLACK, colour, .6), BLACK)
        x += 20
    return Frame(c.img, [c])


def splash(clock: Clock) -> Frame:
    """While everything is being read for the first time."""
    c = Canvas()
    w.icon(c, "shield", (WIDTH - 40) // 2, 40, CYAN, size=40)
    c.text(4, 103, "Sentinel", width=WIDTH - 8, face="title", size=17, align="center")
    w.dots(c, WIDTH // 2 - 9, 114, clock.t, BG)
    return Frame(c.img, [c])


def broken(title: str, place: Optional[Tuple[int, int]] = None,
           m: Model = Model()) -> Frame:
    """For a page that raised an exception. The log has the details."""
    c = Canvas()
    w.title_bar(c, title, place=place)
    w.icon(c, "warning", 6, 28, WARN, size=20)
    c.lines(6, 66, ("This page cannot", "be shown."), width=WIDTH - 12, step=16, face="strong",
            size=12)
    c.lines(6, 101, ("The reason is in the", "panel's log. The other", "pages still work."),
            width=WIDTH - 12, step=13, size=10, colour=DIM)
    bottom_line(c, m, [("lr", "page")])
    return Frame(c.img, [c])
