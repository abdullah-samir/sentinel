# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The sheet of the movement radar: does something move between the box and its router?

Whoever stands at the panel is the movement. So the answer can be read from across the room: one
large word, on a card that is filled with cyan while something moves; and large digits while one
steps away and the radar learns.

The word comes from the quick values, which are at most a few seconds old. Without them the sheet
says "Reading": an old "No movement" would be a lie.
"""
from __future__ import annotations

from typing import List, Optional, Sequence

from core.radio.files import number
from display import parts
from display import widgets as w
from display.gfx import (BG, CYAN, DIM, INK, LINE, MUTED, Canvas, choose, size_for, text_width,
                         wrap)
from display.model import Model
from display.pages import Block, Clock, Look
from display.radio_parts import RadioPart, RadioSheet, radio_part

COUNTING = {"away": 20, "learning": 60}         # how many seconds each of them lasts
JUDGING = ("still", "moving", "unsure", "paused")
RUNNING = (*COUNTING, *JUDGING)                 # what "now" can be besides "off"

# The large word, the line below it, and the line below the curve.
WORDS = {"still": ("No movement", "noticed for {t}", "Sitting still is missed."),
         "moving": ("Movement", "for {t}", "Your hand counts too."),
         "unsure": ("Cannot tell", "no clear answer yet", "It goes on by itself."),
         "paused": ("Paused", "a scan is running", "It goes on by itself.")}
READING = ("Reading", "", "It goes on by itself.")
LONG_S, NOT_TRUE = 600, "Not true? Learn again."

INTRO = ("An experiment: notices movement between the box and {to}. Put the box down first. Tell "
         "people it is on.")
COUNTDOWN = {"away": ("Step away", "Keep the way to {to} clear."),
             "learning": ("Learning", "Nothing should move now. Pets and fans count too.")}
WITHOUT = "Find it and Reach test work without it."
READONLY = "This panel is set to read-only."
SMALL_PRINT = (
    ("limits", "It tells that something moves, not who, where or how many. It misses people who "
     "sit still or pass by quickly."),
    ("alarm", "An experiment, not an alarm system. A pet, a fan or a neighbour counts too."))
CURVE_IS = ("Above the dashed line for 3 seconds: movement. A gap: not measured. All of it is only "
            "in memory.")

# The rows: what is asked for, title, line below it, the word after "hold OK", icon.
ROWS = {"on": ("on", "Switch on", "for up to 2 hours", "on", "power"),
        "learn": ("on", "Learn again", "takes 80 seconds", "learn", "again"),
        "off": ("off", "Switch off", "deletes the curve", "off", "power")}


@radio_part
class MotionPanel(RadioPart):
    key, title, short, icon, order = "motion", "Movement radar", "Movement", "radar", 100
    hour = False                                # the curve shows the last hour, not the minute

    def open(self, app) -> None:
        self.hour = False
        app.open(MotionSheet(self))

    def awake(self, v: dict) -> bool:
        """Who has switched it on stands away from the box and looks at it."""
        return v.get("now") in RUNNING

    def blocks(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        now, pulse = v.get("now"), m.radio.pulse(self.key)
        to = str(v.get("to") or "your router")
        if now not in RUNNING:                  # "off", or none: the feature itself has failed
            return self._off(v, to, m, new=now == "off" and not v.get("ended"))
        if pulse.get("now") in RUNNING:
            now = pulse["now"]
        else:
            pulse = {}
        return self._counting(now, v, to, m, pulse) if now in COUNTING else \
            self._judging(now, v, m, pulse)

    # --- the four layouts -------------------------------------------------------
    def _off(self, v: dict, to: str, m: Model, new: bool) -> List[Block]:
        """``new``: nothing is wrong, so it says what the radar is. Else: why it is off."""
        out = [parts.text("what", INTRO.format(to=to))] if new else \
            [_word(str(v.get("headline", ""))), *self.trouble(v)]
        if v.get("can"):
            out += _rows(m, self._row(m, "on"))
        if v.get("state") != "not_installed":
            return out + _small_print()
        place = str(v.get("place") or "")
        return [*out, parts.text("without", WITHOUT), *([parts.text("place", place)] if place
                                                        else [])]

    def _counting(self, now: str, v: dict, to: str, m: Model, pulse: dict) -> List[Block]:
        word, sentence = COUNTDOWN[now]
        if v.get("anew") is True:                   # something moved: the engine says what now
            sentence = str(v.get("why") or sentence)
        left = number(pulse.get("left"))
        return [_count(word if pulse else READING[0], left, COUNTING[now]),
                parts.text("how", sentence.format(to=to)),
                *_rows(m, self._row(m, "off", "stops learning"))]

    def _judging(self, now: str, v: dict, m: Model, pulse: dict) -> List[Block]:
        """Every block keeps its name and its height, whatever the answer is: the hand at the box
        changes it while a row is being held."""
        word, small, note = WORDS[now] if pulse else READING
        lasts = number(pulse.get("lasts"), 0)
        if now == "moving" and lasts >= LONG_S:
            note = NOT_TRUE
        if self.hour:
            values = _sixty(v.get("hour"), 100)
            note = _hour_in_words(values)
        else:
            values = _sixty(pulse.get("series"), 1)
        busy = "A scan is running" if now == "paused" else ""
        return [_word(word, small.format(t=_lasted(lasts)), room=True,
                      bright=bool(pulse) and now == "moving"),
                _curve(values, self.hour, self._turn), parts.text("note", note),
                *_rows(m, self._row(m, "learn", busy=busy), self._row(m, "off")),
                *_small_print(), parts.text("curve-is", CURVE_IS)]

    # --- the keys -----------------------------------------------------------------
    def _turn(self, app) -> None:
        self.hour = not self.hour

    def _row(self, m: Model, name: str, sub: str = "", busy: str = "") -> Block:
        """``sub``: another line below the title than usual. ``busy``: why it cannot be used now."""
        verb, title, usual, ok, icon = ROWS[name]
        if m.job and m.job.what == f"radio {verb}":     # it was held: the answer is on its way
            sub = "One moment"
        return parts.hold(name, title, about=name, sub=sub or usual, ok=ok, icon=icon, busy=busy,
                          on_ok=lambda app: self.ask(app, verb))


class MotionSheet(RadioSheet):
    """Goes back to the top whenever it is made of other blocks. The row that was held may have
    been further down, and who has stepped away has to see the digits, later the word."""

    def __init__(self, part: RadioPart) -> None:
        super().__init__(part)
        self._names: List[str] = []

    def draw(self, m: Model, clock: Clock, held: float):
        names = [block.name for block in self.blocks(m, clock)]
        if names != self._names and not held:
            self._names, self.view.focus, self.view.offset = names, "", 0
        return super().draw(m, clock, held)


# --------------------------------------------------------------------------- #
# the cards
# --------------------------------------------------------------------------- #
def _rows(m: Model, *rows: Block) -> List[Block]:
    return [parts.text("readonly", READONLY)] if m.readonly else list(rows)


def _small_print() -> List[Block]:
    return [parts.text(name, words) for name, words in SMALL_PRINT]


def _word(word: str, small: str = "", *, room: bool = False, bright: bool = False) -> Block:
    """The one thing to know, as large as it fits; a long one takes two lines. ``room``: keep the
    room for ``small`` also without it. ``bright``: filled with cyan."""
    size = size_for(word, w.INNER, "title", (20, 18, 17, 16, 15, 14))
    lines: Sequence[str] = (word,)
    if text_width(word, "title", size) > w.INNER:
        size = 16
        lines = wrap(word, w.INNER, "title", size)
    step = size + 1

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, _, y1 = box
        if bright:
            c.rect(box, fill=CYAN, radius=5)
        else:
            w.card(c, box)
        c.lines(x0 + w.PAD, y0 + 20, lines, width=w.INNER, step=step, face="title", size=size,
                colour=BG if bright else INK)
        c.text(x0 + w.PAD, y1 - 7, small, width=w.INNER, face="strong",
               colour=BG if bright else DIM)
    return Block("word", 28 + step * (len(lines) - 1) + (15 if small or room else 0), paint)


def _count(word: str, left: Optional[float], of: int) -> Block:
    """The countdown, to be read while one walks away from it. ``left`` None: not known."""
    digits, share = "", 0.0
    if left is not None:
        seconds = int(min(of, max(0, left)))
        digits = f"{seconds // 60}:{seconds % 60:02d}" if of >= 60 else str(seconds)
        share = 1 - seconds / of

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        w.card(c, box)
        c.text(x0 + w.PAD, y0 + 18, word, width=w.INNER, face="title", size=17)
        c.text(x0 + w.PAD, y0 + 54, digits, width=w.INNER, face="title", size=38, colour=CYAN,
               align="center")
        w.bar(c, (x0 + w.PAD, y1 - 9, x1 - w.PAD, y1 - 5), share, CYAN)
    return Block("count", 72, paint)


def _curve(values: Sequence[Optional[float]], hour: bool, turn) -> Block:
    """The last minute as a curve, or the last hour as columns, on 120 x 35 pixels: two for each
    of the 60 values. What was not measured stays a gap."""
    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        w.card(c, box, focused=look.focused)
        plot = (x0 + 1, y0 + 3, x1 - 1, y1 - 14)
        if hour:
            _columns(c, plot, values)
        else:                                   # the engine puts the limit at 0.4
            w.graph(c, plot, [x for x in values for _ in (0, 1)], CYAN, mark=.4)
            c.line([(plot[0], plot[3]), (plot[2] - 1, plot[3])], LINE)
        c.text(x0 + w.PAD, y1 - 4, "1 h ago" if hour else "1 min ago", width=60, size=10,
               colour=MUTED)
        c.text(x1 - w.PAD - 40, y1 - 4, "now", width=40, size=10, colour=MUTED, align="right")
    return Block("curve", 52, paint, on_ok=turn, ok="1 min" if hour else "1 hour")


def _columns(c: Canvas, plot, values: Sequence[Optional[float]]) -> None:
    """A column for each minute, as high as the share of it that had movement. A calm minute has
    only its piece of the line at the bottom, one that was not measured not even that."""
    x0, y0, _, y1 = plot
    for x, share in zip(range(x0, x0 + 2 * len(values), 2), values):
        if share is not None:
            c.rect((x, y1, x + 2, y1 + 1), fill=LINE)
        if share:
            c.rect((x, y1 - max(3, round((y1 - y0) * share)), x + 2, y1), fill=CYAN)


# --------------------------------------------------------------------------- #
# from the engine's numbers to words and shares
# --------------------------------------------------------------------------- #
def _sixty(values: object, full: float) -> List[Optional[float]]:
    """The newest 60 as shares of ``full``, None for what is missing or no number."""
    known = [number(x) for x in values][-60:] if isinstance(values, list) else []
    return [None] * (60 - len(known)) + [
        None if x is None else min(1.0, max(0.0, x / full)) for x in known]


def _lasted(seconds: float) -> str:
    """"12 s", "12 min", and never more than the hour that is kept."""
    s = int(seconds)
    return "over 1 h" if s >= 3600 else f"{s} s" if s < 120 else f"{s // 60} min"


def _hour_in_words(hour: Sequence[Optional[float]]) -> str:
    """One line: a second one would push it off the first screen."""
    of = sum(share is not None for share in hour)
    moved = sum(bool(share) for share in hour)
    if not of:
        return "No minute to show."             # none is over, or none had an answer
    if not moved:
        return f"None seen in {of} min."
    return choose((f"Moved in {moved} of {of} min.", f"In {moved} of {of} min."), w.INNER,
                  "text", 10)
