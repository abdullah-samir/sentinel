# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The graphs that move: what each one is about, the cards of the page Live, the small ones on
System, and the sheet that shows one of them large. The numbers come from display/facts_live.py.

Two are about the sensor board. They are only there when it has said its number since the panel
was started: without the board, or without the radio addition, nothing here looks unfinished."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Callable, List, Optional, Sequence, Tuple

from core.radio import heat
from display import parts
from display import widgets as w
from display.gfx import CYAN, DANGER, INK, MUTED, WARN, Canvas, Colour, size_for, text_width
from display.model import COLUMNS, HOLE_S, SPANS, Live, Model, System
from display.pages import Block, Clock, Look
from display.sheets import Sheet
from display.words import rate

QUIET = 100_000                                 # bytes/s: a rate's scale never ends below it, or
                                                # a few packets would look like a flood
SLOW_AT = 80.0                                  # degrees C: from here on the Pi slows down


# The colours belong to the number that is written: "80 °C" is never amber.
def heat_colour(value: float) -> Colour:
    value = round(value)
    return DANGER if value >= SLOW_AT else WARN if value >= 70 else INK


def board_colour(value: float) -> Colour:
    return {"warm": WARN, "hot": DANGER}.get(heat.level(round(value)), INK)


def fill_colour(share: float) -> Colour:
    percent = round(share * 100)
    return DANGER if percent >= 95 else WARN if percent >= 85 else INK


def _plain(value: float) -> Colour:
    return INK                                  # there is no value that would be bad


@dataclass(frozen=True)
class Kind:
    """One measure. ``top`` None: the scale goes to a round number above the highest value."""
    name: str                                   # as in Live
    title: str
    words: Callable[[float], str]
    colour: Callable[[float], Colour] = _plain
    low: float = 0.0
    top: Optional[float] = 1.0
    mark: Optional[float] = None
    about: str = ""
    least: float = QUIET                        # without ``top``: the scale never ends below it
    always: bool = True                         # is it there although its value is not known?

    def scale(self, highest: float) -> float:
        """The value at the upper edge of a graph that shows ``highest``."""
        if self.top is not None:
            return self.top
        highest = max(highest, self.least)
        ten = 10 ** math.floor(math.log10(highest))
        return next(top for top in (ten, 2 * ten, 5 * ten, 10 * ten) if top >= highest)


def _share(value: float) -> str:
    return f"{value:.0%}"


def _degrees(value: float) -> str:
    return f"{value:.0f} °C"


def _heard(value: float) -> str:
    if round(value) < 10_000:
        return f"{value:,.0f}/s"
    return f"{value / 1000:,.1f}".removesuffix(".0") + "k/s"


KINDS = (
    Kind("processor", "Processor", _share, about="How busy all cores are together."),
    Kind("temperature", "Temperature", _degrees, heat_colour, 30.0, 90.0, SLOW_AT,
         "Of the processor. From 80 °C on, the dashed line, it slows itself down."),
    Kind("memory", "Memory", _share, fill_colour),
    Kind("board", "Sensor board", _degrees, board_colour, 30.0, 100.0, heat.HOT,
         "Inside the chip of the sensor board, which is warmer than the air around it. From "
         f"{heat.HOT} °C on, the dashed line, it is too hot: give the box more air.", always=False),
    Kind("received", "Received", rate, top=None,
         about="Over the Pi's own network connection, also by scans."),
    Kind("sent", "Sent", rate, top=None,
         about="Over the Pi's own network connection, also by scans."),
    Kind("disk", "Disk", rate, top=None, about="Read from and written to the disk."),
    Kind("frames", "Wi-Fi heard", _heard, top=None, least=100, always=False,
         about="Wi-Fi frames a second, everybody's, that the sensor board hears on its channel. "
               "A frame is one short transmission. Few do not mean that the air is free."),
)
BY_NAME = {kind.name: kind for kind in KINDS}


# --------------------------------------------------------------------------- #
# from what was measured to what is drawn
# --------------------------------------------------------------------------- #
def window(live: Live, name: str, step: int, columns: int = COLUMNS) -> List[Optional[tuple]]:
    """(lowest, average, highest) in each of the last ``columns`` columns, None where nothing was
    measured. The newest one is at the right end, so that a graph moves by whole columns."""
    slots = live.spans.get(step, ())
    out: List[Optional[tuple]] = [None] * columns
    for slot in slots:
        at = slot.number - slots[-1].number + columns - 1
        if at >= 0:
            out[at] = slot.values.get(name)
    return out


def closed(values: Sequence[Optional[float]], most: int) -> List[Optional[float]]:
    """With holes of up to ``most`` columns filled in, on a straight line between their ends."""
    out, last = list(values), None
    for i, value in enumerate(values):
        if value is None:
            continue
        if last is not None and 1 < i - last <= most + 1:
            for j in range(last + 1, i):
                out[j] = values[last] + (value - values[last]) * (j - last) / (i - last)
        last = i
    return out


def draw(c: Canvas, box, live: Live, kind: Kind, step: int, colour: Colour, *,
         round_below: int = 0) -> float:
    """The graph itself: the averages, and behind them the highest values. Returns the value at
    its upper edge."""
    hole = HOLE_S // step                       # one at the left edge is closed as well
    seen = window(live, kind.name, step, box[2] - box[0] + hole)
    averages, peaks = (closed([s and s[i] for s in seen], hole)[hole:] for i in (1, 2))
    top = kind.scale(max((v for v in peaks if v is not None), default=0.0))

    def share(value: Optional[float]) -> Optional[float]:
        return None if value is None else (value - kind.low) / (top - kind.low)
    w.graph(c, box, [share(v) for v in averages], colour, mark=share(kind.mark),
            peaks=[share(v) for v in peaks] if peaks != averages else (), round_below=round_below)
    return top


def _now(kind: Kind, value: Optional[float]) -> Tuple[str, Colour, Colour]:
    """The newest value in words, the colour of these, and that of the graph."""
    if value is None:
        return "–", MUTED, CYAN
    colour = kind.colour(value)
    return kind.words(value), colour, CYAN if colour == INK else colour


def shown(live: Live) -> List[Kind]:
    """The measures that there is something to show of. Every value is also in the columns of
    the longest time."""
    slots = live.spans.get(max(SPANS), ())
    return [kind for kind in KINDS if kind.always or kind.name in live.now
            or any(kind.name in slot.values for slot in slots)]


# --------------------------------------------------------------------------- #
# the cards
# --------------------------------------------------------------------------- #
def card(m: Model, kind: Kind) -> Block:
    """The last two minutes of one measure. Three of these fill the screen."""
    said, colour, line = _now(kind, m.live.now.get(kind.name))

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        w.card(c, box, focused=look.focused)
        draw(c, (x0 + 1, y0 + 17, x1 - 1, y1 - 1), m.live, kind, 1, line, round_below=4)
        w.pair(c, x0 + w.PAD, y0 + 13, kind.title, said, colour=colour)
    return Block(kind.name, 39, paint, on_ok=lambda app: app.open(GraphSheet(kind)), ok="larger")


def small(m: Model) -> Block:
    """Processor, temperature and memory side by side, for System: the last three minutes. When
    the sensor board says how warm it is, the two temperatures stand beside each other, as "Pi"
    and "ESP"; four graphs only leave room for the degree sign."""
    now, s = m.live.now, m.system
    # the numbers are also known without the graphs; (label, measure, number, width)
    cells = [("CPU", "processor", now.get("processor"), 35),
             ("Temp", "temperature", now.get("temperature", s.temperature), 35),
             ("Mem", "memory", now.get("memory", s.memory), 35)]
    four = "board" in now
    if four:
        cpu, warmth, memory = cells
        cells = [(*cpu[:3], 28), (*memory[:3], 28), ("Pi", *warmth[1:3], 24),
                 ("ESP", "board", now["board"], 24)]        # "100%" needs more than "101°"

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        w.card(c, box, focused=look.focused)
        x = x0 + (4 if four else 5)
        for label, name, value, wide in cells:
            kind = BY_NAME[name]
            said, colour, line = _now(kind, value)
            if four:
                said = said.replace(" °C", "°")
            c.text(x, y0 + 12, label, width=wide, size=10, colour=MUTED)
            c.text(x, y0 + 25, said, width=wide, face="strong", colour=colour,
                   size=size_for(said, wide, "strong", (12, 11, 10)))
            draw(c, (x, y0 + 29, x + wide, y1 - 4), m.live, kind, 5, line)
            x += wide + (3 if four else 4)
    # when there is much to say above, at least the numbers are on the first screen
    return Block("live", 49, paint, on_ok=lambda app: app.show_page("live"), ok="graphs",
                 rows=(27,))


# --------------------------------------------------------------------------- #
# one of them, large
# --------------------------------------------------------------------------- #
class GraphSheet(Sheet):
    """OK goes from two minutes to ten, to an hour, ... to a day, and to two minutes again."""

    shows = "live"

    def __init__(self, kind: Kind) -> None:
        super().__init__()
        self.kind, self.title, self.step = kind, kind.title, next(iter(SPANS))

    def _following(self) -> int:
        steps = list(SPANS)
        return steps[(steps.index(self.step) + 1) % len(steps)]

    def _longer(self, app) -> None:
        self.step = self._following()

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        kind, live = self.kind, m.live
        seen = [s for s in window(live, kind.name, self.step) if s is not None]
        out = [self._large(live)]
        if seen:
            out.append(parts.pairs("range", [
                ("Highest", kind.words(max(high for _, _, high in seen))),
                ("Average", kind.words(sum(mean for _, mean, _ in seen) / len(seen))),
                ("Lowest", kind.words(min(low for low, _, _ in seen)))]))
        if kind.name == "processor" and live.cores:
            out.append(parts.pairs("cores", [
                (f"Core {i}", _share(share), INK, share) for i, share in enumerate(live.cores, 1)]))
        if kind.name == "memory" and live.memory:
            used, total = live.memory
            out.append(parts.pairs("bytes", [("In use", f"{used / 2**30:.1f} GB"),
                                             ("In all", f"{total / 2**30:.1f} GB")]))
        return out + ([parts.text("about", kind.about)] if kind.about else []) + [
            parts.text("since", "It is measured since the panel was started, for a day at most.")]

    def _large(self, live: Live) -> Block:
        kind, step = self.kind, self.step
        said, colour, line = _now(kind, live.now.get(kind.name))

        def paint(c: Canvas, box, look: Look) -> None:
            x0, y0, x1, y1 = box
            w.card(c, box, focused=look.focused)
            plot = (x0 + 1, y0 + 25, x1 - 1, y1 - 14)
            c.line([(plot[0], plot[1] - 1), (plot[2] - 1, plot[1] - 1)], w.LINE)
            top = draw(c, plot, live, kind, step, line)
            c.line([(plot[0], plot[3]), (plot[2] - 1, plot[3])], w.LINE)
            scale = (f"{kind.low:.0f}–" if kind.low else "") + kind.words(top)
            used = text_width(scale, "text", 10)
            c.text(x1 - w.PAD - used, y0 + 20, scale, width=used, size=10, colour=MUTED)
            room = w.INNER - used - 5
            c.text(x0 + w.PAD, y0 + 19, said, width=room, face="title", colour=colour,
                   size=size_for(said, room, "title", (17, 15, 13, 12, 11)))
            c.text(x0 + w.PAD, y1 - 4, f"{SPANS[step]} ago", width=60, size=10, colour=MUTED)
            c.text(x1 - w.PAD - 40, y1 - 4, "now", width=40, size=10, colour=MUTED, align="right")
        return Block("graph", 92, paint, on_ok=self._longer, ok=SPANS[self._following()])
