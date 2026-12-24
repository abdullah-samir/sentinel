# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Ready-made blocks: a row that opens something, a row that has to be held, a card of text,
a card of values. Pages and sheets are put together from these, so that the same thing looks
and works the same everywhere.

Each function returns a :class:`~display.pages.Block`, whose ``name`` must be unique on its
page: the highlight stays on it when the data around it changes.
"""
from __future__ import annotations

from typing import Callable, List, Mapping, Optional, Sequence, Tuple

from display import widgets as w
from display.gfx import (BG, CARD, CYAN, DIM, INK, MUTED, SEVERITIES, WARN, Canvas, Colour, mix,
                         severity_colour, text_width, wrap)
from display.pages import Block, Look, text_rows
from display.words import few

SHORT = {"critical": "crit", "medium": "med"}
ICON = 11
_TEXT = 21                                  # where the words begin when there is an icon


def heading(name: str, text: str) -> Block:
    """A small title above the rows that belong together."""
    def paint(c: Canvas, box, look: Look) -> None:
        c.text(box[0] + 3, box[1] + 11, text, width=box[2] - box[0] - 6, size=10, colour=MUTED,
               face="strong")
    return Block(name, 14, paint)


def row(name: str, title: str, *, sub: str = "", icon: str = "", value: str = "",
        colour: Colour = CYAN, value_colour: Colour = DIM, sub_colour: Colour = DIM,
        on_ok: Optional[Callable] = None, ok: str = "open", lines: int = 1,
        faint: bool = False, edge: bool = False) -> Block:
    """``icon  title      value >`` and ``sub`` below it. ``on_ok(app)`` makes it a row that can
    be highlighted. ``lines``: how many the title may take. ``faint``: there, but not usable.
    ``edge``: it stands out with the colour's edge while it is not highlighted."""
    left = _TEXT if icon else w.PAD
    room = w.INNER + w.PAD - left - (9 if on_ok else 0)
    used = text_width(value, "strong", 10) + 5 if value else 0
    if lines > 1:
        words = wrap(title, room - used, "strong", 11)
        if len(words) > lines:
            words = (*words[:lines - 1], f"{words[lines - 1]}…")
    else:
        words = (title,)
    height = 6 + 13 * len(words) + (12 if sub else 0)

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box, focused=look.focused,
                      colour=colour if edge and not look.focused else None)
        if icon:
            w.icon(c, icon, x0 + 5, y0 + 4, MUTED if faint else colour, back, size=ICON)
        for i, line in enumerate(words):
            c.text(x0 + left, y0 + 13 + 13 * i, line, width=max(1, room - used), face="strong",
                   colour=MUTED if faint else INK)
        if value:
            c.text(x0 + left, y0 + 13, value, width=room, face="strong", size=10, align="right",
                   colour=MUTED if faint else value_colour)
        if sub:
            c.text(x0 + left, y1 - 5, sub, width=room, size=10,
                   colour=MUTED if faint else sub_colour)
        if on_ok:
            w.arrow(c, x1 - 10, (y0 + y1) // 2 - 4, "right", CYAN if look.focused else MUTED,
                    size=7)
    return Block(name, height, paint, on_ok=on_ok, ok=ok if on_ok else "")


def hold(name: str, title: str, *, about: str, on_ok: Callable, ok: str, sub: str = "",
         icon: str = "radar", colour: Colour = CYAN, busy: str = "") -> Block:
    """A row that OK has to be held on, for everything that changes something. A bar fills it
    meanwhile. ``about`` names what the hold agrees to: if that changes while OK is down,
    nothing happens. ``busy``: why it cannot be done now; it is then only a line of text."""
    height = 32 if sub or busy else 22

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box, focused=look.focused, colour=None if busy or look.focused else
                      mix(CARD, colour, .5))
        filled = round((x1 - x0 - 4) * min(1.0, look.held))
        if filled > 3:
            back = mix(BG, colour, .45)
            c.rect((x0 + 2, y0 + 2, x0 + 2 + filled, y1 - 2), fill=back, radius=3)
        size = 16 if height > 22 else 11
        w.icon(c, icon, x0 + 6, y0 + (y1 - y0 - size) // 2, MUTED if busy else colour, back,
               size=size)
        x, room = x0 + 28, x1 - x0 - 32
        c.text(x, y0 + (14 if height > 22 else 15), "Keep holding" if look.held else title,
               width=room, face="strong", size=12, colour=DIM if busy else INK)
        if sub or busy:
            c.text(x, y0 + 26, busy or sub, width=room, size=10,
                   colour=INK if look.held else DIM)
    return Block(name, height, paint, on_ok=None if busy else on_ok, ok="" if busy else ok,
                 hold=not busy, about=about)


def text(name: str, words: str, *, sign: str = "", colour: Colour = DIM, edge: bool = False,
         limit: int = 0, size: int = 10) -> Block:
    """A card of running text, with a sign in front if there is one. ``edge``: the card has the
    colour's edge as well. ``limit``: the most lines, the rest is left out."""
    left = _TEXT if sign else w.PAD
    step = size + 2
    lines = wrap(words, w.INNER + w.PAD - left, "text", size)
    if limit and len(lines) > limit:
        lines = (*lines[:limit - 1], f"{lines[limit - 1]}…")

    def paint(c: Canvas, box, look: Look) -> None:
        back = w.card(c, box, colour=colour if edge else None)
        if sign:
            w.icon(c, sign, box[0] + 5, box[1] + 4, colour, back, size=ICON)
        c.lines(box[0] + left, box[1] + size + 3, lines, width=w.INNER + w.PAD - left, step=step,
                size=size, colour=INK if edge else DIM)
    return Block(name, 9 + step * max(1, len(lines)), paint,
                 rows=text_rows(len(lines), size + 3, step))


def pairs(name: str, rows: Sequence[Tuple]) -> Block:
    """A card of ``(label, value)``, each with an optional colour and a share for a gauge:
    ``(label, value, colour, share)``. A value that is too long gets a line of its own."""
    full = [(*r, *(INK, None)[len(r) - 2:]) if len(r) < 4 else tuple(r) for r in rows]

    def height(r: tuple) -> int:
        return 12 * w.pair_lines(r[0], r[1]) + (0 if r[3] is None else 5)
    cuts, bottom = [], 4
    for r in full:
        bottom += height(r)
        cuts.append(bottom)

    def paint(c: Canvas, box, look: Look) -> None:
        w.card(c, box)
        base = box[1] + 13
        for r in full:
            label, value, colour, share = r
            after = w.pair(c, box[0] + w.PAD, base, label, value, colour=colour or INK)
            if share is not None:
                w.bar(c, (box[0] + w.PAD, after - 8, box[2] - w.PAD, after - 6), share,
                      colour if colour and colour != INK else CYAN)
            base += height(r)
    return Block(name, max(16, bottom + 1), paint, rows=cuts[:-1])


def counts(name: str, severities: Mapping[str, int]) -> Block:
    """How many findings of each severity: critical, high, medium, low."""
    def paint(c: Canvas, box, look: Look) -> None:
        w.card(c, box)
        numbers(c, box[0] + w.PAD, box[1] + 14, box[2] - box[0] - 2 * w.PAD, severities)
    return Block(name, 30, paint)


def numbers(c: Canvas, x: int, base: int, width: int, severities: Mapping[str, int]) -> None:
    """The four numbers with their names below them; ``base`` is the numbers' baseline."""
    step = width // 4
    for i, severity in enumerate(SEVERITIES[:4]):
        try:
            n = few(int(severities.get(severity, 0) or 0))
        except (TypeError, ValueError, OverflowError):
            n = "0"
        c.text(x + step * i, base, n, width=step - 1, face="strong", size=12, align="center",
               colour=severity_colour(severity) if n != "0" else MUTED)
        c.text(x + step * i, base + 11, SHORT.get(severity, severity), width=step - 1, size=10,
               colour=MUTED, align="center")


def waiting(name: str = "waiting", words: str = "Reading") -> Block:
    """In the place of data that is still being read. The page has to move meanwhile."""
    def paint(c: Canvas, box, look: Look) -> None:
        back = w.card(c, box)
        used = c.text(box[0] + w.PAD, box[1] + 14, words, width=80, colour=DIM)
        w.dots(c, box[0] + w.PAD + used + 6, box[1] + 8, look.t, back)
    return Block(name, 21, paint)


def warning(name: str, words: str, *, limit: int = 0) -> Block:
    return text(name, words, sign="warning", colour=WARN, edge=True, limit=limit)


def some(items: Sequence, limit: int, block: Callable[[int, object], Block],
         rest: str = "{} more in the dashboard") -> List[Block]:
    """A block for each of the first ``limit`` items, and a line that says how many are not
    shown: nothing is left out in silence."""
    out = [block(i, item) for i, item in enumerate(items[:limit])]
    left = len(items) - limit
    return out + ([text("more", rest.format(left))] if left > 0 else [])
