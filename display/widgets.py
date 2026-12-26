# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The parts the pages are made of: title bar, key hint, card, switch, icons, bars.

Everything here takes a :class:`~display.gfx.Canvas` and draws; nothing keeps state. A
moving part (the switch's knob, the radar's sweep, the dots) takes its position from the
time ``t`` in seconds that the caller passes, so the same time gives the same picture.
"""
from __future__ import annotations

import math
from functools import lru_cache
from typing import Callable, Optional, Sequence, Tuple

from display import gfx
from display.gfx import (BG, CARD, CARD_ON, CYAN, DIM, INK, LINE, MUTED, TOKENS, WARN, WIDTH, Box,
                         Canvas, Colour, mix, text_width, wrap)

TITLE_H = 17                    # the title bar at the top of a page
HINT_H = 13                     # the key hint at its bottom
BODY: Box = (0, TITLE_H, WIDTH, gfx.HEIGHT - HINT_H)
PAD = 6                         # between a card's edge and what is in it
INNER = WIDTH - 2 * 3 - 2 * PAD             # the width left for text in a card
MANY = 6                        # with more pages than this, dots would push the title away


# --------------------------------------------------------------------------- #
# icons, drawn with lines at four times their size and scaled down
# --------------------------------------------------------------------------- #
def _arc(d, s, cx, cy, r, start, end, w) -> None:
    d.arc([(cx - r) * s, (cy - r) * s, (cx + r) * s, (cy + r) * s], start, end,
          fill=255, width=round(w * s))


def _path(d, s, points, w) -> None:
    d.line([(x * s, y * s) for x, y in points], fill=255, width=round(w * s), joint="curve")


def _dot(d, s, cx, cy, r) -> None:
    d.ellipse([(cx - r) * s, (cy - r) * s, (cx + r) * s, (cy + r) * s], fill=255)


def _wifi(d, s) -> None:
    for r in (9.2, 6.0):
        _arc(d, s, 6, 10.4, r, 225, 315, 1.5)
    _dot(d, s, 6, 9.6, 1.5)


def _broadcast(d, s) -> None:
    _dot(d, s, 6, 6, 1.6)
    for r in (3.6, 5.9):
        _arc(d, s, 6, 6, r, -52, 52, 1.3)
        _arc(d, s, 6, 6, r, 128, 232, 1.3)


def _warning(d, s) -> None:
    _path(d, s, [(6, 1.2), (11.2, 10.6), (.8, 10.6), (6, 1.2), (6.6, 2.2)], 1.3)
    _path(d, s, [(6, 4.4), (6, 7.4)], 1.4)
    _dot(d, s, 6, 9, .8)


def _bolt(d, s) -> None:
    d.polygon([(x * s, y * s) for x, y in
               ((7.2, .4), (2.2, 7), (5.4, 7), (4.8, 11.6), (9.8, 5), (6.6, 5))], fill=255)


def _lock(d, s) -> None:
    _arc(d, s, 6, 4.8, 3, 180, 360, 1.4)
    d.rounded_rectangle([1.8 * s, 5 * s, 10.2 * s, 11.2 * s], 1.4 * s, fill=255)


def _check(d, s) -> None:
    _path(d, s, [(1.6, 6.4), (4.7, 9.4), (10.4, 2.8)], 1.7)


def _cross(d, s) -> None:
    _path(d, s, [(2.4, 2.4), (9.6, 9.6)], 1.7)
    _path(d, s, [(9.6, 2.4), (2.4, 9.6)], 1.7)


def _stop(d, s) -> None:
    d.rounded_rectangle([1.4 * s, 1.4 * s, 10.6 * s, 10.6 * s], 1.6 * s, fill=255)


def _radar(d, s) -> None:
    _arc(d, s, 6, 6, 5.4, 0, 360, 1.2)
    _arc(d, s, 6, 6, 2.6, 0, 360, 1)
    _path(d, s, [(6, 6), (9.7, 2.3)], 1.4)


def _shield(d, s) -> None:                  # the dashboard's mark
    _path(d, s, [(6, .8), (10.8, 2.6), (10.8, 6.1), (9.6, 8.9), (6, 11.4), (2.4, 8.9),
                 (1.2, 6.1), (1.2, 2.6), (6, .8), (6.6, 1)], 1.3)
    _path(d, s, [(3, 6.4), (4.5, 6.4), (5.3, 4.4), (6.7, 8.2), (7.5, 6.4), (9, 6.4)], 1)


def _code(d, s) -> None:                    # the corners of a QR code
    for x, y in ((0, 0), (7.4, 0), (0, 7.4)):
        d.rectangle([x * s, y * s, (x + 4.6) * s - 1, (y + 4.6) * s - 1], outline=255,
                    width=round(1.2 * s))
    for x, y in ((7.6, 7.6), (10.4, 10.4), (10.4, 7.6), (7.6, 10.4)):
        d.rectangle([x * s, y * s, (x + 1.6) * s - 1, (y + 1.6) * s - 1], fill=255)


def _pad(d, s) -> None:                     # four keys around a fifth
    for x, y in ((4.4, 0), (4.4, 8.8), (0, 4.4), (8.8, 4.4), (4.4, 4.4)):
        d.rectangle([x * s, y * s, (x + 3.2) * s - 1, (y + 3.2) * s - 1], fill=255)


def _phone(d, s) -> None:
    d.rounded_rectangle([2.6 * s, .4 * s, 9.4 * s, 11.6 * s], 1.6 * s, outline=255,
                        width=round(1.3 * s))
    _path(d, s, [(5, 9.6), (7, 9.6)], 1.1)


def _eye(d, s) -> None:
    _arc(d, s, 6, 9.4, 6.4, 212, 328, 1.3)
    _arc(d, s, 6, 2.6, 6.4, 32, 148, 1.3)
    _dot(d, s, 6, 6, 1.8)


def _list(d, s) -> None:
    for y in (2.4, 6, 9.6):
        _dot(d, s, 1.6, y, 1)
        _path(d, s, [(4.2, y), (11.2, y)], 1.4)


def _device(d, s) -> None:                  # a screen on its foot
    d.rounded_rectangle([.6 * s, 1.4 * s, 11.4 * s, 8.4 * s], 1.2 * s, outline=255,
                        width=round(1.3 * s))
    _path(d, s, [(6, 8.4), (6, 10.6)], 1.3)
    _path(d, s, [(3.4, 10.8), (8.6, 10.8)], 1.3)


def _change(d, s) -> None:                  # one arrow there, one back
    _path(d, s, [(1, 3.8), (10, 3.8)], 1.3)
    _path(d, s, [(7.6, 1.2), (10.4, 3.8), (7.6, 6.2)], 1.3)
    _path(d, s, [(11, 8.6), (2, 8.6)], 1.3)
    _path(d, s, [(4.4, 6.2), (1.6, 8.6), (4.4, 11)], 1.3)


def _clock(d, s) -> None:
    _arc(d, s, 6, 6, 5.4, 0, 360, 1.3)
    _path(d, s, [(6, 2.8), (6, 6.2), (8.4, 7.6)], 1.3)


def _calendar(d, s) -> None:
    d.rounded_rectangle([.8 * s, 1.8 * s, 11.2 * s, 11.2 * s], 1.2 * s, outline=255,
                        width=round(1.3 * s))
    _path(d, s, [(1, 4.8), (11, 4.8)], 1.3)
    for x in (3.6, 8.4):
        _path(d, s, [(x, .4), (x, 2.6)], 1.3)
    _dot(d, s, 6, 8, 1.2)


def _globe(d, s) -> None:
    _arc(d, s, 6, 6, 5.4, 0, 360, 1.2)
    d.ellipse([3.6 * s, .6 * s, 8.4 * s, 11.4 * s], outline=255, width=round(1.1 * s))
    _path(d, s, [(.8, 6), (11.2, 6)], 1.1)


def _data(d, s) -> None:                    # a stack of discs
    for y in (.8, 3.9, 7):
        d.rounded_rectangle([1 * s, y * s, 11 * s, (y + 3.9) * s], 1.6 * s, outline=255,
                            width=round(1.1 * s))


def _gear(d, s) -> None:
    for step in range(8):
        a = math.radians(45 * step)
        _path(d, s, [(6 + 3.4 * math.cos(a), 6 + 3.4 * math.sin(a)),
                     (6 + 5.6 * math.cos(a), 6 + 5.6 * math.sin(a))], 1.9)
    _arc(d, s, 6, 6, 3.9, 0, 360, 1.7)


def _play(d, s) -> None:
    d.polygon([(x * s, y * s) for x, y in ((2.6, .8), (2.6, 11.2), (11, 6))], fill=255)


def _again(d, s) -> None:                   # round once more
    _arc(d, s, 6, 6.4, 4.6, -30, 240, 1.5)
    d.polygon([(x * s, y * s) for x, y in ((.8, .6), (6.4, 1.2), (2.4, 5.2))], fill=255)


def _power(d, s) -> None:
    _arc(d, s, 6, 6.6, 4.8, -55, 235, 1.5)
    _path(d, s, [(6, .6), (6, 5.8)], 1.5)


def _target(d, s) -> None:
    _arc(d, s, 6, 6, 4.2, 0, 360, 1.3)
    _dot(d, s, 6, 6, 1.3)
    for a, b in (((6, 0), (6, 3)), ((6, 9), (6, 12)), ((0, 6), (3, 6)), ((9, 6), (12, 6))):
        _path(d, s, [a, b], 1.2)


def _depth(d, s) -> None:                   # layers, one below the other
    _path(d, s, [(6, .8), (11.2, 3.6), (6, 6.4), (.8, 3.6), (6, .8), (6.6, 1.1)], 1.2)
    for y in (6.2, 8.8):
        _path(d, s, [(.8, y), (6, y + 2.6), (11.2, y)], 1.2)


def _heat(d, s) -> None:                    # a thermometer
    d.rounded_rectangle([4.1 * s, .4 * s, 7.9 * s, 9 * s], 1.9 * s, outline=255,
                        width=round(1.1 * s))
    _path(d, s, [(6, 4.4), (6, 8)], 1.4)
    _dot(d, s, 6, 9.1, 2.7)


def _graph(d, s) -> None:                   # two axes and a line that goes up and down
    _path(d, s, [(1, .8), (1, 11), (11.4, 11)], 1.3)
    _path(d, s, [(3, 7.8), (5.2, 4.6), (7.4, 6.6), (10.8, 1.8)], 1.4)


def _ear(d, s) -> None:
    _arc(d, s, 6.3, 4.9, 4.3, 160, 385, 1.4)
    _path(d, s, [(10.2, 6.7), (8.3, 9.0), (7.6, 10.4), (6.1, 11.2), (4.6, 10.6), (4.0, 9.4)], 1.4)
    _arc(d, s, 6.3, 5.0, 1.9, 170, 380, 1.2)
    _path(d, s, [(8.1, 5.6), (6.7, 7.2), (6.4, 8.4)], 1.2)


def _door(d, s) -> None:                    # a frame and the leaf that stands open
    d.rounded_rectangle([2.4 * s, .6 * s, 9.6 * s, 11.4 * s], .8 * s, outline=255,
                        width=round(1.3 * s))
    d.polygon([(x * s, y * s) for x, y in ((2.4, .8), (7, 2.6), (7, 11.8), (2.4, 11.2))], fill=255)

ICONS = {"pad": _pad, "phone": _phone, "wifi": _wifi, "broadcast": _broadcast,
         "warning": _warning, "bolt": _bolt, "lock": _lock, "check": _check, "cross": _cross,
         "radar": _radar, "shield": _shield, "code": _code, "stop": _stop, "eye": _eye,
         "list": _list, "device": _device, "change": _change, "clock": _clock,
         "calendar": _calendar, "globe": _globe, "data": _data, "gear": _gear, "play": _play,
         "again": _again, "power": _power, "target": _target, "depth": _depth,
         "heat": _heat, "graph": _graph, "ear": _ear, "door": _door}


@lru_cache(maxsize=256)
def _icon(name: str, colour: Colour, back: Colour, size: int):
    paint, c = ICONS[name], Canvas(size, size)
    c.smooth((0, 0, size, size), lambda d, s: paint(d, s * size / 12), colour, back)
    return c.img


def icon(c: Canvas, name: str, x: int, y: int, colour: Colour, back: Colour = BG,
         size: int = 12) -> None:
    """One of :data:`ICONS`, ``size`` pixels square, its top left at (x, y)."""
    c.paste(_icon(name, colour, back, size), x, y)


def arrow(c: Canvas, x: int, y: int, way: str, colour: Colour, size: int = 5) -> int:
    """A small solid triangle, ``size`` high (left, right) or wide (up, down), top left at
    (x, y). Returns its width."""
    half = size // 2
    points = {"left": [(x + half, y), (x + half, y + size - 1), (x, y + half)],
              "right": [(x, y), (x, y + size - 1), (x + half, y + half)],
              "up": [(x, y + half), (x + size - 1, y + half), (x + half, y)],
              "down": [(x, y), (x + size - 1, y), (x + half, y + half)]}[way]
    c.polygon(points, colour)
    return half + 1 if way in ("left", "right") else size


# --------------------------------------------------------------------------- #
# the frame of a page
# --------------------------------------------------------------------------- #
def title_bar(c: Canvas, title: str, *, place: Optional[Tuple[int, int]] = None,
              right: str = "") -> None:
    """The page's name, and on the right either where it stands among the pages (``place``
    = (index, count): dots, or numbers when there are many) or a short text."""
    room = WIDTH - 8
    if place and place[1] > MANY:
        where = f"{place[0] + 1}/{place[1]}"
        used = text_width(where, "text", 10)
        c.text(WIDTH - 4 - used, 13, where, width=used, size=10, colour=MUTED)
        room -= used + 6
    elif place:
        index, count = place
        x = WIDTH - 4 - (count - 1) * 6 - 9
        room = x - 10
        for i in range(count):
            here = i == index
            c.rect((x, 7, x + (9 if here else 4), 10), fill=CYAN if here else LINE, radius=1)
            x += 11 if here else 6
    elif right:
        used = text_width(right, "mono", 12)
        c.text(WIDTH - 4 - used, 13, right, width=used, face="mono", size=12, colour=DIM)
        room -= used + 6
    c.text(4, 13, title, width=room, face="title", size=13)


# The keys of a hint: arrows to draw, and which of them do something now.
_ARROWS = {"lr": (("left", True), ("right", True)), "l": (("left", True),),
           "ud": (("up", True), ("down", True)), "u": (("up", True), ("down", False)),
           "d": (("up", False), ("down", True))}
_HOLD = "hold "


def _keys(c: Optional[Canvas], x: int, base: int, keys: str) -> int:
    """Draw the keys of one hint, or only measure them without a canvas. Returns the width."""
    held = keys.startswith(_HOLD)
    name, used = keys.removeprefix(_HOLD), 0
    if held:
        used = text_width(_HOLD.strip(), "text", 10) + 3
        if c:
            c.text(x, base, _HOLD.strip(), width=used, size=10, colour=CYAN)
    arrows = _ARROWS.get(name)
    if arrows is None:
        lead = text_width(name, "strong", 10)
        if c:
            c.text(x + used, base, name, width=lead, face="strong", size=10, colour=CYAN)
        used += lead
    elif arrows[0][0] == "up":              # one above the other
        for way, live in arrows:
            if c:
                arrow(c, x + used, base - (9 if way == "up" else 3), way,
                      CYAN if live else LINE, size=7)
        used += 7
    else:
        for way, live in arrows:
            if c:
                arrow(c, x + used, base - 7, way, CYAN if live else LINE, size=7)
            used += 6
        used -= 2
    if held:
        if c:
            c.text(x + used, base, ":", width=4, size=10, colour=CYAN)
        used += 3
    return used


def key_hint(c: Canvas, hints: Sequence[Tuple[str, str]], *, note: str = "",
             base: int = gfx.HEIGHT - 3, rule: bool = True) -> None:
    """The line at the bottom: what the keys do here. ``hints``: (keys, word). The keys are
    written out ("OK"), or "l", "lr", "ud" (or "u", "d" when only that one does something) for
    arrows, with "hold " in front where the key has to be held. The symbols of all of them are
    always there. When it gets tight the words go, the last one first, so the most important
    hint comes first. ``note``: say this instead, in amber. ``rule``: with a line above."""
    if rule:
        c.line([(0, base - HINT_H + 3), (WIDTH - 1, base - HINT_H + 3)], TOKENS["border"])
    if note:
        c.text(4, base, note, width=WIDTH - 8, size=10, colour=WARN)
        return
    room, words = WIDTH - 7, [word for _, word in hints]

    def widths() -> list:
        return [_keys(None, 0, 0, keys) + (3 + text_width(word, "text", 10) if word else 0)
                for (keys, _), word in zip(hints, words)]
    for i in range(len(words) - 1, 0, -1):
        if sum(widths()) + 8 * (len(words) - 1) <= room:
            break
        words[i] = ""
    x = 4
    for (keys, _), word in zip(hints, words):
        x += _keys(c, x, base, keys)
        if word:
            x += 3 + c.text(x + 3, base, word, width=WIDTH - 6 - x, size=10, colour=DIM)
        x += 8


def scroll_marks(c: Canvas, offset: int, shown: int, height: int, box: Box = BODY) -> None:
    """When a column of ``height`` does not fit: a bar at the right edge that says how much of
    it is shown, and where. Once it is scrolled, a line under the title: things go on above."""
    if shown >= height:
        return
    x0, y0, x1, y1 = box
    c.rect((x1 - 2, y0 + 2, x1, y1 - 1), fill=TOKENS["surface-3"])
    length = y1 - y0 - 3
    top = y0 + 2 + round(length * offset / height)
    c.rect((x1 - 2, top, x1, min(y1 - 1, top + max(8, round(length * shown / height)))),
           fill=CYAN)
    if offset:
        c.line([(x0, y0), (x1 - 3, y0)], LINE)


# --------------------------------------------------------------------------- #
# parts of a page
# --------------------------------------------------------------------------- #
def card(c: Canvas, box: Box, *, focused: bool = False, colour: Optional[Colour] = None) -> Colour:
    """A panel like the dashboard's; the highlighted one has a cyan edge. Returns its fill
    colour, which whatever is drawn on it needs."""
    fill = CARD_ON if focused else CARD
    c.rect(box, fill=fill, outline=colour or (CYAN if focused else TOKENS["border"]), radius=5)
    return fill


def pair_lines(label: str, value: str, *, width: int = INNER, face: str = "strong") -> int:
    """How many lines :func:`pair` takes for these two."""
    used = text_width(label, "text", 10) + 5 + text_width(value, face, 11)
    return 1 if used <= width else 2


def pair(c: Canvas, x: int, baseline: int, label: str, value: str, *, width: int = INNER,
         colour: Colour = INK, face: str = "strong", step: int = 12) -> int:
    """``label ...... value`` on one line, or the value on a line of its own when they do not
    fit: half an address is of no use. Returns the baseline after it."""
    lines = pair_lines(label, value, width=width, face=face)
    lead = min(width, text_width(label, "text", 10))
    c.text(x, baseline, label, width=lead, size=10, colour=MUTED)
    left = 0 if lines == 2 else lead + 5
    baseline += step * (lines - 1)
    c.text(x + left, baseline, value, width=width - left, face=face, colour=colour, align="right")
    return baseline + step


def paragraphs(c: Canvas, box: Box, texts: Sequence[Tuple[str, Colour]],
               sizes: Sequence[int] = (12, 11, 10)) -> None:
    """Texts one below the other, in the largest of ``sizes`` in which all of them fit into
    ``box`` with every word in one piece. Should even the smallest be too large, the end is
    left out, and an ellipsis says so."""
    x0, y0, x1, y1 = box
    for size in sizes:
        step = size + 2
        blocks = [(wrap(text, x1 - x0, "text", size), colour) for text, colour in texts]
        height = sum(step * len(lines) for lines, _ in blocks) + 4 * (len(blocks) - 1)
        whole = all(text_width(word, "text", size) <= x1 - x0
                    for text, _ in texts for word in text.split())
        if whole and height <= y1 - y0:
            break
    baseline = y0 + size - 1
    for lines, colour in blocks:
        room = (y1 - gfx.line_bottom(size) - baseline) // step + 1
        if len(lines) > room:
            lines = (*lines[:room - 1], f"{lines[room - 1]}…") if room > 0 else ()
        baseline = 4 + c.lines(x0, baseline, lines, width=x1 - x0, step=step, size=size,
                               colour=colour)


def bar(c: Canvas, box: Box, share: float, colour: Colour, back: Colour = LINE) -> None:
    """A thin gauge, ``share`` between 0 and 1."""
    x0, y0, x1, y1 = box
    c.rect(box, fill=back)
    filled = round((x1 - x0) * min(1.0, max(0.0, share)))
    c.rect((x0, y0, x0 + filled, y1), fill=colour)


def graph(c: Canvas, box: Box, shares: Sequence[Optional[float]], colour: Colour, *,
          peaks: Sequence[Optional[float]] = (), mark: Optional[float] = None,
          round_below: int = 0) -> None:
    """A line with the area below it filled, over what is there already. ``shares``: how high it
    is, 0 to 1, in each pixel column of ``box``; None = not known, and nothing is drawn there.
    ``peaks``: how far it went at most in the time of each column, as a faint area behind.
    ``mark``: a dashed line at this height. ``round_below``: the radius of the lower corners,
    for a graph that fills its card to the edge."""
    x0, y0, x1, y1 = box
    wide, high, s = x1 - x0, y1 - y0, 4
    size = (wide * s, high * s)

    def level(share: float) -> float:       # the line stays inside, also at 0 and at 1
        return (high - 1 - (high - 2) * min(1.0, max(0.0, share))) * s

    def runs(values) -> list:
        """The points of each stretch without a hole. A value holds for its whole column."""
        out, run = [], []
        for i, share in enumerate([*values[:wide], None]):
            if share is not None:
                run.append((i, level(share)))
            elif run:
                out.append([(run[0][0] * s, run[0][1]), *(((i + .5) * s, y) for i, y in run),
                            ((run[-1][0] + 1) * s, run[-1][1])])
                run = []
        return out

    def area(values) -> object:
        mask = gfx.Image.new("L", size)
        for points in runs(values):
            gfx.ImageDraw.Draw(mask).polygon(
                [(points[0][0], high * s), *points, (points[-1][0], high * s)], fill=255)
        return mask

    def line(values) -> object:
        mask = gfx.Image.new("L", size)
        for points in runs(values):
            gfx.ImageDraw.Draw(mask).line(points, fill=255, width=round(1.5 * s), joint="curve")
        return mask
    under, inside = c.img.crop(box), gfx.Image.new("L", size)
    gfx.ImageDraw.Draw(inside).rounded_rectangle(
        [0, -high * s, wide * s - 1, high * s - 1], round_below * s, fill=255)
    for mask, strength in ((area(peaks), .2), (area(shares), .24), (line(shares), 1.0)):
        mask = gfx.ImageChops.multiply(mask, inside).resize((wide, high),
                                                            gfx.Image.Resampling.BOX)
        under.paste(colour, (0, 0), mask.point(lambda v, k=strength: round(v * k)))
    if mark is not None and any(share is not None for share in shares):
        y, pen = round(level(mark) / s), gfx.ImageDraw.Draw(under)
        for x in range(0, wide, 6):
            pen.line([(x, y), (min(x + 2, wide - 1), y)], fill=mix(CARD, WARN, .7))
    c.paste(under, x0, y0)


def switch(c: Canvas, x: int, y: int, position: float, back: Colour, *,
           faint: bool = False) -> None:
    """The big switch, 46 x 24. ``position``: 0 = off, 1 = on, between = sliding."""
    w, h = 46, 24
    off, on = TOKENS["surface-4"], CYAN
    track = mix(off, on, position)
    knob = mix(TOKENS["ink-dim"], gfx.WHITE, position)
    if faint:
        track, knob = mix(track, back, .5), mix(knob, back, .4)
    c.smooth((x, y, x + w, y + h), lambda d, s: d.rounded_rectangle(
        [0, 0, w * s - 1, h * s - 1], h * s / 2, fill=255), track, back)
    at = x + 3 + round((w - h) * position)
    c.smooth((at, y + 3, at + h - 6, y + h - 3), lambda d, s: d.ellipse(
        [0, 0, (h - 6) * s - 1, (h - 6) * s - 1], fill=255), knob, track)


def dots(c: Canvas, x: int, y: int, t: float, back: Colour, colour: Colour = CYAN) -> None:
    """Three dots, one after the other bright: something is being worked on."""
    lit = int(t * 4) % 3
    for i in range(3):
        c.smooth((x + 7 * i, y, x + 7 * i + 5, y + 5), lambda d, s: d.ellipse(
            [0, 0, 5 * s - 1, 5 * s - 1], fill=255),
            colour if i == lit else mix(back, colour, .3), back)


def hold_bar(c: Canvas, box: Box, label: str, share: float, colour: Colour) -> None:
    """The bar that fills while OK is held down."""
    x0, y0, x1, y1 = box
    c.rect(box, fill=TOKENS["surface-1"], outline=colour, radius=4)
    filled = round((x1 - x0 - 4) * min(1.0, max(0.0, share)))
    if filled:
        c.rect((x0 + 2, y0 + 2, x0 + 2 + filled, y1 - 2), fill=mix(BG, colour, .45), radius=2)
    c.text(x0 + 3, y1 - (y1 - y0 - 8) // 2 - 1, label, width=x1 - x0 - 6, face="strong",
           colour=INK, align="center")


def radar(c: Canvas, box: Box, t: float, back: Colour) -> None:
    """A radar with a turning beam: a scan is running. One turn takes 4 seconds."""
    x0, y0, x1, y1 = box
    size = x1 - x0
    angle = (t % 4) * 90 - 90
    mark: Callable = c.smooth
    centre = size / 2

    def beam(d, s):
        d.pieslice([0, 0, size * s - 1, size * s - 1], angle - 50, angle, fill=255)

    def rings(d, s):
        for r in (centre - .7, centre * .55):
            _arc(d, s, centre, centre, r, 0, 360, 1)

    def hand(d, s):
        a = math.radians(angle)
        _path(d, s, [(centre, centre), (centre + (centre - 1) * math.cos(a),
                                        centre + (centre - 1) * math.sin(a))], 1.4)
    mark(box, beam, mix(back, CYAN, .28), back)
    # rings and beam are laid over each other: each keeps what is below it
    under = c.img.crop(box)
    for paint, colour in ((rings, mix(back, CYAN, .5)), (hand, CYAN)):
        mask = gfx.Image.new("L", (size * 4, size * 4))
        paint(gfx.ImageDraw.Draw(mask), 4)
        mask = mask.resize((size, size), gfx.Image.Resampling.BOX)
        under.paste(gfx.Image.new("RGB", (size, size), colour), (0, 0), mask)
    c.paste(under, x0, y0)
