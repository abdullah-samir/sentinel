# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the pages draw with: the dashboard's colours and fonts on a 128 x 160 canvas.

The screen has 114 pixels per inch and is read from half an arm's length, so nothing is
smaller than 10 pixels. Every call that writes text says how wide it may get, and what
does not fit ends in an ellipsis: a :class:`Canvas` notes the box and the ink of each
call, and the tests check that no ink leaves its box.

Pillow is part of the optional ``hw`` group in pyproject.toml, like the drivers'
libraries, and is loaded the same way.
"""
from __future__ import annotations

import math
import unicodedata
from functools import lru_cache
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

from core.hardware.base import import_library
from core.hardware.st7735 import HEIGHT, WIDTH

Image = import_library("PIL.Image")
ImageChops = import_library("PIL.ImageChops")
ImageDraw = import_library("PIL.ImageDraw")
ImageFont = import_library("PIL.ImageFont")

Box = Tuple[int, int, int, int]                 # left, top, right, bottom; the last two
SCREEN: Box = (0, 0, WIDTH, HEIGHT)             # lie just outside, as in Pillow
Colour = Tuple[int, int, int]


def _hex(value: str) -> Colour:
    return tuple(int(value[i:i + 2], 16) for i in (1, 3, 5))


# --------------------------------------------------------------------------- #
# colours: the tokens at the top of dashboard/static/css/sentinel.css
# (tests/display/test_pages.py compares the two)
# --------------------------------------------------------------------------- #
TOKENS = {name: _hex(value) for name, value in {
    "bg": "#0A0E16", "surface-1": "#111826", "surface-2": "#151D2C",
    "surface-3": "#1B2538", "surface-4": "#22304A", "border": "#22304A",
    "border-strong": "#31425f", "ink": "#EAF1FB", "ink-dim": "#AEBCD0", "muted": "#7E8CA3",
    "cyan": "#22D3EE", "cyan-2": "#5BE6F7", "cyan-600": "#0E7490", "violet": "#A78BFA",
    "sev-critical": "#FF4D5E", "sev-high": "#FF9B3D", "sev-medium": "#F2C94C",
    "sev-low": "#2DD4BF", "sev-info": "#7E8CA3",
    "grade-a": "#2DD4BF", "grade-b": "#8FD16B", "grade-c": "#F2C94C",
    "grade-d": "#FF9B3D", "grade-f": "#FF4D5E",
    "ok": "#34D399", "warn": "#FBBF24", "danger": "#FF4D5E",
}.items()}

NBSP = "\u00a0"                                 # keeps "2 devices" on one line, see wrap()

BLACK: Colour = (0, 0, 0)
WHITE: Colour = (255, 255, 255)
BG, CARD, CARD_ON, LINE = (TOKENS[n] for n in ("bg", "surface-2", "surface-3", "border-strong"))
INK, DIM, MUTED, CYAN = (TOKENS[n] for n in ("ink", "ink-dim", "muted", "cyan"))
OK, WARN, DANGER = (TOKENS[n] for n in ("ok", "warn", "danger"))
SEVERITIES = ("critical", "high", "medium", "low", "info")


def grade_colour(grade: str) -> Colour:
    return TOKENS.get(f"grade-{str(grade).lower()}", MUTED)


def severity_colour(name: str) -> Colour:
    return TOKENS.get(f"sev-{name}", MUTED)


def level_colour(level: str) -> Colour:
    """For the levels of provisioning_discovery.service_status: "ok", "warn", "off"."""
    return {"ok": OK, "warn": WARN}.get(level, MUTED)


def mix(a: Colour, b: Colour, share: float) -> Colour:
    """``a`` with ``share`` (0..1) of ``b`` in it."""
    return tuple(round(x + (y - x) * share) for x, y in zip(a, b))


# --------------------------------------------------------------------------- #
# fonts: the dashboard's own files
# --------------------------------------------------------------------------- #
FONT_DIR = Path(__file__).resolve().parent.parent / "dashboard" / "static" / "fonts"
_FILES = {"text": "inter-500", "strong": "inter-600", "mono": "jetbrainsmono-500",
          "title": "spacegrotesk-700"}
# For letters the dashboard's fonts do not have, in a network name for example.
_SPARE = Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")
MIN_SIZE = 10


@lru_cache(maxsize=64)
def font(face: str, size: int):
    """``face``: "text", "strong", "mono" or "title"."""
    if size < MIN_SIZE:
        raise ValueError(f"{size} pixels is too small to read on this screen")
    try:
        return ImageFont.truetype(str(FONT_DIR / f"{_FILES[face]}.woff2"), size,
                                  layout_engine=ImageFont.Layout.BASIC)
    except OSError:                             # a missing file must not darken the panel
        return ImageFont.load_default(size=size)


@lru_cache(maxsize=8)
def _spare_font(size: int):
    """With the layout engine that joins Arabic letters and sets them from right to left.
    Pillow falls back to the simple one where the library for it is missing."""
    try:
        return ImageFont.truetype(str(_SPARE), size, layout_engine=ImageFont.Layout.RAQM)
    except OSError:
        return None


@lru_cache(maxsize=1024)
def _has(face: str, letter: str) -> bool:
    """Does this font draw the letter, or only its "no such letter" box?"""
    f = font(face, 12)
    missing, mask = f.getmask("￿"), f.getmask(letter)
    return mask.size != missing.size or bytes(mask) != bytes(missing)


def _printable(text: str) -> str:
    """Control characters and other invisible ones would only confuse the layout."""
    return "".join(ch if ch.isprintable() else " " for ch in str(text))


def _runs(text: str, face: str, size: int) -> List[tuple]:
    """``[(piece, font)]``: letters this face does not have come from the spare font, and
    where that lacks them too, a question mark stands in."""
    if text.isascii():
        return [(text, font(face, size))]
    out: List[list] = []
    spare = _spare_font(size)

    def absent(ch: str) -> bool:
        return spare is None or bytes(spare.getmask(ch)) == bytes(spare.getmask("￿"))
    if spare is not None and any(unicodedata.bidirectional(ch) in ("R", "AL") for ch in text):
        # words from right to left: only the whole line in one font comes out in order
        return [("".join("?" if ord(ch) > 0x7F and absent(ch) else ch for ch in text), spare)]
    for ch in text:
        f = font(face, size)
        if ord(ch) > 0x7F and not _has(face, ch):
            ch, f = ("?", f) if absent(ch) else (ch, spare)
        if out and out[-1][1] is f:
            out[-1][0] += ch
        else:
            out.append([ch, f])
    return [tuple(run) for run in out]


def line_top(size: int) -> int:
    """How far above the baseline the letters may reach, accents on capitals included."""
    return size + size // 6


def line_bottom(size: int) -> int:
    return size // 3 + 1


@lru_cache(maxsize=1024)
def _stamp(text: str, face: str, size: int) -> tuple:
    """``(mask, left, top, width)`` of a line of text: its ink as a greyscale picture,
    where that goes from the start of the baseline, and the room the line takes up. The
    ink stays inside that room, and inside the line: an "f" or a "1" that hangs out to the
    left is moved, a pile of accents is cut off.
    Rendering is by far the most expensive part of a picture, and nearly every text is on
    the next one again, so it is remembered."""
    width, x0, y0, x1, y1 = 0.0, 0, 0, 0, 0
    pieces = []
    for piece, f in _runs(text, face, size):
        a, b, c, d = f.getbbox(piece, anchor="ls")
        at = round(width)
        pieces.append((at, piece, f))
        x0, y0, x1, y1 = min(x0, at + a), min(y0, b), max(x1, at + c), max(y1, d)
        width += f.getlength(piece)
    x0, x1 = math.floor(x0), math.ceil(x1)
    y0, y1 = max(math.floor(y0), -line_top(size)), min(math.ceil(y1), line_bottom(size))
    mask = Image.new("L", (max(1, x1 - x0), max(1, y1 - y0)))
    draw = ImageDraw.Draw(mask)
    for at, piece, f in pieces:
        draw.text((at - x0, -y0), piece, font=f, fill=255, anchor="ls")
    return mask, 0, y0, math.ceil(max(width, x1)) - x0


@lru_cache(maxsize=4096)
def text_width(text: str, face: str, size: int) -> int:
    """The width in pixels, never less than the ink needs: the last value of :func:`_stamp`,
    without drawing anything."""
    width, x0, x1 = 0.0, 0, 0
    for piece, f in _runs(text, face, size):
        a, _, c, _ = f.getbbox(piece, anchor="ls")
        at = round(width)
        x0, x1 = min(x0, at + a), max(x1, at + c)
        width += f.getlength(piece)
    return math.ceil(max(width, math.ceil(x1))) - math.floor(x0)


@lru_cache(maxsize=1024)
def fit(text: str, width: int, face: str, size: int) -> str:
    """``text``, shortened with an ellipsis when it is wider than ``width``."""
    text = _printable(text)
    if text_width(text, face, size) <= width:
        return text
    low, high = 0, len(text)                    # the most letters that still fit
    while low < high:
        middle = (low + high + 1) // 2
        if text_width(text[:middle].rstrip() + "…", face, size) <= width:
            low = middle
        else:
            high = middle - 1
    if low == 0 and text_width("…", face, size) > width:
        return ""
    return text[:low].rstrip() + "…"


@lru_cache(maxsize=256)
def wrap(text: str, width: int, face: str, size: int) -> Tuple[str, ...]:
    """``text`` as lines of at most ``width`` pixels, broken between words, but not at a
    :data:`NBSP`. A word that is wider than a line on its own (a file name) is broken where
    it has to be."""
    lines: List[str] = []
    line = ""
    words = "".join(ch if ch.isprintable() or ch == NBSP else " " for ch in str(text)).split(" ")
    for word in (word.replace(NBSP, " ").strip() for word in words):
        if not word:
            continue
        trial = f"{line} {word}" if line else word
        if text_width(trial, face, size) <= width:
            line = trial
            continue
        if line:
            lines.append(line)
        while word and text_width(word, face, size) > width:
            cut = len(word)
            while cut > 1 and text_width(word[:cut], face, size) > width:
                cut -= 1
            # rather after a "-", "." or "/" than in the middle of a word
            nicer = max(word.rfind(c, 1, cut) for c in " -./_:") + 1
            cut = nicer if nicer > cut // 3 else cut
            lines.append(word[:cut].rstrip())
            word = word[cut:].lstrip()
        line = word
    if line:
        lines.append(line)
    return tuple(lines)


def choose(texts: Sequence[str], width: int, face: str, size: int) -> str:
    """The first of ``texts``, from long to short, that fits as it is; else the last."""
    return next((t for t in texts if text_width(t, face, size) <= width), texts[-1])


def size_for(text: str, width: int, face: str, sizes: Sequence[int]) -> int:
    """The first of ``sizes``, from large to small, in which ``text`` fits; else the last."""
    return next((s for s in sizes if text_width(text, face, s) <= width), sizes[-1])


# --------------------------------------------------------------------------- #
# the canvas
# --------------------------------------------------------------------------- #
class Canvas:
    """A picture and the ways to draw on it. Coordinates are pixels from its top left."""

    def __init__(self, width: int = WIDTH, height: int = HEIGHT, colour: Colour = BG) -> None:
        self.img = Image.new("RGB", (width, height), colour)
        self.draw = ImageDraw.Draw(self.img)
        self.box: Box = (0, 0, width, height)
        self.ink: List[tuple] = []              # (what, drawn box, allowed box)

    def _note(self, what: str, drawn: Box, allowed: Box) -> None:
        self.ink.append((what, tuple(drawn), (max(allowed[0], self.box[0]),
                                              max(allowed[1], self.box[1]),
                                              min(allowed[2], self.box[2]),
                                              min(allowed[3], self.box[3]))))

    # --- text -------------------------------------------------------------
    def text(self, x: int, baseline: int, text: str, *, width: int, face: str = "text",
             size: int = 11, colour: Colour = INK, align: str = "left") -> int:
        """One line of text on ``baseline``, in a box ``width`` wide that starts at ``x``.
        Returns the width it takes up."""
        text = fit(text, width, face, size)
        if not text.strip():
            return 0
        mask, dx, dy, used = _stamp(text, face, size)
        left = x + {"left": 0, "center": (width - used) // 2, "right": width - used}[align]
        self.img.paste(colour, (left + dx, baseline + dy), mask)
        self._note(f"text {text!r}", (left, baseline + dy, left + max(used, dx + mask.width),
                                      baseline + dy + mask.height),
                   (x, baseline - line_top(size), x + width, baseline + line_bottom(size)))
        return used

    def lines(self, x: int, baseline: int, lines: Iterable[str], *, width: int,
              step: int = 14, **style) -> int:
        """Several lines, ``step`` apart. Returns the baseline after the last one."""
        for line in lines:
            self.text(x, baseline, line, width=width, **style)
            baseline += step
        return baseline

    # --- shapes -----------------------------------------------------------
    def rect(self, box: Box, fill: Optional[Colour] = None, outline: Optional[Colour] = None,
             radius: int = 0, width: int = 1) -> None:
        x0, y0, x1, y1 = box
        if x1 <= x0 or y1 <= y0:
            return
        self._note("shape", box, self.box)
        inner = (x0, y0, x1 - 1, y1 - 1)
        if radius:
            self.draw.rounded_rectangle(inner, radius, fill=fill, outline=outline, width=width)
        else:
            self.draw.rectangle(inner, fill=fill, outline=outline, width=width)

    def line(self, points: Sequence[Tuple[int, int]], colour: Colour, width: int = 1) -> None:
        xs, ys = [p[0] for p in points], [p[1] for p in points]
        self._note("line", (min(xs), min(ys), max(xs) + 1, max(ys) + 1), self.box)
        self.draw.line(list(points), fill=colour, width=width)

    def polygon(self, points: Sequence[Tuple[int, int]], fill: Colour) -> None:
        xs, ys = [p[0] for p in points], [p[1] for p in points]
        self._note("shape", (min(xs), min(ys), max(xs) + 1, max(ys) + 1), self.box)
        self.draw.polygon(list(points), fill=fill)

    def smooth(self, box: Box, paint, colour: Colour, back: Colour) -> None:
        """A round shape without steps. ``paint(draw, scale)`` draws it in white on black,
        four times as large, at (0, 0); it lands in ``box`` as ``colour`` on ``back``."""
        x0, y0, x1, y1 = box
        scale = 4
        mask = Image.new("L", ((x1 - x0) * scale, (y1 - y0) * scale))
        paint(ImageDraw.Draw(mask), scale)
        mask = mask.resize((x1 - x0, y1 - y0), Image.Resampling.BOX)
        self._note("shape", box, self.box)
        self.img.paste(Image.composite(Image.new("RGB", mask.size, colour),
                                       Image.new("RGB", mask.size, back), mask), (x0, y0))

    def paste(self, picture, x: int, y: int) -> None:
        self._note("picture", (x, y, x + picture.width, y + picture.height), self.box)
        self.img.paste(picture, (x, y))

    def problems(self) -> List[str]:
        """What is wrong with what was drawn so far: ink outside its box, or one text over
        another. Empty for every page, see the tests."""
        out = []
        texts = []
        for what, (x0, y0, x1, y1), (a0, b0, a1, b1) in self.ink:
            if x0 < a0 or y0 < b0 or x1 > a1 or y1 > b1:
                out.append(f"{what} at {(x0, y0, x1, y1)} leaves its box {(a0, b0, a1, b1)}")
            if what.startswith("text"):
                out += [f"{what} is written over {other}" for other, (p0, q0, p1, q1) in texts
                        if x0 < p1 and p0 < x1 and y0 < q1 and q0 < y1]
                texts.append((what, (x0, y0, x1, y1)))
        return out
