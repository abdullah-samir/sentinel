# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A recording of the air as one picture with its axes, to download and to print.

Time runs to the right and frequency upwards, as on the page of the recording. Every look becomes
a line of bytes, one for each MHz, and Pillow does the rest: adding up the looks that share a
column, enlarging, colouring. So ten minutes take about a second on the Pi, without numpy.

Two sets of colours: dark as on the page, light for paper.
"""
from __future__ import annotations

import io
import math
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

from core.hardware.base import import_library

# Pillow comes with WeasyPrint, or from Debian as for the front panel. Without it importing this
# raises HardwareMissing.
Image, ImageChops, ImageDraw, ImageFont = (
    import_library(f"PIL.{name}") for name in ("Image", "ImageChops", "ImageDraw", "ImageFont"))

Colour = Tuple[int, int, int]

WIDTH, LEFT, RIGHT = 1600, 92, 74          # pixels
PLACES, EACH = 84, 6                       # 2400 to 2483 MHz, and the height of one
FINE = 50                                  # milliseconds of one line before looks are added up
HOLE = 2500                                # ... without a look: nobody listened meanwhile
LANES = 6                                  # names that have room above the picture
_FONTS = Path(__file__).parent / "static" / "fonts"
_FILES = {"text": "inter-500.woff2", "strong": "inter-600.woff2", "title": "spacegrotesk-700.woff2"}
# For letters that the dashboard's fonts do not have, in the name of a recording for example.
_SPARE = Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")
SHOWS = ("How often each MHz met something strong and near: {tone} means more often, not stronger. "
         "Weak and distant senders do not show, nor anything on 5 GHz. There is no content in it.")


class Look(NamedTuple):
    page: Colour
    card: Colour                           # listened, and nothing strong
    dim: Colour                            # the least that was heard ...
    full: Colour                           # ... four of five looks ...
    most: Colour                           # ... and always
    ink: Colour
    soft: Colour
    line: Colour
    bar: Colour                            # behind a name
    own: Colour


DARK = Look((17, 24, 38), (21, 29, 44), (24, 75, 93), (34, 211, 238), (189, 242, 250),
            (234, 241, 251), (174, 188, 208), (49, 66, 95), (34, 48, 74), (34, 211, 238))
LIGHT = Look((255, 255, 255), (243, 246, 250), (205, 234, 242), (8, 110, 140), (4, 52, 70),
             (20, 28, 42), (78, 92, 112), (200, 208, 220), (226, 233, 242), (8, 110, 140))


# --------------------------------------------------------------------------- colours and letters
def _mix(a: Colour, b: Colour, part: float) -> Colour:
    return tuple(math.floor(x + (y - x) * part + .5) for x, y in zip(a, b))


def shade(share: float, look: Look = DARK) -> Colour:
    """The colour for "heard in this share of the looks", in dark that of the page. The square
    root, or an ordinary day (2 to 6 of 100 looks) would hardly show."""
    root = math.sqrt(share)
    if not share:
        return look.card
    return _mix(look.dim, look.full, root / .8) if root < .8 else \
        _mix(look.full, look.most, (root - .8) / .2)


@lru_cache(maxsize=32)
def _font(face: str, size: int):
    try:
        return ImageFont.truetype(str(_FONTS / _FILES[face]), size)
    except OSError:                        # a missing file must not cost the picture
        return ImageFont.load_default(size=size)


@lru_cache(maxsize=8)
def _spare(size: int):
    try:
        return ImageFont.truetype(str(_SPARE), size)
    except OSError:
        return None


def _for(words: str, face: str, size: int):
    """The font for these words: the spare one when a letter is missing in the usual one."""
    font, spare = _font(face, size), _spare(size)
    missing = bytes(font.getmask("\uffff"))
    return spare if spare and any(bytes(font.getmask(c)) == missing for c in set(words)
                                  if not c.isspace()) else font


# --------------------------------------------------------------------------- the looks
_ONCE = bytes.maketrans(b"01", bytes((0, 255)))
_TEN = bytes.maketrans(b"0123456789Aa", bytes([*(round(25.5 * n) for n in range(11)), 255]))


def _line(side: str, first: int, places: int) -> bytes:
    """One radio's part of a row: for each place 0 (nothing) to 255 (in every look)."""
    if len(side) == places:
        line = side.encode("ascii").translate(_TEN)
    else:
        bits = f"{int(side, 16):0{4 * len(side)}b}"[:places]
        line = bits.encode("ascii").translate(_ONCE)
    return (bytes(first) + line + bytes(PLACES))[:PLACES]


def _looks(rec: Dict[str, Any], end: int) -> Tuple[Image.Image, Image.Image]:
    """Both radios together and where anybody listened, FINE milliseconds a column, the highest
    MHz on top. A look stands for the time since the one before it."""
    many, first, places = math.ceil(end / FINE), rec["first"], rec["channels"]
    nothing = bytes(PLACES)
    sides: List[List[bytes]] = [[nothing] * many, [nothing] * many]
    there = [nothing] * many
    here = (bytes(first) + b"\xff" * places + nothing)[:PLACES]
    usual, last = 1000 / max(1.0, rec["fast"]), 0
    for ms, one, two in rec["rows"]:
        since = last if ms - last <= HOLE else ms - usual
        a, b = min(many - 1, int(since // FINE)), min(many, max(1, math.ceil(ms / FINE)))
        lines = [_line(s, first, places) for s in ((one, two) if two is not None else (one,))]
        for i in range(a, max(b, a + 1)):
            sides[0][i], sides[1][i], there[i] = lines[0], lines[-1], here
        last = ms

    def image(rows: List[bytes]) -> Image.Image:
        return Image.frombytes("L", (PLACES, many), b"".join(rows)).transpose(
            Image.Transpose.ROTATE_90)
    return ImageChops.add(image(sides[0]), image(sides[1]), scale=2), image(there)


def _coloured(rec: Dict[str, Any], end: int, size: Tuple[int, int], look: Look) -> Image.Image:
    heard, there = (im.resize(size, Image.Resampling.BOX) for im in _looks(rec, end))
    out = Image.new("RGB", size, look.page)
    pen = ImageDraw.Draw(out)
    for x in range(-size[1], size[0], 9):  # hatched: nobody listened
        pen.line((x, size[1], x + size[1], 0), fill=look.line)
    colours = Image.frombytes("P", size, heard.tobytes())
    colours.putpalette([v for n in range(256) for v in shade(n / 255, look)])
    out.paste(colours.convert("RGB"), mask=there.point([0] * 128 + [255] * 128))
    return out


# --------------------------------------------------------------------------- the whole picture
def draw(rec: Dict[str, Any], sentence: str = "", head: Optional[Tuple[str, str]] = None,
         light: bool = False, events: Sequence[int] = ()) -> bytes:
    """A PNG. ``head``: its title and the line below it; None when both stand beside the picture
    already. ``events``: milliseconds."""
    look = LIGHT if light else DARK
    end = max(1000, round(1000 * rec["seconds"]), rec["rows"][-1][0] if rec["rows"] else 0)
    wide, high = WIDTH - LEFT - RIGHT, PLACES * EACH
    said = _wrapped(sentence, _for(sentence, "text", 24), WIDTH - 2 * 40, 3)
    lanes = _lanes(rec["names"])
    top = (130 if head else 24) + 34 * len(said) + 32 * len(lanes) + 20
    out = Image.new("RGB", (WIDTH, top + high + 164), look.page)
    pen = ImageDraw.Draw(out)

    def write(x: float, y: float, words: str, size: int = 20, face: str = "text",
              fill: Colour = look.soft, anchor: str = "ls") -> None:
        pen.text((x, y), words, font=_for(words, face, size), fill=fill, anchor=anchor)

    if head:
        write(40, 58, _short(head[0], _for(head[0], "title", 36), WIDTH - 80), 36, "title",
              look.ink)
        write(40, 92, head[1])
    for i, line in enumerate(said):
        write(40, 132 + 34 * i, line, 24, "text", look.ink)

    def x_of(ms: float) -> float:
        return LEFT + wide * min(ms, end) / end
    for i, (name, spans) in enumerate(lanes):
        y = top - 24 - 32 * (len(lanes) - i)
        _name(pen, name, [(x_of(a), x_of(b), maybe) for a, b, maybe in spans], y, look)
    out.paste(_coloured(rec, end, (wide, high), look), (LEFT, top))
    for ms in events:
        x = x_of(ms)
        pen.polygon(((x - 7, top - 16), (x + 7, top - 16), (x, top - 4)), fill=look.ink)
    pen.rectangle((LEFT - 1, top - 1, LEFT + wide, top + high), outline=look.line)

    def y_of(place: float) -> float:
        return top + high - (place + .5) * EACH
    for place in range(0, PLACES, 10):
        pen.line((LEFT - 8, y_of(place), LEFT - 2, y_of(place)), fill=look.soft)
        write(LEFT - 14, y_of(place), str(2400 + place), anchor="rm")
    write(LEFT - 14, top - 14, "MHz", 18, anchor="rs")
    for channel in range(1, 14):
        own = channel == rec["own_channel"]
        write(LEFT + wide + 14, y_of(7 + 5 * channel), str(channel), 20,
              "strong" if own else "text", look.own if own else look.soft, "lm")
    write(LEFT + wide + 8, top - 14, "Wi-Fi", 18)
    each = next((s for s in (1, 2, 5, 10, 15, 30, 60, 120) if s * 1000 / end * wide >= 90), 300)
    for s in range(0, end // 1000 + 1, each):
        pen.line((x_of(s * 1000), top + high + 2, x_of(s * 1000), top + high + 9), fill=look.soft)
        write(x_of(s * 1000), top + high + 32, f"{s // 60}:{s % 60:02d}", anchor="ms")
    _key(pen, write, top + high + 78, bool(events), look)
    shows = SHOWS.format(tone="darker" if light else "brighter")
    for i, line in enumerate(_wrapped(shows, _font("text", 18), WIDTH - LEFT - RIGHT, 2)):
        write(LEFT, top + high + 114 + 25 * i, line, 18)
    raw = io.BytesIO()
    out.save(raw, "PNG", optimize=False, compress_level=6)
    return raw.getvalue()


def _lanes(names: Sequence[Dict[str, Any]]) -> List[Tuple[str, List[Tuple[int, int, bool]]]]:
    """A lane for each name, with the times at which it stood there."""
    lanes: Dict[str, List[Tuple[int, int, bool]]] = {}
    for x in names:
        lanes.setdefault(x["name"], []).append((x["from_ms"], x["to_ms"], x["sure"] == "maybe"))
    return list(lanes.items())[:LANES]


def _name(pen, name: str, spans: Sequence[Tuple[float, float, bool]], y: float,
          look: Look) -> None:
    """Its bars, and the name once: in the first one that has room for it, else beside the last.
    A frame without a filling means "maybe"."""
    words = f"{name}{'?' if all(m for _, _, m in spans) else ''}"
    font, told = _for(words, "text", 18), False
    length = font.getlength(words)
    for x, to, maybe in spans:
        to = max(to, x + 4)
        pen.rounded_rectangle((x, y, to, y + 25), 5, fill=None if maybe else look.bar,
                              outline=look.line)
        if not told and to - x > length + 20:
            pen.text((x + 10, y + 13), words, font=font, fill=look.ink, anchor="lm")
            told = True
    if not told and spans:
        left = spans[0][0] - 8 - length
        right = max(s[1] for s in spans) + 10
        x = right if right + length < WIDTH - RIGHT else max(LEFT, left)
        pen.text((x, y + 13), words, font=font, fill=look.ink, anchor="lm")


def _key(pen, write, y: float, events: bool, look: Look) -> None:
    write(LEFT, y, "Heard: never", 18)
    x = LEFT + _font("text", 18).getlength("Heard: never") + 12
    for share in (0, .05, .2, .5, 1):
        pen.rectangle((x, y - 15, x + 28, y + 2), fill=shade(share, look), outline=look.line)
        x += 30
    write(x + 10, y, "in every look", 18)
    x += 10 + _font("text", 18).getlength("in every look") + 44
    for i in range(0, 28, 9):
        pen.line((x + i, y + 2, x + i + 12, y - 15), fill=look.soft)
    write(x + 50, y, "Nobody listened", 18)
    x += 50 + _font("text", 18).getlength("Nobody listened") + 44
    if events:
        pen.polygon(((x, y - 13), (x + 14, y - 13), (x + 7, y - 1)), fill=look.ink)
        write(x + 24, y, "Something changed", 18)


def _short(words: str, font, room: float) -> str:
    while words and font.getlength(words) > room:
        words = words[:-2].rstrip() + "\u2026"
    return words


def _wrapped(words: str, font, room: float, most: int) -> List[str]:
    lines: List[str] = []
    for word in words.split():
        if lines and font.getlength(f"{lines[-1]} {word}") <= room:
            lines[-1] += f" {word}"
        else:
            lines.append(word)
    return [*lines[:most - 1], _short(" ".join(lines[most - 1:]), font, room)] \
        if len(lines) > most else lines
