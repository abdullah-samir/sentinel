# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A recording of 5 GHz as one picture: time to the right, the channels upwards, and at the right
side of each channel how much of the time it was in use over the whole recording.

Each visit of the adapter is a box that reaches to the next visit of the same channel, because
nobody knows better what was there meanwhile; where nobody came for long, it stays empty. Letters
and colours are those of ``radio_picture``.
"""
from __future__ import annotations

import io
from typing import Any, Dict, List, Optional, Tuple

from core.radio import air_five_record
from core.radio.air_five import Visit, columns
from core.radio.air_five_words import percent
from dashboard.radio_picture import (DARK, LIGHT, WIDTH, Image, ImageDraw, _font, _for, _short,
                                     _wrapped, shade)

LEFT, RIGHT = 92, 270                      # pixels: the channels; the bars and their numbers
ROW, GAP = 20, 12                          # a channel; between the groups of channels
STAYS = 30.0                               # seconds: longer nobody says what a channel is like
SHOWS = ("How much of the time each channel was in use, from the names and lengths of the Wi-Fi "
         "frames that a USB stick heard: at least so much. {tone} means more. Other senders do "
         "not show. There is no content in it.")


def draw(rec: Dict[str, Any], sentence: str = "", head: Optional[Tuple[str, str]] = None,
         light: bool = False) -> bytes:
    """A PNG. ``head``: its title and the line below it."""
    look = LIGHT if light else DARK
    visits = air_five_record.visits(rec)
    cols = {c.channel: c for c in columns(visits)}
    end = max(1.0, float(rec["seconds"]), *(v.ended for v in visits))
    said = _wrapped(sentence, _for(sentence, "text", 24), WIDTH - 80, 3)
    top = (130 if head else 24) + 34 * len(said) + 26
    places, high = _places(sorted(cols))
    wide = WIDTH - LEFT - RIGHT
    out = Image.new("RGB", (WIDTH, top + high + 140), look.page)
    pen = ImageDraw.Draw(out)

    def write(x: float, y: float, words: str, size: int = 20, face: str = "text",
              fill=look.soft, anchor: str = "ls") -> None:
        pen.text((x, y), words, font=_for(words, face, size), fill=fill, anchor=anchor)

    if head:
        write(40, 58, _short(head[0], _for(head[0], "title", 36), WIDTH - 80), 36, "title",
              look.ink)
        write(40, 92, head[1])
    for i, line in enumerate(said):
        write(40, 132 + 34 * i, line, 24, "text", look.ink)

    def x_of(seconds: float) -> float:
        return LEFT + wide * min(seconds, end) / end
    write(LEFT - 14, top - 12, "Channel", 18, anchor="rs")
    write(LEFT + wide + 14, top - 12, "On average, at least", 18)
    most = max((c.busy for c in cols.values()), default=0) or 1.0
    for channel, y in places.items():
        own = channel == rec["own_channel"]
        pen.rectangle((LEFT, top + y, LEFT + wide, top + y + ROW - 3), fill=look.page,
                      outline=look.line)
        for a, b, share in _boxes([v for v in visits if v.channel == channel], end):
            pen.rectangle((x_of(a), top + y, max(x_of(a) + 1, x_of(b) - 1), top + y + ROW - 3),
                          fill=shade(min(1.0, share), look))
        write(LEFT - 14, top + y + ROW / 2, str(channel), 17, "strong" if own else "text",
              look.own if own else look.soft, "rm")
        x, busy = LEFT + wide + 14, cols[channel].busy
        pen.rectangle((x, top + y + 2, x + 150, top + y + ROW - 5), fill=look.card)
        if busy > 0:
            pen.rectangle((x, top + y + 2, x + max(1, 150 * busy / most), top + y + ROW - 5),
                          fill=look.full)
        write(x + 162, top + y + ROW / 2, percent(busy).replace("less than", "under"), 17,
              anchor="lm")
    if not places:
        write(LEFT, top + 20, "Nothing was heard.")
    each = next((s for s in (1, 2, 5, 10, 15, 30, 60, 120) if s / end * wide >= 90), 300)
    for s in range(0, int(end) + 1, each):
        pen.line((x_of(s), top + high + 2, x_of(s), top + high + 9), fill=look.soft)
        write(x_of(s), top + high + 32, f"{s // 60}:{s % 60:02d}", anchor="ms")
    shows = SHOWS.format(tone="Darker" if light else "Brighter")
    for i, line in enumerate(_wrapped(shows, _font("text", 18), WIDTH - LEFT - 40, 3)):
        write(LEFT, top + high + 74 + 25 * i, line, 18)
    raw = io.BytesIO()
    out.save(raw, "PNG", optimize=False, compress_level=6)
    return raw.getvalue()


def _places(channels: List[int]) -> Tuple[Dict[int, int], int]:
    """The upper edge of each channel, the highest on top, and how high all of them are."""
    places, y, last = {}, 0, None
    for channel in reversed(channels):
        if last is not None and last - channel > 4:
            y += GAP
        places[channel], y, last = y, y + ROW, channel
    return places, max(y, ROW)


def _boxes(visits: List[Visit], end: float) -> List[Tuple[float, float, float]]:
    """(from, to, share of the time) for the visits of one channel."""
    out = []
    for v, after in zip(visits, [*(v.began for v in visits[1:]), end]):
        share = sum(v.us) / 1e6 / v.seconds if v.seconds > 0 else 0.0
        out.append((v.began, min(after, v.began + STAYS), share))
    return out


__all__ = ["draw"]
