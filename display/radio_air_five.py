# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The live picture of the air on the panel, 5 GHz: a column for each channel, as high as the share
of the time in which somebody was sending there. Below it the same for the last rounds, the
newest on top, and one sentence that says where the most is.

It is a sheet of its own behind the row "5 GHz" of the live picture. It does not begin by itself
as the other one does: while it runs, the USB stick keeps no watch, so somebody has to want it.
Everything comes from the engine (core/radio/five_ear.py); this file only draws.
"""
from __future__ import annotations

from typing import Dict, List, NamedTuple, Optional, Sequence, Tuple

from core import bands
from core.radio import air_five_words as words
from core.radio.air_five import WIDTHS, piece
from core.radio.files import number
from display import parts
from display import widgets as w
from display.gfx import CARD, CYAN, DIM, LINE, MUTED, WARN, WHITE, Canvas, mix, text_width
from display.model import Model
from display.pages import Block, Clock, Look
from display.radio_parts import RadioPart, RadioSheet

HIGH, FALL, ROW = 46, 20, 2                 # pixels: the columns, the rounds below, one round
HOLE = 4                                    # ... between channels that are far from each other
TONES = (mix(CYAN, WHITE, .6), CYAN, mix(CARD, CYAN, .66), mix(CARD, CYAN, .44))    # by width
SCALE = (.1, .2, .3, .5, 1.0)               # where the columns may end
HOW = ("Lighter: narrow frames, 20 MHz. Darker: wide ones, up to 160 MHz. A yellow line: more was "
       "sent there than the stick can read.")


class Seen(NamedTuple):
    """What the engine has sent, checked."""
    channels: Tuple[int, ...] = ()
    shares: Dict[int, Tuple[float, ...]] = {}
    more: Tuple[int, ...] = ()
    rows: Tuple[Tuple[Optional[float], ...], ...] = ()
    said: str = ""


def five(v: dict) -> dict:
    found = v.get("five")
    return found if isinstance(found, dict) else {}


def seen(pulse: dict) -> Seen:
    got, flow = pulse.get("five"), pulse.get("five_rows")
    if not isinstance(got, dict) or not isinstance(got.get("channels"), list):
        return Seen()
    channels = tuple(c for c in got["channels"][:40] if type(c) is int and bands.band(c) == "5")
    shares, more = {}, []
    for c in got.get("columns") if isinstance(got.get("columns"), list) else ():
        if isinstance(c, list) and len(c) >= 3 and c[0] in channels and isinstance(c[1], list) \
                and len(c[1]) == len(WIDTHS):
            shares[c[0]] = tuple(min(1.0, max(0.0, number(s, 0.0))) for s in c[1])
            more += [c[0]] if c[2] is True else []
    rows = flow.get("rows") if isinstance(flow, dict) else None
    return Seen(channels, shares, tuple(more), tuple(
        tuple(None if (n := number(x)) is None else min(1.0, max(0.0, n / 100)) for x in row)
        for row in (rows if isinstance(rows, list) else [])[:FALL // ROW]
        if isinstance(row, list) and len(row) == len(channels)), str(got.get("said") or ""))


def places(channels: Sequence[int], wide: int) -> List[Tuple[int, int]]:
    """(left edge, width) of each column."""
    holes = sum(b - a > 4 for a, b in zip(channels, channels[1:]))
    each = max(2, (wide - holes * HOLE) // max(1, len(channels)))
    out, x = [], (wide - each * len(channels) - holes * HOLE) // 2
    for i, channel in enumerate(channels):
        x += HOLE if i and channel - channels[i - 1] > 4 else 0
        out.append((x, each))
        x += each
    return out


def picture(it: Seen, own: Sequence[int], over: str = "") -> Block:
    """``over``: a word on a picture of a time that has passed."""
    busy = {c: min(1.0, sum(s)) for c, s in it.shares.items()}
    top = next(s for s in SCALE if max(busy.values(), default=0) <= s)
    word = over or ("" if it.shares else "Listening")

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        w.card(c, box, focused=look.focused)
        left, floor = x0 + 1, y0 + 12 + HIGH
        where = places(it.channels, x1 - x0 - 2)
        for i, channel in enumerate(it.channels):
            _column(c, it, i, left + where[i][0], where[i][1], floor, top)
            for n, row in enumerate(it.rows):
                share = row[i]
                c.rect((left + where[i][0], floor + 3 + n * ROW, left + sum(where[i]),
                        floor + 3 + (n + 1) * ROW), fill=LINE if share is None else
                       mix(CARD, CYAN, .2 + .8 * share ** .5) if share else CARD)
        c.line([(left, floor), (x1 - 2, floor)], LINE)
        c.text(x0 + 4, y0 + 10, f"{round(100 * top)} %", size=10, width=40, colour=MUTED)
        for x, text, mine in numbers(it.channels, where, own):
            face, colour = ("strong", CYAN) if mine else ("text", MUTED)
            size = text_width(text, face, 10)
            c.text(min(left + x - size // 2, x1 - size - 3), y1 - 3, text, size=10, width=size,
                   face=face, colour=colour)
        if word:
            middle, half = (x0 + x1) // 2, text_width(word, "strong", 11) // 2 + 6
            c.rect((middle - half, y0 + 22, middle + half, y0 + 39), fill=CARD, radius=4)
            c.text(x0 + 3, y0 + 34, word, width=x1 - x0 - 6, face="strong", align="center",
                   colour=DIM)
    return Block("picture", 12 + HIGH + FALL + 18, paint)


def _column(c: Canvas, it: Seen, i: int, x: int, wide: int, floor: int, top: float) -> None:
    """One channel, the widest frames at the bottom: neighbours that share them touch."""
    channel, y = it.channels[i], floor
    shares = it.shares.get(channel, ())
    after = it.channels[i + 1] if i + 1 < len(it.channels) else 0
    for k in range(len(shares) - 1, -1, -1):
        high = max(1, round(HIGH * shares[k] / top)) if shares[k] > 0 else 0
        joined = k and after in it.shares and piece(channel, WIDTHS[k]) == piece(after, WIDTHS[k])
        if high:
            c.rect((x, y - high, x + wide - (0 if joined else 1), y), fill=TONES[k])
        y -= high
    if channel in it.more:
        c.rect((x, max(floor - HIGH, y - 3), x + wide - 1, max(floor - HIGH, y - 3) + 1),
               fill=WARN)


def numbers(channels: Sequence[int], where: Sequence[Tuple[int, int]],
            own: Sequence[int]) -> List[Tuple[int, str, bool]]:
    """(middle in pixels, text, is it the own one?): the first channel of each group and the own
    one, never two so close that they touch."""
    first = [c for i, c in enumerate(channels) if not i or c - channels[i - 1] > 4]
    out: List[Tuple[int, str, bool]] = []
    for channel in [*(c for c in channels if c in own), *first]:
        x, wide = where[channels.index(channel)]
        if all(abs(x + wide // 2 - there) >= 26 for there, _, _ in out):
            out.append((x + wide // 2, str(channel), channel in own))
    return sorted(out)


class FivePanel(RadioPart):
    """No row leads to it on the page "Radio": it is a second sheet of the live picture."""
    key, title = "air", "On 5 GHz"

    def blocks(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        f, it = five(v), seen(m.radio.pulse(self.key))
        if f.get("missing"):
            return [parts.text("missing", str(f["missing"])), parts.text("only", words.ONLY_WIFI)]
        active = f.get("active") is True
        own = [c for c in f.get("own") or () if type(c) is int] \
            if isinstance(f.get("own"), list) else []
        out = [picture(it, own, "" if active else "Stopped")] if active or it.shares else []
        if it.said:
            out.append(parts.text("said", it.said))
        if f.get("why"):
            out.append(parts.text("why", str(f["why"]), sign="clock"))
        if not m.readonly:
            out += self._rows(v, f, active)
        if not active:
            out.append(parts.text("away", words.AWAY))
        return [*out, parts.text("how", HOW), parts.text("least", words.AT_LEAST),
                parts.text("only", words.ONLY_WIFI)]

    def _rows(self, v: dict, f: dict, active: bool) -> List[Block]:
        if not active:
            return [parts.row("five", "Show 5 GHz", icon="play", ok="start",
                              on_ok=lambda app: self.ask(app, "five"))] if f.get("free") else []
        now = v.get("recording") if isinstance(v.get("recording"), dict) else None
        left = int(max(0, number(f.get("left"), 0)))
        return [parts.row("record", "Recording" if now else "Record a minute",
                          sub="OK: end" if now else "and study it", ok="end" if now else "record",
                          on_ok=lambda app: self.ask(app, "record_stop") if now else
                          self.ask(app, "record", band="5", minutes=1, name="")),
                parts.row("five", "Stop", sub=f"by itself in {max(1, round(left / 60))} min",
                          ok="stop", on_ok=lambda app: self.ask(app, "five_stop"))]

    def awake(self, v: dict) -> bool:
        return five(v).get("active") is True


def row(v: dict) -> List[Block]:
    """The row that leads here; none while an engine runs that does not know 5 GHz."""
    f = five(v)
    if not f:
        return []
    sub = "needs a USB stick" if f.get("missing") else "runs now" if f.get("active") else \
        "with the USB stick"
    return [parts.row("five", "5 GHz", sub=sub,
                      on_ok=lambda app: app.open(RadioSheet(FivePanel())))]


__all__ = ["FivePanel", "five", "picture", "row", "seen"]
