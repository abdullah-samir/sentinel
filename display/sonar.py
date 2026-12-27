# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The small sonar of the movement radar, for the front panel: the same places and the same measured
values as on the dashboard, on a disc of about 80 pixels. A line to a device is rough where it was
disturbed in the last three seconds, the green cloud lies over the rough lines, the light on the
device that is asked now. There is no room for names: the sentence below it says where.

It is painted three times as large and scaled down, so that lines are smooth. What is missing or odd
in the values is left out.
"""
from __future__ import annotations

import math
from functools import lru_cache
from typing import Any, List, Optional, Sequence, Tuple

from core.radio.files import number
from display.gfx import (CARD, CYAN, DIM, INK, OK, TOKENS, WARN, Canvas, Colour, Image, ImageChops,
                         ImageDraw, mix)

LIMIT = 1 / 3                               # a share of 1 is three times the limit
RINGS = (.36, .64, .92)
FLOOR, RING, CALM = mix(CARD, (4, 10, 20), .75), mix(CARD, CYAN, .2), mix(CARD, CYAN, .45)
PHONE = TOKENS["violet"]
FLIGHT = 12                                 # rows of the flow that lie along a line: 3 seconds
SHARP = 3                                   # painted so many times as large
TURN_S = 40.0                               # seconds for once round


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def points(view: dict) -> List[dict]:
    """The devices that have a place, in the order of the columns, with their column."""
    known = view.get("map") if isinstance(view.get("map"), dict) else {}
    out = []
    for i, p in enumerate(_list(known.get("points"))):
        if isinstance(p, dict) and p.get("on") is not False and p.get("watched") is not False:
            x, y = number(p.get("x")), number(p.get("y"))
            if not x and not y:                 # its direction is not known: somewhere on its ring
                ring, turn = number(p.get("ring"), 3), 2.4 * i + .7
                far = RINGS[int(ring) - 1 if ring in (1, 2, 3) else 2]
                x, y = far * math.sin(turn), far * math.cos(turn)
            if x is not None and y is not None and math.hypot(x, y) <= 1.5:
                out.append({**p, "x": x, "y": y, "at": i})
    return out


def _share(rows: Sequence, slot: int, column: int) -> Optional[float]:
    row = rows[slot] if 0 <= slot < len(rows) and isinstance(rows[slot], list) else []
    value = number(row[column]) if column < len(row) else None
    return None if value is None else min(1.0, max(0.0, value))


@lru_cache(maxsize=1)
def _light():
    """A soft round light, white on black."""
    side = 64
    out = Image.new("L", (side, side))
    out.putdata([round(255 * max(0.0, 1 - math.hypot(x - 31.5, y - 31.5) / 32) ** 1.7)
                 for y in range(side) for x in range(side)])
    return out


class _Disc:
    def __init__(self, size: int, back: Colour) -> None:
        self.size, self.side = size, size * SHARP
        self.r = self.side / 2 - SHARP
        self.img = Image.new("RGB", (self.side, self.side), back)
        self.draw = ImageDraw.Draw(self.img)
        self.circle(1, fill=FLOOR, outline=mix(CARD, CYAN, .45))
        for ring in RINGS:
            self.circle(ring, outline=RING)

    def to(self, x: float, y: float) -> Tuple[float, float]:
        return self.side / 2 + x * self.r, self.side / 2 - y * self.r

    def circle(self, share: float, **how) -> None:
        r, m = share * self.r, self.side / 2
        self.draw.ellipse([m - r, m - r, m + r, m + r], width=SHARP if "outline" in how else 0, **how)

    def slice(self, angle: float, wide: float, colour: Colour) -> None:
        """``angle``: degrees, clockwise from the front."""
        m, r = self.side / 2, self.r - SHARP
        self.draw.pieslice([m - r, m - r, m + r, m + r], angle - 90 - wide / 2, angle - 90 + wide / 2,
                           fill=colour)

    def glow(self, x: float, y: float, rx: float, ry: float, turn: float, heat: float) -> None:
        wide, high = (max(4, round(3.8 * r * self.r)) for r in (rx, ry))
        light = _light().resize((wide, high)).rotate(math.degrees(turn), expand=True)
        cx, cy = self.to(x, y)
        whole = Image.new("L", self.img.size)
        whole.paste(light, (round(cx - light.width / 2), round(cy - light.height / 2)))
        inside = Image.new("L", self.img.size)
        m, r = self.side / 2, self.r
        ImageDraw.Draw(inside).ellipse([m - r, m - r, m + r, m + r], fill=round(255 * heat))
        self.img.paste(OK, (0, 0), ImageChops.multiply(whole, inside))

    def mark(self, p: dict, x: float, y: float, loud: bool) -> None:
        cx, cy = self.to(x, y)
        kind, r = p.get("kind"), 2.3 * SHARP
        if kind == "light":
            self.draw.ellipse([cx - 2, cy - 2, cx + 2, cy + 2], fill=DIM)
        elif kind == "router":
            self.draw.polygon([(cx, cy - 1.4 * r), (cx + 1.4 * r, cy), (cx, cy + 1.4 * r),
                               (cx - 1.4 * r, cy)], fill=WARN)
        elif kind == "phone":
            self.draw.rectangle([cx - .8 * r, cy - 1.3 * r, cx + .8 * r, cy + 1.3 * r], fill=PHONE)
        else:
            self.draw.ellipse([cx - r, cy - r, cx + r, cy + r], fill=INK if loud else DIM)

    def onto(self, c: Canvas, x: int, y: int) -> None:
        c.paste(self.img.resize((self.size, self.size), Image.Resampling.BOX), x, y)


def paint(c: Canvas, x: int, y: int, size: int, view: dict, pulse: dict,
          back: Colour = CARD) -> None:
    """The sonar as it is now. Without quick values only the places."""
    disc, everybody = _Disc(size, back), points(view)
    waves = pulse.get("waves") if isinstance(pulse.get("waves"), dict) else {}
    rows = _list(waves.get("rows"))
    places = {str(p.get("key")): (p["x"], p["y"]) for p in everybody}
    walk = {}
    for m in _list(pulse.get("moves")):
        if isinstance(m, list) and len(m) >= 3 and None not in (number(m[1]), number(m[2])) \
                and (m[1] or m[2]):
            walk[str(m[0])] = (number(m[1]), number(m[2]))
    asked = places.get(str(pulse.get("beam")))
    if asked:
        disc.slice(math.degrees(math.atan2(*asked)), 18, mix(FLOOR, CYAN, .22))
    for cloud in _list(pulse.get("clouds")) or [pulse.get("cloud")]:
        values = [number(cloud.get(k)) for k in ("x", "y", "rx", "ry", "turn", "heat")] \
            if isinstance(cloud, dict) else [None]
        if None not in values and math.hypot(values[0], values[1]) < 1.5:
            px, py, rx, ry, turn, heat = values
            disc.glow(px, py, min(1.0, max(.08, rx)), min(1.0, max(.08, ry)), turn,
                      min(1.0, max(0.0, heat)))
    for p in everybody:
        if p.get("used") is not False and str(p.get("key")) not in walk:
            _line(disc, p, rows)
    for p in everybody:
        now = _share(rows, 0, p["at"])
        disc.mark(p, *walk.get(str(p.get("key")), (p["x"], p["y"])), now is not None and now > LIMIT)
    m, r = disc.side / 2, 3.4 * SHARP
    disc.draw.ellipse([m - r, m - r, m + r, m + r], fill=CYAN)
    disc.onto(c, x, y)


def _line(disc: _Disc, p: dict, rows: Sequence) -> None:
    """From the box to the device: each value of the last seconds where it has come by now."""
    now, long = _share(rows, 0, p["at"]), math.hypot(p["x"], p["y"])
    if long < .1:
        return
    across, spots = (-p["y"] / long, p["x"] / long), [disc.to(0, 0)]
    for i in range(1, 2 * FLIGHT):
        part = i / (2 * FLIGHT)
        bend = .07 * (_share(rows, i // 2, p["at"]) or 0) * (1 if i % 2 else -1)
        spots.append(disc.to(p["x"] * part + across[0] * bend, p["y"] * part + across[1] * bend))
    loud = now is not None and now > LIMIT
    disc.draw.line([*spots, disc.to(p["x"], p["y"])], width=SHARP + (2 if loud else 0), joint="curve",
                   fill=RING if now is None else mix(CALM, OK, min(1.0, 2.2 * now)) if not loud
                   else mix(OK, INK, .5 * now))


def turning(c: Canvas, x: int, y: int, size: int, quick: dict, view: dict,
            back: Colour = CARD) -> None:
    """While somebody turns round with the box: the mark to follow, what is done of this turn, and
    how strongly the router was heard in each direction."""
    disc = _Disc(size, back)
    angle = min(359.9, max(0.0, number(quick.get("angle"), 0.0)))      # the second turn begins at 360
    second = quick.get("turn") == 2
    m, r = disc.side / 2, disc.r - SHARP
    seen = quick.get("seen") if isinstance(quick.get("seen"), dict) else {}
    router = next((str(p.get("key")) for p in points(view) if p.get("kind") == "router"), "")
    disc.slice(angle, 30, mix(FLOOR, CYAN, .3))
    done = [angle - 90, 270] if second else [-90, angle - 90]
    if done[1] - done[0] > .5:
        disc.draw.arc([m - r, m - r, m + r, m + r], *done, fill=CYAN, width=3 * SHARP)
    curve = [(i, number(v)) for i, v in enumerate(_list(seen.get(router))[:36])]
    for (i, v), (_, w) in zip(curve, curve[1:]):
        if v is not None and w is not None:
            disc.draw.line([_round(disc, 10 * i + 5, .3 + .5 * min(1.0, max(0.0, v))),
                            _round(disc, 10 * i + 15, .3 + .5 * min(1.0, max(0.0, w)))], fill=WARN,
                           width=SHARP + 1)
    disc.draw.polygon([_round(disc, angle, .97), _round(disc, angle - 11, .74),
                       _round(disc, angle + 11, .74)], fill=INK)
    disc.onto(c, x, y)


def _round(disc: _Disc, angle: float, far: float) -> Tuple[float, float]:
    a = math.radians(angle)
    return disc.to(far * math.sin(a), far * math.cos(a))
