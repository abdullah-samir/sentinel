# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Jamming alarm on the panel: does something disturb the Wi-Fi here, and what can one do now?
First the answer in words, then *Look now*, then what to do. The figures behind it are one OK
further, in :class:`Numbers`, because a word such as "little" says more at arm's length.

Whether something is wrong is decided in the engine (core/radio/part_jam.py). Its view has the
sentences ready-made, and the few that never change come from core/radio/jam_words.py: so the
panel, the dashboard and the report cannot say different things. This file only draws.
"""
from __future__ import annotations

from typing import List, Tuple

from core.radio import jam_words
from display import parts
from display import widgets as w
from display.gfx import CYAN, DIM, INK, WARN, Canvas, wrap
from display.model import Model
from display.pages import Block, Clock, Look
from display.pi_sheets import card
from display.radio_parts import RadioPart, RadioSheet, colour, radio_part
from display.report_sheets import below

NEWS_S = 2.0                                # the longest until the engine shows what was asked
HEAD_LINES, WHY_LINES = 4, 7                # of the first card; the rest ends in "…"
ROOM = w.INNER - 15                         # beside the sign of the first card


@radio_part
class JamPanel(RadioPart):
    key, title, short, icon, order = "jam", "Jamming alarm", "Jamming", "broadcast", 80

    def __init__(self) -> None:
        self._until = 0.0                   # see _looking()

    def blocks(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        signs, out, busy = _signs(v), [head(v)], self._looking(v, m, clock)
        if v.get("can_look") and not m.readonly:
            out.append(looking() if busy else
                       parts.row("look", "Look now", icon="eye", ok="look", on_ok=self._look))
        if v.get("looked") and not busy:
            out.append(parts.text("looked", str(v["looked"])))
        if v.get("todo"):
            out.append(below("todo", "What to do",
                             parts.text("todo", " ".join(map(str, v["todo"][:2])))))
        if signs:
            out += [parts.pairs("signs", [_word(s) for s in signs]),
                    parts.row("numbers", "The numbers", icon="list",
                              on_ok=lambda app: app.open(RadioSheet(Numbers())))]
        if v.get("not_measured"):
            out.append(card("not measured", "Not measured", str(v["not_measured"])))
        if v.get("last_alarm"):
            out.append(card("last", "Last alarm", str(v["last_alarm"]["text"])))
        far = v.get("far") or {}
        if far:
            out += _far(far)
        if signs and v.get("state") in ("ok", "learning"):
            out.append(parts.text("limits", jam_words.LIMITS_BOTH if far else jam_words.LIMITS))
        return out

    def moving(self, v: dict, m: Model) -> float:
        return 4.0 if v.get("checking") or self._until or _asking(m) else 0.0

    def _look(self, app) -> None:
        def answered(_app, answer) -> None:
            if answer.ok:
                self._until = app.clock() + NEWS_S
        self.ask(app, "check", answered)

    def _looking(self, v: dict, m: Model, clock: Clock) -> bool:
        """Is a look at the band going on? The engine shows it up to a second after it has
        said yes. Until then the panel goes by the press, or the row would jump back."""
        if v.get("checking") or clock.t >= self._until:
            self._until = 0.0
        return bool(v.get("checking") or self._until or _asking(m))


class Numbers(RadioPart):
    """What was measured, what is usual here, and what that is. No row leads to it on the page
    "Radio": it is a second sheet of the same feature."""
    key, title = "jam", "The numbers"

    def blocks(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        signs = _signs(v)
        if not signs:                       # a scan has begun, for example
            return [head(v)]
        return [*(_number(f"number {i}", s) for i, s in enumerate(signs)),
                parts.text("usual", jam_words.USUAL_IS)]


def _far(far: dict) -> List[Block]:
    """What the stick for 5 GHz has noticed: a card, and one with what was measured."""
    out = [card("far", f"On 5 GHz: {far.get('headline')}", str(far.get("why") or ""),
                title_colour=WARN if far.get("level") in ("warn", "bad") else INK)]
    if far.get("headed"):
        out = []                                      # the first card of the sheet says it
    if far.get("todo"):
        out.append(parts.text("far todo", str(far["todo"][0])))
    elif _signs(far):
        out.append(parts.pairs("far signs", [_word(s) for s in _signs(far)]))
    if far.get("last"):
        out.append(card("far last", "Last on 5 GHz", str(far["last"])))
    return out


def _asking(m: Model) -> bool:
    """The panel has asked, and the engine has not answered yet."""
    return m.job is not None and m.job.what == "radio check"


def _signs(v: dict) -> List[dict]:
    return [s for s in v.get("signs") or () if s.get("name") and s.get("value")]


def _word(sign: dict) -> tuple:
    """Its name and one word; the value while there is nothing yet to compare it with."""
    if not sign.get("word"):
        return str(sign["name"]), str(sign["value"]), INK
    return str(sign["name"]), str(sign["word"]), WARN if sign.get("bad") else DIM


def _number(name: str, sign: dict) -> Block:
    """Name and figure on one line as in the card of words, and below it what they mean."""
    lines = wrap(f"{sign.get('usual') or ''} {sign.get('about') or ''}", w.INNER, "text", 10)

    def paint(c: Canvas, box, look: Look) -> None:
        w.card(c, box)
        x = box[0] + w.PAD
        base = w.pair(c, x, box[1] + 13, str(sign["name"]), str(sign["value"]),
                      colour=WARN if sign.get("bad") else INK)
        c.lines(x, base + 1, lines, width=w.INNER, step=12, size=10, colour=DIM)
    first = 14 + 12 * w.pair_lines(str(sign["name"]), str(sign["value"]))
    return Block(name, first - 6 + 12 * len(lines), paint,
                 rows=[first + 3 + 12 * i for i in range(len(lines) - 1)])


def _icon(state: object, level: object) -> str:
    return {"good": "check", "warn": "warning", "bad": "warning"}.get(str(level)) or {
        "learning": "clock", "waiting": "clock", "off": "stop", "unavailable": "stop"}.get(
            str(state), "eye")


def _lines(words: object, face: str, size: int, most: int) -> Tuple[str, ...]:
    lines = wrap(str(words or ""), ROOM, face, size)
    return lines if len(lines) <= most else (*lines[:most - 1], f"{lines[most - 1]}…")


def head(v: dict) -> Block:
    """The first card: a sign, the headline, how far the learning is, and one sentence."""
    level, tint = str(v.get("level")), colour(v.get("level"))
    title = _lines(v.get("headline"), "strong", 12, HEAD_LINES)
    why = _lines(v.get("why"), "text", 10, WHY_LINES)
    learned = v["learned_h"] / v["need_h"] if (         # not yet there when the sheet opens
        v.get("state") == "learning" and v.get("need_h")) else None
    bar = 14 * len(title) + 7               # where the bar is, if there is one ...
    first = bar + (7 if learned is None else 14)            # ... and the first line of ``why``

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, _ = box
        back = w.card(c, box, colour=tint if level in ("warn", "bad") else None)
        w.icon(c, _icon(v.get("state"), level), x0 + 5, y0 + 5, tint, back, size=12)
        c.lines(x0 + 21, y0 + 15, title, width=ROOM, step=14, face="strong", size=12,
                colour=tint if level in ("good", "warn", "bad") else INK)
        if learned is not None:
            w.bar(c, (x0 + 21, y0 + bar, x1 - w.PAD, y0 + bar + 3), learned, CYAN)
        c.lines(x0 + 21, y0 + first, why, width=ROOM, step=12, size=10, colour=DIM)
    return Block("head", first - 4 + 12 * len(why), paint,
                 rows=[first + 3 + 12 * i for i in range(len(why) - 1)])


def looking() -> Block:
    """In the place of *Look now* while it looks. It keeps the highlight, so that nothing
    jumps; OK does nothing meanwhile, and the line at the bottom does not offer it."""
    def paint(c: Canvas, box, look: Look) -> None:
        back = w.card(c, box, focused=look.focused)
        w.icon(c, "eye", box[0] + 5, box[1] + 4, CYAN, back, size=parts.ICON)
        used = c.text(box[0] + 21, box[1] + 13, "Looking", width=60, face="strong", colour=CYAN)
        w.dots(c, box[0] + 21 + used + 5, box[1] + 7, look.t, back)
    return Block("look", 19, paint, on_ok=lambda app: None)
