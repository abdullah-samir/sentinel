# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The power supply: its row on System, the sheet behind it, and the words that the idle screen
uses as well. The firmware tells of four things that they happen, or have happened since the
start. It does not tell why, and nobody here guesses."""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Dict, List, Tuple

from display import parts
from display import widgets as w
from display.gfx import CYAN, DANGER, DIM, INK, MUTED, OK, WARN, Canvas, Colour, wrap
from display.model import SIGNS, Model, Seen, System
from display.pages import Block, Clock, Look
from display.sheets import Sheet
from display.words import few, moment

# sign: (its name, what it means)
WORDS = {
    "voltage": ("Low voltage", "The supply fell below about 4.6 volts. The Pi can crash then, and "
                "files can be damaged."),
    "throttled": ("Throttled", "The processor was made slower, as the firmware does when the "
                  "voltage is low or the heat is high."),
    "capped": ("Speed limit", "The processor was not allowed to reach its full speed."),
    "heat": ("Heat limit", "The processor was so warm that the firmware began to hold it back."),
}
CHARGE = "Charge the battery, or try a stronger supply and a short, thick cable."
COOL = "If the case is hot, give it more air."
DAY = timedelta(days=1)                     # so long it is news, also after a start of the Pi


def verdict(s: System) -> Tuple[str, Colour]:
    """Everything in one word: "fine", "now", "earlier" or "unknown"."""
    if s.throttled is None:
        return "unknown", MUTED
    said = s.signs.values()
    return ("now", DANGER) if "now" in said else ("earlier", WARN) if said else ("fine", OK)


def before(m: Model, now: datetime) -> Dict[str, datetime]:
    """What happened during the last day, but before the last start of the Pi, and when. The
    firmware has forgotten it by then: for it, all is fine."""
    seen = m.supply.seen if verdict(m.system)[0] == "fine" else {}
    return {sign: seen[sign].last for sign in SIGNS if sign in seen and seen[sign].last
            and timedelta(0) <= now - seen[sign].last < DAY}


def row(m: Model, now: datetime) -> Block:
    """On System: a line for each sign that there was since the start or shortly before it, or
    that all is fine."""
    word, colour = verdict(m.system)
    lines = [(WORDS[sign][0], when, DANGER if when == "now" else WARN)
             for sign, when in m.system.signs.items()] or \
        [(WORDS[sign][0], f"{at.astimezone(now.tzinfo):%H:%M}", WARN)
         for sign, at in before(m, now).items()] or \
        [("" if word == "unknown" else "Voltage, speed", word, colour)]
    trouble = bool(m.system.signs)

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box, focused=look.focused, colour=colour if trouble and not look.focused
                      else None)
        w.icon(c, "bolt", x0 + 5, y0 + 4, colour if trouble else CYAN, back, size=11)
        c.text(x0 + 21, y0 + 13, "Power supply", width=x1 - x0 - 36, face="strong")
        x, room = x0 + w.PAD, x1 - x0 - w.PAD - 15
        for i, (name, when, tint) in enumerate(lines):
            base = y0 + 26 + 12 * i
            used = c.text(x, base, name, width=room, size=10, colour=INK if trouble else DIM)
            c.text(x + used + 3, base, when, width=room - used - 3, face="strong", size=10,
                   align="right", colour=tint)
        w.arrow(c, x1 - 10, (y0 + y1) // 2 - 4, "right", CYAN if look.focused else MUTED, size=7)
    return Block("supply", 19 + 12 * len(lines), paint, ok="open",
                 on_ok=lambda app: app.open(SupplySheet()))


def _times(n: int) -> str:
    return "once" if n == 1 else f"{few(n)} times"


def sign_card(sign: str, m: Model, now: datetime) -> Block:
    """One sign: how it is now, how often and when it was noticed, and what it means."""
    name, means = WORDS[sign]
    when, seen = m.system.signs.get(sign, ""), m.supply.seen.get(sign, Seen())
    value, colour = (when, DANGER if when == "now" else WARN) if when else \
        ("" if m.system.throttled is None else "no", DIM)
    rows: List[Tuple[str, str]] = []
    if seen.times:
        rows = [("Since start", _times(seen.here) if seen.here else "not once")]
        if m.supply.since and seen.times > seen.here:
            began = m.supply.since.astimezone(now.tzinfo)
            rows.append((f"Since {began:%-d %b}", _times(seen.times)))
        if seen.last:
            rows.append(("Last", moment(seen.last, now)))
    lines = wrap(means, w.INNER, "text", 10)
    first = 27 + 12 * sum(w.pair_lines(*row) for row in rows)      # the baseline of the text

    def paint(c: Canvas, box, look: Look) -> None:
        w.card(c, box)
        x, base = box[0] + w.PAD, box[1] + 14
        used = c.text(x, base, name, width=w.INNER, face="strong")
        c.text(x + used + 4, base, value, width=w.INNER - used - 4, face="strong", colour=colour,
               align="right")
        base += 13
        for label, said in rows:
            base = w.pair(c, x, base, label, said)
        c.lines(x, box[1] + first, lines, width=w.INNER, step=12, size=10, colour=DIM)
    return Block(f"sign {sign}", first - 7 + 12 * len(lines), paint, rows=[
        17, *range(30, first - 6 + 12 * len(lines) - 8, 12)])


class SupplySheet(Sheet):
    title, shows = "Power supply", "supply"

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        s, signs = m.system, m.system.signs
        word, colour = verdict(s)
        now = ", ".join(WORDS[sign][0].lower() for sign, when in signs.items() if when == "now")
        out = [parts.text("verdict", {
            "unknown": "The firmware cannot be asked, so nobody knows.",
            "fine": "Nothing has happened since the Pi has started.",
            "earlier": "Not now, but it has happened since the Pi has started.",
            "now": f"Now: {now}."}[word],
            sign={"fine": "check", "unknown": "warning"}.get(word, "bolt"), colour=colour,
            edge=bool(signs))]
        if signs:
            advice = [CHARGE] if "voltage" in signs else []
            advice += [COOL] if "heat" in signs or not advice else []
            out += [parts.heading("do", "What to do"), parts.text("advice", " ".join(advice))]
        order: Dict[str, int] = {"now": 0, "earlier": 1}
        out.append(parts.heading("signs", "What the firmware tells"))
        out += [sign_card(sign, m, clock.now) for sign in sorted(
            SIGNS, key=lambda sign: order.get(signs.get(sign, ""), 2))]
        return out + [parts.text(
            "counted", "The firmware tells that it happens, but not why. It is counted while this "
            "panel runs. Short moments can be missed.")]
