# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The receipt of a scan on the panel: a line that counts along while the scan runs, and with its
results a row that opens the rest."""
from __future__ import annotations

from typing import List, Sequence, Tuple

from display import parts
from display import widgets as w
from display.gfx import CYAN, DIM, INK, WARN, Canvas, Colour, choose
from display.model import Model, Report
from display.pages import Block, Clock, Look
from display.sheets import Text
from display.words import few

ROOM = w.INNER - 24                             # below the title of a row with an icon


def sending(m: Model) -> Tuple[List[Block], List[Block]]:
    """What stands above the row that stops the scan, and what below it. Above there is room for
    one line, or that row would leave the screen: "83,412 sent, 212/s", but once something has gone
    where the scan was not allowed to send, how much that is."""
    s = m.sending
    if s is None or not m.running:
        return [], []
    sent = _line("sending", (
        f"{s.packets:,} sent, {s.now:,} a second", f"{s.packets:,} sent, {s.now:,}/s",
        f"{s.packets:,} sent, {_short(s.now)}/s", f"{_short(s.packets)} sent, {_short(s.now)}/s"))
    if not s.outside:
        return [sent], []
    return [_line("sending-out", (f"{s.outside:,} went elsewhere",
                                  f"{_short(s.outside)} went elsewhere"), WARN)], [sent]


def _line(name: str, says: Sequence[str], colour: Colour = DIM) -> Block:
    def paint(c: Canvas, box, look: Look) -> None:
        room = box[2] - box[0] - 6
        c.text(box[0] + 3, box[1] + 10, choose(says, room, "text", 10), width=room, size=10,
               colour=colour, align="center")
    return Block(name, 13, paint)


def _short(n: int) -> str:
    """As ``few``, but a scan can send millions."""
    return few(n) if n < 10 ** 6 else f"{n // 10 ** 5 / 10:.1f}M"


def row(r: Report) -> List[Block]:
    """The verdict in one line."""
    if r.receipt is None:
        return []
    return [parts.row("receipt", "Scan receipt", icon="list", sub=choose(
        r.receipt.line, ROOM, "text", 10), sub_colour=WARN if r.receipt.look else DIM,
        colour=WARN if r.receipt.look else CYAN,
        on_ok=lambda app: app.open(Text("Scan receipt", lambda m, clock: _all(r, m, clock))))]


def _all(r: Report, m: Model, clock: Clock) -> List[Block]:
    from display.report_sheets import origin        # here: that module needs this one
    sent = r.receipt
    out = [parts.text("lead", sent.lead, colour=WARN if sent.look else INK, edge=sent.look)]
    out += [parts.text(f"note{i}", said, sign="warning", colour=WARN)
            for i, said in enumerate(sent.notes)]
    if sent.numbers:
        out.append(parts.pairs("numbers", sent.numbers))
    if sent.places:
        out += [parts.heading("places-title", "Where they went"),
                *(parts.text(f"place{i}", said) for i, said in enumerate(sent.places))]
    if sent.silent:
        out += [parts.heading("silent-title", "Fell silent while asked"),
                *(parts.text(f"silent{i}", said) for i, said in enumerate(sent.silent)),
                parts.text("silent-why", "This does not show why. Perhaps it went to sleep, or it "
                                         "protects itself.")]
    return out + [origin("origin", r.scan, clock)]
