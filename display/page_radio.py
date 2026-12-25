# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Radio: what the box hears around it. A row for each radio feature; OK opens it."""
from __future__ import annotations

from typing import List

from display import parts, radio_parts
from display.gfx import OK, WARN
from display.model import Model
from display.pages import Block, Clock, Page, page


@page
class RadioPage(Page):
    name, title, order = "radio", "Radio", 57
    icon = "broadcast"

    def __init__(self) -> None:
        self.features = radio_parts.discover()

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        r = m.radio
        if not r.fresh:
            return [parts.warning("off", r.why)] if r.why else [parts.waiting()]
        return [_board(r.board), *(f.row(r.part(f.key), m) for f in self.features)]


def _board(b: dict) -> Block:
    if not b.get("talking"):
        return parts.text("board", str(b.get("why") or "The sensor board says nothing."),
                          sign="warning", colour=WARN, edge=True)
    where = f"Listening on channel {b['channel']}." if b.get("channel") else "Listening."
    return parts.text("board", where if b.get("addition") else
                      f"{where} The radio addition is not installed.", sign="check", colour=OK)
