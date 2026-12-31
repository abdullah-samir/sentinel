# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Radio: what the box hears around it. A row for each radio feature, always in the same order;
OK opens it. What needs a look is named at the top."""
from __future__ import annotations

from typing import List

from core.radio.words import needs_look
from display import parts, radio_parts, scan_setup
from display.gfx import OK, WARN
from display.model import Model, RadioNow
from display.pages import Block, Clock, Page, page

MOST = 3                                    # features that are named at the top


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
        far, said = r.far.get("on"), str(r.far.get("said") or "")
        ear = [parts.text("far", said, **({"sign": "check", "colour": OK} if far else {}))]
        out = [_board(r.board), *(ear if far else []), *self._look(r),
               *(f.row(r.part(f.key), m) for f in self.features),
               *(ear if said and not far else [])]
        if scan_setup.preset_for(m, "radio_check") is None:
            return out
        if not m.readonly:
            out.append(parts.row("check", "Radio check", icon="radar", sub="about a minute",
                                 on_ok=lambda app: scan_setup.open_setup(app, "radio_check")))
        return [*out, parts.text("more", "More switches: dashboard, Settings, Radio.")]

    def _look(self, r: RadioNow) -> List[Block]:
        """The guard is left out while the board is silent: the line above says that already."""
        names = [f.short or f.title for f in self.features if needs_look(f.key, r.part(f.key))
                 and (f.key != "guard" or r.board.get("talking"))]
        if not names:
            return []
        more = f" and {len(names) - MOST} more" if len(names) > MOST else ""
        return [parts.text("look", f"Look at: {', '.join(names[:MOST])}{more}.", sign="warning",
                           colour=WARN)]


def _board(b: dict) -> Block:
    if not b.get("talking"):
        return parts.text("board", str(b.get("why") or "The sensor board says nothing."),
                          sign="warning", colour=WARN, edge=True)
    where = f"Listening on channel {b['channel']}." if b.get("channel") else "Listening."
    return parts.text("board", where if b.get("addition") else
                      f"{where} The radio addition is not installed.", sign="check", colour=OK)
