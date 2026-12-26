# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Live: how busy the Pi is and what its sensor board says of itself, as graphs that move while
one looks at them."""
from __future__ import annotations

from typing import List, Optional

from display import graphs
from display import widgets as w
from display.gfx import Canvas
from display.model import SPANS, Model
from display.pages import Block, Clock, Page, page


@page
class LivePage(Page):
    name, title, order = "live", "Live", 55
    icon = "graph"
    source = "live"

    def heading(self, c: Canvas, m: Model, clock: Clock, place: Optional[tuple]) -> None:
        w.title_bar(c, f"{self.title}: {SPANS[1]}", place=place)

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        return [graphs.card(m, kind) for kind in graphs.shown(m.live)]
