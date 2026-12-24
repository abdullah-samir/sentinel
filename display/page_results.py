# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Results: what the last scan has found, the worst first. OK opens a problem or the devices."""
from __future__ import annotations

from typing import List

from display import parts
from display.model import Model
from display.pages import Block, Clock, Page, page
from display.report_sheets import results

NO_SCAN = "No scan has ended yet. Start one on the page Scan."


def reading(m: Model) -> bool:
    """The first reading of all results takes a moment; the pages show dots meanwhile."""
    return "report" in m.late


@page
class ResultsPage(Page):
    name, title, order, source = "results", "Results", 30, "report"
    icon = "warning"

    def moving(self, m: Model) -> float:
        return 4.0 if reading(m) else 0.0

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        if m.report is None:
            return [parts.waiting() if reading(m) else parts.text("none", NO_SCAN, sign="radar")]
        said = [parts.text("running", "A scan is running. This is the one before it.",
                           sign="radar")] if m.running else []
        return said + results(m.report, clock)
