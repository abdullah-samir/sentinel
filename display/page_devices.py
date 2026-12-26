# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Devices: what the last scan of a network has found on it, those with problems first. OK
opens a device; the first row chooses which ones are shown."""
from __future__ import annotations

from typing import Dict, List, Sequence, Tuple

from display import parts, radio_parts
from display.gfx import INK
from display.model import Device, Model
from display.page_results import NO_SCAN, reading
from display.pages import Block, Clock, Page, page
from display.report_sheets import device_rows, origin
from display.sheets import Choice
from display.words import few

# value: (name of the row, name in the list, what it means, what is said when there is none)
SHOWN: Dict[str, Tuple[str, str, str, str]] = {
    "all": ("All devices", "All", "that answered", "No device answered."),
    "attention": ("Need attention", "Need attention", "with medium, high or critical problems",
                  "No device needs attention."),
    "new": ("New devices", "New", "that the scan before did not have", "No device is new."),
}
ATTENTION = ("critical", "high", "medium")


def chosen(devices: Sequence[Device], which: str) -> List[Device]:
    return [d for d in devices if which == "all" or
            (d.worst in ATTENTION if which == "attention" else d.new)]


@page
class DevicesPage(Page):
    name, title, order, source = "devices", "Devices", 80, "report"
    icon = "device"
    which = "all"

    def moving(self, m: Model) -> float:
        return 4.0 if reading(m) else 0.0

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        r = m.hosts
        if r is None:
            return [parts.waiting() if reading(m) else parts.text(
                "none", "No scan has found a device yet." if m.report else NO_SCAN, sign="radar")]
        shown = chosen(r.devices, self.which)
        name, _, _, none = SHOWN[self.which]
        return [parts.row("which", name, icon="list", value=few(len(shown)), value_colour=INK,
                          ok="choose", on_ok=lambda app: self._choose(app, r.devices)),
                origin("origin", r.scan, clock), *_beside(m),
                *(device_rows(shown, r) or [parts.text("nothing", none)])]

    def _choose(self, app, devices: Sequence[Device]) -> None:
        def pick(app, value: str) -> None:
            self.which = value
            app.view().offset = 0
        app.open(Choice("Show", [
            (value, name, f"{few(len(chosen(devices, value)))} {about}")
            for value, (_, name, about, _) in SHOWN.items()], self.which, pick))


def _beside(m: Model) -> List[Block]:
    """Who is missing from the list: heard on the Wi-Fi by the radio features, but unknown, or
    known and without an answer to the scan."""
    return [parts.row(name, title, icon=icon, value=few(n), value_colour=INK, sub=sub,
                      on_ok=lambda app, key=key: radio_parts.open_part(app, key))
            for name, title, icon, n, sub, key in (
                ("unknown", "New on Wi-Fi", "change", m.radio.brief.get("new"), "Is this yours?",
                 "guard"),
                ("silent", "No answer", "list", m.radio.brief.get("silent"), "heard on Wi-Fi",
                 "rollcall")) if n]
