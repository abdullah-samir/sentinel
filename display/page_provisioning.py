# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Provisioning: the hotspot the Pi opens by itself when it has no network, so that a
phone can connect it to one. The switch, its true state and its data."""
from __future__ import annotations

from typing import List, Tuple

from display.model import Hotspot
from display.pages import Block, Clock, page
from display.switch_page import SwitchPage, join_block
from display.words import wait


@page
class Provisioning(SwitchPage):
    name, title, order = "provisioning", "Provisioning", 100
    icon = "wifi"
    which = "provisioning"
    off_words = "No setup hotspot"

    def details(self, h: Hotspot) -> List[Tuple[str, str]]:
        return [("Opens if offline", wait(h.grace))]

    def more(self, h: Hotspot, clock: Clock) -> List[Block]:
        last = join_block(h, clock)
        return [last] if last else []
