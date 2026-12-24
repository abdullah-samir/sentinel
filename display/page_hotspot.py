# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Hotspot: the management Wi-Fi network that brings a phone to the dashboard at any
time. The switch, its true state and its data."""
from __future__ import annotations

from typing import List, Optional, Tuple

from display.model import Hotspot
from display.pages import page
from display.switch_page import SwitchPage


@page
class ManagementHotspot(SwitchPage):
    name, title, order = "hotspot", "Hotspot", 110
    icon = "broadcast"
    which = "mgmt"
    off_words = "Not on the air"

    def details(self, h: Hotspot) -> List[Tuple[str, str]]:
        return [("Internet", "shared" if h.share else "not shared")]

    def joined(self, h: Hotspot) -> Optional[int]:
        return h.clients if h.up else None
