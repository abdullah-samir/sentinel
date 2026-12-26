# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How warm the chip of the sensor board is, and what that means: one rule for the panel, the
dashboard and the engine.

The number is the temperature inside the chip, as the radio addition reports it. It is always
higher than that of the air around the board. By its maker the module may stand in air of 65 to
85 °C, depending on its memory, and the chip itself must stay below 125 °C. In a closed case the
board has no fan, so a person should hear of it long before that.
"""
from __future__ import annotations

from typing import Any

WARM, HOT = 75, 90                         # degrees C inside the chip
COOLED = 87                                # below this a hot board is no longer hot: an alarm must
#                                            not come and go with every degree


def level(celsius: Any) -> str:
    """"ok", "warm" or "hot"; "" when it is not known."""
    if isinstance(celsius, bool) or not isinstance(celsius, (int, float)):
        return ""
    return "hot" if celsius >= HOT else "warm" if celsius >= WARM else "ok"
