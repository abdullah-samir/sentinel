# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Reading one sweep of the two nRF24 radios over the 2.4 GHz band (a ``scan_result``).

Each radio says for every channel of 1 MHz in how many of its passes it met energy above about
-64 dBm. That is all: no name, no strength, no kind of sender, and nothing about anything
weaker. A sweep in one of the narrow modes listened to a few channels only, and what was not
listened to is None here, never zero.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from core import esp_link

FIRST, LAST = 2400, 2483                   # MHz: the band that Wi-Fi and Bluetooth share


@dataclass(frozen=True)
class Module:
    """One of the two radios."""
    id: int
    name: str = ""
    ok: bool = True
    shares: Dict[int, float] = None        # MHz -> share of passes with energy, 0..1


@dataclass(frozen=True)
class Sweep:
    passes: int
    mode: str                              # in the board's own words
    covered: Sequence[int]                 # MHz that were listened to
    modules: Tuple[Module, ...]

    @property
    def whole(self) -> bool:
        """Did it cover (nearly) the whole band?"""
        return len(self.covered) >= esp_link.FULL_BAND

    @property
    def working(self) -> Tuple[Module, ...]:
        return tuple(m for m in self.modules if m.ok)

    def share(self, mhz: int) -> Optional[float]:
        """How busy it is there: what the radio that heard more says. None: not listened to."""
        if mhz not in self.covered or not self.working:
            return None
        return max(m.shares.get(mhz, 0.0) for m in self.working)

    def row(self) -> List[Optional[int]]:
        """The band from 2400 to 2483 MHz in per cent, None where nobody listened."""
        shares = (self.share(mhz) for mhz in range(FIRST, LAST + 1))
        return [None if s is None else round(100 * s) for s in shares]

    def mean(self, low: int = FIRST, high: int = LAST) -> Optional[float]:
        """The average share over these MHz, None when none of them was listened to."""
        found = [s for mhz in range(low, high + 1) if (s := self.share(mhz)) is not None]
        return sum(found) / len(found) if found else None

    def apart(self) -> Optional[float]:
        """How differently the two radios hear the same band: the average difference of their
        shares, 0 (alike) to 1. None with only one working radio. They sit beside each other,
        so a large value means that one of them is not to be believed."""
        if len(self.working) != 2 or not self.covered:
            return None
        a, b = (m.shares for m in self.working)
        return sum(abs(a.get(f, 0.0) - b.get(f, 0.0)) for f in self.covered) / len(self.covered)


def read(frame: dict) -> Optional[Sweep]:
    """The sweep in this frame, None when it is none or no radio worked. Whether the radios
    were at rest (else they hear themselves) is known by ``box.board.resting``."""
    if not isinstance(frame, dict) or frame.get("t") not in ("scan_result", "search_result"):
        return None
    occ = esp_link.occupancy([frame])
    if not occ.passes:
        return None
    modules = []
    for m in esp_link.modules_of(frame):
        number = m.get("id")
        if isinstance(number, int) and not isinstance(number, bool):
            hits = esp_link.channel_series({"modules": [m]})
            modules.append(Module(number, str(m.get("name") or "")[:40], m.get("ok") is not False,
                                  {h["mhz"]: min(1.0, h["value"] / occ.passes) for h in hits}))
    if not any(m.ok for m in modules):
        return None
    return Sweep(occ.passes, occ.mode, tuple(occ.covered), tuple(modules))
