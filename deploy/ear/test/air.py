# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The invented air around an ear, and what the ear must say about it.

The frames are those of the box's own board (``deploy/esp-guard/test/emulator/tape.py``). Each
invented wave carries the number of its frame (``wave.h``), so every single wave that comes out of
the ear is compared with the truth: whose it is, how that was found out, all its numbers, all its
carriers, and when it was, on the one clock that all ears hear.
"""
from __future__ import annotations

import sys
from collections import Counter
from itertools import accumulate
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from core.radio import outpost

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "esp-guard/test/emulator"))
import tape  # noqa: E402

# Whom the box wants to hear of, by the numbers of the invented list. The neighbour and the stranger
# are in the same air, and not one wave of them may ever leave the ear.
NUMBERS: Dict[str, int] = {tape.ROUTER: 1, tape.UPSTAIRS: 2, tape.LAMP: 10, tape.CAMERA: 11,
                           tape.LAPTOP: 12, tape.PHONE: 13}
LIST: List[Tuple[int, int, bytes]] = [
    (n, outpost.POINT if n < 10 else outpost.DEVICE, tape.raw(mac)) for mac, n in NUMBERS.items()]
HOME = {d.mac: d.ap for d in tape.DEVICES}


class Air:
    def __init__(self, frames: Sequence[tape.Frame]) -> None:
        self.frames = list(frames)
        self.at = list(accumulate(f.gap_us for f in self.frames))
        self.base: Optional[int] = None        # the access point's clock when the recording began

    def when(self, number: int) -> int:
        """Microseconds after the beginning; the recording is played over and over."""
        rounds, k = divmod(number, len(self.frames))
        return rounds * self.at[-1] + self.at[k]

    def wrong(self, said: outpost.Waves, late: int = 0) -> List[str]:
        """What is not true in a packet of waves. ``late``: so many microseconds of the clock are
        forgiven (the emulated board has two crystals, a real one has one)."""
        bad: List[str] = []
        for w in said.waves:
            number = int.from_bytes(w.iq[:4], "little")
            f = self.frames[number % len(self.frames)]
            name = f"frame {number} of {f.by}"
            if f.shape is None:
                bad.append(f"{name} has no wave")
                continue
            if tape.wave_told(f.shape, 0)[4:] != w.iq[4:]:
                bad.append(f"{name}: other carriers")
            if (w.agc, w.fft, w.rssi, w.rate) != (*tape.gains(f.shape), f.rssi, f.speed):
                bad.append(f"{name}: {w.agc, w.fft, w.rssi, w.rate}")
            how = outpost.HOWS[w.how]
            if how == "n":
                right = NUMBERS.get(HOME.get(f.by, "")) == w.number and f.kind == tape.CTRL
            else:
                right = NUMBERS.get(f.by) == w.number and how in (
                    "t" if f.kind != tape.CTRL else "r" if w.number < 10 else "d")
            if not right:
                bad.append(f"{name} stands as {how} of number {w.number}")
            if not said.router_at:
                bad.append(f"{name}: no clock of the access point")
                continue
            clock = outpost.by_router(said, w) - (tape.raw(tape.ROUTER)[5] << 40)
            if self.base is None:
                self.base = clock - self.when(number)
            if abs(clock - self.when(number) - self.base) > late:
                bad.append(f"{name}: {clock - self.when(number) - self.base} us off")
        return bad

    def has(self, by: Iterable[str]) -> Counter:
        """Frames with waves of each of these, in one round."""
        names = set(by)
        return Counter(f.by for f in self.frames if f.shape is not None and f.by in names)
