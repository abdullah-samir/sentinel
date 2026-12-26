# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The looks of a recording as numbers that can be added up: how many hits and looks each place
(2400 + n MHz) had in each second.

Ten minutes have 9,000 rows with two radios and 80 places each. Without numpy that goes quickly
when Python counts letters in strings instead of adding numbers.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from core.radio.air_range import PLACES, wifi_spots

WHOLE = 10                                 # passes of a whole sweep


@dataclass
class Second:
    """All looks of one second. Every place was looked at equally often."""
    hits: List[int] = field(default_factory=lambda: [0] * PLACES)
    looks: int = 0                         # for each place

    def share(self, places: Sequence[int]) -> Optional[float]:
        if not self.looks or not places:
            return None
        return sum(self.hits[n] for n in places) / (self.looks * len(places))


class Looks:
    """``heard``: the places that were listened to at all. ``seconds``: number -> its looks; a
    second in which nobody listened is not in it."""

    def __init__(self, contents: Dict[str, Any]) -> None:
        first, total = contents["first"], contents["channels"]
        self.first, self.total = first, total
        self.length = contents["seconds"]
        self.heard = tuple(range(first, min(PLACES, first + total)))
        self.single: List[Tuple[int, str, Optional[str]]] = []     # (ms, bits, bits), 1 pass
        self.whole: List[Tuple[int, str, Optional[str]]] = []      # ... counts of ten passes
        for ms, a, b in contents["rows"]:
            if len(a) == total:
                self.whole.append((ms, a, b))
            else:
                self.single.append((ms, self._bits(a), None if b is None else self._bits(b)))
        self.seconds = self._add_up()

    def _bits(self, text: str) -> str:
        size = 4 * len(text)
        return f"{int(text, 16):0{size}b}"[:self.total]

    def _add_up(self) -> Dict[int, Second]:
        joined: Dict[int, List[str]] = {}
        for ms, *sides in self.single:
            joined.setdefault(ms // 1000, []).extend(filter(None, sides))
        out: Dict[int, Second] = {}
        for number, parts in joined.items():
            text, second = "".join(parts), out.setdefault(number, Second())
            second.looks = len(parts)
            for n in self.heard:
                second.hits[n] = text[n - self.first::self.total].count("1")
        for ms, *sides in self.whole:
            second = out.setdefault(ms // 1000, Second())
            for side in filter(None, sides):
                second.looks += WHOLE
                for n in self.heard:
                    second.hits[n] += int(side[n - self.first], 16)
        return dict(sorted(out.items()))

    def wifi(self, channel: int) -> Tuple[int, ...]:
        """The places of a Wi-Fi channel that were listened to."""
        return tuple(n for n in wifi_spots(channel) if n in self.heard)

    def parts(self, places: Sequence[int], seconds: int) -> List[Optional[float]]:
        """How busy these places were in parts of so many seconds; None where nobody listened."""
        out: List[Optional[float]] = []
        for start in range(0, max(1, round(self.length)), seconds):
            there = [self.seconds[s] for s in range(start, start + seconds) if s in self.seconds]
            looks = sum(x.looks for x in there) * len(places)
            hits = sum(x.hits[n] for x in there for n in places)
            out.append(hits / looks if looks else None)
        return out

    def total_share(self, n: int) -> float:
        looks = sum(x.looks for x in self.seconds.values())
        return sum(x.hits[n] for x in self.seconds.values()) / looks if looks else 0.0
