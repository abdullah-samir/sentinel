# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Ten single sweeps of the two nRF24 radios, added up to one of ten passes.

The live picture asks for one pass after the other, three to nine a second. Everybody else counts
on sweeps of ten passes about once a second, and gets them from here: the hits of the same
radio on the same channel added up, in the shape of the board's own answer, with the mark
``"merged": 10``. The ten passes lie further apart than in one sweep, at times that nobody
planned: the beat of a microwave oven does not show in them.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from core import esp_link

MANY = 10
WITHIN = 5.0                               # seconds; what is further apart is not one look. Ten take
#                                            1.4 s in the air of an evening, 3.5 s when much is on


class Singles:
    def __init__(self) -> None:
        self._first: Optional[dict] = None     # the oldest of those that are kept ...
        self._since = 0.0                      # ... when it came
        self._setting: Tuple[Any, ...] = ()
        self._hits: List[Dict[int, dict]] = []     # for each radio: channel -> its record
        self._count = 0

    def add(self, frame: dict, mono: float) -> Optional[dict]:
        """One more. The sum when it was the tenth of those that belong together."""
        setting = _setting(frame)
        if setting is None:                    # damaged: the board has not listened
            return None
        if self._first is None or setting != self._setting or mono - self._since > WITHIN:
            self._first, self._since, self._setting = frame, mono, setting
            self._hits, self._count = [{} for _ in esp_link.modules_of(frame)], 0
        for found, module in zip(self._hits, esp_link.modules_of(frame)):
            for h in module["hits"]:
                old = found.get(h["ch"])
                found[h["ch"]] = {**h, "hits": h["hits"] + (old["hits"] if old else 0)}
        self._count += 1
        if self._count < MANY:
            return None
        total, self._first = self._first, None
        modules = [{**m, "active_count": len(found), "hits": [found[c] for c in sorted(found)]}
                   for m, found in zip(esp_link.modules_of(total), self._hits)]
        return {**total, "passes": MANY, "merged": MANY, "modules": modules}


def _setting(frame: dict) -> Optional[Tuple[Any, ...]]:
    """What must be alike in all ten; None for an answer that is not one sound pass."""
    modules = esp_link.modules_of(frame)
    if frame.get("passes") != 1 or not modules:
        return None
    for m in modules:
        hits = m.get("hits")
        if not isinstance(hits, list) or not all(
                isinstance(h, dict) and type(h.get("ch")) is int and h.get("hits") in (0, 1)
                for h in hits):
            return None
    return (frame.get("mode"), frame.get("channels_total"), frame.get("dwell_us"),
            *((m.get("id"), m.get("ok")) for m in modules))
