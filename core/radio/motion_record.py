# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what it notes on the card, so that a restart loses nothing and somebody can look
back at days (the writer; ``motion_book.py`` has the files)."""
from __future__ import annotations

from typing import Any, Dict, Mapping, Optional, Sequence

from core.radio.parts import Answer


class Records:
    """On the engine's thread. Nothing here raises, and nothing is slow."""

    def __init__(self, box) -> None:
        self.box = box

    def start(self) -> None:
        """The dashboard has started."""

    def begin(self, net: str, wifi: str) -> None:
        """The radar was switched on, or goes on after a restart."""

    def second(self, at: float, state: str, shares: Mapping[str, Optional[float]],
               clouds: Sequence[Mapping[str, float]] = (), speed: Optional[str] = None,
               still: Sequence[str] = ()) -> None:
        """What was shown in this second."""

    def scene(self, points: Sequence[Mapping[str, Any]]) -> None:
        """The devices on the picture as they stand now."""

    def cut(self) -> None:
        """Somebody chose other lines."""

    def end(self, why: str) -> None:
        """"off", "broken" or "stop"."""

    def tick(self, now: float) -> None:
        """Four times a second, also while the radar is off."""

    def clock_moved(self, seconds: float) -> None:
        """The time of day was set."""

    def act(self, verb: str, args: dict, by: str) -> Answer:
        return Answer(False, "There is no such button.")

    def recent(self, net: str, now: float) -> Dict[str, Any]:
        """The last ten minutes and what happened in the last day, {} when nothing is there."""
        return {}

    def view(self, now: float) -> Dict[str, Any]:
        return {"days": 0, "since": None, "bytes": 0, "plan": None, "busy": False, "failed": "",
                "saved": []}


__all__ = ["Records"]
