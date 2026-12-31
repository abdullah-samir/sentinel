# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the radio guard keeps through a power cut: ``data/state/radio/guard.json``.

The part writes it, a scan reads it when no dashboard runs. For a device there is the day on
which it was met first and never when it was heard last: from this file nobody can read who
came home when. Whatever is in the file is checked, and what cannot be read is left out: at
worst the guard learns again.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from core.radio import files, protocol
from core.radio.guard_rules import GAPS_MAX, join, times, young_ones

NAME = "guard"
VERSION = 1
NEW_MAX = 64
BY = ("panel", "dashboard")


@dataclass
class Kept:
    begun: Optional[float] = None          # when it listened for the first time ever
    boot: str = ""                         # the start of the machine in which this was written
    alive: Optional[float] = None          # when it was ended properly, None: it runs, or the
    #                                        power went away
    learned: Dict[str, float] = field(default_factory=dict)      # access point -> seconds
    met: Dict[str, float] = field(default_factory=dict)          # address -> first met
    # The new devices that nobody has answered: address -> {"first", "joined", "ssid"}
    new: Dict[str, dict] = field(default_factory=dict)
    gaps: List[dict] = field(default_factory=list)               # the oldest first
    off: Optional[dict] = None             # {"at", "by"}: who switched the guard off, and when
    young: Dict[str, str] = field(default_factory=dict)          # guard_rules.Newcomers

    def dump(self) -> dict:
        return {"v": VERSION, **asdict(self)}


def parse(data: Any) -> Kept:
    """What the file said. Damaged, or of another version: nothing."""
    if not isinstance(data, dict) or data.get("v") != VERSION:
        return Kept()
    gaps, off = data.get("gaps"), data.get("off")
    return Kept(files.number(data.get("begun")), str(data.get("boot") or ""),
                files.number(data.get("alive")), times(data.get("learned"), 64),
                times(data.get("met")), _new(data.get("new")),
                join(gaps if isinstance(gaps, list) else ())[-GAPS_MAX:],
                {"at": files.number(off.get("at")),
                 "by": off["by"] if off.get("by") in BY else ""} if isinstance(off, dict)
                else None, young_ones(data.get("young")))


def _new(value: Any) -> Dict[str, dict]:
    out = {}
    for mac, n in list(value.items())[-NEW_MAX:] if isinstance(value, dict) else ():
        first = files.number(n.get("first")) if isinstance(n, dict) else None
        if first is not None and protocol.address(mac) == mac:
            out[mac] = {"first": first, "joined": n.get("joined") is True,
                        "ssid": protocol.text(n.get("ssid"))}
    return out


def load(config) -> Kept:
    return parse(files.read_json(files.folder(config) / f"{NAME}.json"))
