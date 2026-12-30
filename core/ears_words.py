# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What can the ears that are here hear, on each band, and what is missing?

Two answers for everybody: pages, panel, reports, modules. Without an ear for 5 GHz nothing fails.
2.4 GHz works as ever, and one sentence says what is missing, everywhere the same one.

Every record of a run or a recording has ``"bands": {"2.4": "listened", "5": "searched"}``, so that
a later comparison knows what a silence means:

* ``listened``: every frame there could be heard, from access points and from devices;
* ``searched``: the networks were looked for, now and then; nothing is known about devices;
* ``none``: nobody was there.
"""
from __future__ import annotations

from typing import Any, Dict, Mapping, Optional

from core import adapters, bands
from core.radio import client

LISTENED, SEARCHED, NONE = "listened", "searched", "none"


def heard(config) -> Dict[str, str]:
    """What the ears that are there now can do on each band, also when they are at work. An adapter
    that carries the box's own connection is no ear. The sensor board counts when the dashboard,
    which owns it, says that it is connected. Asks the kernel, some hundredths of a second:
    nothing for the engine's turn. A record says what was really done, which can be less."""
    there = adapters.abilities()
    own = adapters.taken(config, there, in_use=False)
    free = [a for a in there.values() if a.iface not in own]
    live, out = client.live(config), {}
    for band in bands.BANDS:
        here = [a for a in free if band in a.bands()]
        board = band == "2.4" and live.fresh and live.board.get("open") is True
        out[band] = LISTENED if board or any(a.listen for a in here) else \
            SEARCHED if any(a.search for a in here) else NONE
    return out


def missing(job: str, band: str, config=None) -> str:
    """The one sentence about what is missing on this band ("2.4" or "5") for a work ("listen",
    "search" or "hotspot"); "" when nothing is. One who is only busy now is not missing."""
    if config is None:
        from core.config import Config
        config = Config.from_env()
    if job == "hotspot":
        there = adapters.abilities()
        own = adapters.taken(config, there, job, in_use=False)
        can = any(a.iface not in own for c in bands.on(band)
                  for a in adapters.able(job, [c], there))
        return "" if can else adapters.NONE[job, band]
    state = heard(config)[band]
    if state == LISTENED or (job == "search" and state == SEARCHED):
        return ""
    if job == "search":
        return adapters.NONE[job, band]
    return adapters.ONLY_SEARCHED[band] if state == SEARCHED else adapters.NO_EAR[band]


def of(record: Optional[Mapping[str, Any]]) -> Dict[str, str]:
    """What a record of a run or a recording says about the bands. One from before 5 GHz says
    nothing about them: then only 2.4 GHz was heard."""
    said = record.get("bands") if isinstance(record, Mapping) else None
    if not isinstance(said, Mapping):
        return {"2.4": LISTENED, "5": NONE}
    return {b: said[b] if said.get(b) in (LISTENED, SEARCHED) else NONE for b in bands.BANDS}


__all__ = ["LISTENED", "NONE", "SEARCHED", "heard", "missing", "of"]
