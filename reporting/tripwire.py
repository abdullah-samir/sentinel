# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The Tripwire in the report: who searched the network or tried a false door since the scan
before, and how long somebody listened. The record is that of :mod:`core.tripwire.scan`; it can
be old, damaged or from another version."""
from __future__ import annotations

import time
from typing import Any, List, Optional

from core.radio.files import number
from core.tripwire import words

COLUMNS = ["When", "Device", "What it did", "How serious"]
NOT_ALL = ("It hears only what reaches this box. A quiet attack on one other device, or one "
           "through the internet, stays unheard, and no case is no proof that nobody was there.")


def view(run: dict) -> Optional[dict]:
    stats = run.get("stats") if isinstance(run.get("stats"), dict) else {}
    rec = stats.get("tripwire")
    if not isinstance(rec, dict) or number(rec.get("window_s")) is None:
        return None
    rows = [c for c in rec["cases"] if isinstance(c, dict)] \
        if isinstance(rec.get("cases"), list) else []
    total, expected = _count(rec.get("cases_n")), _count(rec.get("expected_n"))
    heard, window = number(rec.get("heard_s"), 0.0), max(1.0, number(rec["window_s"], 0.0))
    deaf = rec.get("deaf") is True and heard > 0
    said = f"{words.many(total, 'case')} since {_at(rec.get('since'))}." if total else \
        f"Since {_at(rec.get('since'))} nobody " \
        + ("" if deaf else "it could hear searched your network or ") + "touched a false door."
    listened = "It did not listen in this time, so nothing is known about it." if not heard else \
        "It listened all the time." if heard > window * .99 else \
        f"It listened {words.length(heard)} of {words.length(window)}" \
        + (", so most of the time is unknown." if heard < window / 2 else ".")
    if deaf:
        listened += " But when this scan ran, it could not hear who searches the network: only " \
                    "the false doors worked."
    return {
        "warn": any(_count(c.get("level")) >= 2 for c in rows) or heard < window / 2 or deaf,
        "lead": f"{said if total or heard > 0 else ''} {listened}".strip(),
        "columns": COLUMNS if rows else [], "rows": [_row(c) for c in rows],
        "more": max(0, total - len(rows)),
        "notes": [n for n in (
            f"Not listed: {words.many(expected, 'case')} that you have called all right."
            if expected else "", NOT_ALL) if n]}


def _row(case: dict) -> List[str]:
    who = " ".join(str(case.get("name") or "An unknown device").split())[:80]
    ip = str(case.get("host") or case.get("ip") or "")[:40]
    return [_at(case.get("last")), f"{who} ({ip})" if ip else who, str(case.get("did") or "")[:200],
            words.LEVELS.get(_count(case.get("level")), "A note")]


def _count(value: Any) -> int:
    return max(0, int(number(value, 0)))


def _at(value: Any) -> str:
    return words.local(number(value, 0.0), "%-d %b %H:%M") or "an unknown time"
