# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the running scan has sent so far. The witness (core/receipt) keeps the present numbers in
memory for a few seconds; the receipt of a scan that has ended is in its file, which
display/facts_report.py reads."""
from __future__ import annotations

from display.facts import Facts, Source
from display.model import Sending
from reporting.receipt import now
from reporting.receipt.read import NONE


def read_sending(facts: Facts) -> dict:
    try:
        from core.receipt import live
    except ImportError:                         # a box without the witness: scans work the same
        return {"sending": None}
    r = now(live(facts.config))
    return {"sending": None if r is None or r.state == NONE else
            Sending(r.packets, r.now, r.outside)}


SOURCES = (Source("receipt", read_sending, 5, 30, ("scan",), 1, direct=True),)
