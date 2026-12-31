# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: many lines, one device. The step after ``motion_many.py`` (many ears, one line).

A router with two radios is heard twice, and a second name for guests is a third line. Each of them is measured,
learned and written down by itself, always. But a device is one row on the page, and wherever something counts
devices, all lines of one device are one witness. Which lines belong together is what ``core/device_bonds.py`` says.

Pure functions; a line is meant by its key, a device by the address of its lead.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Mapping, NamedTuple, Optional, Tuple

from core.device_bonds import Bonds
from core.radio import motion_many as many
from core.radio.motion_lines import ROUTER, Line


class Row(NamedTuple):
    key: str                               # of the line under which the page knows the device
    lines: Tuple[str, ...]                 # all of them, that one first
    lead: str                              # under this address name, place and switch are kept


def rows(lines: Iterable[Line], bonds: Bonds, before: Iterable[Row] = ()) -> List[Row]:
    """One row for each device, in the order of the lines. ``before``: the rows of a moment ago. A row keeps its key
    as long as that line is there, or everything that somebody has chosen on the page would jump."""
    of: Dict[str, List[str]] = {}
    for x in lines:                                    # a light has no address: it is always alone
        of.setdefault(x.key if x.kind == "light" else bonds.lead(x.ident), []).append(x.key)
    was = {r.lead: r.key for r in before}
    out = []
    for lead, keys in of.items():
        first = was[lead] if was.get(lead) in keys else ROUTER if ROUTER in keys else min(keys, key=_age)
        out.append(Row(first, (first, *(k for k in keys if k != first)), lead))
    return out


def _age(key: str) -> Tuple[int, str]:
    """"d2" is older than "d10"."""
    return int(key[1:]) if key[1:].isdigit() else 0, key


def stands(row: Row, said: Mapping[str, Mapping[str, object]], before: str = "") -> str:
    """Which of its lines stands for the device now, by the answer of the signal chain (after ``many.together``)?
    The surest while something moves, else the row's own. Never a mixture of two."""
    heard = {"" if k == row.key else k: said[k] for k in row.lines if k in said}
    if not heard:
        return row.key
    return many.stands(heard, "" if before == row.key else before) or row.key


def witnesses(rows_: Iterable[Row], levels: Mapping[str, Optional[float]]) -> Dict[str, float]:
    """One number for each device, the larger one of its lines; who says nothing is not in it. For everything that asks
    how MANY are restless: three lines of one box are one witness."""
    out = {}
    for r in rows_:
        told = [v for k in r.lines if (v := levels.get(k)) is not None]
        if told:
            out[r.key] = max(told)
    return out


__all__ = ["Row", "rows", "stands", "witnesses"]
