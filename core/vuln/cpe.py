# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Parsing of CPE names — the ``cpe:2.3:a:vendor:product:version:update:...`` form
NVD uses and the legacy ``cpe:/a:vendor:product:version:update`` URI nmap prints.
Pure string work, shared by the sync (NVD side) and the matcher (service side)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional, Tuple
from urllib.parse import unquote

_FIELD_SEP = re.compile(r"(?<!\\):")                 # a colon that is not escaped


@dataclass(frozen=True)
class Cpe:
    part: str = ""            # "a" application | "o" operating system | "h" hardware
    vendor: str = ""
    product: str = ""
    version: str = ""         # '' for "any" (*) and "not applicable" (-)
    update: str = ""          # '' for "any" (*); '-' (no update) is kept as is
    target_sw: str = ""       # software the product runs in/on ("wordpress"), or ''


def _norm(value: str) -> str:
    return (value or "").strip().lower().replace("\\", "")


def _unset(value: str) -> str:
    v = _norm(value)
    return "" if v in ("*", "-") else v


def split_cpe(criteria) -> Optional[Cpe]:
    """Parse either CPE form; None when the text is not a CPE name."""
    s = str(criteria or "").strip()
    if s.startswith("cpe:2.3:"):
        f = _FIELD_SEP.split(s)[2:]
        sw = 8
    elif s.startswith("cpe:/"):
        f = [unquote(x) for x in s[len("cpe:/"):].split(":")]
        sw = None                                    # packed into the edition; unused
    else:
        return None
    f += [""] * (11 - len(f))
    update = _norm(f[4])
    return Cpe(part=_unset(f[0]), vendor=_unset(f[1]), product=_unset(f[2]),
               version=_unset(f[3]), update="" if update == "*" else update,
               target_sw=_unset(f[sw]) if sw is not None else "")


def parse_cpe(criteria) -> Tuple[str, str, str, str]:
    """(part, vendor, product, version) of a CPE name; missing/any fields -> ''."""
    c = split_cpe(criteria)
    return (c.part, c.vendor, c.product, c.version) if c else ("", "", "", "")
