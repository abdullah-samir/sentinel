# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A small, well-tested version comparator (no `packaging` dependency).

Scope: compare dotted software versions the way CPE applicability ranges need —
honoring versionStartIncluding/Excluding and versionEndIncluding/Excluding and
exact matches. Deliberately conservative: when a scheme is genuinely ambiguous
or unparseable, callers prefer SKIPPING over a false positive (see match.py),
so this module reports parse success/failure honestly rather than guessing.

Comparison rules (enough for real CVE/CPE data, not a full PEP 440 clone):
  * split on '.'; each component split into numeric and alphabetic runs;
  * numeric runs compare as integers (so 2.4.9 < 2.4.49), alpha runs
    lexically, a numeric run sorts AFTER a missing component but BEFORE an
    alpha run at the same position (1.0 < 1.0.0 is handled by zero-padding);
  * an optional leading "epoch:" (e.g. "1:2.3") is parsed and compared first;
  * trailing zero components are equal (1.0 == 1.0.0).
Returns are -1 / 0 / 1 for a < b / a == b / a > b.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

# A component is a tuple of alternating (is_numeric, value) pieces so "4a" and
# "4" and "a" all order sensibly.
_TOKEN_RE = re.compile(r"(\d+|[A-Za-z]+)")
# Pre-release words rank below a bare release (1.0-rc1 < 1.0).
_PRE_WORDS = {"alpha": -4, "a": -4, "beta": -3, "b": -3, "rc": -2, "pre": -2,
              "dev": -5, "snapshot": -5}


@dataclass
class Version:
    epoch: int = 0
    parts: List[Tuple[int, object]] = field(default_factory=list)  # (0=alpha|1=num, value)
    raw: str = ""
    ok: bool = True


def _tokenize_component(comp: str) -> List[Tuple[int, object]]:
    out: List[Tuple[int, object]] = []
    for tok in _TOKEN_RE.findall(comp):
        if tok.isdigit():
            out.append((1, int(tok)))
        else:
            low = tok.lower()
            if low in _PRE_WORDS:
                out.append((0, _PRE_WORDS[low]))   # ranked pre-release marker
            else:
                out.append((0, low))
    return out


def parse_version(s) -> Version:
    """Parse a version string. ``ok=False`` means genuinely unparseable (no
    digits at all, or empty / a wildcard) — callers then skip rather than
    risk a false match."""
    raw = "" if s is None else str(s).strip()
    if not raw or raw in ("*", "-", "unknown", "none"):
        return Version(raw=raw, ok=False)
    epoch = 0
    body = raw
    if ":" in body:
        head, _, tail = body.partition(":")
        if head.isdigit():
            epoch = int(head)
            body = tail
    # split on dots and common separators; keep token structure per component
    comps = re.split(r"[.\-_+~]", body)
    parts: List[Tuple[int, object]] = []
    for comp in comps:
        if comp == "":
            continue
        parts.extend(_tokenize_component(comp))
    if not any(kind == 1 for kind, _ in parts):
        # no numeric content at all -> not a comparable version
        return Version(epoch=epoch, parts=parts, raw=raw, ok=False)
    return Version(epoch=epoch, parts=parts, raw=raw, ok=True)


def _cmp_piece(a: Tuple[int, object], b: Tuple[int, object]) -> int:
    (ka, va), (kb, vb) = a, b
    if ka != kb:
        # numeric (1) outranks alpha (0) at the same position: 1.0.1 > 1.0.a
        return 1 if ka > kb else -1
    if ka == 1:                               # both numeric
        return (va > vb) - (va < vb)
    # both alpha: ints (ranked pre-release markers) sort below plain strings
    if isinstance(va, int) and isinstance(vb, int):
        return (va > vb) - (va < vb)
    if isinstance(va, int):
        return -1
    if isinstance(vb, int):
        return 1
    return (va > vb) - (va < vb)


def compare(a: Version, b: Version) -> int:
    """Three-way compare two parsed Versions (both assumed ok)."""
    if a.epoch != b.epoch:
        return 1 if a.epoch > b.epoch else -1
    pa, pb = a.parts, b.parts
    n = max(len(pa), len(pb))
    for i in range(n):
        if i >= len(pa):
            # a ran out: a trailing numeric 0 on b keeps equality (1.0 == 1.0.0)
            kb, vb = pb[i]
            if kb == 1 and vb == 0:
                continue
            return -1 if kb == 1 else 1      # b has more -> a is smaller (num) ; alpha pre -> a bigger
        if i >= len(pb):
            ka, va = pa[i]
            if ka == 1 and va == 0:
                continue
            return 1 if ka == 1 else -1
        c = _cmp_piece(pa[i], pb[i])
        if c:
            return c
    return 0


def _cmp_raw(a: str, b: str) -> Optional[int]:
    va, vb = parse_version(a), parse_version(b)
    if not (va.ok and vb.ok):
        return None
    return compare(va, vb)


def in_range(version, *, start=None, start_incl=False, end=None, end_incl=False,
             exact=None) -> Optional[bool]:
    """Is ``version`` within a CPE applicability range?

    Returns True/False, or ``None`` when the comparison cannot be made safely
    (unparseable version/bound) so the caller can skip rather than guess.
    ``exact`` (a concrete CPE version that is not '*') requires an equality
    match. Bounds use versionStart/EndIncluding/Excluding semantics.
    """
    v = parse_version(version)
    if not v.ok:
        return None

    if exact not in (None, "", "*", "-"):
        c = _cmp_raw(version, exact)
        return None if c is None else (c == 0)

    # With no bounds and no exact, a bare vulnerable CPE (product-wide) matches.
    if start in (None, "", "*") and end in (None, "", "*"):
        return True

    if start not in (None, "", "*"):
        c = _cmp_raw(version, start)
        if c is None:
            return None
        if start_incl:
            if c < 0:
                return False
        else:
            if c <= 0:
                return False
    if end not in (None, "", "*"):
        c = _cmp_raw(version, end)
        if c is None:
            return None
        if end_incl:
            if c > 0:
                return False
        else:
            if c >= 0:
                return False
    return True
