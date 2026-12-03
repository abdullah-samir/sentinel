# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Risk scoring and letter grading for Sentinel reports.

Generic over the run schema: it works from finding severities alone, so it
applies to recon, capture, ML, or any future module. The scoring formula is
exposed as FORMULA_TEXT and printed in the report footer so a grade is always
defensible.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Tuple

# Per-finding severity weights (higher = worse).
SEVERITY_WEIGHT: Dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 4,
    "high": 8,
    "critical": 16,
}

# (letter, inclusive lower bound on score). Ascending and monotonic: a higher
# score never earns a better grade.
GRADE_BANDS: List[Tuple[str, int]] = [
    ("A", 0),    # 0        -> A  (clean, or info-only)
    ("B", 1),    # 1-3      -> B
    ("C", 4),    # 4-7      -> C
    ("D", 8),    # 8-15     -> D
    ("F", 16),   # 16+      -> F
]

FORMULA_TEXT = (
    "Risk score = sum of finding weights "
    "(info=0, low=1, medium=4, high=8, critical=16). "
    "Grade by score: A=0, B=1-3, C=4-7, D=8-15, F>=16. "
    "A host's score sums its own findings; the overall score sums every finding."
)


def finding_weight(severity) -> int:
    """Weight for a severity (Severity enum or string); unknown -> 0."""
    return SEVERITY_WEIGHT.get(str(severity).strip().lower(), 0)


def score(findings: Iterable) -> int:
    """Sum of weights over an iterable of findings. Each item may be a dict with
    a 'severity' key or a bare severity string."""
    total = 0
    for f in findings:
        sev = f.get("severity") if isinstance(f, dict) else f
        total += finding_weight(sev)
    return total


def grade_for_score(s: int) -> str:
    """Letter grade for a numeric score via the monotonic GRADE_BANDS."""
    grade = "A"
    for letter, lower in GRADE_BANDS:
        if s >= lower:
            grade = letter
    return grade


def grade_for_findings(findings: Iterable) -> str:
    return grade_for_score(score(findings))


# --------------------------------------------------------------------------- #
# P5 risk overlay (documented + defensible). The BASE formula above is unchanged
# and chain findings are EXCLUDED from its sum; their effect on the grade comes
# ONLY through this overlay, so risk is never double-counted. A result with no
# KEV-backed and no chain findings grades byte-identically to the base.
# --------------------------------------------------------------------------- #
_GRADE_ORDER = ["A", "B", "C", "D", "F"]          # best -> worst

OVERLAY_TEXT = (
    "Risk overlay: a host with any KEV-listed finding is floored at D (never "
    "A/B/C); a host with any high/critical attack-chain finding is bumped one "
    "grade worse (capped at F). Chain findings are excluded from the base score."
)


def is_chain_finding(f) -> bool:
    return isinstance(f, dict) and "chain" in (f.get("tags") or [])


def is_kev_finding(f) -> bool:
    return isinstance(f, dict) and bool(
        {"kev", "kev-backed"} & set(f.get("tags") or []))


def base_findings(findings: Iterable) -> List:
    """The base-score inputs: every finding EXCEPT chains."""
    return [f for f in findings if not is_chain_finding(f)]


def _worse(grade: str, steps: int = 1) -> str:
    i = _GRADE_ORDER.index(grade) if grade in _GRADE_ORDER else 0
    return _GRADE_ORDER[min(i + steps, len(_GRADE_ORDER) - 1)]


def _floor(grade: str, floor: str) -> str:
    """Return the WORSE of grade/floor (a floor can only lower a grade)."""
    gi = _GRADE_ORDER.index(grade) if grade in _GRADE_ORDER else 0
    fi = _GRADE_ORDER.index(floor) if floor in _GRADE_ORDER else 0
    return _GRADE_ORDER[max(gi, fi)]


def apply_overlay(base_grade: str, findings: Iterable, *,
                  enabled: bool = True) -> Tuple[str, List[str]]:
    """Apply the KEV/chain overlay to a base grade. Returns (grade, factors).
    With no KEV-backed and no high/critical chain finding (or disabled), the
    grade is returned unchanged and factors is empty."""
    findings = list(findings)
    if not enabled:
        return base_grade, []
    factors: List[str] = []
    grade = base_grade
    if any(is_kev_finding(f) for f in findings):
        floored = _floor(grade, "D")
        if floored != grade:
            factors.append("KEV-listed exposure → grade floored at D")
        grade = floored
    high_chain = any(is_chain_finding(f)
                     and str(f.get("severity", "")).lower() in ("high", "critical")
                     for f in findings)
    if high_chain:
        bumped = _worse(grade, 1)
        if bumped != grade:
            factors.append("high/critical attack chain → grade bumped one worse")
        else:
            factors.append("high/critical attack chain (already at F)")
        grade = bumped
    return grade, factors


def overlay_grade_for_findings(findings: Iterable, *,
                               enabled: bool = True) -> Tuple[str, List[str]]:
    """Convenience: base grade from non-chain findings, then the overlay."""
    base = grade_for_findings(base_findings(findings))
    return apply_overlay(base, findings, enabled=enabled)
