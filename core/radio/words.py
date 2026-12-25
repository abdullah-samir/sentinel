# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The words for a radio strength, the same on every page, on the panel and in the report."""
from __future__ import annotations

from typing import Optional


def signal_word(dbm: Optional[int]) -> str:
    if dbm is None:
        return ""
    return "very strong" if dbm >= -50 else "strong" if dbm >= -65 else \
        "fair" if dbm >= -78 else "weak"
