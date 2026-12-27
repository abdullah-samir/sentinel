# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Rows of numbers as letters, 0 to 61: 52 numbers written out would be four times as long."""
from __future__ import annotations

import numpy as np

LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def letters(values: np.ndarray, low: float, high: float) -> str:
    """Each value as a letter: ``low`` is the first one, ``high`` the last."""
    at = np.clip((np.nan_to_num(values) - low) / (high - low), 0, 1) * (len(LETTERS) - 1)
    return "".join(LETTERS[int(i)] for i in np.rint(at))


__all__ = ["LETTERS", "letters"]
