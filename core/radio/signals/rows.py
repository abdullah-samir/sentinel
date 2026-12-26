# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Measured waves as numbers: between the bytes of the chip and arrays of complex numbers."""
from __future__ import annotations

from typing import List, Sequence

import numpy as np

from core.radio.signals.pipe import CARRIERS, IQ_BYTES, KEY_MAX, Reader, Row, pack, pack_say

# The numbers of the carriers, 312.5 kHz apart. The one in the middle carries nothing.
NUMBER = np.array([k for k in range(-26, 27) if k], np.float32)


def waves(iq: Sequence[bytes]) -> np.ndarray:
    """The waves of several rows as complex numbers: rows x 52, in the chip's own steps."""
    raw = np.frombuffer(b"".join(iq), np.int8).reshape(-1, CARRIERS, 2).astype(np.float32)
    return raw[:, :, 1] + 1j * raw[:, :, 0]


def raw(h: np.ndarray) -> List[bytes]:
    """The other way round, for invented waves and recordings of others: rounded, cut at 8 bit."""
    out = np.empty(h.shape + (2,), np.float32)
    out[..., 0], out[..., 1] = h.imag, h.real
    whole = np.clip(np.rint(out), -128, 127).astype(np.int8)
    return [row.tobytes() for row in whole]


__all__ = ["CARRIERS", "IQ_BYTES", "KEY_MAX", "NUMBER", "Reader", "Row", "pack", "pack_say", "raw",
           "waves"]
