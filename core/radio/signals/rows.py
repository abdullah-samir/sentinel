# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Measured waves as numbers: between the bytes of the chip and arrays of complex numbers."""
from __future__ import annotations

from typing import Any, List, Mapping, Sequence

import numpy as np

from core.radio.signals.pipe import CARRIERS, IQ_BYTES, KEY_MAX, Reader, Row, pack, pack_say

# The numbers of the carriers, 312.5 kHz apart. The one in the middle carries nothing.
NUMBER = np.array([k for k in range(-26, 27) if k], np.float32)

WAVE = .123                                # metres: how long a wave is on 2.4 GHz, on every channel
WAVE_MIN, WAVE_MAX = .04, .2               # ... and on any band; on 5 GHz it is .051 to .058


def length(told: Any) -> float:
    """How long the waves of a line are, in metres, as the radar tells it with what it knows of the
    line. When nothing or nonsense is told, it is a line of the board, on 2.4 GHz."""
    wave = told.get("wave") if isinstance(told, Mapping) else None
    good = type(wave) is float and WAVE_MIN < wave < WAVE_MAX
    return wave if good else WAVE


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


__all__ = ["CARRIERS", "IQ_BYTES", "KEY_MAX", "NUMBER", "Reader", "Row", "WAVE", "length", "pack",
           "pack_say", "raw", "waves"]
