# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""One measured wave, and how it goes from the radar's process to the one that works on it.

A frame of the pipe is a mark, a kind, a length and the content, all little-endian. There are two
kinds: a wave (always 126 bytes) and a small JSON object with what else changes (who is who). A pipe
loses nothing, but a writer can be stopped in the middle, so the reader finds the next frame by
itself after something that it does not know.
"""
from __future__ import annotations

import json
import struct
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Union

import numpy as np

CARRIERS = 52
IQ_BYTES = 2 * CARRIERS
# The numbers of the carriers, 312.5 kHz apart. The one in the middle carries nothing.
NUMBER = np.array([k for k in range(-26, 27) if k], np.float32)
KEY_MAX = 8                                # letters in the key of a line
SAY_MAX = 60_000                           # bytes of one JSON object

_MARK, _ROW, _SAY = 0xA5, 1, 2
_HEAD = struct.Struct("<BBH")
_BODY = struct.Struct(f"<d{KEY_MAX}scbhh{IQ_BYTES}s")
_NONE = -32768                             # a gain that the chip did not tell
_NO_DBM = 127


class Row(NamedTuple):
    """One wave as the chip measured it."""
    t: float                               # seconds of the board's clock
    line: str                              # short key of the line: "router", "d12", "n3"
    how: str                               # "t" own address, "r" receipt of an access point, "d"
    #                                        receipt of a device: each is sent in its own way
    rssi: Optional[int]                    # dBm
    agc: Optional[int]                     # the two gain bytes of the chip, None: not told
    fft: Optional[int]
    iq: bytes                              # 52 carriers from -26 to 26: imaginary, real part


def pack(row: Row) -> bytes:
    body = _BODY.pack(row.t, row.line.encode("ascii", "replace")[:KEY_MAX], row.how.encode()[:1],
                      _NO_DBM if row.rssi is None else max(-128, min(126, row.rssi)),
                      _NONE if row.agc is None else row.agc,
                      _NONE if row.fft is None else row.fft, row.iq)
    return _HEAD.pack(_MARK, _ROW, len(body)) + body


def pack_say(said: Dict[str, Any]) -> bytes:
    """Something else than a wave, for example ``{"who": {"d12": {"kind": "fixed"}}}``."""
    body = json.dumps(said, separators=(",", ":")).encode()
    if len(body) > SAY_MAX:
        raise ValueError("too long for the pipe")
    return _HEAD.pack(_MARK, _SAY, len(body)) + body


def _row(body: bytes) -> Optional[Row]:
    t, line, how, rssi, agc, fft, iq = _BODY.unpack(body)
    if not np.isfinite(t):
        return None
    return Row(t, line.rstrip(b"\0").decode("ascii", "replace"), how.decode("ascii", "replace"),
               None if rssi == _NO_DBM else rssi, None if agc == _NONE else agc,
               None if fft == _NONE else fft, iq)


class Reader:
    """Bytes in, in pieces of any length; waves and said objects out, in their order."""

    def __init__(self) -> None:
        self._left = b""
        self.lost = 0                      # bytes that made no sense

    def feed(self, data: bytes) -> List[Union[Row, Dict[str, Any]]]:
        data, out, i = self._left + data, [], 0
        while len(data) - i >= _HEAD.size:
            mark, kind, length = _HEAD.unpack_from(data, i)
            if mark != _MARK or not (kind == _ROW and length == _BODY.size
                                     or kind == _SAY and length <= SAY_MAX):
                after = data.find(bytes([_MARK]), i + 1)
                after = len(data) if after < 0 else after
                self.lost += after - i
                i = after
                continue
            end = i + _HEAD.size + length
            if end > len(data):
                break
            body = data[i + _HEAD.size:end]
            got = _row(body) if kind == _ROW else _said(body)
            if got is not None:
                out.append(got)
            i = end
        self._left = data[i:]
        return out


def _said(body: bytes) -> Optional[Dict[str, Any]]:
    try:
        said = json.loads(body)
    except ValueError:
        return None
    return said if isinstance(said, dict) else None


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
