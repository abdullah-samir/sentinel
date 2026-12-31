# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""One measured wave, and how it goes from the radar's process to the one that works on it. Without
numpy, because the dashboard's process loads it.

A frame of the pipe is a mark, a kind, a length and the content, all little-endian. There are two
kinds: a wave (always 126 bytes) and a small JSON object with what else changes (who is who). A pipe
loses nothing, but a writer can be stopped in the middle, so the reader finds the next frame by
itself after something that it does not know.

**Names.** A line of the box's own board goes by its key alone, "d12". The same device at an extra
ear (``core/radio/outposts.py``) is another line, with the ear's letter before the key: "bd12".
"""
from __future__ import annotations

import json
import math
import struct
from typing import Any, Dict, List, NamedTuple, Optional, Tuple, Union

CARRIERS = 52
IQ_BYTES = 2 * CARRIERS
KEY_MAX = 8                                # letters in the key of a line
SAY_MAX = 60_000                           # bytes of one JSON object
SHIFT, DOUBT, LEARNS = "shift", "doubt", "learns"          # what may be asked for, see Chain.more
EARS = "bcdefghi"                          # the letters of the extra ears, as in outpost_book.py

_MARK, _ROW, _SAY = 0xA5, 1, 2
_HEAD = struct.Struct("<BBH")
_BODY = struct.Struct(f"<d{KEY_MAX}scbhhb{IQ_BYTES}s")
_NONE = -32768                             # a gain that the chip did not tell
_NO_DBM = 127


class Row(NamedTuple):
    """One wave as the chip measured it."""
    t: float                               # seconds of the board's clock
    line: str                              # short key of the line: "router", "d12", "n3"
    how: str                               # "t" own address, "r" receipt of an access point, "d"
    #                                        receipt of a device: each is sent in its own way.
    #                                        "n" receipt of nobody knows whom, for the access
    #                                        point ``line``: whose.py finds that out. On 5 GHz "t",
    #                                        "u" and "w": the frame was 20, 40 or 80 MHz wide
    rssi: Optional[int]                    # dBm
    agc: Optional[int]                     # the two gain bytes of the chip, None: not told
    fft: Optional[int]
    iq: bytes                              # 52 carriers from -26 to 26: imaginary, real part
    rate: Optional[int] = None             # how the frame was sent: 0 to 15 the old speeds, 16 to
    #                                        23 those of 802.11n. None: not told


def parted(line: str) -> Tuple[str, str]:
    """``("b", "d12")`` of "bd12", and ``("", "d12")`` of "d12", a line of the box itself. A key
    has a digit behind its letter, and "router" and "pi" begin with none of the ears'."""
    if len(line) > 1 and line[0] in EARS and line[1].isalpha():
        return line[0], line[1:]
    return "", line


def pack(row: Row) -> bytes:
    """Raises ValueError when the name is too long: cut off, it would be somebody else's."""
    line = row.line.encode("ascii", "replace")
    if len(line) > KEY_MAX:
        raise ValueError("the name of a line is too long for the pipe")
    body = _BODY.pack(row.t, line, row.how.encode()[:1],
                      _NO_DBM if row.rssi is None else max(-128, min(126, row.rssi)),
                      _NONE if row.agc is None else row.agc,
                      _NONE if row.fft is None else row.fft,
                      -1 if row.rate is None else max(-1, min(127, row.rate)), row.iq)
    return _HEAD.pack(_MARK, _ROW, len(body)) + body


def pack_say(said: Dict[str, Any]) -> bytes:
    """Something else than a wave, for example ``{"who": {"d12": {"kind": "fixed"}}}``."""
    body = json.dumps(said, separators=(",", ":")).encode()
    if len(body) > SAY_MAX:
        raise ValueError("too long for the pipe")
    return _HEAD.pack(_MARK, _SAY, len(body)) + body


def _row(body: bytes) -> Optional[Row]:
    t, line, how, rssi, agc, fft, rate, iq = _BODY.unpack(body)
    if not math.isfinite(t):
        return None
    return Row(t, line.rstrip(b"\0").decode("ascii", "replace"), how.decode("ascii", "replace"),
               None if rssi == _NO_DBM else rssi, None if agc == _NONE else agc,
               None if fft == _NONE else fft, iq, None if rate < 0 else rate)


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


__all__ = ["CARRIERS", "DOUBT", "EARS", "IQ_BYTES", "KEY_MAX", "LEARNS", "Reader", "Row", "SHIFT",
           "pack", "pack_say", "parted"]
