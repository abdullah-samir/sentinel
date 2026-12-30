# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Invented frames of 5 GHz as a driver of the kernel (mac80211, e.g. rtw88 of the stick T2U Nano)
hands them over: its radio header, then the frame. Written after the description of radiotap; no
recording of a real stick exists yet::

    radio(36, rate=12) + beacon(ROUTER_5, 36)                      # at 6 Mbit/s
    radio(36, ac=(80, 9, 1), number=7) + data(PHONE, ROUTER_5)     # piece of the joined frame 7
"""
from __future__ import annotations

import struct
from typing import Optional, Tuple

from core import bands
from tests.radio import simboard as sim

ROUTER_5 = "02:00:00:00:51:06"             # the second radio of simboard's router


def radio(channel: int, dbm: int = -60, *, rate: int = 0, n: Optional[Tuple[int, int]] = None,
          ac: Optional[Tuple[int, int, int]] = None, ax: Optional[Tuple[int, int, int]] = None,
          number: Optional[int] = None, clock: Optional[int] = None, short: bool = False,
          flags: int = 0x10) -> bytes:
    """``rate`` in half Mbit/s, or ``n`` (width, index), or ``ac``/``ax`` (width, index,
    streams); ``number``: that of the joined frame. With what one antenna alone heard at the end."""
    present, out = 1 << 1 | 1 << 3 | 1 << 5 | 1 << 11 | 1 << 14, b""

    def put(raw: bytes, align: int) -> None:
        nonlocal out
        out += bytes(-(12 + len(out)) % align) + raw             # after two lists of fields
    if clock is not None:
        present |= 1
        put(struct.pack("<Q", clock), 8)
    put(bytes((flags,)), 1)
    if rate:
        present |= 1 << 2
        put(bytes((rate,)), 1)
    put(struct.pack("<HH", bands.mhz(channel), 0x140), 2)
    put(struct.pack("b", dbm) + b"\0", 1)
    put(b"\0\0", 2)
    if n:
        present |= 1 << 19
        put(bytes((0x07, (n[0] == 40) | (4 if short else 0), n[1])), 1)
    if number is not None:
        present |= 1 << 20
        put(struct.pack("<IHBB", number, 0, 0, 0), 4)
    if ac:
        present |= 1 << 21
        width = {20: 0, 40: 1, 80: 4, 160: 11}[ac[0]]
        put(struct.pack("<HBB4sBBH", 0x44, 4 if short else 0, width,
                        bytes((ac[1] << 4 | ac[2], 0, 0, 0)), 0, 0, 0), 2)
    if ax:
        present |= 1 << 23
        width = {20: 0, 40: 1, 80: 2, 160: 3}[ax[0]]
        put(struct.pack("<6H", 0x4020, 2, ax[1] << 8, 0, width | 2 << 6, ax[2]), 2)
    more = 1 << 5 | 1 << 11                            # the same two of the chain alone
    put(struct.pack("b", dbm - 1) + b"\0", 1)
    return bytes(2) + struct.pack("<HII", 12 + len(out), present | 1 << 31 | 1 << 29, more) + out


def beacon(sender: str = ROUTER_5, channel: int = 36, name: bytes = b"Lab-WiFi", *,
           number: int = 77, clock: int = 123_456, width: int = 80, says: bool = False,
           moves_to: int = 0, protected: bool = True, n: bool = True) -> bytes:
    """As routers send it on 5 GHz: without the field that names the channel (``says``), and the
    one about 802.11n (``n``) behind some 60 bytes of others."""
    about = 0x11 if protected else 0x01
    fields = b"\0" + bytes((len(name),)) + name + b"\x01\x08" + bytes(8)
    if says:
        fields += b"\x03\x01" + bytes((channel,))
    fields += b"\x05\x04" + bytes(4) + b"\x07\x3a" + bytes(58) + b"\x30\x14" + bytes(20)
    if moves_to:
        fields += b"\x25\x03\x01" + bytes((moves_to, 5))
    fields += b"\x2d\x1a" + bytes(26)
    if n:
        fields += b"\x3d\x16" + bytes((channel, 0 if width == 20 else 5)) + bytes(20)
    if n and width >= 80:
        middle = (bands.block(channel, 80) - 5000) // 5
        fields += b"\xbf\x0c" + bytes(12) + b"\xc0\x05" + bytes(
            (1, middle, middle + 8 if width == 160 else 0, 0, 0))
    return sim._frame(0x80, sender, sim.EVERYBODY, number, 0) + struct.pack(
        "<QHH", clock, 100, about) + fields + b"\xdd\x18" + bytes(24)


def data(sender: str, to: str = ROUTER_5, number: int = 5, more: int = 60) -> bytes:
    return sim._frame(0x88, sender, to, number, more)
