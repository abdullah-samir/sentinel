# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Two ears, for what never reaches a false door.

``AskEar``: a device that wants to talk to another one asks the whole network "who has this
address?" (ARP). So the box hears who asks for whom, also when nobody touches it.
``KnockEar``: every attempt to open a port of this box, also a closed one (a TCP SYN).

Both are sockets that only receive. A small filter in the kernel (classic BPF) lets nothing else
through, so ordinary traffic never reaches Python, and what the box sends itself is not seen
here at all. They need the right CAP_NET_RAW, which only the service has.
"""
from __future__ import annotations

import asyncio
import ctypes
import socket
import struct
import time
from typing import Callable, List, NamedTuple, Optional, Tuple

from core.oui import mac_key
from core.tripwire import limits

_ATTACH_FILTER = 26                         # SO_ATTACH_FILTER
_ARP, _IP = 0x0806, 0x0800
_OUTGOING = 4
_LOAD_B, _LOAD_H, _LOAD_W, _LOAD_BX = 0x30, 0x28, 0x20, 0x50     # absolute; the last from X
_LEN_X, _AND, _EQUAL, _BITS, _RETURN = 0xB1, 0x54, 0x15, 0x45, 0x06
_KEEP = 96                                  # bytes of a message that are handed over


class Asked(NamedTuple):
    mac: str
    ip: str                                 # "" when it says none, or one that cannot be
    target: str


class Knock(NamedTuple):
    mac: str
    ip: str
    port: int


def ask_filter() -> List[Tuple[int, int, int, int]]:
    """Questions (1), not answers (2)."""
    return [(_LOAD_H, 0, 0, 20), (_EQUAL, 0, 1, 1), (_RETURN, 0, 0, _KEEP), (_RETURN, 0, 0, 0)]


def knock_filter(ip: str) -> List[Tuple[int, int, int, int]]:
    """TCP to this address, the first piece, with SYN and without ACK, RST and FIN."""
    own = struct.unpack("!I", socket.inet_aton(ip))[0]
    return [(_LOAD_B, 0, 0, 23), (_EQUAL, 0, 8, socket.IPPROTO_TCP),
            (_LOAD_W, 0, 0, 30), (_EQUAL, 0, 6, own),
            (_LOAD_H, 0, 0, 20), (_BITS, 4, 0, 0x1FFF),
            (_LEN_X, 0, 0, 14), (_LOAD_BX, 0, 0, 14 + 13), (_AND, 0, 0, 0x17),
            (_EQUAL, 1, 0, 0x02), (_RETURN, 0, 0, 0), (_RETURN, 0, 0, _KEEP)]


def _attach(s: socket.socket, program: List[Tuple[int, int, int, int]]) -> None:
    raw = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *op) for op in program))
    s.setsockopt(socket.SOL_SOCKET, _ATTACH_FILTER,
                 struct.pack("HP", len(program), ctypes.addressof(raw)))


def listen(iface: str, kind: int, program: List[Tuple[int, int, int, int]]) -> socket.socket:
    """Raises ``OSError``: no right to do so, or no such interface."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)     # 0: nothing before the filter
    try:
        _attach(s, program)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 128 * 1024)
        s.setblocking(False)
        s.bind((iface, kind))
        return s
    except BaseException:
        s.close()
        raise


def _mac(raw: bytes) -> str:
    """"" for none: a group address and all zeros are no device."""
    mac = mac_key(raw.hex(":"))
    return "" if not mac or raw[0] & 1 or not any(raw) else mac


def read_ask(frame: bytes) -> Optional[Asked]:
    """Who asks for which address? None: it only tells of itself. A question without a sender
    counts too: a device that joins the network asks so whether one address is free, and some
    search programs ask so for all of them."""
    if len(frame) < 42 or frame[12:20] != b"\x08\x06\0\x01\x08\0\x06\x04" \
            or frame[20:22] != b"\0\x01":
        return None
    mac, sender, target = _mac(frame[6:12]), frame[28:32], frame[38:42]
    if not mac or sender == target:
        return None
    return Asked(mac, socket.inet_ntoa(sender) if any(sender) else "", socket.inet_ntoa(target))


def read_knock(frame: bytes) -> Optional[Knock]:
    if len(frame) < 54 or frame[12:14] != b"\x08\0" or frame[23] != socket.IPPROTO_TCP:
        return None
    at = 14 + 4 * (frame[14] & 15)
    if at < 34 or len(frame) < at + 4:
        return None
    return Knock(_mac(frame[6:12]), socket.inet_ntoa(frame[26:30]),
                 int.from_bytes(frame[at + 2:at + 4], "big"))


class Ear:
    """Hands every message to ``tell``, but looks at so many in a second at most: a flood fills
    the kernel's small buffer, and the rest of it is dropped there, where it costs nothing."""

    def __init__(self, sock: socket.socket, read: Callable, tell: Callable[..., None],
                 gone: Callable[[str], None]) -> None:
        self._sock, self._read, self._tell, self._gone = sock, read, tell, gone
        self._loop = asyncio.get_running_loop()
        self._left, self._second = limits.HEARD_SECOND, time.monotonic()
        self._pause: Optional[asyncio.TimerHandle] = None
        self._loop.add_reader(sock.fileno(), self._heard)

    def _heard(self) -> None:
        now = time.monotonic()
        if now - self._second >= 1:
            self._left, self._second = limits.HEARD_SECOND, now
        for _ in range(64):                             # others have their turn in between
            if self._left <= 0:
                self._loop.remove_reader(self._sock.fileno())
                self._pause = self._loop.call_later(max(.05, self._second + 1 - now), self._on)
                return
            try:
                frame, (_iface, _kind, way, *_rest) = self._sock.recvfrom(_KEEP)
            except (BlockingIOError, InterruptedError):
                return
            except OSError as e:                        # the interface is gone, for example
                self.close()
                self._gone(e.strerror or "it failed")
                return
            self._left -= 1
            heard = self._read(frame) if way != _OUTGOING else None
            if heard is not None:
                self._tell(heard)

    def _on(self) -> None:
        self._pause = None
        self._loop.add_reader(self._sock.fileno(), self._heard)

    def close(self) -> None:
        if self._pause is not None:
            self._pause.cancel()
            self._pause = None
        if self._sock.fileno() >= 0:
            self._loop.remove_reader(self._sock.fileno())
            self._sock.close()


def ask_ear(iface: str, tell: Callable[[Asked], None], gone: Callable[[str], None]) -> Ear:
    return Ear(listen(iface, _ARP, ask_filter()), read_ask, tell, gone)


def knock_ear(iface: str, ip: str, tell: Callable[[Knock], None],
              gone: Callable[[str], None]) -> Ear:
    return Ear(listen(iface, _IP, knock_filter(ip)), read_knock, tell, gone)
