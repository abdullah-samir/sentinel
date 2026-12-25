# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A USB Wi-Fi adapter as an ear: every frame that certain devices send, or only the beacons of
access points, each with its own time and strength.

It only receives. The adapter is in monitor mode already and on the right channel; ``dumpcap``
(which has the right to capture, so no root is needed) passes on what the filter lets through,
and of that only the first bytes: addresses, name, channel, clock, never contents. No file is
written, and a frame is here a tenth of a second after it was sent.

Why not airodump-ng's table: its strength of an access point is that of the last single frame,
and data frames are sent several dB weaker than beacons, so a download next door would read as
"further away". And a device's row there also grows when the access point only talks *to* it.
"""
from __future__ import annotations

import os
import select
import struct
import subprocess
import time
from dataclasses import dataclass
from typing import Callable, Iterator, List, Optional, Sequence, Tuple

from core.oui import mac_key

# radiotap fields before and up to the strength (bit 5): (size, alignment)
_FIELDS = ((8, 8), (1, 1), (1, 1), (4, 2), (2, 2), (1, 1))
_BEACON = 0x80
_RADIOTAP = 127


@dataclass(frozen=True)
class Beacon:
    """What an access point says about itself in a beacon."""
    ssid: str
    channel: Optional[int]                 # the one it names, not the one we listen on
    interval_s: float
    protected: bool                        # False: an open network
    clock_us: int
    number: int


@dataclass(frozen=True)
class Frame:
    at: float                              # steady seconds: when it arrived here
    sender: str
    receiver: str
    dbm: Optional[int]                     # None: heard, but the chip has measured nothing
    beacon: Optional[Beacon] = None


def strength(packet: bytes) -> Optional[int]:
    """The dBm in a radiotap header. 0 and values near it are what the driver writes when the
    chip has measured nothing."""
    if len(packet) < 8 or packet[0]:
        return None
    length, present = struct.unpack_from("<HI", packet, 2)
    at, words = 8, present
    while words & 0x80000000 and at + 4 <= len(packet):      # the list of fields goes on
        words, at = struct.unpack_from("<I", packet, at)[0], at + 4
    if not present & 0x20:
        return None
    for bit, (size, align) in enumerate(_FIELDS):
        if present >> bit & 1:
            at += -at % align
            if at >= min(length, len(packet)):
                return None
            if bit == 5:
                dbm = struct.unpack_from("b", packet, at)[0]
                return dbm if -100 <= dbm <= -5 else None
            at += size
    return None


def _name(raw: bytes) -> str:
    text = raw[:32].decode("utf-8", "replace")
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


def _beacon(body: bytes) -> Optional[Beacon]:
    if len(body) < 36:
        return None
    clock, units, about = struct.unpack_from("<QHH", body, 24)
    fields, at = {}, 36
    while at + 2 <= len(body) and at + 2 + body[at + 1] <= len(body):
        fields.setdefault(body[at], body[at + 2:at + 2 + body[at + 1]])
        at += 2 + body[at + 1]
    where = fields.get(3, b"")
    return Beacon(_name(fields.get(0, b"")), where[0] if len(where) == 1 and 1 <= where[0] <= 14
                  else None, (units if 10 <= units <= 1000 else 100) * 0.001024,
                  bool(about & 0x10), clock, struct.unpack_from("<H", body, 22)[0] >> 4)


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02X}" for b in raw)


def frame(packet: bytes, at: float) -> Optional[Frame]:
    """One captured frame that names its sender, None for every other or broken one."""
    if len(packet) < 8 or packet[0]:
        return None
    body = packet[struct.unpack_from("<H", packet, 2)[0]:]
    if len(body) < 16:
        return None
    return Frame(at, _mac(body[10:16]), _mac(body[4:10]), strength(packet),
                 _beacon(body) if body[0] == _BEACON else None)


class Pcap:
    """Takes the bytes of dumpcap as they come and gives back whole frames."""

    def __init__(self) -> None:
        self._rest, self._begun = b"", False
        self.broken = False                # not what we expect: give up

    def feed(self, data: bytes) -> Iterator[bytes]:
        self._rest += data
        if not self._begun:
            if len(self._rest) < 24:
                return
            head, self._rest, self._begun = self._rest[:24], self._rest[24:], True
            self.broken = head[:4] not in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") \
                or struct.unpack_from("<I", head, 20)[0] & 0xFFFF != _RADIOTAP
        while not self.broken and len(self._rest) >= 16:
            size = struct.unpack_from("<I", self._rest, 8)[0]
            if size > 65536:
                self.broken = True
            elif len(self._rest) < 16 + size:
                return
            else:
                packet, self._rest = self._rest[16:16 + size], self._rest[16 + size:]
                yield packet


def _filter(senders: Sequence[str], beacons: bool) -> str:
    macs = [mac_key(m) for m in senders]
    if not all(macs) or not (macs or beacons) or len(macs) > 16:
        raise ValueError("up to 16 hardware addresses, or only beacons")
    who = " or ".join(f"wlan addr2 {m.lower()}" for m in macs)
    if not beacons:
        return who
    return f"type mgt subtype beacon and ({who})" if who else "type mgt subtype beacon"


def tap(iface: str, each: Callable[[Frame], None], stopping: Callable[[], bool], *,
        senders: Sequence[str] = (), beacons: bool = False,
        turn: Callable[[], None] = lambda: None,
        start: Callable[..., subprocess.Popen] = subprocess.Popen,
        mono: Callable[[], float] = time.monotonic) -> None:
    """Hand every frame that ``senders`` send to ``each`` until ``stopping()``; with ``beacons``
    only beacons, of these senders or of everybody. ``turn`` is called about four times a
    second. ``RuntimeError`` with the reason when the program is missing or ends by itself."""
    args = ["dumpcap", "-i", iface, "-q", "-P", "-s", "256" if beacons else "64",
            "-f", _filter(senders, beacons), "-w", "-"]
    try:
        proc = start(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                     stderr=subprocess.PIPE)
    except OSError as e:
        raise RuntimeError(f"dumpcap cannot be started: {e.strerror or e}") from e
    pcap, why = Pcap(), ""
    try:
        while not stopping():
            if select.select([proc.stdout], [], [], 0.25)[0]:
                data = os.read(proc.stdout.fileno(), 65536)
                if not data:
                    why = "dumpcap ended by itself"
                    break
                now = mono()
                for packet in pcap.feed(data):
                    found = frame(packet, now)
                    if found:
                        each(found)
                if pcap.broken:
                    why = "the adapter does not deliver radio frames"
                    break
            turn()
    finally:
        said = _end(proc)
    if why:
        raise RuntimeError(f"{why}: {said}" if said else why)


def _end(proc: subprocess.Popen) -> str:
    """Stop it, and what it said last."""
    proc.terminate()
    try:
        said = proc.communicate(timeout=5)[1]
    except subprocess.TimeoutExpired:
        proc.kill()
        said = proc.communicate()[1]
    lines: List[str] = (said or b"").decode("utf-8", "replace").strip().splitlines()
    return lines[-1][:200] if lines else ""


__all__: Tuple[str, ...] = ("Beacon", "Frame", "tap")
