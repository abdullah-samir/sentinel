# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A USB Wi-Fi adapter as an ear: every frame that certain devices send, or only the beacons of
access points, or simply every frame, each with its own time, strength and time on the air.

It only receives. The adapter is in monitor mode already and on the right channel; ``dumpcap``
(which has the right to capture, so no root is needed) passes on what the filter lets through,
and of that only the first bytes: addresses, name, channel, clock, never contents. No file is
written, and a frame is here a tenth of a second after it was sent.

Why not airodump-ng's table: its strength of an access point is that of the last single frame,
and data frames are sent several dB weaker than beacons, so a download next door would read as
"further away". And a device's row there also grows when the access point only talks *to* it.

How long a frame was on the air follows from its length and its speed. Both stand in the header
that the driver puts before it (radiotap). That of the WN722N's driver, by its source: a clock,
flags (the checksum always counts along; whether the preamble was short is not said), a rate or,
for 802.11n, the index of the speed with its width and pause, the channel, the strength. It never
says which frames came together under one preamble (A-MPDU), so each counts with one of its own:
of a big download that makes up to a sixth too much.
"""
from __future__ import annotations

import math
import os
import select
import struct
import subprocess
import time
from dataclasses import dataclass
from functools import lru_cache
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from core.oui import mac_key

# radiotap fields up to the speed of 802.11n: (size, alignment)
_FIELDS = ((8, 8), (1, 1), (1, 1), (4, 2), (2, 2), (1, 1), (1, 1), (2, 2), (2, 2), (2, 2), (1, 1),
           (1, 1), (1, 1), (1, 1), (2, 2), (2, 2), (1, 1), (1, 1), (8, 4), (3, 1))
_FLAGS, _RATE, _SIGNAL, _MCS = 1, 2, 5, 19             # the numbers of those that count here
_SHORT, _CHECKSUM, _DAMAGED = 0x02, 0x10, 0x40         # flags
_CCK = {2: 1.0, 4: 2.0, 11: 5.5, 22: 11.0}             # the rate field -> Mbit/s, 802.11b ...
_OFDM = {12: 6, 18: 9, 24: 12, 36: 18, 48: 24, 72: 36, 96: 48, 108: 54,       # ... and 11g. The
         93: 48}                                       # WN722N's driver writes 93 for 48 Mbit/s
_HT = ((26, 52, 78, 104, 156, 208, 234, 260),          # bits of a symbol by the index of the
       (54, 108, 162, 216, 324, 432, 486, 540))        # speed, 20 and 40 MHz wide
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
    octets: int = 0                        # its length on the air, with its checksum
    air_us: Optional[float] = None         # microseconds on the air; None: its speed is not known
    stamp: float = 0.0                     # when the kernel got it, by the time of day


@lru_cache(maxsize=64)
def _places(present: int, start: int) -> Dict[int, Tuple[int, int]]:
    """Where the four fields that count stand in a radiotap header: number -> (first byte, the one
    after it). An adapter uses two or three patterns for all its frames."""
    out, at = {}, start
    for bit, (size, align) in enumerate(_FIELDS):
        if present >> bit & 1:
            at += -at % align
            if bit in (_FLAGS, _RATE, _SIGNAL, _MCS):
                out[bit] = at, at + size
            at += size
    return out


def _header(packet: bytes) -> Dict[int, bytes]:
    """The fields of the radiotap header that are really there."""
    if len(packet) < 8 or packet[0]:
        return {}
    length, present = struct.unpack_from("<HI", packet, 2)
    at, words = 8, present
    while words & 0x80000000 and at + 4 <= len(packet):      # the list of fields goes on
        words, at = struct.unpack_from("<I", packet, at)[0], at + 4
    end = min(length, len(packet))
    return {bit: packet[a:b] for bit, (a, b) in _places(present, at).items() if b <= end}


def strength(packet: bytes) -> Optional[int]:
    """The dBm in a radiotap header. 0 and values near it are what the driver writes when the
    chip has measured nothing."""
    return _dbm(_header(packet))


def _dbm(header: Dict[int, bytes]) -> Optional[int]:
    if _SIGNAL not in header:
        return None
    dbm = struct.unpack("b", header[_SIGNAL])[0]
    return dbm if -100 <= dbm <= -5 else None


def air_time(header: Dict[int, bytes], octets: int) -> Optional[float]:
    """Microseconds that a frame of so many bytes was on the air, its preamble included. None
    when the header does not say how quick it was."""
    flags = header.get(_FLAGS, b"\0")[0]
    if _MCS in header:
        known, how, index = header[_MCS]
        if not known & 2 or index > 31:
            return None
        streams = index // 8 + 1
        bits = streams * _HT[bool(known & 1) and how & 3 == 1][index % 8]
        symbols = math.ceil((16 + 8 * octets + 6) / bits)
        return 32 + 4 * (1, 2, 4, 4)[streams - 1] + symbols * (3.6 if known & how & 4 else 4.0)
    rate = header.get(_RATE, b"\0")[0] & 0x7F
    if rate in _CCK:
        return (96 if flags & _SHORT and rate > 2 else 192) + 8 * octets / _CCK[rate]
    if rate in _OFDM:
        return 20 + 4 * math.ceil((16 + 8 * octets + 6) / (4 * _OFDM[rate]))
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


def frame(packet: bytes, at: float, size: int = 0, stamp: float = 0.0,
          nameless: bool = False) -> Optional[Frame]:
    """One captured frame that names its sender, None for every other or broken one. ``size``: how
    long it really was; ``packet`` may be only its beginning. ``nameless``: also the short answers
    that name only whom they are for, and damaged frames, whose addresses nobody can trust. Their
    ``sender`` is \"\"."""
    if len(packet) < 8 or packet[0]:
        return None
    length = struct.unpack_from("<H", packet, 2)[0]
    body, header = packet[length:], _header(packet)
    flags = header.get(_FLAGS, b"\0")[0]
    octets = max(size, len(packet)) - length + (0 if flags & _CHECKSUM else 4)
    air, damaged = air_time(header, octets), bool(flags & _DAMAGED)
    if len(body) < 16 or damaged and nameless:
        to = _mac(body[4:10]) if len(body) >= 10 and not damaged else ""
        return Frame(at, "", to, _dbm(header), None, octets, air, stamp) \
            if nameless and body else None
    return Frame(at, _mac(body[10:16]), _mac(body[4:10]), _dbm(header),
                 _beacon(body) if body[0] == _BEACON else None, octets, air, stamp)


class Pcap:
    """Takes the bytes of dumpcap as they come and gives back whole frames."""

    def __init__(self) -> None:
        self._rest, self._begun = b"", False
        self._parts = 1e6                  # of a second, in which it counts
        self.broken = False                # not what we expect: give up

    def feed(self, data: bytes) -> Iterator[Tuple[bytes, int, float]]:
        """(its first bytes, its real length, when it came) of every whole frame."""
        self._rest += data
        if not self._begun:
            if len(self._rest) < 24:
                return
            head, self._rest, self._begun = self._rest[:24], self._rest[24:], True
            self.broken = head[:4] not in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") \
                or struct.unpack_from("<I", head, 20)[0] & 0xFFFF != _RADIOTAP
            self._parts = 1e9 if head[:1] == b"\x4d" else 1e6
        while not self.broken and len(self._rest) >= 16:
            second, part, size, real = struct.unpack_from("<IIII", self._rest)
            if size > 65536:
                self.broken = True
            elif len(self._rest) < 16 + size:
                return
            else:
                packet, self._rest = self._rest[16:16 + size], self._rest[16 + size:]
                yield packet, real, second + part / self._parts


def _filter(senders: Sequence[str], beacons: bool) -> str:
    macs = [mac_key(m) for m in senders]
    if not all(macs) or not (macs or beacons) or len(macs) > 16:
        raise ValueError("up to 16 hardware addresses, or only beacons")
    who = " or ".join(f"wlan addr2 {m.lower()}" for m in macs)
    if not beacons:
        return who
    return f"type mgt subtype beacon and ({who})" if who else "type mgt subtype beacon"


def tap(iface: str, each: Callable[[Frame], None], stopping: Callable[[], bool], *,
        senders: Sequence[str] = (), beacons: bool = False, everything: bool = False,
        turn: Callable[[], None] = lambda: None,
        start: Callable[..., subprocess.Popen] = subprocess.Popen,
        mono: Callable[[], float] = time.monotonic) -> None:
    """Hand every frame that ``senders`` send to ``each`` until ``stopping()``; with ``beacons``
    only beacons, of these senders or of everybody; with ``everything`` every frame there is, also
    those that name no sender (:func:`frame`). ``turn`` is called about four times a second.
    ``RuntimeError`` with the reason when the program is missing or ends by itself."""
    args = ["dumpcap", "-i", iface, "-q", "-P", "-s", "256" if beacons else "64",
            *(() if everything else ("-f", _filter(senders, beacons))), "-w", "-"]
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
                for packet, size, stamp in pcap.feed(data):
                    found = frame(packet, now, size, stamp, nameless=everything)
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
