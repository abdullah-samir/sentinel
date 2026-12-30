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

On 5 GHz nearly everything is joined like that, at speeds where the preamble is longer than what
follows it, so there it has to be known: the drivers of the kernel give joined frames a number,
and 802.11ac and ax join always. :class:`Joins` finds out which of them go on after the one
before. What an ear with one antenna cannot read is not counted at all, so on 5 GHz every sum of
these times is at least that much, never "so much".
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
from typing import Callable, Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple

from core import bands
from core.oui import mac_key

# radiotap fields up to the speed of 802.11ax: (size, alignment)
_FIELDS = ((8, 8), (1, 1), (1, 1), (4, 2), (2, 2), (1, 1), (1, 1), (2, 2), (2, 2), (2, 2), (1, 1),
           (1, 1), (1, 1), (1, 1), (2, 2), (2, 2), (1, 1), (1, 1), (8, 4), (3, 1), (8, 4), (12, 2),
           (12, 8), (12, 2))
_CLOCK, _FLAGS, _RATE, _TUNED, _SIGNAL = 0, 1, 2, 3, 5          # the numbers of those that count
_MCS, _JOINED, _VHT, _HE = 19, 20, 21, 23                       # here: 802.11n, A-MPDU, ac, ax
_COUNT = frozenset((_CLOCK, _FLAGS, _RATE, _TUNED, _SIGNAL, _MCS, _JOINED, _VHT, _HE))
_SHORT, _CHECKSUM, _DAMAGED = 0x02, 0x10, 0x40         # flags
_CCK = {2: 1.0, 4: 2.0, 11: 5.5, 22: 11.0}             # the rate field -> Mbit/s, 802.11b ...
_OFDM = {12: 6, 18: 9, 24: 12, 36: 18, 48: 24, 72: 36, 96: 48, 108: 54,       # ... and 11g. The
         93: 48}                                       # WN722N's driver writes 93 for 48 Mbit/s
# Bits that one carrier has in one symbol, by the index of the speed; the last two only ax has.
_BITS = (.5, 1, 1.5, 2, 3, 4, 4.5, 5, 6, 20 / 3, 7.5, 25 / 3)
_CARRIERS = {20: 52, 40: 108, 80: 234, 160: 468}       # by the width in MHz, 802.11n and ac
_CARRIERS_AX = {20: 234, 40: 468, 80: 980, 160: 1960}
_TRAINING = (1, 2, 4, 4, 6, 6, 8, 8)                   # parts of the preamble, by the streams
_SAME_US = 12                                          # a pause is 16 at least: no pause
_BEACON = 0x80
_HEAD = 38                                             # a management frame up to its first field
_RADIOTAP = 127
_RECORD = struct.Struct("<IIII").unpack_from           # what dumpcap writes before each frame
# So much of a frame is taken over. The header of a mac80211 driver alone may have 70 bytes.
_BRIEF, _BEACON_WHOLE = "128", "512"
# Seconds between two looks into the pipe, unless so many bytes were waiting there. Every frame
# carries its own time, so nothing gets less exact.
_REST, _MUCH = 0.04, 16384


@dataclass(frozen=True)
class Beacon:
    """What an access point says about itself in a beacon."""
    ssid: str
    channel: Optional[int]                 # the one it names, not the one we listen on
    interval_s: float
    protected: bool                        # False: an open network
    clock_us: int
    number: int
    width: int = 20                        # MHz that its network uses at most, as far as it says
    moves_to: Optional[int] = None         # it announces that it goes to this channel now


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
    channel: Optional[int] = None          # on which the adapter was; None: it does not say
    width: Optional[int] = None            # MHz that it filled; None: its speed is not known
    joined: bool = False                   # a piece of a joined frame (A-MPDU), maybe its only one
    head: bytes = b""                      # its own header (24 bytes) and of a management frame
    #                                        also clock, interval and reason; never contents


@lru_cache(maxsize=64)
def _places(present: int, start: int) -> Dict[int, Tuple[int, int]]:
    """Where the fields that count stand in a radiotap header: number -> (first byte, the one
    after it). An adapter uses two or three patterns for all its frames."""
    out, at = {}, start
    for bit, (size, align) in enumerate(_FIELDS):
        if present >> bit & 1:
            at += -at % align
            if bit in _COUNT:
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


class Glance(NamedTuple):
    start: int                             # where its own header begins in the packet
    dbm: Optional[int]
    octets: int                            # its length on the air, with its checksum


@lru_cache(maxsize=64)
def _layout(begin: bytes) -> Tuple[int, Optional[int], Optional[int]]:
    """(length, where the flags stand, where the strength) of a header that begins like this:
    its length and its lists of fields. An adapter uses two or three for all its frames."""
    length, present = struct.unpack_from("<HI", begin, 2)
    at = {bit: a for bit, (a, b) in _places(present, len(begin)).items() if b <= length}
    return length, at.get(_FLAGS), at.get(_SIGNAL)


def glance(packet: bytes, size: int = 0) -> Optional[Glance]:
    """The little that it takes to count a frame, ten times as quick as :func:`frame`: for who
    listens all day. None for a damaged one, whose addresses nobody can trust, and a broken one."""
    if len(packet) < 8 or packet[0]:
        return None
    end = 8
    while packet[end - 1] & 0x80 and end + 4 <= len(packet):       # the list of fields goes on
        end += 4
    length, flags_at, signal_at = _layout(packet[:end])
    if length + 10 > len(packet):
        return None
    flags = packet[flags_at] if flags_at is not None else 0
    if flags & _DAMAGED:
        return None
    dbm = packet[signal_at] - 256 if signal_at is not None else 0
    return Glance(length, dbm if -100 <= dbm <= -5 else None,
                  max(size, len(packet)) - length + (0 if flags & _CHECKSUM else 4))


def beacon_of(packet: bytes, start: int, tuned: Optional[int] = None) -> Optional[Beacon]:
    """What a beacon or the answer to a search says; ``start`` as :func:`glance` tells it."""
    return _beacon(packet[start:], tuned)


def _dbm(header: Dict[int, bytes]) -> Optional[int]:
    if _SIGNAL not in header:
        return None
    dbm = struct.unpack("b", header[_SIGNAL])[0]
    return dbm if -100 <= dbm <= -5 else None


class _Speed(NamedTuple):
    bits: int                              # in one symbol
    symbol: float                          # its length with the pause after it, microseconds
    begin: float                           # the preamble, microseconds
    width: int


@lru_cache(maxsize=512)
def _speed(rate: int, n: bytes, ac: bytes, ax: bytes) -> Optional[_Speed]:
    """How quick a frame was, from the fields of the header that say so (b"" = not there). None
    when they do not say it, and for 802.11b, which has no symbols."""
    if ax:
        first, second, how, _, size, streams = struct.unpack("<6H", ax)
        index, width, streams = how >> 8 & 15, 20 << (size & 15), streams & 15
        # Shared by several devices at once (OFDMA): nobody's time is its own.
        if first & 3 > 1 or not first & 0x20 or not first & 0x4000 or width not in _CARRIERS_AX \
                or index >= len(_BITS) or not 1 <= streams <= 8:
            return None
        pause = (.8, 1.6, 3.2, .8)[size >> 4 & 3] if second & 2 else .8
        training = (6.4, 3.2, 6.4, 12.8)[size >> 6 & 3] + pause
        bits = streams * _CARRIERS_AX[width] * _BITS[index] / (2 if how & 0x1000 else 1)
        return _Speed(int(bits + 1e-6), 12.8 + pause, 36 + training * _TRAINING[streams - 1],
                      width)
    if ac:
        known, flags, size, user = struct.unpack_from("<HBBB", ac)
        width = 20 if not size or size in (2, 3) or 7 <= size <= 10 else \
            40 if size == 1 or size in (5, 6) else 80 if size == 4 else 160
        index, streams = user >> 4, user & 15
        if not known & 0x40 or index >= len(_BITS) or not 1 <= streams <= 8:
            return None
        return _Speed(int(streams * _CARRIERS[width] * _BITS[index] + 1e-6),
                      3.6 if known & flags & 4 else 4.0, 36 + 4 * _TRAINING[streams - 1], width)
    if n:
        known, how, index = n
        if not known & 2 or index > 31:
            return None
        streams, width = index // 8 + 1, 40 if known & 1 and how & 3 == 1 else 20
        return _Speed(int(streams * _CARRIERS[width] * _BITS[index % 8]),
                      3.6 if known & how & 4 else 4.0, 32 + 4 * _TRAINING[streams - 1], width)
    return _Speed(4 * _OFDM[rate], 4.0, 20, 20) if rate in _OFDM else None


def _speed_of(header: Dict[int, bytes]) -> Optional[_Speed]:
    return _speed(header.get(_RATE, b"\0")[0] & 0x7F, header.get(_MCS, b""),
                  header.get(_VHT, b""), header.get(_HE, b""))


def _is_joined(header: Dict[int, bytes]) -> bool:
    """Every frame of 802.11ac and ax is sent as a joined one, also a single one. Of 802.11n only
    the driver can say it."""
    return _JOINED in header or _VHT in header or _HE in header


def air_time(header: Dict[int, bytes], octets: int, goes_on: bool = False) -> Optional[float]:
    """Microseconds that a frame of so many bytes was on the air, its preamble included. None
    when the header does not say how quick it was. ``goes_on``: it came under the preamble of
    the one before, so only its own bytes count."""
    rate, flags = header.get(_RATE, b"\0")[0] & 0x7F, header.get(_FLAGS, b"\0")[0]
    if rate in _CCK and not (_MCS in header or _VHT in header or _HE in header):
        return (96 if flags & _SHORT and rate > 2 else 192) + 8 * octets / _CCK[rate]
    speed = _speed_of(header)
    if speed is None:
        return None
    if goes_on:                                        # with the mark that stands before each
        return 8 * (octets + 4) / speed.bits * speed.symbol
    return speed.begin + math.ceil((16 + 8 * octets + 6) / speed.bits) * speed.symbol


class Joins:
    """Which frames came together under one preamble? The kernel's drivers number them. Where
    that is missing, those of one sender to one receiver at one speed, between which there was
    no pause; and without a clock those that arrive one after the other. In doubt they belong
    together: too little time on the air is said, never too much."""

    def __init__(self) -> None:
        self._last: tuple = ()             # (its number, who and how quick, the clock, its length)

    def goes_on(self, header: Dict[int, bytes], who: Tuple[str, str], octets: int) -> bool:
        """Does this frame belong to the one before? To be asked for every frame, in order."""
        last, self._last = self._last, ()
        if not _is_joined(header):
            return False
        number = header[_JOINED][:4] if _JOINED in header else b""
        how = who, header.get(_MCS), header.get(_VHT, b"")[:8], header.get(_HE)
        clock = struct.unpack("<Q", header[_CLOCK])[0] if _CLOCK in header else None
        self._last = number, how, clock, air_time(header, octets, True) or 0.0
        if not last or number or last[0]:
            return bool(last) and number == last[0]
        if how != last[1]:
            return False
        return clock is None or last[2] is None or abs(clock - last[2]) <= last[3] + _SAME_US


def _name(raw: bytes) -> str:
    text = raw[:32].decode("utf-8", "replace")
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


def _beacon(body: bytes, tuned: Optional[int] = None) -> Optional[Beacon]:
    """``tuned``: the channel on which it was heard."""
    if len(body) < 36:
        return None
    clock, units, about = struct.unpack_from("<QHH", body, 24)
    fields, at = {}, 36
    while at + 2 <= len(body) and at + 2 + body[at + 1] <= len(body):
        fields.setdefault(body[at], body[at + 2:at + 2 + body[at + 1]])
        at += 2 + body[at + 1]
    # Field 3 names the channel on 2.4 GHz. On 5 GHz it is mostly missing: there the one about
    # 802.11n (61) begins with it. One of another band than where it was heard is a lie.
    named, more = fields.get(3, b""), fields.get(61, b"")
    channel = named[0] if len(named) == 1 else more[0] if more else None
    if not bands.valid(channel) or tuned and bands.band(tuned) != bands.band(channel):
        channel = None
    # That a router moves away stands in 37 (how, where, when), of a newer one in 60.
    move, newer = fields.get(37, b""), fields.get(60, b"")
    to = move[1] if len(move) == 3 else newer[2] if len(newer) == 4 else None
    return Beacon(_name(fields.get(0, b"")), channel,
                  (units if 10 <= units <= 1000 else 100) * 0.001024, bool(about & 0x10), clock,
                  struct.unpack_from("<H", body, 22)[0] >> 4, _width(more, fields.get(192, b"")),
                  to if bands.valid(to) else None)


def _width(n: bytes, ac: bytes) -> int:
    """How wide a network is, from what its beacon says about 802.11n (field 61) and ac (192)."""
    if len(ac) >= 3 and 1 <= ac[0] <= 3:
        return 160 if ac[0] == 2 or ac[0] == 1 and ac[2] and abs(ac[2] - ac[1]) == 8 else 80
    return 40 if len(n) > 1 and n[1] & 3 in (1, 3) else 20


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02X}" for b in raw)


def frame(packet: bytes, at: float, size: int = 0, stamp: float = 0.0,
          nameless: bool = False, joins: Optional[Joins] = None) -> Optional[Frame]:
    """One captured frame that names its sender, None for every other or broken one. ``size``: how
    long it really was; ``packet`` may be only its beginning. ``nameless``: also the short answers
    that name only whom they are for, and damaged frames, whose addresses nobody can trust. Their
    ``sender`` is \"\". ``joins`` has seen the frames before this one; without it each counts
    with a preamble of its own."""
    if len(packet) < 8 or packet[0]:
        return None
    length = struct.unpack_from("<H", packet, 2)[0]
    body, header = packet[length:], _header(packet)
    if not body:
        return None
    flags = header.get(_FLAGS, b"\0")[0]
    octets = max(size, len(packet)) - length + (0 if flags & _CHECKSUM else 4)
    damaged = bool(flags & _DAMAGED)
    names = len(body) >= 16 and not (damaged and nameless)
    sender = _mac(body[10:16]) if names else ""
    to = _mac(body[4:10]) if len(body) >= 10 and (names or not damaged) else ""
    goes_on = joins is not None and joins.goes_on(header, (sender, to), octets)
    if not names and not nameless:
        return None
    speed = _speed_of(header)
    tuned = bands.channel(struct.unpack_from("<H", header[_TUNED])[0]) if _TUNED in header \
        else None
    managing = not body[0] & 0x0C
    return Frame(at, sender, to, _dbm(header),
                 _beacon(body, tuned) if names and body[0] == _BEACON else None, octets,
                 air_time(header, octets, goes_on), stamp, tuned,
                 speed.width if speed else 20 if header.get(_RATE, b"\0")[0] & 0x7F in _CCK
                 else None, _is_joined(header), bytes(body[:_HEAD if managing else 24])
                 if names or not damaged else b"")


class Pcap:
    """Takes the bytes of dumpcap as they come and gives back whole frames."""

    def __init__(self) -> None:
        self._rest, self._begun = b"", False
        self._parts = 1e6                  # of a second, in which it counts
        self.broken = False                # not what we expect: give up

    def feed(self, data: bytes) -> Iterator[Tuple[bytes, int, float]]:
        """(its first bytes, its real length, when it came) of every whole frame."""
        rest, at = self._rest + data, 0
        if not self._begun:
            if len(rest) < 24:
                self._rest = rest
                return
            at, self._begun = 24, True
            self.broken = rest[:4] not in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") \
                or struct.unpack_from("<I", rest, 20)[0] & 0xFFFF != _RADIOTAP
            self._parts = 1e9 if rest[:1] == b"\x4d" else 1e6
        try:
            while not self.broken and len(rest) - at >= 16:
                second, part, size, real = _RECORD(rest, at)
                if size > 65536:
                    self.broken = True
                elif len(rest) - at < 16 + size:
                    return
                else:
                    begin, at = at + 16, at + 16 + size
                    yield rest[begin:at], real, second + part / self._parts
        finally:                           # also when nobody wants the others any more
            self._rest = rest[at:]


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
        raw: Optional[Callable[[bytes, float, int, float], None]] = None,
        start: Callable[..., subprocess.Popen] = subprocess.Popen,
        mono: Callable[[], float] = time.monotonic) -> None:
    """Hand every frame that ``senders`` send to ``each`` until ``stopping()``; with ``beacons``
    only beacons, of these senders or of everybody; with ``everything`` every frame there is, also
    those that name no sender (:func:`frame`), and with ``beacons`` as well so much of each that
    beacons are whole. ``turn`` is called about four times a second, or more often. ``raw`` gets
    every frame instead, as it came: (its first bytes, when, its real length, the kernel's time).
    ``RuntimeError`` with the reason when the program is missing or ends by itself."""
    args = ["dumpcap", "-i", iface, "-q", "-P", "-s", _BEACON_WHOLE if beacons else _BRIEF,
            *(() if everything else ("-f", _filter(senders, beacons))), "-w", "-"]
    try:
        proc = start(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                     stderr=subprocess.PIPE)
    except OSError as e:
        raise RuntimeError(f"dumpcap cannot be started: {e.strerror or e}") from e
    pcap, joins, why = Pcap(), Joins(), ""
    try:
        while not stopping():
            if select.select([proc.stdout], [], [], 0.25)[0]:
                data = os.read(proc.stdout.fileno(), 65536)
                if not data:
                    why = "dumpcap ended by itself"
                    break
                now = mono()
                for packet, size, stamp in pcap.feed(data):
                    if raw is not None:
                        raw(packet, now, size, stamp)
                        continue
                    found = frame(packet, now, size, stamp, everything, joins)
                    if found:
                        each(found)
                if pcap.broken:
                    why = "the adapter does not deliver radio frames"
                    break
                if raw is not None and len(data) < _MUCH:
                    time.sleep(_REST)      # else it would wake up for every single frame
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


__all__: Tuple[str, ...] = ("Beacon", "Frame", "Glance", "beacon_of", "glance", "tap")
