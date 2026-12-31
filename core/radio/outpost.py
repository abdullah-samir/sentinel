# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An extra ear of the radar and the box: the language that they speak.

An ear is a small board in another room (deploy/ear/README.md). It is in the home's Wi-Fi like
every other device, hears the same frames as the box's own board, and sends the waves that it
measured in small packets (UDP). This file is only the language: bytes in, words out, without
sockets, threads or clocks. The board's side of it is ``deploy/ear/src/talk.h``. Both are tested
with the same examples (``tests/fixtures/radio/ear/packets.json``).

Every packet has a head, a body and a signature by a key that only the box and this one ear
have (HMAC-SHA256, its first 16 bytes). Signed, not hidden: whoever is in the home's Wi-Fi can read
it, but nobody else can speak for an ear or for the box. The signature covers the way, too ("e" from
the ear, "b" from the box), so nobody can send a packet back to where it came from.

A talk is two numbers by chance, one from each side, and a count that only grows. So a packet that
somebody has recorded is worth nothing later, and neither side has to remember anything over a
restart. The ear says hello with its own number and 0 for the box's; the box answers with both.

All numbers are little-endian. Kinds in small letters come from the ear, in capitals from the box.
"""
from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple, Union

PORT = 5599                                # of both sides (UDP)
LANGUAGE = 1
MARK, TAG = b"SE", 16                      # how a packet begins; bytes of the signature
HEAD = struct.Struct("<2sBcIIII")          # mark, language, kind, ear, its number, the box's, count
PACKET_MAX = 1400                          # never cut in two on the way
BODY_MAX = PACKET_MAX - HEAD.size - TAG
KEY_BYTES = 32
IQ_BYTES = 104                             # 52 carriers from -26 to 26: imaginary, real part

HELLO, STATE, WAVES, GIVE = b"h", b"s", b"w", b"g"                       # from the ear
WELCOME, WHO, LIST, RATE, UPDATE, PIECE, FORGET = b"W", b"Q", b"L", b"R", b"U", b"P", b"F"
FROM_EAR, FROM_BOX = b"e", b"b"

# Why an ear began: power, a new program, its program fell, it hung, the Wi-Fi stayed away, other.
REASONS = ("power", "update", "fell", "hung", "alone", "other")
# How a wave was recognised, as the box's board says it: the frame names its sender; a receipt of an
# access point; a receipt of a device; a receipt for an access point from nobody knows whom.
HOWS = ("t", "r", "d", "n")
POINT, DEVICE = 1, 2                       # kinds in the list: an own access point, a device

_STATE = struct.Struct("<HBB6s6sBbIHIIIIHIBb")
_WAVES = struct.Struct("<IQIIHB")
_WAVE = struct.Struct(f"<IHBbBbB{IQ_BYTES}s")
_LIST, _ENTRY = struct.Struct("<IBBB"), struct.Struct("<HB6s")
_RATE = struct.Struct("<BHBB")
_UPDATE = struct.Struct("<HIH32s")
_GIVE = struct.Struct("<HHB")
_PIECE = struct.Struct("<HH")
WAVES_MAX = (BODY_MAX - _WAVES.size) // _WAVE.size                        # in one packet: 11
ENTRIES_MAX = (BODY_MAX - _LIST.size) // _ENTRY.size                      # 150
PIECE_BYTES, GIVE_MAX = 1024, 8            # of a new program; so many pieces are asked for at once
BEAMS_MAX = 3


class Head(NamedTuple):
    kind: bytes
    ear: int                               # which ear: see ear_id()
    its: int                               # the number that the ear has drawn for this talk ...
    ours: int                              # ... and the box; 0: not yet
    count: int                             # grows with every packet of this talk and direction


class State(NamedTuple):
    """How an ear is: with every hello, and every five seconds."""
    program: int                           # its version
    reason: int                            # why it began, a place in REASONS
    slot: int                              # which of its two programs runs; +128: on trial
    mac: bytes                             # its own address in the Wi-Fi
    point: bytes                           # the access point that it is connected to
    channel: int
    rssi: int                              # of that access point, dBm
    up: int                                # seconds since it began
    starts: int                            # how often it has begun since it was set up
    heard: int                             # frames, since it began
    measured: int                          # waves
    sent: int                              # waves that went to the box
    lost: int                              # waves that were left out: no room, no air
    free: int                              # KB of memory
    list: int                              # which list of devices it has; 0: none
    busy: int                              # share of the time that the air is taken, in percent;
    #                                        255: not known
    warm: int                              # degrees; -128: not known


class Wave(NamedTuple):
    at: int                                # the ear's own clock, microseconds, 32 bit
    number: int                            # who, by the list of the box
    how: int                               # a place in HOWS
    rssi: int
    agc: int                               # the two gains of the receiver
    fft: int
    rate: int                              # as the box's board counts speeds
    iq: bytes


class Waves(NamedTuple):
    list: int                              # the list that the numbers belong to
    router: int                            # the access point's clock in its last beacon ...
    router_at: int                         # ... and the ear's own at that moment: with both, every
    #                                        wave can be laid on the one clock that all ears hear
    made: int                              # the ear's clock when it sent this packet
    lost: int                              # waves left out since the packet before
    waves: List[Wave]


class Listed(NamedTuple):
    """A part of the list of whom the ear listens to. All parts have the same version."""
    version: int
    part: int
    parts: int
    entries: List[Tuple[int, int, bytes]]  # number, POINT or DEVICE, address


class Rate(NamedTuple):
    """What it should do now. The box repeats it every five seconds. An ear that has not heard it
    for 30 seconds sends no waves any more, only how it is."""
    on: bool
    most: int                              # waves a second, all together
    step: int                              # milliseconds between two waves of one line, at least
    beams: List[int]                       # up to three numbers with as many waves as there are


class Update(NamedTuple):
    program: int
    size: int
    piece: int                             # bytes in each piece but the last one
    sha256: bytes


class Give(NamedTuple):
    program: int
    first: int
    many: int


class Piece(NamedTuple):
    program: int
    index: int
    data: bytes


Said = Union[State, Waves, Listed, Rate, Update, Give, Piece, None]


def ear_id(key: bytes) -> int:
    """By what the box finds the key of whoever speaks. It tells nothing of the key."""
    return struct.unpack("<I", hashlib.sha256(b"sentinel ear" + key).digest()[:4])[0]


def seal(key: bytes, way: bytes, head: Head, body: bytes = b"") -> bytes:
    if len(body) > BODY_MAX:
        raise ValueError("too long for one packet")
    out = HEAD.pack(MARK, LANGUAGE, *head) + body
    return out + _tag(key, way, out)


def _tag(key: bytes, way: bytes, packet: bytes) -> bytes:
    return hmac.new(key, way + packet, hashlib.sha256).digest()[:TAG]


def head_of(packet: bytes) -> Optional[Head]:
    """Whom it claims to come from. Nothing of it is true before :func:`opened` has said so."""
    if not HEAD.size + TAG <= len(packet) <= PACKET_MAX:
        return None
    mark, language, *rest = HEAD.unpack_from(packet)
    return Head(*rest) if mark == MARK and language == LANGUAGE else None


def opened(key: bytes, way: bytes, packet: bytes) -> Optional[Tuple[Head, bytes]]:
    """Head and body of a packet that was signed with this key; None: it was not."""
    head = head_of(packet)
    if head is None or not hmac.compare_digest(_tag(key, way, packet[:-TAG]), packet[-TAG:]):
        return None
    return head, packet[HEAD.size:-TAG]


# --- the bodies -----------------------------------------------------------------------------
def body(said: Said) -> bytes:
    if said is None:
        return b""
    if isinstance(said, State):
        return _STATE.pack(*said)
    if isinstance(said, Waves):
        if len(said.waves) > WAVES_MAX:
            raise ValueError("too many waves for one packet")
        return _WAVES.pack(*said[:5], len(said.waves)) + b"".join(_WAVE.pack(*w)
                                                                  for w in said.waves)
    if isinstance(said, Listed):
        if len(said.entries) > ENTRIES_MAX:
            raise ValueError("too many devices for one packet")
        return _LIST.pack(*said[:3], len(said.entries)) + b"".join(_ENTRY.pack(*e)
                                                                   for e in said.entries)
    if isinstance(said, Rate):
        beams = said.beams[:BEAMS_MAX]
        return _RATE.pack(said.on, said.most, said.step, len(beams)) + struct.pack(
            f"<{len(beams)}H", *beams)
    if isinstance(said, Update):
        return _UPDATE.pack(*said)
    if isinstance(said, Give):
        return _GIVE.pack(*said)
    if len(said.data) > PIECE_BYTES:
        raise ValueError("too long for a piece")
    return _PIECE.pack(said.program, said.index) + said.data


def read(kind: bytes, b: bytes) -> Said:
    """What a body says. ValueError: it says nothing that belongs to this kind. Even a signed one is
    looked at closely: a program can be wrong, and a stolen ear can say what it likes."""
    try:
        got = _READ[kind](b)
    except (KeyError, struct.error) as e:
        raise ValueError(f"not understood: {e}") from None
    return got


def _state(b: bytes) -> State:
    return State(*_STATE.unpack(b))


def _waves(b: bytes) -> Waves:
    *first, many = _WAVES.unpack_from(b)
    if len(b) != _WAVES.size + many * _WAVE.size:
        raise ValueError("waves of another length")
    waves = [Wave(*x) for x in _WAVE.iter_unpack(b[_WAVES.size:])]
    if any(w.how >= len(HOWS) for w in waves):
        raise ValueError("recognised in no known way")
    return Waves(*first, waves)


def _listed(b: bytes) -> Listed:
    version, part, parts, many = _LIST.unpack_from(b)
    if len(b) != _LIST.size + many * _ENTRY.size or part >= parts or not version:
        raise ValueError("a list of another length")
    return Listed(version, part, parts, list(_ENTRY.iter_unpack(b[_LIST.size:])))


def _rate(b: bytes) -> Rate:
    on, most, step, many = _RATE.unpack_from(b)
    if many > BEAMS_MAX:
        raise ValueError("too many beams")
    return Rate(bool(on), most, step, list(struct.unpack(f"<{many}H", b[_RATE.size:])))


def _piece(b: bytes) -> Piece:
    data = b[_PIECE.size:]
    if not 0 < len(data) <= PIECE_BYTES:
        raise ValueError("a piece of another length")
    return Piece(*_PIECE.unpack_from(b), data)


def _give(b: bytes) -> Give:
    got = Give(*_GIVE.unpack(b))
    if not 0 < got.many <= GIVE_MAX:
        raise ValueError("too many pieces at once")
    return got


def _empty(b: bytes) -> None:
    if b:
        raise ValueError("more than nothing")


_READ: Dict[bytes, Any] = {
    HELLO: _state, STATE: _state, WAVES: _waves, GIVE: _give, WELCOME: _empty, WHO: _empty,
    LIST: _listed, RATE: _rate, UPDATE: lambda b: Update(*_UPDATE.unpack(b)), PIECE: _piece,
    FORGET: _empty}


# --- times -------------------------------------------------------------------------------------
def before(later: int, earlier: int) -> int:
    """Microseconds between two moments of the ear's clock, which begins again after 71 minutes.
    Below 0 when ``earlier`` was the later one."""
    return (later - earlier + 0x80000000) % 0x100000000 - 0x80000000


def by_router(said: Waves, wave: Wave) -> int:
    """The moment of a wave on the access point's clock: the same one for all ears that hear it."""
    return said.router + before(wave.at, said.router_at)


# --- what is written on the board when it is set up ---------------------------------------------
SETTINGS_AT, SETTINGS_BYTES = 0x310000, 4096       # its place in the flash: a sector of its own
_SETTINGS = struct.Struct("<4sHHI32s4sHB32sB64s2s6s")
_SETTINGS_MARK, _SETTINGS_KIND = b"SEAR", 1


class Settings(NamedTuple):
    key: bytes                             # 32 bytes, only for this ear
    box: bytes                             # the box's address, 4 bytes: where it is asked first
    name: bytes                            # of the Wi-Fi, 1 to 32 bytes
    password: bytes                        # 8 to 63 bytes; empty: an open one
    country: bytes                         # two letters
    point: bytes = bytes(6)                # connect only to this access point; zeros: to any
    port: int = PORT


def settings_image(s: Settings) -> bytes:
    """The whole sector: the settings, their check sum, and 0xFF behind them."""
    if len(s.key) != KEY_BYTES or not 1 <= len(s.name) <= 32 or len(s.password) > 64 or \
            len(s.box) != 4 or len(s.country) != 2 or len(s.point) != 6:
        raise ValueError("settings that no ear understands")
    out = _SETTINGS.pack(_SETTINGS_MARK, _SETTINGS_KIND, _SETTINGS.size, ear_id(s.key), s.key,
                         s.box, s.port, len(s.name), s.name, len(s.password), s.password,
                         s.country, s.point)
    return (out + hashlib.sha256(out).digest()).ljust(SETTINGS_BYTES, b"\xff")


def settings_of(sector: bytes) -> Optional[Settings]:
    """The way back, as the board does it. None: nothing is written there, or it is damaged."""
    size = _SETTINGS.size
    if len(sector) < size + 32 or hashlib.sha256(sector[:size]).digest() != sector[size:size + 32]:
        return None
    mark, kind, length, _, key, box, port, n, name, m, password, country, point = \
        _SETTINGS.unpack_from(sector)
    if (mark, kind, length) != (_SETTINGS_MARK, _SETTINGS_KIND, size) or n > 32 or m > 64:
        return None
    return Settings(key, box, name[:n], password[:m], country, point, port)


__all__ = [name for name in dir() if name.isupper() and not name.startswith("_")] + [
    "Give", "Head", "Listed", "Piece", "Rate", "Said", "Settings", "State", "Update", "Wave",
    "Waves", "before", "body", "by_router", "ear_id", "head_of", "opened", "read", "seal",
    "settings_image", "settings_of"]
