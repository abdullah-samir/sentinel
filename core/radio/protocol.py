# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The lines that the addition to the board's firmware sends, and the commands it takes.

The addition only listens. It reports itself with ``guard_status`` and never gets a command
before it has: a firmware without it would answer ``guard`` with an error.

Whatever is in these lines came from the air, where anybody can say anything, so
:func:`parse` believes nothing: a field of the wrong kind, an absurd number or a broken
address is dropped, and a line that makes no sense at all is None. Addresses are upper case
with colons, strengths are dBm.
"""
from __future__ import annotations

import base64
import binascii
import math
from dataclasses import dataclass
from typing import Any, List, Optional, Tuple, Union

from core.oui import mac_key

DLT_RAW = 105                      # what core.deauth.judge calls a frame without a radio header
STATIONS_MAX, POINTS_MAX, FRAMES_MAX = 64, 16, 64
LINES_MAX, CARRIERS = 256, 52      # devices whose waves are measured, numbers in one shape
BEAMS_MAX = 3                      # lines that get more samples than the others
_FRAME_BYTES = 64                  # the addition sends the first 26 to 38 bytes of a frame

VERSION = 1                        # of these lines; an addition with another one is not used


# --------------------------------------------------------------------------- #
# cleaning
# --------------------------------------------------------------------------- #
def text(value: Any, limit: int = 32) -> str:
    """One line of printable text. Network names can hold anything."""
    if not isinstance(value, str):
        return ""
    return " ".join("".join(c if c.isprintable() else " " for c in value).split())[:limit]


def address(value: Any) -> str:
    """A device's hardware address, "" for none (groups and all zeros are no device)."""
    mac = mac_key(value) if isinstance(value, str) else ""
    return "" if not mac or int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00" else mac


def whole(value: Any, low: int = 0, high: int = 2 ** 53) -> Optional[int]:
    """A whole number within these limits, else None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        n = int(value)
    except (ValueError, OverflowError):
        return None
    return n if low <= n <= high else None


def strength(value: Any) -> Optional[int]:
    """dBm; 0 and values near it are what a chip says that has measured nothing."""
    return whole(value, -110, -5)


def channel(value: Any) -> Optional[int]:
    return whole(value, 1, 14)


def degrees(value: Any) -> Optional[int]:
    """Degrees Celsius inside the board's chip, within what its sensor can measure."""
    return whole(value, -40, 125)


# --------------------------------------------------------------------------- #
# the lines
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Status:
    """The addition is there, and what it is doing."""
    on: bool = False
    channel: Optional[int] = None
    uptime_ms: int = 0
    seen: int = 0                          # frames it looked at since its start
    lost: int = 0                          # ... and those it could not take
    track: str = ""                        # the address it follows
    motion: bool = False
    csi: bool = False                      # can it measure the shape of the waves?
    free: Optional[int] = None             # bytes of memory
    version: int = 1
    why: str = ""                          # why it is off by itself: "memory", "crashed" ...
    trial: bool = False                    # the program is new and still on trial: any restart
    #                                        brings the old one back, so leave it alone
    temp: Optional[int] = None             # degrees C inside the board's chip
    waves: Optional[bool] = None           # does it measure the waves of all devices now? None:
    #                                        this addition cannot
    boot: str = ""                         # why the board started last: "power", "watchdog" ...
    rest: Optional[int] = None             # seconds for which it refuses waves after a crash

    @property
    def fallen(self) -> bool:
        """Does it refuse waves now, only because the board has fallen?"""
        return not self.csi and self.boot in ("crash", "watchdog")


@dataclass(frozen=True)
class Station:
    """One device that was heard in the last minutes."""
    mac: str
    ap: bool = False
    rssi: Optional[int] = None
    channel: Optional[int] = None
    bssid: str = ""                        # the access point it talks to
    ssid: str = ""
    open: Optional[bool] = None            # an access point without encryption
    frames: Optional[int] = None           # it sent since the last roster
    data: Optional[int] = None             # ... of them encrypted: it is really connected
    to: Optional[int] = None               # an access point sent to it since the last roster
    ago: Optional[int] = None              # seconds since its last frame; a row stays for
    #                                        five minutes, so a row alone means nothing
    probes: Optional[int] = None           # how many of its frames only looked for a Wi-Fi


@dataclass(frozen=True)
class Roster:
    stations: Tuple[Station, ...] = ()
    part: int = 0
    of: int = 1
    uptime_ms: int = 0
    more: int = 0                          # devices for which the board had no room


@dataclass(frozen=True)
class Count:
    """How many frames of each kind were heard in ``ms`` milliseconds. None: the board did
    not say, which is not the same as none."""
    ms: int
    channel: Optional[int] = None
    mgmt: Optional[int] = None
    data: Optional[int] = None
    ctrl: Optional[int] = None
    bytes: Optional[int] = None
    beacon: Optional[int] = None
    retry: Optional[int] = None
    deauth: Optional[int] = None
    disassoc: Optional[int] = None
    auth: Optional[int] = None
    assoc: Optional[int] = None
    rts: Optional[int] = None
    cts: Optional[int] = None
    nav_ms: Optional[int] = None           # time that RTS and CTS frames reserved ...
    nav_max: Optional[int] = None          # ... and the longest single one, in microseconds
    uptime_ms: int = 0
    temp: Optional[int] = None             # degrees C inside the board's chip

    @property
    def frames(self) -> int:
        return sum(n or 0 for n in (self.mgmt, self.data, self.ctrl))


@dataclass(frozen=True)
class Live:
    """What was heard in the last tenth of a second. Ten of these lines come every second for a
    while after the command ``quick``: somebody looks at a picture that moves."""
    ms: int
    mgmt: int = 0
    data: int = 0
    ctrl: int = 0
    bytes: int = 0
    kicks: int = 0                         # disconnect frames among them
    uptime_ms: int = 0

    @property
    def frames(self) -> int:
        return self.mgmt + self.data + self.ctrl


@dataclass(frozen=True)
class Beacon:
    """One access point on the channel: its beacons heard, and those it must have sent."""
    bssid: str
    ssid: str = ""
    rssi: Optional[int] = None
    heard: int = 0                         # 0: it was heard before and is silent now
    wanted: Optional[int] = None           # by its own clock, which anybody can forge: count
    #                                        with core.radio.beacons instead
    interval: int = 100                    # in units of 1.024 ms
    number: Optional[int] = None           # of its latest beacon, 0 to 4095
    clock_us: Optional[int] = None         # its own clock in that beacon ...
    at_ms: Optional[int] = None            # ... and the board's uptime when it came
    jumps: Optional[int] = None            # how often that clock jumped since the last line


@dataclass(frozen=True)
class Beacons:
    points: Tuple[Beacon, ...] = ()
    channel: Optional[int] = None
    uptime_ms: int = 0
    more: int = 0                          # known access points that are not in this line
    part: int = 0                          # a round can come in several lines, all with the
    of: int = 1                            # same uptime


@dataclass(frozen=True)
class Proof:
    """Frames that the board kept: beacons and disconnect messages, without contents."""
    id: int
    part: int = 0
    of: int = 1
    why: str = ""
    uptime_ms: int = 0
    # (seconds since the board's start, dBm, DLT_RAW, the first bytes): what judge() takes
    rows: Tuple[Tuple[float, Optional[int], int, bytes], ...] = ()


@dataclass(frozen=True)
class Track:
    """What the followed address sent in the last ``ms`` milliseconds."""
    mac: str
    ms: int = 200
    frames: int = 0
    rssi: Optional[int] = None             # the median
    best: Optional[int] = None


@dataclass(frozen=True)
class Motion:
    """How much the shape of one access point's waves changed, 0 to 1000. A line comes four
    times a second, also when nothing could be measured (``samples`` 0: then the score says
    nothing)."""
    score: int
    samples: int = 0                       # since the last line
    bssid: str = ""                        # whose waves
    rssi: Optional[int] = None
    uptime_ms: int = 0


@dataclass(frozen=True)
class Speed:
    """The speed of the serial line from now on; ``core.radio.cable`` minds it."""
    baud: int
    uptime_ms: int = 0


@dataclass(frozen=True)
class Blocks:
    """Since the board's start: how often the chip handed over a block that is shorter than the wave its head
    announces. The Wi-Fi library falls over each of them, so the addition gives them back first. ``odd``: of
    another length than the frame in them says; these went through."""
    short: int = 0
    odd: int = 0
    uptime_ms: int = 0


@dataclass(frozen=True)
class Wave:
    """One device's waves in the last second, by the number that the board gave it."""
    number: int
    score: int
    samples: int = 0                       # since the last line
    rssi: Optional[int] = None


@dataclass(frozen=True)
class Waves:
    """Four times a second: how much the waves of every device changed."""
    rows: Tuple[Wave, ...] = ()
    uptime_ms: int = 0


@dataclass(frozen=True)
class Sender:
    """Who has which number. Of devices of other networks the board keeps the address to itself:
    ``mac`` is "" for them."""
    number: int
    mac: str = ""
    point: Optional[int] = None            # the number of its access point
    own: bool = False                      # that access point is one of ours (``guard own``)

    @property
    def ap(self) -> bool:
        """It is an access point itself."""
        return self.point == self.number


@dataclass(frozen=True)
class Who:
    """Everybody whose waves are measured, or a part of them: a long list comes in several
    lines."""
    rows: Tuple[Sender, ...] = ()


@dataclass(frozen=True)
class Raw:
    """The waves exactly as the chip measured them, nothing divided and nothing rounded. How the
    board knew the sender: "t" by its own address, "r" an access point's receipt, "d" a device's
    receipt. "n": a receipt that it could not name; the number is that of the access point which
    got it, below 0: -1 is number 0, -2 is number 1. Whose these are: ``signals/whose.py``.

    The 104 bytes are 52 pairs of signed numbers, of the carriers -26 to -1 and then 1 to 26: first
    the imaginary part and then the real one, as the chip gives them. The two gains are what the
    receiver had set for this frame, in steps of the chip's own. The rate says how the frame was
    sent: 0 to 15 the chip's number of an old speed, 16 to 23 the eight of 802.11n; a sender may
    use another power for each. None: not known."""
    # (tenths of a ms before ``uptime_ms`` by the clock of the radio, number, "t"/"r"/"d"/"n", dBm,
    #  gain of the amplifier, gain of the transform, rate, 104 bytes)
    rows: Tuple[Tuple[int, int, str, Optional[int], Optional[int], Optional[int], Optional[int],
                      bytes], ...] = ()
    uptime_ms: int = 0


@dataclass(frozen=True)
class Shapes:
    """The waves for those who want only the shape: the strengths of 52 carriers, one byte each,
    their mean is 80. An addition of today sends them raw; then the shapes are made here, exactly
    as the board made them before, and ``raw`` holds what they were made of. Waves without a name
    are only in ``raw``."""
    # (ms before ``uptime_ms``, number, "t"/"r"/"d", dBm, 52 bytes)
    rows: Tuple[Tuple[int, int, str, Optional[int], bytes], ...] = ()
    uptime_ms: int = 0
    raw: Optional[Raw] = None


Line = Union[Status, Roster, Count, Live, Beacons, Proof, Track, Motion, Speed, Waves, Who,
             Shapes, Blocks]


def _n(frame: dict, key: str) -> int:
    return whole(frame.get(key)) or 0


def _parts(frame: dict) -> Tuple[int, int]:
    of = whole(frame.get("of"), 1, 64) or 1
    return min(whole(frame.get("part"), 0, 63) or 0, of - 1), of


def _dicts(value: Any, limit: int) -> List[dict]:
    return [v for v in value[:limit] if isinstance(v, dict)] if isinstance(value, list) else []


def _status(f: dict) -> Status:
    return Status(on=f.get("on") is True, channel=channel(f.get("ch")), uptime_ms=_n(f, "up"),
                  seen=_n(f, "seen"), lost=_n(f, "lost"), track=address(f.get("track")),
                  motion=f.get("motion") is True, csi=f.get("csi") is True,
                  free=whole(f.get("free")), version=whole(f.get("v"), 1, 1000) or 1,
                  why=text(f.get("why"), 16), trial=f.get("trial") is True,
                  temp=degrees(f.get("temp")),
                  waves=f["waves"] if isinstance(f.get("waves"), bool) else None,
                  boot=text(f.get("boot"), 16), rest=whole(f.get("rest"), 1, 3600))


def _station(s: dict) -> Optional[Station]:
    mac = address(s.get("mac"))
    if not mac:
        return None
    ap = s.get("ap") is True
    return Station(mac, ap, strength(s.get("rssi")), channel(s.get("channel")),
                   address(s.get("bssid")), text(s.get("ssid")),
                   s["open"] if ap and isinstance(s.get("open"), bool) else None,
                   *(whole(s.get(k), 0, 10 ** 7) for k in ("n", "d", "to")),
                   whole(s.get("ago"), 0, 86400), whole(s.get("p"), 0, 10 ** 7))


def _roster(f: dict) -> Roster:
    part, of = _parts(f)
    rows = (_station(s) for s in _dicts(f.get("stations"), STATIONS_MAX))
    return Roster(tuple(s for s in rows if s), part, of, _n(f, "uptime_ms") or _n(f, "up"),
                  _n(f, "more"))


def _count(f: dict) -> Optional[Count]:
    ms = whole(f.get("ms"), 100, 600_000)
    names = ("mgmt", "data", "ctrl", "bytes", "beacon", "retry", "deauth", "disassoc", "auth",
             "assoc", "rts", "cts", "nav_ms", "nav_max")
    return Count(ms, channel(f.get("ch")), **{n: whole(f.get(n)) for n in names},
                 uptime_ms=_n(f, "up"), temp=degrees(f.get("temp"))) if ms else None


def _live(f: dict) -> Optional[Live]:
    ms = whole(f.get("ms"), 10, 10_000)
    return Live(ms, *(whole(f.get(k), 0, 10 ** 8) or 0 for k in ("m", "d", "c", "b", "k")),
                _n(f, "up")) if ms else None


def _beacon(a: dict) -> Optional[Beacon]:
    bssid = address(a.get("b"))
    if not bssid:
        return None
    clock = a.get("tsf")
    if isinstance(clock, str) and clock.isascii() and clock.isdigit() and len(clock) <= 20:
        clock = int(clock)
    return Beacon(bssid, text(a.get("ssid")), strength(a.get("rssi")),
                  whole(a.get("n"), 0, 100_000) or 0, whole(a.get("want"), 0, 100_000),
                  whole(a.get("iv"), 1, 65535) or 100, whole(a.get("seq"), 0, 4095),
                  clock if isinstance(clock, int) and not isinstance(clock, bool)
                  and 0 <= clock < 2 ** 64 else None, whole(a.get("at")),
                  whole(a.get("jumps"), 0, 100_000))


def _beacons(f: dict) -> Beacons:
    points = (_beacon(a) for a in _dicts(f.get("aps"), POINTS_MAX))
    return Beacons(tuple(p for p in points if p), channel(f.get("ch")), _n(f, "up"),
                   _n(f, "more"), *_parts(f))


def _proof(f: dict) -> Optional[Proof]:
    number = whole(f.get("id"))
    rows, frames = [], f.get("frames")
    for row in frames[:FRAMES_MAX] if isinstance(frames, list) else ():
        if not isinstance(row, list) or len(row) != 3 or not isinstance(row[2], str):
            continue
        at = whole(row[0])
        try:
            raw = bytes.fromhex(row[2][:2 * _FRAME_BYTES])
        except ValueError:
            continue
        if at is not None and len(raw) >= 24:
            rows.append((at / 1000, strength(row[1]), DLT_RAW, raw))
    part, of = _parts(f)
    return None if number is None else Proof(number, part, of, text(f.get("why"), 16),
                                             _n(f, "up"), tuple(rows))


def _track(f: dict) -> Optional[Track]:
    mac = address(f.get("m"))
    return Track(mac, whole(f.get("ms"), 1, 600_000) or 200, whole(f.get("n"), 0, 100_000) or 0,
                 strength(f.get("rssi")), strength(f.get("max"))) if mac else None


def _motion(f: dict) -> Optional[Motion]:
    score = whole(f.get("score"), 0, 1000)
    return None if score is None else Motion(score, whole(f.get("n"), 0, 100_000) or 0,
                                             address(f.get("b")), strength(f.get("rssi")),
                                             _n(f, "up"))


def _speed(f: dict) -> Optional[Speed]:
    baud = whole(f.get("baud"), 9600, 5_000_000)
    return Speed(baud, _n(f, "up")) if baud else None


def _blocks(f: dict) -> Blocks:
    return Blocks(_n(f, "short"), _n(f, "odd"), _n(f, "up"))


def _lists(value: Any, length: int, limit: int = LINES_MAX) -> List[list]:
    return [v for v in value[:limit] if isinstance(v, list) and len(v) == length] \
        if isinstance(value, list) else []


def _waves(f: dict) -> Waves:
    rows = []
    for number, score, n, rssi in _lists(f.get("l"), 4):
        number, score = whole(number, 0, 255), whole(score, 0, 1000)
        if number is not None and score is not None:
            rows.append(Wave(number, score, whole(n, 0, 10_000) or 0, strength(rssi)))
    return Waves(tuple(rows), _n(f, "up"))


def _who(f: dict) -> Who:
    rows = (Sender(whole(number, 0, 255), address(mac), whole(point, 0, 255), own in (1, True))
            for number, mac, point, own in _lists(f.get("l"), 4))
    return Who(tuple(r for r in rows if r.number is not None))


def _bytes(value: Any, many: int) -> Optional[bytes]:
    """So many bytes out of a text in base64, else None."""
    try:
        out = base64.b64decode(value, validate=True) if isinstance(value, str) else b""
    except (binascii.Error, ValueError):
        return None
    return out if len(out) == many else None


def _how(value: Any) -> str:
    return value if value in ("t", "r", "d") else ""


def _shapes(f: dict) -> Shapes:
    rows = []
    for ago, number, how, rssi, shape in _lists(f.get("w"), 5):
        ago, number, shape = whole(ago, 0, 60_000), whole(number, 0, 255), _bytes(shape, CARRIERS)
        if ago is not None and number is not None and shape is not None:
            rows.append((ago, number, _how(how), strength(rssi), shape))
    return Shapes(tuple(rows), _n(f, "up"))


_SQUARES = tuple((b - 256 if b > 127 else b) ** 2 for b in range(256))


def shape_of(iq: bytes) -> bytes:
    """The strength of each carrier divided by the mean of all, 80 = 1.0: that takes out distance,
    gain and power. In whole numbers and step by step as ``shape_of`` on the board."""
    v = [_SQUARES[b] for b in iq]
    a = [math.isqrt(x + y << 16) if x + y < 32768 else 46341         # in 1/256
         for x, y in zip(v[::2], v[1::2])]
    total = sum(a)
    if not total:
        return bytes(CARRIERS)
    half = total // 2
    return bytes([min((n * (CARRIERS * 80) + half) // total, 255) for n in a])


def _raw(f: dict) -> Shapes:
    """With the rate in each row, or without it as in the first plan."""
    rows, said = [], f.get("w")
    for row in said[:LINES_MAX] if isinstance(said, list) else ():
        if not isinstance(row, list) or len(row) not in (7, 8):
            continue
        ago, number, how, rssi, agc, fft, *rate, iq = row
        ago, iq = whole(ago, 0, 600_000), _bytes(iq, 2 * CARRIERS)
        number = whole(number, -256, -1) if how == "n" else whole(number, 0, 255)
        if ago is not None and number is not None and iq is not None:
            rows.append((ago, number, "n" if number < 0 else _how(how), strength(rssi), whole(agc, 0, 255),
                         whole(fft, -128, 127), whole(rate[0], 0, 23) if rate else None, iq))
    up = _n(f, "up")
    return Shapes(tuple((ago // 10, number, how, rssi, shape_of(iq))
                        for ago, number, how, rssi, *_, iq in rows if number >= 0), up,
                  Raw(tuple(rows), up))


KINDS = {"guard_status": _status, "wifi_roster": _roster, "guard_count": _count,
         "guard_live": _live, "guard_beacons": _beacons, "guard_proof": _proof,
         "guard_track": _track, "guard_motion": _motion, "guard_line": _speed,
         "guard_lines": _waves, "guard_who": _who, "guard_shape": _shapes, "guard_raw": _raw,
         "guard_blocks": _blocks}


def parse(frame: Any) -> Optional[Line]:
    """The line of the addition in this frame, None for every other one. Never raises."""
    reader = KINDS.get(frame.get("t")) if isinstance(frame, dict) \
        and isinstance(frame.get("t"), str) else None
    return reader(frame) if reader else None


# --------------------------------------------------------------------------- #
# the commands
# --------------------------------------------------------------------------- #
_NUMBERS = frozenset(str(n) for n in range(LINES_MAX))
_STRENGTHS = frozenset(str(-n) for n in range(1, 128))


def command(verb: str, arg: str = "", mac: str = "") -> str:
    """The console line for the addition: ``command("track", mac)``, ``command("motion", "on",
    bssid)``, ``command("waves", "on", "-40")``. ``ValueError`` for anything that is not in the list, so nothing else can ever be
    sent through here."""
    if verb in ("on", "off", "status", "proof", "quick") and not arg and not mac:
        return f"guard {verb}"
    if verb == "motion" and (arg == "off" and not mac or arg == "on" and address(mac)):
        return f"guard motion {arg} {address(mac)}".rstrip()
    if verb == "waves" and arg in ("on", "off") and not mac:
        return f"guard waves {arg}"
    if verb == "waves" and arg == "on" and mac in _STRENGTHS:
        return f"guard waves on {mac}"                 # no nameless receipt above so many dBm
    if verb == "beam" and not mac and _beam(arg):
        return f"guard beam {arg}"                     # more samples of these numbers, for 5 s
    if verb == "own" and not mac and address(arg):
        return f"guard own {address(arg)}"             # an access point of the own network
    if verb == "track" and not mac and (arg == "off" or address(arg)):
        return f"guard track {arg if arg == 'off' else address(arg)}"
    raise ValueError(f"no such command of the addition: {verb!r} {arg!r}")


def _beam(arg: str) -> bool:
    """One to three different numbers of lines with a comma between them."""
    numbers = arg.split(",")
    return len(numbers) <= BEAMS_MAX and len(set(numbers)) == len(numbers) and \
        all(n in _NUMBERS for n in numbers)


def is_command(line: Any) -> bool:
    """Is this one of the lines that :func:`command` makes?"""
    words = line.split(" ") if isinstance(line, str) else []
    if not 2 <= len(words) <= 4 or words[0] != "guard":
        return False
    try:
        return command(*words[1:]) == line
    except ValueError:
        return False
