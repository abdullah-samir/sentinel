# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Recordings of an air that exists only in the computer, for the emulated board.

Python makes every frame, so it also knows what the addition must say about them
(:class:`Truth`). All addresses are invented: ``00:00:5E:00:53:xx`` is reserved for
documentation, the others say themselves that they are made up.
"""
from __future__ import annotations

import base64
import random
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from typing import Dict, Iterable, List, Optional, Sequence

MGMT, CTRL, DATA, MISC = range(4)
FROM_AP, TO_AP, RETRY, LOCKED = 0x02, 0x01, 0x08, 0x40       # second byte of a frame

ROUTER, NEIGHBOUR, UPSTAIRS = "00:00:5E:00:53:01", "00:00:5E:00:53:A1", "00:00:5E:00:53:B1"
LAMP, CAMERA, LAPTOP = "00:00:5E:00:53:34", "00:00:5E:00:53:40", "00:00:5E:00:53:50"
PI, PHONE, STRANGER = "00:00:5E:00:53:10", "02:00:00:00:20:01", "02:00:00:00:99:01"
EVERYBODY = "FF:FF:FF:FF:FF:FF"


def raw(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", ""))


@dataclass(frozen=True)
class Frame:
    kind: int
    data: bytes                    # without the check sum at the end
    rssi: int = -60
    gap_us: int = 1000             # since the frame before
    length: int = 0                # as announced (0: that of the data); the rest is a pattern
    channel: int = 6
    broken: int = 0                # the chip says: do not trust these bytes
    group: bool = False            # sent in a group
    shape: Optional[int] = None    # carries wave data of this shape
    speed: Optional[int] = None    # the driver's number, 802.11n from 16 on (None: a usual one)
    late_us: int = 0               # its stamp is so much later than its beginning
    spoilt: bool = False           # its wave comes damaged
    by: str = ""                   # who really sent it: only for the truth

    def pack(self) -> bytes:
        size = max(self.length, len(self.data))
        flags = ((1 if self.group else 0) | (2 if self.shape is not None else 0)
                 | (4 if self.spoilt else 0))
        speed = self.speed if self.speed is not None else 11 if self.shape is not None else 0
        head = struct.pack("<IHBbBBBBHHB3x", self.gap_us, min(size + 4, 4095), self.kind,
                           self.rssi, self.channel, self.broken, flags, self.shape or 0,
                           len(self.data), self.late_us, speed)
        return head + self.data + b"\0" * (-len(self.data) % 4)


def tape(frames: Sequence[Frame]) -> bytes:
    body = b"".join(f.pack() for f in frames)
    return b"AIR1" + struct.pack("<II", len(frames), len(body)) + body


# --------------------------------------------------------------------------- #
# single frames
# --------------------------------------------------------------------------- #
def _head(first: int, second: int, to: str, by: str, third: str, number: int,
          duration: int = 0) -> bytes:
    return (struct.pack("<BBH", first, second, duration) + raw(to) + raw(by) + raw(third)
            + struct.pack("<H", (number & 0xFFF) << 4))


def beacon(ap: str, name: bytes, number: int, clock_us: int, interval: int = 100,
           channel: int = 6, locked: bool = True, answer_to: str = "", **more) -> Frame:
    """A beacon, or with ``answer_to`` the answer to a probe request."""
    fields = (bytes([0, len(name)]) + name + bytes([1, 4, 0x82, 0x84, 0x8B, 0x96])
              + bytes([3, 1, channel])
              + (bytes.fromhex("30140100000fac040100000fac040100000fac020000") if locked else b""))
    first = 0x50 if answer_to else 0x80
    return Frame(MGMT, _head(first, 0, answer_to or EVERYBODY, ap, ap, number)
                 + struct.pack("<QHH", clock_us & (2 ** 64 - 1), interval, 0x11 if locked else 1)
                 + fields, **more)


def data(by: str, to: str, ap: str, number: int, flags: int = LOCKED, size: int = 200,
         **more) -> Frame:
    """A data frame with quality of service: from the access point, or to it."""
    head = _head(0x88, flags | FROM_AP, to, ap, by, number) if by == ap \
        else _head(0x88, flags | TO_AP, ap, by, to, number)
    return Frame(DATA, head + b"\0\0", length=max(size, 26), **more)


def idle(by: str, ap: str, number: int, **more) -> Frame:
    """"I am asleep": a data frame without data, never encrypted."""
    return Frame(DATA, _head(0x48, TO_AP | 0x10, ap, by, ap, number), **more)


def probe(by: str, number: int, **more) -> Frame:
    return Frame(MGMT, _head(0x40, 0, EVERYBODY, by, EVERYBODY, number) + b"\0\0", **more)


def kick(by: str, to: str, ap: str, number: int, reason: int = 7, leave: bool = False,
         flags: int = 0, **more) -> Frame:
    """A disconnect frame (deauthentication, or with ``leave`` disassociation)."""
    return Frame(MGMT, _head(0xA0 if leave else 0xC0, flags, to, by, ap, number)
                 + struct.pack("<H", reason), **more)


def join(by: str, ap: str, number: int, kind: str = "auth", **more) -> Frame:
    first = {"auth": 0xB0, "assoc": 0x00}[kind]
    return Frame(MGMT, _head(first, 0, ap, by, ap, number) + b"\0" * 6, **more)


def rts(by: str, to: str, us: int, **more) -> Frame:
    return Frame(CTRL, struct.pack("<BBH", 0xB4, 0, us) + raw(to) + raw(by), **more)


def cts(to: str, us: int, **more) -> Frame:
    return Frame(CTRL, struct.pack("<BBH", 0xC4, 0, us) + raw(to), **more)


def ack(to: str, **more) -> Frame:
    return Frame(CTRL, struct.pack("<BBH", 0xD4, 0, 0) + raw(to), **more)


def block_ack(by: str, to: str, ask: bool = False, **more) -> Frame:
    return Frame(CTRL, struct.pack("<BBH", 0x84 if ask else 0x94, 0, 0) + raw(to) + raw(by)
                 + b"\x05\0\0\0" + (b"" if ask else b"\0" * 8), **more)


def wake(by: str, ap: str, **more) -> Frame:
    """PS-Poll: "I am awake, send what you have for me"."""
    return Frame(CTRL, struct.pack("<BBH", 0xA4, 0, 0xC001) + raw(ap) + raw(by), **more)


def unreadable(length: int, **more) -> Frame:
    """The chip only says that something was there; not one byte of it exists."""
    return Frame(MISC, b"", length=length, **more)


# --------------------------------------------------------------------------- #
# scenes
# --------------------------------------------------------------------------- #
@dataclass
class Point:
    mac: str
    name: bytes
    rssi: int
    channel: int = 6
    locked: bool = True
    clock_us: int = 0              # of its clock at the start of the recording
    lose: float = 0.0              # share of its beacons that the board does not hear
    number: int = 0


@dataclass
class Device:
    mac: str
    ap: str
    rssi: int
    rate: float                    # frames a second it sends
    back: float = 0.0              # ... and gets
    number: int = 0


POINTS = (Point(ROUTER, b"Lab-WiFi", -53, clock_us=5_000_000_000, lose=.05),
          Point(NEIGHBOUR, 'Next "door" \\ é'.encode(), -78, clock_us=77_000_000, lose=.2),
          Point(UPSTAIRS, b"Upstairs\n\x07\xff", -88, channel=5, locked=False, lose=.5))
DEVICES = (Device(PI, ROUTER, -20, 20, 20), Device(CAMERA, ROUTER, -67, 25, 5),
           Device(LAPTOP, ROUTER, -58, 10, 12), Device(LAMP, ROUTER, -72, .5, .5),
           Device(PHONE, ROUTER, -61, 4, 4), Device(STRANGER, NEIGHBOUR, -81, 3, 0))


def home(seconds: float = 40.0, seed: int = 7, kicks: bool = True,
         moving: bool = False) -> List[Frame]:
    """An ordinary evening, with the right times between the frames. ``kicks``: the router
    sends disconnect frames now and then, as many do. ``moving``: the waves of the router change
    their shape from the middle on."""
    chance = random.Random(seed)
    points = {p.mac: replace(p) for p in POINTS}
    events: List[tuple] = []
    for p in points.values():
        first = p.clock_us // 102_400 + 1
        for k in range(int(seconds * 1e6 / 102_400)):
            clock = (first + k) * 102_400
            events.append((clock - p.clock_us, 0, "beacon", p.mac, clock + chance.randrange(40)))
    for d in DEVICES:
        for rate, what in ((d.rate, "up"), (d.back, "down")):
            for _ in range(int(rate * seconds)):
                events.append((chance.uniform(0, seconds * 1e6), 1, what, d.mac, 0))
    for _ in range(int(3 * seconds)):
        events.append((chance.uniform(0, seconds * 1e6), 2, "ctrl", "", 0))
    if kicks:
        for k in range(12):
            events.append((seconds * 4e5 + k * 90_000, 3, "kick", ROUTER, k))
    events.sort()
    devices = {d.mac: replace(d) for d in DEVICES}
    out: List[Frame] = []
    last = 0.0
    for at, _, what, mac, extra in events:
        gap = max(1, int(at - last))
        shape = 0
        if moving and at > seconds * 5e5:
            shape = chance.randrange(12)
        made: List[Frame] = []
        if what == "beacon":
            p = points[mac]
            p.number += 1
            if chance.random() >= p.lose:
                made = [beacon(p.mac, p.name, p.number, extra, channel=p.channel, locked=p.locked,
                               rssi=p.rssi + chance.randrange(-2, 3))]
        elif what == "up":
            d = devices[mac]
            d.number += 1
            roll = chance.random()
            common = {"rssi": d.rssi + chance.randrange(-3, 4)}
            if d.mac == STRANGER and roll < .3:
                made = [probe(d.mac, d.number, **common)]
            elif roll < .1:
                made = [idle(d.mac, d.ap, d.number, **common)]
            else:
                made = [data(d.mac, PI, d.ap, d.number, LOCKED | (RETRY if roll > .9 else 0),
                             chance.choice((60, 300, 1500)), group=roll > .6, **common)]
        elif what == "down":
            d, p = devices[mac], points[devices[mac].ap]
            p.number += 1
            made = [data(p.mac, d.mac, p.mac, p.number, size=chance.choice((60, 1500)),
                         rssi=p.rssi, shape=shape)]
        elif what == "ctrl":
            d = devices[chance.choice(list(devices))]
            made = [chance.choice((
                rts(d.mac, d.ap, chance.randrange(100, 3000), rssi=d.rssi),
                cts(d.mac, chance.randrange(100, 2000), rssi=-50),
                ack(d.mac, rssi=-53, shape=shape), ack(d.mac, rssi=-53, shape=shape),
                block_ack(d.mac, d.ap, rssi=d.rssi), block_ack(d.mac, d.ap, True, rssi=d.rssi),
                wake(d.mac, d.ap, rssi=d.rssi)))]
        else:
            p = points[mac]
            p.number += 1
            made = [kick(p.mac, PHONE if extra % 3 else EVERYBODY, p.mac, p.number, rssi=p.rssi,
                         leave=extra == 5)]
        for f in made:
            out.append(replace(f, gap_us=gap))
            last = at
    return out


# --------------------------------------------------------------------------- #
# the waves of everybody
# --------------------------------------------------------------------------- #
# Half megabits a second, by the driver's number: the old speeds with waves, then 802.11n.
_OLD = {8: 96, 9: 48, 10: 24, 11: 12, 12: 108, 13: 72, 14: 36, 15: 18}
_NEW = (13, 26, 39, 52, 78, 104, 117, 130)
SENDERS = (ROUTER, PI, CAMERA, LAPTOP, LAMP, PHONE, NEIGHBOUR, STRANGER, UPSTAIRS)
MOVES = 4                          # shapes of each sender: somebody moves beside him


def time_on_air(f: Frame) -> int:
    """Microseconds, from the standard's own words: a head, then whole symbols of 4 (22 bits more
    than the frame has); a frame of 1 Mbit/s: 192, then 8 for each byte."""
    size = max(f.length, len(f.data)) + 4
    speed = f.speed or 0
    if speed < 8:
        return 192 + 8 * size
    bits, head = (_NEW[speed - 16] * 2, 36) if speed >= 16 else (_OLD[speed] * 2, 20)
    return head + 4 * -(-(22 + 8 * size) // bits)


def everybody(seconds: float = 30.0, seed: int = 21, asked: float = 45, ends: bool = False,
              moving: Sequence[str] = (), unread: float = 0.1) -> List[Frame]:
    """The Pi asks every device of the own network in turn, ``asked`` times a second in all, and a
    neighbour lives his own life on the same channel. Between the frames lie the pauses that the
    rules of Wi-Fi ask for: a receipt begins 16 microseconds after its frame. What router and Pi say
    to each other is too fast for the board, of the rest it misses the share ``unread``. Every wave
    has the shape of the one who really sent it. ``ends``: the chip stamps a frame at its end."""
    chance = random.Random(seed)
    points = {p.mac: replace(p) for p in POINTS}
    devices = [d for d in DEVICES if d.mac not in (PI, STRANGER)]
    out: List[Frame] = []
    now = last = 1000.0
    number = 0

    def send(by: str, frame: Frame, speed: int, pause: float, read: bool = True) -> None:
        nonlocal now, last
        now += pause
        wave = speed >= 8
        base = SENDERS.index(by) * MOVES
        shape = base + (chance.randrange(MOVES) if by in moving else 0)
        strength = {m.mac: m.rssi for m in (*POINTS, *DEVICES)}[by]
        f = replace(frame, speed=speed, by=by, shape=shape if wave else None,
                    rssi=strength + chance.randrange(-1, 2))
        air = time_on_air(f)
        if read and chance.random() >= unread:
            out.append(replace(f, gap_us=max(1, round(now) - round(last)),
                               late_us=air if ends else 0))
            last = now
        now += air

    def talk(by: str, to: str, ap: str, size: int, speed: int, read: bool = True) -> None:
        """One frame of data and its receipt, or up to three times when the receipt gets lost."""
        nonlocal number
        number += 1
        for k in range(3):
            send(by, data(by, to, ap, number, LOCKED | (RETRY if k else 0), size), speed,
                 28 + 9 * chance.randrange(16) if not k else 73 + 9 * chance.randrange(32), read)
            if chance.random() >= .05:
                send(to if by == ap else ap, ack(by), 9, 16)
                return

    def speak() -> int:
        return chance.choice((9, 11, 13, 19, 23))

    due = [(p.clock_us // 102_400 + 1) * 102_400 - p.clock_us for p in points.values()]
    question = stranger = 0.0
    turn = 0
    while now < seconds * 1e6:
        for k, p in enumerate(points.values()):
            if now >= due[k]:
                p.number += 1
                send(p.mac, beacon(p.mac, p.name, p.number, p.clock_us + due[k], channel=p.channel,
                                   locked=p.locked), 0, 28)
                due[k] += 102_400
        if now >= question:
            question += 1e6 / asked
            device = devices[turn % len(devices)]
            turn += 1
            talk(PI, device.mac, ROUTER, 90, 23, read=False)
            talk(ROUTER, device.mac, ROUTER, 90, speak())
            talk(device.mac, PI, ROUTER, 90, speak())
            talk(ROUTER, PI, ROUTER, 90, 23, read=False)
        if now >= stranger:
            stranger += 1e6 / 12
            talk(NEIGHBOUR, STRANGER, NEIGHBOUR, chance.choice((60, 1400)), speak())
        now += 200
    return out


def wave_told(shape: int, unrest: int) -> bytes:
    """What the board must say of a wave with this shape, byte for byte: the carriers -26 to -1 and
    1 to 26. As ``air.cpp`` and ``lines.cpp`` make them, ``unrest`` is 0 or 1. The chip gives 64
    carriers, 0 to 31 and then -32 to -1, and the first two of them are spoilt: so carrier 2
    stands in the place of carrier 1, too."""
    out = bytearray()
    for i in (*range(38, 64), 2, *range(2, 27)):
        bend = ((i if i < 32 else i - 64) + 32 + shape * 3) % 64
        size = 40 + (bend if bend < 32 else 64 - bend) + unrest
        pair = ((size, 0), (-size, 0), (0, size), (0, -size))[(i + shape) & 3]
        out += bytes(n & 255 for n in pair)
    return bytes(out)


def gains(shape: int) -> List[int]:
    """The two gains that came with it: another shape, other gains."""
    return [20 + shape, 5 - shape]


_SHAPE_OF = {wave_told(shape, unrest): shape
             for shape in range(len(SENDERS) * MOVES) for unrest in (0, 1)}


def misnamed(lines: Iterable[dict]) -> List[str]:
    """What is wrong with the lines about the waves of everybody: a number that was used before it
    was told, a wave under the number of somebody else, an address of a stranger."""
    who: Dict[int, list] = {}
    bad: List[str] = []
    for line in lines:
        for row in line["l"] if line["t"] == "guard_who" else ():
            who[row[0]] = row
            stranger = row[1] and row[1] not in SENDERS
            if stranger or (row[1] in (STRANGER, "") and (row[3] or row[0] == row[2])):
                bad.append(f"{row} says something wrong")
        for row in line["l"] if line["t"] == "guard_lines" else ():
            if row[0] not in who:
                bad.append(f"the number {row[0]} is used before it was told")
        for row in line["w"] if line["t"] == "guard_raw" else ():
            shape = _SHAPE_OF.get(base64.b64decode(row[7]))
            if shape is None or row[4:6] != gains(shape):
                bad.append(f"not what the chip has given: {row}")
                continue
            by = SENDERS[shape // MOVES]
            if row[2] == "n":                  # -1 is access point 0: whose he is, it knows not
                point = who.get(-1 - row[1], [0, "", None, 0])
                home = next((d.ap for d in DEVICES if d.mac == by), "")
                if row[1] >= 0 or not home or point[1] != home or point[0] != point[2]:
                    bad.append(f"a receipt of {by} without a name stands at {point}")
                continue
            named = who.get(row[1], [0, "", None, 0])
            if named[1] != ("" if by == STRANGER else by):
                bad.append(f"a wave of {by} stands at {named}")
            if (row[2] == "r") > (named[0] == named[2]) or (row[2] == "d" and named[0] == named[2]):
                bad.append(f"{row[2]!r} at {named}")
    return bad


def hostile(count: int, seed: int = 11) -> List[Frame]:
    """What anybody can send, and what the driver may hand over: every kind with wrong
    versions, cut short, with fields that promise more than there is, absurd names, frames
    whose bytes do not exist."""
    chance = random.Random(seed)
    names = (b'"' * 32, b"\\" * 32, bytes(range(32)), "\U0001F4A9".encode() * 8, b"\xff" * 32,
             b"</script><img src=x>", b"", b'{"t":"guard_status"}', b"\xe2\x82" * 16, b"a" * 32)
    out: List[Frame] = []
    for i in range(count):
        roll = chance.random()
        ap = "02:%02X:%02X:%02X:%02X:%02X" % tuple(chance.randbytes(5))
        by = "06:%02X:%02X:%02X:%02X:%02X" % tuple(chance.randbytes(5))
        if roll < .30:
            f = beacon(ap, chance.choice(names), i, chance.getrandbits(64),
                       chance.choice((0, 1, 20, 100, 65535)), chance.randrange(256))
            cut = chance.choice((0, 0, 1, 2, 5, 9, 17))
            f = replace(f, data=f.data[:len(f.data) - cut])
        elif roll < .45:
            f = kick(ap, chance.choice((EVERYBODY, by, "00:00:00:00:00:00")), ap, i,
                     flags=chance.choice((0, RETRY)))
        elif roll < .60:
            f = data(by, ap, ap, i, chance.randrange(256), chance.choice((26, 90, 1500, 4000)),
                     group=chance.random() < .5)
        elif roll < .68:
            f = unreadable(chance.randrange(10, 4090))
        elif roll < .74:
            f = Frame(chance.randrange(3), chance.randbytes(40), broken=chance.randrange(1, 16))
        elif roll < .84:
            f = Frame(CTRL, bytes([chance.randrange(16) << 4 | 4, chance.randrange(256)])
                      + chance.randbytes(chance.choice((8, 14, 14, 18, 26))))
        else:
            f = Frame(chance.randrange(3), chance.randbytes(chance.randrange(10, 80)))
        out.append(replace(f, rssi=chance.randrange(-100, -19), gap_us=500))
    return out


def crowd(count: int, seed: int = 13) -> List[Frame]:
    """An ordinary home and hostile frames in one air: what the old and the new program are
    compared with."""
    chance = random.Random(seed)
    good, bad = home(60, seed), hostile(count, seed)
    out: List[Frame] = []
    while (good or bad) and len(out) < count:
        out.append((good if good and (not bad or chance.random() < .6) else bad).pop(0))
    return out


# --------------------------------------------------------------------------- #
# the right answers
# --------------------------------------------------------------------------- #
@dataclass
class Truth:
    """What the addition must have counted when it looked at all of these frames."""
    counts: Counter = field(default_factory=Counter)
    sent: Counter = field(default_factory=Counter)            # frames in this address's name
    locked: Counter = field(default_factory=Counter)          # ... encrypted data frames
    asking: Counter = field(default_factory=Counter)          # ... probe requests
    to: Counter = field(default_factory=Counter)              # from an access point to it
    rssi: Dict[str, List[int]] = field(default_factory=lambda: defaultdict(list))
    beacons: Counter = field(default_factory=Counter)
    nav_max: int = 0


def truth(frames: Iterable[Frame]) -> Truth:
    """Only for frames that are as they should be (:func:`home`)."""
    t = Truth()
    names = {(0, 8): "beacon", (0, 12): "deauth", (0, 10): "disassoc", (0, 11): "auth",
             (0, 0): "assoc", (1, 11): "rts", (1, 12): "cts"}
    for f in frames:
        d, sub = f.data, f.data[0] >> 4
        if f.kind == CTRL and sub == 13:           # an acknowledgement: not asked for
            continue
        t.counts[("mgmt", "ctrl", "data")[f.kind]] += 1
        if (f.kind, sub) in names:
            t.counts[names[f.kind, sub]] += 1
        t.counts["bytes"] += max(f.length, len(d)) + 4
        if d[1] & RETRY and f.kind != CTRL:
            t.counts["retry"] += 1
        if f.kind == CTRL and sub in (11, 12):
            t.nav_max = max(t.nav_max, struct.unpack_from("<H", d, 2)[0])
        if f.kind == CTRL and sub not in (8, 9, 10, 11):
            continue                               # does not name its sender
        by = ":".join(f"{b:02X}" for b in d[10:16])
        t.sent[by] += 1
        t.rssi[by].append(f.rssi)
        if f.kind == DATA and d[1] & LOCKED:
            t.locked[by] += 1
        if f.kind == DATA and d[1] & 3 == FROM_AP and not d[4] & 1:
            t.to[":".join(f"{b:02X}" for b in d[4:10])] += 1
        if (f.kind, sub) == (0, 4):
            t.asking[by] += 1
        if (f.kind, sub) == (0, 8):
            t.beacons[by] += 1
    return t
