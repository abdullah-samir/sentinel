# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Recordings of an air that exists only in the computer, for the emulated board.

Python makes every frame, so it also knows what the addition must say about them
(:class:`Truth`). All addresses are invented: ``00:00:5E:00:53:xx`` is reserved for
documentation, the others say themselves that they are made up.
"""
from __future__ import annotations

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

    def pack(self) -> bytes:
        size = max(self.length, len(self.data))
        flags = (1 if self.group else 0) | (2 if self.shape is not None else 0)
        head = struct.pack("<IHBbBBBBHH", self.gap_us, min(size + 4, 4095), self.kind, self.rssi,
                           self.channel, self.broken, flags, self.shape or 0, len(self.data), 0)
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
