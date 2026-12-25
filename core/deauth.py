# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who really sent those Wi-Fi disconnect (deauth/disassoc) frames?

An access point sends them all the time: to a device that left, that joined another access
point of the same network, or that it does not know. A counter of such frames, which is what
the ESP sensor and Kismet's DEAUTHFLOOD alert are, therefore cannot tell an attack from a busy
access point; an attacker forges exactly that access point's address.

The frames themselves can. Every radio numbers what it sends (0-4095), one after the other. So
the access point's beacons and the disconnect frames it sent form one unbroken row of numbers.
A forger has a counter of their own, and its frames break out of that row. An attack arrives
mixed with the access point's own frames, so those that break out are judged as a group.

That is one sign, and one is not enough: some access points number their beacons in a row of
their own (Linux rt2800 does). "Forged" needs a second one: another strength, frames for
everybody, or two clocks at the same time under one address.

Pure functions over 802.11 frames; no I/O.
"""
from __future__ import annotations

import struct
from bisect import bisect, insort
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from statistics import median
from typing import Dict, Iterable, List, Mapping, NamedTuple, Optional, Tuple

DLT_RAW, DLT_RADIOTAP = 105, 127
OWN, FORGED, UNCLEAR = "own", "forged", "unclear"
# The signs of a forger, in the order in which they are told.
NUMBERS, STRENGTH, EVERYBODY, CLOCKS = "numbers", "strength", "everybody", "clocks"
TOO_MANY = "too_many"        # beacons for one access point
SIGNS = (NUMBERS, STRENGTH, EVERYBODY, CLOCKS, TOO_MANY)

_BEACON, _DISASSOC, _DEAUTH = 8, 10, 12
_BROADCAST = "FF:FF:FF:FF:FF:FF"
_BEACON_EVERY = 0.1024       # seconds
_MIN_FRAMES = 5              # fewer numbered frames are no evidence
_MAX_GAP = 5.0               # seconds; after a longer silence nothing can be compared
_STEP, _STEP_PER_S = 64, 60  # numbers a row may skip where only one side is known
_LATE = 8                    # a frame may be sent a little before or after its turn
_NOBODY_KNOWS = 64           # so near the row a number proves nothing, neither way
_REPEAT = 0.25               # seconds in which a radio repeats an unanswered frame; it marks them
_UNMARKED = 0.01             # ... and one that does not mark its repeats
_STUCK = 6                   # unmarked frames with one and the same number: no radio counts so
_OTHER_STRENGTH = 10         # dB
_STOPPED, _STOPPED_BY = .4, 4   # seconds without a beacon, and usual distances of the heard ones
_SAME_TIME = 2.0             # seconds; strengths further apart are not compared
_MOVING = 6                  # dB between two halves of its beacons: the box is being carried
_SAME_CLOCK = 0.05           # seconds
_CLOCKS_MAX = 40             # told apart; a sender that invents one per beacon gets no more


class Frame(NamedTuple):
    at: float
    signal: Optional[int]
    kind: int
    sender: str
    receiver: str
    number: int
    again: bool                 # marked as a repeat by its sender
    clock: Optional[int]        # a beacon's own clock, microseconds
    reason: Optional[int]       # why a disconnect frame was sent


@dataclass(frozen=True)
class Usual:
    """What is already known about one access point."""
    one_row: Optional[bool] = None       # it numbers disconnect frames and beacons in one row:
    #                                      True proven, False not proven yet (then a break is
    #                                      a hint, no sign), None nobody looked
    signal: Optional[int] = None         # its beacons' usual strength, dBm
    gap: int = 0                         # dB its disconnect frames usually arrive weaker


@dataclass
class Verdict:
    """What the frames sent in the name of one address show."""
    source: str
    verdict: str = UNCLEAR
    frames: int = 0                                  # as heard, repeats included
    compared: int = 0                                # different ones that could be compared
    fitting: int = 0                                 # ... in one row with the beacons
    broadcast: int = 0                               # addressed to everybody
    strength_gap: Optional[int] = None               # dB between them and the beacons
    receivers: Dict[str, int] = field(default_factory=dict)
    odd: int = 0                                     # different ones that broke out of the row
    signs: List[str] = field(default_factory=list)   # what speaks for a forger
    one_row: Optional[bool] = None                   # as in Usual, with what is seen here
    weaker: Optional[int] = None                     # strength_gap with its sign
    first: float = 0.0                               # the seconds that were judged
    last: float = 0.0
    odd_first: Optional[float] = None                # ... and those of the frames that speak
    odd_last: Optional[float] = None                 #     for a forger; None: there are none
    reasons: Dict[int, int] = field(default_factory=dict)

    @property
    def odd_one(self) -> bool:
        """Worth a look: forged, or something does not fit beside a row that is known. A sender
        whose row is not known (a phone, a router with two counters) proves nothing by being
        different. Nor does another strength alone, when they stand in the row: many send their
        beacons with more power."""
        if self.verdict == FORGED or CLOCKS in self.signs:
            return True
        return self.one_row is True and (self.odd >= _MIN_FRAMES or self.verdict == UNCLEAR and (
            NUMBERS in self.signs or STRENGTH in self.signs and self.fitting < _MIN_FRAMES))

    def as_dict(self) -> dict:
        return dict(self.__dict__)

    def words(self) -> str:
        """The evidence in one or two sentences."""
        seen = f"{self.fitting} of {self.compared} continue the access point's own frame counter"
        if self.verdict == OWN:
            return (f"The recorded frames show that the access point sent them itself: {seen}. "
                    "It does that with a device that left, that uses another access point of the "
                    "same network, or that it does not accept. This is not an attack.")
        if self.verdict == FORGED:
            told = {NUMBERS: f"{self.odd} do not continue its frame counter" if self.fitting
                    > self.odd else f"only {seen}",
                    STRENGTH: f"they arrived {self.strength_gap} dB apart from its beacons",
                    EVERYBODY: "they were sent to everybody at once",
                    CLOCKS: "two access points use this address at the same time"}
            return (f"The recorded frames look forged: {'; '.join(told[s] for s in self.signs)}. "
                    "Somebody nearby is probably disconnecting devices in its name.")
        return ("The recording does not show who sent them. Access points send such frames "
                "themselves too, so this alone is no proof of an attack.")


def _mac(raw: bytes) -> str:
    return raw.hex(":").upper()


def read(at: float, signal: Optional[int], dlt: int, packet: bytes) -> Optional[Frame]:
    """A management frame, or None for anything else."""
    if dlt == DLT_RADIOTAP:
        if len(packet) < 4:
            return None
        packet = packet[struct.unpack_from("<H", packet, 2)[0]:]
    elif dlt != DLT_RAW:
        return None
    if len(packet) < 24 or (packet[0] >> 2) & 3:
        return None
    kind, hidden = packet[0] >> 4, packet[1] & 0x40            # 0x40: encrypted, so protected
    return Frame(at, signal, kind, _mac(packet[10:16]), _mac(packet[4:10]),
                 struct.unpack_from("<H", packet, 22)[0] >> 4, bool(packet[1] & 0x08),
                 struct.unpack_from("<Q", packet, 24)[0]
                 if kind == _BEACON and len(packet) >= 32 else None,
                 struct.unpack_from("<H", packet, 24)[0]
                 if kind in (_DISASSOC, _DEAUTH) and len(packet) >= 26 and not hidden else None)


def judge(rows: Iterable[Tuple[float, Optional[int], int, bytes]],
          usual: Mapping[str, Usual] = {}) -> Dict[str, Verdict]:
    """``{sender: Verdict}`` for every address in whose name disconnect frames were sent.
    `rows`: (time in seconds, signal in dBm or None, link type, frame)."""
    heard: Dict[str, Dict[str, List[Frame]]] = defaultdict(lambda: defaultdict(list))
    for at, signal, dlt, packet in rows:
        frame = read(at, signal, dlt, bytes(packet or b""))
        if frame is not None:
            heard[frame.sender]["beacons" if frame.kind == _BEACON else "sent" if frame.kind in
                                (_DISASSOC, _DEAUTH) else "others"].append(frame)
    for frames in heard.values():
        for part in frames.values():
            part.sort(key=lambda f: f.at)
    return {sender: _judge(sender, f["sent"], _one_clock(f["beacons"]), f["others"],
                           clocks(f["beacons"]), usual.get(sender) or Usual(),
                           _before(f["beacons"]))
            for sender, f in heard.items() if f["sent"]}


def _before(beacons: List[Frame]) -> List[Frame]:
    """The beacons of the clock that ran before the one to compare with (or after it): the
    access point was restarted in these seconds. [] when there is one clock, or two at once."""
    groups = [g for g in _by_clock(beacons) if len(g) >= 3]
    return groups[1] if len(groups) > 1 and clocks(beacons) == 1 else []


def _judge(sender: str, sent: List[Frame], beacons: List[Frame], others: List[Frame],
           running: int, usual: Usual, before: List[Frame]) -> Verdict:
    out = Verdict(sender, frames=len(sent), first=sent[0].at, last=sent[-1].at,
                  broadcast=sum(1 for k in sent if k.receiver == _BROADCAST),
                  receivers=dict(Counter(k.receiver for k in sent).most_common()),
                  reasons=dict(Counter(k.reason for k in sent if k.reason).most_common(4)))
    new = _without_repeats(sent)
    says = _compare(new, beacons)
    if before:                                       # what fits the other clock's row is its own
        between = sorted((before[0].at, before[-1].at, beacons[0].at, beacons[-1].at))[1:3]
        says = [True if a or b else None if between[0] <= k.at <= between[1] else a
                for k, a, b in zip(new, says, _compare(new, before))]
    fits = [k for k, fit in zip(new, says) if fit]
    odd = [k for k, fit in zip(new, says) if fit is False]
    out.fitting, out.odd, out.compared = len(fits), len(odd), len(fits) + len(odd)
    out.one_row = _one_row(fits, others, beacons, usual)

    # A few that break out beside many that fit are a group of their own.
    group = odd if len(odd) >= _MIN_FRAMES else _stuck(sent) or sent
    apart = group is not sent
    broken = apart or not before and _no_room(new, beacons)
    out.weaker = _gap(group, fits if apart else [], beacons, usual)
    out.strength_gap = None if out.weaker is None else abs(out.weaker)
    to_all = sum(1 for k in group if k.receiver == _BROADCAST)
    out.signs = [name for name, there in (
        (NUMBERS, broken and out.one_row is not False),
        (STRENGTH, out.weaker is not None and abs(
            out.weaker - (0 if apart and len(fits) >= 3 else usual.gap)) >= _OTHER_STRENGTH),
        (EVERYBODY, to_all >= _MIN_FRAMES and to_all > len(group) / 2),
        (CLOCKS, running > 1)) if there]
    if len(fits) >= _MIN_FRAMES and len(odd) <= max(1, out.compared // 50) and not broken \
            and not set(out.signs) - {EVERYBODY}:
        out.verdict = OWN             # also to everybody: a router says so when it restarts
    elif len(out.signs) >= 2 and (broken or running > 1):
        out.verdict = FORGED          # frames that all stand in its row are never called forged
    if out.odd_one:
        out.odd_first, out.odd_last = group[0].at, group[-1].at
    return out


def _one_row(fits: List[Frame], others: List[Frame], beacons: List[Frame],
             usual: Usual) -> Optional[bool]:
    """Does this access point number its disconnect frames in one row with its beacons? Its other
    management frames (answers to devices that look for a network) show it as well."""
    if len(fits) >= _MIN_FRAMES:
        return True
    says = [s for s in _compare(_without_repeats(others), beacons) if s is not None]
    if len(says) >= _MIN_FRAMES:
        return sum(says) >= 0.9 * len(says)
    return usual.one_row


def _without_repeats(sent: List[Frame]) -> List[Frame]:
    """An unanswered frame is sent again at once, with the same number: it counts once."""
    out, seen = [], {}
    for k in sent:
        first = seen.get((k.receiver, k.number))
        if first is None or k.at - first > (_REPEAT if k.again else _UNMARKED):
            seen[(k.receiver, k.number)] = k.at
            out.append(k)
    return out


def _stuck(sent: List[Frame]) -> List[Frame]:
    """The frames that all carry one and the same number although none is marked as a repeat."""
    numbers = Counter(k.number for k in sent if not k.again)
    number, count = numbers.most_common(1)[0] if numbers else (0, 0)
    return [k for k in sent if k.number == number] if count >= _STUCK else []


def _step(a: int, b: int) -> int:
    """How far the count goes from a to b, below 0 for a little back."""
    return (b - a + 2048) % 4096 - 2048


def _speed(marks: List[Tuple[float, int]]) -> float:
    """Numbers per second that the sender uses up, by its beacons."""
    grown = time = 0.0
    for a, b in zip(marks, marks[1:]):
        if 0 < b[0] - a[0] <= _MAX_GAP and _step(a[1], b[1]) >= 0:
            grown, time = grown + _step(a[1], b[1]), time + b[0] - a[0]
    return grown / time if time else 1 / _BEACON_EVERY


def _compare(kicks: List[Frame], beacons: List[Frame]) -> List[Optional[bool]]:
    """For each disconnect frame: True, it has its place in the sender's row of numbers;
    False, it breaks out of it; None, nobody can say. A frame that fits shows where the row was
    at its time, so it carries the comparison on where no beacon was heard. But when its beacons
    have stopped, its Wi-Fi may be starting anew, and its count with it: then a break says
    nothing."""
    marks = [(b.at, b.number) for b in beacons]
    taken = {b.number: b.at for b in beacons}
    counted = all(a.number != b.number for a, b in zip(beacons, beacons[1:]))
    slack = _LATE + _speed(marks) * _BEACON_EVERY       # beacons may be numbered one turn early
    pace = max(_STEP_PER_S, 2 * _speed(marks))
    says: Dict[int, Optional[bool]] = {}
    heard = [b.at for b in beacons]
    apart = [b - a for a, b in zip(heard, heard[1:])]
    end = heard[-1] + max(_STOPPED, _STOPPED_BY * median(apart)) if apart else 9e9

    def from_beacon(i: int) -> float:
        j = bisect(heard, kicks[i].at)
        return min((abs(kicks[i].at - t) for t in heard[max(0, j - 1):j + 1]), default=9e9)

    for i in sorted(range(len(kicks)), key=from_beacon):        # outward from the beacons
        k = kicks[i]
        if counted and abs(taken.get(k.number, -9e9) - k.at) <= _MAX_GAP:
            says[i] = False                             # a beacon had this number already
            continue
        at = bisect(marks, (k.at, 4096))
        before = marks[at - 1] if at and k.at - marks[at - 1][0] <= _MAX_GAP else None
        after = marks[at] if at < len(marks) and marks[at][0] - k.at <= _MAX_GAP else None
        if before and after:
            low, room = before[1], _step(before[1], after[1])
            low, room = (low, room) if room >= 0 else (after[1], -room)
        elif before:
            low, room = before[1], _STEP + pace * (k.at - before[0])
        elif after:
            room = _STEP + pace * (after[0] - k.at)
            low = after[1] - room
        else:
            says[i] = None
            continue
        beyond = _step(int(low), k.number)
        beyond = -beyond if beyond < 0 else max(0, beyond - room)
        says[i] = True if beyond <= slack else None if beyond <= slack + _NOBODY_KNOWS else False
        if says[i] and not (before and after):
            insort(marks, (k.at, k.number))
    return [None if says[i] is False and k.at > end else says[i] for i, k in enumerate(kicks)]


def _no_room(kicks: List[Frame], beacons: List[Frame]) -> bool:
    """More different disconnect frames than the row has free numbers for? Then not all of them
    were its own, however well somebody else chose the numbers."""
    if len(beacons) < 3 or any(b.at - a.at > _MAX_GAP for a, b in zip(beacons, beacons[1:])):
        return False
    pairs = [(b.at - a.at, _step(a.number, b.number)) for a, b in zip(beacons, beacons[1:])]
    every = median(gap for gap, _ in pairs)          # its own: an owner may set another one
    if every <= 0 or any(step < 0 for _, step in pairs):
        return False                                 # its count began anew
    # In a pause (it was busy elsewhere, its Wi-Fi was off) nobody knows how many it sent.
    free = sum(step - (round(gap / every) if gap <= 5 * every else 1) for gap, step in pairs)
    used = {k.number for k in kicks if beacons[0].at < k.at < beacons[-1].at}
    speed = sum(step for _, step in pairs) / (beacons[-1].at - beacons[0].at)
    return len(used) >= free + _LATE + _MIN_FRAMES + speed * every


def _gap(group: List[Frame], own: List[Frame], beacons: List[Frame],
         usual: Usual) -> Optional[int]:
    """How much weaker these frames arrived than the access point's own of the same seconds, in
    dB. None when that cannot be compared."""
    theirs = [f.signal for f in group if f.signal]
    half = len(beacons) // 2
    halves = [[b.signal for b in part if b.signal] for part in (beacons[:half], beacons[half:])]
    if len(theirs) < _MIN_FRAMES or (
            min(map(len, halves)) >= 3 and abs(median(halves[0]) - median(halves[1])) >= _MOVING):
        return None
    for ours in (own, beacons):                # frames of the same kind first
        same = [f.signal for f in ours if f.signal
                and group[0].at - _SAME_TIME <= f.at <= group[-1].at + _SAME_TIME]
        if len(same) >= 3:
            return round(median(same) - median(theirs))
    return None if usual.signal is None else round(usual.signal - median(theirs))


def _by_clock(beacons: List[Frame]) -> List[List[Frame]]:
    """The beacons of one address by the clock they carry, the largest group first. A clock tells
    how long its sender has been running, so two senders have two."""
    groups: List[List[Frame]] = []
    for b in beacons:
        if b.clock is not None:
            zero = b.clock / 1e6 - b.at
            for g in groups:
                if abs(g[-1].clock / 1e6 - g[-1].at - zero) <= _SAME_CLOCK:
                    g.append(b)
                    break
            else:
                if len(groups) < _CLOCKS_MAX:
                    groups.append([b])
    return sorted(groups, key=len, reverse=True)


def _one_clock(beacons: List[Frame]) -> List[Frame]:
    """The row of numbers to compare with: one sender's beacons."""
    groups = _by_clock(beacons)
    return groups[0] if len(groups) > 1 and len(groups[0]) >= 3 else beacons


def clocks(beacons: List[Frame]) -> int:
    """How many clocks run at the same time under one address. Two that take turns are two
    senders; one jump is a restart."""
    real = [g for g in _by_clock(beacons) if len(g) >= 3]
    turns = any(a is not b and a[0].at <= b[0].at < a[-1].at for a in real for b in real)
    return 2 if turns else min(1, len(real))


def same_address(rows: Iterable[Tuple[float, Optional[int], int, bytes]]) -> Dict[str, List[str]]:
    """Addresses that two access points seem to use at the same time, with the signs for it. One
    sign is a reason to look again, two are a proof."""
    beacons: Dict[str, List[Frame]] = defaultdict(list)
    for at, signal, dlt, packet in rows:
        frame = read(at, signal, dlt, bytes(packet or b""))
        if frame is not None and frame.kind == _BEACON:
            beacons[frame.sender].append(frame)
    out = {}
    for address, heard in beacons.items():
        heard.sort(key=lambda b: b.at)
        a, b = (_by_clock(heard) + [[], []])[:2]
        two = clocks(heard) > 1
        strange = [s for s in _compare(b, a) if s is not None] if two else []
        apart = [[f.signal for f in g if f.signal] for g in (a, b)]
        signs = [name for name, there in (
            (CLOCKS, two),
            (NUMBERS, len(strange) >= 3 and sum(strange) <= len(strange) / 2),
            (STRENGTH, two and all(apart)
             and abs(median(apart[0]) - median(apart[1])) >= _OTHER_STRENGTH),
            (TOO_MANY, len(heard) > 1.4 * (heard[-1].at - heard[0].at) / _BEACON_EVERY + 4))
            if there]
        if signs:
            out[address] = signs
    return out


@dataclass
class Habit:
    """What the recordings of one access point have taught. Plain numbers, to be stored."""
    fits: int = 0                        # disconnect frames that stood in one row with its beacons
    gaps: Dict[int, int] = field(default_factory=dict)       # hour -> dB they arrived weaker

    def learn(self, v: Verdict, hour: int) -> None:
        """Only from a recording in which nothing is odd but, at most, the strength."""
        if v.odd or set(v.signs) - {STRENGTH} or v.fitting < 2 * _MIN_FRAMES:
            return
        self.fits += v.fitting
        if v.weaker is not None:
            self.gaps[hour] = v.weaker
            for old in sorted(self.gaps)[:-5]:
                del self.gaps[old]

    def usual(self, signal: Optional[int] = None) -> Usual:
        """20 frames prove the row. The same difference in three hours is a habit of the place."""
        gaps = sorted(self.gaps.values())
        steady = len(gaps) >= 3 and gaps[-1] - gaps[0] <= 8
        return Usual(self.fits >= 20, signal, round(median(gaps)) if steady else 0)
