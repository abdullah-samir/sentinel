# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who really sent those Wi-Fi disconnect (deauth/disassoc) frames?

An access point sends them all the time: to a device that left, that joined another access
point of the same network, or that it does not know. A counter of such frames, which is what
the ESP sensor and Kismet's DEAUTHFLOOD alert are, therefore cannot tell an attack from a busy
access point; an attacker forges exactly that access point's address.

The frames themselves can. Every radio numbers what it sends (0-4095), one after the other. So
the access point's beacons and the disconnect frames it sent form one unbroken chain of
numbers. A forger has a counter of their own, and its frames break out of that chain. They
usually arrive with another strength as well.

Pure functions over 802.11 frames; no I/O.
"""
from __future__ import annotations

import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from statistics import median
from typing import Dict, Iterable, List, Optional, Tuple

DLT_RAW, DLT_RADIOTAP = 105, 127
OWN, FORGED, UNCLEAR = "own", "forged", "unclear"

_BEACON, _DISASSOC, _DEAUTH = 8, 10, 12
_BROADCAST = "FF:FF:FF:FF:FF:FF"
_MIN_FRAMES = 5              # fewer numbered frames are no evidence
_MAX_GAP = 5.0               # seconds; after a longer silence nothing can be compared
_STEP, _STEP_PER_S = 64, 60  # numbers a chain may skip: frames for others, and lost ones
_REPEAT = 0.02               # seconds
_LATE = 8                    # a frame may be heard a little out of order
_OTHER_STRENGTH = 10         # dB


@dataclass
class Verdict:
    """What the frames sent in the name of one address show."""
    source: str
    verdict: str = UNCLEAR
    frames: int = 0                                  # as heard, repeats included
    compared: int = 0                                # different ones that could be compared
    fitting: int = 0                                 # ... in one chain with the beacons
    broadcast: int = 0                               # addressed to everybody
    strength_gap: Optional[int] = None               # dB between them and the beacons
    receivers: Dict[str, int] = field(default_factory=dict)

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
            gap = (f", and they arrived {self.strength_gap} dB apart from its beacons"
                   if self.strength_gap and self.strength_gap >= _OTHER_STRENGTH else "")
            return (f"The recorded frames look forged: only {seen}{gap}. Somebody nearby is "
                    "probably disconnecting devices in its name.")
        return ("The recording does not show who sent them. Access points send such frames "
                "themselves too, so this alone is no proof of an attack.")


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02X}" for b in raw)


def _management(dlt: int, packet: bytes) -> Optional[Tuple[int, str, str, int]]:
    """(subtype, sender, receiver, number) of a management frame, else None."""
    if dlt == DLT_RADIOTAP:
        if len(packet) < 4:
            return None
        packet = packet[struct.unpack_from("<H", packet, 2)[0]:]
    elif dlt != DLT_RAW:
        return None
    if len(packet) < 24 or (packet[0] >> 2) & 3:
        return None
    return (packet[0] >> 4, _mac(packet[10:16]), _mac(packet[4:10]),
            struct.unpack_from("<H", packet, 22)[0] >> 4)


def judge(rows: Iterable[Tuple[float, Optional[int], int, bytes]]) -> Dict[str, Verdict]:
    """``{sender: Verdict}`` for every address in whose name disconnect frames were sent.
    `rows`: (time in seconds, signal in dBm or None, link type, frame)."""
    beacons: Dict[str, List[Tuple[float, int, Optional[int]]]] = defaultdict(list)
    kicks: Dict[str, List[Tuple[float, int, Optional[int], str]]] = defaultdict(list)
    for at, signal, dlt, packet in rows:
        frame = _management(dlt, bytes(packet or b""))
        if frame is None:
            continue
        kind, sender, receiver, number = frame
        if kind == _BEACON:
            beacons[sender].append((at, number, signal))
        elif kind in (_DISASSOC, _DEAUTH):
            kicks[sender].append((at, number, signal, receiver))
    return {sender: _judge(sender, sorted(sent, key=lambda k: k[0]),
                           sorted(beacons.get(sender, ()), key=lambda b: b[0]))
            for sender, sent in kicks.items()}


def _judge(sender: str, sent: list, beacons: list) -> Verdict:
    out = Verdict(sender, frames=len(sent),
                  broadcast=sum(1 for k in sent if k[3] == _BROADCAST),
                  receivers=dict(Counter(k[3] for k in sent).most_common()))
    strengths = [[s for s in part if s] for part in ([b[2] for b in beacons],
                                                     [k[2] for k in sent])]
    if all(strengths):
        out.strength_gap = round(abs(median(strengths[0]) - median(strengths[1])))
    for near_beacons, belongs, count in _chains(sent, beacons):
        if belongs or near_beacons:
            out.compared += count
            out.fitting += count if belongs else 0
    if out.compared >= _MIN_FRAMES:
        share = out.fitting / out.compared
        apart = (out.strength_gap or 0) >= _OTHER_STRENGTH
        if share >= 0.9 and not apart:
            out.verdict = OWN
        # Some access points number their beacons separately, so a number that does not fit
        # is not enough by itself.
        elif share <= 0.5 and (apart or out.broadcast > out.frames / 2):
            out.verdict = FORGED
    return out


def _chains(sent: list, beacons: list) -> List[Tuple[bool, bool, int]]:
    """The disconnect frames as chains of consecutive numbers: (it was heard right beside a
    chain with beacons, it has beacons itself, how many different disconnect frames)."""
    heard, last = [(b[0], b[1], False) for b in beacons], None
    for at, number, _signal, receiver in sent:
        # A radio repeats an unanswered frame at once, with the same number.
        if last is None or last[1:] != (number, receiver) or at - last[0] > _REPEAT:
            heard.append((at, number, True))
        last = (at, number, receiver)
    heard.sort(key=lambda h: h[0])
    chains: List[list] = []
    for one in heard:
        if chains:
            before = chains[-1][-1]
            step, silence = (one[1] - before[1]) % 4096, one[0] - before[0]
            if silence <= _MAX_GAP and (step <= _STEP + _STEP_PER_S * silence
                                        or step >= 4096 - _LATE):
                chains[-1].append(one)
                continue
        chains.append([one])
    has_beacon = [any(not h[2] for h in c) for c in chains]
    out = []
    for i, chain in enumerate(chains):
        beside = any(0 <= j < len(chains) and has_beacon[j]
                     and abs(chains[j][-1 if j < i else 0][0]
                             - chain[0 if j < i else -1][0]) <= _MAX_GAP
                     for j in (i - 1, i + 1))
        out.append((beside, has_beacon[i], sum(1 for h in chain if h[2])))
    return out
