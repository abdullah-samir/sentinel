# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Invented air in time, for the study of recordings.

``air_frames`` draws every look by chance. A recording has an order in time, and what makes a study
see things that are not there lies in it: traffic comes in packs, beacons come every 102.4 ms and
the board looks nearly as often, a full moment makes the next look late. So here are *senders*,
each with its beginnings and ends to the microsecond, and a board that looks at one place after
the other as the real one does (0.594 ms each, both radios, then the text on the line)::

    sky = Sky(seed=3, seconds=60)
    sky.evening()                              # an ordinary one: nothing repeats, nothing changes
    sky.oven(20, 50)
    air_study.study(sky.recording())

All of it is guessed. It shows that the logic holds, not what a real room looks like.
"""
from __future__ import annotations

import random
from bisect import bisect_left
from typing import Any, Dict, List, Optional, Tuple

LOOK = .000594                             # seconds for one place, both radios
SECOND_RADIO = .000297
BEACON = .1024
MAINS = .02
CALLS = (2, 26, 80)                        # where Bluetooth LE devices announce themselves


class Sky:
    def __init__(self, seed: int = 1, seconds: float = 60.0) -> None:
        self.random, self.seconds = random.Random(seed), seconds
        self.sent: List[Tuple[float, float, int, int]] = []     # (from, to, first, last place)
        self.ovens: List[Tuple[float, float]] = []

    def _add(self, start: float, lasts: float, lo: int, hi: int) -> None:
        self.sent.append((start, start + lasts, lo, hi))

    # --- senders ------------------------------------------------------------------
    def beacons(self, channel: int, heard: float = 1.0, lasts: float = .0022) -> None:
        """An access point. ``heard``: in this share its beacons are strong enough."""
        t = self.random.random() * BEACON
        while t < self.seconds:
            if self.random.random() < heard:
                self._add(t + self.random.random() * .0008, lasts, 7 + 5 * channel - 8,
                          7 + 5 * channel + 8)
            t += BEACON

    def pack(self, channel: int, start: float, end: float, share: float) -> None:
        """Frames one after the other, which fill this share of the time."""
        t, end = start, min(end, self.seconds)
        middle = 7 + 5 * channel
        while t < end:
            lasts = self.random.choice((.00025, .0005, .0012, .002))
            self._add(t, lasts, middle - 8, middle + 8)
            t += lasts + self.random.expovariate(share / (1 - share) / lasts)

    def traffic(self, channel: int, a_minute: float, mean: float = .5, share: float = .5) -> None:
        """Pages, messages, updates: packs that come by chance and last as chance will have it,
        most of them shorter than ``mean`` seconds, a few much longer."""
        t = self.random.expovariate(a_minute / 60)
        while t < self.seconds:
            lasts = min(4.0, mean * self.random.lognormvariate(-.5, 1))
            self.pack(channel, t, t + lasts, share)
            t += lasts + self.random.expovariate(a_minute / 60)

    def calls(self, devices: int) -> None:
        """Bluetooth LE devices in the background. Each has its own beat, and the standard adds up
        to 10 ms of chance every time."""
        for _ in range(devices):
            every, heard = self.random.choice((.1, .1525, .211, .318, .546, 1.02, 1.28, 2.0)), \
                self.random.uniform(.2, 1)
            t = self.random.random() * every
            while t < self.seconds:
                if self.random.random() < heard:
                    for i, place in enumerate(CALLS):
                        self._add(t + i * .0006, .0003, place - 1, place + 1)
                t += every + self.random.random() * .01

    def music(self, start: float = 0.0, end: Optional[float] = None) -> None:
        """Bluetooth in use: 1 MHz wide, somewhere else every 3.75 ms."""
        t = start
        while t < min(self.seconds, end or self.seconds):
            place = self.random.randint(2, 80)
            self._add(t, .0029, place, place)
            t += .00375

    def oven(self, start: float, end: float) -> None:
        self.ovens.append((start, end))

    def comes(self, every: float, lasts: float, lo: int, hi: int, *, wobble: float = .003,
              start: Optional[float] = None, misses: float = 0.0) -> None:
        """Something that comes back: the thing that the study has to find."""
        t = self.random.random() * every if start is None else start
        while t < self.seconds:
            if self.random.random() >= misses:
                self._add(t + self.random.gauss(0, wobble), lasts, lo, hi)
            t += every

    def evening(self) -> "Sky":
        """An ordinary one, every time another: the own network on 6, neighbours of whom one
        hears a bit, Bluetooth in the background. Channels 1 and 11 follow the same law, so
        neither of them is the calmer one."""
        draw = self.random
        self.beacons(6)
        if draw.random() < .5:
            self.beacons(6, draw.uniform(.1, 1))
        self.traffic(6, draw.uniform(3, 40), draw.uniform(.1, 1), draw.uniform(.2, .7))
        far, busy, mean = draw.uniform(0, .4), draw.choice((0, 0, 2, 10)), draw.uniform(.1, .8)
        for channel in (1, 11):
            self.beacons(channel, far)
            if busy:
                self.traffic(channel, busy, mean, .4)
        self.calls(draw.randint(0, 20))
        return self

    # --- the board ----------------------------------------------------------------
    def _look(self, at: float) -> Tuple[int, int, int]:
        """One pass that begins at this second: the bits of both radios, place 0 the lowest,
        and the number of hits."""
        bits = [0, 0]
        for start, end, lo, hi in self._around(at):
            for radio, late in enumerate((0.0, SECOND_RADIO)):
                first = max(lo, 1 + int((start - at - late) / LOOK) + (start > at + late))
                last = min(hi, 1 + int((end - at - late) / LOOK))
                for place in range(max(1, first), min(80, last) + 1):
                    if end - start > 1 or self.random.random() < .97:
                        bits[radio] |= 1 << place
        for start, end in self.ovens:
            for place in range(37, 74):
                half = .235 * (1 - ((place - 55) / 18) ** 2)
                moment = at + (place - 1) * LOOK
                if start <= moment < end and abs(moment % MAINS / MAINS - .5) < half:
                    bits[0] |= 1 << place
                    bits[1] |= 1 << place
        return bits[0], bits[1], bits[0].bit_count() + bits[1].bit_count()

    def _around(self, at: float) -> List[Tuple[float, float, int, int]]:
        i = bisect_left(self._starts, at - self._longest)
        j = bisect_left(self._starts, at + 81 * LOOK)
        return [x for x in self.sent[i:j] if x[1] > at]

    def recording(self, *, close: Tuple[float, float] = (0, 0), pauses=(), hurry: float = .006,
                  **more: Any) -> Dict[str, Any]:
        """What the board makes of it. ``close``: in these seconds it makes whole sweeps of ten
        passes; ``pauses``: [(from, to)], nobody listens. ``hurry``: up to so many seconds the box
        takes to ask again; when it is always the same, looks and beacons beat against each
        other."""
        self.sent.sort()
        self._starts = [x[0] for x in self.sent]
        self._longest = max((b - a for a, b, _, _ in self.sent), default=0)
        draw, rows, at, roster, said = self.random, [], .05, 30.0, 5.0
        while at < self.seconds - .05:
            for a, b in pauses:
                if a <= at < b:
                    at = b
            whole = close[0] <= at < close[1]
            looks = [self._look(at + i * 80 * LOOK) for i in range(10 if whole else 1)]
            took = 80 * LOOK * len(looks)
            if whole:
                sides = ["".join("0123456789A"[sum(x[r] >> p & 1 for x in looks)]
                                 for p in range(1, 81)) for r in (0, 1)]
                hits = sum(c != "0" for s in sides for c in s)
            else:
                sides = [f"{int(f'{x:081b}'[::-1][1:], 2):020X}" for x in looks[0][:2]]
                hits = looks[0][2]
            rows.append([round(1000 * (at + took)), *sides])
            at += took + (330 + 30 * hits) / 11520 + .006 + draw.random() * hurry
            if at > roster:                    # other lines of the board come in between
                at, roster = at + .15, roster + 30
            if at > said:
                at, said = at + .03, said + 5
        return {"v": 1, "id": "20270115-080000-4f3a", "name": "", "at": 1_800_000_000.0,
                "seconds": self.seconds, "own_channel": 6, "known": [6], "mode": "r", "first": 1,
                "channels": 80, "fast": round(len(rows) / self.seconds, 1), "note": "",
                "air": None, "names": [], "pauses": [[round(1000 * a), round(1000 * b), "x"]
                                                     for a, b in pauses],
                "own": [], "heard": [], "rows": rows, **more}


def chance(seed: int, seconds: float = 60.0, share: Optional[float] = None) -> Dict[str, Any]:
    """Pure chance: every look by itself, each place with the same share, or each with its own
    where ``share`` is None."""
    draw, rows, at = random.Random(seed), [], 0.0
    level = draw.choice((.002, .01, .03, .1))
    each = [share if share is not None else level] * 81
    while at < seconds - .1:
        at += .09 + draw.random() * .05
        sides = [sum(1 << 80 - p for p in range(1, 81) if draw.random() < each[p])
                 for _ in (0, 1)]
        rows.append([round(1000 * at), *(f"{s:020X}" for s in sides)])
    return {**Sky(seed, seconds).recording(), "rows": rows}
