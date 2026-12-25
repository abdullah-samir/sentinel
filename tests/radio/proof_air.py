# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Invented disconnect messages for the feature "Wi-Fi alarms": what an own router sends all day,
what a forger mixes into it, what the board keeps of both, and the alarms it raises.

``tests/radio/simboard.py`` plays the whole board; its kept frames have no clock in the beacons
and never mix the router's own messages with others in one row. Here they do. Nothing is a
recording: no frame of a real forger was ever looked at.
"""
from __future__ import annotations

import random
import struct
from functools import lru_cache
from typing import Dict, Iterator, List, Sequence, Tuple

from tests.radio import simboard as sim

Row = Tuple[float, int, int, bytes]        # (seconds, dBm, 105, the first bytes), as judge() takes
RAW, EVERY = 105, .1024                    # link type; seconds between two beacons
BEACON, DEAUTH = 8, 12
DEVICES = tuple(f"00:00:5E:00:53:{n:02X}" for n in range(0x60, 0x68))
TYPES = {"twin": ("evil_twin", "high", "SSID advertised by {n} BSSIDs (thr 2)"),
         "kick": ("deauth_flood_src", "high", "deauth/disassoc from src=10 in 1000ms (thr 10)"),
         "many": ("deauth_flood_aggregate", "critical",
                  "aggregate deauth/disassoc=30 in 1000ms (thr 30)"),
         "flood": ("beacon_flood", "medium", "40 new BSSIDs in 5000ms (thr 40)"),
         "names": ("beacon_ssid_spam", "medium", "30 new SSIDs in 5000ms (thr 30)")}


@lru_cache(maxsize=256)
def _raw(mac: str) -> bytes:
    return bytes(int(p, 16) for p in mac.split(":"))


def frame(kind: int, number: int, sender: str = sim.ROUTER, to: str = sim.EVERYBODY, *,
          clock: float = 0.0, again: bool = False) -> bytes:
    """The first bytes of a beacon (``clock``: seconds since its sender was switched on) or of a
    disconnect message, as the board keeps them."""
    tail = struct.pack("<QHH", int(clock * 1e6) % 2 ** 64, 100, 0x11) + b"\0\0" \
        if kind == BEACON else struct.pack("<H", 7)
    return bytes([kind << 4, 8 if again else 0, 0, 0]) + _raw(to) + _raw(sender) + _raw(sender) \
        + struct.pack("<H", number % 4096 << 4) + tail


def router(at: float = 0.0, seconds: float = 10.0, kicks: float = 10.0, *, mac: str = sim.ROUTER,
           to: Sequence[str] = DEVICES, repeats: int = 0, signal: int = -53, weaker: int = 0,
           two_counters: bool = False, running: float = 9e5, first: int = 3900, loss: float = 0.0,
           seed: int = 1) -> List[Row]:
    """An access point from ``at`` on: beacons, and ``kicks`` disconnect messages a second, all
    numbered one after the other. ``running``: how long it had been switched on by then."""
    rnd = random.Random(seed)
    todo = [(n * EVERY, True) for n in range(int(seconds / EVERY))]
    todo += [(rnd.uniform(0, seconds), False) for _ in range(int(kicks * seconds))]
    rows, used, beacons = [], first, 900
    for t, beacon in sorted(todo):
        used, beacons = used + (not (beacon and two_counters)), beacons + beacon
        if rnd.random() < loss:
            continue
        dbm = signal + rnd.choice((-1, 0, 1))
        if beacon:
            rows.append((at + t, dbm, RAW, frame(BEACON, beacons if two_counters else used, mac,
                                                 clock=running + t)))
        else:
            who = rnd.choice(to)
            rows += [(at + t + .001 * r, dbm - weaker, RAW, frame(DEAUTH, used, mac, who,
                                                                  again=r > 0))
                     for r in range(1 + repeats)]
    return rows


def forger(at: float, count: int = 30, seconds: float = 1.0, *, mac: str = sim.ROUTER,
           to: str = sim.EVERYBODY, signal: int = -33, number=None, seed: int = 1) -> List[Row]:
    """``count`` messages in somebody's name, by a radio with a count of its own."""
    rnd = random.Random(seed)
    start = rnd.randrange(4096)
    number = number or (lambda n: start + n)
    return [(at + seconds * n / max(1, count), signal + rnd.choice((-1, 0, 1)), RAW,
             frame(DEAUTH, number(n), mac, to)) for n in range(count)]


def restart(at: float = 0.0, *, two_counters: bool = False, to: str = sim.EVERYBODY) -> List[Row]:
    """5 s of beacons, 40 s of nothing, a goodbye to everybody, then beacons whose count and
    clock begin anew."""
    rows = [(at + n * EVERY, -53, RAW, frame(BEACON, 2000 + n, clock=9e5 + n * EVERY))
            for n in range(48)]
    rows += [(at + 45 + .02 * n, -53, RAW, frame(DEAUTH, n, to=to)) for n in range(12)]
    rows += [(at + 45.3 + n * EVERY, -53, RAW, frame(
        BEACON, n + (1000 if two_counters else 12), clock=.3 + n * EVERY)) for n in range(48)]
    return rows


def rings(rows: Sequence[Row], size: int = 32) -> List[Row]:
    """What the board keeps: the last beacons and the last disconnect messages; when there is no
    room, the oldest message of the pair (sender, receiver) with the most of them goes."""
    rows = sorted(rows, key=lambda r: r[0])
    beacons = [r for r in rows if r[3][0] >> 4 == BEACON][-size:]
    kicks: List[Row] = []
    for r in (r for r in rows if r[3][0] >> 4 != BEACON):
        if r[3][1] & 8:                    # a repeat is not kept
            continue
        kicks.append(r)
        if len(kicks) > size:
            pairs = [k[3][4:16] for k in kicks]
            kicks.pop(pairs.index(max(pairs, key=pairs.count)))
    return sorted(beacons + kicks, key=lambda r: r[0])


def lines(rows: Sequence[Row], id_: int = 1, *, up: float = 0.0, why: str = "asked", part: int = 16
          ) -> List[dict]:
    """The ``guard_proof`` lines of these frames; ``up``: the board's seconds of the question."""
    frames = [[round(at * 1000), dbm, raw.hex()] for at, dbm, _dlt, raw in rows]
    parts = [frames[i:i + part] for i in range(0, len(frames), part)] or [[]]
    return [{"t": "guard_proof", "id": id_, "part": i, "of": len(parts), "why": why,
             "up": round(up * 1000), "frames": p} for i, p in enumerate(parts)]


def alarm(kind: str, mac: str = "", ssid: str = "", n: int = 2, up: float = 0.0, channel: int = 6
          ) -> Dict:
    """One ``detection`` line with the text of the real firmware. ``kind``: twin, kick, many,
    flood, names."""
    type_, severity, text = TYPES[kind]
    return {"t": "detection", "type": type_, "severity": severity, "mac": mac, "ssid": ssid,
            "channel": channel, "uptime_ms": round(up * 1000), "evidence": text.format(n=n)}


def day(hours: float = 24.0, seed: int = 5) -> Iterator[Tuple[float, Dict]]:
    """(second, alarm): the real mixture of a day, about 60,000 of them. Two own access points
    share a name, which is reported for ever; one of them disconnects devices all day; own
    devices leave now and then."""
    rnd, out = random.Random(seed), []
    for mac, late in ((sim.ROUTER, 0.0), (sim.ROUTER_2, .2)):
        out += [(k * 3.07 + late, alarm("twin", mac, sim.OWN_NAME, up=k * 3.07 + late))
                for k in range(int(hours * 3600 / 3.07))]
    t = 1.0
    while t < hours * 3600:                # half of the gaps under 3.5 s, one in 100 over 79 s
        out.append((t, alarm("kick", sim.ROUTER, up=t)))
        if rnd.random() < .2:
            out.append((t + rnd.random(), alarm("many", up=t)))
        x = rnd.random()
        t += 3 + rnd.expovariate(1 / (.7 if x < .6 else 5 if x < .97 else 60 if x < .998
                                      else 2400))
    for device in (sim.PHONE, sim.LAMP, sim.CAMERA):
        for _ in range(8):
            t = rnd.random() * hours * 3600
            out.append((t, alarm("kick", device, up=t)))
    return iter(sorted(out, key=lambda x: x[0]))
