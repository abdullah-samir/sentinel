# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An invented Kismet recording with a known truth, to test the counting of beacons.

``recording(path, loss)`` writes a file like the installed Kismet 2026.10.R1 does (its columns,
address fields and frequencies were read from a file that this Kismet made from an invented
capture): 90 s, an adapter that hops over 13 channels, 0.2 s each, the own access point on
channel 6, neighbours on 1, 6 and 11. Beacons leak into the channels beside. It returns the
truth. Not taken from a real recording: that the list of channels is filled for a live adapter,
and ``tune``, the seconds that changing the channel takes.
"""
from __future__ import annotations

import json
import random
import sqlite3
import struct
from typing import Dict, Iterable, List, Tuple

from tests.radio import simboard as sim

INTERVAL, START = .1024, 1_800_000_000.0
PACKETS = ("ts_sec INT, ts_usec INT, phyname TEXT, sourcemac TEXT, destmac TEXT, transmac TEXT, "
           "frequency REAL, devkey TEXT, packet_len INT, signal INT, datasource TEXT, dlt INT, "
           "packet BLOB, error INT, tags TEXT, datarate REAL, hash INT, packetid INT")
_INSERT = ("INSERT INTO packets (ts_sec, ts_usec, phyname, sourcemac, destmac, transmac, "
           "frequency, signal, dlt, packet, error, tags) VALUES (?, ?, 'IEEE802.11', ?, "
           "'FF:FF:FF:FF:FF:FF', '00:00:00:00:00:00', ?, ?, 127, ?, ?, '')")
Row = Tuple[float, str, float, int, bytes]             # when, sender, kHz, dBm, frame


def frame(kind: int, mac: str, mhz: int = 2437, dbm: int = -63, number: int = 0,
          channel: int = 6, interval: int = 100) -> bytes:
    """A frame with its radio header: 0x80 is a beacon, 0xC0 throws everybody off, 0x08 data."""
    raw = bytes.fromhex(mac.replace(":", ""))
    radio = struct.pack("<BBHIBBHHbx", 0, 0, 16, 1 << 1 | 1 << 2 | 1 << 3 | 1 << 5, 0, 2, mhz,
                        0xa0, dbm)
    head = bytes([kind, 0, 0, 0]) + b"\xff" * 6 + raw + raw + struct.pack(
        "<H", number % 4096 << 4)
    return radio + head + (struct.pack("<QHH", number * 102_400, interval, 0x431)
                           + b"\0\x08Lab-WiFi\x01\x04\x82\x84\x8b\x96\x03\x01" + bytes([channel])
                           if kind == 0x80 else b"\x01\0")


def write(path, rows: Iterable[Row], hops: List[str] = (), hopping: bool = True,
          columns: str = PACKETS, damaged: int = 0) -> None:
    """``damaged``: every so-many-th frame is marked as one that arrived damaged."""
    source = {"kismet.datasource.hopping": int(hopping),
              "kismet.datasource.hop_channels": list(hops)}
    with sqlite3.connect(path) as db:
        db.execute(f"CREATE TABLE packets ({columns})")
        db.executemany(_INSERT, [(int(t), int(t % 1 * 1e6), mac, khz, dbm, packet,
                                  int(bool(damaged and i % damaged == 0)))
                                 for i, (t, mac, khz, dbm, packet) in enumerate(sorted(rows))])
        db.execute("CREATE TABLE datasources (uuid TEXT, typestring TEXT, definition TEXT, "
                   "name TEXT, interface TEXT, json BLOB)")
        db.execute("INSERT INTO datasources VALUES ('u', 'linuxwifi', 'wlan9', 'wlan9', 'wlan9', "
                   "?)", [json.dumps(source)])
        db.execute("CREATE TABLE devices (first_time INT, last_time INT, devkey TEXT, "
                   "phyname TEXT, devmac TEXT, type TEXT, device BLOB)")
        db.execute("CREATE TABLE alerts (ts_sec INT, ts_usec INT, phyname TEXT, devmac TEXT, "
                   "header TEXT, json BLOB)")
    db.close()


def recording(path, loss: float, *, seed: int = 1, seconds: float = 90, channels: int = 13,
              dwell: float = .2, tune: float = .02, begin: float = START,
              kicks: int = 0) -> Dict[str, float]:
    """``loss``: share of the own beacons that are lost ON the right channel; ``kicks``: that
    many forged disconnect frames in the own name, all heard, much stronger than its beacons."""
    r = random.Random(seed)
    visits: List[int] = []
    while len(visits) * dwell < seconds:
        order = list(range(1, channels + 1))
        r.shuffle(order)
        visits += order
    rows: List[Row] = []
    sent = got = 0
    for mac, channel, dbm, lost in ((sim.ROUTER, 6, -63, loss), (sim.STRANGER, 1, -80, .3),
                                    (sim.NEIGHBOUR, 6, -85, loss + (1 - loss) / 2),
                                    (sim.FAR_NEIGHBOUR, 11, -70, .1)):
        at, number = r.random() * INTERVAL, r.randrange(4096)
        while at < seconds:
            visit = int(at / dwell)
            here = visits[visit]
            on, beside = here == channel, abs(here - channel) == 1
            missed = lost if on else .75 + .25 * lost if beside else 1
            heard = at - visit * dwell >= tune and r.random() >= missed
            if mac == sim.ROUTER and on:
                sent, got = sent + 1, got + heard
            if heard:
                mhz, s = 2407 + 5 * here, dbm - (0 if on else 12)
                rows.append((begin + at, mac, mhz * 1000.0, s,
                             frame(0x80, mac, mhz, s, number, channel)))
            at, number = at + INTERVAL, number + 1 + r.randrange(3)
    rows += [(begin + seconds * i / kicks, sim.ROUTER, 2437000.0, -35,
              frame(0xC0, sim.ROUTER, dbm=-35, number=i)) for i in range(kicks)]
    write(path, rows, [str(c) for c in range(1, channels + 1)])
    return {"sent": sent, "heard": got, "share": got / sent}
