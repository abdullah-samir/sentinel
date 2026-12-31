# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A fresh look at the Pi's own Wi-Fi connection. It only asks the kernel; nothing is sent.

What the numbers are worth depends on the adapter's driver. The one in use today has no
counter of beacons, always names its highest rate, and smooths the strength: after a move it
is right to one or two dB after about six seconds. So fields that a driver does not have are
None, and nobody may read a None as zero.
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from core.radio.known import IW, Link, parse_link
from core.this_device import default_route


@dataclass(frozen=True)
class Reading:
    connected: bool
    bssid: str = ""
    signal: Optional[int] = None           # dBm
    inactive_ms: Optional[int] = None      # since the last frame from the access point
    rx_packets: Optional[int] = None       # all since the connection was made
    tx_packets: Optional[int] = None
    tx_failed: Optional[int] = None
    beacon_rx: Optional[int] = None        # its growth can be held against the time
    beacon_loss: Optional[int] = None      # NOT lost beacons: how often a whole row was missing
    mhz: Optional[int] = None              # where the access point is; None: not known


def _ask(*words: str) -> str:
    try:
        return subprocess.run([IW, "dev", *words], capture_output=True, text=True,
                              errors="replace", timeout=4, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def parse_station(said: str) -> dict:
    """What ``iw dev X station get <address>`` prints, as the fields of a Reading."""
    def n(label: str) -> Optional[int]:
        m = re.search(rf"^\s*{label}:\s*(-?\d+)", said, re.M)
        return int(m.group(1)) if m else None
    return {"signal": n("signal"), "inactive_ms": n("inactive time"), "rx_packets": n("rx packets"),
            "tx_packets": n("tx packets"), "tx_failed": n("tx failed"),
            "beacon_rx": n("beacon rx"), "beacon_loss": n("beacon loss")}


def read(link: Optional[Link]) -> Reading:
    """The connection of ``link.iface`` now, whatever access point it is on by now. Takes some
    hundredths of a second: on the engine only inside a job."""
    now = parse_link(link.iface, _ask(link.iface, "link")) if link else None
    if now is None:
        return Reading(False)
    more = parse_station(_ask(link.iface, "station", "get", now.bssid))
    if more["signal"] is None or not -127 <= more["signal"] < 0:
        more["signal"] = now.signal
    return Reading(True, now.bssid, **more, mhz=now.mhz)


def here(proc: Path = Path("/proc/net")) -> Optional[int]:
    """How strongly the Pi receives its own Wi-Fi, in dBm: of the interface with the way to the
    internet. None over a cable, or when it is not known. Reads two small files."""
    iface = default_route(proc)[0]
    try:
        for row in (proc / "wireless").read_text().splitlines()[2:]:
            name, _, values = row.partition(":")
            if iface and name.strip() == iface:
                dbm = round(float(values.split()[2]))
                return dbm if -127 <= dbm < 0 else None
    except (OSError, ValueError, IndexError, OverflowError):
        pass
    return None
