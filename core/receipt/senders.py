# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who else on this box was sending? The kernel gives a packet the number of a control group;
systemd has one for each service, and the folder of the group has the service's name."""
from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Dict, Tuple

GROUPS = Path("/sys/fs/cgroup")
SYSTEM = ("system", "The system itself, and what it passed on for others")
GONE = ("gone", "Programs that have ended since")
PERSON = ("person", "Somebody signed in on the box")

_HOTSPOT = ("hotspot", "Its own hotspots")
_NETWORK = ("network", "Keeping the network connection")
_TUNNEL = ("tunnel", "The tunnel to the internet")
_SERVICES = {
    "cloudflared": _TUNNEL, "sentinel-tunnel": _TUNNEL,
    "tailscaled": ("remote", "Remote access (Tailscale)"),
    "sentinel-dashboard": ("dashboard", "Its own pages and the movement radar"),
    "sentinel-panel": ("panel", "The front panel"),
    "sentinel-tripwire": ("tripwire", "The Tripwire"),
    "sentinel-feeds": ("feeds", "Fresh lists of weaknesses"),
    "sentinel-mgmt-ap": _HOTSPOT, "sentinel-mgmt-proxy": _HOTSPOT,
    "sentinel-provisioning": _HOTSPOT, "sentinel-portal": _HOTSPOT,
    "NetworkManager": _NETWORK, "wpa_supplicant": _NETWORK, "dhcpcd": _NETWORK,
    "systemd-networkd": _NETWORK,
    "systemd-timesyncd": ("time", "The clock"), "chrony": ("time", "The clock"),
    "systemd-resolved": ("names", "Questions for names"),
    "avahi-daemon": ("avahi", "Telling the network its name (Avahi)"),
    "ssh": PERSON,
}
_UNIT = re.compile(r"([^/]+)\.(service|scope)(?=/|$)")


def sender(path: str) -> Tuple[str, str]:
    """(key, label) for the path of a control group below ``/sys/fs/cgroup``."""
    if path.startswith("/user.slice/"):
        return PERSON
    units = _UNIT.findall(path)
    if not units:
        return SYSTEM
    name = units[-1][0]
    if units[-1][1] == "scope" and name.startswith("docker-"):
        return "container", "A container"
    name = name.split("@")[0].replace("\\x2d", "-")
    name = "".join(c for c in name if c.isprintable())[:40]
    return _SERVICES.get(name) or (f"unit:{name}", name)


class Senders:
    """The names of the groups by their numbers. A number is looked up when it is seen for the
    first time, at most once a second, and never given to another group again."""

    def __init__(self, groups: Path = GROUPS) -> None:
        self._groups = groups
        self._known: Dict[int, Tuple[str, str]] = {0: SYSTEM}
        self._looked = -1e9
        self._look()

    def __call__(self, number: int) -> Tuple[str, str]:
        if number not in self._known and time.monotonic() - self._looked > 1:
            self._look()
            self._known.setdefault(number, GONE)
        return self._known.get(number, GONE)

    def _look(self) -> None:
        self._looked = time.monotonic()
        top = str(self._groups)
        for folder, _below, _files in os.walk(top):
            try:
                self._known[os.stat(folder).st_ino] = sender(folder[len(top):] or "/")
            except OSError:
                continue
