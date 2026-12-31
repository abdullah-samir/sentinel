# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An invented Pi with Wi-Fi adapters that can be plugged in and pulled out while a test runs:
a tree like ``/sys/class/net`` and the answers of ``iw``::

    pi = World(tmp_path, monkeypatch)              # nothing is plugged in
    pi.plug("wlan0", STICK_24, linked=True)        # the box's own connection
    pi.plug("wlan1", NANO)                         # the ear for 5 GHz
    pi.unplug("wlan1")

The answers of the 2.4 GHz stick, of the built-in chip and of the rules of the country are written
down from the Pi (iw 6.9, kernel 6.18). Those of the T2U Nano follow the source of its driver
(rtw88): nobody here has seen a real one yet. The addresses are invented.
"""
from __future__ import annotations

import shutil
from dataclasses import dataclass
from typing import Dict, List, Tuple

from core import adapters, bands
from core.radio import adapter, known

EGYPT = """global
country EG: DFS-ETSI
\t(2402 - 2483 @ 40), (N/A, 20), (N/A), NO-OUTDOOR
\t(5150 - 5250 @ 80), (N/A, 23), (N/A), NO-OUTDOOR, AUTO-BW
\t(5250 - 5350 @ 80), (N/A, 20), (0 ms), NO-OUTDOOR, DFS, AUTO-BW
\t(5925 - 6425 @ 320), (N/A, 23), (N/A), NO-OUTDOOR
\t(57000 - 66000 @ 2160), (N/A, 40), (N/A), NO-OUTDOOR

phy#1
country 99: DFS-UNSET
\t(2402 - 2482 @ 40), (6, 20), (N/A)
\t(2474 - 2494 @ 20), (6, 20), (N/A)
\t(5140 - 5360 @ 160), (6, 20), (N/A)
\t(5460 - 5860 @ 160), (6, 20), (N/A)
"""
NO_COUNTRY = """global
country 00: DFS-UNSET
\t(2402 - 2472 @ 40), (N/A, 20), (N/A)
\t(2457 - 2482 @ 20), (N/A, 20), (N/A), AUTO-BW, NO-IR
\t(2474 - 2494 @ 20), (N/A, 20), (N/A), NO-OFDM, NO-IR
\t(5170 - 5250 @ 80), (N/A, 20), (N/A), AUTO-BW, NO-IR
\t(5250 - 5330 @ 80), (N/A, 20), (0 ms), DFS, AUTO-BW, NO-IR
\t(5735 - 5835 @ 80), (N/A, 20), (N/A), NO-IR
"""

_HEAD = """Wiphy {phy}
\twiphy index: {index}
\tmax # scan SSIDs: 9
\tSupported Ciphers:
\t\t* CCMP-128 (00-0f-ac:4)
\tAvailable Antennas: TX 0 RX 0
\tSupported interface modes:
"""
_TAIL = """\tSupported commands:
\t\t * new_interface
\t\t * set_interface
\t\t * start_ap
\t\t * set_channel
\t\t * connect
\tsoftware interface modes (can always be added):
{software}\tDevice supports scan flush.
\tSupported TX frame types:
\t\t * managed: 0x00 0x10 0x20 0x30 0x40 0x50 0x60 0x70 0x80
\t\t * AP: 0x00 0x10 0x20 0x30 0x40 0x50 0x60 0x70 0x80
"""
_VHT = """\t\tVHT Capabilities ({number}):
\t\t\tMax MPDU length: 3895
\t\t\tSupported Channel Width: neither 160 nor 80+80
"""
RADAR, QUIET, OFF = " (no IR, radar detection)", " (no IR)", "disabled"


def _band(number: int, rows: Dict[int, str], vht: str = "") -> str:
    lines = [f"\tBand {number}:", "\t\tCapabilities: 0x1972", "\t\t\tHT20/HT40",
             "\t\t\tStatic SM Power Save", "\t\t\tDSSS/CCK HT40",
             *(_VHT.format(number=vht).rstrip("\n").split("\n") if vht else ()),
             "\t\tBitrates (non-HT):", "\t\t\t* 6.0 Mbps", "\t\tFrequencies:"]
    for mhz, how in rows.items():
        shown = bands.channel(mhz) or (mhz - 5000) // 5
        lines.append(f"\t\t\t* {mhz}.0 MHz [{shown}] "
                     + ("(disabled)" if how == OFF else f"(20.0 dBm){how}"))
    return "\n".join(lines) + "\n"


def _answer(modes: str, *parts: str, monitor: bool) -> str:
    return _HEAD + "".join(f"\t\t * {m}\n" for m in modes.split()) + "".join(parts) \
        + _TAIL.replace("{software}", "\t\t * monitor\n" if monitor else "")


def _rows(*parts: Tuple[range, str]) -> Dict[int, str]:
    return {5000 + 5 * c: how for channels, how in parts for c in channels}


@dataclass(frozen=True)
class Model:
    driver: str
    usb: str                               # the maker's number, "" when it is built in
    phy: str                               # what "iw phy <phy> info" prints


_LOW = {bands.mhz(c): "" for c in range(1, 14)}
_LOW_CHIP = {bands.mhz(c): "" if c < 12 else OFF for c in range(1, 15)}
_HIGH_CHIP = _rows((range(34, 35), OFF), (range(36, 49, 4), ""), (range(38, 47, 4), OFF),
                   (range(52, 65, 4), RADAR), (range(100, 145, 4), RADAR),
                   (range(149, 166, 4), ""))
_HIGH_NANO = _rows((range(36, 49, 4), ""), (range(52, 65, 4), RADAR), (range(100, 145, 4), RADAR),
                   (range(149, 166, 4), QUIET))
# The stick of today (RTL8188EUS). Its driver lists 802.11ac on 2.4 GHz, which does not exist.
STICK_24 = Model("8188eu", "2357", _answer(
    "IBSS managed AP monitor P2P-client P2P-GO", _band(1, {**_LOW, 2484: OFF}, "0x00000010"),
    monitor=True))
# The Pi's built-in chip (BCM43455) with the driver of the system.
CHIP = Model("brcmfmac", "", _answer(
    "IBSS managed AP P2P-client P2P-GO P2P-device", _band(1, _LOW_CHIP),
    _band(2, _HIGH_CHIP, "0x00001020"), monitor=False))
# The same chip on the day a driver is loaded that lets it listen. Not tried here.
CHIP_LISTENS = Model("brcmfmac", "", _answer(
    "IBSS managed AP monitor P2P-client P2P-GO P2P-device", _band(1, _LOW_CHIP),
    _band(2, _HIGH_CHIP, "0x00001020"), monitor=True))
# TP-Link Archer T2U Nano (RTL8811AU, 2357:011e): the ear for 5 GHz.
NANO = Model("rtw88_8821au", "2357", _answer(
    "IBSS managed AP AP/VLAN monitor P2P-client P2P-GO", _band(1, {**_LOW, 2484: OFF}),
    _band(2, _HIGH_NANO, "0x03c001a2"), monitor=True))


class World:
    """What ``core.adapters`` sees while the test runs."""

    def __init__(self, tmp_path, monkeypatch, country: str = EGYPT) -> None:
        self.root, self.net = tmp_path / "pi", tmp_path / "pi" / "net"
        self.net.mkdir(parents=True)
        self.country, self.asked = country, []
        self.linked: List[str] = []        # carry a connection, the box's own way first
        self.ssh = ""
        self._phys: Dict[str, Model] = {}
        self._number = 0
        monkeypatch.setattr(adapters, "SYS_NET", self.net)
        monkeypatch.setattr(adapter, "SYS_NET", self.net)
        monkeypatch.setattr(adapters, "_book", adapters._Book())
        monkeypatch.setattr(adapters, "_iw", self.iw)
        monkeypatch.setattr(adapters, "default_route_iface",
                            lambda: self.linked[0] if self.linked else None)
        monkeypatch.setattr(adapters, "self_link_reason", lambda iface: (
            f"{iface} carries the default route" if iface in self.linked[:1] else
            f"{iface} carries the active SSH connection" if iface == self.ssh else ""))
        monkeypatch.setattr(known, "links", lambda: [
            known.Link(iface, "00:00:5E:00:53:01") for iface in self.linked])

    def plug(self, iface: str, model: Model, *, linked: bool = False, mac: str = "",
             listening: bool = False) -> str:
        """It appears, as after plugging it in: with a new number of its radio. Returns its
        address."""
        number, self._number = self._number, self._number + 1
        mac = mac or f"02:00:00:00:00:{number + 0x10:02x}"
        port = self.root / "devices" / (f"1-1.{number}" if model.usb else "soc") / f"dev{number}"
        port.mkdir(parents=True)
        if model.usb:
            (port.parent / "idVendor").write_text(model.usb + "\n")
        (self.root / "drivers" / model.driver).mkdir(parents=True, exist_ok=True)
        (port / "driver").symlink_to(self.root / "drivers" / model.driver)
        here = self.net / iface
        (here / "phy80211").mkdir(parents=True)
        (here / "device").symlink_to(port)
        for name, value in (("address", mac), ("addr_assign_type", 0), ("operstate", "up"),
                            ("phy80211/macaddress", mac), ("phy80211/name", f"phy{number}"),
                            ("phy80211/index", number)):
            (here / name).write_text(f"{value}\n")
        self._phys[f"phy{number}"] = model
        self.listens(iface, listening)
        if linked:
            self.linked.append(iface)
        return mac

    def unplug(self, iface: str) -> None:
        self._phys.pop((self.net / iface / "phy80211" / "name").read_text().strip())
        shutil.rmtree(self.net / iface)
        self.linked = [i for i in self.linked if i != iface]

    def second(self, iface: str, of: str) -> None:
        """Another interface on the same radio, as some tools make one to listen."""
        shutil.copytree(self.net / of, self.net / iface, symlinks=True)
        self.listens(iface, True)

    def listens(self, iface: str, on: bool = True) -> None:
        (self.net / iface / "type").write_text("803\n" if on else "1\n")

    def iw(self, *args: str) -> str:
        self.asked.append(args)
        if args == ("reg", "get"):
            return self.country
        if args[0] == "phy" and args[2:] == ("info",) and args[1] in self._phys:
            return self._phys[args[1]].phy.replace("{phy}", args[1]).replace(
                "{index}", args[1][3:])
        return ""


__all__ = ["CHIP", "CHIP_LISTENS", "EGYPT", "Model", "NANO", "NO_COUNTRY", "STICK_24", "World"]
