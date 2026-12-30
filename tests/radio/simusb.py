# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An invented box to plug boards into: the kernel's USB tree in a folder, ports that can be opened
(pseudo terminals), an esptool that writes into files, and NetworkManager's saved Wi-Fis. For
``deploy/sentinel-ear-kit``, which is made to look only there::

    usb = Usb(tmp_path)
    kit = usb.kit()                                  # the helper, with this folder as its world
    usb.plug(SENSOR, "1-1.4"); usb.plug(Board("new"), "1-1.3")
    usb.touched                                      # what esptool was sent to, by board
"""
from __future__ import annotations

import json
import os
import pty
import shutil
import sys
import types
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT = Path(__file__).resolve().parents[2] / "deploy" / "sentinel-ear-kit"
ITSELF, CH343, CH340, CP210 = "303a:1001", "1a86:55d3", "1a86:7523", "10c4:ea60"
BOX, SECRET, OTHER = "192.0.2.10", "not a real password", "another one"


@dataclass
class Board:
    """A thing with a USB plug. ``kind`` and ``serial`` are what it says of itself there."""
    name: str
    kind: str = CH343
    serial: str = ""
    chip: str = "ESP32-S3"
    flash: str = "16MB"
    mac: str = "02:00:00:00:0b:01"
    mood: str = "good"                   # "dumb": does not answer; "locked"; "slow": only at the
    #                                      low speed; "weak": loses the cable while it is written
    ports: int = 1                       # a phone or a stick has none
    hub: bool = False


SENSOR = Board("sensor", serial="5A00000001")


def load() -> types.ModuleType:
    module = types.ModuleType("sentinel_ear_kit")          # leaves no compiled copy beside it
    exec(compile(SCRIPT.read_text(), str(SCRIPT), "exec"), module.__dict__)
    return module


@dataclass
class Wifi:
    name: str = "Example Wi-Fi"
    how: str = "wpa-psk"
    password: str = SECRET
    hidden: str = "no"
    flags: str = "0"
    mode: str = "infrastructure"


@dataclass
class Usb:
    root: Path
    boards: Dict[str, Tuple[Board, int]] = field(default_factory=dict)   # socket -> (board, nr)
    wifis: Dict[str, Wifi] = field(default_factory=lambda: {"u1": Wifi()})
    own: str = "u1"
    sight: List[Tuple[str, int]] = field(default_factory=lambda: [("Example Wi-Fi", 2437)])
    late: List[Tuple[str, int]] = field(default_factory=list)             # heard at the second look
    land: str = "country EG: DFS-ETSI\n"

    def __post_init__(self) -> None:
        for name in ("sys/class/tty", "sys/bus/usb/devices", "sys/dev/char", "dev/serial/by-id",
                     "dev/serial/by-path", "proc/net", "usr/lib/python3/dist-packages/esptool"):
            (self.root / name).mkdir(parents=True)
        (self.root / "usr/lib/python3/dist-packages/esptool/__main__.py").touch()
        (self.root / "proc/net/route").write_text(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
            "wlan0\t00000000\t010200C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
            "wlan0\t000200C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n")
        self.numbers, self._open, self._made = 1, {}, {}
        self.asked: List[Tuple[str, ...]] = []             # commands that the helper has run

    # --- plugs -----------------------------------------------------------------------------
    def plug(self, board: Board, socket: str) -> None:
        self.unplug(socket)
        self.numbers += 1
        self.boards[socket] = board, self.numbers
        at = self.root / "sys/devices/usb1" / socket
        at.mkdir(parents=True)
        maker, model = board.kind.split(":")
        said = {"idVendor": maker, "idProduct": model, "devnum": str(self.numbers),
                "bDeviceClass": "09" if board.hub else "00"}
        if board.serial:
            said["serial"] = board.serial
        for name, text in said.items():
            (at / name).write_text(text + "\n")
        self._link(socket, "sys/bus/usb/devices/" + socket, at)
        stem = "ttyACM" if board.kind in (ITSELF, CH343) else "ttyUSB"
        for n in range(board.ports):
            name = next(f"{stem}{i}" for i in range(99)
                        if not os.path.lexists(self.root / f"dev/{stem}{i}"))
            ours, theirs = pty.openpty()
            device = os.fstat(theirs).st_rdev
            self._open.setdefault(socket, []).extend([ours, theirs])
            tty = at / f"{socket}:1.{n}" / "tty" / name
            tty.mkdir(parents=True)
            self._link(socket, f"sys/class/tty/{name}", tty)
            self._link(socket, f"sys/dev/char/{os.major(device)}:{os.minor(device)}", tty)
            self._link(socket, f"dev/{name}", Path(os.ttyname(theirs)))
            self._link(socket, f"dev/serial/by-path/usb-0:{socket}:1.{n}", Path("../..") / name)
            self._link(socket, f"dev/serial/by-id/usb-{board.kind.replace(':', '_')}_"
                               f"{board.serial or 'none'}-if0{n}", Path("../..") / name)
        self._write()

    def _link(self, socket: str, name: str, to: Path) -> None:
        at = self.root / name
        if at.is_symlink():                                # the last one that came has the name
            at.unlink()
        at.symlink_to(to)
        self._made.setdefault(socket, []).append((at, str(to)))

    def unplug(self, socket: str) -> None:
        if self.boards.pop(socket, None) is None:
            return
        for at, to in self._made.pop(socket, []):
            if at.is_symlink() and os.readlink(at) == to:
                at.unlink()
        for fd in self._open.pop(socket, []):
            os.close(fd)
        shutil.rmtree(self.root / "sys/devices/usb1" / socket)
        self._write()

    def close(self) -> None:
        for socket in list(self.boards):
            self.unplug(socket)

    def read_by_dashboard(self, socket: str) -> None:
        """The dashboard has the port of this board open."""
        at = self.root / "proc/1000/fd/7"
        at.parent.mkdir(parents=True, exist_ok=True)
        at.unlink(missing_ok=True)
        at.symlink_to(os.readlink(self.root / "dev" / self.port(socket)))

    def port(self, socket: str) -> str:
        """Its name, such as ttyACM0."""
        at = self.root / "sys/devices/usb1" / socket
        return next(at.glob("*/tty/*")).name

    def _write(self) -> None:
        """What the invented esptool has to know."""
        (self.root / "boards.json").write_text(json.dumps({
            os.ttyname(self._open[s][1]): vars(b) for s, (b, _n) in self.boards.items()
            if s in self._open}))

    # --- the helper in this world --------------------------------------------------------------
    def kit(self) -> types.ModuleType:
        kit = load()
        kit.ROOT, kit.run = self.root, self.run
        kit.WRITER = [sys.executable, "-I", "-u", str(Path(__file__).with_name("simesptool.py")),
                      str(self.root)]
        kit.TURN_S, kit.CALM_S = .02, .1
        return kit

    @property
    def touched(self) -> List[Dict[str, Any]]:
        """Every start of esptool: {"board": its name, "words": [...]}."""
        at = self.root / "touched"
        return [json.loads(x) for x in at.read_text().splitlines()] if at.exists() else []

    def memory(self, board: Board) -> bytes:
        return (self.root / f"flash-{board.name}").read_bytes()

    def run(self, *words: str, limit: float = 15) -> Tuple[int, str]:
        """nmcli and iw."""
        self.asked.append(words)
        if words == ("iw", "reg", "get"):
            return 0, "global\n" + self.land + "\n\nphy#1\ncountry 99: DFS-UNSET\n"
        said = " ".join(words)
        if "GENERAL.CON-UUID" in said:
            return 0, self.own + "\n"
        if "IP4.ADDRESS" in said:
            return 0, BOX + "/24\n"
        if "UUID,TYPE" in said:
            return 0, "".join(f"{u}:802-11-wireless\n" for u in self.wifis) + "u9:tun\n"
        if "SSID,FREQ" in said:
            seen = self.sight + (self.late if words[-1] == "yes" else [])
            return 0, "".join(f"{name}:{mhz} MHz\n" for name, mhz in seen)
        w: Optional[Wifi] = self.wifis.get(words[-1])
        if w is None:
            return 0, ""
        out = [w.name, w.hidden, w.mode, *([w.how, w.flags, w.password] if w.how else [])]
        return 0, "\n".join(out) + "\n"
