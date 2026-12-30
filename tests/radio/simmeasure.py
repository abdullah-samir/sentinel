# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A made-up Pi for root's helper of the 5 GHz ear (deploy/sentinel-measure): its folders, its
driver, NetworkManager and the chip. All of it lies in files, so that a helper that was killed and
the one that tidies up after it see the same Pi."""
from __future__ import annotations

import json
import os
import shutil
import socket
import struct
import time
import types
from pathlib import Path
from typing import Any, List, Optional

SCRIPT = Path(__file__).resolve().parents[2] / "deploy" / "sentinel-measure"
MODEL = "raspberrypi,4-model-b"
USUAL, OURS = "BCM4345/6 version 7.45.265 (28bca26 CY)", "7.45.189 (nexmon.org/csi: 1232edf-1)"
ROUTER, PHONE, LAMP = (bytes([2, 0, 0, 0, 0, n]) for n in (1, 2, 3))


def load() -> types.ModuleType:
    module = types.ModuleType("sentinel_measure")          # leaves no compiled copy beside it
    exec(compile(SCRIPT.read_text(), str(SCRIPT), "exec"), module.__dict__)
    return module


def packet(sender: bytes = ROUTER, spec: int = 0xe02a, first: int = 0x80, how: int = 1,
           dbm: int = -50, many: int = 256, numbers: Optional[bytes] = None) -> bytes:
    """A measurement as the driver hands it to the kernel, from the IP header on."""
    if numbers is None:
        numbers = struct.pack(f"<{2 * many}h", *[(7 * i) % 900 - 450 for i in range(2 * many)])
    status = 112 if many == 64 else 0
    numbers = numbers[:status] + struct.pack("<I", 0x3824 | how) + numbers[status + 4:]
    body = struct.pack("<HbB6sHHHH", 0x1111, dbm, first, sender, 0x260, 0, spec, 0x65) + numbers
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 28 + len(body), 1, 0, 64, 17, 0,
                     bytes([10] * 4), b"\xff" * 4)
    return ip + struct.pack(">HHHH", 5500, 5500, 8 + len(body), 0) + body


class Air(socket.socket):
    """What the packet socket of the helper is here: one end of a pair."""

    def __init__(self) -> None:
        inside, self.chip = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        super().__init__(fileno=inside.detach())
        self.setblocking(False)
        self.chip.setblocking(False)
        self.dead = False

    def recvmsg(self, *args: Any) -> tuple:
        if self.dead:
            raise OSError(100, "Network is down")
        return super().recvmsg(*args)

    def getsockopt(self, *_args: Any) -> bytes:
        return struct.pack("=II", 0, 3)


class Pi:
    """``module`` is the helper, whose dealings with the system all end here."""

    def __init__(self, module: types.ModuleType, root: Path) -> None:
        self.m, self.root = module, root
        self.air: Optional[Air] = None
        self.trouble = {}                      # "rmmod", "modprobe", "firmware", "channel": n times
        self.refuse: List[int] = []            # channels, as the chip writes them, it does not take
        self.kinds = {}                        # adapter -> what nl80211 says it is used as
        self.addressed: List[str] = []         # adapters with an address
        module.ROOT, module.OWNER = root, os.getuid()
        module.run, module.sleep = self.run, lambda s: time.sleep(min(s, .002))
        module.Radio._ask, module.packets = staticmethod(self.ask), self.packets
        module.go_up, module.has_address = self.go_up, lambda name: name in self.addressed

    def build(self) -> "Pi":
        for name, driver in (("wlan0", "usbwifi"), ("wlan2", "brcmfmac"), ("eth0", "wired")):
            self.plug(name, driver)
        for path, said in {
                "sys/module/firmware_class/parameters/path": "",
                "proc/device-tree/compatible": f"{MODEL}\0brcm,bcm2711\0",
                "proc/net/route": "Iface\tDestination\tGateway\nwlan0\t00000000\t010200C0\n",
                "proc/net/packet": "sk RefCnt Type Proto Iface\n0 3 3 888e 3 1 0 0 7\n",
                "sys/module/brcmfmac/holders/brcmfmac_cyw/x": "",
                "run/NetworkManager/conf.d/10-other.conf": "", self.m.FIRMWARE: OURS}.items():
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text(said)
        (self.root / self.m.FIRMWARE).parent.chmod(0o755)
        (self.root / self.m.FIRMWARE).chmod(0o644)
        self.chip(firmware=USUAL)
        self.note(state=30)
        return self

    # --- what lies in files ---------------------------------------------------------------
    def _kept(self, name: str, more: dict) -> dict:
        at = self.root / name
        was = json.loads(at.read_text()) if at.exists() else {}
        if more:
            at.write_text(json.dumps({**was, **more}))
        return {**was, **more}

    def chip(self, **more: Any) -> dict:
        return self._kept("chip.json", more)

    def note(self, **more: Any) -> dict:
        """What NetworkManager knows: of our file, and the state of the chip's adapter."""
        return self._kept("manager.json", more)

    def did(self, text: Optional[str] = None) -> List[str]:
        at = self.root / "did.txt"
        if text is not None:
            with at.open("a") as file:
                file.write(text + "\n")
        return at.read_text().splitlines() if at.exists() else []

    def plug(self, name: str, driver: str) -> None:
        at = self.root / "sys/class/net" / name
        (at / "device/driver").mkdir(parents=True)
        index = self._kept("index.json", {})
        index = self._kept("index.json", {"last": index.get("last", 1) + 1})["last"]
        for what, said in (("ifindex", index), ("type", 1), ("carrier", 0), ("operstate", "down")):
            (at / what).write_text(f"{said}\n")
        (self.root / "sys/module" / driver).mkdir(parents=True, exist_ok=True)
        (at / "device/driver/module").symlink_to(self.root / "sys/module" / driver)

    # --- commands ------------------------------------------------------------------------
    def fails(self, what: str) -> bool:
        self.trouble[what] = self.trouble.get(what, 0) - 1
        return self.trouble[what] >= 0

    def run(self, *argv: str, limit: float = 15) -> tuple:
        said = " ".join(argv)
        if argv[0] == "nmcli":
            return 0, self.nmcli(argv[1:], said)
        self.did(said)
        module = self.root / "sys/module/brcmfmac"
        if argv[0] == "rmmod":
            if self.fails("rmmod") or not module.exists():     # out already
                return 1, ""
            assert argv[1:] == ("brcmfmac_cyw", "brcmfmac")
            for at in (self.root / "sys/class/net").glob("wlan[2-9]"):
                shutil.rmtree(at)
            shutil.rmtree(module)
        elif argv[0] == "modprobe" and not module.exists():
            (module / "holders/brcmfmac_cyw").mkdir(parents=True)
            if not self.fails("modprobe"):
                self.chip(firmware=self.firmware(), channel=0, monitor=0, up=False, saving=2)
                self.plug("wlan3" if self.root.joinpath("renames").exists() else "wlan2",
                          "brcmfmac")
                self.note(state=10 if self.note().get("knows") else 30)
        return 0, ""

    def firmware(self) -> str:
        """What the driver finds: first where the kernel was told to look, then where it always
        does; and first under the name of this very model."""
        path = (self.root / "sys/module/firmware_class/parameters/path").read_text().rstrip("\0")
        for name in (f"brcmfmac43455-sdio.{MODEL}.bin", "brcmfmac43455-sdio.bin"):
            at = Path(path, "brcm", name) if path else None
            if at and at.exists() and not self.fails("firmware"):
                return at.read_text()
            if name.count(MODEL):
                return USUAL
        return USUAL

    def nmcli(self, argv: tuple, said: str) -> str:
        if argv[-1] == "general":
            return "running\n"
        if argv[0] == "-g":
            there = (self.root / "sys/class/net" / argv[-1]).exists()
            return f"{self.note()['state']} (a word)\n" if there else ""
        self.did(said)
        if argv == ("general", "reload", "conf"):
            file = self.root / self.m.NO_MANAGER
            self.note(knows=file.exists() and "driver:brcmfmac" in file.read_text())
        elif argv[:2] == ("device", "set"):
            self.note(state=10 if argv[-1] == "no" else 30)
        return ""

    # --- the chip --------------------------------------------------------------------------
    def go_up(self, name: str) -> None:
        self.chip(up=True)

    def ask(self, family: int, command: int, body: bytes, version: int = 0) -> List[dict]:
        """The kernel's Wi-Fi part: takes the helper's own bytes apart."""
        m, said = self.m, self.m.attributes(body)
        if family == m.CONTROL:
            assert (command, said, version) == (3, {2: b"nl80211\0"}, 1)
            return [{1: struct.pack("=H", 33)}]
        assert family == 33
        name = next((n for n in os.listdir(self.root / "sys/class/net")
                     if m.number(n) == struct.unpack("=I", said[m.A_INDEX])[0]), "")
        if not name:
            raise OSError(19, "No such device")
        if command == m.GET_INTERFACE:
            return [{m.A_KIND: struct.pack("=I", self.kinds.get(name, 2))}]
        assert command == m.VENDOR and name.startswith("wlan") and name != "wlan0"
        assert struct.unpack("=II", said[m.A_MAKER] + said[m.A_COMMAND]) == (0x1018, 1)
        order, length, offset, change, _ = struct.unpack_from("<IiIII", said[m.A_DATA])
        data = said[m.A_DATA][offset:]
        assert offset == 20 and length == len(data)
        answer = self.obey(order, data, bool(change))
        inner = m.attribute(2, answer) + m.attribute(1, struct.pack("=H", len(answer)))
        return [{m.A_MAKER: said[m.A_MAKER], m.A_DATA: inner}]

    def obey(self, order: int, data: bytes, change: bool) -> bytes:
        chip = self.chip()
        ours = "nexmon" in chip["firmware"]
        if not change:
            said = {98: struct.pack("<17I", 0, 0, 0, 6, *[0] * 7, chip.get("number", 0x4345),
                                    *[0] * 5),
                    262: {b"ver": chip["firmware"].encode() + b"\n\0", b"chanspec":
                          struct.pack("<H", chip.get("channel") or 0)}.get(data.split(b"\0")[0])}
            return said[order][:len(data)].ljust(len(data), b"\0")
        if order == 500:
            assert ours and len(data) == 34 and chip["up"]
            spec, on, mask, *filters = struct.unpack("<HBBBBH24sH", data)
            assert (on, mask, filters) == (1, 0x11, [0, 0, 0, bytes(24), 0])
            if self.fails("channel"):
                raise OSError(52, "Invalid exchange")
            if spec not in self.refuse:
                self.chip(channel=spec)
        elif order == 86:
            self.chip(saving=struct.unpack("<I", data)[0])
        elif order == 108:
            assert ours
            self.chip(monitor=struct.unpack("<I", data)[0])
        else:
            raise AssertionError(order)
        return data

    def packets(self, name: str) -> Air:
        chip = self.chip()
        assert chip["monitor"] == 1 and chip["saving"] == 0 and chip["channel"], chip
        self.air = Air()
        self.did("measures")
        return self.air

    # --- is all as it was? ------------------------------------------------------------------
    def as_before(self) -> bool:
        m = self.m
        return (self.chip()["firmware"] == USUAL and len(m.adapters()) == 1
                and not (self.root / m.NO_MANAGER).exists() and not self.note().get("knows")
                and self.note()["state"] == 30
                and (self.root / m.SEARCH).read_text().rstrip("\0") == ""
                and not (self.root / m.RUN / "state.json").exists()
                and not (self.root / m.RUN / "firmware").exists()
                and (self.root / "run/NetworkManager/conf.d/10-other.conf").exists())
