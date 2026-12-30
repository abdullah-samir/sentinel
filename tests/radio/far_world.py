# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An invented Pi (``tests/core/iw_world.py``) whose stick for 5 GHz really hears something: a
program in place of ``dumpcap`` writes frames into the pipe, those of the channel on which the
stick is at that moment, and ends as the real one does when the stick is pulled out::

    pi = FarWorld(tmp_path, monkeypatch)
    pi.on(36, beacon(ROUTER_5, 36), beacon(ELSE, 36, b"Next door"))
    pi.plug("wlan2", NANO)
"""
from __future__ import annotations

import os
import sys
import time
from typing import Callable, Dict, Tuple

from core import bands
from core.radio import adapter, far_ear
from core.state import get_interface_registry
from tests.core.iw_world import World
from tests.radio.five_frames import radio

_PROGRAM = '''#!{python} -IS
import os, struct, sys, time
net, air = {net!r}, {air!r}
iface = sys.argv[sys.argv.index("-i") + 1]
out = sys.stdout.buffer
out.write(b"\\xd4\\xc3\\xb2\\xa1" + bytes(16) + struct.pack("<I", 127))
out.flush()
while os.path.exists(os.path.join(net, iface)):
    try:
        with open(os.path.join(net, iface, "channel")) as fh:
            channel = fh.read().strip()
        with open(os.path.join(air, channel), "rb") as fh:
            raw = fh.read()
    except OSError:
        raw = b""
    at = 0
    while at < len(raw):
        size, = struct.unpack_from("<I", raw, at)
        frame, now = raw[at + 4:at + 4 + size], time.time()
        out.write(struct.pack("<IIII", int(now), int(now % 1 * 1e6), size, size) + frame)
        at += 4 + size
    out.flush()
    time.sleep(.03)
sys.stderr.write("The network adapter on which the capture was being done is no longer running")
sys.exit(1)
'''


class FarWorld(World):
    def __init__(self, tmp_path, monkeypatch, **more) -> None:
        super().__init__(tmp_path, monkeypatch, **more)
        self.air, self.done = self.root / "air", []            # what was done as root
        programs = self.root / "bin"
        self.air.mkdir()
        programs.mkdir()
        program = programs / "dumpcap"
        program.write_text(_PROGRAM.format(python=sys.executable, net=str(self.net),
                                           air=str(self.air)))
        program.chmod(0o755)
        monkeypatch.setenv("PATH", f"{programs}{os.pathsep}{os.environ['PATH']}")
        monkeypatch.setattr(adapter, "_root", self._as_root)

    def on(self, channel: int, *frames: bytes, dbm: int = -60) -> None:
        """What is sent on this channel from now on, again and again; nothing: silence."""
        raw = b"".join(len(p).to_bytes(4, "little") + p for p in
                       (radio(channel, dbm, rate=12) + f for f in frames))
        new = self.air / f".{channel}"
        new.write_bytes(raw)
        os.replace(new, self.air / str(channel))

    def _as_root(self, *args: str) -> Tuple[int, str]:
        self.done.append(args)
        iface = args[args.index("dev") + 1] if "dev" in args else args[3]
        here = self.net / iface
        if not here.exists():
            return 1, "No such device"
        if "type" in args:
            self.listens(iface, args[-1] == "monitor")
        elif "freq" in args:
            (here / "channel").write_text(str(bands.channel(int(args[args.index("freq") + 1]))))
        return 0, ""

    def mode(self, iface: str) -> str:
        return {"803": "monitor", "1": "managed"}[(self.net / iface / "type").read_text().strip()]


def quick(monkeypatch) -> None:
    """The waits of the ear in hundredths of a second."""
    for name, value in (("LOOK_S", .05), ("SETTLE_S", .05), ("IDLE_S", .3), ("VISIT_S", .12),
                        ("START_S", .4), ("AFTER_S", .1)):
        monkeypatch.setattr(far_ear, name, value)


def until(fits: Callable[[], object], seconds: float = 20.0) -> object:
    """Wait until this is so; its value."""
    end = time.monotonic() + seconds
    while not (said := fits()):
        assert time.monotonic() < end, "that did not happen in time"
        time.sleep(.02)
    return said


def holders(config) -> Dict[str, str]:
    """Who has which adapter."""
    return {iface: held["run_id"] for iface, held in
            get_interface_registry(config).reservations().items() if held["alive"]}


__all__ = ["FarWorld", "holders", "quick", "until"]
