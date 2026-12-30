# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The radar's second ear: the Pi's own Wi-Fi chip measures waves on a 5 GHz channel.

The board hears 2.4 GHz only. The chip that is built into the Pi can measure on 5 GHz when it has
another firmware. Only root can load that, so a small program of root's does it (`sentinel-measure`,
deploy/measure/README.md): whoever connects to its socket and names a channel gets every measured
frame, and when the connection ends the chip is as before. This file is the other side: a thread
that connects, turns what comes into the waves that ``core/radio/signals`` works with, and comes
back after a while when it was sent away. It never raises and nobody ever waits for it. Without
that program there is nothing to connect to, and it says so.

What the chip measures of a frame are 256 numbers (at 80 MHz), one for each carrier. Devices send
some frames 80 MHz wide and others 20, so only the 52 carriers that every frame has are used: those
of the network's own 20 MHz channel. They are the same ones that the board measures on 2.4 GHz.

Of an access point only the frames are used that are sent the old way: its calls, ten a second, and
its receipts. The quick ones it aims at one device ("beamforming"), so their shape changes with
whom it speaks to, and that would look like somebody who walks.

The times are seconds of CLOCK_MONOTONIC, the clock of the pings; the kernel notes them when a
frame comes, not when somebody gets round to it.
"""
from __future__ import annotations

import json
import logging
import socket
import struct
import threading
import time
from array import array
from collections import deque
from typing import Any, Callable, Deque, Dict, Iterator, List, NamedTuple, Optional, Tuple

from core import bands

log = logging.getLogger("sentinel.radio")

SOCKET = "/run/sentinel-measure.sock"
CARRIER_MHZ = .3125
HEAD = struct.Struct("<cH")                # of a message: its kind and length
MEASURED = struct.Struct("<dbBB6s")        # when, dBm, how it was sent, its first byte, the sender
OLD_WAY, NEW_WAY = 11, 16                  # as the board tells speeds: 6 Mbit/s, 802.11n and later
CALL, ANSWER = 0x80, 0x50                  # first bytes of frames that only access points send
KEPT = 4000                                # measurements that wait for the radar: ten seconds
BELIEVED, SENDERS = 5, 400                 # nobody checks a frame's address: a damaged one is not
#                                            measured five times. So many are counted
SILENT_S = 150.0                           # nothing from the other side, not even a word: it hangs.
#                                            To load a driver that hangs takes two minutes
AGAIN_S = (20.0, 60.0, 300.0, 900.0)       # until it knocks again, longer every time
GOOD_S = 60.0                              # it has measured for so long: the next time is the first

NOT_THERE = "Measuring on 5 GHz is not installed."
BROKE_OFF = "The measuring on 5 GHz broke off."


class Measured(NamedTuple):
    """One frame, as the chip has measured it."""
    at: float                              # CLOCK_MONOTONIC
    mac: str
    dbm: int
    rate: int                              # OLD_WAY or NEW_WAY
    point: bool                            # is it an access point that sent it?
    iq: bytes                              # 52 carriers from -26 to 26: imaginary, real part


class Ear(NamedTuple):
    """How it is with the ear now."""
    state: str                             # "off", "starts", "on", "waits" (it tries again later)
    why: str = ""                          # why it does not measure, in a sentence
    channel: Optional[int] = None
    width: Optional[int] = None            # MHz
    a_second: int = 0                      # frames that the chip measured in the last second
    since: Optional[float] = None          # when it began to measure
    again: int = 0                         # so often the chip was loaded again since then


def middle_of(channel: int, width: int) -> int:
    """The number in the middle of the wide channel that this 20 MHz channel is a part of."""
    if width == 20:
        return channel
    first = 149 if channel >= 149 else 100 if channel >= 100 else 36
    wide = width // 5                                          # 40 MHz are 8 numbers, 80 are 16
    return first + (channel - first) // wide * wide + wide // 2 - 2


def own_piece(channel: int, width: int) -> Tuple[slice, slice]:
    """Where the carriers -26 to -1 and 1 to 26 of the own 20 MHz lie in a measurement: numbers
    of 16 bit, two for each carrier. The chip begins with the carrier in the middle of the whole
    width and goes up; those below the middle are the second half."""
    many = round(width / CARRIER_MHZ)
    at = round((channel - middle_of(channel, width)) * 5 / CARRIER_MHZ) % many
    below = (at - 26) % many
    return slice(2 * below, 2 * (below + 26)), slice(2 * (at + 1), 2 * (at + 27))


def wave(numbers: bytes, piece: Tuple[slice, slice]) -> Optional[bytes]:
    """The own piece of a measurement as a row of the signal chain, None when there is nothing in
    it. The chip counts to some thousands, a row to 127: the strongest carrier gets that. How strong
    the frame was as a whole says ``dbm``, and the chain makes all waves equally strong anyway."""
    all_ = array("h", numbers)
    if struct.pack("=H", 1) != struct.pack("<H", 1):
        all_.byteswap()
    own = all_[piece[0]] + all_[piece[1]]
    most = max(max(own), -min(own)) if len(own) == 104 else 0
    if not most:
        return None
    less = 127 / most
    out = array("b", bytes(104))
    out[0::2] = array("b", [round(x * less) for x in own[1::2]])
    out[1::2] = array("b", [round(x * less) for x in own[0::2]])
    return out.tobytes()


def messages(got: bytearray) -> Iterator[Tuple[bytes, bytes]]:
    """Takes the whole messages out of what has come so far. ValueError: that is none of ours."""
    at = 0
    try:
        while len(got) - at >= HEAD.size:
            kind, length = HEAD.unpack_from(got, at)
            if kind not in (b"J", b"M") or length > 8192:
                raise ValueError("not a message of the measuring program")
            end = at + HEAD.size + length
            if end > len(got):
                return
            yield kind, bytes(got[at + HEAD.size:end])
            at = end
    finally:
        del got[:at]


class Senders:
    """Who was measured lately. The chip does not check whether a frame arrived whole, so an address
    counts only when it has come some times; and only calls tell who is an access point."""

    def __init__(self) -> None:
        self._seen: Dict[bytes, List[Any]] = {}                # address: times, last time, point?

    def know(self, mac: bytes, first: int, at: float) -> Optional[bool]:
        """Is it an access point? None: nobody that is believed yet."""
        who = self._seen.get(mac)
        if who is None:
            if len(self._seen) >= SENDERS:
                self._seen = {k: v for k, v in self._seen.items() if v[0] >= BELIEVED
                              and at - v[1] < 60}
                if len(self._seen) >= SENDERS:
                    return None
            who = self._seen[mac] = [0, at, False]
        who[0], who[1] = who[0] + 1, at
        who[2] = who[2] or first in (CALL, ANSWER)
        return who[2] if who[0] >= BELIEVED else None


class Measurer:
    """The thread. ``want`` and ``take`` are the radar's; both return at once."""

    def __init__(self, mono: Callable[[], float] = time.monotonic, path: str = SOCKET) -> None:
        self._mono, self._path = mono, path
        self._lock = threading.Lock()
        self._change = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._wanted: Optional[int] = None
        self._rows: Deque[Measured] = deque(maxlen=KEPT)
        self._ear = Ear("off")

    # --- the radar's side -------------------------------------------------------------------
    def want(self, channel: Optional[int]) -> None:
        """Measure on this channel from now on. None: no longer; the chip goes back."""
        channel = channel if bands.band(channel) == "5" else None
        with self._lock:
            if channel == self._wanted:
                return
            self._wanted = channel
            self._rows.clear()
            self._ear = Ear("starts", channel=channel) if channel else Ear("off")
            self._change.set()
            if channel and self._thread is None:
                self._thread = threading.Thread(target=self._loop, name="radio-measure",
                                                daemon=True)
                self._thread.start()

    def take(self) -> List[Measured]:
        """What was measured since the last time."""
        out = []
        while self._rows:
            out.append(self._rows.popleft())
        return out

    @property
    def ear(self) -> Ear:
        return self._ear

    # --- the thread -------------------------------------------------------------------------
    def _loop(self) -> None:
        times = 0
        while True:
            with self._lock:
                self._change.clear()
                channel = self._wanted
                if channel is None:
                    self._thread = None                        # the next wish starts another one
                    return
            began = self._mono()
            try:
                why = self._measure(channel)
            except Exception:                                  # noqa: BLE001 - it must go on
                log.exception("measuring on 5 GHz")
                why = BROKE_OFF
            if self._wanted != channel:
                times = 0
                continue
            since = self._ear.since
            times = 0 if since is not None and self._mono() - max(began, since) > GOOD_S else times
            self._tell(channel, Ear("waits", why, channel))
            log.info("measuring on 5 GHz: %s", why)
            self._change.wait(AGAIN_S[min(times, len(AGAIN_S) - 1)])
            times += 1

    def _tell(self, channel: int, ear: Ear) -> None:
        with self._lock:
            if self._wanted == channel:                        # else it speaks of something past
                self._ear = ear

    def _measure(self, channel: int) -> str:
        """One connection, until it ends. Gives why it ended."""
        self._tell(channel, Ear("starts", channel=channel))
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as line:
            line.settimeout(5)
            try:
                line.connect(self._path)
                line.sendall(json.dumps({"channel": channel}).encode() + b"\n")
            except (FileNotFoundError, ConnectionRefusedError):
                return NOT_THERE
            except OSError as error:
                log.info("measuring on 5 GHz: %s", error)
                return BROKE_OFF
            line.settimeout(.5)
            return self._listen(line, channel)

    def _listen(self, line: socket.socket, channel: int) -> str:
        got, senders, heard, piece = bytearray(), Senders(), self._mono(), None
        while self._wanted == channel:
            try:
                data = line.recv(1 << 16)
            except (socket.timeout, InterruptedError):
                if self._mono() - heard > SILENT_S:
                    return BROKE_OFF
                continue
            except OSError:
                data = b""
            if not data:
                return self._ear.why or BROKE_OFF
            heard = self._mono()
            got += data
            try:
                for kind, body in messages(got):
                    if kind == b"M":
                        self._row(body, piece, senders)
                        continue
                    said = json.loads(body)
                    if "no" in said:
                        return str(said["no"])[:200]
                    if said.get("ready"):
                        piece = own_piece(channel, said["width"])
                    self._word(channel, said)
            except (ValueError, KeyError, TypeError, AttributeError, ZeroDivisionError,
                    struct.error, RecursionError):
                log.warning("measuring on 5 GHz: the other side speaks another language")
                return BROKE_OFF
        return ""

    def _word(self, channel: int, said: Dict[str, Any]) -> None:
        ear = self._ear
        if said.get("ready"):
            self._tell(channel, ear._replace(state="on", why="", width=int(said["width"]),
                                             since=self._mono()))
        elif "again" in said:
            self._tell(channel, ear._replace(state="starts", why=str(said.get("why"))[:200],
                                             a_second=0, again=ear.again + 1))
        elif "seen" in said:
            self._tell(channel, ear._replace(a_second=int(said["seen"])))

    def _row(self, body: bytes, piece: Optional[Tuple[slice, slice]], senders: Senders) -> None:
        at, dbm, how, first, mac = MEASURED.unpack_from(body)
        point = senders.know(mac, first, at)
        if piece is None or point is None or how == 0 or point and how != 1:
            return
        iq = wave(body[MEASURED.size:], piece)
        if iq is not None and -110 < dbm < 0:
            self._rows.append(Measured(at, ":".join(f"{x:02X}" for x in mac), dbm,
                                       OLD_WAY if how == 1 else NEW_WAY, point, iq))


__all__ = ["Ear", "Measured", "Measurer", "NOT_THERE", "SOCKET", "middle_of", "own_piece", "wave"]
