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

Of an access point only its calls are used, ten a second. Its receipts leave it in another way (at
the first router .18 of a wave apart), and the quick frames it aims at one device ("beamforming"),
so their shape changes with whom it speaks to: that would look like somebody who walks.

A device answers sometimes 20 MHz wide and sometimes 80, by turns, and each width is sent in its
own way: the pictures of the first one that was measured were .2 of a wave apart. How wide a frame
was shows in the frame itself (:func:`fills`); the chain never mixes them.

The times are seconds of CLOCK_MONOTONIC, the clock of the pings; the kernel notes them when a
frame comes, not when somebody gets round to it.

While it measures the chip is lent, in the same list as every other adapter (:class:`Chip`). A scan
that wants it gets it within seconds, and it counts as free only when root's program has said, by
hanging up, that the usual firmware is back.
"""
from __future__ import annotations

import json
import logging
import os
import socket
import struct
import threading
import time
from array import array
from collections import deque
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Iterator, List, NamedTuple, Optional, Tuple

from core import bands
from core.state import LOAN, get_interface_registry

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
FILLED = 16                                # 12 dB: weaker than that beside the own 20 MHz, others hold
#                                            nothing of the frame. Measured: 27 to 42 dB when empty,
#                                            6 at most when the frame was as wide
CALLS, CALLS_S, WAIT_S = 3, 3.0, .5        # so many calls, each so soon after the one before: an
#                                            access point has ten a second. So long the next is
#                                            waited for before the sender counts as a device
SILENT_S = 150.0                           # nothing from the other side, not even a word: it hangs.
#                                            To load a driver that hangs takes two minutes
AGAIN_S = (20.0, 60.0, 300.0, 900.0)       # until it knocks again, longer every time
GOOD_S = 60.0                              # it has measured for so long: the next time is the first
END_S = 120.0                              # so long the usual firmware may take to come back
DRIVER = "brcmfmac"                        # only the built-in chip has it

NOT_THERE = "Measuring on 5 GHz is not installed."
SILENT = "Nothing was heard"               # so begins what root's program says then
BROKE_OFF = "The measuring on 5 GHz broke off."
NO_CHIP = "The built-in Wi-Fi is not there."
LENT = "Something else needs the built-in Wi-Fi now."


class Measured(NamedTuple):
    """One frame, as the chip has measured it."""
    at: float                              # CLOCK_MONOTONIC
    mac: str
    dbm: int
    rate: int                              # OLD_WAY or NEW_WAY
    point: bool                            # is it an access point that sent it?
    iq: bytes                              # 52 carriers from -26 to 26: imaginary, real part
    wide: int = 20                         # MHz that the frame filled: 20, 40 or 80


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


def fills(numbers: bytes, channel: int) -> int:
    """How many MHz the frame filled: 20, 40 or 80. Eight carriers of each 20 MHz tell it."""
    all_ = array("h", numbers)
    if struct.pack("=H", 1) != struct.pack("<H", 1):
        all_.byteswap()
    many, wide = len(all_) // 2, 20
    width = many * 20 // 64                                    # so wide the chip listened
    at = round((channel - middle_of(channel, width)) * 5 / CARRIER_MHZ)
    own = (at + many // 2) // 64                               # which 20 MHz of the whole width
    much = []
    for piece in range(width // 20):
        i = [2 * ((at + 64 * (piece - own) + k) % many) for k in range(-14, 15, 4)]
        much.append(sum(all_[k] ** 2 + all_[k + 1] ** 2 for k in i))
    for piece, power in enumerate(much):
        if piece != own and power * FILLED > much[own]:
            wide = max(wide, 40 if piece == own ^ 1 else 80)   # two neighbours make up 40 MHz
    return wide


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
    counts only when it has come some times; and only calls tell who is an access point. One call
    says nothing: between the first byte of a phone's data and that of a call there is one bit."""

    def __init__(self) -> None:
        self._seen: Dict[bytes, List[Any]] = {}                # address: times, last time, calls
        #                                                        on end, when the last one came

    def know(self, mac: bytes, first: int, at: float) -> Optional[bool]:
        """Is it an access point? None: nobody that is believed yet."""
        who = self._seen.get(mac)
        if who is None:
            if len(self._seen) >= SENDERS:
                self._seen = {k: v for k, v in self._seen.items() if v[0] >= BELIEVED
                              and at - v[1] < 60}
                if len(self._seen) >= SENDERS:
                    return None
            who = self._seen[mac] = [0, at, 0, at]
        who[0], who[1] = who[0] + 1, at
        if first in (CALL, ANSWER) and who[2] < CALLS:         # once it is one it stays one
            who[2], who[3] = who[2] + 1 if at - who[3] < CALLS_S else 1, at
        if who[0] < BELIEVED or 0 < who[2] < CALLS and at - who[3] < WAIT_S:
            return None                                        # perhaps the next call tells
        return who[2] >= CALLS


class Chip:
    """The built-in chip in the list of adapters that somebody has (``core.state``)."""

    def __init__(self, config: Any, label: str = "Movement radar",
                 net: Path = Path("/sys/class/net")) -> None:
        self._registry, self._label, self._net = get_interface_registry(config), label, net
        self._run, self._name = f"{LOAN}measure", ""

    def _there(self) -> str:
        """What it is called now: names change with every start."""
        return next((x.parts[-3] for x in sorted(self._net.glob("*/device/driver"))
                     if x.resolve().name == DRIVER), "")

    def take(self) -> str:
        """"" when it is ours now, else why not."""
        name = self._there()
        if not name:
            return NO_CHIP
        got, busy = self._registry.claim(name, self._run, mode="monitor", label=self._label)
        self._name = name if got else ""
        return "" if got else f"The built-in Wi-Fi is in use: {busy}."

    def wanted(self) -> bool:
        """Does somebody ask for it who goes first?"""
        name = self._there()
        if name not in ("", self._name):                       # loaded again, it got another one
            self.give()
            return bool(self.take())
        return bool(self._registry.reservations().get(self._name, {}).get("wanted"))

    def give(self) -> None:
        self._registry.release(self._name, self._run)


class Measurer:
    """The thread. ``want`` and ``take`` are the radar's; both return at once."""

    def __init__(self, mono: Callable[[], float] = time.monotonic, path: str = SOCKET,
                 chip: Optional[Chip] = None) -> None:
        self._mono, self._path, self._chip = mono, path, chip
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

    @property
    def there(self) -> bool:
        """Is root's program installed? Nothing is said about the firmware."""
        return os.path.exists(self._path)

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
            why = busy = self._taken()
            if not busy:
                try:
                    why = self._measure(channel)
                except Exception:                              # noqa: BLE001 - it must go on
                    log.exception("measuring on 5 GHz")
                    why = BROKE_OFF
                finally:
                    self._give()
            if self._wanted != channel:
                times = 0
                continue
            if busy or why == LENT:                            # its fault it is not
                times = 0
            since = self._ear.since
            times = 0 if since is not None and self._mono() - max(began, since) > GOOD_S else times
            self._tell(channel, Ear("waits", why, channel))
            log.info("measuring on 5 GHz: %s", why)
            self._change.wait(AGAIN_S[min(times, len(AGAIN_S) - 1)])
            times += 1

    def _taken(self) -> str:
        if self._chip is None or not self.there:               # the second one says it itself
            return ""
        try:
            return self._chip.take()
        except Exception:                                      # noqa: BLE001
            log.exception("the built-in Wi-Fi could not be claimed")
            return LENT

    def _give(self) -> None:
        try:
            if self._chip is not None:
                self._chip.give()
        except Exception:                                      # noqa: BLE001
            log.exception("the built-in Wi-Fi could not be given back")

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
            why = self._listen(line, channel)
            if why:
                self._tell(channel, self._ear._replace(state="waits", why=why, a_second=0))
            self._hang_up(line)
            return why

    def _hang_up(self, line: socket.socket) -> None:
        """We say that it is enough, and wait until the other side has put the chip back."""
        end = self._mono() + END_S
        try:
            line.shutdown(socket.SHUT_WR)
            while self._mono() < end:
                try:
                    if not line.recv(1 << 16):
                        return
                except (socket.timeout, InterruptedError):
                    pass
        except OSError:                                        # it has gone already
            pass

    def _listen(self, line: socket.socket, channel: int) -> str:
        got, senders, heard, piece = bytearray(), Senders(), self._mono(), None
        looked = heard
        while self._wanted == channel:
            if self._chip is not None and self._mono() - looked >= 1:
                looked = self._mono()
                if self._chip.wanted():
                    return LENT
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
                        self._row(body, channel, piece, senders)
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

    def _row(self, body: bytes, channel: int, piece: Optional[Tuple[slice, slice]],
             senders: Senders) -> None:
        at, dbm, how, first, mac = MEASURED.unpack_from(body)
        point = senders.know(mac, first, at)
        if piece is None or point is None or how == 0 or point and (how != 1 or first != CALL):
            return
        numbers = body[MEASURED.size:]
        iq = wave(numbers, piece)
        if iq is not None and -110 < dbm < 0:
            self._rows.append(Measured(at, ":".join(f"{x:02X}" for x in mac), dbm,
                                       OLD_WAY if how == 1 else NEW_WAY, point, iq,
                                       fills(numbers, channel)))


__all__ = ["Chip", "Ear", "Measured", "Measurer", "NOT_THERE", "SILENT", "SOCKET", "fills",
           "middle_of", "own_piece", "wave"]
