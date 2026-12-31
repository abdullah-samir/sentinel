# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How the owner sets up an extra ear, seen from the dashboard: the steps and their sentences. The
work itself is done by root's helper ``deploy/sentinel-ear-kit``, which knows the password of the
Wi-Fi and writes the board. This never sees the password.

====== ==================================================================================
step   what happens
====== ==================================================================================
off    nothing
plug   the owner is asked to plug the board in; ``say`` tells what the box sees
choose the board is an ESP32-S3 and can be used: the owner picks its room (and, where the
       Wi-Fi of the box does not suit, another one that is saved) and says yes: :meth:`write`
writes the program and the settings are written, ``percent``
carry  it is ready: pull it out, and plug it into a charger in its room
there  the box hears it from its room. The set-up is over
failed ``say`` tells why, and nothing is left of it
====== ==================================================================================

What the helper says, one JSON object in a line: ``network, why, hint, others, sensor`` (once: the
box's own Wi-Fi, why an ear cannot use it or "", what the owner should know, the others, and what
the box's own sensor board looks like); ``look`` (a sentence); ``listen`` (a number: say so when the
sensor board speaks from now on); ``asks``; ``board`` (name, flash, mac); ``gone``; ``writes``
(percent); ``done``; ``no`` (why it ends).

:class:`Updates` gives the ears a new program when there is a newer one in the tree.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import secrets
import select
import socket
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from core import device_names
from core.oui import mac_key
from core.radio import outpost as o, outpost_book as book_
from core.radio.outposts import Ear, Outposts, around
from core.state import esp_bridge_effective_enabled

log = logging.getLogger("sentinel.radio")

SOCKET = "/run/sentinel-ear-kit.sock"
IMAGE = Path(__file__).resolve().parents[2] / "deploy" / "ear" / "image"
PLACES = (0x0, 0x8000, 0x9000, 0x10000)    # of the four files; the last one is what an update sends
MOST = 0x180000

TURN_S = .25
LATER_S = 2.0                              # the sensor board has to speak so long after the helper
#                                            looked: then its words are no old ones
AT_ONCE_S = 25.0                           # an ear that is heard so soon is still at the box
LINE_MOST = 1 << 16

NOT_INSTALLED = ("The box's helper that sets up new ears is not installed (deploy/README.md, \"An "
                 "extra ear\").")
NO_IMAGE = "The program for the ears is not on the box."
BAD_IMAGE = "The program for the ears is damaged on the box. Nothing was written."
BROKE_OFF = "The helper that writes the board has ended. Pull the board out and begin again."
NOT_NOW = "There is no board to write now."
BUSY = "A board is being set up already."
NO_CHOICE = "This Wi-Fi cannot be used. Choose another one."


class Program(NamedTuple):
    version: int
    files: Dict[int, bytes]                # by their place in the board's memory

    @property
    def image(self) -> bytes:
        """What an update sends."""
        return self.files[PLACES[-1]]


def version(folder: Path = IMAGE) -> int:
    """Of the program in the tree, 0: there is none."""
    try:
        said = json.loads((folder / "ear.json").read_text(encoding="utf-8"))["version"]
        return said if type(said) is int and 0 < said < 1 << 32 else 0
    except (OSError, ValueError, KeyError, TypeError):
        return 0


def program(folder: Path = IMAGE) -> Program:
    """The finished files, each compared with its check sum. NotDone: why not."""
    if not (folder / "ear.json").exists():
        raise book_.NotDone(NO_IMAGE)
    try:
        said = json.loads((folder / "ear.json").read_text(encoding="utf-8"))
        files = {}
        for f in said["files"]:
            at = f["at"] if "at" in f else f["offset"]
            data = (folder / Path(f["name"]).name).read_bytes()
            if len(data) != f["size"] or hashlib.sha256(data).hexdigest() != f["sha256"].lower():
                raise ValueError(f["name"])
            files[at if type(at) is int else int(at, 0)] = data
        if tuple(sorted(files)) != PLACES or not 0 < len(files[PLACES[-1]]) <= MOST or \
                not version(folder):
            raise ValueError("other files than expected")
        return Program(said["version"], files)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        log.error("the program for the ears: %s", error)
        raise book_.NotDone(BAD_IMAGE) from None


class Shown(NamedTuple):
    """What the page needs."""
    step: str
    say: str
    network: str = ""                      # the Wi-Fi that the ear would use; "": choose one
    why: str = ""                          # why the box's own one cannot be used
    hint: str = ""
    others: Tuple[Tuple[str, str], ...] = ()                   # (name, hint) of what else could be
    board: str = ""                        # "ESP32-S3, 16 MB"
    before: str = ""                       # this board was the ear of this room until now
    percent: int = 0
    letter: str = ""                       # of the ear, from "writes" on
    room: str = ""


class Kit:
    """One set-up at a time, on a thread that ends with it. ``there``: the hardware address of the
    router, and ``connect``: the way to the helper; both only for tests."""

    def __init__(self, config, outposts: Outposts, *, mono: Callable[[], float] = time.monotonic,
                 path: str = SOCKET, image: Path = IMAGE,
                 router: Optional[Callable[[], str]] = None) -> None:
        self._config, self._outposts, self._mono = config, outposts, mono
        self._path, self._image = path, image
        self._router = router or (lambda: getattr(around(), "router", ""))
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self._shown = Shown("off", "")
        self._mac = ""                                         # of the board that was found
        self._order: Optional[Tuple[str, str]] = None          # (room, network) after the yes
        self._stop = threading.Event()
        self._sensor_at = -1e9                                 # the sensor board's last word
        self._ready_at, self._starts = 0.0, 0

    # --- the page's side --------------------------------------------------------------------
    @property
    def installed(self) -> bool:
        return os.path.exists(self._path)

    def sensor_said(self, frame: Mapping[str, Any]) -> None:
        """A line of the box's own sensor board, as ``EspBridge.add_tap`` gives them. Without it no
        ear can be set up while that board is switched on: it is how the helper knows for certain
        which board is not the new one."""
        if frame.get("t"):
            self._sensor_at = self._mono()

    def begin(self) -> str:
        """"" or why not. The owner wants to add an ear."""
        with self._lock:
            if self._thread is not None:
                return BUSY
            if not self.installed:
                return NOT_INSTALLED
            if len(book_.load(self._config).ears) >= book_.MOST:
                return book_.FULL
            self._shown = Shown("plug", "One moment.")
            self._order, self._mac = None, ""
            self._stop.clear()
            self._thread = threading.Thread(target=self._work, name="radio-ear-kit", daemon=True)
            self._thread.start()
        return ""

    def write(self, room: str, network: str = "") -> str:
        """"" or why not. The owner has picked the room, and says yes. ``network``: another Wi-Fi
        than that of the box."""
        room = device_names.clean(room)
        with self._lock:
            s = self._shown
            if s.step != "choose" or self._order:
                return NOT_NOW
            if not room:
                return book_.NO_ROOM
            if network in ("", s.network):
                network = "" if s.network and not s.why else NO_CHOICE
            elif network not in dict(s.others):
                network = NO_CHOICE
            if network == NO_CHOICE:
                return NO_CHOICE
            self._order = room, network
        return ""

    def stop(self) -> None:
        """The owner wants no ear after all, or has seen the end. A board that is just being written
        is finished first."""
        with self._lock:
            if self._thread is not None:
                self._stop.set()
            else:
                self._shown = Shown("off", "")

    def state(self) -> Shown:
        with self._lock:
            if self._shown.step == "carry":
                self._shown = self._carried(self._shown)
            return self._shown

    def _carried(self, s: Shown) -> Shown:
        """Is it in its room by now? It starts there once more."""
        ear = next((e for e in self._outposts.ears() if e.letter == s.letter), None)
        if ear is None or ear.state != "on":
            return s._replace(say=carry(s.room))
        if not self._starts:
            self._starts = ear.starts
            if self._mono() - self._ready_at < AT_ONCE_S:
                return s._replace(say="The box hears it already. " + carry(s.room))
        elif ear.starts == self._starts:
            return s
        return s._replace(step="there", say=f"The ear in {s.room} is connected. {ear.say}")

    # --- the thread -------------------------------------------------------------------------
    def _work(self) -> None:
        try:
            ready = program(self._image)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(30)
                sock.connect(self._path)
                self._talk(sock, ready)
        except book_.NotDone as why:
            self._show(step="failed", say=str(why))
        except (OSError, ValueError) as error:
            log.warning("setting up an ear: %s", error)
            self._show(step="failed", say=BROKE_OFF)
        except Exception:                                      # noqa: BLE001 - not out of a thread
            log.exception("setting up an ear")
            self._show(step="failed", say=BROKE_OFF)
        finally:
            with self._lock:
                self._thread = None
                if self._stop.is_set():
                    self._shown = Shown("off", "")

    def _show(self, **what: Any) -> None:
        with self._lock:
            self._shown = self._shown._replace(**what)

    def _talk(self, sock: socket.socket, ready: Program) -> None:
        def order(**said: Any) -> None:
            sock.sendall(json.dumps(said).encode() + b"\n")
        order(do="look", sensor={
            "name": self._config.esp_serial_port, "must": esp_bridge_effective_enabled(
                self._config), "was": dict(book_.load(self._config).sensor)})
        rest, asked = b"", None
        while not self._stop.is_set():
            if asked is not None and self._sensor_at > asked[1] + LATER_S:
                order(do="speaks", since=asked[0])
                asked = None
            wanted = self._order
            if wanted:
                self._write(sock, order, ready, rest, *wanted)
                return
            if not select.select([sock], [], [], TURN_S)[0]:
                continue
            lines, rest = _lines(sock, rest)
            for said in lines:
                if "listen" in said:
                    asked = said["listen"], self._mono()
                self._heard(said)

    def _heard(self, said: Dict[str, Any]) -> None:
        if "no" in said:
            raise book_.NotDone(str(said["no"]))
        if "network" in said:
            book_.sensor_is(self._config, said["sensor"])
            others = tuple((str(n), str(h)) for n, h in said["others"])
            self._show(network=str(said["network"]), why=str(said["why"]), hint=str(said["hint"]),
                       others=others)
        elif "look" in said:
            self._show(step="plug", say=str(said["look"]))
        elif "asks" in said:
            self._show(step="plug", say="A new board. It is asked what it is.")
        elif "gone" in said:
            self._show(step="plug", say="It was pulled out.", board="", before="")
            self._order = None
        elif "board" in said:
            board = said["board"]
            self._mac = mac_key(str(board["mac"]))
            was = self._was()
            self._show(step="choose", say="This board can be an ear. In which room will it be?",
                       board=f"{board['name']}, {board['flash']} MB",
                       before=was.room if was else "")

    def _was(self) -> Optional[book_.Ear]:
        """The ear that this board has been until now."""
        return next((e for e in book_.load(self._config).ears if self._mac and
                     e.mac == self._mac), None)

    def _write(self, sock: socket.socket, order: Callable[..., None], ready: Program, rest: bytes,
               room: str, network: str) -> None:
        """The ear is in the book before a byte is on the board: a board that nobody knows would
        hold the password. When it fails, the book is as before."""
        router = self._router()
        if not router:
            raise book_.NotDone("The box is in no network now.")
        before, key = self._was(), secrets.token_bytes(o.KEY_BYTES)
        gone = book_.gone_of(self._config, self._mac)
        ear = book_.add(self._config, key, room, mac=self._mac, network=router,
                        wifi=network or self._shown.network)
        self._show(step="writes", say="It is being written. Do not pull it out.", percent=0,
                   letter=ear.letter, room=ear.room)
        files = sorted(ready.files.items())
        try:
            try:
                order(do="write", key=base64.b64encode(key).decode(), network=network,
                      files=[[at, len(data)] for at, data in files])
                for _at, data in files:
                    sock.sendall(data)
            except BrokenPipeError:                            # it says why, below
                pass
            self._until_done(sock, rest)
        except book_.NotDone:
            book_.drop(self._config, ear.letter, before, gone)
            raise
        # Whatever else breaks here: perhaps the board is finished. Then it is heard, and if it is
        # not, the owner can take it out of the list.
        self._ready_at, self._starts = self._mono(), 0
        self._show(step="carry", say=carry(ear.room), percent=100)
        self._outposts.look()

    def _until_done(self, sock: socket.socket, rest: bytes) -> None:
        sock.settimeout(600)                                   # the helper has limits of its own
        while True:
            lines, rest = _lines(sock, rest)
            for said in lines:
                if "no" in said:
                    raise book_.NotDone(str(said["no"]))
                if "writes" in said:
                    self._show(percent=int(said["writes"]))
                if "done" in said:
                    return


def _lines(sock: socket.socket, rest: bytes) -> Tuple[List[Dict[str, Any]], bytes]:
    """What the helper has said by now. OSError: it has gone."""
    more = sock.recv(4096)
    if not more or len(rest) > LINE_MOST:
        raise ConnectionError("the helper has hung up")
    *lines, rest = (rest + more).split(b"\n")
    said = [json.loads(line) for line in lines]
    return [x for x in said if isinstance(x, dict)], rest


def carry(room: str) -> str:
    return f"It is ready. Pull it out, and plug it into a phone charger in this room: {room}."


# --- is it a good place? ------------------------------------------------------------------------
ENOUGH = 3.0                               # waves a second of a device: what the radar needs


def judged(ear: Ear, standing: Sequence[int]) -> Tuple[int, int, str]:
    """(so many of the standing devices it hears well, of so many, a sentence). ``standing``: the
    numbers, as ``Outposts.want`` was told, of the devices that keep their place. The place is good
    when it hears at least half of them three times a second. "" while it is too early to say."""
    well, many = sum(ear.counts.get(n, 0.0) >= ENOUGH for n in standing), len(standing)
    if ear.state != "on" or not many or ear.since is None or ear.up < 60:
        return well, many, ""
    heard = f"It hears {well} of {many} devices that keep their place often enough."
    if 2 * well >= many:
        return well, many, heard + " The place is good."
    return well, many, (heard + " Try another place: higher up, not behind a television or a "
                                "cupboard, and nearer to the middle of the home.")


# --- a new program for ears that are in their rooms -----------------------------------------------
LOOK_S, BETWEEN_S, AGAIN_S = 60.0, 300.0, 86400.0


class Updates:
    """Gives the ears the program that lies in the tree when it is newer than theirs: one ear after
    the other, with a pause, only while all is well. Went one back to its old program, then nobody
    else gets this one for a day."""

    def __init__(self, outposts: Outposts, *, mono: Callable[[], float] = time.monotonic,
                 image: Path = IMAGE) -> None:
        self._outposts, self._mono, self._image = outposts, mono, image
        self._next = -1e9

    def turn(self, well: bool) -> str:
        """The radar calls this now and then; ``well``: it runs, and nothing else is going on. Gives
        the letter of the ear that gets a program from now on, "" for none."""
        at = self._mono()
        if not well or at < self._next:
            return ""
        self._next = at + LOOK_S
        ears = self._outposts.ears()
        new = version(self._image) if ears else 0
        if any(e.state in ("updates", "starts") for e in ears) or any(
                at - self._outposts.refused(e.letter).get(new, -1e9) < AGAIN_S for e in ears):
            return ""
        ear = next((e for e in ears if e.state == "on" and 0 < e.program < new), None)
        if ear is None:
            return ""
        try:
            ready = program(self._image)
        except book_.NotDone:
            self._next = at + AGAIN_S
            return ""
        if not self._outposts.update(ear.letter, ready.version, ready.image):
            return ""
        self._next = at + BETWEEN_S
        log.info("the ear %s gets the program %d", ear.letter, ready.version)
        return ear.letter


__all__ = ["BROKE_OFF", "BUSY", "IMAGE", "Kit", "NOT_INSTALLED", "NOT_NOW", "NO_CHOICE",
           "NO_IMAGE", "Program", "SOCKET", "Shown", "Updates", "carry", "judged", "program",
           "version"]
