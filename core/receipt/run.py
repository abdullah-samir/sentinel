# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The receipt of a scan that is running: talks with the witness, keeps the book, tells those
who watch.

The witness (``deploy/sentinel-witness``) is a program of root's. It counts in the kernel what
the scan sends, and hands over one line of JSON a second.

Two rules stand above everything else here. **It never harms a scan:** nothing raises, nothing
waits longer than about a second, and without a witness the scan runs as it always did; then the
record says why there are no numbers. And **it never says more than was counted:** a witness that
left early gives a receipt that says so. One that was not ready in time gives none: what the scan
has started by then is outside of the group for good, and would count as somebody else's.
"""
from __future__ import annotations

import json
import logging
import math
import os
import socket
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from core.radio import files
from core.receipt.book import VERSION, Book
from core.receipt.places import Places, routers
from core.receipt.senders import Senders
from core.schema import utcnow_iso

log = logging.getLogger("sentinel.receipt")

SOCKET = "/run/sentinel-witness.sock"
SOCKET_ENV = "SENTINEL_WITNESS_SOCKET"      # another place: for tests and trials
WITNESS = 1                                 # the version of the witness that is understood here
WAIT_BEGIN, WAIT_END = 1.2, 1.2             # seconds that a scan waits for it, at most
QUIET = 30.0                                # seconds without a line: it is stuck
FILE = "receipt.json"                       # in the folder in memory
FRESH = 5.0                                 # seconds that what live() tells is true
LINE_MAX = 32_000_000                       # bytes

MISSING = "The witness is not installed on this box."
OFF = "The witness is switched off."
FORBIDDEN = "The user of this scan may not ask the witness."
SILENT = "The witness did not answer."
TOO_LATE = "The witness was not ready in time, and the scan did not wait for it."
STRANGE = "The witness is from another version of Sentinel. Install it again (deploy/RECEIPT.md)."
ELSEWHERE = "The scan runs in a network of its own, where the witness does not see it."
BROKEN = "The receipt could not be written."


def boot_clock() -> float:
    """Seconds since the start of the machine. Nobody can set this clock."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def nothing(why: str) -> Dict[str, Any]:
    return {"version": VERSION, "state": "none", "why": why}


def begin(config, run_id: str, scope: Iterable[str], events=None, *,
          connected: Iterable[str] = (), external: bool = False,
          shown: bool = True) -> "Receipt":
    """Ask the witness to count what THIS thread sends from now on, and all that it starts. Call
    it in the thread of the scan. ``connected``: the networks the box is plugged into.
    ``external``: the scan may ask services on the internet. ``shown``: tell ``live()``."""
    receipt = Receipt(config, run_id, events, shown)
    try:
        receipt._begin(list(scope), list(connected), external)
        if receipt._book is None and events is not None:     # so that the live page can say it
            events.publish("receipt", {"run_id": run_id, "at": utcnow_iso(), "state": "none"})
    except Exception as e:  # noqa: BLE001 — a receipt can't kill a run
        log.error("the receipt could not be begun: %s", e)
        receipt._hang_up()
        receipt._line, receipt._why = None, BROKEN
    except BaseException:                   # Ctrl-C while waiting for the witness
        receipt._hang_up()
        raise
    return receipt


class Receipt:
    def __init__(self, config, run_id: str, events=None, shown: bool = True) -> None:
        self._config, self._run_id, self._events = config, run_id, events
        self._shown = shown
        self._line: Optional[socket.socket] = None
        self._book: Optional[Book] = None
        self._lock = threading.Lock()       # the book is filled by one thread and read by another
        self._ready, self._done = threading.Event(), threading.Event()
        self._modules: List[Tuple[float, str]] = []
        self._step = ""
        self._asked = boot_clock()
        self._ended = 0.0                   # when the scan was over
        self._late = False                  # the scan has gone on without the witness
        self._complete = False              # the witness has told everything
        self._missed = 0
        self._why = ""                      # why there are no numbers
        self._folder: Optional[Path] = None
        self._record: Optional[Dict[str, Any]] = None

    # --- beginning --------------------------------------------------------------------------
    def _begin(self, scope, connected, external: bool) -> None:
        line = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            line.settimeout(WAIT_BEGIN)
            line.connect(os.environ.get(SOCKET_ENV) or SOCKET)
            line.sendall(json.dumps({"thread": threading.get_native_id()}).encode() + b"\n")
            line.settimeout(QUIET)
        except OSError as e:
            line.close()
            self._why = (FORBIDDEN if isinstance(e, PermissionError) else
                         MISSING if isinstance(e, FileNotFoundError) else
                         OFF if isinstance(e, ConnectionRefusedError) else SILENT)
            return
        self._line, self._why = line, SILENT                 # until it says something
        if self._events is not None:
            for topic in ("step.start", "trigger_queued", "trigger_done"):
                self._events.subscribe(topic, self._on_event)
        # The witness puts the thread of the scan into a group. The one that listens is made
        # before that, so it stays outside.
        threading.Thread(target=self._listen, args=(Places(scope, connected), external),
                         daemon=True, name="receipt").start()
        self._ready.wait(max(0.0, self._asked + WAIT_BEGIN - boot_clock()))
        with self._lock:
            self._late = not self._ready.is_set() and self._book is None
        if self._late:
            self._hang_up()

    def _on_event(self, topic: str, payload: Any) -> None:
        """Which module is at work: by the rule of the live page (``running_module`` in
        dashboard/live.py)."""
        name = str((payload or {}).get("name" if topic == "step.start" else "module") or "")
        if topic == "step.start":
            self._step = name
        self._modules.append((boot_clock(), self._step if topic == "trigger_done" else name))

    # --- listening, in a thread of its own --------------------------------------------------
    def _listen(self, places: Places, external: bool) -> None:
        try:
            with self._line.makefile("rb") as lines:
                self._why = self._hello(lines.readline(LINE_MAX), places, external)
                self._ready.set()
                while self._book is not None and not self._complete:
                    raw = lines.readline(LINE_MAX)
                    if not raw:
                        break
                    self._hear(json.loads(raw))
        except Exception as e:  # noqa: BLE001 — what was counted until now still counts
            log.warning("run %s: the witness is no longer heard: %s", self._run_id, e)
        finally:
            self._hang_up()
            self._ready.set()
            self._done.set()

    def _hello(self, raw: bytes, places: Places, external: bool) -> str:
        """The first line. "" when it counts from now on, else why it does not."""
        if self._late:
            return TOO_LATE
        said = json.loads(raw) if raw else {"no": SILENT}
        if said.get("no"):
            return str(said["no"])[:200]
        if said.get("version") != WITNESS:
            return STRANGE
        if said["network"] != os.readlink("/proc/self/ns/net"):
            return ELSEWHERE
        book = Book(places, int(said["group"]), float(said["ready"]), routers=routers,
                    sender=Senders(), modules=self._modules, external=external)
        with self._lock:                    # either the scan has waited for this, or it has not
            if self._late:
                return TOO_LATE
            self._book = book
        try:
            self._folder = _folder(self._config) if self._shown else None
        except OSError as e:
            log.info("run %s: the numbers of the receipt are not shown live: %s",
                     self._run_id, e)
        return ""

    def _hear(self, line: Dict[str, Any]) -> None:
        if line.get("end"):
            self._missed, self._complete = int(line["missed"]), True
            return
        if not 0 <= line["second"] <= boot_clock() + 2:
            raise ValueError("a second that has not been yet")
        with self._lock:
            if self._record is None:
                self._book.add(line)
        if not self._ended:
            self._tell()

    def _tell(self) -> None:
        """Once a second, for whoever watches: in this process, and in others."""
        now = {"run_id": self._run_id, "at": utcnow_iso(),
               "state": "ok", **self._book.now()}
        if self._folder is not None:
            try:
                files.write_json(self._folder / FILE, {**now, "boot": boot_clock()})
            except OSError as e:
                log.warning("run %s: the numbers of the receipt are not shown live: %s",
                            self._run_id, e)
                self._folder = None
        if self._events is not None:
            self._events.publish("receipt", now)

    # --- the end ----------------------------------------------------------------------------
    def finish(self) -> Dict[str, Any]:
        """The record for ``run.stats["receipt"]``. The thread of the scan is an ordinary one
        again. Called once more, it gives the same record at once."""
        if self._record is None:
            try:
                self._record = self._finish()
            except Exception as e:  # noqa: BLE001 — a receipt can't kill a run
                log.error("run %s: the receipt could not be written: %s", self._run_id, e)
                self._record = nothing(BROKEN)
        return self._record

    def _finish(self) -> Dict[str, Any]:
        if self._line is None:
            return nothing(self._why)
        if not self._ended:
            self._ended = boot_clock()
            try:
                self._line.shutdown(socket.SHUT_WR)          # "that was all": it tells the rest
            except OSError:
                pass                                         # it has gone before
        self._done.wait(max(0.0, self._ended + WAIT_END - boot_clock()))
        self._hang_up()
        if self._folder is not None:
            files.unlink(self._folder / FILE)
        if self._book is None:
            return nothing(TOO_LATE if self._late else self._why)
        with self._lock:
            problems = self._problems()
            return self._book.record(time.time() - boot_clock(),
                                     self._ended if self._complete else math.inf,
                                     "partly" if problems else "ok", " ".join(problems))

    def _problems(self) -> List[str]:
        """What was not counted, in sentences."""
        said = []
        if not self._complete:
            said.append(f"The witness stopped after {_long(max(1, self._book.counted_for()))}, "
                        "the rest was not counted.")
        if self._book.lost:
            said.append(f"{_packets(self._book.lost)} counted without an address: there were too "
                        "many different ones.")
        if self._missed:
            said.append(f"{_packets(self._missed)} seen, but it is not known who sent "
                        f"{'it' if self._missed == 1 else 'them'}.")
        if self._book.blind:
            said.append(f"Not counted: what left through {', '.join(self._book.blind)[:80]}.")
        return said

    def _hang_up(self) -> None:
        """Whatever happens: when this line is closed, the witness takes everything away."""
        if self._line is not None:
            for end in (lambda: self._line.shutdown(socket.SHUT_RDWR), self._line.close):
                try:
                    end()
                except OSError:
                    pass


def _packets(n: int) -> str:
    return f"{n:,} packet{' was' if n == 1 else 's were'}"


def _long(seconds: float) -> str:
    n, unit = (round(seconds), "second") if seconds < 90 else (round(seconds / 60), "minute")
    return f"{n} {unit}{'' if n == 1 else 's'}"


def _folder(config) -> Path:
    """The folder in memory, which the radio features use, too. A run of root's does not make
    it: then the dashboard, which is not root, could not use it."""
    base = files.live_dir(config)
    if os.geteuid() == 0:
        if not files.ours(base, config):
            raise PermissionError(f"{base} is not there, or not Sentinel's")
        return base
    return files.make_live(config)


def live(config) -> Optional[Dict[str, Any]]:
    """The numbers of the scan that is running, from any process; None when there is none or
    nothing was heard of it for five seconds."""
    base = files.live_dir(config)
    said = files.read_json(base / FILE) if files.ours(base, config) else None
    if not isinstance(said, dict):
        return None
    age = boot_clock() - files.number(said.pop("boot", None), -math.inf)
    return said if -1 <= age <= FRESH else None
