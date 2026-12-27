# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The file link between the dashboard's ESP serial bridge and a scan.

Only one process can hold the ESP's serial port, and the dashboard's bridge holds it all
day. This module lets a run (``blue.esp_sensor``) use the sensor anyway, without plugins
importing ``dashboard`` or the other way round. Everything lives in
``data/state/esp_link/``, which only the bridge creates:

  ``snapshot.json``                      who is bridging, is the port open, the latest frame
                                         of every kind (replaced atomically)
  ``frames.jsonl``, ``frames.1.jsonl``   every frame received, stamped with its arrival time
                                         on the Pi; bounded by size and age
  ``detections.jsonl``                   the detections, apart from the other frames so that
                                         neither can push the other out; when it is full,
                                         repeats are merged (:func:`condense`)
  ``requests/<id>.json``                 a run asks for one command
  ``results/<id>.json``                  the bridge's answer

The frames that the radio features read at once and nobody needs later (``PASSING``) are not
recorded, and neither are the sweeps of a live picture (:meth:`LinkPublisher.ask`): one a
second would push everything else out of the record within the hour.

**Command safety.** A command that reaches the device through this module is one of the
four that only listen or report (``PASSIVE_COMMANDS``). :func:`validate_command` is
applied by the client before asking and again by the bridge before writing, so a file
dropped into the queue by hand gets no further than a run does. Everything that changes
the device (start, stop, power, channel, ...) stays a manual action on the control page.

The bridge side is :class:`LinkPublisher`, the run side is :func:`link_state`,
:func:`read_frames` and :func:`request_command`. The last section reads the nRF24 result
frames, so the control page's chart and the report count the same way. Nothing here opens
a serial port, and nothing raises out of the bridge's reader loop.
"""
from __future__ import annotations

import json
import logging
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from core.schema import SEVERITY_RANK, coerce_severity
from core.state import pid_alive

log = logging.getLogger("sentinel.esp_link")

SCHEMA = 1

# --- the spool ---
SPOOL_MAX_BYTES = 4_000_000        # per file; two files are kept. Heartbeats alone fill one in
                                   # a day, with a station roster every 30 s in 4 hours
DETECTIONS_MAX_BYTES = 1_000_000   # the detections' own file
SPOOL_MAX_AGE = 24 * 3600.0        # nothing older than this is kept or returned
FRAME_MAX_BYTES = 32_768           # a full 126-channel sweep of both radios is about 9 KB
_STRETCH = 600.0                   # repeats within one such stretch of time can be merged
_DROPPED = b'{"dropped":true}\n'   # first line of a file: older frames were overwritten

# --- freshness ---
SNAPSHOT_MIN_INTERVAL = 1.0        # never write the snapshot more often than this ...
SNAPSHOT_BEAT = 5.0                # ... nor, while connected, less often than this
SNAPSHOT_MAX_AGE = 20.0            # older than this = the bridge is gone
ESP_SILENT_AFTER = 30.0            # the firmware's heartbeat comes every 5 s
_CLOCK_SLACK = 5.0                 # a clock step may leave a stamp this far in the future

# --- the request queue ---
QUEUE_MAX = 8                      # requests looked at per round
REQUEST_MAX_BYTES = 2048
REPLY_MAX_BYTES = 4 * FRAME_MAX_BYTES
REQUEST_POLL = 0.25                # seconds between two looks at the queue
LEFTOVER_AGE = 180.0               # unclaimed answers and strays are deleted after this
MAX_COMMAND_TIMEOUT = 120.0
_ID_RE = re.compile(r"[0-9]{13}-[0-9a-f]{8}")

# Frames of the radio addition (core/radio/protocol.py) that are never recorded: they come
# often, and the roster names the devices of the neighbours too.
PASSING = frozenset({"wifi_roster", "guard_count", "guard_live", "guard_beacons",
                     "guard_proof", "guard_track", "guard_motion", "guard_line",
                     "guard_lines", "guard_who", "guard_shape", "guard_raw"})

# Frame kinds whose latest instance is kept in the snapshot.
LATEST_KINDS = ("heartbeat", "detection", "scan_result", "search_result", "status_result",
                "diag_result", "selftest_result", "config_result", "ctrl_result", "info",
                "boot", "guard_status")
SNAPSHOT_MAX_BYTES = (len(LATEST_KINDS) + 1) * FRAME_MAX_BYTES


# --------------------------------------------------------------------------- #
# commands: what may be asked for without a person
# --------------------------------------------------------------------------- #
# The firmware console drops everything past 47 characters and past 4 words.
MAX_COMMAND_CHARS = 47
MAX_COMMAND_TOKENS = 4
SWEEP_MIN, SWEEP_MAX = 1, 200

# command -> the frame that answers it. The ONLY commands this module will pass on.
PASSIVE_COMMANDS = {"status": "status_result", "diag": "diag_result",
                    "scan": "scan_result", "search": "search_result"}
_SWEEPS = ("scan", "search")


class CommandRejected(ValueError):
    """The text is not one of the passive commands, or breaks a console limit."""


def validate_command(text: Any) -> str:
    """The canonical form of a passive command; :class:`CommandRejected` for all else."""
    if not isinstance(text, str) or not re.fullmatch(r"[\x20-\x7e]+", text):
        raise CommandRejected("a command is one line of printable ASCII")
    if len(text) > MAX_COMMAND_CHARS:
        raise CommandRejected(f"longer than the console's {MAX_COMMAND_CHARS} characters")
    tokens = text.split()
    if not tokens:
        raise CommandRejected("empty command")
    if len(tokens) > MAX_COMMAND_TOKENS:
        raise CommandRejected(f"more than the console's {MAX_COMMAND_TOKENS} words")
    verb, args = tokens[0], tokens[1:]
    if verb not in PASSIVE_COMMANDS:
        raise CommandRejected(f"{verb!r} is not a passive command "
                              f"(allowed: {', '.join(PASSIVE_COMMANDS)})")
    if verb not in _SWEEPS:
        if args:
            raise CommandRejected(f"{verb!r} takes no argument")
        return verb
    if not args:
        return verb
    if len(args) > 1 or not re.fullmatch(r"[0-9]{1,3}", args[0]) \
            or not SWEEP_MIN <= int(args[0]) <= SWEEP_MAX:
        raise CommandRejected(f"{verb!r} takes one number from {SWEEP_MIN} to {SWEEP_MAX}")
    return f"{verb} {int(args[0])}"


def command_timeout(command: str) -> float:
    """Seconds to wait for the answer to a validated command. One sweep of the band takes
    well under 0.1 s; the allowance is generous because the pace is the firmware's."""
    verb, _, arg = command.partition(" ")
    return 10.0 + 0.25 * int(arg or 1) if verb in _SWEEPS else 5.0


def own_sweep_time(command: str) -> float:
    """How long to go on waiting for the own sweep once somebody else's has arrived: the
    device works through its commands in order, so ours is running by then."""
    return 3.0 + 0.1 * int(command.partition(" ")[2] or 1)


def answers(frame: Any, command: str) -> str:
    """How ``frame`` relates to a pending ``command``: ``"result"``, ``"error"``,
    ``"other"`` (the right kind of result, but not of the number of passes asked for, so
    somebody else's sweep) or ``""`` (it is about something else)."""
    if not isinstance(frame, dict):
        return ""
    verb, _, asked = command.partition(" ")
    if frame.get("t") == PASSIVE_COMMANDS.get(verb):
        passes = _int(frame.get("passes"))
        return "other" if asked and passes not in (None, int(asked)) else "result"
    if frame.get("t") in ("cmd_error", "nak"):
        about = str(frame.get("cmd") or "").split()
        if not about or about[0] == verb:
            return "error"
    return ""


# --------------------------------------------------------------------------- #
# files
# --------------------------------------------------------------------------- #
def link_dir(config) -> Path:
    return Path(config.root) / "data" / "state" / "esp_link"


def _write_file(path: Path, data: bytes) -> None:
    """Atomic replace. World-readable on purpose: a scan started with sudo and a dashboard
    running as an ordinary user must be able to read each other's files."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(3)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        _unlink(tmp)
        raise


def _write_json(path: Path, data: Any) -> None:
    _write_file(path, json.dumps(data, separators=(",", ":"), default=str).encode("ascii"))


def _read_json(path: Path, limit: int) -> Optional[dict]:
    """A JSON object of at most ``limit`` bytes, or None for anything else."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(limit + 1)
        data = json.loads(raw) if len(raw) <= limit else None
    except (OSError, ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _unlink(path: Path) -> bool:
    try:
        path.unlink()
        return True
    except OSError:
        return False


def _number(value) -> Optional[float]:
    """``value`` as a finite float, or None (bools are not numbers)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    f = float(value)
    return f if f == f and abs(f) != float("inf") else None


def _ago(seconds: float) -> str:
    s = max(0, int(seconds))
    return f"{s} s" if s < 120 else f"{s // 60} min" if s < 7200 else f"{s // 3600} h"


# --------------------------------------------------------------------------- #
# the bridge side
# --------------------------------------------------------------------------- #
class LinkPublisher:
    """Publishes what the bridge hears and serves the request queue.

    The bridge calls :meth:`connected`, :meth:`frame`, :meth:`noise`, :meth:`tick` and
    :meth:`disconnected` from its reader thread and :meth:`close` when it stops. ``send``
    writes one console line to the device and returns False when it could not. No method
    raises: a full disk must not cost the live page its serial connection."""

    def __init__(self, config, port: str, send: Callable[[str], bool], *,
                 clock: Callable[[], float] = time.time,
                 mono: Callable[[], float] = time.monotonic) -> None:
        self._dir = link_dir(config)
        self._requests = self._dir / "requests"
        self._results = self._dir / "results"
        self._port = port
        self._send = send
        self._clock = clock
        self._mono = mono
        self._lock = threading.RLock()     # close() may come from another thread
        self._ready = False                # the directories exist
        self._connected = False
        self._detail = ""
        self._seq = 0
        self._latest: Dict[str, dict] = {}
        self._counts = {"frames": 0, "noise": 0, "oversized": 0,
                        "commands_sent": 0, "commands_refused": 0}
        self._started_at = clock()
        self._connected_at: Optional[float] = None
        self._last_frame_at: Optional[float] = None
        self._last_heartbeat_at: Optional[float] = None
        self._pending: Optional[dict] = None      # the one command awaiting its answer
        self._dirty = False
        self._snapshot_mono: Optional[float] = None
        self._poll_mono: Optional[float] = None
        self._sweep_mono: Optional[float] = None
        self._frames = _Log(self._dir / "frames.jsonl")
        self._detections = _Log(self._dir / "detections.jsonl")
        self._complained = False

    # --- events from the reader thread -------------------------------------
    def connected(self) -> None:
        with self._lock:
            self._connected = True
            self._detail = ""
            self._connected_at = self._clock()
            # What was latest on an earlier connection says nothing about this one.
            self._latest = {}
            self._last_frame_at = self._last_heartbeat_at = None
            self._guard(self._discard_leftovers, 0.0)
            self._guard(self._write_snapshot, True)

    def disconnected(self, detail: str = "") -> None:
        with self._lock:
            changed = self._connected or self._snapshot_mono is None
            self._connected = False
            self._detail = str(detail)[:200]
            self._guard(self._answer_pending, False, "disconnected", "the serial port closed")
            # Written once per change: an unplugged sensor must not wear out the SD card.
            if changed and not self._guard(self._other_bridge_live):
                self._guard(self._write_snapshot, True)

    def frame(self, frame: dict) -> None:
        """One JSON frame arrived."""
        with self._lock:
            now = self._clock()
            self._seq += 1
            self._counts["frames"] += 1
            self._last_frame_at = now
            kind = frame.get("t")
            if kind in PASSING:
                return
            if kind == "heartbeat":
                self._last_heartbeat_at = now
            if not self.is_quiet(frame):             # those come ten times a second
                self._dirty = True
                line = self._guard(_line, Record(now, self._seq, frame))
                if not line or len(line) > FRAME_MAX_BYTES:
                    self._counts["oversized"] += 1
                    return
                if kind in LATEST_KINDS:
                    self._latest[kind] = {"at": now, "seq": self._seq, "frame": frame}
                self._guard(self._spool, now, line, kind)
            self._guard(self._match_pending, now, frame)

    def noise(self) -> None:
        """One line arrived that is not a JSON object (boot messages, line glitches)."""
        with self._lock:
            self._counts["noise"] += 1

    def tick(self) -> None:
        """Called on every turn of the reader loop: refresh the snapshot, serve requests."""
        with self._lock:
            if not self._connected:
                return
            mono = self._mono()
            since = None if self._snapshot_mono is None else mono - self._snapshot_mono
            if since is None or since >= SNAPSHOT_BEAT or (
                    self._dirty and since >= SNAPSHOT_MIN_INTERVAL):
                self._guard(self._write_snapshot)
            if self._pending is not None and mono > self._pending["deadline"]:
                other = self._pending.get("other")
                if other is not None:            # better than nothing; the frame says what it is
                    self._guard(self._answer_pending, True, "ok", "", other)
                else:
                    self._guard(self._answer_pending, False, "timeout",
                                "the ESP did not answer in time")
            if self._poll_mono is None or mono - self._poll_mono >= REQUEST_POLL:
                self._poll_mono = mono
                self._guard(self._serve)
            if self._sweep_mono is None or mono - self._sweep_mono >= 30.0:
                self._sweep_mono = mono
                self._guard(self._discard_leftovers, LEFTOVER_AGE)

    def close(self) -> None:
        """The bridge was switched off. Idempotent; leaves another bridge's state alone."""
        with self._lock:
            self._guard(self._answer_pending, False, "disconnected", "the bridge was stopped")
            owned = self._connected or self._snapshot_mono is not None
            self._connected = False
            self._detail = "the bridge was stopped"
            if owned and not self._guard(self._other_bridge_live):
                self._guard(self._write_snapshot, True, False)

    def ask(self, command: str, done: Callable[[bool, str, Optional[dict]], None]) -> bool:
        """One of the passive commands for somebody in this very process (the radio features):
        no files, and the answer is not recorded. ``done(ok, words, frame)`` follows on the
        reader's thread and must return at once. False when another question is open or the
        port is closed; then it is not called."""
        try:
            command = validate_command(command)
        except CommandRejected:
            return False
        with self._lock:
            if not self._connected or self._pending is not None or not self._send(command):
                return False
            self._counts["commands_sent"] += 1
            # Single sweeps come one after the other: a lost line must not end them for long.
            limit = self._mono() + (own_sweep_time(command) if command == "scan 1"
                                    else command_timeout(command))
            self._pending = {"id": "", "cmd": command, "deadline": limit, "limit": limit,
                             "quiet": True, "done": done}
            return True

    @property
    def asking(self) -> bool:
        """Is a question open, so that the board works or speaks? (Without the lock: the bridge
        asks while it holds its own.)"""
        return self._pending is not None

    def is_quiet(self, frame: dict, acks: bool = False) -> bool:
        """Is this the answer to a question that asked not to be recorded (or, with ``acks``,
        its acknowledgement, after which the control page would ask the board again)?"""
        with self._lock:
            if not self._pending or not self._pending["quiet"]:
                return False
            return answers(frame, self._pending["cmd"]) == "result" or (
                acks and frame.get("t") == "ack")

    # --- internals (called with the lock held) ------------------------------
    def _guard(self, fn, *args):
        try:
            return fn(*args)
        except Exception as e:  # noqa: BLE001 — the reader loop must survive anything here
            self._ready = False                  # somebody may have deleted the directory
            if not self._complained:
                self._complained = True          # once: this runs several times a second
                log.warning("esp link: %s failed: %s", getattr(fn, "__name__", fn), e)
            return None

    def _mkdirs(self) -> None:
        if not self._ready:
            for d in (self._dir, self._requests, self._results):
                d.mkdir(parents=True, exist_ok=True)
            self._ready = True

    def _other_bridge_live(self) -> bool:
        snap = _read_json(self._dir / "snapshot.json", SNAPSHOT_MAX_BYTES)
        return bool(snap and snap.get("connected") and snap.get("pid") != os.getpid()
                    and pid_alive(snap.get("pid"))
                    and _fresh(snap.get("updated_at"), self._clock(), SNAPSHOT_MAX_AGE))

    def _write_snapshot(self, forced: bool = False, running: bool = True) -> None:
        self._mkdirs()
        self._snapshot_mono = self._mono()
        self._dirty = False
        _write_json(self._dir / "snapshot.json", {
            "schema": SCHEMA, "pid": os.getpid(), "port": self._port,
            "running": running, "connected": self._connected, "detail": self._detail,
            "started_at": self._started_at, "connected_at": self._connected_at,
            "updated_at": self._clock(), "last_frame_at": self._last_frame_at,
            "last_heartbeat_at": self._last_heartbeat_at, "seq": self._seq,
            "counts": dict(self._counts), "latest": self._latest})
        if forced:
            self._complained = False

    def _spool(self, now: float, line: bytes, kind: Any = "") -> None:
        self._mkdirs()
        if kind == "detection":
            log_, limit, age = self._detections, DETECTIONS_MAX_BYTES, SPOOL_MAX_AGE
        else:
            log_, limit, age = self._frames, SPOOL_MAX_BYTES, SPOOL_MAX_AGE / 2
        if log_.full(now, len(line), limit, age):
            if kind == "detection":
                log_.condense(now, limit // 2)
            else:
                log_.rotate(self._dir / "frames.1.jsonl")
        log_.append(now, line)

    # requests
    def _serve(self) -> None:
        if self._pending is not None:
            return                               # one at a time: answers carry no id
        try:
            names = sorted(e.name for e in os.scandir(self._requests)
                           if _ID_RE.fullmatch(e.name.removesuffix(".json")))
        except OSError:
            return
        for name in names[:QUEUE_MAX]:
            path = self._requests / name
            request = _read_json(path, REQUEST_MAX_BYTES)
            if not _unlink(path):
                continue                         # withdrawn meanwhile, or not ours to take
            rid = name.removesuffix(".json")
            command = (request or {}).get("cmd")
            try:
                command = validate_command(command)
            except CommandRejected as e:
                self._counts["commands_refused"] += 1
                log.warning("esp link: refused a queued command: %s", e)
                self._answer(rid, str(command)[:80], False, "refused", str(e))
                continue
            now = self._clock()
            expires = _number(request.get("expires_at"))
            if expires is None or not now <= expires <= now + 10 * MAX_COMMAND_TIMEOUT:
                self._answer(rid, command, False, "expired", "the request was too old")
                continue
            if not self._send(command):
                self._answer(rid, command, False, "not_sent", "the serial port is not open")
                continue
            self._counts["commands_sent"] += 1
            log.info("esp link: sent %r for %s", command, str(request.get("by") or "a run")[:80])
            limit = self._mono() + command_timeout(command)
            self._pending = {"id": rid, "cmd": command, "deadline": limit, "limit": limit,
                             "quiet": False}
            return

    def _match_pending(self, now: float, frame: dict) -> None:
        if self._pending is None:
            return
        what = answers(frame, self._pending["cmd"])
        if what == "result":
            self._answer_pending(True, "ok", "", {"at": now, "seq": self._seq, "frame": frame})
        elif what == "other":
            # Keep it in case the own sweep never comes, but wait for that one first.
            self._pending["other"] = {"at": now, "seq": self._seq, "frame": frame}
            self._pending["deadline"] = min(
                self._pending["limit"], self._mono() + own_sweep_time(self._pending["cmd"]))
        elif what == "error":
            self._answer_pending(False, "device_error",
                                 str(frame.get("msg") or frame.get("error") or "refused")[:200])

    def _answer_pending(self, ok: bool, status: str, detail: str,
                        extra: Optional[dict] = None) -> None:
        pending, self._pending = self._pending, None
        if pending is None:
            return
        if "done" in pending:
            pending["done"](ok, detail or status, (extra or {}).get("frame"))
        else:
            self._answer(pending["id"], pending["cmd"], ok, status, detail, extra)

    def _answer(self, rid: str, command: str, ok: bool, status: str, detail: str,
                extra: Optional[dict] = None) -> None:
        self._mkdirs()
        _write_json(self._results / f"{rid}.json", {
            "schema": SCHEMA, "id": rid, "cmd": command, "ok": ok, "status": status,
            "detail": detail, **(extra or {})})

    def _discard_leftovers(self, max_age: float) -> None:
        """Delete queue files older than ``max_age``: a command asked for before the port
        was (re)opened must never run later, when nobody is waiting for it."""
        now = time.time()                        # compared with file times, so the real clock
        for folder in (self._requests, self._results):
            try:
                entries = list(os.scandir(folder))
            except OSError:
                continue
            for entry in entries:
                try:
                    if now - entry.stat(follow_symlinks=False).st_mtime >= max_age:
                        os.unlink(entry.path)
                except OSError:
                    continue


class _Log:
    """One append-only file of records. The bridge is its only writer."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._first: Optional[float] = None      # arrival time of the oldest record in it
        self._opened = False
        self._mend = b""                         # ends a line that a crash cut short

    def _size(self) -> int:
        size = self.path.stat().st_size if self.path.exists() else 0
        if not self._opened:
            self._opened = True
            self._first = _first_at(self.path)
            self._mend = b"\n" if size and not _ends_with_newline(self.path) else b""
        return size

    def full(self, now: float, more: int, limit: int, max_age: float) -> bool:
        """No room for ``more`` bytes, or the oldest record is too old, unreadable or from
        the future (somebody set the clock back)."""
        size = self._size()
        return bool(size) and (size + more + len(self._mend) > limit or self._first is None
                               or not -_CLOCK_SLACK <= now - self._first <= max_age)

    def append(self, now: float, line: bytes) -> None:
        if not self._size():
            self._first = now
        with open(self.path, "ab") as fh:
            fh.write(self._mend + line)
        self._mend = b""

    def rotate(self, older: Path) -> None:
        """Make this file the older one of two, and say so if that overwrote another."""
        overwritten = older.exists()
        os.replace(self.path, older)
        self._first, self._mend = None, _DROPPED if overwritten else b""

    def condense(self, now: float, limit: int) -> None:
        """Rewrite the file as :func:`condense` would have it, without what is too old."""
        # An hour's margin, so that age alone does not cause this for every new record.
        records = [r for r in _records(self.path)
                   if now - SPOOL_MAX_AGE + 3600 <= r.at <= now + _CLOCK_SLACK]
        records = condense(records, limit)
        _write_file(self.path, b"".join(map(_line, records)))
        self._first, self._mend = (records[0].at if records else None), b""


def _first_at(path: Path) -> Optional[float]:
    try:
        with open(path, "rb") as fh:
            line = fh.readline(FRAME_MAX_BYTES + 1)
            rec = _record(fh.readline(FRAME_MAX_BYTES + 1) if line == _DROPPED else line)
    except OSError:
        return None
    return rec.at if rec else None


def _ends_with_newline(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            fh.seek(-1, os.SEEK_END)
            return fh.read(1) == b"\n"
    except OSError:
        return True


# --------------------------------------------------------------------------- #
# the run side: is a bridge live?
# --------------------------------------------------------------------------- #
def _fresh(at, now: float, max_age: float) -> bool:
    at = _number(at)
    return at is not None and -_CLOCK_SLACK <= now - at <= max_age


@dataclass(frozen=True)
class LinkState:
    """What the snapshot says about the bridge. ``status`` is one of

      ``live``          the port is open and the ESP is talking
      ``silent``        the port is open but the ESP says nothing
      ``disconnected``  the bridge runs but could not open the port
      ``stale``         a bridge published once and is gone (or hangs)
      ``absent``        no bridge has published anything for this port
    """

    status: str
    reason: str = ""
    snapshot: dict = field(default_factory=dict)

    @property
    def live(self) -> bool:
        return self.status == "live"

    @property
    def holds_port(self) -> bool:
        """The bridge has the port open, so nobody else can open it."""
        return self.status in ("live", "silent")

    def latest(self, kind: str) -> Optional[dict]:
        """The most recent frame of ``kind`` on this connection."""
        entries = self.snapshot.get("latest")
        entry = entries.get(kind) if isinstance(entries, dict) else None
        frame = entry.get("frame") if isinstance(entry, dict) else None
        return frame if isinstance(frame, dict) else None


def link_state(config, port: str = "", *, now: Optional[float] = None) -> LinkState:
    """Judge the bridge from its snapshot. Never raises."""
    path = link_dir(config) / "snapshot.json"
    snap = _read_json(path, SNAPSHOT_MAX_BYTES)
    if snap is None:
        return LinkState("absent", "the bridge's snapshot is unreadable" if path.exists()
                         else "no bridge has published any sensor data")
    now = time.time() if now is None else now
    if port and snap.get("port") != port:
        return LinkState("absent", f"the bridge serves {snap.get('port')}, not {port}", snap)
    if not snap.get("running"):
        return LinkState("stale", "the dashboard's ESP bridge is switched off", snap)
    updated = _number(snap.get("updated_at"))
    age = None if updated is None else now - updated
    if snap.get("connected") and not _fresh(updated, now, SNAPSHOT_MAX_AGE):
        if age is not None and age < 0:
            return LinkState("stale", "the bridge's data is dated in the future (the clock "
                             "was changed)", snap)
        when = "at an unknown time" if age is None else f"{_ago(age)} ago"
        return LinkState("stale", f"the bridge last published {when}", snap)
    if not pid_alive(snap.get("pid")):
        return LinkState("stale", "the process that ran the ESP bridge has ended", snap)
    if not snap.get("connected"):
        detail = str(snap.get("detail") or "").strip()
        return LinkState("disconnected", "the bridge could not open the serial port"
                         + (f" ({detail})" if detail else ""), snap)
    heard = _number(snap.get("last_frame_at"))
    if not _fresh(heard, now, ESP_SILENT_AFTER):
        return LinkState("silent", "the bridge holds the port, but the ESP has "
                         + ("sent nothing yet" if heard is None or now < heard
                            else f"been silent for {_ago(now - heard)}"), snap)
    return LinkState("live", "", snap)


# --------------------------------------------------------------------------- #
# the run side: reading the spool
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Record:
    at: float                     # arrival time on the Pi (epoch seconds)
    seq: int
    frame: dict
    count: int = 1                # detections this record stands for: see condense() ...
    first: Optional[float] = None  # ... and when the earliest of them arrived (None = at)

    @property
    def begun(self) -> float:
        return self.at if self.first is None else min(self.first, self.at)


@dataclass
class FrameWindow:
    records: List[Record] = field(default_factory=list)      # oldest first
    corrupt: int = 0                                         # lines that are not records
    oldest_at: Optional[float] = None                        # where the spool begins
    dropped: bool = False                                    # older frames were overwritten

    def missing_until(self, since: float) -> Optional[float]:
        """Frames that arrived between ``since`` and the returned time have been overwritten
        (all but the detections); None when nothing is missing."""
        lost = self.dropped and self.oldest_at is not None and self.oldest_at > since
        return self.oldest_at if lost else None


def _line(rec: Record) -> bytes:
    data = {"at": rec.at, "seq": rec.seq, "frame": rec.frame}
    if rec.count > 1:
        data.update(n=rec.count, first=rec.begun)
    return json.dumps(data, separators=(",", ":")).encode("ascii") + b"\n"


def _record(line: bytes) -> Optional[Record]:
    try:
        data = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("frame"), dict):
        return None
    at, seq = _number(data.get("at")), _number(data.get("seq"))
    if at is None or seq is None:
        return None
    count = _number(data.get("n")) or 1
    return Record(at, int(seq), data["frame"], max(1, int(count)), _number(data.get("first")))


def _records(path: Path) -> List[Record]:
    out = []
    with open(path, "rb") as fh:
        while line := fh.readline(FRAME_MAX_BYTES + 1):
            rec = _record(line)
            if rec is not None:
                out.append(rec)
    return out


def _rank(rec: Record) -> int:
    return SEVERITY_RANK[coerce_severity(rec.frame.get("severity", "info"))]


def _merged(records: Sequence[Record], frame: Optional[dict] = None) -> Record:
    """One record for several; the most severe, then the loudest frame speaks for all."""
    if len(records) == 1 and frame is None:
        return records[0]
    last = max(records, key=lambda r: (r.at, r.seq))
    loudest = max(records, key=lambda r: (_rank(r), _number(r.frame.get("rssi")) or -999.0))
    return Record(last.at, last.seq, frame or loudest.frame,
                  sum(r.count for r in records), min(r.begun for r in records))


def condense(records: Iterable[Record], limit: int) -> List[Record]:
    """The same detections in at most ``limit`` bytes. No type, time or count is lost:

    * repeats (type, address, channel, name) within one stretch of time become one record;
    * if that is not enough, the most crowded stretch gives way first. Of its sources the
      most severe, then the most repeated, then the earliest keep a record of their own;
      the others share one per type and channel, without their addresses.

    So a flood, even one that makes up an address for every frame, uses up its own share
    and cannot erase what was recorded before it. Only when not even that fits does the
    oldest stretch go."""
    named: Dict[int, Dict[tuple, List[Record]]] = {}
    shared: Dict[int, List[Record]] = {}
    for rec in records:
        n = int(rec.at // _STRETCH)
        who = tuple(str(rec.frame.get(k))[:64] for k in ("type", "mac", "channel", "ssid"))
        same = named.setdefault(n, {})
        if "merged_sources" in rec.frame:        # written by an earlier call
            shared.setdefault(n, []).append(rec)
        else:
            same.setdefault(who, []).append(rec)
    kept = {n: [*map(_merged, same.values()), *_without_addresses(shared.get(n, ()))]
            for n, same in named.items()}
    size = {n: sum(len(_line(r)) for r in recs) for n, recs in kept.items()}
    shrinks = set(kept)
    while sum(size.values()) > limit:
        if not shrinks:
            oldest = min(kept)
            del kept[oldest], size[oldest]
            continue
        n = max(shrinks, key=size.__getitem__)
        ranked = sorted((r for r in kept[n] if "merged_sources" not in r.frame),
                        key=lambda r: (-_rank(r), -r.count, r.begun))
        half = len(ranked) // 2
        fewer = ranked[:half] + _without_addresses(
            ranked[half:] + [r for r in kept[n] if "merged_sources" in r.frame])
        smaller = sum(len(_line(r)) for r in fewer)
        if smaller < size[n]:
            kept[n], size[n] = fewer, smaller
        else:
            shrinks.remove(n)
    return sorted((r for recs in kept.values() for r in recs), key=lambda r: (r.at, r.seq))


def _without_addresses(records: Iterable[Record]) -> List[Record]:
    groups: Dict[tuple, List[Record]] = {}
    for rec in records:
        key = (str(rec.frame.get("type"))[:64], str(rec.frame.get("channel"))[:8])
        groups.setdefault(key, []).append(rec)
    out = []
    for (typ, _), recs in groups.items():
        sources = sum(max(1, _int(r.frame.get("merged_sources")) or 1) for r in recs)
        out.append(_merged(recs, {
            "t": "detection", "type": typ, "mac": "", "ssid": "",
            "severity": coerce_severity(max(recs, key=_rank).frame.get("severity", "info")),
            "channel": _int(recs[0].frame.get("channel")), "merged_sources": sources,
            "evidence": f"{sources} more sources, listed together to save space"}))
    return out


def read_frames(config, since: float, until: Optional[float] = None) -> FrameWindow:
    """The spooled frames that arrived in ``[since, until]``. Unreadable lines are counted
    and skipped, an unfinished last one is left for the next call. A merged record that
    began before ``since`` is returned whole, i.e. with up to ten minutes of earlier
    repeats. Never raises; no spool is an empty window."""
    window = FrameWindow()
    since = max(since, (time.time() if until is None else until) - SPOOL_MAX_AGE)
    base = link_dir(config)
    handles = {}
    # The current file is opened first: if it is rotated in between, the second open finds
    # the same file again (its records are known by then), instead of missing it.
    for name in ("frames.jsonl", "frames.1.jsonl", "detections.jsonl"):
        try:
            handles[name] = open(base / name, "rb")
        except OSError:
            continue
    seen = set()
    try:
        for name, fh in handles.items():
            spool = name != "detections.jsonl"
            while True:
                line = fh.readline(FRAME_MAX_BYTES + 1)
                if not line:
                    break
                if not line.strip():
                    continue
                if line == _DROPPED:
                    window.dropped = True
                    continue
                rec = _record(line)
                if rec is None:
                    if not line.endswith(b"\n") and len(line) <= FRAME_MAX_BYTES:
                        break                    # the bridge is still writing this one
                    window.corrupt += 1
                    continue
                if spool and (window.oldest_at is None or rec.at < window.oldest_at):
                    window.oldest_at = rec.at
                if rec.at < since or (until is not None and rec.at > until) \
                        or (rec.at, rec.seq) in seen:
                    continue
                seen.add((rec.at, rec.seq))
                window.records.append(rec)
    except OSError as e:
        log.warning("esp link: reading the spool failed: %s", e)
    finally:
        for fh in handles.values():
            fh.close()
    window.records.sort(key=lambda r: (r.at, r.seq))
    return window


def last_recorded(config) -> Optional[float]:
    """When the newest spooled frame arrived, None without a spool. Reads only the end of
    each file, so it is cheap enough for an availability check. Never raises."""
    newest = None
    for name in ("frames.jsonl", "frames.1.jsonl", "detections.jsonl"):
        try:
            with open(link_dir(config) / name, "rb") as fh:
                fh.seek(max(0, os.fstat(fh.fileno()).st_size - 2 * FRAME_MAX_BYTES))
                tail = fh.read().splitlines()
        except OSError:
            continue
        rec = next((r for r in map(_record, reversed(tail)) if r is not None), None)
        if rec is not None and (newest is None or rec.at > newest):
            newest = rec.at
    return newest


# --------------------------------------------------------------------------- #
# the run side: asking for a command
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class CommandReply:
    """``status``: ok | refused | no_bridge | expired | not_sent | device_error |
    disconnected | timeout | stopped | error."""

    ok: bool
    status: str
    detail: str = ""
    command: str = ""
    record: Optional[Record] = None      # the answering frame, as it was spooled


def request_command(config, command: str, *, port: str = "", by: str = "",
                    timeout: Optional[float] = None,
                    should_stop: Callable[[], bool] = lambda: False,
                    sleep: Callable[[float], None] = time.sleep,
                    mono: Callable[[], float] = time.monotonic,
                    clock: Callable[[], float] = time.time) -> CommandReply:
    """Have the live bridge send one passive command and wait for its answer. Never
    raises. A request nobody picked up is withdrawn, so it cannot run later."""
    try:
        command = validate_command(command)
    except CommandRejected as e:
        return CommandReply(False, "refused", str(e), str(command)[:80])
    now = clock()
    state = link_state(config, port, now=now)
    if not state.live:
        return CommandReply(False, "no_bridge", state.reason, command)
    # Room for the bridge to finish somebody else's command first.
    wait = timeout if timeout is not None else command_timeout(command) + 10.0
    wait = min(max(0.0, wait), MAX_COMMAND_TIMEOUT)
    rid = f"{int(now * 1000):013d}-{secrets.token_hex(4)}"
    request = link_dir(config) / "requests" / f"{rid}.json"
    result = link_dir(config) / "results" / f"{rid}.json"
    try:
        _write_json(request, {"schema": SCHEMA, "id": rid, "cmd": command, "at": now,
                              "expires_at": now + wait, "by": str(by)[:80]})
    except OSError as e:
        return CommandReply(False, "error", f"could not queue the command: {e}", command)
    deadline = mono() + wait
    try:
        while True:
            if result.exists():
                return _reply(_read_json(result, REPLY_MAX_BYTES), command)
            if should_stop():
                return CommandReply(False, "stopped", "the run was stopped", command)
            if mono() >= deadline:
                return CommandReply(False, "timeout",
                                    f"no answer from the bridge within {wait:.0f} s", command)
            sleep(0.1)
    finally:
        _unlink(request)
        _unlink(result)


def _reply(data: Optional[dict], command: str) -> CommandReply:
    if data is None:
        return CommandReply(False, "error", "the bridge's answer is unreadable", command)
    record = None
    at, seq = _number(data.get("at")), _number(data.get("seq"))
    if isinstance(data.get("frame"), dict) and at is not None and seq is not None:
        record = Record(at, int(seq), data["frame"])
    ok = data.get("ok") is True and record is not None
    status = str(data.get("status") or "error")
    return CommandReply(ok, status if ok or status != "ok" else "error",
                        str(data.get("detail") or ""), command, record)


# --------------------------------------------------------------------------- #
# reading the nRF24 frames
# --------------------------------------------------------------------------- #
# An nRF24 channel is 1 MHz wide: channel N is 2400 + N MHz. "hits" counts the passes in
# which the radio's carrier detector tripped, i.e. it heard more than about -64 dBm. That
# is energy, not a decoded signal: it cannot tell Wi-Fi from Bluetooth or a microwave oven.
BLE_ADVERTISING = {2402: 37, 2426: 38, 2480: 39}

# A sweep covers the channels of the mode the sensor is set to, and its result says how many
# those are, not which. For these modes they are one unbroken row from this frequency up; the
# other modes listen on a selection. (A frame without a mode is from before there were modes.)
_UNBROKEN_FROM = {"": 2400, "r": 2400, "f": 2400, "i": 2401}
FULL_BAND = 70                     # channels that make a sweep one of the whole band (of 84)

# --- are the radios transmitting? ---
IDLE_STATES = ("standby", "stopped", "idle")
_STATE_KINDS = ("status_result", "diag_result", "ctrl_result", "selftest_result")


class RadioWatch:
    """Follows the frames and knows whether the nRF24 radios are at rest. A sweep made while
    they transmit measures the sensor's own signal."""

    def __init__(self) -> None:
        self.idle: Optional[bool] = None         # None = the sensor has not said yet
        self.restarts = 0
        self._uptime: Optional[int] = None

    def feed(self, frame: dict) -> None:
        kind = frame.get("t")
        if kind in _STATE_KINDS:
            state = str(frame.get("state") or "").strip().lower()
            if state:
                self.idle = state in IDLE_STATES
        elif kind == "boot":
            self.idle = None
        elif kind == "heartbeat":
            uptime = _int(frame.get("uptime_ms"))
            if uptime is None or uptime < 0:
                return
            # Smaller than before = restarted, unless the 32-bit counter just wrapped.
            if self._uptime is not None and uptime < self._uptime < 2 ** 32 - 60_000:
                self.restarts += 1
                self.idle = None
            self._uptime = uptime


def _int(value) -> Optional[int]:
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def modules_of(frame: Any) -> List[dict]:
    """The per-radio records of a status/diag/selftest/scan/search result."""
    mods = frame.get("modules") if isinstance(frame, dict) else None
    return [m for m in mods if isinstance(m, dict)] if isinstance(mods, list) else []


def _hits_of(module: dict) -> Dict[int, int]:
    """{MHz: hits} of one radio. It can tune to 2400-2525 MHz; anything else is garbage."""
    out: Dict[int, int] = {}
    hits = module.get("hits")
    for h in hits if isinstance(hits, list) else []:
        if not isinstance(h, dict):
            continue
        mhz = _int(h.get("freq", h.get("mhz")))
        if mhz is None and _int(h.get("ch")) is not None:
            mhz = 2400 + _int(h.get("ch"))
        if mhz is None or not 2400 <= mhz <= 2525:
            continue
        out[mhz] = out.get(mhz, 0) + max(0, _int(h.get("hits", h.get("rpd", 0))) or 0)
    return out


def channel_series(frame: Any) -> List[dict]:
    """One result frame as ``[{"mhz", "value"}]`` sorted by frequency, both radios added
    up — the series behind the control page's chart. Also reads an older flat
    ``{"channels": [{"mhz", "rpd"}]}`` shape. Anything else is ``[]``."""
    if not isinstance(frame, dict):
        return []
    parts = [_hits_of(m) for m in modules_of(frame)]
    parts.append(_hits_of({"hits": frame.get("channels")}))
    total: Dict[int, int] = {}
    for part in parts:
        for mhz, n in part.items():
            total[mhz] = total.get(mhz, 0) + n
    return [{"mhz": k, "value": total[k]} for k in sorted(total)]


def wifi_center(channel: int) -> Optional[int]:
    """Centre frequency (MHz) of a 2.4 GHz Wi-Fi channel."""
    if channel == 14:
        return 2484
    return 2407 + 5 * channel if 1 <= channel <= 13 else None


def wifi_channel(mhz) -> Optional[int]:
    """The 2.4 GHz Wi-Fi channel centred on ``mhz`` (None for 5/6 GHz and in between)."""
    try:
        mhz = round(float(mhz))
    except (TypeError, ValueError, OverflowError):
        return None
    return next((c for c in range(1, 15) if wifi_center(c) == mhz), None)


@dataclass
class Occupancy:
    """How busy the band was over a set of sweeps, all made in the same mode."""

    mode: str = ""                       # the sensor's mode, in its own words
    sweeps: int = 0                      # result frames that count
    passes: int = 0                      # times each channel was listened to
    channels: int = 0                    # channels per pass
    covered: Sequence[int] = ()          # their frequencies; () = the frames do not say
    hits: Dict[int, int] = field(default_factory=dict)       # MHz -> both radios added up
    heard: Dict[int, int] = field(default_factory=dict)      # MHz -> passes with energy
    radios: Dict[int, dict] = field(default_factory=dict)    # id -> {name, ok, status, active}
    others: List["Occupancy"] = field(default_factory=list)  # sweeps in other modes

    @property
    def full_band(self) -> bool:
        """Do these sweeps say something about the band as a whole?"""
        return len(self.covered) >= FULL_BAND

    def busy_pct(self, mhz: int) -> float:
        """Share of passes in which at least one radio heard energy at ``mhz``. The radios
        are not reported pass by pass, so it is the busier one's share."""
        return round(100.0 * self.heard.get(mhz, 0) / self.passes, 1) if self.passes else 0.0

    def span(self) -> Sequence[int]:
        """The frequencies (MHz) every pass listened to, as far as the frames tell."""
        return self.covered

    def mean_pct(self, center: int, half_width: int = 10) -> Optional[float]:
        """Average occupancy of a 20 MHz Wi-Fi channel; None when it was not covered."""
        inside = [m for m in range(center - half_width, center + half_width + 1)
                  if m in self.covered]
        if not self.passes or center not in self.covered:
            return None
        return round(sum(self.busy_pct(m) for m in inside) / len(inside), 1)

    def busiest(self, limit: int) -> List[int]:
        ranked = sorted(self.hits, key=lambda m: (-self.heard.get(m, 0), -self.hits[m], m))
        return [m for m in ranked if self.hits[m] > 0][:limit]


def _swept(frame: dict) -> Tuple[str, int, tuple]:
    """What one sweep listened to: (mode letter, channels per pass, the channel ranges from
    the requested firmware field ``swept``)."""
    letter = str(frame.get("mode") or "").strip().lower()[:16]
    ranges = tuple((lo, hi) for pair in _list(frame.get("swept"))
                   if isinstance(pair, list) and len(pair) == 2
                   for lo, hi in [(_int(pair[0]), _int(pair[1]))]
                   if lo is not None and hi is not None and 0 <= lo <= hi <= 125)
    total = max(0, min(126, _int(frame.get("channels_total")) or 0))
    return letter, total, ranges


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _coverage(letter: str, total: int, ranges: tuple, hits: Dict[int, int]) -> Sequence[int]:
    """The frequencies of one pass, () when the frames do not say. Never a guess: a channel
    listed here without a hit is reported as quiet."""
    if ranges:
        return sorted({2400 + ch for lo, hi in ranges for ch in range(lo, hi + 1)})
    if letter not in _UNBROKEN_FROM or not total:
        return ()
    start = _UNBROKEN_FROM[letter]
    if hits and max(hits) >= start + total:      # the row starts a little higher than thought
        start = max(hits) - total + 1
    return range(start, start + total) if not hits or min(hits) >= start else ()


def occupancy(frames: Iterable[dict]) -> Occupancy:
    """Combine scan/search results. A frame counts only if at least one of its radios
    worked: a dead radio reports no hits, which must not read as a quiet band.

    Sweeps made in different modes listened to different channels and are never added up.
    The result is about the mode that covers the whole band (of several, the one with the
    most passes; without any, simply that); the rest is in ``others``."""
    radios: Dict[int, dict] = {}
    groups: Dict[tuple, Occupancy] = {}
    for frame in frames:
        mods = modules_of(frame)
        for m in mods:
            rid = _int(m.get("id"))
            if rid is None:
                continue
            radio = radios.setdefault(rid, {"name": "", "ok": True, "status": "",
                                            "active_channels": 0})
            radio["name"] = str(m.get("name") or radio["name"])[:40]
            radio["ok"] = m.get("ok") is not False           # the latest sweep decides
            radio["status"] = str(m.get("status") or "")[:80]
            radio["active_channels"] = max(radio["active_channels"], len(_hits_of(m)))
        working = [_hits_of(m) for m in mods if m.get("ok") is not False]
        if not mods or not working or frame.get("ok") is False:
            continue
        key = _swept(frame)
        occ = groups.setdefault(key, Occupancy())
        occ.mode = " ".join(str(frame.get("mode_name") or occ.mode or key[0]).split())[:60]
        passes = max(1, _int(frame.get("passes")) or 1)
        occ.sweeps += 1
        occ.passes += passes
        for mhz in {m for part in working for m in part}:
            occ.hits[mhz] = occ.hits.get(mhz, 0) + sum(p.get(mhz, 0) for p in working)
            occ.heard[mhz] = occ.heard.get(mhz, 0) + min(
                passes, max(p.get(mhz, 0) for p in working))
    for (letter, total, ranges), occ in groups.items():
        occ.covered = _coverage(letter, total, ranges, occ.hits)
        occ.channels = len(occ.covered) or total
    ranked = sorted(groups.values(), key=lambda o: (o.full_band, o.passes), reverse=True)
    best = ranked[0] if ranked else Occupancy()
    best.radios, best.others = radios, ranked[1:]
    return best


def nearby(mhz: int) -> str:
    """What else uses this frequency, for a person to compare with."""
    parts = []
    wifi = [c for c in range(1, 14) if abs(wifi_center(c) - mhz) <= 10]
    if wifi:
        parts.append(f"Wi-Fi {wifi[0]}" + (f"-{wifi[-1]}" if len(wifi) > 1 else ""))
    if mhz in BLE_ADVERTISING:
        parts.append(f"BLE advertising {BLE_ADVERTISING[mhz]}")
    return ", ".join(parts)


def iso_utc(at: float) -> str:
    """An arrival time as ISO-8601 UTC, the format of every other Sentinel timestamp."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(at)))
