# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""dashboard/esp_bridge.py — persistent ESP32-S3 serial bridge for the live dashboard.

**Single owner of the ESP serial port.** `blue.esp_sensor` opens the port only for
a bounded `esp_monitor` run and releases it; a live dashboard instead needs ONE
long-lived owner that both *sends* console commands and *reads everything back*.
Two owners cannot share an exclusive serial handle, so while this bridge is active
it is the sole owner: it records a port claim in core (`core.state.claim_serial`) and
publishes everything it hears through `core.esp_link`, which is where a scan reads the
sensor from meanwhile. The link also lets a scan ask for a command, but only for the
passive ones on core.esp_link's allow-list; every other command comes from a person on
the control page, through `send_command`, exactly as before.

Design notes
------------
* Fully opt-in: constructed always, but only `start()`-ed when
  `config.esp_bridge_enabled`. With it off, behaviour is unchanged.
* The reader runs in ONE daemon thread whose entire loop is wrapped so nothing —
  a serial glitch, an unplug, a decode error — can kill it; it just reconnects.
* `start()` never opens the port synchronously and never raises: an absent port
  simply enters reconnect mode.
* All shared state is guarded by a single lock; no getter or the thread ever
  raises out.
* The speed of the line changes while somebody looks at something that moves:
  `core/radio/cable.py` decides, this module does it. Commands may be held back
  for a moment meanwhile, so `send_command` returning True means "taken".
* SSE fan-out uses EXACTLY the mechanism in `dashboard/live.py`
  (`loop.call_soon_threadsafe(queue.put_nowait, (event, payload))`).

This module adds NO routes — E3 adds the control page, the SSE route, and rewires
the ESP panel.
"""
from __future__ import annotations

import collections
import logging
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

from core.esp_link import PASSING, LinkPublisher, RadioWatch
from core.radio.cable import USUAL, Cable
from core.radio.protocol import is_command
from core.radio.parts import NO_BOARD
from core.state import claim_serial, release_serial, serial_wanted

log = logging.getLogger("sentinel.dashboard.esp_bridge")

_DETECTIONS_MAX = 200
_LOG_MAX = 300
_ALIVE_WINDOW = 15.0       # a heartbeat within this many seconds == "alive"
_RECONNECT_DELAY = 2.0     # seconds between reconnect attempts
_READ_TIMEOUT = 0.5        # serial read timeout (also the stop-flag poll cadence)
_WRITE_TIMEOUT = 1.0       # never block a getter behind a stuck write
_LENT_EVERY = 0.25         # seconds between two looks whether a program wants the port
_REST_OF_LINE = 0.005      # a line comes in crumbs: 58 bytes in this time, not one by one
_BUFFER_MAX = 65536        # bytes without a newline: line noise, not a frame
_CHANGING = 0.004          # between two looks at the line while its speed changes
_SLOW_DOWN_IN = 0.8        # so long somebody who wants the port waits for the usual speed
_RESET = 0.12              # seconds: so long the board's reset is pressed

OFF = "The ESP bridge is switched off. Switch it on in the dashboard: page ESP."

_RESULT_KINDS = ("scan_result", "search_result", "status_result")


def _default_serial_factory(**kwargs):
    """Default factory == ``serial.Serial(**kwargs)``, imported lazily so the
    dashboard still imports if pyserial is absent (the thread then just stays in
    reconnect mode). Tests inject a fake factory instead."""
    import serial  # type: ignore
    return serial.Serial(**kwargs)


def _about_guard(frame: dict) -> bool:
    """The old firmware's complaint about a command that was meant for the addition."""
    return frame.get("t") in ("cmd_error", "nak") \
        and str(frame.get("cmd") or "").split()[:1] == ["guard"]


class EspBridge:
    def __init__(self, config, *, serial_factory=_default_serial_factory,
                 clock=time.monotonic, reconnect_delay: float = _RECONNECT_DELAY) -> None:
        self._config = config
        self._port = getattr(config, "esp_serial_port", "") or "/dev/ttyACM0"
        self._baud = int(getattr(config, "esp_baud", 115200) or 115200)
        self._serial_factory = serial_factory
        self._clock = clock
        self._reconnect_delay = reconnect_delay

        self._lock = threading.Lock()         # guards ALL shared state below
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._serial = None                   # the open port, or None
        self._buffer = b""                    # partial-line accumulator (reader-only)
        # The speed of the line; every call to it with the lock held.
        self._cable = Cable(self._write_port, self._set_speed, clock,
                            usable=self._baud == USUAL)

        # routed state
        self._latest_status: Optional[dict] = None
        self._last_heartbeat_ts: Optional[float] = None
        self._detections = collections.deque(maxlen=_DETECTIONS_MAX)
        self._latest_detection: Optional[dict] = None
        self._latest_result: Dict[str, dict] = {}
        self._radios = RadioWatch()
        self._idle_sweeps: Dict[str, dict] = {}   # the latest ones the radios made at rest
        self._last_ack: Optional[dict] = None
        self._last_nak: Optional[dict] = None
        self._logs = collections.deque(maxlen=_LOG_MAX)

        self._listeners: List[Tuple] = []     # (loop, queue)
        self._taps: List[Callable[[dict], None]] = []   # see add_tap
        self._lent_to = ""                    # a program that needs the port for a while
        self._heard = clock()                 # when the board's last byte came
        self._connected = False               # for disconnect/reconnect transition logs
        self._why = OFF                       # ... and why it is not
        # What scans read, and where they ask. Writes nothing until the port opens or
        # fails to, i.e. never for a bridge that is not started.
        self._link = LinkPublisher(config, self._port, self.send_command, mono=clock)

    # --- lifecycle --------------------------------------------------------
    def start(self) -> None:
        """Idempotent. Spawn the reader thread and return immediately. Never
        opens the port synchronously, never raises."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            t = threading.Thread(target=self._run, name="esp-bridge", daemon=True)
            self._thread = t
        t.start()

    def stop(self) -> None:
        """Idempotent. Signal the thread, join with a timeout, close the port,
        release the core serial claim."""
        self._stop.set()
        with self._lock:
            t = self._thread
            self._thread = None
        if t is not None:
            t.join(timeout=self._read_timeout_join())
        # Ensure the port is closed and the claim released even if the thread was
        # already gone (both operations are idempotent / guarded).
        self._close_port()
        try:
            release_serial(self._port, config=self._config)
        except Exception:  # noqa: BLE001
            pass
        self._link.close()

    def _read_timeout_join(self) -> float:
        # Give the reader a little longer than one read timeout and the way back to the
        # usual speed to unwind.
        return max(1.0, _READ_TIMEOUT * 2 + 0.5, _READ_TIMEOUT + _SLOW_DOWN_IN + 0.5)

    # --- reader thread ----------------------------------------------------
    def _run(self) -> None:
        """The whole loop is wrapped: no error ever kills the thread."""
        while not self._stop.is_set():
            try:
                self._session()
            except Exception as e:  # noqa: BLE001 — belt and suspenders
                log.debug("esp_bridge: session error: %s", e)
                self._on_disconnect(str(e))
            if self._stop.is_set():
                break
            # retry opening every ~reconnect_delay (interruptible by stop())
            self._stop.wait(self._reconnect_delay)

    def _session(self) -> None:
        """One connect→read→(error/close) cycle. Opening may reset the ESP, so
        boot-ROM noise simply flows through as non-JSON log lines."""
        self._lent_to = serial_wanted(self._port, self._config)
        if self._lent_to:
            self._on_disconnect("lent")
            return
        try:
            ser = self._serial_factory(port=self._port, baudrate=self._baud,
                                       timeout=_READ_TIMEOUT, write_timeout=_WRITE_TIMEOUT,
                                       exclusive=True)
        except Exception as e:  # noqa: BLE001 — absent/busy port -> reconnect mode
            self._on_disconnect(str(e))
            log.debug("esp_bridge: open %s failed: %s", self._port, e)
            return
        with self._lock:
            self._serial = ser
            self._buffer = b""
            self._heard = self._clock()
            self._cable.open()
        try:
            claim_serial(self._port, label="dashboard ESP bridge", config=self._config)
        except Exception:  # noqa: BLE001
            pass
        self._on_connect()
        look = 0.0
        try:
            while not self._stop.is_set():
                if time.monotonic() >= look:
                    look = time.monotonic() + _LENT_EVERY
                    self._lent_to = serial_wanted(self._port, self._config)
                    if self._lent_to:
                        break
                self._turn(ser)
                self._link.tick()             # publish, and serve a scan's request
            self._slow_down(ser)
        finally:
            self._close_port()
            try:
                release_serial(self._port, config=self._config)
            except Exception:  # noqa: BLE001
                pass
            self._on_disconnect()

    def _turn(self, ser) -> None:
        """One turn of the reader's loop: take what has come, and let time pass."""
        data = self._read_available(ser)
        if data:
            self._feed(data)
            if self._buffer and not self._cable.holding:
                time.sleep(_REST_OF_LINE)
        self._mind_cable()

    def _mind_cable(self) -> None:
        with self._lock:
            if self._cable.turn(self._link.asking, self._buffer):
                self._buffer = b""

    def _slow_down(self, ser) -> None:
        """Somebody else gets the port, or nobody: leave the board at the usual speed. If it
        does not follow in time it goes back by itself, ten seconds after our last word."""
        end = time.monotonic() + _SLOW_DOWN_IN
        self._cable.closing = True
        self._mind_cable()
        while (self._cable.speed != USUAL or self._cable.holding) and time.monotonic() < end:
            self._turn(ser)

    def _read_available(self, ser) -> bytes:
        """Read buffered bytes without waiting for a full chunk; fall back to a
        1-byte timed read so the loop still wakes to check the stop flag. Any
        serial error propagates to end the session (then reconnect)."""
        try:
            waiting = ser.in_waiting
        except Exception:  # noqa: BLE001 — not all backends expose in_waiting
            waiting = 0
        if not waiting and self._cable.holding:       # times count now: no long read
            time.sleep(_CHANGING)
            return b""
        return ser.read(waiting if waiting else 1)

    def _feed(self, data: bytes) -> None:
        """Accumulate bytes, split complete lines on b'\\n', keep the remainder."""
        self._heard = self._clock()
        self._buffer += data
        while b"\n" in self._buffer:
            raw, self._buffer = self._buffer.split(b"\n", 1)
            line = raw.decode("utf-8", errors="replace").strip()
            if line:
                self._route_line(line)
        if len(self._buffer) > _BUFFER_MAX:
            self._buffer = b""

    def _route_line(self, line: str) -> None:
        """Route ONE decoded, non-empty line by its JSON "t"; push the raw line
        to subscribers. Never raises."""
        try:
            with self._lock:                  # guard_line: the speed changes in here
                heard = self._cable.heard(line)
            if heard is None:                 # rubbish of a change
                return
            line, obj = heard
            # The addition's lines and the rows of a live picture are for the radio features;
            # there are several a second.
            # The old console reads along and calls every command of the addition unknown.
            quiet = obj is not None and (obj.get("t") in (*PASSING, "guard_status")
                                         or _about_guard(obj)
                                         or self._link.is_quiet(obj, acks=True))
            if not quiet:
                self._publish("line", line)
            if obj is None:
                self._append_log(line)            # non-JSON (human logs, boot noise)
                self._link.noise()
                return
            if _about_guard(obj):
                return
            t = obj.get("t")
            with self._lock:
                self._radios.feed(obj)
                if t in ("scan_result", "search_result") and self._radios.idle and not quiet:
                    self._idle_sweeps[t] = obj
                if t == "heartbeat":
                    self._latest_status = obj
                    self._last_heartbeat_ts = self._clock()
                elif t == "detection":
                    self._detections.append(obj)
                    self._latest_detection = obj
                elif t in _RESULT_KINDS:
                    # one pass of the live picture says nothing to the console's chart
                    if not quiet or obj.get("passes") != 1:
                        self._latest_result[t] = obj
                elif t == "ack":
                    self._last_ack = obj
                elif t == "nak":
                    self._last_nak = obj
                elif t in PASSING or t == "guard_status":
                    pass                          # for the radio features, not for the log
                else:
                    # boot/info/error OR any unknown/missing "t" -> the log deque
                    self._logs.append(line)
            self._link.frame(obj)                 # after the lock: it may send a command
            for tap in self._taps:
                tap(obj)
        except Exception as e:  # noqa: BLE001 — a bad line must never kill the reader
            log.debug("esp_bridge: route error: %s", e)

    def _append_log(self, line: str) -> None:
        with self._lock:
            self._logs.append(line)

    def _close_port(self) -> None:
        with self._lock:
            ser = self._serial
            self._serial = None
        if ser is not None:
            try:
                ser.close()
            except Exception:  # noqa: BLE001
                pass

    def _on_connect(self) -> None:
        with self._lock:
            was = self._connected
            self._connected, self._why = True, ""
            self._radios = RadioWatch()           # whatever it did before, it may not now
        self._link.connected()
        if not was:
            log.info("esp_bridge: connected to %s @ %d", self._port, self._baud)

    def _on_disconnect(self, why: str = "") -> None:
        with self._lock:
            was = self._connected
            self._connected = False
            self._why = OFF if self._stop.is_set() else \
                f"The board is lent to: {self._lent_to}." if self._lent_to else NO_BOARD
        self._link.disconnected(why)
        if was:
            log.info("esp_bridge: disconnected from %s (will retry)", self._port)

    # --- commands ---------------------------------------------------------
    def send_command(self, text: str) -> bool:
        """Thread-safe write of exactly ``text.rstrip()+"\\n"`` VERBATIM — never
        inject an id or alter the command (the firmware console owns its syntax).
        Returns False if the port isn't currently open; never raises."""
        payload = (text.rstrip() + "\n").encode("utf-8", errors="replace")
        with self._lock:
            ser = self._serial
            if ser is None:
                return False
            try:
                return self._cable.send(payload, self._link.asking)
            except Exception as e:  # noqa: BLE001 — closed/unplugged mid-write
                log.debug("esp_bridge: write failed: %s", e)
                return False

    # --- the speed of the line (called by the cable, with the lock held) ---
    def _write_port(self, payload: bytes) -> None:
        self._serial.write(payload)

    def _set_speed(self, baud: int) -> None:
        """On the open port: pyserial tells the driver at once, drops nothing that has come and
        leaves the wires alone that could restart the board."""
        self._serial.baudrate = baud

    # --- for the radio features (core/radio/engine.py) --------------------
    def add_tap(self, tap: Callable[[dict], None]) -> None:
        """Have every JSON frame handed to ``tap``, on the reader's thread: it must return at
        once and never raise (one that does only costs that frame)."""
        self._taps.append(tap)

    def send_guard(self, line: str) -> bool:
        """One command for the addition to the firmware; nothing else gets through here."""
        return is_command(line) and self.send_command(line)

    def want_fast(self, wanted: bool, starts: int = 0) -> None:
        """Somebody looks at something that moves, and the addition is on. Said again and again,
        with the number of times that the board has restarted."""
        with self._lock:
            self._cable.want = wanted
            self._cable.begun_again(starts)

    def reset_board(self) -> bool:
        """Press the board's reset over the cable, as flashing tools do: RTS holds it down, and with
        DTR at rest its own program starts. For the board that is like a power cut. It begins at the
        usual speed."""
        with self._lock:
            ser = self._serial
            if ser is None:
                return False
            try:
                ser.dtr, ser.rts = False, True
                time.sleep(_RESET)
                ser.rts = False
                if self._cable.speed != USUAL:
                    self._set_speed(USUAL)
            except Exception as e:  # noqa: BLE001 — unplugged, or a port without these wires
                log.debug("esp_bridge: reset failed: %s", e)
                return False
            self._cable.open()
            self._buffer = b""
            self._heard = self._clock()
        return True

    def silent_for(self) -> float:
        """For so many seconds not one byte has come from the board. 0 as long as something waits to be
        read, while the line changes its speed, and without a port: then nobody can know."""
        with self._lock:
            if self._serial is None or self._cable.holding:
                return 0.0
            try:
                waits = self._serial.in_waiting
            except Exception:  # noqa: BLE001 — closed, or a backend without it
                return 0.0
            return 0.0 if waits else max(0.0, self._clock() - self._heard)

    def ask(self, command: str, done: Callable[[bool, str, Optional[dict]], None]) -> bool:
        """One passive question; see ``LinkPublisher.ask``."""
        return self._link.ask(command, done)

    def port_state(self) -> Tuple[bool, str]:
        """Is the port open, and if not, why, in words."""
        with self._lock:
            return self._connected, self._why

    # --- getters (lock-guarded, return copies) ----------------------------
    def latest_status(self) -> Optional[dict]:
        with self._lock:
            return dict(self._latest_status) if self._latest_status is not None else None

    def recent_detections(self) -> List[dict]:
        with self._lock:
            return list(self._detections)

    def latest_detection(self) -> Optional[dict]:
        with self._lock:
            return dict(self._latest_detection) if self._latest_detection is not None else None

    def latest_result(self, kind: str) -> Optional[dict]:
        with self._lock:
            r = self._latest_result.get(kind)
            return dict(r) if r is not None else None

    def idle_sweeps(self) -> List[dict]:
        """The latest scan and search result, as far as they show the surroundings: a sweep
        made while the ESP's own radios transmit (or may do so) measures those."""
        with self._lock:
            return [dict(r) for r in self._idle_sweeps.values()]

    def recent_logs(self) -> List[str]:
        with self._lock:
            return list(self._logs)

    def last_ack(self) -> Optional[dict]:
        with self._lock:
            return dict(self._last_ack) if self._last_ack is not None else None

    def last_nak(self) -> Optional[dict]:
        with self._lock:
            return dict(self._last_nak) if self._last_nak is not None else None

    def is_alive(self) -> bool:
        """True iff a heartbeat arrived within ~15 s (by the injected clock)."""
        with self._lock:
            ts = self._last_heartbeat_ts
        return ts is not None and (self._clock() - ts) <= _ALIVE_WINDOW

    # --- subscribers (SSE) ------------------------------------------------
    def add_listener(self, loop, queue) -> None:
        with self._lock:
            self._listeners.append((loop, queue))

    def remove_listener(self, loop, queue) -> None:
        with self._lock:
            self._listeners = [(l, q) for (l, q) in self._listeners if q is not queue]

    def _publish(self, event: str, payload) -> None:
        with self._lock:
            listeners = list(self._listeners)
        for loop, queue in listeners:
            try:
                # EXACTLY dashboard/live.py's mechanism. call_soon_threadsafe never
                # blocks the reader; a full bounded queue drops the frame (put_nowait
                # raises QueueFull in the loop, not here).
                loop.call_soon_threadsafe(queue.put_nowait, (event, payload))
            except Exception:  # noqa: BLE001 — a dead listener must not break others
                pass
