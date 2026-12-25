# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.esp_sensor — what the ESP32-S3 RF sensor heard during a run.

The sensor is a Wi-Fi attack detector (one receiver behind a high-gain antenna) plus two
nRF24L01+ radios that can measure which 2.4 GHz channels are busy. This module turns both
into findings and a per-run summary, ``stats["rf"]``.

**What it may ask of the sensor.** It reads, and it may send exactly four console commands:
``status``, ``diag``, ``scan [n]`` and ``search [n]`` — reports and receive-only sweeps.
``core.esp_link`` enforces that list; this module writes no other bytes. It never starts,
stops, tunes or reconfigures the radios, and when somebody has started them by hand it
does not sweep at all: the result would measure the sensor's own signal.

Three ways to the sensor, tried in this order:
  * **bridge** — the dashboard's serial bridge holds the port (the normal case) and
    publishes every frame through ``core.esp_link``. The run reads everything heard since
    it started, so the sensor covers the whole scan, not a slice at the end. If the sensor
    or the bridge has gone by the time this module runs, what was recorded until then is
    still reported.
  * **http**   — ``esp_url`` is set: poll ``GET /status`` + ``GET /detections``. The
    radios' sweeps are not available this way.
  * **serial** — nobody holds the port: open it for ``esp_listen_seconds``, always release
    it. A port somebody else holds is one info finding, never a crash or a hang.

Frames (one JSON object per line, told apart by "t"):
  detection        {"type","severity","mac","ssid","channel","uptime_ms","evidence",...}
  heartbeat        {"mode","channel","uptime_ms","frames_seen","dropped","detections_total",...}
  status_result, diag_result, selftest_result   state + modules[{id,name,state,bus,ok,...}]
  scan_result, search_result   passes, channels_total, modules[{id,ok,hits[{ch,freq,hits}]}]
Fields and frames a firmware does not send are simply absent from the summary; the ones
requested in deploy/ESP-FIRMWARE-REQUESTS.md are used as soon as they appear.

**Whose attack is it?** The antenna also hears the neighbours. Every detection is tagged
``lab_correlated`` or ``ambient``, with ``lab_match:<why>``, and its severity is capped by
how well it is tied to this network (see ``_SEVERITY_CAP``). The sensor's own rating stays
in the ``esp_severity:`` tag. An access point counts as the lab's own by its address only
(see ``_Lab``): announcing the lab's network name is exactly what an evil twin does.
"""
from __future__ import annotations

import json
import logging
import os
import re
import stat
import subprocess
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, NamedTuple, Optional, Set, Tuple

from core import deauth, esp_link
from core.device_kinds import radio_owner, same_device
from core.esp_link import CommandReply, FrameWindow, Occupancy, Record
from core.module import Manifest, Module
from core.registry import register
from core.schema import SEVERITY_RANK, Severity, coerce_severity
from core.state import serial_claimed_by_other
from core.this_device import own_macs as _own_macs, router as _router

log = logging.getLogger("sentinel.blue.esp_sensor")

# The five detection types the ESP emits (anything else is ignored defensively).
DETECTION_TYPES = {
    "deauth_flood_src",
    "deauth_flood_aggregate",
    "beacon_flood",
    "beacon_ssid_spam",
    "evil_twin",
}

# Pretty titles for the detection types.
_PRETTY = {
    "deauth_flood_src": "Deauth/disassoc flood (per-source)",
    "deauth_flood_aggregate": "Deauth/disassoc flood (aggregate)",
    "beacon_flood": "Beacon flood",
    "beacon_ssid_spam": "Beacon SSID spam",
    "evil_twin": "Evil twin (duplicate SSID)",
}

# How a detection is tied to the assessed network -> (worst severity it may keep, words), from
# the strongest tie to the weakest. _why() replaces the words where the run knows more.
# "own_twin" is an evil-twin report that names an address of the lab itself: the other of the
# two access points may be an impostor, or just the lab's second one.
# "channel" is weak on purpose: the detector sits on one channel, so everything it reports
# carries that number, and a flood names one network, not a channel.
_SEVERITY_CAP: Dict[str, Tuple[str, str]] = {
    "bssid": ("critical", "The address is one of the lab's own access points."),
    "asset": ("critical", "The address belongs to a host in this scan."),
    "appliance": ("critical", "The address is this appliance's own."),
    "ssid": ("critical", "The network name is the lab's."),
    "own_twin": ("medium", "So the report is about a second access point that announces the "
                           "same name. In a network with several access points that is "
                           "normal; if there should be only one, look for the other in the "
                           "Wi-Fi scan: it may be an impostor collecting logins."),
    "channel": ("medium", "It was heard on the lab network's Wi-Fi channel, but nothing "
                          "shows that this network was the target."),
    "none": ("low", "Nothing ties it to this network. The sensor's high-gain antenna also "
                    "hears neighbouring networks."),
    "unknown": ("medium", "Whether it concerns this network or a neighbour's is unknown."),
}
_TIES = tuple(_SEVERITY_CAP)

# The sensor counts disconnect frames per address. An access point sends them itself, and a
# forger uses its address, so the number is no proof of an attack. Kismet records the frames
# in the same scan; what they show (core.deauth) decides -> (worst severity, words).
_DEAUTH_CAP: Dict[str, Tuple[str, str]] = {
    deauth.OWN: ("low", "That is no attack: the frames Kismet recorded in this scan show that "
                        "the access point sends them itself, to devices it does not accept or "
                        "that use another access point."),
    deauth.FORGED: ("critical", "The frames Kismet recorded in this scan look forged: somebody "
                                "nearby is probably disconnecting devices in this name."),
    deauth.UNCLEAR: ("medium", "The sensor only counts such frames. Access points and devices "
                               "send them themselves whenever a connection ends, so this alone "
                               "is no proof of an attack."),
}

_FEW_BURSTS = 5                # as many as devices leaving the network cause in a scan
MAX_DETECTION_FINDINGS = 50    # a flood with random addresses must not bury the report
MAX_STATIONS = 512
MIN_PASSES = 20                # fewer passes are listed, not judged
BAND_END = 2483                # MHz; a full-spectrum sweep goes on beyond the 2.4 GHz band
_GAP = 15.0                    # three missed heartbeats: nothing was heard in between

_HTTP_POLL_INTERVAL = 3.0      # seconds between HTTP polls
_HTTP_PROBE_TIMEOUT = 2.0      # is_available HTTP probe (short — called per module list)
_LINE_MAX = 65536              # bytes without a newline: noise, not a frame

# Seams for the tests.
_now = time.time
_monotonic = time.monotonic
_sleep = time.sleep


class PortBusy(Exception):
    """The serial port could not be opened (busy/locked/unplugged). Handled
    gracefully by run() — never propagated."""


# --------------------------------------------------------------------------- #
# low-level helpers (module-level so tests can monkeypatch them)
# --------------------------------------------------------------------------- #
def _import_serial():
    """Import pyserial lazily so plugin discovery never fails if it is absent."""
    try:
        import serial  # type: ignore
        return serial
    except Exception:  # noqa: BLE001
        return None


def _serial_present(port: str) -> bool:
    """True if `port` exists and is a character device."""
    try:
        return os.path.exists(port) and stat.S_ISCHR(os.stat(port).st_mode)
    except OSError:
        return False


def _can_access(port: str) -> bool:
    return os.access(port, os.R_OK | os.W_OK)


def _port_holder(port: str) -> str:
    """Best-effort: the command name(s) of the process(es) holding `port`, via
    fuser. Returns '' when the device is gone, fuser is absent, nothing holds it,
    or anything goes wrong — this is a diagnostic hint, never a hard dependency."""
    if not _serial_present(port):
        return ""
    import shutil
    if shutil.which("fuser") is None:
        return ""
    try:
        # `fuser -v` writes the holder table to stderr; names are best-effort.
        out = subprocess.run(["fuser", "-v", port], capture_output=True, text=True,
                             timeout=3)
        names = []
        for tok in (out.stderr + " " + out.stdout).split():
            if tok.isalpha() and tok.lower() not in (
                    "user", "pid", "access", "command", "kernel"):
                names.append(tok)
        # de-dupe, keep order, cap
        seen: List[str] = []
        for n in names:
            if n not in seen:
                seen.append(n)
        return ", ".join(seen[:3])
    except Exception:  # noqa: BLE001
        return ""


def _username() -> str:
    try:
        import getpass
        return getpass.getuser()
    except Exception:  # noqa: BLE001
        return os.environ.get("USER", "user")


def _in_group(name: str) -> bool:
    """True if the current user is a member of group `name` (primary or
    supplementary). Defensive — never raises."""
    try:
        import grp
        g = grp.getgrnam(name)
        if g.gr_gid in os.getgroups():
            return True
        return _username() in (g.gr_mem or [])
    except Exception:  # noqa: BLE001
        return False


@contextmanager
def _open_serial(port: str, baud: int, read_timeout: float = 0.5):
    """Open the serial port EXCLUSIVELY and guarantee it is released.

    Raises PortBusy if it cannot be opened (another reader attached, locked, or
    unplugged between the availability check and now)."""
    serial = _import_serial()
    if serial is None:
        raise PortBusy("pyserial not installed")
    try:
        ser = serial.Serial(port=port, baudrate=baud, timeout=read_timeout, write_timeout=2.0,
                            exclusive=True)
    except Exception as e:  # noqa: BLE001 — SerialException et al.
        raise PortBusy(f"could not open {port}: {e}")
    try:
        yield ser
    finally:
        try:
            ser.close()
        except Exception:  # noqa: BLE001
            pass


class _SerialSession:
    """One exclusive hold of the port: listens, and may ask a passive command."""

    def __init__(self, ser, feed: Callable[[str], Optional[dict]],
                 should_stop: Callable[[], bool] = lambda: False) -> None:
        self._ser = ser
        self._feed = feed
        self._should_stop = should_stop
        self._partial = b""
        self.broken = ""               # why reading ended early ("" = it did not)

    def listen(self, seconds: float, until: Optional[Callable[[dict], Any]] = None):
        """Feed every line for up to ``seconds``. With ``until``, stop at the first frame
        for which it returns something true, and return that."""
        deadline = _monotonic() + max(0.0, float(seconds))
        while _monotonic() < deadline and not self.broken and not self._should_stop():
            try:
                chunk = self._ser.readline()
            except Exception as e:  # noqa: BLE001 — unplugged: keep what was heard
                self.broken = str(e) or type(e).__name__
                break
            if not chunk:
                continue                       # read timeout tick — keep going
            # readline() also returns when its timeout hits mid-line, and a sweep result
            # takes longer than that to arrive.
            self._partial += chunk
            if not self._partial.endswith(b"\n"):
                if len(self._partial) > _LINE_MAX:
                    self._partial = b""
                continue
            line, self._partial = self._partial, b""
            frame = self._feed(line.decode("utf-8", "replace"))
            if until is not None and frame is not None:
                found = until(frame)
                if found:
                    return found
        return None

    def ask(self, command: str) -> CommandReply:
        """The serial counterpart of :func:`core.esp_link.request_command`."""
        try:
            command = esp_link.validate_command(command)
        except esp_link.CommandRejected as e:
            return CommandReply(False, "refused", str(e), str(command)[:80])
        try:
            self._ser.write((command + "\n").encode("ascii"))
        except Exception as e:  # noqa: BLE001
            return CommandReply(False, "not_sent", str(e), command)

        def judge(frame: dict):
            kind = esp_link.answers(frame, command)
            if kind in ("result", "other"):
                return kind, CommandReply(True, "ok", "", command, Record(_now(), 0, frame))
            if kind == "error":
                return kind, CommandReply(False, "device_error", _text(
                    frame.get("msg") or frame.get("error") or "refused", 200), command)
            return None

        limit = until = _monotonic() + esp_link.command_timeout(command)
        other = None
        while answer := self.listen(until - _monotonic(), judge):
            kind, reply = answer
            if kind != "other":
                return reply
            # Keep it in case the own sweep never comes, but wait for that one first.
            other = reply
            until = min(limit, _monotonic() + esp_link.own_sweep_time(command))
        if other is not None:
            return other
        if self.broken:
            return CommandReply(False, "disconnected", self.broken, command)
        if self._should_stop():
            return CommandReply(False, "stopped", "the run was stopped", command)
        return CommandReply(False, "timeout", "the ESP did not answer in time", command)


def _http_get_json(base: str, path: str, timeout: float) -> Optional[dict]:
    """GET base+path and parse JSON. Returns the parsed object or None on error."""
    import httpx
    url = base.rstrip("/") + path
    r = httpx.get(url, timeout=timeout)
    r.raise_for_status()
    return r.json()


def _http_status_ok(base: str, timeout: float = _HTTP_PROBE_TIMEOUT) -> bool:
    try:
        return isinstance(_http_get_json(base, "/status", timeout), dict)
    except Exception:  # noqa: BLE001
        return False


def _http_collect(base: str, duration: float, on_status: Callable[[dict], None],
                  on_detection: Callable[[dict], None], *, known: Iterable[dict] = (),
                  should_stop: Callable[[], bool] = lambda: False, timeout: float = 5.0) -> None:
    """Poll /status + /detections once, and again for up to ``duration`` seconds or until
    ``should_stop``. Hands over every status, and every detection that is new (the endpoint
    repeats its recent ones; ``known`` are the ones already counted), as it is polled.
    Defensive: a failed poll is logged and skipped, never raised."""
    def key(d: dict) -> str:
        return repr([d.get(k) for k in ("type", "mac", "channel", "uptime_ms", "evidence")])

    seen = {key(d) for d in known}
    deadline = _monotonic() + max(0.0, float(duration))
    while True:
        try:
            status = _http_get_json(base, "/status", timeout)
            if isinstance(status, dict):
                on_status(status)
        except Exception as e:  # noqa: BLE001
            log.debug("esp_sensor: /status poll failed: %s", e)
        try:
            answer = _http_get_json(base, "/detections", timeout)
            items = answer.get("detections") if isinstance(answer, dict) else None
            for d in items if isinstance(items, list) else []:
                if isinstance(d, dict) and key(d) not in seen:
                    seen.add(key(d))
                    on_detection(d)
        except Exception as e:  # noqa: BLE001
            log.debug("esp_sensor: /detections poll failed: %s", e)
        if _monotonic() >= deadline:
            return
        again = min(deadline, _monotonic() + _HTTP_POLL_INTERVAL)
        while _monotonic() < again and not should_stop():
            _sleep(min(0.5, max(0.0, again - _monotonic())))
        if should_stop():
            return


# --- pure parsing helpers -------------------------------------------------- #
_MAC_RE = re.compile(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}")


def _parse_json_line(line: str) -> Optional[dict]:
    """Parse one serial line as a JSON object, or None if it isn't one."""
    s = (line or "").strip()
    if not s or s[0] != "{":
        return None
    try:
        obj = json.loads(s)
    except (ValueError, TypeError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


def _text(value: Any, limit: int = 200) -> str:
    """A device- or attacker-supplied value as one printable line."""
    if value is None or isinstance(value, (dict, list, bool)):
        return ""
    s = "".join(c if c.isprintable() else " " for c in str(value))
    return " ".join(s.split())[:limit]


def _mac(value: Any) -> str:
    """A MAC address in the upper-case form the Wi-Fi modules use, or ""."""
    s = _text(value, 32).upper().replace("-", ":")
    return s if _MAC_RE.fullmatch(s) else ""


def _count(value: Any) -> Optional[int]:
    """A counter from the device as a non-negative int, or None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        n = int(value)
    except (ValueError, OverflowError):
        return None
    return n if n >= 0 else None


def _wifi_channel(value: Any) -> Optional[int]:
    n = _count(int(value) if isinstance(value, str) and re.fullmatch(r"[0-9]{1,3}", value)
               else value)
    return n if n is not None and 1 <= n <= 196 else None


def _rssi(value: Any) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return int(value) if -127 <= value < 0 else None


def _valid_detection(obj: dict) -> bool:
    typ = obj.get("type")
    return isinstance(typ, str) and typ in DETECTION_TYPES


def _status_from(obj: dict) -> dict:
    """Project a heartbeat or /status object down to the status fields the
    dashboard panel shows."""
    return {
        "mode": obj.get("mode", ""),
        "channel": obj.get("channel", ""),
        "frames_seen": obj.get("frames_seen", ""),
        "dropped": obj.get("dropped", ""),
        "uptime_ms": obj.get("uptime_ms", ""),
        "wifi_connected": obj.get("wifi_connected", ""),
        "detections_total": obj.get("detections_total", ""),
    }


# --------------------------------------------------------------------------- #
# what the sensor said during the window
# --------------------------------------------------------------------------- #
class _Heard(NamedTuple):
    """One detection, or ``count`` of the same that the bridge has merged."""

    first: float
    last: float
    count: int
    frame: dict


class _Air:
    """Collects the frames of one run, whichever way they arrive."""

    def __init__(self) -> None:
        self.frames = 0
        self.malformed = 0
        self.heartbeats = 0
        self.first_at: Optional[float] = None
        self.last_at: Optional[float] = None
        self.gaps = 0.0                             # seconds in gaps longer than _GAP
        self.missing_until: Optional[float] = None  # all but detections before it is lost
        self.status: dict = {}                      # the latest heartbeat's fields
        self.detections: List[_Heard] = []
        self.detections_total: Optional[int] = None  # the device's own running counter
        self.sweeps: List[dict] = []
        self.ignored_sweeps = 0
        self.reports: Dict[str, dict] = {}          # latest status/diag/selftest result
        self.radios = esp_link.RadioWatch()
        self.wifi_frames = 0                        # 802.11 frames the detector looked at
        self.channels: Set[int] = set()             # Wi-Fi channels the detector sat on
        self.hops = False
        self.stations: Dict[str, dict] = {}
        self._seen: Optional[int] = None            # the latest heartbeat's frames_seen

    def poll(self, status: dict) -> None:
        """One answer of the sensor's HTTP /status."""
        self.status = _status_from(status)
        ch = _wifi_channel(status.get("channel"))
        if ch is not None:
            self.channels.add(ch)

    def take(self, window: FrameWindow, since: float) -> Optional[float]:
        """Everything the bridge recorded from ``since`` on. Returns when the record ends,
        None if it is empty."""
        self.malformed += window.corrupt
        self.missing_until = window.missing_until(since)
        for r in window.records:
            self.feed(r.frame, r.at, max(since, r.begun), r.count)
        return window.records[-1].at if window.records else None

    def feed_line(self, line: str) -> Optional[dict]:
        """One raw serial line; returns its frame."""
        if not line.strip():
            return None
        frame = _parse_json_line(line)
        if frame is None:
            self.malformed += 1
            log.debug("esp_sensor: skipped malformed line: %r", line[:200])
            return None
        self.feed(frame, _now())
        return frame

    def feed(self, frame: dict, at: float, first: Optional[float] = None,
             count: int = 1) -> None:
        """One frame that arrived at ``at``, or ``count`` like it that arrived from
        ``first`` to ``at``."""
        first = at if first is None else min(first, at)
        self.frames += count
        if self.missing_until is None or at >= self.missing_until:
            if self.first_at is None:
                self.first_at = first
            elif first - self.last_at > _GAP:
                self.gaps += first - self.last_at
            self.last_at = at
        restarts = self.radios.restarts
        self.radios.feed(frame)
        kind = frame.get("t")
        if kind == "detection":
            if _valid_detection(frame):
                self.detections.append(_Heard(first, at, count, frame))
                self._total(frame)
            else:
                self.malformed += 1
                log.debug("esp_sensor: unknown detection type: %r", frame.get("type"))
        elif kind == "heartbeat":
            self.heartbeats += 1
            self._heartbeat(frame, self.radios.restarts > restarts)
        elif kind == "info":
            self.hops = self.hops or frame.get("hop") is True
        elif kind in ("scan_result", "search_result"):
            # While the radios transmit, a sweep hears the sensor itself.
            if self.radios.idle:
                self.sweeps.append(frame)
            else:
                self.ignored_sweeps += 1
        elif kind in ("status_result", "diag_result", "selftest_result"):
            self.reports[kind] = frame
        elif kind == "wifi_roster":
            self._roster(frame)
        # Every other frame (ack, help, future kinds) carries nothing for a report.

    def _total(self, frame: dict) -> None:
        n = _count(frame.get("detections_total"))
        if n is not None:
            self.detections_total = max(self.detections_total or 0, n)

    def _heartbeat(self, frame: dict, restarted: bool) -> None:
        self.status = _status_from(frame)            # latest wins
        self._total(frame)
        ch = _wifi_channel(frame.get("channel"))
        if ch is not None:
            self.channels.add(ch)
        covered = frame.get("channels")              # requested firmware field
        for c in covered if isinstance(covered, list) else []:
            if _wifi_channel(c) is not None:
                self.channels.add(_wifi_channel(c))
        self.hops = self.hops or frame.get("hop") is True
        seen = _count(frame.get("frames_seen"))
        if seen is None:
            return
        if self._seen is not None:
            self.wifi_frames += seen if restarted or seen < self._seen else seen - self._seen
        self._seen = seen

    def _roster(self, frame: dict) -> None:
        """Requested firmware frame: the stations and access points in range."""
        rows = frame.get("stations")
        for s in rows if isinstance(rows, list) else []:
            mac = _mac(s.get("mac")) if isinstance(s, dict) else ""
            if not mac or (mac not in self.stations and len(self.stations) >= MAX_STATIONS):
                continue
            old = self.stations.get(mac, {})
            rssi = _rssi(s.get("rssi"))
            best = max((r for r in (rssi, old.get("rssi")) if r is not None), default=None)
            self.stations[mac] = {
                "mac": mac, "ap": bool(old.get("ap")) or s.get("ap") is True, "rssi": best,
                "channel": _wifi_channel(s.get("channel")) or old.get("channel"),
                "ssid": _text(s.get("ssid"), 32) or old.get("ssid", ""),
                "bssid": _mac(s.get("bssid")) or old.get("bssid", "")}

    def lost_seconds(self, start: float) -> int:
        """How much of the window's beginning has been overwritten in the bridge's record."""
        return max(0, round((self.missing_until or start) - start))

    def heard_seconds(self, start: float, end: float) -> int:
        """How much of the window the sensor was talking, as far as is known: silences
        longer than _GAP, at either end or in between, do not count, and neither does the
        time whose frames have been overwritten."""
        if self.first_at is None:
            return 0
        start += self.lost_seconds(start)
        silent = self.gaps + sum(g for g in (self.first_at - start, end - self.last_at)
                                 if g > _GAP)
        return max(0, round(end - start - silent))


@dataclass
class _Reading:
    """What one run got from the sensor, and by which way."""

    transport: str                              # "bridge" | "serial" | "http"
    source: str                                 # the serial port, or the URL
    started: float                              # where the reported window begins
    air: _Air = field(default_factory=_Air)
    sweep: dict = field(default_factory=dict)   # {"status", "reason"}
    busy: str = ""                              # why the port could not be opened
    failure: str = ""                           # why there is less than there should be
    note: str = ""                              # a coverage note of its own
    gone: bool = False                          # there is no way to the sensor any more

    def record_only(self, port: str, until: float, why: str) -> "_Reading":
        """All there is now is what the dashboard's bridge had recorded of this run."""
        self.transport, self.source, self.gone = "bridge", port, True
        self.busy = self.note = ""
        self.sweep = {"status": "unavailable", "reason": why}
        self.failure = (f"The sensor could not be reached when its turn came: {why}. This is "
                        "what the dashboard's bridge had recorded until "
                        f"{esp_link.iso_utc(until)}.")
        return self


# --------------------------------------------------------------------------- #
# whose network is this?
# --------------------------------------------------------------------------- #
@dataclass
class _AccessPoint:
    """One of the lab's own access points."""

    bssid: str
    why: str                               # how that is known, as a sentence for the report
    ssid: str = ""
    channel: Optional[int] = None          # 2.4 GHz only
    linked: bool = False                   # this appliance is connected to it
    seen: bool = False                     # it is on the air, not only in the settings
    guessed: bool = False                  # only known by being next to another one


@dataclass
class _Lab:
    """What this run knows about the assessed network's Wi-Fi and devices.

    An access point is the lab's own only if its ADDRESS says so: this appliance is
    connected to it, it is listed in ``wifi_own_networks``, or it is a radio of a scanned
    host or of one of those. Its name says nothing, because an impostor announces it too."""

    linked: Optional[bool] = None                          # on Wi-Fi? None = could not tell
    points: Dict[str, _AccessPoint] = field(default_factory=dict)
    ssids: Dict[str, str] = field(default_factory=dict)    # the lab's names -> how known
    same_name: Set[str] = field(default_factory=set)       # others announcing such a name
    foreign: Set[str] = field(default_factory=set)         # access points of other networks
    hosts: Dict[str, str] = field(default_factory=dict)    # MAC -> IP of a scanned host
    own: Set[str] = field(default_factory=set)             # this appliance's addresses
    gateway: str = ""                                      # the router's IP

    @property
    def bssids(self) -> Set[str]:
        return set(self.points)

    @property
    def channels(self) -> Set[int]:
        return {p.channel for p in self.points.values() if p.channel is not None}

    @property
    def main_channel(self) -> Optional[int]:
        """The 2.4 GHz channel to compare the band with: that of the access point this
        appliance uses, else the only one there is."""
        mine = {p.channel for p in self.points.values() if p.linked and p.channel is not None}
        found = mine or self.channels
        return next(iter(found)) if len(found) == 1 else None

    def add(self, bssid: str, why: str, *, ssid: str = "", channel: Optional[int] = None,
            linked: bool = False, seen: bool = True, guessed: bool = False) -> None:
        ap = self.points.setdefault(bssid, _AccessPoint(bssid, why, guessed=guessed))
        ap.ssid = ap.ssid or ssid
        if ap.channel is None and channel is not None and channel <= 14:
            ap.channel = channel
        ap.linked, ap.seen = ap.linked or linked, ap.seen or seen
        if ssid:
            self.ssids.setdefault(ssid, "The network name is that of the lab's access point.")

    def trusted(self, mac: str) -> bool:
        """Is this access point certainly meant to be there? The one this appliance joined with
        the network's password, the router, and those named in the settings are. Any other
        host that happens to be an access point may be the impostor."""
        if self.gateway and self.host(mac) == self.gateway:
            return True                    # also when no Wi-Fi scan saw it announce the network
        ap = self.points.get(mac)
        return ap is not None and not ap.guessed and (ap.linked or not ap.seen)

    def host(self, mac: str) -> str:
        """The scanned host with this address, or whose radio has it; "" for none. The sensor
        and a Wi-Fi scan name access points, so any host may be one here."""
        near = [(ip, m) for m, ip in self.hosts.items() if m[3:14] == mac[3:14]]
        return self.hosts.get(mac, "") or radio_owner(mac, near, [ip for ip, _ in near])

    def access_point(self, mac: str) -> str:
        """Why this address is one of the lab's own access points, "" when it is not. Being
        next to one that was only recognised that way itself proves nothing."""
        if mac in self.points:
            return self.points[mac].why
        for ap in self.points.values() if mac not in self.foreign else ():
            if not ap.guessed and ap.bssid[3:14] == mac[3:14] and (
                    same_device(mac, ap.bssid, router=True)
                    or same_device(ap.bssid, mac, router=True)):
                return (f"The address is next to that of the lab's access point {ap.bssid}, so "
                        "it is most likely another radio of the same device.")
        return ""

    def could_show(self, mac: str, ssid: str) -> bool:
        """Would a detection with this address or name have been recognised as the lab's, if
        it were? Without either, only its channel can be compared."""
        if self.linked is None:
            return False
        if mac or ssid:
            return bool((mac and self.points) or (ssid and self.ssids))
        return bool(self.channels)


def _wifi_links() -> Optional[List[dict]]:
    """This appliance's current Wi-Fi associations, from ``iw dev <iface> link`` (a local
    kernel query; nothing is sent). None when that could not be found out."""
    links, unread = [], False
    try:
        ifaces = sorted(d.name for d in Path("/sys/class/net").iterdir()
                        if (d / "wireless").exists() or (d / "phy80211").exists())
    except OSError:
        return None
    for iface in ifaces:
        try:
            p = subprocess.run(["iw", "dev", iface, "link"], capture_output=True, text=True,
                               errors="replace", timeout=5, check=False)
        except (OSError, subprocess.SubprocessError) as e:
            log.debug("esp_sensor: iw could not be asked about %s: %s", iface, e)
            unread = True
            continue
        link = _parse_iw_link(p.stdout)
        if link:
            links.append(link)
        elif p.returncode and "Not connected" not in p.stdout:
            unread = True
    return links if links or not unread else None


def _parse_iw_link(text: str) -> dict:
    """``iw dev <iface> link`` output -> {bssid, ssid, mhz}; {} when not connected."""
    m = re.search(r"^Connected to (\S+)", text or "", re.M)
    bssid = _mac(m.group(1)) if m else ""
    if not bssid:
        return {}
    ssid = re.search(r"^\s*SSID: (.*)$", text, re.M)
    freq = re.search(r"^\s*freq: ([0-9]+)", text, re.M)
    return {"bssid": bssid, "ssid": _text(_iw_unescape(ssid.group(1)), 32) if ssid else "",
            "mhz": int(freq.group(1)) if freq else None}


def _iw_unescape(name: str) -> str:
    """iw prints a network name byte by byte: anything but plain ASCII, a backslash, and a
    space at either end appear as ``\\xNN``."""
    raw = re.sub(rb"\\x([0-9A-Fa-f]{2})", lambda m: bytes([int(m[1], 16)]),
                 name.encode("utf-8", "replace"))
    return raw.decode("utf-8", "replace")


def _lab_network(ctx) -> _Lab:
    links = _wifi_links()
    lab = _Lab(linked=None if links is None else bool(links), own=_own_macs())
    for link in links or []:
        if link["ssid"]:
            lab.ssids[link["ssid"]] = ("The network name is the one this appliance is "
                                       "connected to.")
        lab.add(link["bssid"], "The address is the access point this appliance is connected to.",
                ssid=link["ssid"], channel=esp_link.wifi_channel(link["mhz"]), linked=True)
    for entry in str(getattr(ctx.config, "wifi_own_networks", "") or "").split(","):
        if _mac(entry):
            lab.add(_mac(entry), "The address is listed as one of the lab's own access points.",
                    seen=False)
        elif _text(entry, 32):
            lab.ssids.setdefault(_text(entry, 32), "The network name is listed as the lab's own.")

    # Without a host scan in this run, the kernel still knows the router.
    gateway, gateway_mac = str((ctx.store.annotation("network") or {}).get("gateway") or ""), ""
    if not gateway:
        gateway, gateway_mac = _router()
    if gateway_mac:
        lab.hosts[gateway_mac] = gateway
    access_points = []
    for asset in ctx.store.assets():
        mac = _mac(asset.mac)
        if not mac or mac in lab.own:
            continue
        if asset.kind == "host":
            lab.hosts.setdefault(mac, asset.ip)
        elif asset.kind == "wifi_ap":
            access_points.append((mac, _text(asset.ssid, 32), _wifi_channel(asset.channel)))
    for mac, ssid, channel in access_points:
        host = lab.host(mac)
        if host or mac in lab.points:
            lab.add(mac, "The address is an access point of the router this appliance uses."
                    if host and host == gateway else
                    f"The address is an access point of host {host} in this scan.",
                    ssid=ssid, channel=channel)
    # Now the lab's names are complete. An access point next to one of the above is another
    # radio of the same device, unless it announces another network.
    for mac, ssid, channel in access_points:
        if mac in lab.points:
            continue
        why = lab.access_point(mac)
        if why and (not ssid or ssid in lab.ssids):
            lab.add(mac, why, ssid=ssid, channel=channel, guessed=True)
        elif ssid in lab.ssids:
            lab.same_name.add(mac)
        elif ssid and lab.ssids:
            lab.foreign.add(mac)
    lab.gateway = gateway
    return lab


def _relation(typ: str, mac: str, ssid: str, channel: Optional[int], lab: _Lab) -> str:
    """The strongest tie between a detection and the assessed network, a key of
    ``_SEVERITY_CAP``. "none" and "unknown" make it ambient."""
    own = "" if not mac else ("bssid" if lab.access_point(mac) else "asset" if lab.host(mac)
                              else "appliance" if mac in lab.own else "")
    if own:
        return "own_twin" if typ == "evil_twin" else own
    if (ssid and ssid in lab.ssids) or mac in lab.same_name:
        return "ssid"
    # These two name the network they are about, so the channel adds nothing.
    if mac in lab.foreign and typ in ("deauth_flood_src", "evil_twin"):
        return "none"
    if channel is not None and channel in lab.channels:
        return "channel"
    return "none" if lab.could_show(mac, ssid) else "unknown"


def _why(match: str, typ: str, mac: str, ssid: str, lab: _Lab) -> str:
    """The sentence(s) that explain a relation in the report."""
    words = _SEVERITY_CAP[match][1]
    if match in ("bssid", "asset", "own_twin"):
        whose, host, advice = lab.access_point(mac), lab.host(mac), ""
        if host and not whose:
            whose = (f"The address belongs to host {host} in this scan." if mac in lab.hosts
                     else f"The address is next to that of host {host} in this scan, so it is "
                          "most likely another radio of the same device.")
            advice = f" If host {host} is not meant to be an access point, check it first."
        if match != "own_twin":
            return whose
        return (f"The sensor named {mac}. {whose or _SEVERITY_CAP['appliance'][1]} "
                f"{words}{advice}")
    if match == "ssid":
        if ssid not in lab.ssids:
            return ("The access point with this address announces the lab network's name, but it "
                    "is none of its known access points: another one of them, or an impostor.")
        return lab.ssids[ssid] + (
            " The address is none of its known access points: another one of them, or an "
            "impostor." if typ == "evil_twin" and mac else "")
    if match == "unknown":
        if lab.linked is None:
            because = "This appliance's own Wi-Fi connection could not be read"
        elif not lab.points and not lab.ssids:
            because = "This appliance is not on Wi-Fi"
        elif mac or ssid:
            because = "This run does not know the lab's access points by " + (
                "address" if mac else "name")
        else:
            because = "The sensor named neither an address nor a network"
        return f"{because}, so whether it concerns this network or a neighbour's is unknown."
    return words


def _worst(severity: str, cap: str) -> str:
    """``severity``, lowered to ``cap`` if it is above it."""
    return severity if SEVERITY_RANK[severity] <= SEVERITY_RANK[cap] else cap


# --------------------------------------------------------------------------- #
# the module
# --------------------------------------------------------------------------- #
@register
class EspSensor(Module):
    manifest = Manifest(
        name="blue.esp_sensor",
        category="blue",
        title="ESP wireless sensor",
        description="Wi-Fi attack detections and 2.4 GHz channel occupancy from the "
                    "ESP32-S3 sensor, live through the dashboard's bridge or over "
                    "serial/HTTP. Listens only.",
        requires_hw=["esp_sensor"],
        provides=["wireless_detections"],
        phase="1",
        display="ESP wireless sensor",
    )

    # --- availability -----------------------------------------------------
    def is_available(self, ctx) -> Tuple[bool, str]:
        try:
            ok, reason = self._reachable(ctx.config)
            # Gone by now, but heard during this run: what it said then is still evidence.
            return (True, "") if not ok and self._recorded(ctx) else (ok, reason)
        except Exception as e:  # noqa: BLE001 — probe must never raise
            return (False, f"ESP sensor probe failed: {e}")

    def _recorded(self, ctx) -> bool:
        """Has the dashboard's bridge heard this port's sensor since the run began?"""
        if esp_link.link_state(ctx.config, _port(ctx.config)).status == "absent":
            return False
        newest = esp_link.last_recorded(ctx.config)
        return newest is not None and newest >= _run_started(ctx)

    def _reachable(self, cfg) -> Tuple[bool, str]:
        """Is there a way to the sensor right now? The reason if there is none."""
        port = _port(cfg)
        url = (getattr(cfg, "esp_url", "") or "").strip()
        link = esp_link.link_state(cfg, port)
        if link.live:
            return (True, "")
        # Mirror run()'s transport choice: HTTP wins over an own serial read whenever
        # esp_url is set, so a present-but-inaccessible serial node (e.g. the user not
        # in dialout, cable still attached) must NOT hide a working HTTP endpoint.
        if url:
            if _http_status_ok(url):
                return (True, "")
            return (False, f"{url}/status did not respond")
        # A bridge that holds the port but publishes nothing usable: two owners can't
        # share an exclusive handle, so there is no way to the sensor right now.
        if link.holds_port or serial_claimed_by_other(port, config=cfg):
            why = "ESP serial owned by the dashboard bridge"
            return (False, why if link.status == "absent" else f"{why}; {link.reason}")
        if _serial_present(port):
            if _import_serial() is None:
                return (False, "pyserial not installed (pip install pyserial)")
            if not _can_access(port) and not _in_group("dialout"):
                user = _username()
                return (False, f"{port} is present but not accessible — add "
                               f"'{user}' to the dialout group: "
                               f"sudo usermod -aG dialout {user} (then re-login)")
            return (True, "")
        return (False, f"ESP sensor not found: serial device {port} not present "
                       "and esp_url not set")

    # --- run --------------------------------------------------------------
    def run(self, ctx) -> None:
        try:
            self._run(ctx)
        except Exception as e:  # noqa: BLE001 — a sensor problem must not crash the run
            ctx.log.error("esp_sensor failed: %s", e)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_error", severity=Severity.LOW,
                target=f"esp:{_port(ctx.config)}", title="ESP sensor failed", detail=str(e),
                tags=["esp", "wireless", "error"])

    def _run(self, ctx) -> None:
        port = _port(ctx.config)
        got = self._listen(ctx, port)
        if got is None:
            return
        air, ended, target = got.air, _now(), f"esp:{got.source}"
        window = max(0, round(ended - got.started))
        if got.busy:
            self._report_busy(ctx, target, port, got.busy)
        elif got.failure:
            self._report_error(ctx, target, "ESP sensor read ended early", got.failure,
                               got.transport)
        elif not air.frames and not air.status:
            self._report_error(
                ctx, target, "ESP sensor silent",
                f"The sensor sent nothing in {window} s. This run says nothing about Wi-Fi "
                "attacks or the 2.4 GHz band.", got.transport)

        stations = self._emit_stations(ctx, air)     # before asking which of them are the lab's
        lab = _lab_network(ctx)
        self._note_lab_network(ctx, lab)
        rows = self._emit_detections(ctx, air, lab)
        ctx.store.set("rf.sweeps", list(air.sweeps))     # each radio by itself, for others
        occ = esp_link.occupancy(air.sweeps)
        if got.sweep["status"] == "done" and occ.sweeps and not occ.full_band:
            got.sweep = {"status": "partial", "reason": f"the sensor is set to {_mode(occ)}, "
                                                        "which does not sweep the whole band"}
        rf = {
            "transport": got.transport, "window_start": esp_link.iso_utc(got.started),
            "window_end": esp_link.iso_utc(ended), "window_seconds": window,
            "heard_seconds": None if got.transport == "http"
                             else air.heard_seconds(got.started, ended),
            "wifi_channels_heard": sorted(air.channels), "wifi_channel_hopping": air.hops,
            "wifi_frames_seen": air.wifi_frames, "sensor_restarts": air.radios.restarts,
            "sweep": got.sweep["status"], "sweep_reason": got.sweep.get("reason", ""),
            "sweep_passes": occ.passes if occ.full_band else 0,
            "sweeps_ignored": air.ignored_sweeps,
        }
        rf.update(self._emit_occupancy(ctx, target, occ, lab))
        rf["radios"] = self._emit_radio_health(ctx, target, occ, air)
        rf["detections"] = rows
        rf["stations"] = stations
        if air.lost_seconds(got.started):
            rf["overwritten_before"] = esp_link.iso_utc(air.missing_until)
        rf["notes"] = _coverage_notes(rf, got, lab, occ)
        ctx.store.annotate("rf", rf)
        self._record_source(ctx, got, len(rows), rf, occ)
        ctx.log.info("esp_sensor: %s: %d frame(s), %d detection(s) in %d finding(s), "
                     "sweep %s", got.transport, air.frames,
                     sum(d.count for d in air.detections), len(rows), got.sweep["status"])

    def _listen(self, ctx, port: str) -> Optional[_Reading]:
        """Hear the sensor by whichever way there is to it. None when this run gets nothing
        because the dashboard's bridge holds the port, which is reported here."""
        cfg = ctx.config
        url = (getattr(cfg, "esp_url", "") or "").strip()
        listen = _setting(cfg, "esp_listen_seconds", 30, 0, 86400)
        link = esp_link.link_state(cfg, port)
        if link.holds_port and not link.live:    # it may have opened the port just now
            link = self._await_bridge(ctx, port)
        if link.live:
            return self._over_bridge(ctx, port, listen)

        got = _Reading("http" if url else "serial", url or port, _now())
        # A bridge that is gone by now may have recorded part of this run.
        record_end = None
        if link.status != "absent":
            start = _window_start(ctx)
            record_end = got.air.take(esp_link.read_frames(cfg, start, got.started), start)
        if record_end is not None:
            got.started = start
            got.note = (f"Until {esp_link.iso_utc(record_end)} this is what the dashboard's "
                        f"bridge recorded. It ended there: {link.reason}.")
            ok, reason = self._reachable(cfg)
            if not ok:
                return got.record_only(port, record_end,
                                       link.reason if link.holds_port else reason)
        if url:
            got.sweep = {"status": "unavailable",
                         "reason": "the radios cannot be reached over HTTP"}
            ctx.log.info("esp_sensor: polling %s for %d s", url, listen)
            _http_collect(url, listen, got.air.poll,
                          lambda d: got.air.feed({**d, "t": "detection"}, _now()),
                          known=[d.frame for d in got.air.detections],
                          should_stop=_stopper(ctx))
            return got
        try:
            got.sweep, got.failure = self._over_serial(ctx, got.air, port, listen)
        except PortBusy as e:
            got.busy = str(e)
            got.sweep = {"status": "unavailable", "reason": "the serial port was busy"}
            # The dashboard may have opened the port a moment ago: wait for its bridge to
            # start publishing instead of losing the sensor to that race.
            if not link.holds_port:
                link = self._await_bridge(ctx, port)
            if link.live:
                return self._over_bridge(ctx, port, listen)
            if link.holds_port or serial_claimed_by_other(port, config=cfg):
                if record_end is not None:
                    return got.record_only(port, record_end, link.reason)
                self._report_skipped(ctx, port, link.reason, got.busy)
                return None
        return got

    # --- the ways to the sensor -------------------------------------------
    def _over_serial(self, ctx, air: _Air, port: str, listen: int) -> Tuple[dict, str]:
        baud = _setting(ctx.config, "esp_baud", 115200, 1, 10_000_000)
        ctx.log.info("esp_sensor: reading %s @ %d for %d s", port, baud, listen)
        with _open_serial(port, baud) as ser:
            session = _SerialSession(ser, air.feed_line, _stopper(ctx))
            begun = _monotonic()
            # Opening the port may restart the ESP; a command sent now could be lost. Its
            # first line after "boot" (a heartbeat comes every 5 s) says that it is ready.
            sweep = {"status": "failed", "reason": "the sensor sent nothing"}
            if session.listen(8.0, lambda frame: frame.get("t") != "boot"):
                sweep = self._sweep(ctx, session.ask)
            session.listen(listen - (_monotonic() - begun))
            return sweep, session.broken

    def _over_bridge(self, ctx, port: str, listen: int) -> _Reading:
        """Read what the bridge recorded since the run began, waiting only if the run is
        younger than the listening time."""
        cfg = ctx.config
        got = _Reading("bridge", port, _window_start(ctx))
        stop = _stopper(ctx)
        answered: List[Record] = []

        def ask(command: str) -> CommandReply:
            reply = esp_link.request_command(
                cfg, command, port=port, should_stop=stop, by=ctx.store.run.run_id)
            if reply.record is not None:
                answered.append(reply.record)
            return reply

        ctx.log.info("esp_sensor: reading the dashboard bridge's record of %s since %s",
                     port, esp_link.iso_utc(got.started))
        got.sweep = self._sweep(ctx, ask)
        deadline = _monotonic() + max(0.0, listen - (_now() - _run_started(ctx)))
        while _monotonic() < deadline and not stop():
            _sleep(min(0.5, max(0.0, deadline - _monotonic())))
        window = esp_link.read_frames(cfg, got.started, _now())
        # The answers are in the spool as well, unless writing it failed.
        records = {(r.at, r.seq): r for r in (*answered, *window.records)}
        window.records = [records[key] for key in sorted(records)]
        got.air.take(window, got.started)
        return got

    def _await_bridge(self, ctx, port: str) -> esp_link.LinkState:
        """The bridge's state once it is live, or after a few seconds. A bridge that holds
        the port gets time for the ESP's next heartbeat."""
        stop = _stopper(ctx)
        begun = _monotonic()
        while True:
            link = esp_link.link_state(ctx.config, port)
            patience = 10.0 if link.holds_port else 3.0
            if link.live or stop() or _monotonic() - begun >= patience:
                return link
            _sleep(0.5)

    def _sweep(self, ctx, ask: Callable[[str], CommandReply]) -> dict:
        """Ask for the passive sweeps. ``{"status", "reason"}`` with status done | partial
        | failed | skipped | off. The frames reach the collector with all the others."""
        cfg = ctx.config
        if not getattr(cfg, "esp_active_sweep", True):
            return {"status": "off", "reason": "switched off for this run"}
        wanted = {f"{verb} {n}": n for verb, n in (
            ("scan", _setting(cfg, "esp_scan_sweeps", 50, 0, esp_link.SWEEP_MAX)),
            ("search", _setting(cfg, "esp_search_sweeps", 20, 0, esp_link.SWEEP_MAX))) if n}
        if not wanted:
            return {"status": "off", "reason": "no passes requested"}
        first = ask("status")
        if not first.ok:
            return {"status": "failed", "reason": f"status: {first.detail or first.status}"}
        state = _text(first.record.frame.get("state"), 40).lower()
        if state not in esp_link.IDLE_STATES:
            return {"status": "skipped",
                    "reason": f"the radios are in use (state {state or 'not reported'}); "
                              "they were left alone"}
        failed, answered = [], 0
        for command, passes in wanted.items():
            reply = ask(command)
            answered += reply.ok
            if not reply.ok:
                failed.append(f"{command}: {reply.detail or reply.status}")
                if reply.status in ("stopped", "disconnected", "no_bridge", "not_sent"):
                    break
                continue
            made = _count(reply.record.frame.get("passes"))
            if made is not None and made < passes:
                failed.append(f"{command}: the result covers only {made} of {passes} passes")
        else:
            ask("diag")                          # health only; its absence is no failure
        ctx.log.info("esp_sensor: 2.4 GHz sweep (%s): %s", ", ".join(wanted),
                     "; ".join(failed) or "done")
        if not failed:
            return {"status": "done"}
        return {"status": "partial" if answered else "failed",
                "reason": "; ".join(failed)}

    # --- findings ---------------------------------------------------------
    def _report_skipped(self, ctx, port: str, reason: str, error: str) -> None:
        ctx.log.info("esp_sensor: the dashboard bridge holds %s: %s", port, reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target=f"esp:{port}", title="ESP sensor skipped",
            detail=f"skipped: the dashboard's ESP bridge holds the serial port; {reason}",
            evidence=error, tags=["esp", "wireless", "skipped"])

    def _report_busy(self, ctx, target: str, port: str, error: str) -> None:
        holder = _port_holder(port)
        ctx.log.info("esp_sensor: serial port busy/unavailable — %s", error)
        ctx.store.add_finding(
            module=self.manifest.name, type="esp_sensor_busy", severity=Severity.INFO,
            target=target, title="ESP serial port busy",
            detail=f"The ESP serial port {port} is busy or unavailable — another reader "
                   "(e.g. a serial monitor or `pio monitor`) may be attached, or the device "
                   "was unplugged. Skipped this run cleanly without holding the port."
                   + (f" Held by: {holder}." if holder else "")
                   + f" To find the holder: `fuser -v {port}` or `lsof {port}`.",
            evidence=error, tags=["esp", "wireless", "skipped"])

    def _report_error(self, ctx, target: str, title: str, detail: str, transport: str) -> None:
        ctx.log.error("esp_sensor: %s: %s", title, detail)
        ctx.store.add_finding(
            module=self.manifest.name, type="module_error", severity=Severity.LOW,
            target=target, title=title, detail=detail, evidence=f"transport={transport}",
            tags=["esp", "wireless", "error"])

    def _emit_detections(self, ctx, air: _Air, lab: _Lab) -> List[dict]:
        """One finding per attacker, not per frame: repeats of the same (type, address,
        channel) become a count with first/last times. Returns the summary rows."""
        groups: Dict[tuple, dict] = {}
        for first, last, count, d in air.detections:
            mac, ssid = _mac(d.get("mac")), _text(d.get("ssid"), 32)
            channel = _wifi_channel(d.get("channel"))
            typ = d["type"]
            # A twin is about one network name; name spam is about none in particular.
            key = (typ, mac, channel, ssid if typ == "evil_twin" else "")
            match = _relation(typ, mac, ssid, channel, lab)
            g = groups.setdefault(key, {"type": typ, "mac": mac, "ssid": ssid, "first": first,
                                        "channel": channel, "count": 0, "frame": d,
                                        "severity": "info", "rssi": None, "match": match})
            # The frames of a group can carry different names. The strongest tie counts, in
            # whatever order they came, and is shown with the name that made it.
            if _TIES.index(match) < _TIES.index(g["match"]):
                g.update(match=match, ssid=ssid, frame=d)
            g["count"] += count
            g["first"], g["last"] = min(first, g["first"]), max(last, g.get("last", last))
            g["severity"] = max(g["severity"], coerce_severity(d.get("severity", "info")),
                                key=SEVERITY_RANK.__getitem__)
            rssi = _rssi(d.get("rssi"))              # requested firmware field
            if rssi is not None:
                g["rssi"] = max(rssi, g["rssi"] if g["rssi"] is not None else rssi)
        self._judge_deauth(ctx, groups.values(), lab)
        self._judge_twins(groups.values(), lab)
        for g in groups.values():
            g["final"] = _worst(_worst(g["severity"], _SEVERITY_CAP[g["match"]][0]),
                                g.get("cap", "critical"))
        ranked = sorted(groups.values(), key=lambda g: (-SEVERITY_RANK[g["final"]],
                                                        -g["count"], g["first"]))
        listed = ranked[:MAX_DETECTION_FINDINGS]
        rows = [self._emit_detection(ctx, g, lab) for g in listed]
        if len(ranked) > len(listed):
            rest = ranked[len(listed):]
            types = sorted({g["type"] for g in rest})
            ctx.store.add_finding(
                module=self.manifest.name, type="esp_detections_truncated",
                severity=Severity.INFO, target="Wi-Fi", title="More ESP detections not listed",
                detail=f"{len(rest)} more sources were reported ({', '.join(types)}). The "
                       f"{len(listed)} most severe are listed one by one. Many sources at "
                       "once usually means one attacker with random addresses.",
                evidence=f"sources={len(ranked)}", tags=["wireless", "esp"])
        return rows

    @staticmethod
    def _judge_deauth(ctx, groups: Iterable[dict], lab: _Lab) -> None:
        """Add to each disconnect-frame group what is known about who sent the frames."""
        known = ctx.store.get("wifi.deauth") or {}
        for g in groups:
            if g["type"] == "deauth_flood_src":
                says = (known.get(g["mac"]) or {}).get("verdict")
            elif g["type"] == "deauth_flood_aggregate":      # names nobody: all of them count
                total = sum(v.get("frames") or 0 for v in known.values())
                own = sum(v.get("frames") or 0 for v in known.values()
                          if v.get("verdict") == deauth.OWN)
                forged = any(v.get("verdict") == deauth.FORGED for v in known.values())
                says = deauth.OWN if own and own >= 0.9 * total and not forged else None
            else:
                continue
            g["deauth"] = says if says in _DEAUTH_CAP else deauth.UNCLEAR
            g["cap"], g["words"] = _DEAUTH_CAP[g["deauth"]]
            if g["deauth"] == deauth.UNCLEAR and g["count"] <= _FEW_BURSTS:
                g["cap"] = "low"
                g["words"] += " It was only heard a few times."

    @staticmethod
    def _judge_twins(groups: Iterable[dict], lab: _Lab) -> None:
        """An "evil twin" of which every access point is known and meant to be there."""
        twins: Dict[str, List[dict]] = {}
        for g in groups:
            if g["type"] == "evil_twin" and g["ssid"]:
                twins.setdefault(g["ssid"], []).append(g)
        for group in twins.values():
            named = {g["mac"] for g in group}
            counts = [re.search(r"\bby (\d+) BSSIDs", str(g["frame"].get("evidence") or ""))
                      for g in group]
            if len(named) > 1 and all(m and int(m[1]) <= len(named) for m in counts) and all(
                    lab.trusted(mac) for mac in named):
                for g in group:
                    g["cap"] = "info"
                    g["words"] = (f"All {len(named)} access points that announce this name are "
                                  f"yours ({', '.join(sorted(named))}), so this is normal.")

    def _emit_detection(self, ctx, g: dict, lab: _Lab) -> dict:
        typ, mac, ssid, count, match = g["type"], g["mac"], g["ssid"], g["count"], g["match"]
        why = _why(match, typ, mac, ssid, lab)
        if g.get("cap") == "info":
            why = g["words"]
        elif g.get("words"):
            why += " " + g["words"]
        if match == "own_twin":
            mac = ""                             # that is the lab's own, not the offender's
        ch = "" if g["channel"] is None else str(g["channel"])
        relation = "ambient" if match in ("none", "unknown") else "lab_correlated"
        offender = mac or ssid or (f"ch{ch}" if ch else "(esp)")
        first, last = esp_link.iso_utc(g["first"]), esp_link.iso_utc(g["last"])
        uptime = _count(g["frame"].get("uptime_ms"))
        uptime = "" if uptime is None else uptime
        # The rule engine reads the address from "mac=" in the evidence. The sensor's own
        # text can contain a network name, i.e. whatever an attacker calls their network.
        said = _text(g["frame"].get("evidence"), 300).replace("=", ":")
        rssi = "" if g["rssi"] is None else f" rssi={g['rssi']}"
        host = lab.hosts.get(mac, "")
        capped = "" if g["final"] == g["severity"] else (
            f" The sensor rated it {g['severity']}; lowered to {g['final']} for that reason.")
        ctx.store.add_finding(
            module=self.manifest.name, type=typ, severity=g["final"], target=offender,
            title=f"ESP: {_PRETTY[typ]} — {offender}",
            detail=f"{count} occurrence(s) collapsed within this run, from {first} to {last}. "
                   f"SSID={ssid or '-'}, channel={ch or '-'}, offender MAC={mac or '-'}"
                   + (f" (the address of scanned host {host})" if host else "")
                   + f". {why}{capped} Source addresses are easy to forge. ESP evidence: "
                   f"{said or '-'}.",
            evidence=f"{count}x type={typ} mac={mac or '-'} ch={ch or '-'}{rssi}; "
                     f"first={first} last={last}; esp_evidence={said or '-'}; "
                     f"esp_uptime_ms={uptime}"
                     + ("" if mac == g["mac"] else f"; own_access_point={g['mac']}"),
            tags=["wireless", "esp", "detection", typ, relation, f"lab_match:{match}",
                  f"esp_severity:{g['severity']}"]
                 + ([f"deauth:{g['deauth']}"] if "deauth" in g else [])
                 + ([f"channel:{ch}"] if ch else []) + ([f"ssid:{ssid}"] if ssid else [])
                 + ([f"asset:{host}"] if host else []))
        return {"type": typ, "severity": g["final"], "relation": relation, "source": offender,
                "channel": g["channel"], "count": count, "first_seen": first,
                "last_seen": last}

    def _emit_occupancy(self, ctx, target: str, occ: Occupancy, lab: _Lab) -> dict:
        """Findings about the band and the occupancy part of the summary."""
        if not occ.sweeps or not occ.channels:
            return {"band": "not measured"}
        out: Dict[str, Any] = {"sweep_mode": _text(occ.mode, 60)} if _text(occ.mode, 60) else {}
        if occ.others:
            out["other_sweeps"] = [{"mode": _text(o.mode, 60) or "not named",
                                    "channels": o.channels, "passes": o.passes}
                                   for o in occ.others]
        what = ("This counts radio energy above roughly -64 dBm; it cannot tell Wi-Fi from "
                "Bluetooth or a microwave oven.")
        if not occ.full_band:
            heard = occ.busiest(126)
            self._rf_finding(
                ctx, "rf_occupancy", Severity.INFO, target,
                "2.4 GHz sweep of selected channels only",
                f"The sensor is set to {_mode(occ)} and listened to {occ.channels} channels in "
                f"each of {occ.passes} passes. It heard energy on {len(heard)} of them"
                + (f": {_busy_list(occ, heard)}" if heard else "")
                + ". That says nothing about the rest of the band, so this run has no figure "
                f"for how busy it is. The mode is chosen on the ESP control page. {what}",
                f"passes={occ.passes} channels={occ.channels} active={len(heard)}")
            return {**out, "band": "not measured"}

        span = [m for m in occ.span() if m <= BAND_END]
        busy = {m: occ.busy_pct(m) for m in span}
        mean = round(sum(busy.values()) / len(span), 1)
        judged = occ.passes >= MIN_PASSES
        band = ("too few passes to judge" if not judged else "quiet" if mean < 2 else
                "light use" if mean < 15 else "busy" if mean < 40 else "crowded")
        top = [m for m in occ.busiest(126) if m in busy][:10]
        wifi = [{"wifi_channel": c, "mhz": esp_link.wifi_center(c), "busy_pct": pct,
                 "lab": c in lab.channels}
                for c in sorted({1, 6, 11} | lab.channels)
                for pct in [occ.mean_pct(esp_link.wifi_center(c))] if pct is not None]
        active = sum(1 for m in span if busy[m] > 0)
        self._rf_finding(
            ctx, "rf_occupancy", Severity.INFO, target, "2.4 GHz channel occupancy",
            f"Over {occ.passes} passes the sensor heard energy on {active} of {len(span)} "
            f"channels, on average in {mean:g}% of the passes ({band})."
            + (f" Busiest: {_busy_list(occ, top)}." if top else "") + f" {what}",
            f"passes={occ.passes} channels={len(span)} active={active} mean_busy_pct={mean:g}")
        mine = next((w for w in wifi if w["wifi_channel"] == lab.main_channel), None)
        if judged:
            self._judge_band(ctx, target, occ, busy, wifi, mine, what)
        out.update(
            band=band, band_busy_pct=mean, active_channels=active, swept_channels=len(span),
            wifi_channels=wifi,
            busiest_channels=[{"channel": m - 2400, "mhz": m, "hits": occ.hits[m],
                               "busy_pct": busy[m], "nearby": esp_link.nearby(m)} for m in top])
        if mine:
            names = {ap.ssid for ap in lab.points.values()
                     if ap.ssid and ap.channel == lab.main_channel} or set(lab.ssids)
            out["lab_wifi"] = {"channel": lab.main_channel, "busy_pct": mine["busy_pct"],
                               "network": ", ".join(sorted(names)) or "(no name)"}
        return out

    def _judge_band(self, ctx, target: str, occ: Occupancy, busy: Dict[int, float],
                    wifi: List[dict], mine: Optional[dict], what: str) -> None:
        saturated = sum(1 for pct in busy.values() if pct >= 70)
        if saturated >= 0.6 * len(busy):
            self._rf_finding(
                ctx, "rf_wideband_activity", Severity.MEDIUM, target,
                "Most of the 2.4 GHz band is busy at once",
                f"{saturated} of {len(busy)} channels carried energy in at least 70% of "
                f"{occ.passes} passes. Ordinary Wi-Fi fills about 20 of them. This fits a "
                "wideband jammer or strong interference, and also a very crowded place; "
                f"repeat the scan and compare another location. {what}",
                f"passes={occ.passes} saturated={saturated}/{len(busy)}")
            return                               # everything below would repeat it
        steady = [m for m, pct in busy.items() if pct >= 90 and _narrow(m, busy)]
        if steady:
            shown = ", ".join(f"{m} MHz" for m in steady[:8])
            self._rf_finding(
                ctx, "rf_persistent_emitter", Severity.LOW, target,
                "Steady narrow signal in the 2.4 GHz band",
                f"Energy in at least 90% of {occ.passes} passes on {shown}, while the "
                "channels around it were mostly quiet. Wi-Fi is wider and Bluetooth hops, so "
                "this is typically an analogue video link, a baby monitor, a remote control "
                f"or a jammer on one channel. {what}",
                f"passes={occ.passes} mhz={','.join(map(str, steady[:8]))}")
        if not mine:
            return
        lab_channel = mine["wifi_channel"]
        best = min((w for w in wifi if w["wifi_channel"] in (1, 6, 11)
                    and abs(w["wifi_channel"] - lab_channel) >= 5),
                   key=lambda w: w["busy_pct"], default=None)
        if best and mine["busy_pct"] >= 30 and mine["busy_pct"] - best["busy_pct"] >= 20:
            self._rf_finding(
                ctx, "rf_lab_channel_busy", Severity.LOW, target,
                f"The lab Wi-Fi's channel {lab_channel} is busy",
                f"Across this channel {mine['busy_pct']:g}% of the passes heard energy, "
                f"on channel {best['wifi_channel']} only {best['busy_pct']:g}%. The "
                "network's own traffic is included, so check again while it is idle before "
                f"moving the access point. {what}",
                f"wifi_channel={lab_channel} busy_pct={mine['busy_pct']:g} "
                f"best={best['wifi_channel']} best_pct={best['busy_pct']:g} "
                f"passes={occ.passes}", [f"channel:{lab_channel}", "lab_correlated"])

    def _rf_finding(self, ctx, typ: str, severity, target: str, title: str, detail: str,
                    evidence: str, tags: Optional[List[str]] = None) -> None:
        ctx.store.add_finding(
            module=self.manifest.name, type=typ, severity=severity, target=target,
            title=title, detail=detail, evidence=evidence,
            tags=["wireless", "esp", "rf"] + (tags or []))

    def _emit_radio_health(self, ctx, target: str, occ: Occupancy, air: _Air) -> List[dict]:
        """The two nRF24 radios as the sensor last described them. In standby a healthy
        radio reads ``uninit`` / ``bus: down``, so only a failed sweep, a failed self-test
        or a dead bus while running counts as a fault."""
        radios: Dict[int, dict] = {}
        for kind in ("status_result", "diag_result", "selftest_result"):
            report = air.reports.get(kind, {})
            running = _text(report.get("state"), 40).lower() == "running"
            for m in esp_link.modules_of(report):
                rid = _count(m.get("id"))
                if rid is None:
                    continue
                r = radios.setdefault(rid, {"id": rid, "name": _text(m.get("name"), 40)})
                r["state"] = _text(m.get("state"), 40)
                r["status"] = _text(m.get("status"), 80)
                if kind == "selftest_result" and isinstance(m.get("ok"), bool):
                    r["ok"] = m["ok"]
                elif running and m.get("bus") in ("up", "down") and m.get("en") is not False:
                    r["ok"] = m["bus"] == "up"
        for rid, seen in occ.radios.items():         # a sweep is the best test there is
            r = radios.setdefault(rid, {"id": rid, "name": _text(seen["name"], 40)})
            r.update(ok=seen["ok"], status=_text(seen["status"], 80),
                     active_channels=seen["active_channels"])
        rows = [radios[k] for k in sorted(radios)][:8]
        bad = [r for r in rows if r.get("ok") is False]
        if bad:
            names = ", ".join(f"{r['name'] or 'radio ' + str(r['id'])}"
                              f" ({r.get('status') or 'no reason given'})" for r in bad)
            ctx.store.add_finding(
                module=self.manifest.name, type="esp_radio_fault", severity=Severity.LOW,
                target=target, title="ESP nRF24 radio not working",
                detail=f"{len(bad)} of {len(rows)} radios did not work: {names}. The 2.4 GHz "
                       "occupancy is incomplete or missing. Check the module's wiring and "
                       "its 3.3 V supply.",
                evidence="; ".join(f"id={r['id']} state={r.get('state') or '-'} "
                                   f"status={r.get('status') or '-'}" for r in bad),
                tags=["esp", "rf", "coverage"])
        return rows

    def _emit_stations(self, ctx, air: _Air) -> List[dict]:
        """Stations from the roster frame become Wi-Fi assets, unless a real Wi-Fi scan
        already recorded them. Returns the strongest ones for the summary."""
        known = {a.ip.upper() for a in ctx.store.assets()}
        ranked = sorted(air.stations.values(),
                        key=lambda s: (-(s["rssi"] if s["rssi"] is not None else -999), s["mac"]))
        for s in ranked:
            if s["mac"] in known:
                continue
            ctx.store.add_asset(
                ip=s["mac"], kind="wifi_ap" if s["ap"] else "wifi_client", mac=s["mac"],
                alive=True, ssid=s["ssid"], channel=str(s["channel"] or ""),
                signal="" if s["rssi"] is None else str(s["rssi"]),
                extra={"observed_by": "esp", **({"bssid": s["bssid"]} if s["bssid"] else {})})
        return [{"mac": s["mac"], "kind": "access point" if s["ap"] else "client",
                 "ssid": s["ssid"], "channel": s["channel"], "rssi": s["rssi"]}
                for s in ranked[:50]]

    def _note_lab_network(self, ctx, lab: _Lab) -> None:
        """Tell the correlation rules which of the access points on the air are the lab's."""
        kb = getattr(ctx, "kb", None)
        for ap in lab.points.values() if kb is not None else []:
            if not ap.seen:
                continue
            try:
                kb.add_fact("wifi_ap", {
                    "bssid": ap.bssid, "role": "ap", "lab": "yes",
                    "observed": "association" if ap.linked else "address",
                    **({"ssid": ap.ssid} if ap.ssid else {}),
                    **({"channel": str(ap.channel)} if ap.channel is not None else {})},
                    source_module=self.manifest.name, confidence=0.9)
            except Exception as e:  # noqa: BLE001 — facts are an extra, never a failure
                ctx.log.debug("esp_sensor: could not record the lab access point: %s", e)

    def _record_source(self, ctx, got: _Reading, emitted: int, rf: dict,
                       occ: Occupancy) -> None:
        """Record the ESP as an Asset, stashing its latest status on `extra` for the
        dashboard panel. Heartbeats never create findings — their liveness lands here."""
        air = got.air
        # Liveness needs real evidence: a poll or an open port proves nothing.
        alive = not got.busy and not got.gone and bool(air.frames or air.status)
        status = air.status
        total = status.get("detections_total", "")
        extra = {
            "transport": got.transport, "source": got.source, "alive": alive,
            "busy": bool(got.busy),
            "heartbeats": air.heartbeats, "malformed_lines": air.malformed,
            "findings_emitted": emitted,
            "mode": status.get("mode", ""), "channel": status.get("channel", ""),
            "frames_seen": status.get("frames_seen", ""), "dropped": status.get("dropped", ""),
            "uptime_ms": status.get("uptime_ms", ""),
            "wifi_connected": status.get("wifi_connected", ""),
            "detections_total": total if air.detections_total is None
                                else air.detections_total,
            # A sweep of a few channels is no spectrum: the gaps would read as silence.
            "rf": {"spectrum": [{"mhz": m, "busy_pct": occ.busy_pct(m), "hits": occ.hits[m]}
                                for m in sorted(occ.hits) if occ.hits[m] and occ.full_band],
                   "passes": rf["sweep_passes"], "band": rf["band"]},
        }
        ctx.store.add_asset(
            ip=f"esp:{got.source}", kind="esp_sensor", alive=alive,
            hostname="ESP32-S3 Wi-Fi detection sensor", vendor="Espressif",
            channel=_text(status.get("channel"), 8), extra=extra)


# --------------------------------------------------------------------------- #
# small helpers of the module
# --------------------------------------------------------------------------- #
def _port(cfg) -> str:
    return getattr(cfg, "esp_serial_port", "") or "/dev/ttyACM0"


def _setting(cfg, name: str, default: int, low: int, high: int) -> int:
    """A numeric setting, clamped; the default for anything that is not a number."""
    try:
        value = int(getattr(cfg, name, default))
    except (TypeError, ValueError):
        value = default
    return min(high, max(low, value))


def _stopper(ctx) -> Callable[[], bool]:
    return getattr(ctx, "should_stop", None) or (lambda: False)


def _run_started(ctx) -> float:
    """When the run began (epoch seconds); now, if its record does not say."""
    now = _now()
    try:
        text = str(ctx.store.run.started_at).replace("Z", "+00:00")
        begun = datetime.fromisoformat(text)
        begun = begun if begun.tzinfo else begun.replace(tzinfo=timezone.utc)
        return min(now, begun.timestamp())
    except (AttributeError, ValueError, OverflowError):
        return now


def _window_start(ctx) -> float:
    """From when on the bridge's record belongs to this run."""
    return _run_started(ctx) - _setting(ctx.config, "esp_lookback_seconds", 0, 0, 86400)


def _busy_list(occ: Occupancy, channels: List[int]) -> str:
    return "; ".join(f"{m} MHz {occ.busy_pct(m):g}%"
                     + (f" ({esp_link.nearby(m)})" if esp_link.nearby(m) else "")
                     for m in channels[:5])


def _mode(occ: Occupancy) -> str:
    return f"'{_text(occ.mode, 60)}'" if _text(occ.mode, 60) else "a mode it did not name"


def _narrow(mhz: int, busy: Dict[int, float]) -> bool:
    """The channels 3-8 MHz away on both sides are mostly quiet."""
    around = [busy[m] for d in range(3, 9) for m in (mhz - d, mhz + d) if m in busy]
    return bool(around) and sum(around) / len(around) < 30


def _coverage_notes(rf: dict, got: _Reading, lab: _Lab, occ: Occupancy) -> List[str]:
    """What this run could NOT see, in plain words."""
    air = got.air
    notes = [got.note] if got.note else []
    lost = air.lost_seconds(got.started)
    if lost:
        notes.append(f"The bridge's record from before {rf['overwritten_before']} was "
                     "overwritten by newer lines. The attacks reported in that time were kept, "
                     "everything else about it is unknown.")
    known, heard = rf["window_seconds"] - lost, rf["heard_seconds"]
    if heard is not None and air.frames and known - heard > _GAP:
        notes.append(f"The sensor was silent for {known - heard} of {known} seconds; "
                     "attacks in that time are not listed.")
    channels = rf["wifi_channels_heard"]
    if len(channels) == 1 and not air.hops:
        notes.append(f"Wi-Fi attacks were watched for on channel {channels[0]} only.")
        unseen = sorted(lab.channels - set(channels))
        if unseen and len(unseen) == len(lab.channels):
            notes.append("That is not the lab network's 2.4 GHz channel, so an attack on it "
                         "would have gone unseen.")
        elif unseen:
            notes.append("The lab network also uses channel " + ", ".join(map(str, unseen))
                         + ", where an attack would have gone unseen.")
    if lab.linked is None:
        notes.append("This appliance's own Wi-Fi connection could not be read, so an attack on "
                     "its access point may not be recognised as one on this network.")
    if air.ignored_sweeps:
        notes.append(f"{air.ignored_sweeps} sweep(s) were ignored because the radios were "
                     "transmitting or their state was unknown.")
    if occ.others:
        notes.append(f"{sum(o.sweeps for o in occ.others)} sweep(s) were made in another mode "
                     "of the sensor. They listened to other channels and are not part of the "
                     "figures.")
    return notes
