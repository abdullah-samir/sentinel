# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Provisioning IPC — the privilege boundary (Phase P1).

The unprivileged portal NEVER runs nmcli and never writes under /etc/NetworkManager.
It forwards strictly-validated requests ``{action, ssid?, password?, hidden?}`` to the
root provisioning service over a local Unix socket; the root service is the only thing
that touches the network. The dashboard and the front panel use the same socket to choose
the Wi-Fi (``wifi``, ``wifi_look``, ``wifi_use``: see :mod:`core.wifi_choice`). This module
is the wire protocol + validation shared by all sides:

  - validate_request(): the ONE gate — rejects anything that isn't a known action with
    well-formed, control-char-free fields. The handler only ever sees validated data.
  - newline-delimited JSON framing over AF_UNIX.
  - a tiny client (send_request) and a server loop (serve) with a stop Event.
  - safe_for_log(): redacts the password so it is NEVER logged or persisted.
  - stop_on_signal(): the orderly stop that the services on either side need.

No network calls here; this is pure IPC plumbing, unit-testable with a real AF_UNIX
socket in a temp dir (local, deterministic — no networking).
"""
from __future__ import annotations

import grp
import json
import logging
import os
import re
import signal
import socket
import threading
from typing import Any, Callable, Optional

log = logging.getLogger("sentinel.provisioning.ipc")

# root service ⇄ portal; the directory is RuntimeDirectory= of the service's unit
DEFAULT_SOCKET_PATH = "/run/sentinel/provisioning.sock"

ACTIONS = frozenset({"status", "rescan", "join", "ping", "wifi", "wifi_look", "wifi_use"})
UNKNOWN_ACTION = "unknown or missing action"    # also what an older service says
MAX_SSID = 32            # 802.11 SSID max, in BYTES
MAX_PSK = 63            # WPA2 PSK max
_MAX_LINE = 8192        # a request line is tiny; cap to avoid unbounded reads
_MAX_ANSWER = 262144    # an answer can list every network of a crowded place
_UUID = re.compile(r"[0-9A-Za-z][0-9A-Za-z-]{0,63}")

# what is wrong with a name or a password: for the portal's join, and for wifi_use, whose
# errors a person reads as they are
_WRONG = {
    "ssid": ("ssid must be a string of 1–32 bytes",
             "The name of a Wi-Fi network has 1 to 32 characters (fewer with accents or "
             "non-Latin letters)."),
    "ssid_ctrl": ("ssid contains control characters",
                  "The name of the network contains characters that cannot be used."),
    "long": ("password must be a string of at most 63 chars",
             "A Wi-Fi password has at most 63 characters."),
    "short": ("password must be at least 8 chars (or empty for an open network)",
              "A Wi-Fi password has at least 8 characters. Leave it empty for an open network."),
    "password_ctrl": ("password contains control characters",
                      "The password contains characters that cannot be used."),
}


def _has_ctrl(s: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s)


def _utf8_len(s: str) -> int:
    """Bytes on air; -1 for text that is not valid (a lone surrogate from JSON)."""
    try:
        return len(s.encode("utf-8"))
    except UnicodeEncodeError:
        return -1


def _network(obj: dict) -> tuple[str, dict]:
    """(what is wrong: a key of ``_WRONG`` or "", the checked name and password)."""
    ssid = obj.get("ssid")
    if not isinstance(ssid, str) or not (1 <= _utf8_len(ssid) <= MAX_SSID):
        return "ssid", {}
    if _has_ctrl(ssid):
        return "ssid_ctrl", {}
    pw = obj.get("password", "")
    if pw is None:
        pw = ""
    if not isinstance(pw, str) or len(pw) > MAX_PSK:
        return "long", {}
    if pw and len(pw) < 8:
        return "short", {}
    if _has_ctrl(pw):
        return "password_ctrl", {}
    return "", {"ssid": ssid, "password": pw, "hidden": bool(obj.get("hidden", False))}


def _wifi_use(obj: dict) -> tuple[str, dict]:
    """(error, clean fields): a saved network by its UUID, or another one by its name."""
    uuid, stay = obj.get("uuid") or "", {"stay": obj.get("stay") is True}
    if uuid:
        if not isinstance(uuid, str) or not _UUID.fullmatch(uuid):
            return "That is not a saved network.", {}
        if obj.get("ssid") or obj.get("password"):
            return "Name a saved network or a new one, not both.", {}
        return "", {"uuid": uuid, **stay}
    wrong, fields = _network(obj)
    if not wrong and not 0 <= _utf8_len(fields["password"]) <= MAX_PSK:
        wrong = "long"                             # NetworkManager counts bytes
    return (_WRONG[wrong][1], {}) if wrong else ("", {**fields, **stay})


def validate_request(obj: Any) -> tuple[bool, str, dict]:
    """(ok, error, clean). ``clean`` contains ONLY whitelisted, type-checked,
    control-char-free fields for the known action. Never raises."""
    if not isinstance(obj, dict):
        return False, "request must be a JSON object", {}
    action = obj.get("action")
    if not isinstance(action, str) or action not in ACTIONS:
        return False, UNKNOWN_ACTION, {}
    error, fields = "", {}
    if action == "join":
        wrong, fields = _network(obj)
        error = _WRONG[wrong][0] if wrong else ""
    elif action == "wifi_use":
        error, fields = _wifi_use(obj)
    return (False, error, {}) if error else (True, "", {"action": action, **fields})


def safe_for_log(req: dict) -> dict:
    """A copy with the password redacted — use this for any logging/persistence."""
    out = {k: v for k, v in req.items() if k != "password"}
    if "password" in req:
        out["password"] = "***"
    return out


def encode_message(obj: dict) -> bytes:
    return (json.dumps(obj) + "\n").encode("utf-8")


def _read_line(conn: socket.socket, timeout: float, most: int = _MAX_LINE) -> Optional[bytes]:
    conn.settimeout(timeout)
    buf = bytearray()
    while b"\n" not in buf:
        try:
            chunk = conn.recv(1024)
        except socket.timeout:
            return None
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > most:
            return None
    if not buf:
        return None
    return bytes(buf).split(b"\n", 1)[0]


# ── client (portal side) ───────────────────────────────────────────────────────
def send_request(socket_path: str, req: dict, *, timeout: float = 35.0) -> dict:
    """Connect, send ONE request, read ONE response line, return the parsed dict.
    Returns an ``{"ok": False, "error": ...}`` dict on any transport failure —
    never raises, so the portal degrades gracefully when the service is down."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.settimeout(timeout)
            c.connect(socket_path)
            c.sendall(encode_message(req))
            line = _read_line(c, timeout, _MAX_ANSWER)
    except OSError as e:
        return {"ok": False, "error": f"provisioning service unavailable: {e}"}
    if not line:
        return {"ok": False, "error": "no response from provisioning service"}
    try:
        resp = json.loads(line.decode("utf-8"))
        return resp if isinstance(resp, dict) else {"ok": False, "error": "bad response"}
    except ValueError:
        return {"ok": False, "error": "unparseable response"}


# ── server (root service side) ─────────────────────────────────────────────────
def grant_group(socket_path: str, group: str) -> bool:
    """Hand the socket to ``group`` so its members (the portal's user) may connect;
    owner and everyone else keep what they had. False, loudly, when that is impossible:
    the socket then stays usable by its owner only."""
    try:
        gid = grp.getgrnam(group).gr_gid
        os.chown(socket_path, -1, gid)
        return True
    except (KeyError, OSError) as e:
        log.error("cannot give the provisioning socket to group %r (%s): the portal "
                  "will not be able to reach this service", group, e)
        return False


def serve(socket_path: str, handler: Callable[[dict], dict], *,
          stop_event: Optional[threading.Event] = None,
          read_timeout: float = 5.0, mode: int = 0o660, group: str = "") -> None:
    """Accept loop over an AF_UNIX stream socket. Each connection carries ONE
    newline-delimited JSON request; it is validated here before `handler(clean)` is
    called, so the handler never sees unvalidated input. Response is `handler`'s dict
    (plus ok) or an error dict for a bad request. Passwords are never logged. Blocks
    until `stop_event` is set; always unlinks the socket on exit.

    `group` owns the socket next to its (root) owner. It is what lets the unprivileged
    portal connect, and nobody else: the mode admits owner and group only."""
    stop_event = stop_event or threading.Event()
    try:
        if os.path.exists(socket_path):
            os.unlink(socket_path)
    except OSError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        # bind() creates the socket node under the current umask; with a loose umask
        # that briefly leaves it world-connectable until the chmod below. Force a
        # tight umask so it is born owner-only, then chmod to the intended mode.
        old_umask = os.umask(0o177)
        try:
            srv.bind(socket_path)
        finally:
            os.umask(old_umask)
        if group:
            grant_group(socket_path, group)         # before the mode opens it up
        try:
            os.chmod(socket_path, mode)
        except OSError as e:
            log.error("cannot set the mode of the provisioning socket: %s", e)
        srv.listen(8)
        srv.settimeout(0.5)
        while not stop_event.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                _handle_one(conn, handler, read_timeout)
    finally:
        try:
            srv.close()
        finally:
            try:
                os.unlink(socket_path)
            except OSError:
                pass


def _handle_one(conn: socket.socket, handler: Callable[[dict], dict],
                read_timeout: float) -> None:
    line = _read_line(conn, read_timeout)
    if not line:
        _send(conn, {"ok": False, "error": "empty or oversized request"})
        return
    try:
        obj = json.loads(line.decode("utf-8"))
    except ValueError:
        _send(conn, {"ok": False, "error": "invalid JSON"})
        return
    ok, err, clean = validate_request(obj)
    if not ok:
        _send(conn, {"ok": False, "error": err})
        return
    # a page that is open asks for "wifi" every few seconds
    log.log(logging.DEBUG if clean["action"] == "wifi" else logging.INFO,
            "provisioning IPC request: %s", safe_for_log(clean))
    try:
        resp = handler(clean)
    except Exception as e:  # noqa: BLE001 — a handler fault must not crash the loop
        log.error("provisioning handler failed: %s", e)
        _send(conn, {"ok": False, "error": "internal error"})
        return
    if not isinstance(resp, dict):
        resp = {"ok": False, "error": "handler returned non-dict"}
    resp.setdefault("ok", True)
    _send(conn, resp)


def _send(conn: socket.socket, obj: dict) -> None:
    try:
        conn.sendall(encode_message(obj))
    except OSError:
        pass


def stop_on_signal(stop: Callable[[], None]) -> None:
    """`systemctl stop` sends SIGTERM, which would end Python on the spot and leave the
    hotspot on the air. Turn it (and Ctrl-C) into an ordinary stop instead. ``stop``
    runs on a thread of its own: the handler interrupts the main thread, which may be
    holding the very lock an Event needs."""
    def _handler(signum, frame):  # noqa: ANN001
        threading.Thread(target=stop, daemon=True).start()
    signal.signal(signal.SIGTERM, _handler)
    signal.signal(signal.SIGINT, _handler)
