# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Interface reservation registry + the central interface-safety check.

This lives in **core** on purpose: both a plugin (``red.wifi_scan``) and the
dashboard need it, and plugins must never import ``dashboard`` (that would
invert the layering). Keeping it here lets wifi_scan claim/release an interface
and lets the dashboard render a read-only view of the same state.

What it guarantees
------------------
* **One monitor-mode op per interface.** A monitor-mode Wi-Fi operation
  *claims* an interface before it touches it and *releases* it on finish AND
  on error. A second claimant of an interface already held by a still-alive
  run is refused with a clear "busy" reason; the holder re-claiming its own
  interface is idempotent (never "busy").
* **Survives a restart without stomping live work.** Reservations are
  persisted to ``data/state/interfaces.json``. On dashboard start
  :meth:`InterfaceRegistry.reset_dead` releases only the reservations whose
  owning process is no longer alive, or belonged to an earlier start of the
  machine — a reservation held by a genuinely running CLI/scheduler process
  (a different, live PID) is left intact. This is deliberately keyed off
  run/process liveness, never a blanket wipe.
* **One reused safety gate.** :func:`interface_safety_check` is the single
  function that governs monitor-mode operations: it refuses an interface that
  carries the Pi's default route or the active SSH connection (the same
  self-lockout guard wifi_scan already used) and refuses a busy interface.
  It is NOT applied to ordinary capture on the default interface.
"""
from __future__ import annotations

import json
import logging
import os
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from core.schema import utcnow_iso

log = logging.getLogger("sentinel.state")

# Reservation modes recorded in the registry. "ap" is representation-only here —
# the management-AP supervisor claims an interface in "ap" mode so the UI can
# attribute it correctly — and is NEVER a user-selectable mode in POST
# /interfaces/mode (that route accepts only "managed"/"monitor").
VALID_MODES = ("managed", "monitor", "ap")


# --------------------------------------------------------------------------- #
# process liveness
# --------------------------------------------------------------------------- #
def pid_alive(pid: Optional[int]) -> bool:
    """True if `pid` names a live process. Signal 0 probes without delivering
    a signal; EPERM means it exists but we don't own it (still alive)."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


_BOOT_ID = Path("/proc/sys/kernel/random/boot_id")


def boot_id() -> str:
    """The kernel's name for this start of the machine, or "" when it cannot be read."""
    try:
        return _BOOT_ID.read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        return ""


def owner_alive(record: dict) -> bool:
    """Does the process that left this record (``pid``, ``boot``) still run? Process numbers
    begin again with every start of the machine, so after a power cut the same number is soon
    somebody else's. A record without a boot is judged by its number alone."""
    boot, now = record.get("boot"), boot_id()
    if boot and now and boot != now:
        return False
    return pid_alive(record.get("pid"))


# --------------------------------------------------------------------------- #
# what a root run leaves behind
# --------------------------------------------------------------------------- #
def to_folder_owner(fd: int, folder) -> None:
    """Give a file that a root run has just created to the owner of its folder, or the
    unprivileged dashboard could not read it. It takes the open file, not its name, so that
    no link can lead it to another one."""
    if os.geteuid() != 0:
        return
    try:
        owner = os.stat(folder)
        os.fchown(fd, owner.st_uid, owner.st_gid)
    except OSError as e:
        log.warning("a new file in %s could not be given to the folder's owner: %s", folder, e)


def new_file(path, mode: int = 0o600) -> int:
    """Create the file `path`, for the owner of its folder, and return it opened.
    FileExistsError when there is one, or a link: a root run must not write to, or give
    away, what a link in an unprivileged folder points at."""
    path = Path(path)
    fd = os.open(path, os.O_CLOEXEC | os.O_NOFOLLOW | os.O_RDWR | os.O_CREAT | os.O_EXCL, mode)
    to_folder_owner(fd, path.parent)
    return fd


def hand_over(path) -> None:
    """The same for a file that a tool of a root run has made. Never through a link, and
    never a file that has a second name somewhere else."""
    if os.geteuid() != 0:
        return
    path = Path(path)
    try:
        fd = os.open(path, os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY)
    except OSError as e:
        log.warning("%s could not be given to the folder's owner: %s", path, e)
        return
    try:
        st = os.fstat(fd)
        if stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
            to_folder_owner(fd, path.parent)
    finally:
        os.close(fd)


def make_folder(folder) -> None:
    """Create `folder` and what is missing above it. What a root run creates belongs to the
    owner of the folder it was created in."""
    folder = Path(folder)
    missing, above = [], folder
    while not above.exists():
        missing.append(above)
        above = above.parent
    if not missing:
        return
    folder.mkdir(parents=True, exist_ok=True)
    if os.geteuid() == 0:
        try:
            owner = os.stat(above)
            for made in missing:
                os.chown(made, owner.st_uid, owner.st_gid, follow_symlinks=False)
        except OSError as e:
            log.warning("the new folder %s stays root's: %s", folder, e)


# --------------------------------------------------------------------------- #
# network-safety primitives (the SINGLE source; wifi_scan aliases these so its
# self-lockout guard and this central check share one implementation)
# --------------------------------------------------------------------------- #
def _ip(args: List[str]) -> str:
    """Run `ip <args>` and return combined output; "" on any failure. Never
    raises (detection must never crash a run or a page render)."""
    try:
        p = subprocess.run(["ip", *args], capture_output=True, text=True,
                           timeout=5, check=False)
        return (p.stdout or "") + (p.stderr or "")
    except Exception:  # noqa: BLE001
        return ""


def default_route_iface() -> Optional[str]:
    """Interface carrying the default route (the Pi's uplink), or None."""
    for line in _ip(["route"]).splitlines():
        if line.startswith("default"):
            parts = line.split()
            if "dev" in parts:
                return parts[parts.index("dev") + 1]
    return None


def ssh_iface() -> str:
    """Interface owning the local IP of the active SSH connection, or "" when
    not under SSH / not determinable — so a caller can refuse to tear it down."""
    conn = os.environ.get("SSH_CONNECTION", "")
    parts = conn.split()
    if len(parts) < 3:
        return ""
    server_ip = parts[2]
    for line in _ip(["-o", "addr", "show"]).splitlines():
        toks = line.split()
        # "<idx>: <iface> <family> <ip>/<prefix> ..."
        if len(toks) >= 4 and toks[3].split("/")[0] == server_ip:
            return toks[1]
    return ""


def self_link_reason(iface: str,
                     route_fn: Optional[Callable[[], Optional[str]]] = None,
                     ssh_fn: Optional[Callable[[], str]] = None) -> str:
    """Non-empty reason to REFUSE `iface` because using it would drop the Pi's
    own connectivity (it carries the default route or the active SSH session).

    `route_fn`/`ssh_fn` let a caller inject its own (patchable) detectors so one
    implementation serves both this central check and wifi_scan's guard."""
    route = route_fn or default_route_iface
    ssh = ssh_fn or ssh_iface
    if iface and iface == route():
        return (f"{iface} carries the default route (the Pi's uplink); refusing "
                "to avoid self-lockout")
    ssh_if = ssh()
    if ssh_if and iface == ssh_if:
        return (f"{iface} carries the active SSH connection; refusing to avoid "
                "self-lockout")
    return ""


# --------------------------------------------------------------------------- #
# the reservation registry
# --------------------------------------------------------------------------- #
class InterfaceRegistry:
    """Thread-safe, file-backed per-interface reservations.

    A reservation is ``{iface: {"mode", "run_id", "label", "pid", "boot", "ts"}}``. All
    mutating ops take a single re-entrant lock and persist atomically, so a crashed
    process leaves a readable file for the next start to reconcile.
    """

    def __init__(self, path, lock=None) -> None:
        self._path = Path(path)
        self._lock = lock or threading.RLock()
        self._res: Dict[str, dict] = {}
        self._mtime = None            # file mtime at last load/save (cross-process sync)
        self._load()

    @property
    def lock(self):
        return self._lock

    # --- persistence ------------------------------------------------------
    def _file_mtime(self):
        try:
            return self._path.stat().st_mtime_ns
        except OSError:
            return None

    def _load(self) -> None:
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if isinstance(data, dict):
            self._res = {k: v for k, v in data.items() if isinstance(v, dict)}
        self._mtime = self._file_mtime()

    def _maybe_reload(self) -> None:
        """Re-read the file iff another PROCESS changed it since our last load/save.
        The registry is file-backed precisely so the dashboard and the separate
        supervisor/CLI processes coordinate; without this a release written by one
        process is invisible to another (e.g. a torn-down AP shown as still busy)."""
        if self._file_mtime() != self._mtime:
            self._load()

    def _save(self) -> None:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._path.with_name(self._path.name + ".tmp")
            tmp.write_text(json.dumps(self._res, indent=2), encoding="utf-8")
            os.replace(tmp, self._path)
            self._mtime = self._file_mtime()      # our own write: don't self-trigger a reload
        except OSError as e:  # a save failure must never crash a run
            log.warning("interface registry save failed (%s): %s", self._path, e)

    # --- queries ----------------------------------------------------------
    def _busy(self, iface: str, run_id: Optional[str]) -> str:
        r = self._res.get(iface)
        if not r:
            return ""
        if run_id is not None and r.get("run_id") == run_id:
            return ""                                   # already ours
        if not owner_alive(r):
            return ""                                   # dead holder -> not busy
        who = r.get("label") or f"run {r.get('run_id', '?')}"
        return f"{iface} is busy — in use by {who}"

    def busy_reason(self, iface: str, run_id: Optional[str] = None) -> str:
        """Non-empty "busy" reason iff `iface` is held by a *different, alive*
        run. "" if free, held by a dead run, or held by `run_id` itself."""
        with self._lock:
            self._maybe_reload()
            return self._busy(iface, run_id)

    def reservations(self) -> Dict[str, dict]:
        """Snapshot of current reservations, each annotated with `alive`. For
        read-only display — never mutates."""
        with self._lock:
            self._maybe_reload()
            return {iface: {**r, "alive": owner_alive(r)}
                    for iface, r in self._res.items()}

    # --- mutations --------------------------------------------------------
    def claim(self, iface: str, run_id: str, mode: str = "monitor",
              label: str = "") -> Tuple[bool, str]:
        """Atomically reserve `iface` for `run_id`. Returns (True, "") on
        success; (False, reason) if a different, still-alive run holds it.
        Re-claiming an interface this run already holds succeeds (idempotent).

        `label` is a human-readable name for the holder (e.g. the workflow) so
        the UI can attribute "busy" state to a task, never a raw run_id."""
        if mode not in VALID_MODES:
            mode = "monitor"
        with self._lock:
            self._maybe_reload()
            reason = self._busy(iface, run_id)
            if reason:
                if not run_id.startswith(LOAN):
                    self.want(iface)
                return (False, reason)
            self._res[iface] = {"mode": mode, "run_id": run_id, "label": label,
                                "pid": os.getpid(), "boot": boot_id(), "ts": utcnow_iso()}
            self._save()
            return (True, "")

    def want(self, iface: str) -> None:
        """Somebody who is no radio feature needs this adapter: a radio feature that has borrowed
        it gives it back at once."""
        with self._lock:
            self._maybe_reload()
            held = self._res.get(iface) or {}
            if str(held.get("run_id") or "").startswith(LOAN) and not held.get("wanted"):
                held["wanted"] = True
                self._save()

    def holder_label(self, iface: str) -> str:
        """Friendly name of an interface's *alive* holder, or "" if free/dead.
        Resolves the stored label, falling back to 'run <run_id>'."""
        with self._lock:
            self._maybe_reload()
            r = self._res.get(iface)
            if not r or not owner_alive(r):
                return ""
            return r.get("label") or f"run {r.get('run_id', '?')}"

    def release(self, iface: str, run_id: Optional[str] = None) -> bool:
        """Free `iface`. If `run_id` is given, only release when this run holds
        it (never free another run's reservation). With `run_id=None` it is a
        forced release (used by the operator's "force-release" control). Returns
        True if a reservation was removed."""
        with self._lock:
            self._maybe_reload()
            r = self._res.get(iface)
            if not r:
                return False
            if run_id is not None and r.get("run_id") != run_id:
                return False
            del self._res[iface]
            self._save()
            return True

    def release_run(self, run_id: str) -> List[str]:
        """Release every interface held by `run_id` (safety net on run finish /
        stop, so a crashed or stopped run never leaves a stuck reservation).
        Returns the freed interfaces."""
        freed: List[str] = []
        with self._lock:
            self._maybe_reload()
            for iface in list(self._res):
                if self._res[iface].get("run_id") == run_id:
                    del self._res[iface]
                    freed.append(iface)
            if freed:
                self._save()
        return freed

    def reset_dead(self, is_alive: Optional[Callable[[dict], bool]] = None) -> List[str]:
        """Startup reconciliation: release reservations whose owning run/process
        is no longer alive, and KEEP those still alive (a genuinely-running
        CLI/scheduler still using the adapter). Returns the freed interfaces.

        `is_alive` defaults to :func:`owner_alive`; it is injectable for tests.
        """
        alive = is_alive or owner_alive
        freed: List[str] = []
        with self._lock:
            self._maybe_reload()
            for iface in list(self._res):
                if not alive(self._res[iface]):
                    del self._res[iface]
                    freed.append(iface)
            if freed:
                self._save()
        return freed


# --------------------------------------------------------------------------- #
# one registry instance per state-file path per process
# --------------------------------------------------------------------------- #
_INSTANCES: Dict[str, InterfaceRegistry] = {}
_INSTANCES_LOCK = threading.Lock()


def state_path(config=None) -> Path:
    if config is None:
        from core.config import Config
        config = Config.from_env()
    return Path(config.root) / "data" / "state" / "interfaces.json"


def get_interface_registry(config=None, lock=None) -> InterfaceRegistry:
    """The process-wide registry for `config`'s root (one per state-file path,
    so the dashboard and an in-process run share the same object + lock). A
    separate process coordinates through the persisted file."""
    path = state_path(config)
    key = str(path)
    with _INSTANCES_LOCK:
        inst = _INSTANCES.get(key)
        if inst is None:
            inst = InterfaceRegistry(path, lock=lock)
            _INSTANCES[key] = inst
        return inst


# --------------------------------------------------------------------------- #
# the central safety check (one reused function)
# --------------------------------------------------------------------------- #
# The radio features of the dashboard (core/radio) borrow a free adapter for a while, under a
# name that begins like this. They give it back within seconds when somebody else wants it.
LOAN = "radio-"
LOAN_WAIT = 20.0                       # seconds; what a scan waits for that


def _lent(reg: InterfaceRegistry, iface: str) -> bool:
    held = reg.reservations().get(iface) or {}
    return bool(held.get("alive")) and str(held.get("run_id") or "").startswith(LOAN)


def lent_to(iface: str, reg: InterfaceRegistry) -> str:
    """The radio feature that has borrowed the adapter ("Find it"), "" when none has."""
    return reg.holder_label(iface) if _lent(reg, iface) else ""


def interface_safety_check(iface: str, run_id: Optional[str] = None,
                           reg: Optional[InterfaceRegistry] = None,
                           route_fn: Optional[Callable[[], Optional[str]]] = None,
                           ssh_fn: Optional[Callable[[], str]] = None,
                           config=None, *, lent_is_free: bool = False, wait: float = 0.0,
                           sleep: Callable[[float], None] = time.sleep) -> Tuple[bool, str]:
    """Governs MONITOR-MODE Wi-Fi operations only (never ordinary capture on the
    default interface). Refuses an interface that carries the default route or
    the active SSH connection, and refuses a busy interface. Does NOT claim —
    a caller that intends to use the interface then calls ``reg.claim`` to
    atomically reserve it. Returns (ok, reason).

    A radio feature that has borrowed the adapter lets a scan go first: ``wait`` seconds
    are given for that, and ``lent_is_free`` counts such an adapter as free (for asking
    whether a module could run)."""
    reason = self_link_reason(iface, route_fn=route_fn, ssh_fn=ssh_fn)
    if reason:
        return (False, reason)
    reg = reg or get_interface_registry(config)
    lent = _lent(reg, iface)
    if lent and lent_is_free:
        return (True, "")
    if lent and wait > 0:
        reg.want(iface)                    # the ear for 5 GHz goes on during a scan until then
    while lent and wait > 0:
        sleep(0.5)
        wait -= 0.5
        lent = _lent(reg, iface)
    busy = reg.busy_reason(iface, run_id)
    if busy:
        return (False, busy)
    return (True, "")


# --------------------------------------------------------------------------- #
# serial-port ownership claim (lives in core for the SAME layering reason as the
# interface registry: the dashboard's persistent ESP bridge claims the port, and
# a plugin — blue.esp_sensor — must stand down for it WITHOUT importing dashboard)
# --------------------------------------------------------------------------- #
#
# A flat, file-backed map ``{port: {"label", "pid", "boot", "ts"}}`` persisted atomically
# to ``data/state/serial_claim.json``. Only ONE owner can hold a given port's
# exclusive serial handle at a time; this file lets a separate process (the
# esp_sensor run) see that the live dashboard bridge owns it, and read what that bridge
# records (core/esp_link.py) instead of opening the port a second time.
_SERIAL_LOCK = threading.Lock()


def serial_state_path(config=None) -> Path:
    if config is None:
        from core.config import Config
        config = Config.from_env()
    return Path(config.root) / "data" / "state" / "serial_claim.json"


def _load_serial_claims(path: Path) -> Dict[str, dict]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: v for k, v in data.items() if isinstance(v, dict)}


def _save_serial_claims(path: Path, data: Dict[str, dict]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, path)
    except OSError as e:  # a save failure must never crash the caller
        log.warning("serial claim save failed (%s): %s", path, e)


def claim_serial(port: str, label: str = "", config=None) -> None:
    """Record this process as the owner of `port` (overwrites any prior claim —
    the live opener is authoritative). Never raises."""
    with _SERIAL_LOCK:
        path = serial_state_path(config)
        data = _load_serial_claims(path)
        data[port] = {"label": label, "pid": os.getpid(), "boot": boot_id(),
                      "ts": utcnow_iso()}
        _save_serial_claims(path, data)


def release_serial(port: str, config=None) -> bool:
    """Drop this port's claim. Returns True if one was removed. Never raises."""
    with _SERIAL_LOCK:
        path = serial_state_path(config)
        data = _load_serial_claims(path)
        if port in data:
            del data[port]
            _save_serial_claims(path, data)
            return True
        return False


def serial_claimed_by_other(port: str, config=None) -> str:
    """Non-empty reason iff `port` is claimed by a *different, still-alive*
    process (:func:`owner_alive`). "" when free, claimed by a dead process,
    or claimed by this process itself. Never raises."""
    try:
        with _SERIAL_LOCK:
            path = serial_state_path(config)
            r = _load_serial_claims(path).get(port)
        if not r:
            return ""
        pid = r.get("pid")
        if pid == os.getpid():
            return ""                               # our own claim
        if not owner_alive(r):
            return ""                               # dead holder -> not owned
        who = r.get("label") or f"pid {pid}"
        return f"{port} is owned by {who}"
    except Exception:  # noqa: BLE001 — a probe must never crash a run or page
        return ""


# --- ESP bridge on/off override (persisted, survives restarts) ------------
# The dashboard toggle writes data/state/esp_bridge.json; its value overrides the
# first-boot config default. Single source of truth for "should the bridge run".
_ESP_BRIDGE_LOCK = threading.Lock()


# A program on this Pi that needs the board's port for a while (the one that installs the radio
# addition) says so in a small file. The dashboard's bridge lets go within a second, and takes
# the port back when the file is gone or its writer is dead: nothing is a setting, so neither a
# crash nor a power cut can leave the dashboard without its board.
def _wanted_path(config=None) -> Path:
    return serial_state_path(config).with_name("serial_wanted.json")


def want_serial(port: str, label: str, config=None) -> None:
    """Ask the bridge for this port, for as long as this process lives."""
    with _SERIAL_LOCK:
        path = _wanted_path(config)
        path.parent.mkdir(parents=True, exist_ok=True)
        _save_serial_claims(path, {port: {"label": label, "pid": os.getpid(),
                                          "boot": boot_id(), "ts": utcnow_iso()}})


def drop_serial(port: str, config=None) -> None:
    """Give it back."""
    try:
        _wanted_path(config).unlink()
    except OSError:
        pass


def serial_wanted(port: str, config=None) -> str:
    """Who wants this port now, "" for nobody. Cheap: the reader of the port asks all the time."""
    path = _wanted_path(config)
    if not path.exists():
        return ""
    held = _load_serial_claims(path).get(port)
    if not isinstance(held, dict) or not owner_alive(held) or held.get("pid") == os.getpid():
        return ""
    return str(held.get("label") or "another program")


def esp_bridge_state_path(config=None) -> Path:
    if config is None:
        from core.config import Config
        config = Config.from_env()
    return Path(config.root) / "data" / "state" / "esp_bridge.json"


def esp_bridge_override(config=None) -> Optional[bool]:
    """The persisted on/off override, or None when no override file exists (so the
    config default applies). Never raises."""
    path = esp_bridge_state_path(config)
    with _ESP_BRIDGE_LOCK:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
    if isinstance(data, dict) and isinstance(data.get("enabled"), bool):
        return data["enabled"]
    return None


def set_esp_bridge_override(enabled: bool, config=None) -> None:
    """Persist the on/off override atomically. Never raises."""
    path = esp_bridge_state_path(config)
    with _ESP_BRIDGE_LOCK:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(path.name + ".tmp")
            tmp.write_text(json.dumps({"enabled": bool(enabled)}, indent=2),
                           encoding="utf-8")
            os.replace(tmp, path)
        except OSError as e:
            log.warning("esp bridge override save failed (%s): %s", path, e)


def clear_esp_bridge_override(config=None) -> bool:
    """Remove the override so the config default applies again. True if one existed."""
    path = esp_bridge_state_path(config)
    with _ESP_BRIDGE_LOCK:
        try:
            path.unlink()
            return True
        except FileNotFoundError:
            return False
        except OSError:
            return False


def esp_bridge_effective_enabled(config) -> bool:
    """The single source of truth for whether the bridge should be running: the
    persisted override if present, else the first-boot config default."""
    ov = esp_bridge_override(config)
    if ov is not None:
        return ov
    return bool(getattr(config, "esp_bridge_enabled", False))
