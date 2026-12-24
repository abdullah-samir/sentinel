# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Updates as jobs: one at a time in the whole appliance, never beside a scan, and with a
result that is still there after a restart.

There are three kinds: ``update`` replaces tools, ``check`` asks the internet for newer ones,
``data`` refreshes what scans read offline (`sentinel feeds --update`). Whoever starts one (the
dashboard, the command line, the daily timer), it runs as a command of its own inside
:func:`job`, which

* holds the one update lock. While a tool is being replaced no scan starts
  (core.readiness.run_lock asks :func:`tools_being_replaced`), and none is replaced while a scan
  runs. A check or a data update does not keep a scan from starting;
* keeps a record and the output of the newest job of each kind in ``data/state/updates``.

:func:`view` reads both for a page. :func:`start` starts a job from the dashboard. What needs
root is done by a program of its own, deploy/sentinel-tool-update; :func:`root_update_runs`
tells whether that one is at work, which it can be without any job of ours.
"""
from __future__ import annotations

import fcntl
import json
import logging
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from core import readiness
from core.schema import utcnow_iso
from core.state import boot_id, make_folder, new_file

log = logging.getLogger("sentinel.updates")

KINDS = ("update", "check", "data")
_NAMES = {"update": "an update of the tools", "check": "a check for updates",
          "data": "an update of the downloaded data"}
MIN_FREE = 500_000_000                  # bytes that must stay free on the disk
_WAIT_S = 0.5                           # outlasts another process that is only looking
_MAX_LOG = 400_000                      # bytes kept of a job's output
_SHOWN = 60_000                         # characters of it that view() returns
# Root's program, its unit, where it says how it is doing, and where it notes what it has begun.
ROOT_RUN = Path("/run/sentinel-tool-update")
ROOT_STATE = Path("/var/lib/sentinel-tool-update")
ROOT_PROGRAM = Path("/usr/local/libexec/sentinel-tool-update")
ROOT_UNIT = Path("/etc/systemd/system/sentinel-tool-update@.service")
_CGROUP = Path("/proc/self/cgroup")
_LOCKS = Path("/proc/locks")
DASHBOARD_UNIT = "sentinel-dashboard.service"
NOT_SET_UP = ("Updating the tools that come from the system's packages needs root, which is not "
              "set up yet: see \"Updating the tools\" in deploy/README.md.")


class Busy(RuntimeError):
    """The job cannot start now; the text says why, as a sentence."""


@dataclass(frozen=True)
class Started:
    """What became of a request to start a job. ``message``: a sentence for the page."""
    ok: bool
    message: str = ""


# --------------------------------------------------------------------------- #
# files
# --------------------------------------------------------------------------- #
def folder(config) -> Path:
    return Path(config.root) / "data" / "state" / "updates"


def read_json(path) -> dict:
    """The object in a file of ours, {} when there is none or it cannot be read."""
    try:
        found = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    return found if isinstance(found, dict) else {}


def write_json(path, value: dict) -> bool:
    """Replace the file as a whole. False when that is not possible (a full disk, say): the
    work goes on without the note."""
    path = Path(path)
    new = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}")
    try:
        make_folder(path.parent)
        new.unlink(missing_ok=True)
        with os.fdopen(new_file(new), "w", encoding="utf-8") as f:
            json.dump(value, f, indent=1)
        os.replace(new, path)
        return True
    except OSError as e:
        log.warning("%s could not be written: %s", path.name, e)
        new.unlink(missing_ok=True)
        return False


# --------------------------------------------------------------------------- #
# the update lock
# --------------------------------------------------------------------------- #
def _lock_path(config) -> Path:
    return folder(config) / "lock"


def _locked(path: Path) -> Optional[int]:
    """The opened lock file while somebody holds it, else None. Only looks. The caller closes
    what it gets."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError:
        return None                               # never used
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return fd
    except OSError:
        pass
    os.close(fd)
    return None


def running(config) -> Optional[dict]:
    """The job that holds the update lock now, as ``{kind, pid, started_at, clock}``, or None."""
    fd = _locked(_lock_path(config))
    if fd is None:
        return None
    try:
        said, _end = json.JSONDecoder().raw_decode(
            os.pread(fd, 4096, 0).decode("utf-8", "replace") or "{}")
    except (OSError, ValueError):
        said = {}
    finally:
        os.close(fd)
    said = said if isinstance(said, dict) else {}
    return {"kind": said.get("kind") if said.get("kind") in KINDS else "update",
            "pid": said.get("pid"), "started_at": str(said.get("started_at") or ""),
            "clock": said.get("clock")}


def root_update_runs() -> bool:
    """Is root's program replacing a tool? It goes on when the job that asked for it dies. Only
    root can open its lock file, or anybody could hold it; the kernel tells everybody which files
    are locked."""
    try:
        st, locks = os.stat(ROOT_RUN / "lock"), _LOCKS.read_text(encoding="ascii")
    except (OSError, ValueError):
        return False                              # it has not run since the Pi was started
    name = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"
    return any(name in line.split() for line in locks.splitlines())


def root_unfinished() -> dict:
    """``{tool: what is still to be put right}`` for every update by root's program that was cut
    short. The next one that starts does it first."""
    return {} if root_update_runs() else read_json(ROOT_STATE / "begun.json")


@dataclass(frozen=True)
class Permission:
    """May tools be updated that need root? ``ready`` None: not known yet. ``why``: a sentence
    when they may not, or when there is something to put right."""
    ready: Optional[bool]
    why: str = ""


_asked: dict = {}                       # the last answer of systemd: {key, at, permission}
_YES_S, _NO_S = 3600, 60                # how long it counts


def in_dashboard() -> bool:
    """Does this process belong to the dashboard's service? Only that one gets the permission."""
    try:
        return any(line.rstrip().endswith("/" + DASHBOARD_UNIT)
                   for line in _CGROUP.read_text(encoding="utf-8").splitlines())
    except (OSError, ValueError):
        return False


def permission(*, ask: bool = True) -> Permission:
    """May this process have root's program update a tool? The dashboard learns it by starting
    that program with the name "check", with which it does nothing; so the unit, the rule and the
    program are all tried. That takes a moment and is remembered; ``ask`` False returns what is
    remembered, with ``ready`` None when there is nothing (see also :func:`permission_is_old`).
    Anybody else needs a terminal, where systemd asks for a password."""
    try:
        st, unit = os.stat(ROOT_PROGRAM), os.stat(ROOT_UNIT)
    except OSError:
        _asked.clear()
        return Permission(False, NOT_SET_UP)
    if st.st_uid != 0 or st.st_mode & 0o022 or unit.st_uid != 0 or unit.st_mode & 0o022:
        _asked.clear()
        return Permission(False, f"{ROOT_PROGRAM} and its unit must belong to root, and nobody "
                                 "else may write them. Install them again: deploy/README.md, "
                                 "\"Updating the tools\".")
    if os.geteuid() == 0:
        return Permission(True)
    if not in_dashboard():
        if sys.stdin is not None and sys.stdin.isatty():
            return Permission(True)
        return Permission(False, "Only the dashboard may do this, or somebody at a terminal.")
    key = (st.st_mtime_ns, unit.st_mtime_ns)
    known = _asked.get("permission") if _asked.get("key") == key else None
    if known is not None and not (ask and permission_is_old()):
        return known
    if not ask:
        return Permission(None, "It is being checked whether this is allowed.")
    said = ask_systemd("check")
    found = Permission(True) if not said else Permission(False, said)
    _asked.update(key=key, at=time.monotonic(), permission=found)
    return found


def permission_is_old() -> bool:
    """Should systemd be asked again whether we may? Until then its last answer is shown."""
    known = _asked.get("permission")
    return known is not None and \
        time.monotonic() - _asked["at"] >= (_YES_S if known.ready else _NO_S)


def root_unit(name: str) -> str:
    return f"sentinel-tool-update@{name}.service"


def why_refused(said: str, name: str) -> str:
    """What systemctl means, as a sentence."""
    if re.search(r"authenticat|denied|not permitted|not authorized", said, re.IGNORECASE):
        return ("The system does not allow the dashboard to do this: the rule for it is missing. "
                "See \"Updating the tools\" in deploy/README.md.")
    return f"The system could not do it. More about it: journalctl -u {root_unit(name)}"


def ask_systemd(name: str) -> str:
    """Start root's program for a moment; "" when that worked, else why not."""
    try:
        done = subprocess.run(["systemctl", "--no-ask-password", "start", root_unit(name)],
                              stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=30, check=False)
    except (OSError, subprocess.SubprocessError) as e:
        return f"The system could not be asked ({type(e).__name__})."
    return why_refused(done.stderr, name) if done.returncode else ""


def tools_being_replaced(config) -> Optional[dict]:
    """Why a scan must not start now, as a holder for readiness.RunBusy, or None."""
    now = running(config)
    if now is not None and now["kind"] == "update":
        return {"pid": now["pid"] or 0, "updating": "the tools are being updated; a scan can "
                                                    "start when that is done"}
    if root_update_runs():
        return {"pid": 0, "updating": "the system is still updating a tool; a scan can start "
                                      "when that is done"}
    return None


def refusal(config, kind: str, *, holding: bool = False) -> str:
    """Why a job of this kind cannot start now, as a sentence; "" when it can. ``holding``: asked
    by the one that has the update lock."""
    scan = readiness.active_run(config) if kind != "check" else None
    if scan is not None:
        about = f" ({scan['workflow']})" if scan.get("workflow") else ""
        return f"A scan is running{about}. Try again when it has finished."
    now = None if holding else running(config)
    if now is not None:
        return f"Not now: {_NAMES[now['kind']]} is running. Try again when it has finished."
    if kind == "update" and root_update_runs():
        return "The system is still busy with an earlier update. Try again in a few minutes."
    free = readiness._free_disk_bytes(config.root)
    if free is not None and free < MIN_FREE:
        return (f"The disk is too full: {free / 1e6:.0f} MB are free, and an update needs at "
                f"least {MIN_FREE / 1e6:.0f} MB.")
    return ""


@contextmanager
def _lock(config, kind: str):
    """Hold the update lock while the block runs. Busy when that is not possible now. The kernel
    drops it however the holder ends."""
    path = _lock_path(config)
    try:
        fd = readiness._open_run_lock(path)
    except OSError as e:                          # a full disk, or a folder that is not ours
        raise Busy(f"It cannot start: {path} cannot be written ({e.strerror or e}).") from e
    try:
        deadline = time.monotonic() + _WAIT_S
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise Busy(refusal(config, kind) or "Another update is running.") from None
                time.sleep(0.05)
        holder = {"kind": kind, "pid": os.getpid(), "started_at": utcnow_iso(),
                  "clock": time.monotonic()}
        readiness._sign(fd, holder)
        try:
            yield holder
        finally:
            readiness._sign(fd, None)
    finally:
        os.close(fd)


# --------------------------------------------------------------------------- #
# a job
# --------------------------------------------------------------------------- #
class _Tee:
    """Prints as before, and keeps what is printed in the job's log. A stream that is gone (the
    page that started the job was closed) or a full disk does not end the job."""

    def __init__(self, stream, path: Path) -> None:
        self._stream, self._path = stream, path

    def __getattr__(self, name):
        return getattr(self._stream, name)

    def write(self, text) -> int:
        try:
            self._stream.write(text)
        except (OSError, ValueError):
            pass
        try:
            with open(self._path, "ab") as f:
                f.write(str(text).encode("utf-8", "replace"))
                size = f.tell()
            if size > _MAX_LOG:                    # keep the end: that is where errors are
                kept = self._path.read_bytes()[-_MAX_LOG // 2:]
                self._path.write_bytes(b"[...]\n" + kept.partition(b"\n")[2])
        except OSError:
            pass
        return len(text)

    def flush(self) -> None:
        try:
            self._stream.flush()
        except (OSError, ValueError):
            pass


class Job:
    """The job of this process: its steps, and how it ended."""

    def __init__(self, config, kind: str, title: str, holder: dict) -> None:
        self._path = folder(config) / f"{kind}.json"
        self.log_path = folder(config) / f"{kind}.log"
        self._ended = False
        self.record = {"kind": kind, "title": title, "pid": holder["pid"], "boot": boot_id(),
                       "started_at": holder["started_at"], "clock": holder["clock"],
                       "finished_at": "", "ok": None, "message": "", "steps": []}
        self.save()

    def save(self) -> None:
        write_json(self._path, self.record)

    def plan(self, names: Sequence[Tuple[str, str, str]]) -> None:
        """What will be done, as ``(name, title, kind)``: the page shows the ones that wait."""
        self.record["steps"] = [{"name": name, "title": title, "kind": kind, "state": "waiting",
                                 "started_at": "", "from": "", "to": "", "why": ""}
                                for name, title, kind in names]
        self.save()

    def step(self, name: str, state: str, **said) -> dict:
        """``state``: running, done, failed or skipped; ``said``: from, to, why."""
        step = next(s for s in self.record["steps"] if s["name"] == name)
        step.update(said, state=state)
        if state == "running":
            step["started_at"] = utcnow_iso()
        self.save()
        return step

    def end(self, ok: bool, message: str) -> None:
        """How it went, in a sentence or two. Without this call the job has failed."""
        self._ended = True
        self.record.update(ok=bool(ok), message=message)

    def output(self) -> str:
        try:
            return self.log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    def close(self) -> None:
        if not self._ended:
            self.end(False, self.record["message"] or "It ended without saying how it went.")
        self.record["finished_at"] = utcnow_iso()
        self.save()


@contextmanager
def job(config, kind: str, title: str):
    """Do the work of the block as the appliance's one update job. Raises Busy when it cannot
    start. Ctrl-C and a kill leave the record without an end: that is how view() knows that the
    job was cut short."""
    with _lock(config, kind) as holder:
        # Only now: a scan that began meanwhile has seen the lock, or is seen here. A refresh of
        # the data looks for a scan by itself, before each part.
        why = "" if kind == "data" else refusal(config, kind, holding=True)
        if why:
            raise Busy(why)
        path = folder(config) / f"{kind}.log"
        try:
            path.unlink(missing_ok=True)
            os.close(new_file(path))
        except OSError as e:
            log.warning("the output of the update cannot be kept: %s", e)
        now = Job(config, kind, title, holder)
        before = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = (_Tee(stream, path) for stream in before)
        try:
            yield now
        except Exception as e:
            now.end(False, f"It failed: {e or type(e).__name__}")
            now.close()
            raise
        else:
            now.close()
        finally:
            sys.stdout, sys.stderr = before


# --------------------------------------------------------------------------- #
# for a page
# --------------------------------------------------------------------------- #
def root_result(name: str) -> dict:
    """What root's program noted about its last work on this tool since the Pi was started."""
    return read_json(ROOT_RUN / f"{name}.json")


def _settle(record: dict) -> bool:
    """Bring the steps of a job that is not running any more up to what has become of them.
    True when root's program is still at work on one of them."""
    goes_on = False
    for step in record["steps"]:
        if step["state"] != "running":
            continue
        if step.get("kind") == "apt":
            if root_update_runs():
                goes_on = True
                continue
            said = root_result(step["name"])
            if said.get("finished_at") and str(said.get("started_at")) >= step["started_at"]:
                step.update({key: str(said.get(key) or "") for key in ("from", "to")},
                            state="done" if said.get("ok") else "failed",
                            why=str(said.get("message") or ""))
                continue
        step["state"] = "interrupted"
    return goes_on


def view(config, kind: str) -> Optional[dict]:
    """The newest job of this kind, or None when there never was one::

        {kind, title, state, started_at, finished_at, elapsed, message, steps, output}

    ``state``: running, done, failed, or interrupted (the Pi or the program was stopped).
    ``elapsed``: seconds since it began, None when it is over. ``steps``: only for an update,
    ``{name, title, kind, state, started_at, from, to, why}`` with the state waiting, running,
    done, failed, skipped or interrupted. ``output``: the end of what it printed."""
    path = folder(config) / f"{kind}.json"
    record, runs = read_json(path), False
    while not record.get("finished_at"):
        now = running(config)
        runs = now is not None and now["pid"] == record.get("pid") and \
            now["started_at"] == record.get("started_at")
        before, record = record, read_json(path)
        if runs or record == before:
            break                                 # else it ended, or began, between the two looks
    if not record.get("started_at") or not isinstance(record.get("steps"), list):
        return None
    message, elapsed = str(record.get("message") or ""), None
    if record.get("finished_at"):
        state = "done" if record.get("ok") else "failed"
    elif runs or _settle(record):
        state = "running"
        if not runs:
            message = ("The system is finishing it, although the program that asked for it has "
                       "ended.")
        if isinstance(record.get("clock"), (int, float)):
            elapsed = max(0.0, time.monotonic() - record["clock"])
    elif record["steps"] and all(s["state"] in ("done", "skipped", "failed")
                                 for s in record["steps"]):
        failed = [s["title"] for s in record["steps"] if s["state"] == "failed"]
        state = "failed" if failed else "done"
        message = (f"Not updated: {', '.join(failed)}." if failed else "Done.") + \
            " The program that asked for it had ended before."
    else:
        state = "interrupted"
        cause = "the Pi was restarted or lost its power" if record.get("boot") != boot_id() \
            else "its program was ended, perhaps by a restart of the dashboard"
        message = (f"It was cut short: {cause}. Start it again; what is half done is put right "
                   "first.")
    try:
        output = (folder(config) / f"{kind}.log").read_text(encoding="utf-8", errors="replace")
    except OSError:
        output = ""
    return {"kind": kind, "title": str(record.get("title") or ""), "state": state,
            "started_at": record["started_at"], "finished_at": str(record.get("finished_at") or ""),
            "elapsed": elapsed, "message": message, "steps": record["steps"],
            "output": output[-_SHOWN:]}


# --------------------------------------------------------------------------- #
# starting one from the dashboard
# --------------------------------------------------------------------------- #
_COMMANDS = {"update": ("tools", "--update"), "check": ("tools", "--check"),
             "data": ("feeds", "--update")}


def start(config, kind: str, names: Sequence[str] = (), *, wait_s: float = 30.0,
          argv: Optional[List[str]] = None) -> Started:
    """Start a job as a process of its own and wait until it has begun, which takes a second or
    two: call it outside the event loop. ``names``: for "update", tools or "all". It then goes
    on by itself, and view() tells how it is doing. (`argv`: another command, for tests.)

    It ends with the dashboard's service, like everything that service has started; only what
    root's program has begun is finished in any case."""
    from core.tool_list import BY_NAME
    names = list(names) if kind == "update" else []
    if kind not in KINDS or kind == "update" and not (
            names == ["all"] or names and all(name in BY_NAME for name in names)):
        return Started(False, "There is no such tool.")
    why = refusal(config, kind)
    if why:
        return Started(False, why)
    record = folder(config) / f"{kind}.json"
    before = read_json(record)
    argv = argv or ["nice", "-n", "10", sys.executable, "-m", "core.cli", *_COMMANDS[kind], *names]
    try:
        with tempfile.TemporaryFile() as out:
            child = subprocess.Popen(argv, cwd=str(config.root), stdin=subprocess.DEVNULL,
                                     stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
            threading.Thread(target=child.wait, name="update-ends", daemon=True).start()
            deadline = time.monotonic() + wait_s
            while time.monotonic() < deadline:
                ended = child.poll() is not None           # asked before the record is read
                now = read_json(record)
                if now != before and now.get("pid") == child.pid:
                    log.info("%s started from the dashboard", _NAMES[kind])
                    return Started(True)
                if ended:
                    break
                time.sleep(0.05)
            out.seek(0)
            said = _last_word(out.read().decode("utf-8", "replace"))
    except OSError as e:
        log.error("%s could not be started: %s", _NAMES[kind], e)
        return Started(False, f"It could not be started ({type(e).__name__}).")
    log.warning("%s did not begin: %s", _NAMES[kind], said)
    return Started(False, said if ended else "It has not begun yet; look again in a minute.")


def _last_word(said: str) -> str:
    """The command's own reason: its last "error: ..." line, else its last line."""
    lines = [line.strip() for line in said.splitlines() if line.strip()]
    named = [line[6:].strip() for line in lines if line.lower().startswith("error:")]
    text = (named or lines or ["it ended without a word"])[-1][:300]
    return f"It was not started: {text}" if not text[:1].isupper() else text


# --------------------------------------------------------------------------- #
# the downloaded data
# --------------------------------------------------------------------------- #
DAILY = "sentinel-feeds.timer"
_FEED_OF = {"ids-update": "ids", "pd-update": "nuclei", "oui-update": "makers"}
KEPT = "What was there before stays in use."


def daily() -> dict:
    """The daily update as systemd sees it: ``{installed, active, next, tools}``, ``next`` being
    an ISO time or "", ``tools`` whether it looks for newer tools too: a service that was
    installed before there was such a look does not. Nothing when systemd cannot be asked."""
    try:
        said = subprocess.run(["systemctl", "show", "--no-pager", "--property=LoadState,"
                               "ActiveState,NextElapseUSecRealtime,ExecStart", DAILY,
                               DAILY.replace(".timer", ".service")],
                              capture_output=True, text=True, timeout=5, check=False,
                              env={**os.environ, "TZ": "UTC", "LC_ALL": "C.UTF-8"}).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    timer, _, service = said.partition("\n\n")
    now = dict(line.split("=", 1) for line in timer.splitlines() if "=" in line)
    if "LoadState" not in now:
        return {}
    at = re.search(r"(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d) UTC", now.get("NextElapseUSecRealtime", ""))
    return {"installed": now["LoadState"] == "loaded", "active": now.get("ActiveState") == "active",
            "next": f"{at[1]}T{at[2]}Z" if at else "",
            "tools": bool(re.search(r"^ExecStart=.*\btools --check\b", service, re.MULTILINE))}


def not_refreshed(said: str) -> List[str]:
    """The keys (core.readiness.feeds) of the data that `sentinel feeds --update` reports as not
    refreshed, from what it printed."""
    failed, now = [], ""
    for line in said.splitlines():
        begun = re.match(r"Sentinel ([a-z-]+) ->", line)
        now = _FEED_OF.get(begun[1], "") if begun else now
        source = re.match(r"\s+(nvd|epss|kev): (\w+)", line)
        skipped = re.match(r"sentinel ([a-z-]+): skipped", line)
        if source and source[2] != "ok":
            failed.append(source[1])
        elif skipped:
            failed.append(_FEED_OF.get(skipped[1], ""))
        elif re.match(r"\s*error: ", line):
            failed.append(now)
    return [key for key in ("nvd", "epss", "kev", "ids", "nuclei", "makers") if key in failed]


def data_outcome(code: int, failed: Sequence[str],
                 everything: bool) -> Tuple[bool, Tuple[str, ...]]:
    """How `sentinel feeds --update` ended, in sentences, from its exit status and the names of
    what was not refreshed (``everything``: that is all there is)."""
    names = ", ".join(failed)
    if code == 0 and failed:                    # left out: the command line has no tool for it
        return True, (f"Updated, but not: {names}. The program that fetches it is not installed.",)
    if code == 0:
        return True, ("Everything that scans rely on is up to date.",)
    if code == 3:                               # core.cli.EXIT_BUSY
        return False, ("A scan has started, or another update is running. Try again when that "
                       "has ended.",)
    if code in (-signal.SIGKILL, 128 + signal.SIGKILL):
        return False, ("The system ended it, probably because memory ran out.", KEPT)
    if code < 0 or code in (128 + signal.SIGHUP, 128 + signal.SIGINT, 128 + signal.SIGTERM):
        return False, ("It was stopped before it was done.", KEPT)
    if everything:
        return False, ("Nothing could be refreshed. Perhaps the internet cannot be reached.", KEPT)
    if failed:
        return False, (f"Not refreshed: {names}.", KEPT)
    if code == 1:
        return False, ("It was refreshed, but some of it is still old or not complete. There may "
                       "be nothing newer yet.",)
    return False, (f"The update failed (code {code}).", KEPT)
