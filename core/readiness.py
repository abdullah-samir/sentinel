# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Readiness: can this run right now, and with how fresh data? (Scan Engine L2, v5)

Answered here, without scanning, capturing or sending anything:

* **Modules** (:func:`probe_module`). Would a run use this module, and could it do its
  job? The module's own ``is_available`` decides, because that is what a run asks. Some
  modules answer True whenever they load and find out what is missing only once they
  are running; ``_PROBES`` holds what those are missing.
* **Feeds** (:func:`feeds`). How old the downloaded CVE, IDS and template data is.
  :func:`report_old_feeds` says so in a run that relied on old data.
* **The run slot** (:func:`run_lock`). One scan at a time, across processes.
* **Health** (:func:`system_health`). Free disk and memory, services, data dates.

Every host-dependent primitive is a module-level function so tests monkeypatch it
without touching the real host.
"""
from __future__ import annotations

import fcntl
import json
import logging
import os
import re
import shutil
import subprocess
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from shutil import which
from typing import Callable, Dict, List, Optional, Tuple

from core.state import make_folder, new_file

log = logging.getLogger("sentinel.readiness")


@dataclass
class ProbeResult:
    key: str
    ok: bool
    reason: str = ""          # "" when ok, else the most specific skip reason
    detail: str = ""          # when ok: what is limited, or a path / data date

    def as_dict(self) -> dict:
        return {"key": self.key, "ok": self.ok, "reason": self.reason,
                "detail": self.detail}


# --- host primitives (monkeypatched in tests) -------------------------------
def _which(path: str) -> Optional[str]:
    return which(path)


def _service_active(units: Tuple[str, ...]) -> Optional[bool]:
    """True when one of these units runs, False when every one of them answers that it
    does not, None otherwise: no answer, or one is just starting. Never raises."""
    if _which("systemctl") is None:
        return None
    try:
        p = subprocess.run(["systemctl", "is-active", *units], capture_output=True,
                           text=True, timeout=5, check=False)
        states = (p.stdout or "").split()
    except Exception:  # noqa: BLE001
        return None
    if "active" in states:
        return True
    stopped = [s for s in states if s in ("inactive", "failed", "unknown")]
    return False if len(stopped) == len(units) else None


def _free_disk_bytes(root) -> Optional[int]:
    try:
        return shutil.disk_usage(str(root)).free
    except Exception:  # noqa: BLE001
        return None


def _free_mem_bytes() -> Optional[int]:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) * 1024
    except Exception:  # noqa: BLE001
        return None
    return None


# --------------------------------------------------------------------------- #
# modules
# --------------------------------------------------------------------------- #
# Tools whose location is a setting: "not installed" may only mean "not on PATH".
_PATH_SETTING = {
    "zeek": "SENTINEL_ZEEK_PATH", "suricata": "SENTINEL_SURICATA_PATH",
    "kismet": "SENTINEL_KISMET_PATH", "httpx": "SENTINEL_HTTPX_PATH",
    "tlsx": "SENTINEL_TLSX_PATH", "nuclei": "SENTINEL_NUCLEI_PATH",
    "searchsploit": "SENTINEL_SEARCHSPLOIT_PATH",
}
_NOT_INSTALLED_RE = re.compile(r"(\S+) not installed")
_NO_TEMPLATES = "no nuclei templates cached — run `sentinel pd-update`"


def _with_path_hint(reason: str) -> str:
    """'zeek not installed' -> the same, naming the setting that points at it."""
    m = _NOT_INSTALLED_RE.fullmatch(reason)
    setting = _PATH_SETTING.get(m.group(1)) if m else None
    return f"{reason}, or not on PATH (set {setting})" if setting else reason


def _missing(config, tool: str) -> str:
    """Why ``tool`` cannot be used, or '' when it is there. Asked the way the modules ask,
    so both say the same."""
    from core.projectdiscovery import find_tool
    return _with_path_hint(find_tool(config, tool)[1])


def _resolve_under_root(config, path: str) -> Path:
    p = Path(path)
    return p if p.is_absolute() else (Path(config.root) / p)


def _probe_vuln_match(name, config):
    from core.vuln import open_db
    db = open_db(_resolve_under_root(config, getattr(config, "vuln_db_path", "")))
    if db is None:
        return ProbeResult(name, False,
                           "no local vulnerability database — run `sentinel vuln-sync`")
    try:
        empty = db.is_empty()
        date = (db.meta().get("nvd") or {}).get("data_date", "")
    finally:
        db.close()
    if empty:
        return ProbeResult(name, False,
                           "vulnerability database is empty — run `sentinel vuln-sync`")
    gaps, command = cve_gaps(config)
    if gaps:
        return ProbeResult(name, True, "", f"limited: the CVE data is incomplete: {gaps} "
                                           f"(run `{command}`)")
    return ProbeResult(name, True, "", f"NVD {date}" if date else "")


def cve_gaps(config) -> Tuple[str, str]:
    """``(what the local CVE data lacks, the command that fetches it)``; two empty texts
    when services can be checked against every known CVE. Also when there is no CVE data at
    all: that is a missing feed, not an incomplete one. Never raises."""
    from core.vuln import open_db
    try:
        db = open_db(_resolve_under_root(config, getattr(config, "vuln_db_path", "")))
        if db is None:
            return "", ""
        try:
            held = db.coverage()
        finally:
            db.close()
    except Exception as e:  # noqa: BLE001 — an unreadable cache must not break a page
        log.warning("CVE data: %s", e)
        return "", ""
    if held["complete"] or not held["cves"]:
        return "", ""
    some = " --missing" if held["missing_years"] or held["thin_years"] else ""
    return "; ".join(held["reasons"]), f"sentinel vuln-sync{some}"


def _probe_cve_verify(name, config):
    from core.projectdiscovery import templates_present
    verify = bool(getattr(config, "cve_verify_enabled", True))
    lookup = bool(getattr(config, "exploit_lookup_enabled", True))
    if not (verify or lookup):
        return ProbeResult(name, False,
                           "disabled (cve_verify_enabled=false, exploit_lookup_enabled=false)")
    no_lookup = _missing(config, "searchsploit") if lookup else "exploit lookup is switched off"
    if not verify:
        return ProbeResult(name, not no_lookup, no_lookup,
                           "" if no_lookup else "limited: CVE verification is switched off")
    why = _missing(config, "nuclei") or ("" if templates_present(config) else _NO_TEMPLATES)
    if why:
        rest = "" if no_lookup else ": only the offline exploit lookup runs"
        return ProbeResult(name, False, why + rest)
    return ProbeResult(name, True, "", f"limited: {no_lookup}" if no_lookup else "")


def _without_certificates(name, config):
    why = _missing(config, "tlsx")
    return ProbeResult(name, True, "", why and f"limited: {why}: no certificates are read")


def _probe_device_enrich(name, config):
    from core.oui import maker_lists
    lists = maker_lists(config)
    if not lists:
        return ProbeResult(name, False, "no list of hardware makers (`sentinel oui-update` "
                                        "fetches one): devices get no vendor")
    return ProbeResult(name, True, "", lists[0])


def _probe_esp_sensor(name, config):
    from core import esp_link
    link = esp_link.link_state(config, getattr(config, "esp_serial_port", "") or "/dev/ttyACM0")
    url = (getattr(config, "esp_url", "") or "").strip()
    if link.live and _board_without_addition(config):
        return ProbeResult(name, True, "",
                           "limited: alarms can only be judged while Kismet records")
    return ProbeResult(name, True, "", "live through the dashboard" if link.live
                       else url or "a scan opens the serial port itself")


def _board_without_addition(config) -> bool:
    from core.radio import client
    if getattr(config, "radio_enabled", True) is False:
        return False
    live = client.live(config)
    return live.fresh and live.board.get("talking") is True \
        and live.board.get("addition") is False


# Three steps read what a feature has noted all day, so its state is theirs. A missing radio
# addition is not said here: every one of them says it on the page Radio.
_LEARN = {"blue.radio_guard": "guard", "blue.ear_check": "ears", "blue.jam_check": "jam"}


def _probe_radio(name, config):
    from core.radio import client
    view = client.live(config).part(_LEARN[name])
    return ProbeResult(name, True, "", f"limited: {view['why'] or view['headline']}"
                       if view["state"] == "learning" else "")


# What a module finds out only while running, for those whose is_available cannot say no.
# A NEW module needs no entry: it answers honestly in is_available (core/module.py).
_PROBES: Dict[str, Callable] = {
    "blue.vuln_match": _probe_vuln_match,
    "red.cve_verify": _probe_cve_verify,
    "red.pd_scan": _without_certificates,
    "red.name_discovery": _without_certificates,
    "blue.device_enrich": _probe_device_enrich,
    "blue.esp_sensor": _probe_esp_sensor,
    **{step: _probe_radio for step in _LEARN},
}


def probe_context(config):
    """A throwaway run context for availability checks. Nothing in it is ever saved."""
    from core.context import RunContext
    from core.events import EventBus
    from core.hardware import build_hardware
    from core.schema import RunResult, utcnow_iso
    from core.store import Store
    run = RunResult(run_id="probe", workflow="(probe)", target="", started_at=utcnow_iso())
    return RunContext(target="", workflow="(probe)", config=config,
                      store=Store(run, Path(config.results_dir) / "_probe.json"),
                      log=logging.getLogger("sentinel.probe"),
                      hw=build_hardware(config), events=EventBus())


def _own_check(config, module: str, contact: bool) -> ProbeResult:
    """What the module itself answers when a run asks whether it is available."""
    from core import registry
    registry.discover()
    cls = registry.get(module)
    if cls is None:
        return ProbeResult(module, False, "no such module (its plugin file is missing or "
                                          "failed to load)")
    url = (getattr(config, "esp_url", "") or "").strip()
    if module == "blue.esp_sensor" and url and not contact:
        return ProbeResult(module, True, "", url)      # its check would call the sensor
    try:
        ok, reason = cls().is_available(probe_context(config))
    except Exception as e:  # noqa: BLE001 — a run counts this as unavailable too
        ok, reason = False, f"its availability check failed: {e}"
    return ProbeResult(module, bool(ok),
                       "" if ok else _with_path_hint(str(reason) or "unavailable"))


def probe_module(config, module: str, *, contact: bool = False) -> ProbeResult:
    """Would a run use this module right now, and could it do its job?

    ``ok`` False: a run skips it, or its main tool or data is missing (``reason``).
    ``ok`` True with a ``detail`` that starts with "limited:": it works without
    something it could use. ``contact`` lets the check of a sensor configured by URL ask
    that sensor; without it nothing is sent."""
    own = _own_check(config, module, contact)
    if not own.ok:
        return own
    fn = _PROBES.get(module)
    if fn is None:
        return own
    try:
        return fn(module, config)
    except Exception as e:  # noqa: BLE001 — a probe must never break the UI
        log.warning("readiness probe for %s failed: %s", module, e)
        return own                              # the run will ask nothing more either


def all_module_readiness(config) -> Dict[str, ProbeResult]:
    from core import registry
    return {m: probe_module(config, m) for m in sorted(registry.discover())}


def readiness_probe(config) -> Callable[[str], Tuple[bool, str]]:
    """Adapter for core.goals.resolve_plan: module name -> (ok, reason)."""
    def _p(module: str) -> Tuple[bool, str]:
        r = probe_module(config, module)
        return (r.ok, r.reason)
    return _p


# --------------------------------------------------------------------------- #
# feeds: the downloaded data the offline checks rely on
# --------------------------------------------------------------------------- #
FEED_MAX_AGE_DAYS = 14            # older than this is worth a notice
_MAKERS_MAX_AGE_DAYS = 180        # new hardware blocks are registered slowly


@dataclass(frozen=True)
class Feed:
    """One downloaded data set and its age."""
    key: str                      # nvd | epss | kev | ids | nuclei | makers
    label: str
    present: bool
    date: str                     # the day it is from (YYYY-MM-DD), '' when unknown
    age_days: Optional[int]       # None when unknown
    command: str                  # what refreshes it
    readers: Tuple[str, ...]      # the modules whose results are worth less when it is old
    max_age: int = FEED_MAX_AGE_DAYS

    @property
    def old(self) -> bool:
        return self.present and self.age_days is not None and self.age_days > self.max_age

    def as_dict(self) -> dict:
        return {"key": self.key, "label": self.label, "present": self.present,
                "date": self.date, "age_days": self.age_days, "old": self.old,
                "command": self.command}


def _day(stamp) -> str:
    """'2026-12-05T12:08:41Z' or an epoch time -> '2026-12-05' ('' when it is neither)."""
    if isinstance(stamp, (int, float)):
        return datetime.fromtimestamp(stamp, timezone.utc).date().isoformat() if stamp > 0 else ""
    text = str(stamp or "")[:10]
    try:
        return datetime.strptime(text, "%Y-%m-%d").date().isoformat()
    except ValueError:
        return ""


def _age_days(day: str, now: datetime) -> Optional[int]:
    """Whole days since ``day``. A date in the future means the clock is wrong (the Pi has
    none that survives power-off): 0, never a negative age."""
    if not day:
        return None
    return max(0, (now.date() - datetime.strptime(day, "%Y-%m-%d").date()).days)


def _newest_mtime(paths) -> float:
    newest = 0.0
    for p in paths:
        try:
            newest = max(newest, p.stat().st_mtime)
        except OSError:
            continue
    return newest


def _vuln_dates(config) -> Dict[str, str]:
    """{nvd, epss, kev} -> the day of the data; a source without records is left out."""
    from core.vuln import open_db
    db = open_db(_resolve_under_root(config, getattr(config, "vuln_db_path", "")))
    if db is None:
        return {}
    try:
        meta = db.meta() or {}
        no_cves = db.is_empty()
    finally:
        db.close()
    out = {}
    for source in ("nvd", "epss", "kev"):
        row = meta.get(source) or {}
        if not row.get("record_count") or (source == "nvd" and no_cves):
            continue
        dates = [row.get("data_date"), row.get("fetched_at")]
        # CISA re-dates its catalogue only when it adds an entry, so an old date there
        # can still be the newest there is: what counts is when it was last fetched.
        out[source] = next((d for d in map(_day, reversed(dates) if source == "kev" else dates)
                            if d), "")
    return out


def _ids_date(config) -> Optional[str]:
    """The day the Suricata ruleset was fetched; None without a ruleset."""
    from core.suricata import ruleset_dir, ruleset_meta, ruleset_present
    if not ruleset_present(config):
        return None
    return _day((ruleset_meta(config) or {}).get("date")) \
        or _day(_newest_mtime(ruleset_dir(config).glob("*.rules")))


def nuclei_stamp_path(config) -> Path:
    """Where `sentinel pd-update` notes that the templates are current. Beside their
    folder, not in it: nuclei would try to load a JSON file there as a template."""
    from core.projectdiscovery import templates_dir
    d = templates_dir(config)
    return d.with_name(d.name + ".meta.json")


def _nuclei_date(config) -> Optional[str]:
    """The day the nuclei templates were last known to be current: the last confirmed
    update, or when their files were written. None without templates."""
    from core.projectdiscovery import templates_dir, templates_present
    if not templates_present(config):
        return None
    folder = templates_dir(config)
    listing = folder / "templates-checksum.txt"        # rewritten by every real update
    written = _day(_newest_mtime([listing] if listing.exists() else folder.iterdir()))
    try:
        stamp = json.loads(nuclei_stamp_path(config).read_text(encoding="utf-8"))
        confirmed = _day(stamp.get("date"))
    except (OSError, ValueError, AttributeError):
        confirmed = ""
    return max(written, confirmed)


def _makers_date(config) -> Optional[str]:
    """The day the list of hardware makers was fetched; None when it never was."""
    from core.oui import list_path
    return _day(_newest_mtime([list_path(config)])) or None


def feeds(config, now: Optional[datetime] = None) -> List[Feed]:
    """The age of every downloaded data set. Local files only; never raises."""
    now = now or datetime.now(timezone.utc)
    vuln, vuln_cmd = ("blue.vuln_match",), "sentinel vuln-sync"
    out: List[Feed] = []

    def add(key, label, day, command, readers, *max_age):
        out.append(Feed(key, label, day is not None, day or "", _age_days(day or "", now),
                        command, readers, *max_age))

    def read(fn, empty):
        try:
            return fn(config)
        except Exception as e:  # noqa: BLE001 — an unreadable cache must not break a page
            log.warning("feed age: %s", e)
            return empty

    dates = read(_vuln_dates, {})
    add("nvd", "CVE records (NVD)", dates.get("nvd"), vuln_cmd, vuln)
    add("epss", "exploit likelihood (EPSS)", dates.get("epss"), vuln_cmd, vuln)
    add("kev", "known exploited CVEs (KEV)", dates.get("kev"), vuln_cmd, vuln)
    add("ids", "IDS rules (Suricata)", read(_ids_date, None), "sentinel ids-update",
        ("blue.ids_monitor",))
    add("nuclei", "nuclei templates", read(_nuclei_date, None), "sentinel pd-update",
        ("red.pd_scan", "red.cve_verify"))
    # An old one leaves a new device without its maker's name. It hides no weakness, so no
    # run has to mention it.
    add("makers", "hardware makers (IEEE)", read(_makers_date, None), "sentinel oui-update", (),
        _MAKERS_MAX_AGE_DAYS)
    return out


def ages_text(items: List[Feed]) -> str:
    """'CVE records (NVD) 18 days old (2026-12-04), IDS rules (Suricata) ...'."""
    return ", ".join(f"{f.label} {f.age_days} days old ({f.date})" for f in items)


def _modules_that_ran(run) -> set:
    """The modules that did something in a run, as workflow steps or as follow-ups."""
    stats = run.stats if isinstance(run.stats, dict) else {}
    ran = {s.get("module") for s in stats.get("steps") or []
           if s.get("status") in ("ran", "error", "running")}
    rules = (stats.get("chain") or {}).get("rules") or {}
    ran |= {r.get("module") for r in rules.values() if r.get("ran")}
    return ran


def report_old_feeds(store, config, now: Optional[datetime] = None) -> List[Feed]:
    """Record in the run how old the data was that it relied on (``stats["feeds"]``) and,
    when some of it is out of date, say so in ONE low finding. That is a note about the
    scan, so it never touches a grade. Only feeds whose reader ran are considered. A
    second call for the same run does nothing. Returns the feeds that are old."""
    if store.annotation("feeds") is not None:
        return []
    ran = _modules_that_ran(store.run)
    used = [f for f in feeds(config, now) if f.present and ran.intersection(f.readers)]
    if not used:
        return []
    store.annotate("feeds", [f.as_dict() for f in used])
    old = [f for f in used if f.old]
    if old:
        store.add_finding(
            module="orchestrator", type="module_status", severity="low",
            target=store.run.target or "(scan)",
            title="Checked against old data: " + ", ".join(f.label for f in old),
            detail=(f"This run relied on data that is more than {FEED_MAX_AGE_DAYS} days old: "
                    f"{ages_text(old)}. Anything published since then was not looked for, so "
                    "its absence here means nothing. Refresh it between scans, with internet "
                    "access: `sentinel feeds --update`."),
            evidence="; ".join(f"{f.key}={f.date}" for f in old),
            tags=["orchestrator", "feeds", "old-data"])
    return old


# --------------------------------------------------------------------------- #
# the run slot: one scan at a time, across processes
# --------------------------------------------------------------------------- #
_LOCK_WAIT_S = 0.5                # outlasts another process that is only looking
_nested: Dict[str, int] = {}      # lock file -> the thread of this process that has it
_signed: Dict[str, dict] = {}     # lock file -> what names the scan of this process
_slots: Dict[str, tuple] = {}     # lock file -> (descriptor, note) of the scan of this process


class RunBusy(RuntimeError):
    """Another scan is running; ``holder`` is what it said about itself. Or only the nmap of
    a dead one is: then ``holder["left_over"]`` says so, and nobody can ask it to stop. Or a
    tool is being replaced: then ``holder["updating"]`` says that."""

    def __init__(self, holder: dict) -> None:
        self.holder = holder
        super().__init__(holder.get("left_over") or holder.get("updating")
                         or "another scan is already running" + describe_run(holder))


def describe_run(holder: dict) -> str:
    """': full_spectrum on 10.0.0.0/24, started ... (process 4242)', or '' if unknown."""
    if not holder.get("workflow"):
        return ""
    return (f": {holder['workflow']}"
            + (f" on {holder['target']}" if holder.get("target") else "")
            + (f", started {holder['started_at']}" if holder.get("started_at") else "")
            + f" (process {holder.get('pid')})")


def _run_lock_path(config) -> Path:
    return Path(config.root) / "data" / "state" / "run.lock"


def _stop_path(config) -> Path:
    return _run_lock_path(config).with_name("run.stop")


def _open_run_lock(path: Path) -> int:
    make_folder(path.parent)
    try:
        return new_file(path)
    except FileExistsError:                       # O_NOFOLLOW: see new_file
        return os.open(path, os.O_CLOEXEC | os.O_NOFOLLOW | os.O_RDWR)


def _sign(fd: int, holder: Optional[dict]) -> None:
    """Note who holds the lock, for the message others get (None: nobody any more). The new
    note is written before the rest of a longer old one is cut off: whoever reads in between
    must never find an empty file, or a stop request would not know whom to ask."""
    try:
        note = json.dumps(holder).encode("utf-8") if holder else b""
        if note:
            os.pwrite(fd, note, 0)
        os.ftruncate(fd, len(note))
    except OSError as e:
        log.debug("run lock: %s", e)


def _holder(fd: int) -> dict:
    out = {"pid": 0, "workflow": "", "target": "", "started_at": "", "run_id": "", "clock": None}
    try:
        text = os.pread(fd, 4096, 0).decode("utf-8", "replace")
        said, _end = json.JSONDecoder().raw_decode(text or "{}")    # see _sign: a rest may follow
        out.update({k: said[k] for k in out if k in said})
    except (OSError, ValueError, TypeError):
        pass
    return out


def name_run(config, run_id: str) -> None:
    """Called by the scan that holds the run slot, as soon as it has its id and before its
    result file exists: from then on every process can tell which result is still being
    written (active_run()["run_id"]). Does nothing without the slot, and never raises."""
    slot = _slots.get(str(_run_lock_path(config)))
    if slot is not None:
        fd, holder = slot
        holder["run_id"] = str(run_id)
        _sign(fd, holder)


_PROC = Path("/proc")


def _command(pid) -> List[str]:
    """The command line of a process; [] for one that is gone, or just going."""
    try:
        words = (_PROC / str(pid) / "cmdline").read_bytes().decode("utf-8", "replace")
    except PermissionError:
        return ["(hidden)"]
    except OSError:
        return []
    return words.rstrip("\0").split("\0") if words.strip("\0") else []


def _is_a_scans_nmap(argv: List[str]) -> bool:
    """An nmap the way a scan starts it, with its results as XML into a pipe. A sudo or
    timeout in front of it has the same words in its own command line."""
    at = next((i for i, word in enumerate(argv) if os.path.basename(word) == "nmap"), len(argv))
    return ("-oX", "-") in zip(argv[at:], argv[at + 1:])


def _takes_orphans(pid: int) -> bool:
    """Does this process inherit the children of dead ones (init, a user's systemd)? One that
    is itself just dying counts too: its command line is gone before its children are."""
    argv = _command(pid)
    return pid == 1 or (pid > 1 and (not argv or os.path.basename(argv[0]) == "systemd"))


def _left_over_nmap() -> Optional[dict]:
    """An nmap that outlived the scan that started it, as a holder for RunBusy, or None.

    A scan that is killed (kill -9, no memory left) takes its lock along but not its nmap,
    which probes on to its end; the next scan would come on top. One that was started by
    hand still has its shell above it, and is nobody's leftover. Never raises."""
    nmaps: Dict[int, Tuple[int, int]] = {}        # process -> (its parent, its user)
    try:
        for pid in filter(str.isdigit, os.listdir(_PROC)):
            if not _is_a_scans_nmap(_command(pid)):
                continue
            try:
                said = dict(line.split(":", 1) for line in (_PROC / pid / "status").read_text(
                    encoding="utf-8", errors="replace").splitlines() if ":" in line)
                nmaps[int(pid)] = int(said["PPid"]), int(said["Uid"].split()[0])
            except (OSError, ValueError, LookupError):
                continue                          # it has just ended
    except OSError:
        return None
    in_front = {parent for parent, _user in nmaps.values()}
    left = []
    for pid, (above, _user) in sorted(nmaps.items()):
        if pid in in_front:
            continue                              # the sudo of the nmap further down
        for _ in nmaps:
            above = nmaps[above][0] if above in nmaps else above
        if _takes_orphans(above):
            left.append(pid)
    if not left:
        return None
    ours = os.geteuid() == 0 or all(nmaps[pid][1] == os.geteuid() for pid in left)
    kill = " ".join(["kill" if ours else "sudo kill", *map(str, left)])
    return {"pid": left[0], "left_over": (
        f"an nmap left over from an earlier scan is still running (process {left[0]}); "
        f"it ends by itself, or stop it with {kill}" if len(left) == 1 else
        f"{len(left)} nmaps left over from an earlier scan are still running (processes "
        f"{', '.join(map(str, left))}); they end by themselves, or stop them with {kill}")}


@contextmanager
def run_lock(config, workflow: str = "", target: str = ""):
    """Hold the appliance's one run slot while the block runs. RunBusy when another
    process, or another thread of this one, is scanning, or the nmap of a dead scan still is,
    or while a tool is being replaced (core/updates.py).
    The same thread may take it again inside: the command line holds it around the
    orchestrator.

    It is an flock, which the kernel drops however the holder ends, so there is never a
    stale lock to clear. It guards against two scans spoiling each other, not against
    misuse: when the lock file cannot be used, the scan goes ahead with a warning.

    While it is held, ask_to_stop() reaches this scan from any process."""
    from core.schema import utcnow_iso
    path, me = _run_lock_path(config), threading.get_ident()
    if _nested.get(str(path)) == me:
        yield
        return
    fd = None
    try:
        fd = _open_run_lock(path)
        deadline = time.monotonic() + _LOCK_WAIT_S
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise RunBusy(_holder(fd)) from None
                time.sleep(0.05)
        from core.updates import tools_being_replaced
        # Only now that the slot is ours: an update takes its lock first and then looks here,
        # so of two that begin together at least one sees the other.
        rest = _left_over_nmap() or tools_being_replaced(config)
        if rest is not None:
            raise RunBusy(rest)
        holder = {"pid": os.getpid(), "workflow": workflow, "target": target,
                  "started_at": utcnow_iso(), "clock": time.monotonic()}
        _clear_stop(config)                       # one nobody took away after a crash
        _sign(fd, holder)
        _signed[str(path)] = _name_of(holder)
        _slots[str(path)] = (fd, holder)
    except RunBusy:
        os.close(fd)
        raise
    except OSError as e:
        log.warning("the run lock cannot be used (%s): a second scan would not be noticed", e)
        if fd is not None:
            os.close(fd)
            fd = None
    _nested[str(path)] = me
    try:
        yield
    finally:
        _nested.pop(str(path), None)
        if fd is not None:
            _signed.pop(str(path), None)
            _slots.pop(str(path), None)
            _clear_stop(config)
            _sign(fd, None)
            os.close(fd)                          # releases the lock


def _name_of(holder: dict) -> dict:
    """What tells this scan from every other one."""
    return {"pid": holder.get("pid"), "started_at": holder.get("started_at")}


def _clear_stop(config) -> None:
    try:
        _stop_path(config).unlink(missing_ok=True)
    except OSError as e:
        log.debug("stop request: %s", e)


def _times_asked(config, scan: dict) -> int:
    """How often somebody asked this scan to stop."""
    try:
        pid, started_at, times = json.loads(os.readlink(_stop_path(config)))
        return times if {"pid": pid, "started_at": started_at} == _name_of(scan) \
            and isinstance(times, int) else 0
    except (OSError, ValueError, TypeError):
        return 0


def ask_to_stop(config) -> Optional[dict]:
    """Ask the scan that is running now, in whatever process, to stop. Returns that scan (as
    active_run does), or None when nothing is running or the request could not be left.

    The request names the scan, so it can never end the next one. The scan looks for it
    about once a second, and ends the way it does after the dashboard's Stop button.

    It is the text of a link that leads nowhere, and is never followed. Unlike a file, a link
    takes no room, so a scan can be stopped on a full disk, too."""
    run = active_run(config)
    if run is None or not run["pid"]:
        return None
    path = _stop_path(config)
    new = path.with_name(f".run.stop.{os.getpid()}.{threading.get_ident()}")
    try:
        new.unlink(missing_ok=True)
        new.symlink_to(json.dumps([run["pid"], run["started_at"],
                                   _times_asked(config, run) + 1]))
        os.replace(new, path)
    except OSError as e:
        log.warning("the running scan could not be asked to stop: %s", e)
        return None
    return {**run, "stop_requested": True}


def stop_requests(config) -> int:
    """How often has somebody asked the scan of THIS process to stop? Never raises."""
    mine = _signed.get(str(_run_lock_path(config)))
    return _times_asked(config, mine) if mine is not None else 0


def stop_asked(config) -> bool:
    """Has somebody asked the scan of THIS process to stop? Never raises."""
    return stop_requests(config) > 0


def active_run(config) -> Optional[dict]:
    """The scan that is running now, in any process, as ``{pid, workflow, target,
    started_at, run_id, elapsed, stop_requested}`` (empty values when it did not say; run_id
    names its result file, from the moment there can be one; elapsed counts the seconds since
    it began, whatever happens to the time of day), or None. Only looks."""
    try:
        fd = os.open(_run_lock_path(config), os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError:
        return None                               # no scan has ever taken it
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        run = _holder(fd)
        began = run.pop("clock")                  # this clock is the same in all processes
        return {**run, "elapsed": max(0.0, time.monotonic() - began)
                if isinstance(began, (int, float)) else None,
                "stop_requested": bool(run["pid"]) and _times_asked(config, run) > 0}
    except OSError:
        return None
    finally:
        os.close(fd)
    return None


# --------------------------------------------------------------------------- #
# appliance health
# --------------------------------------------------------------------------- #
def _cache_dates(items: List[Feed]) -> dict:
    """The data dates in the shape the launcher's health strip reads."""
    by_key = {f.key: f for f in items}
    out: dict = {"nuclei_templates": by_key["nuclei"].present}
    if any(by_key[k].present for k in ("nvd", "epss", "kev")):
        out["vuln"] = {k: by_key[k].date for k in ("nvd", "epss", "kev")}
    if by_key["ids"].present:
        out["suricata_ruleset"] = by_key["ids"].date
    return out


# Either of them puts the dashboard on the internet: ngrok's service and Cloudflare's.
TUNNEL_UNITS = ("sentinel-tunnel.service", "cloudflared.service")


def system_health(config) -> dict:
    """Appliance health for the UI health strip. Read-only, never raises."""
    items = feeds(config)
    return {
        "free_disk_bytes": _free_disk_bytes(config.root),
        "free_mem_bytes": _free_mem_bytes(),
        "dashboard_active": True,                 # we are serving this response
        "tunnel_active": _service_active(TUNNEL_UNITS),
        "caches": _cache_dates(items),
        "feeds": [f.as_dict() for f in items],
    }
