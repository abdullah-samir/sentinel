# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Where the panel's data comes from. A background thread reads the Pi and keeps one
:class:`~display.model.Model`; the pages draw from that and never wait for anything.

Each :class:`Source` is a function that returns the values it knows. It is read more
often while a page that shows them is open, and less often while the idle screen is up.
A source that fails gives up its values (the pages then say "unknown" instead of showing
old ones), is logged once and is tried again later.

Everything here only looks: files, /proc, and a few commands that report state.

The files ``facts_*.py`` hold further sources: each has a tuple ``SOURCES`` and is found by its
name. What such a source returns are fields of the model, so nothing else has to know it.
"""
from __future__ import annotations

import fcntl
import importlib
import json
import logging
import pkgutil
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

import display
from core import device_names, mgmt_ap, provisioning, provisioning_iface
from core.device_match import device_count, same_mac
from core.provisioning_net import default_route
from core.provisioning_state import get_last_result
from core.readiness import active_run
from core.resources import read_resources
from core.schema import is_recheck, workflow_title
from dashboard import provisioning_discovery as discovery
from display.model import ABSENT, IN_USE, UP, Hotspot, Join, Model, Running, Scan, System
from display.words import first_clause
from reporting import risk

log = logging.getLogger("sentinel.panel.facts")

DASHBOARD_UNIT = "sentinel-dashboard.service"
PROC_NET = Path("/proc/net")
SKIP_INTERFACES = ("lo", "docker", "veth", "br-", "virbr")
ATTENTION = risk.SEVERITY_WEIGHT["medium"]      # from here on somebody has to look at it
RELIST_S = 60.0                                 # the longest the list of results is kept
AIM_S = 300.0                                   # ... and what a quick scan would look at
# As on the rows that start them (display/facts_scan.py): a scan has one name on the panel.
TITLES = {"vuln_audit": "Vulnerabilities", "watch": "Watch", "wireless_survey": "Wireless",
          "quick_recon": "Quick scan", "full_spectrum": "Everything"}
BROKEN = "Ended by an error. The dashboard has the details."


# --------------------------------------------------------------------------- #
# small readers
# --------------------------------------------------------------------------- #
def _ask(argv: Sequence[str], timeout: float = 4.0) -> str:
    """What a command that reports state prints; "" when it cannot be asked."""
    try:
        return subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout,
                              check=False).stdout
    except (OSError, ValueError, subprocess.SubprocessError):
        return ""


def _time(value) -> Optional[datetime]:
    try:
        at = datetime.fromisoformat(str(value or ""))
    except ValueError:
        return None
    return at if at.tzinfo else at.replace(tzinfo=timezone.utc)


def _title(workflow) -> str:
    name = str(workflow or "scan")
    return TITLES.get(name) or workflow_title(name)


def _count(value) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):      # the last one for "Infinity"
        return 0


# --------------------------------------------------------------------------- #
# network
# --------------------------------------------------------------------------- #
def _address(interface: str) -> str:
    """The interface's IPv4 address, "" without one. Asks the kernel, runs nothing."""
    siocgifaddr = 0x8915
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            answer = fcntl.ioctl(s.fileno(), siocgifaddr,
                                 struct.pack("256s", interface.encode()[:15]))
        except OSError:
            return ""
    return socket.inet_ntoa(answer[20:24])


def _uplink() -> str:
    """The interface with the default route, "" when there is none."""
    try:
        return default_route(PROC_NET)
    except (OSError, ValueError):
        return ""


def read_network(facts: "Facts") -> dict:
    uplink = _uplink()
    names = [name for _, name in socket.if_nameindex()
             if not name.startswith(SKIP_INTERFACES)]
    names.sort(key=lambda n: (n != uplink, n))
    found = [(name, address) for name in names if (address := _address(name))]
    first = found[0] if found else ("", "")
    return {"addresses": tuple(found), "interface": first[0], "address": first[1],
            "online": bool(uplink)}


# --------------------------------------------------------------------------- #
# the two hotspots: what is saved, and what the services say
# --------------------------------------------------------------------------- #
def _adapter(name, mac, adapters: dict) -> dict:
    """What the chosen adapter is called today, and whether a hotspot could use it."""
    name, pinned = str(name or ""), provisioning_iface.norm_mac(mac)
    today = provisioning_iface.resolve(name, pinned, adapters)
    if not name or today in adapters:
        return {"adapter": today, "adapter_note": ""}
    # in monitor mode it is there, but busy listening
    listening = provisioning_iface.valid_ifname(name) \
        and (provisioning_iface.SYS_NET / name).exists() \
        and pinned in ("", provisioning_iface.stable_mac(name))
    return {"adapter": name, "adapter_note": IN_USE if listening else ABSENT}


def _hotspot(s: dict, prefix: str, switch: str, adapters: dict, **more) -> Hotspot:
    """The saved settings whose names begin with ``prefix``. One that is not there costs its
    own line on the page and nothing else; without the switch it is unknown, not off."""
    get = lambda key: s.get(prefix + key)                                   # noqa: E731
    return Hotspot(on=None if s.get(switch) is None else bool(s[switch]),
                   ssid=str(get("ssid") or ""), address=str(get("ip") or ""),
                   password_set=bool(get("password_set")), hidden=bool(get("hidden")),
                   **_adapter(get("ifname"), get("iface_mac"), adapters), **more)


def read_switches(facts: "Facts") -> dict:
    p = provisioning.redacted(provisioning.load_provisioning(facts.config))
    h = mgmt_ap.redacted(mgmt_ap.load_mgmt_ap(facts.config))
    adapters = provisioning_iface.wifi_adapters()
    last = get_last_result(facts.config)
    join = Join(str(last.get("kind") or ""), str(last.get("ssid") or ""),
                _time(last.get("ts"))) if last else None
    return {"provisioning": _hotspot(p, "ap_", "provisioning_enabled", adapters, join=join,
                                     grace=_count(p.get("grace_seconds"))),
            "mgmt": _hotspot(h, "mgmt_ap_", "mgmt_ap_enabled", adapters,
                             share=bool(h.get("share_internet")))}


def read_status(facts: "Facts") -> dict:
    """The services' own words. systemd is asked separately while a switch is off, because
    then service_status has no reason to ask, but the dialog wants to know."""
    status = discovery.service_status(facts.config)
    off = any(((status.get(which) or {}).get("label") or "OFF").startswith("OFF")
              for which in ("provisioning", "mgmt"))
    return {"status": status, "units": discovery.unit_states() if off else {}}


def read_clients(facts: "Facts") -> dict:
    """How many devices are on the management hotspot. Reading this needs no root."""
    h = facts.values("switches").get("mgmt") or Hotspot()
    now = (facts.values("status").get("status") or {}).get("mgmt") or {}
    adapter = str(now.get("iface") or h.adapter)
    if now.get("label") != UP or not provisioning_iface.valid_ifname(adapter):
        return {"clients": None}
    iw = shutil.which("iw") or "/usr/sbin/iw"
    said = _ask([iw, "dev", adapter, "station", "dump"])
    if not said and not _ask([iw, "dev", adapter, "info"]):
        return {"clients": None}                # nobody there, or nobody to ask?
    return {"clients": sum(line.startswith("Station ") for line in said.splitlines())}


# --------------------------------------------------------------------------- #
# scans
# --------------------------------------------------------------------------- #
_STAMP = re.compile(r"^(\d{4})-?(\d\d)-?(\d\d)[T_](\d\d)-?(\d\d)")


def _stamp(name: str) -> str:
    """When a run started, from the file's name, as sortable digits (UTC, to the minute)."""
    found = _STAMP.match(name)
    return "".join(found.groups()) if found else ""


def shortfall(stats: dict) -> str:
    """Why a run ended early or scanned nothing, as a sentence for the panel; "" for every
    other one. The engine's own reason names modules, bytes and exceptions: that is for the
    report, and so are single steps that were skipped or failed."""
    status, why = stats.get("status"), str(stats.get("status_reason") or "")
    if status == "stopped":
        return ("Stopped early: the disk is nearly full." if "free disk" in why else
                "Stopped early: memory was running low." if "free memory" in why else
                "Stopped by hand before it was done." if "operator" in why else
                "Stopped before it was done.")
    if status == "error":
        return "Cut off before it was done, maybe by a loss of power." if "cut off" in why \
            else BROKEN
    steps = stats.get("steps")
    steps = [s for s in steps if isinstance(s, dict)] if isinstance(steps, list) else []
    if not steps or any(s.get("status") == "ran" for s in steps):
        return ""
    if any(_count(s.get("assets")) for s in steps):     # it had found devices before it broke
        return BROKEN
    said = next((r for s in steps if (r := first_clause(str(s.get("reason") or "")))), "")
    return f"Nothing was scanned: {said}." if said else "Nothing was scanned."


def summary(run: dict, escalate: bool = True) -> Optional[Scan]:
    """The few values of a run that the panel shows. None for one that has not ended; one
    that lost its process never does, but the dashboard soon marks it as failed.
    Grade and counts come from the functions the dashboard and the report use."""
    if not isinstance(run, dict):
        return None
    stats = run.get("stats") if isinstance(run.get("stats"), dict) else {}
    status = stats.get("status")
    if not run.get("finished_at") and status != "error":
        return None
    graded = risk.grade_run(run, enabled=escalate)
    pairs = same_mac({ip: h["asset"] or {} for ip, h in graded["hosts"].items()})[0]
    device = {ip: ips[0] for ips in pairs for ip in ips}         # one can have two addresses
    return Scan(title=_title(run.get("workflow")), target=str(run.get("target") or ""),
                at=_time(run.get("finished_at") or run.get("started_at")),
                devices=_count(device_count(run)),
                attention=len({device.get(ip, ip) for ip, h in graded["hosts"].items() if any(
                    risk.finding_weight(f.get("severity")) >= ATTENTION for f in h["findings"])}),
                grade=str(graded["grade"]),
                severities=risk.severity_counts(run.get("findings")),
                status=status if status in ("complete", "stopped", "error") else "",
                reason=shortfall(stats))


def _runs(facts: "Facts") -> List[tuple]:
    """``[(stamp, mtime, size, path)]``, the newest first. Results pile up, and asking about
    each of a thousand files every three seconds would be most of what an idle panel does.
    So the list is kept while the folder is unchanged: whoever writes a result puts a
    finished file in its place, and that changes the folder."""
    folder, now = Path(facts.config.results_dir), facts.clock()
    rows: List[tuple] = []
    try:
        changed = folder.stat().st_mtime_ns
        if facts.listing and facts.listing[0] == changed and now - facts.listing[1] < RELIST_S:
            return facts.listing[2]
        for path in folder.glob("*.json"):
            try:
                info = path.stat()
            except OSError:
                continue                        # deleted a moment ago
            rows.append((_stamp(path.name), info.st_mtime_ns, info.st_size, path))
    except OSError:
        return []
    rows.sort(reverse=True)
    facts.listing = (changed, now, rows)
    return rows


def _last_scan(facts: "Facts", running_since: Optional[datetime]) -> Optional[Scan]:
    """The newest run that has ended. Its file can be megabytes, so it is read once and
    remembered; the one of the scan that is running now is not among them."""
    before = running_since.astimezone(timezone.utc).strftime("%Y%m%d%H%M") if running_since \
        else ""
    seen = facts.runs_seen
    for stamp, mtime, size, path in _runs(facts)[:50]:
        if before and stamp >= before:
            continue
        key = (path.name, mtime, size)
        if key not in seen:
            try:
                run = json.loads(path.read_bytes())
                seen[key] = None if is_recheck(run) else summary(
                    run, bool(facts.config.correlate_risk_escalation))
            except (OSError, ValueError, TypeError, KeyError, AttributeError,
                    RecursionError) as e:
                log.warning("a scan result cannot be read (%s): %s", type(e).__name__, path.name)
                seen[key] = None
            while len(seen) > 60:
                seen.pop(next(iter(seen)))
        if seen[key] is not None:
            return seen[key]
    return None


def read_scan(facts: "Facts") -> dict:
    now, running = active_run(facts.config), None
    if now:
        from display.facts_scan import progress     # here: it needs this module
        since = _time(now.get("started_at"))
        running = Running(_title(now.get("workflow")), str(now.get("target") or ""), since,
                          bool(now.get("stop_requested")), str(now.get("started_at") or ""),
                          **progress(facts, now, since))
    return {"running": running, "scan": _last_scan(facts, running.since if running else None)}


def read_target(facts: "Facts") -> dict:
    """What a quick scan would look at: the command line's own answer for a scan without a
    target, "" when it has none (it then says why, once it is asked to start). It can only
    change with the network, and may have to look up a name, so it is seldom asked."""
    here, now = facts.values("network"), facts.clock()
    if facts.aim is None or facts.aim[0] != here or now - facts.aim[1] >= AIM_S:
        from core.cli import _default_target    # here: it brings half of the engine along
        try:
            target = str(_default_target(facts.config) or "")
        except ValueError:
            target = ""
        facts.aim = (here, now, target)
    return {"target": facts.aim[2]}


# --------------------------------------------------------------------------- #
# the Pi itself
# --------------------------------------------------------------------------- #
def read_name(facts: "Facts") -> dict:
    """What the owner calls this Pi in the dashboard's list of devices, "" without a name."""
    return {"name": device_names.load(facts.config).get("self", "")}


def _share(percent) -> Optional[float]:
    return None if percent is None else round(min(1.0, max(0.0, percent / 100)), 2)


def read_health(facts: "Facts") -> dict:
    """Rounded to what the page shows, so that a picture is drawn only for a change that
    can be seen."""
    r = read_resources(root=str(facts.config.root), cpu_interval=0)
    try:
        up = int(float(Path("/proc/uptime").read_text(encoding="ascii").split()[0])) // 60 * 60
    except (OSError, ValueError, IndexError):
        up = None
    try:
        free = shutil.disk_usage(facts.config.root).free // 10**8 * 10**8
    except OSError:
        free = None
    temp, load = r["temp_c"], r["load1"]
    return {"temperature": None if temp is None else float(round(temp)),
            "load": None if load is None else round(load, 1), "cpus": int(r["cpu_count"] or 1),
            "memory": _share(r["mem_percent"]), "disk": _share(r["disk_percent"]),
            "disk_free": free, "uptime": up}


def read_power(facts: "Facts") -> dict:
    """What the firmware says about the supply, and whether the dashboard's service runs."""
    tool = shutil.which("vcgencmd")
    found = re.search(r"throttled=0x([0-9a-fA-F]+)", _ask([tool, "get_throttled"]) if tool else "")
    return {"throttled": int(found.group(1), 16) if found else None,
            "dashboard": _ask(["systemctl", "is-active", DASHBOARD_UNIT]).strip()}


# --------------------------------------------------------------------------- #
# the background thread
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Source:
    name: str
    read: Callable[["Facts"], dict]
    every: float                                # seconds between two looks
    asleep: float                               # ... while the idle screen is up
    pages: Tuple[str, ...] = ()                 # the pages that show it
    # ... while one of those is open; a function when that depends on what is seen there
    open: Union[float, Callable[["Facts"], float]] = 0.0
    late: bool = False                          # may take seconds: the first picture does not
                                                # wait for it, and Model.late names it till then
    direct: bool = False                        # its values are fields of the model
    # what it already has: shown as soon as one of its pages opens, and then it is read again
    at_once: Optional[Callable[["Facts"], dict]] = None


SOURCES = (
    Source("network", read_network, 5, 30),
    Source("name", read_name, 10, 60),
    Source("switches", read_switches, 3, 15),
    Source("scan", read_scan, 3, 10),
    Source("target", read_target, 5, 60),
    Source("status", read_status, 30, 60, ("provisioning", "hotspot"), 5),
    Source("clients", read_clients, 30, 60, ("hotspot",), 5),
    Source("health", read_health, 30, 60, ("system",), 5),
    Source("power", read_power, 30, 60, ("system", "supply"), 10),
)


def all_sources() -> Tuple[Source, ...]:
    """Those above and the ones in ``facts_*.py``. The slow ones come last. A file that cannot
    be loaded costs what it knows."""
    out = list(SOURCES)
    for info in pkgutil.iter_modules(display.__path__):
        if info.name.startswith("facts_"):
            try:
                out += importlib.import_module(f"display.{info.name}").SOURCES
            except Exception as e:  # noqa: BLE001 - the other data still comes
                log.error("the file %s.py cannot be loaded (%s: %s)", info.name,
                          type(e).__name__, e)
    return tuple(sorted(out, key=lambda s: s.late))


@dataclass
class _State:
    values: dict = field(default_factory=dict)
    due: float = 0.0
    failed: str = ""                            # the kind of error, "" when it worked


class Facts:
    """The newest :class:`Model`, kept up to date by a thread between :meth:`start` and
    :meth:`stop`. ``notify`` is called, on that thread, whenever it changed."""

    def __init__(self, config, *, notify: Callable[[], None] = lambda: None,
                 clock: Callable[[], float] = time.monotonic,
                 sources: Optional[Sequence[Source]] = None) -> None:
        self.config, self.notify, self.clock = config, notify, clock
        self.runs_seen: Dict[tuple, Optional[Scan]] = {}        # by (name, mtime, size)
        self.listing: Optional[tuple] = None                    # see _runs
        self.aim: Optional[tuple] = None                        # see read_target
        self.cache: Dict[str, object] = {}      # for the sources in other files, by their names
        self._sources = tuple(sources) if sources is not None else all_sources()
        self._state = {s.name: _State() for s in self._sources}
        self._lock = threading.Lock()           # for _state and _model
        self._reading = threading.Lock()        # one reader at a time
        self._model = Model()
        self._page, self._asleep = "", False
        self._hurry = False                     # the services' words are out of date
        self._soon: set = set()                 # see soon()
        self._wake, self._ended = threading.Event(), threading.Event()
        self._thread: Optional[threading.Thread] = None

    def model(self) -> Model:
        with self._lock:
            return self._model

    def values(self, name: str) -> dict:
        """What another source read last."""
        with self._lock:
            return self._state[name].values if name in self._state else {}

    # --- the thread -------------------------------------------------------
    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="panel-facts", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._ended.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout=2)

    def _loop(self) -> None:
        while not self._ended.is_set():
            self._wake.clear()
            self.read_due()
            self._wake.wait(self.idle_time())

    # --- what is read when --------------------------------------------------
    @property
    def page(self) -> str:
        """The page that is open, "" while the idle screen is up."""
        return self._page

    def look_at(self, page: str, asleep: bool = False) -> None:
        """Say which page is open, so that what it shows is read more often."""
        if (page, asleep) != (self._page, self._asleep):
            self._page, self._asleep = page, asleep
            for source in self._sources:
                if source.at_once and page in source.pages:
                    self._show(source.name, source.at_once(self))
                    self.soon(source.name)
            self._wake.set()

    def _show(self, name: str, values: dict) -> None:
        with self._lock:
            if self._state[name].due:           # it was read before
                self._state[name].values = values
                self._model = self._build()

    def _period(self, source: Source) -> float:
        if source.name == "status" and self._hurry:
            return 1.0
        if self._asleep:
            return source.asleep
        if self._page not in source.pages:
            return source.every
        return source.open(self) if callable(source.open) else source.open

    def _next(self, source: Source) -> float:
        """When it is due. ``due`` holds the time of the last look."""
        state = self._state[source.name]
        if not state.due or source.name in self._soon:
            return 0.0
        return state.due + self._period(source)

    def soon(self, name: str) -> None:
        """Read this one next: what it has read is out of date."""
        self._soon.add(name)

    def idle_time(self) -> float:
        now = self.clock()
        return min((max(0.05, self._next(s) - now) for s in self._sources), default=60.0)

    def read_due(self) -> None:
        now = self.clock()
        due = [s for s in self._sources if self._next(s) <= now]
        quick = [s.name for s in due if not s.late]
        # the services speak about the switches, so the two are read together
        self.refresh(*quick, *(["switches"] if "status" in quick else []))
        for source in due:                      # each shows as soon as it is there
            if source.late and not self._ended.is_set():
                self.refresh(source.name)

    def refresh(self, *names: str) -> None:
        """Read these sources now, in the calling thread, and publish them together."""
        with self._reading:
            for source in self._sources:
                if source.name in names:
                    self._read(source)
            changed = self._publish()
        if changed:
            self.notify()

    def _read(self, source: Source) -> None:
        state = self._state[source.name]
        self._soon.discard(source.name)
        try:
            values, failed = source.read(self), ""
        except Exception as e:  # noqa: BLE001 - one bad source must not stop the others
            values, failed = {}, type(e).__name__
            if failed != state.failed:
                log.error("reading the %s data failed (it is tried again): %s", source.name,
                          failed, exc_info=True)
        with self._lock:
            state.values, state.failed = values, failed
            state.due = self.clock() or 1e-9

    def _publish(self) -> bool:
        with self._lock:
            new = self._build()
            changed = new != self._model
            self._model = new
        return changed

    # --- putting the model together -------------------------------------------
    def _build(self) -> Model:
        self._hurry = False
        v = {name: state.values for name, state in self._state.items()}
        get = lambda name: v.get(name, {})                                  # noqa: E731
        network, switches, health = get("network"), get("switches"), get("health")
        status = get("status").get("status") or {}
        hotspots = {which: self._with_status(switches.get(which) or Hotspot(), which,
                                             status.get(which) or {})
                    for which in ("provisioning", "mgmt")}
        hotspots["mgmt"] = replace(hotspots["mgmt"], clients=get("clients").get("clients")
                                   if hotspots["mgmt"].up else None)
        power = get("power")
        direct = {k: value for s in self._sources if s.direct for k, value in get(s.name).items()}
        return Model(
            address=network.get("address", ""), interface=network.get("interface", ""),
            online=network.get("online", False), units=get("status").get("units") or {},
            scan=get("scan").get("scan"), running=get("scan").get("running"),
            system=System(addresses=network.get("addresses", ()),
                          throttled=power.get("throttled"),
                          dashboard=power.get("dashboard", ""), **health),
            name=get("name").get("name", ""), target=get("target").get("target", ""),
            ready=all(self._state[s.name].due for s in self._sources if not s.late),
            late=tuple(s.name for s in self._sources if s.late and not self._state[s.name].due),
            failed=tuple(sorted(n for n, s in self._state.items() if s.failed)),
            **hotspots, **direct)

    def _with_status(self, h: Hotspot, which: str, status: dict) -> Hotspot:
        """Add the service's words, unless they are about the switch's former position:
        the settings are read every few seconds, the services only now and then."""
        if h.on is None:
            return h
        label = str(status.get("label") or ("ON, STATE UNKNOWN" if h.on else "OFF"))
        if h.on == label.startswith("OFF"):
            self._hurry = True
            return h
        level = str(status.get("level") or ("warn" if h.on else "off"))
        return replace(h, label=label, level=level, iface=str(status.get("iface") or ""),
                       notes=tuple(str(n) for n in status.get("notes") or ()))
