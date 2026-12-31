# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Baseline + change detection: what is different from the last comparable run.

This module is the ONE change engine. ``run_baseline`` is the terminal, offline pass
that writes the differences into a run as *change* findings; ``reporting.history``
builds the report's "n new, n resolved" line from the same functions, so the two can
not disagree. Everything but ``run_baseline`` is pure (run dicts in, dicts out).

What makes a difference worth reporting:

* **A comparable run.** Same workflow and target, and it finished. A run that was
  stopped, crashed or never got as far as recording anything is passed over
  (:func:`select_previous`). When the port selection or the scope differed, the
  comparison says so (``notes``).
* **Not seen is not gone.** "Did not respond", "closed" and "resolved" are said only when
  THIS run demonstrably looked at that address, port or check. Otherwise it is "not
  checked". What a run looked at is read from its own record (:class:`RunRecord`): how far the
  scan got, which steps ran, and the notes in which a module says what it left out.
* **Not seen before is not new.** The same proof is asked of the earlier run; without it
  something is "first checked". What the previous run did not get to (a host that was
  asleep, a port scan that gave up) is held against the newest run before it that did, so
  a known exposure is not announced again after every run that missed it. A run without CVE
  data did not look for CVEs, and one without an ear for 5 GHz not for a network there.
* **Hosts are IP hosts.** Wi-Fi stations and sensors come and go; they are never a
  "new host". A device is recognised by its MAC when its address changed.
* **A finding is identified by what it is about** (:func:`finding_key`), including its
  CVE, signature, script or template, so a second CVE on a service is a new finding.

Change findings are emitted at **info** severity so they are grade-neutral (the
underlying vuln/chain findings already count). A structured summary is left in the
store scratch space under ``baseline`` for the alerting pass, and a short form is saved
with the run as ``stats["changes"]``.

Failure-isolated by its caller; never re-triggers anything.
"""
from __future__ import annotations

import dataclasses
import ipaddress
import logging
import re
from datetime import datetime
from functools import cached_property, lru_cache
from itertools import islice
from typing import (Callable, Dict, FrozenSet, Iterable, Iterator, List, NamedTuple, Optional,
                    Sequence, Set, Tuple)

from core import bands, device_match, device_names, vantage
from core.enrichment import recorded_parts_off
from core.findings import finding_class as _class
from core.findings import is_about_this_network
from core.radio.files import number
from core.schema import (NO_TIME, SEVERITY_RANK, Severity, coerce_severity, host_assets, is_up,
                         run_bounds, run_networks, run_order, utcnow_iso)
from core.vuln.version import is_vague

log = logging.getLogger("sentinel.baseline")

# A change type lists at most this many findings; the rest are named in one more.
MAX_ROWS = 40
# How many older runs are read, at most, for what the previous one did not get to.
LOOK_BACK = 60
# stats["changes"] names this many findings of a group; its counts are always exact.
MAX_KEYS = 100
# Client-side port numbers start here (Linux 32768, IANA 49152). Overheard in traffic
# they are the caller's end of a connection, not a service.
EPHEMERAL_FROM = 32768

_VULN_TYPES = {"vuln", "vuln_confirmed", "nse_vuln"}
# About a CVE another finding already reports: identified, but not a second exposure.
_CVE_NOTES = {"exploit_available", "vuln_rollup"}
# Modules that report EVENTS they overhear. Silence in the next run proves nothing.
_EVENT_MODULES = frozenset({"blue.ids_monitor", "blue.passive_intel",
                            "blue.capture_tshark", "blue.dns_monitor",
                            "blue.kismet_monitor", "blue.esp_sensor",
                            # the radio features: what was on the air at that time
                            "blue.radio_guard", "blue.roll_call", "blue.side_doors",
                            "blue.ear_check", "blue.jam_check", "blue.reach_test",
                            "ml.air_recogniser",
                            "blue.tripwire"})             # what devices did at that time
_PASSIVE_SOURCES = frozenset({"passive_intel", "ids_monitor", "kismet", "capture"})
_RECON = "red.recon_nmap"
_MATCHER = "blue.vuln_match"
_VERIFIER = "red.cve_verify"
# Follow-up tasks of these cover one port; of any other module, the whole host.
_PER_PORT = frozenset({"red.detect", _MATCHER, _VERIFIER})
# About a radio of an own device that is not in the network (blue.side_doors); the tag
# own_device:<mac> names the device.
_SIDE_DOORS = frozenset({"own_device_hotspot"})
# What the list of Wi-Fi networks shows as long as a finding about one of them holds.
_WEAK_WIFI = {"wifi_open": "OPEN", "wifi_wep": "WEP", "wifi_wps": "wps"}

_PORT_RE = re.compile(r"(?<!\d)(\d{1,5})/(tcp|udp|sctp)", re.IGNORECASE)
_SCRIPT_RE = re.compile(r"^nmap --script (\S+)")
_TEMPLATE_RE = re.compile(r"^nuclei id=(\S+)")
_WEIRD_RE = re.compile(r"^weird=(\S+)")
_CLEARTEXT = frozenset({"ftp", "http", "telnet", "pop3", "imap", "smtp", "snmp"})


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _list(v) -> list:
    return list(v) if isinstance(v, (list, tuple, set)) else []


def _rows(v) -> List[dict]:
    return [r for r in _list(v) if isinstance(r, dict)]


def _int(v) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _findings(run: dict) -> List[dict]:
    """The findings of a run; one whose tags are damaged has none."""
    return [f if isinstance(f.get("tags"), (list, type(None))) else {**f, "tags": []}
            for f in _rows(run.get("findings"))]


def _tags(f: dict) -> List[str]:
    return [str(t) for t in _list(f.get("tags"))]


def _tag_value(f: dict, prefix: str) -> str:
    return next((t[len(prefix):] for t in _tags(f) if t.startswith(prefix)), "")


def _mac(value) -> str:
    return str(value or "").strip().lower().replace("-", ":")


@lru_cache(maxsize=4096)
def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip())
        return True
    except ValueError:
        return False


def _channel(radio: dict) -> int:
    """The Wi-Fi channel an asset was heard on, 0 when it is not recorded. Kismet writes the
    width behind the number ("36HT80")."""
    found = re.match(r"\d{1,3}(?!\d)", str(radio.get("channel") or "").strip())
    return int(found.group()) if found else 0


def _ip_order(value) -> tuple:
    try:
        ip = ipaddress.ip_address(str(value).strip())
        return (0, ip.version, int(ip), "")
    except ValueError:
        return (1, 0, 0, str(value))


# --------------------------------------------------------------------------- #
# identity of a finding
# --------------------------------------------------------------------------- #
def _port_of(f: dict) -> str:
    """The port a finding is about: '443', '53/udp', or '' when it names none."""
    if str(f.get("module", "")) in _EVENT_MODULES:
        return ""             # overheard: usually the client's port, new every time
    for text in (f.get("title", ""), f.get("evidence", "")):
        m = _PORT_RE.search(str(text))
        if m:
            proto = m.group(2).lower()
            return m.group(1) if proto == "tcp" else f"{m.group(1)}/{proto}"
    port = _tag_value(f, "port:")
    return port if port.isdigit() else ""


def _service_of(f: dict) -> Optional[Tuple[int, str]]:
    """(port, proto) a finding is about, or None."""
    number, _, proto = _port_of(f).partition("/")
    return (int(number), proto or "tcp") if number else None


def _cve_of(f: dict) -> str:
    return _tag_value(f, "cve:").strip().upper()


def _signature(f: dict) -> str:
    """What tells two findings of one type on one service apart: the CVE, IDS
    signature, name, script or template. Never a version or free text."""
    if _is_chain(f):
        return ""
    evidence = str(f.get("evidence", ""))
    script = _SCRIPT_RE.search(evidence)
    if script:                             # its CVEs are what it found, not what it is
        return script.group(1)
    cve = _cve_of(f)
    if cve:
        return cve
    for prefix in ("sid:", "vhost:", "host:"):
        value = _tag_value(f, prefix)
        if value:
            return prefix + value.lower()
    for pattern in (_TEMPLATE_RE, _WEIRD_RE):
        m = pattern.search(evidence)
        if m:
            return m.group(1)
    if str(f.get("module", "")) == "blue.capture_tshark":      # which cleartext protocol
        return next((t for t in _tags(f) if t in _CLEARTEXT), "")
    return ""


def finding_key(f: dict, target: Optional[str] = None) -> str:
    """Stable identity for diffing: module|type|target|port|signature. Version strings
    and evidence text are left out, so an upgraded service is the same finding.
    ``target`` overrides the finding's own (a device that changed its address)."""
    # Recon and the script step run the same nmap scripts; whichever came first reports it.
    module = "red.nse_enum" if f.get("type") == "nse_vuln" else str(f.get("module", ""))
    return "|".join([
        module, str(f.get("type", "")),
        str(f.get("target", "")) if target is None else target,
        _port_of(f), _signature(f)])


def _is_vuln(f: dict) -> bool:
    ftype = str(f.get("type", ""))
    if ftype in _VULN_TYPES:
        return True
    # A status note about CVE matching is tagged "vuln" as well; it is not one.
    return "vuln" in _tags(f) and ftype not in _CVE_NOTES and _class(f) == "security"


def _vuln_id(f: dict, target: str) -> tuple:
    """One vulnerability however many modules report it; without a CVE, its own key."""
    cve = _cve_of(f)
    return (target, _port_of(f), cve) if cve else (finding_key(f, target),)


def _is_kev(f: dict) -> bool:
    return "kev" in _tags(f)


def _is_severe(f: dict) -> bool:
    return str(f.get("severity", "")).lower() in ("high", "critical")


def _is_chain(f: dict) -> bool:
    return "chain" in _tags(f)


def is_derived(f: dict) -> bool:
    """Concluded from other findings, so it comes and goes with those."""
    return _is_chain(f) or f.get("type") in ("exploit_available", "vuln_confirmed")


# --------------------------------------------------------------------------- #
# which run to compare with
# --------------------------------------------------------------------------- #
# What a host that answered leaves behind, whatever kind of scan found it.
_TRACES = ("mac", "open_ports", "ports", "hostname", "os_guess", "vendor", "discovered_by",
           "extra", "scripts", "device_reasoning")
_BLANKET = 64                   # fewer addresses than this are never a blanket "up"


def _recorded_hosts(run: dict) -> Tuple[Dict[str, dict], Set[str]]:
    """``(hosts, unproven)``. A host the run calls alive is there. The one exception are
    scans from before v5 which, told not to ping, called every address up. There, one of
    which nothing else is known is `unproven`, neither there nor gone: when the run saw the
    hardware addresses of other hosts, or when most of the network is like that."""
    hosts = {str(a["ip"]).strip(): a for a in host_assets(run)
             if isinstance(a, dict) and (is_up(a) or "alive" not in a)}
    stats = _dict(run.get("stats"))
    if stats.get("recon") or stats.get("discovery"):
        return hosts, set()                      # v5 calls nothing up without an answer
    bare = {ip for ip, a in hosts.items() if not any(a.get(k) for k in _TRACES)}
    ghosts = bool(bare) and any(a.get("mac") for a in hosts.values())
    if len(bare) >= _BLANKET:
        size = sum(n.num_addresses for n in ipaddress.collapse_addresses(
            n for n in run_networks({"target": run.get("target")}) if n.version == 4))
        ghosts = ghosts or 4 * len(bare) >= 3 * size > 0
    return ({ip: a for ip, a in hosts.items() if ip not in bare}, bare) if ghosts \
        else (hosts, set())


def present_hosts(run: dict) -> Dict[str, dict]:
    """ip -> asset for every IP host this run saw, inside its own network. These are the
    hosts ``core.schema.host_counts`` counts as up; only addresses that a scan from before
    v5 called up without a trace of a device are left out."""
    return _recorded_hosts(run)[0]


def unusable_reason(run: dict) -> str:
    """Why a run must not serve as a baseline ('' when it may): it did not finish, was
    stopped, or its host scan failed."""
    if not run.get("finished_at"):
        return "it did not finish"
    status = str(_dict(run.get("stats")).get("status") or "").lower()
    if status in ("stopped", "error"):
        return "it was stopped early" if status == "stopped" else "it ended with an error"
    findings = _findings(run)
    if any(f.get("module") == "orchestrator" and "stopped" in _tags(f) for f in findings):
        return "it was stopped early"
    if any(f.get("module") == _RECON and f.get("type") == "module_error" for f in findings) \
            and not any(a.get("open_ports") or a.get("ports")
                        for a in present_hosts(run).values()):
        return "its host scan failed"
    return ""


def _is_empty(run: dict) -> bool:
    """Finished, but recorded nothing a later run could be compared with."""
    return not present_hosts(run) and not any(
        _class(f) not in ("notice", "change") for f in _findings(run))


def comparable(current: dict, other: dict) -> bool:
    """Is `other` an earlier run of the same workflow and target? It takes only the fields
    a result file begins with, so a file need not be read in full to be ruled out."""
    return (other.get("workflow") == current.get("workflow")
            and str(other.get("target") or "") == str(current.get("target") or "")
            and other.get("run_id") != current.get("run_id")
            and run_order(other) < run_order(current))


def _passed_over(run: dict) -> str:
    """Why a comparison takes no notice of an earlier run ('' when it does)."""
    return ("its start time is unknown" if run_order(run)[0] == NO_TIME
            else unusable_reason(run))


def pick_previous(current: dict, earlier: Iterator[dict]) -> Tuple[Optional[dict], List[dict]]:
    """:func:`select_previous` over runs that are already comparable and in order, newest
    first. It takes no more of them than it needs."""
    want_hosts = bool(present_hosts(current))
    fallback = None
    passed: List[dict] = []
    passed_before_fallback: List[dict] = []
    for run in earlier:
        reason = _passed_over(run)
        if not reason and (_is_empty(run) or (want_hosts and run.get("assets")
                                              and not present_hosts(run))):
            reason = "it recorded no hosts"
            if fallback is None:
                fallback, passed_before_fallback = run, list(passed)
        if not reason:
            return run, passed
        passed.append({"run_id": str(run.get("run_id") or ""), "reason": reason})
    return (fallback, passed_before_fallback) if fallback is not None else (None, passed)


def select_previous(current: dict, runs: Iterable[dict]) -> Tuple[Optional[dict], List[dict]]:
    """``(run, passed_over)``: the newest usable run of the same workflow and target
    that started before `current`, and the newer ones that were passed over, newest
    first, as ``{"run_id", "reason"}``. A run that finished but recorded nothing is
    only returned when there is nothing better."""
    return pick_previous(current, iter(sorted(
        (r for r in runs if isinstance(r, dict) and comparable(current, r)),
        key=run_order, reverse=True)))


# --------------------------------------------------------------------------- #
# what one run looked at
# --------------------------------------------------------------------------- #
def open_services(asset: dict, confirmed: Iterable[Tuple[int, str]] = ()
                  ) -> Dict[Tuple[int, str], dict]:
    """(port, proto) -> record of an asset's open ports. ``_passive`` marks a port that
    was only overheard; overheard client-side ports are left out. ``confirmed``: ports that
    a scan is known to have found open, whatever their record looks like."""
    overheard = str(_dict(asset.get("extra")).get("observed_by", "")) in _PASSIVE_SOURCES
    out: Dict[Tuple[int, str], dict] = {}
    numbers = set()
    for p in _rows(asset.get("ports")):
        if not _int(p.get("port")):
            continue
        numbers.add(_int(p["port"]))
        if str(p.get("state") or "open").lower() == "open":
            # Recon records how it knows the service, and a banner where nobody heard the
            # port before it; the passive modules record neither.
            key = (_int(p["port"]), str(p.get("proto") or "tcp").lower())
            out[key] = {**p, "_passive": overheard and key not in confirmed
                        and "banner" not in p and "method" not in p}
    for port in map(_int, _list(asset.get("open_ports"))):
        if port and port not in numbers:
            out[(port, "tcp")] = {"port": port, "_passive": overheard
                                  and (port, "tcp") not in confirmed}
    return {k: p for k, p in out.items()
            if not (p["_passive"] and k[0] >= EPHEMERAL_FROM)}


def _only_overheard(asset: dict) -> bool:
    """It never answered a probe, so its silence is not a change."""
    found = _list(asset.get("discovered_by"))
    if found:
        return set(map(str, found)) == {"passive"}
    return (str(_dict(asset.get("extra")).get("observed_by", "")) in _PASSIVE_SOURCES
            and not any("banner" in p or "method" in p for p in _rows(asset.get("ports"))))


@lru_cache(maxsize=1)
def _first_tier() -> FrozenSet[int]:
    """The TCP ports a sweep starts with. They are checked on every host, also where the
    rest of a long port list is not."""
    from core.portsets import expand, priority_tcp
    return frozenset(expand(priority_tcp()))


class _PortScope:
    """The TCP ports a run's port scan covered, from the record recon leaves in
    ``stats["recon"]``. Runs from before that record existed are simply unknown."""

    def __init__(self, recon: dict) -> None:
        self.text = str(recon.get("ports") or "")
        self._recorded = bool(recon) and "hosts_port_scanned" in recon
        self._scanned = _int(recon.get("hosts_port_scanned")) > 0
        techniques = [str(t) for t in _list(recon.get("techniques"))]
        self._tcp = not techniques or any(t in ("SYN", "connect") for t in techniques)
        self._udp = "UDP" in techniques
        self._all, self._exact = False, False
        self._ports: set = set()             # certainly covered
        self._maybe: set = set()             # covered on a local network only
        text = self.text.strip()
        m = re.fullmatch(r"top-(\d+) ports", text)
        if text.startswith("all "):
            self._all = True
        elif m:
            from core.portsets import IOT_TCP, top_tcp
            n = int(m.group(1))
            self._ports = set(top_tcp(min(n, 1000)))
            # A sweep of the local network adds the IoT ports to a short list.
            self._maybe = set(IOT_TCP) - self._ports
            self._exact = n <= 1000
        elif text.startswith("ports ") and re.fullmatch(r"[\d,\s-]+", text[6:]):
            from core.portsets import expand
            self._ports, self._exact = set(expand(text[6:])), True

    @property
    def size(self) -> int:
        """How many ports, for comparing two runs; 0 = not recorded."""
        if not (self._recorded and self._scanned):
            return 0
        if self._all:
            return 65535
        m = re.match(r"(?:top-)?(\d+) ", self.text)
        return int(m.group(1)) if m else len(self._ports)

    def covers(self, port: int, proto: str) -> Optional[bool]:
        """True / False, or None when the run does not say."""
        if not self._recorded:
            return None
        if not self._scanned:
            return False
        if proto != "tcp":
            return None if proto == "udp" and self._udp else False
        if not self._tcp:
            return False
        if self._all or port in self._ports:
            return True
        return False if self._exact and port not in self._maybe else None


# A note of one of these types, or a status note with one of these tags, is about work that
# was due and was not done.
_GAP_TYPES = frozenset({"skipped", "module_error", "scan_timeout"})
_GAP_TAGS = frozenset({"skipped", "budget", "timeout", "incomplete", "stop", "error"})
_PAIR_RE = re.compile(r"(?<![\w.:-])(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})(?!\d)")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_NSE_CATEGORIES = frozenset({"auth", "broadcast", "brute", "default", "discovery", "dos",
                             "exploit", "external", "fuzzer", "intrusive", "malware", "safe",
                             "version", "vuln"})


class _Gap(NamedTuple):
    """Something a module says it did not check. An empty field means: all of them."""
    host: str = ""
    port: str = ""
    names: FrozenSet[str] = frozenset()        # which scripts, templates or CVEs

    def covers(self, host: str, port: str, names: FrozenSet[str]) -> bool:
        """`host` and `port` may be "" as well: then any of them will do."""
        return ((not self.host or not host or self.host == host)
                and (not self.port or not port or self.port == port)
                and (not self.names or bool(self.names & names)))


def _gaps_in(note: dict) -> List[_Gap]:
    """What a module's own note says it did not check. The hosts and ports are read from
    where the plugins write them: the target, "443/tcp" in the title or evidence, or a
    list of address:port in the evidence. A list that was cut short, and a note about the
    run as a whole, stand for everything."""
    ftype, tags = str(note.get("type", "")), set(_tags(note))
    title, evidence = str(note.get("title", "")), str(note.get("evidence", ""))
    hosts = [t for t in str(note.get("target", "")).split() if _is_ip(t)]
    names: FrozenSet[str] = frozenset()
    if "vuln-undecided" in tags:                       # CVEs this version does not settle
        if " more" not in evidence:
            names = frozenset(c.upper() for c in _CVE_RE.findall(evidence))
    elif "exploit-lookup" in tags:                     # the lookup, not the test of a CVE
        names = frozenset(f"exploit_available {c.upper()}" for c in _CVE_RE.findall(evidence))
    elif title == "NSE vulnerability check not done":  # one script, named first
        names = frozenset(str(note.get("detail", "")).split()[:1])
    elif "detect" in tags and "not checked: " in evidence:                # only these templates
        names = frozenset(evidence.partition("not checked: ")[2].split(", "))
    elif ftype not in _GAP_TYPES and "skipped" not in tags \
            and not (ftype == "refused" and "orchestrator" in tags) \
            and (ftype != "module_status" or note.get("module") == _RECON      # see RunRecord
                 or not (tags & _GAP_TAGS or (hosts and "coverage" in tags))):
        return []
    if {"trigger", "skipped"} <= tags:
        return [_Gap(names=names)]                     # its tool is missing: for every host
    pairs = _PAIR_RE.findall(evidence)
    if pairs and "..." not in evidence:
        return [_Gap(host, port, names) for host, port in pairs]
    ports = {m.group(1) for text in (title, evidence) for m in _PORT_RE.finditer(text)}
    return [_Gap(host, port, names) for host in hosts or [""] for port in ports or [""]]


class RunRecord:
    """A run, digested once for comparing: what it saw, and what it demonstrably looked at.

    The answers have three values. True needs proof. False is what the run itself says:
    it was not looked at. None: the run does not say (most runs from before v5)."""

    def __init__(self, run: dict) -> None:
        self.run = run
        self.stats = _dict(run.get("stats"))
        self.recon = _dict(self.stats.get("recon"))
        self.discovery = _dict(self.stats.get("discovery"))
        self.findings = _findings(run)
        self.networks = run_networks(run)
        self.hosts, self._unproven = _recorded_hosts(run)
        self.scope = _PortScope(self.recon)
        # everything that is not an IP host: BSSIDs, station MACs, sensors
        self.others = {str(a.get("ip")).lower(): a for a in _rows(run.get("assets"))
                       if a.get("ip") and str(a.get("kind") or "host") != "host"}
        # addresses the scan leaves out on purpose, the appliance's own among them
        self.left_out = {str(ip) for part in (
            self.recon.get("excluded"), _dict(self.stats.get("network")).get("scanner_ips"))
            for ip in _list(part)}
        self._services: Dict[str, dict] = {}
        self._scans: Dict[str, Tuple[str, str]] = {}
        self._gaps: Dict[str, List[_Gap]] = {}
        self._modules: Dict[str, List[dict]] = {}
        for f in self.findings:
            self._modules.setdefault(str(f.get("module", "")), []).append(f)

    # --- its findings ----------------------------------------------------------
    @cached_property
    def diffable(self) -> List[dict]:
        """The findings a comparison is about: those the report counts, without the line that
        only counts further CVEs. The neighbours' networks come and go, and so do the notes of
        the sensor board and what the own access point does itself: a router sends messages
        that look like an attack every day, one day more of them than the other."""
        return [f for f in self.findings if f.get("type") != "vuln_rollup"
                and is_about_this_network(f) and not (
                    f.get("module") == "blue.esp_sensor"
                    and (coerce_severity(f.get("severity")) == Severity.INFO
                         or "deauth:own" in _tags(f)))]

    @cached_property
    def keys(self) -> Set[str]:
        return {finding_key(f) for f in self.diffable}

    @cached_property
    def targets(self) -> Set[str]:
        return {str(f.get("target", "")) for f in self.diffable}

    @cached_property
    def vulns(self) -> Dict[tuple, bool]:
        """vulnerability -> is it on the list of known exploited ones?"""
        out: Dict[tuple, bool] = {}
        for f in self.findings:
            if _is_vuln(f):
                vid = _vuln_id(f, str(f.get("target", "")))
                out[vid] = out.get(vid, False) or _is_kev(f)
        return out

    # --- devices ---------------------------------------------------------------
    @cached_property
    def shared_macs(self) -> Set[str]:
        return _shared_macs(self.hosts)

    @cached_property
    def moved_macs(self) -> Set[str]:
        """The shared MACs that are one device each, whose address changed during the run."""
        return {_mac(self.hosts[ip].get("mac")) for ip in _second_addresses(self.hosts, {})}

    @cached_property
    def by_mac(self) -> Dict[str, str]:
        return {_mac(a.get("mac")): ip for ip, a in self.hosts.items() if _mac(a.get("mac"))}

    # --- the search for hosts --------------------------------------------------
    @cached_property
    def looked_for_hosts(self) -> bool:
        """Did a search for hosts take place, and run to its end?"""
        if unusable_reason(self.run) or self.recon.get("stopped"):
            return False
        if _list(self.discovery.get("rounds")) or _int(self.recon.get("hosts_alive")) > 0 \
                or {"discovery", "port_sweep"} & set(_dict(self.recon.get("stages"))):
            return True
        if self.steps:
            return self.steps.get(_RECON) == "ran" and not self.recon \
                and not any(g.host == "" for g in self.gaps(_RECON))
        return any(not _only_overheard(a) for a in self.hosts.values())

    @cached_property
    def _bounds(self):
        return run_bounds(self.run)

    @cached_property
    def _unsearched(self) -> list:
        """The networks where recon says its search failed (it lists 20 at most), and the
        parts of a large one that it did not get to."""
        failed = [str(f.get("evidence", "")).partition("=")[2].split(",")
                  for f in self._modules.get(_RECON, ())
                  if str(f.get("evidence", "")).startswith("discovery_failed=")]
        specs = [s for part in failed for s in part if s]
        if len(specs) >= 20:
            return [ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0")]
        specs += map(str, _list(self.discovery.get("unasked")))
        return run_networks({"target": ",".join(specs)})

    def searched(self, ip: str) -> bool:
        """Did this run look for a device at `ip`, so that finding none means something?"""
        if ip in self.left_out or ip in self._unproven or self._bounds.place(ip) != "host":
            return False
        if any(str(k.get("ip") or "") == ip for k in self.unanswered):
            return True
        return self.looked_for_hosts and not any(
            ipaddress.ip_address(ip) in n for n in self._unsearched)

    @cached_property
    def unanswered(self) -> List[dict]:
        """Devices known from earlier runs that this one probed directly, in vain."""
        return _rows(self.discovery.get("known_unresponsive"))

    @cached_property
    def listened(self) -> Optional[bool]:
        """Did this run also listen to the network's traffic?"""
        if any(_only_overheard(a) for a in self.hosts.values()):
            return True
        said = {self.module_checked(m) for m in ("blue.passive_intel", "blue.ids_monitor",
                                                 "blue.capture_tshark")}
        return True if True in said else None if None in said else False

    # --- ports -----------------------------------------------------------------
    @cached_property
    def _found_open(self) -> Dict[str, Set[Tuple[int, str]]]:
        """host -> the ports recon itself reported open."""
        out: Dict[str, Set[Tuple[int, str]]] = {}
        for f in self._modules.get(_RECON, ()):
            if f.get("type") == "open_service" and _service_of(f):
                out.setdefault(str(f.get("target", "")), set()).add(_service_of(f))
        return out

    def services(self, ip: str) -> Dict[Tuple[int, str], dict]:
        if ip not in self._services:
            self._services[ip] = open_services(_dict(self.hosts.get(ip)),
                                               self._found_open.get(ip, ()))
        return self._services[ip]

    @cached_property
    def _shortfalls(self) -> dict:
        from reporting.risk import cut_short_hosts, silent_hosts, unswept_hosts
        return {"unswept": set(unswept_hosts(self.run)), "silent": set(silent_hosts(self.run)),
                "cut_short": set(cut_short_hosts(self.run))}

    def _scan(self, ip: str) -> Tuple[str, str]:
        if ip not in self._scans:
            from reporting.risk import assess_host
            a = assess_host(ip, self.hosts.get(ip), [], self.stats, **self._shortfalls,
                            finished=bool(self.run.get("finished_at")))
            self._scans[ip] = (str(a["status"]), str(a["gap"]))
        return self._scans[ip]

    def scan_status(self, ip: str) -> str:
        """scanned | partial | not_scanned: how far the port scan of a host got, by the
        report's own rule."""
        return self._scan(ip)[0]

    @cached_property
    def _narrowed(self) -> Set[str]:
        """Hosts on which only the most important ports (and the ones known to be open) of
        a long list were checked."""
        return {str(ip) for name in ("full_range_from_memory", "small_devices_spared",
                                     "long_sweep_unfinished", "long_sweep_timed_out",
                                     "long_sweep_no_answer", "stopped_answering")
                for ip in list(_dict(self.recon.get(name)) or _list(self.recon.get(name)))}

    def port_checked(self, ip: str, port: int, proto: str) -> Optional[bool]:
        """Was this port of this host probed?"""
        if ip not in self.hosts:
            return False
        status, gap = self._scan(ip)
        if status == "not_scanned":
            return None if gap == "unknown" else False
        failed = self.recon.get("failed_sweep_hosts")
        if self.recon.get("stopped") \
                or self.recon.get("failed_sweep_calls") and (ip in _list(failed) or not failed) \
                or ip in self._shortfalls["cut_short"] and ip not in self._narrowed:
            return False                      # part of it is missing, and not said which
        if proto == "udp":
            if ip in _list(self.recon.get("udp_incomplete")):
                return False
        elif ip in self._narrowed and port not in _first_tier():
            return False
        return self.scope.covers(port, proto)

    # --- modules ---------------------------------------------------------------
    @cached_property
    def steps(self) -> Dict[str, str]:
        """module -> how its step of the workflow ended ({} for runs from before v5)."""
        out: Dict[str, str] = {}
        for s in _rows(self.stats.get("steps")):
            name = str(s.get("module") or "")
            if name and out.get(name) != "ran":
                out[name] = str(s.get("status") or "")
        return out

    def gaps(self, module: str) -> List[_Gap]:
        """Everything a module's own notes say it did not check."""
        if module not in self._gaps:
            self._gaps[module] = [g for f in self._modules.get(module, ()) for g in _gaps_in(f)]
        return self._gaps[module]

    def refused(self, module: str) -> Set[str]:
        """The templates, scripts and script categories the closed gate withheld."""
        return {name.strip() for f in self._modules.get(module, ()) if f.get("type") == "refused"
                for name in str(f.get("detail", "")).rpartition(":")[2].split(",")}

    @property
    def nse_categories(self) -> Set[str]:
        return set(map(str, _list(_dict(self.stats.get("enrichment")).get("nse_categories"))))

    def _nse_verdicts(self, script: str, ip: str) -> Set[int]:
        """The ports of a host on which this NSE script said "vulnerable" or "not"."""
        given = _dict(_dict(self.stats.get("nse")).get("verdicts"))
        return {_int(p) for p in _list(_dict(given.get(script)).get(ip))}

    def _nse_answer(self, f: dict, ip: str, seen_in: "RunRecord") -> Optional[bool]:
        """Did the script behind `f` give its verdict in this run too? False: not, although
        what it judged in the run `seen_in` is still there. None: the record does not say."""
        script, port = _signature(f), _port_of(f)
        now = self._nse_verdicts(script, ip)
        then = seen_in._nse_verdicts(script, str(f.get("target", "")))
        if port:
            now, then = now & {_int(port)}, then & {_int(port)}
        if now:
            return True
        return False if any((p, "tcp") in self.services(ip) for p in then) else None

    @staticmethod
    def _aimed_at(rows: Iterable[dict], module: str, ip: str, port: str) -> bool:
        """Is there a follow-up task of this module for this host (and port)?"""
        return any(t.get("module") == module
                   and (not ip or ip in str(t.get("target", "")).split())
                   and (not port or module not in _PER_PORT
                        or str(t.get("port") or "") in ("", port)) for t in rows)

    def reported(self, module: str, ip: str = "", port: str = "", exact: bool = False) -> bool:
        """Did the module report anything there? Then it was there. ``exact``: on that very
        port, also for a module that takes a host as a whole."""
        by_port = exact or (port and module in _PER_PORT)
        return any((not ip or str(f.get("target", "")) == ip)
                   and (not by_port or _port_of(f).partition("/")[0] == port)
                   and _class(f) not in ("notice", "change")
                   for f in self._modules.get(module, ()))

    def _parts_off(self, module: str) -> FrozenSet[str]:
        return recorded_parts_off(_dict(self.stats.get("enrichment")), module)

    def module_checked(self, module: str, ip: str = "", port: str = "",
                       names: FrozenSet[str] = frozenset(),
                       seen_in: Optional["RunRecord"] = None) -> Optional[bool]:
        """Did a module do its work (on this host and port, for these templates or scripts)?
        Without a host the question is about the run, and any gap counts. What the gate
        withheld from the run `seen_in` as well is not what makes a difference, nor what the
        owner had switched off in both."""
        if self._parts_off(module) - (seen_in._parts_off(module) if seen_in else set()):
            return False                      # its findings do not say which part they are of
        chain = _dict(self.stats.get("chain"))
        withheld = self.refused(module) - (seen_in.refused(module) if seen_in else set())
        if any(g.covers(ip, port, names) for g in self.gaps(module)) \
                or self._aimed_at(_rows(chain.get("not_run")), module, ip, port) \
                or withheld & (names | _NSE_CATEGORIES):
            return False
        if self.reported(module, ip, port):
            return True
        tasks = _rows(chain.get("tasks"))
        if self.steps.get(module) == "ran" or self._aimed_at(
                [t for t in tasks if t.get("status") == "ran"], module, ip, port):
            # pd_scan is silent when its tools are missing or the server gives no answer.
            return module != "red.pd_scan" or not ip or bool(
                _dict(_dict(self.hosts.get(ip)).get("extra")).get("pd_scanned"))
        if not self.steps or _int(chain.get("ran")) > len(tasks):
            return None                       # not recorded, or not all of it
        return False

    # --- one finding -----------------------------------------------------------
    def looked_at(self, f: dict, ip: str, seen_in: "RunRecord") -> Optional[bool]:
        """Did this run check what `f`, a finding of the run `seen_in`, is about? `ip` is
        where the device was in this run."""
        module, target = str(f.get("module", "")), str(f.get("target", ""))
        if self._deaf_to(target, seen_in):
            return False
        if f.get("type") in _SIDE_DOORS:
            # That it was not heard proves nothing. The device can: it is in the network again.
            device = _tag_value(f, "own_device:")
            if target.lower() == device or target.lower() not in self.others:
                return device in self.by_mac
        if module in _EVENT_MODULES:
            return None
        if f.get("type") == "nse_vuln":
            answer = self._nse_answer(f, ip, seen_in)
            if answer is not None:
                return answer
        if str(f.get("type", "")).startswith("nse_") \
                and seen_in.nse_categories - self.nse_categories:
            return False                      # fewer kinds of scripts were run
        ftype, sign = str(f.get("type", "")), _signature(f)
        names = frozenset({ftype, sign, f"{ftype} {sign}"} - {""})
        if not _is_ip(target):
            done = self.module_checked(module, names=names, seen_in=seen_in)
            if done and target.lower() in seen_in.others:
                if target.lower() not in self.others:
                    return None                   # out of range is not gone
                if ftype in _WEAK_WIFI:           # it may have passed for a neighbour's
                    return self.still_on_air(f) is False
            return done
        service = _service_of(f)
        record = self.services(ip).get(service) if service else None
        if service and record is None:
            return self.port_checked(ip, *service)
        if not service:
            if self.scan_status(ip) != "scanned":
                return False if self.scan_status(ip) == "not_scanned" else None
            # It does not say on which port. So each service the host had then must have
            # been checked, or a shorter port list would pass for a cure.
            checked = {self.port_checked(ip, *k) for k in seen_in.services(target)
                       if k not in self.services(ip)}
            if module != _RECON and checked - {True}:
                return False if False in checked else None
        port = str(service[0]) if service else ""
        # Which checks a service gets depends on what it was recognised as.
        unread = ip in self._unread_hosts or (record is not None and (
            record["_passive"] or (_recognised(seen_in.services(target).get(service))
                                   and not _recognised(record))))
        if module == _RECON and record is not None:
            return not unread
        done = self.module_checked(module, ip, port, names, seen_in)
        if module == _MATCHER and _cve_of(f) and record is not None:
            if not any(record.get(k) for k in ("version", "cpe", "cpes")) \
                    or f"{ip}:{service[0]}/{service[1]}" in self._unmatched:
                return False                  # nothing to match on
            if done is None and not self.steps and self.stats.get("vuln_data"):
                done = True
            return False if done and self._counted_only(f, ip, port) else done
        return False if done and unread and not self.reported(module, ip, port, True) else done

    @cached_property
    def bands_heard(self) -> Dict[str, List[int]]:
        """The Wi-Fi bands this run has heard, with the channels it was on ([]: it does not say).
        A run that says nothing about bands is from the time when only 2.4 GHz was heard."""
        from core import ears_words                 # it needs core.radio.known, which needs this
        said = self.stats.get("wifi")
        been = ears_words.visited(said)
        return {b: been[b] for b, how in ears_words.of(said).items() if how != ears_words.NONE}

    def on_air(self, band: str) -> Set[str]:
        """The networks that this run has heard there."""
        return {who for who, a in self.others.items() if a.get("kind") == "wifi_ap"
                and bands.band(_channel(a)) == band}

    def _deaf_to(self, target: str, seen_in: "RunRecord") -> bool:
        """Is `target` a network on a band that this run has not heard, or on a channel of 5 GHz
        where it has not been? Then its silence says nothing, whichever way it is asked."""
        who = target.lower()
        channel = _channel(_dict(seen_in.others.get(who)))
        band = bands.band(channel)
        if band is None or who in self.others:
            return False
        been = self.bands_heard.get(band)
        return been is None or (band == "5" and bool(been) and channel not in been)

    def still_on_air(self, f: dict) -> Optional[bool]:
        """Does this run's list of Wi-Fi networks show what `f` says about one of them? The
        list has every network in range, also those the run took for somebody else's and did
        not assess. None: this one was not heard, or not how it is protected."""
        sign = _WEAK_WIFI.get(str(f.get("type")))
        radio = _dict(self.others.get(str(f.get("target", "")).lower()))
        cipher = str(radio.get("encryption") or "").upper()
        if not cipher or not sign:
            return None
        return sign in (_dict(radio.get("extra")) if sign == "wps" else cipher)

    def settles(self, f: dict, ip: str, seen_in: "RunRecord") -> Optional[bool]:
        """Is `f`, a finding of the earlier run `seen_in` that this run does not report, gone?
        False: nobody looked. None: the run does not say whether it did."""
        looked, service = self.looked_at(f, ip, seen_in), _service_of(f)
        if looked and f.get("module") == _RECON and service in self.services(ip):
            # The port is open. A scan saves its ports as it goes and the findings about them
            # at the end, so this one is still running or was cut off.
            return False
        if looked and f.get("module") == _MATCHER and _cve_of(f) and service in self.services(ip):
            # Matched by version: the same software cannot have lost a CVE. If one is no
            # longer listed for it, the data changed, not the host.
            then = seen_in.services(str(f.get("target", ""))).get(service) or {}
            return bool(_version_change(then, self.services(ip)[service])) \
                and self.known_cves >= seen_in.known_cves
        return looked

    @cached_property
    def _unread_hosts(self) -> Set[str]:
        """Hosts whose open ports are known but not what runs on them."""
        return {str(ip) for name in ("timed_out", "service_detail_failed")
                for ip in _list(self.recon.get(name))}

    def _counted_only(self, f: dict, ip: str, port: str) -> bool:
        """Could this CVE be one of the "n additional CVEs" of that service? Exploited, high
        and critical ones are listed by themselves until the limit per service is reached."""
        here = [g for g in self._modules.get(_MATCHER, ()) if str(g.get("target", "")) == ip
                and _port_of(g).partition("/")[0] == port]
        for rollup in (g for g in here if g.get("type") == "vuln_rollup"):
            m = re.search(r"per-service cap of (\d+)", str(rollup.get("detail", "")))
            limit = int(m.group(1)) if m else 10
            listed = sum(1 for g in here if g.get("type") == "vuln")
            if 0 < limit <= listed or not (_is_kev(f) or _is_severe(f)):
                return True
        return False

    def tested_negative(self, f: dict, ip: str) -> bool:
        """Did the CVE verification test this CVE on this port again, without a match?"""
        port = _port_of(f).partition("/")[0]
        return any(str(r.get("host")) == ip and str(r.get("port") or "") == port
                   and str(r.get("cve", "")).upper() == _cve_of(f)
                   and r.get("outcome") == "not-confirmed"
                   for r in _rows(_dict(self.stats.get("cve_verify")).get("results")))

    @cached_property
    def _unmatched(self) -> Set[str]:
        """The services ("192.0.2.5:445/tcp") for which the CVE match had nothing to go by."""
        return set(map(str, _list(_dict(self.stats.get("vuln_data")).get("not_matched"))))

    @property
    def known_cves(self) -> int:
        """The size of the CVE database that was matched against."""
        return _int(_dict(self.stats.get("vuln_data")).get("cves"))

    def lacked_cve_data(self, later: "RunRecord") -> bool:
        """Had this run no CVE data, or an incomplete set, while the run `later` had it? That
        the data has grown since is no such gap: a CVE published meanwhile is new."""
        if not later.known_cves:
            return False
        def whole(run):
            return _dict(run.stats.get("vuln_data")).get("complete") is not False
        return not self.known_cves or (whole(later) and not whole(self))


def _recognised(record: Optional[dict]) -> bool:
    """Does a port record say what kind of service answers there?"""
    p = record or {}
    return bool(p.get("product")) or str(p.get("service") or "").lower() not in (
        "", "unknown", "tcpwrapped")


# --------------------------------------------------------------------------- #
# matching devices between two runs
# --------------------------------------------------------------------------- #
def _shared_macs(hosts: Dict[str, dict]) -> set:
    """MACs that answer for several addresses of one run: a Wi-Fi repeater that
    rewrites its clients' MACs, not the identity of a device."""
    seen: Dict[str, int] = {}
    for a in hosts.values():
        m = _mac(a.get("mac"))
        if m:
            seen[m] = seen.get(m, 0) + 1
    return {m for m, n in seen.items() if n > 1}


def _second_addresses(hosts: Dict[str, dict], known: Dict[str, dict]) -> Dict[str, str]:
    """second address -> main address, for a device that has two in one run because its lease
    changed meanwhile. By the rule of :mod:`core.device_match`: two IPv4 addresses with one MAC
    whose hosts do not contradict each other. The main one has the open ports, else it is the
    one the device already had in the hosts `known`, else the one that was seen last."""
    held: Dict[str, List[str]] = {}
    for ip, a in hosts.items():
        if _mac(a.get("mac")) and ":" not in ip:
            held.setdefault(_mac(a.get("mac")), []).append(ip)

    def weight(ip: str) -> tuple:
        a, seen = hosts[ip], _found(hosts[ip]).get("first_seen_s")
        return (len(open_services(a)), _mac(_dict(known.get(ip)).get("mac")) == _mac(a.get("mac")),
                seen if isinstance(seen, (int, float)) else 0)
    out = {}
    for ips in held.values():
        if len(ips) == 2 and not device_match.contradict(*(hosts[ip] for ip in ips)):
            second, main = sorted(sorted(ips, key=_ip_order, reverse=True), key=weight)
            out[second] = main
    return out


def _found(asset: dict) -> dict:
    """How and when the search for hosts found it."""
    return _dict(_dict(asset.get("extra")).get("discovery"))


def match_devices(cur: Dict[str, dict], prev: Dict[str, dict],
                  hints: Optional[Dict[str, str]] = None) -> Tuple[Dict[str, str], set]:
    """``(pairs, replaced)``: current ip -> previous ip of the same device, and the
    addresses that are now held by a different device. ``hints``: current ip -> the
    address recon itself remembers that device by."""
    shared = _shared_macs(cur) | _shared_macs(prev)

    def ident(asset: dict) -> str:
        m = _mac(asset.get("mac"))
        return "" if m in shared else m

    pairs: Dict[str, str] = {}
    for ip in cur:                                   # same address, nothing against it
        if ip in prev:
            a, b = ident(cur[ip]), ident(prev[ip])
            if not a or not b or a == b:
                pairs[ip] = ip
    taken = set(pairs.values())
    by_mac = {ident(a): ip for ip, a in prev.items() if ident(a) and ip not in taken}
    for ip, a in cur.items():                        # same device, new address
        if ip not in pairs and ident(a) in by_mac:
            pairs[ip] = by_mac.pop(ident(a))
    taken = set(pairs.values())
    for ip, old in (hints or {}).items():
        if ip in cur and ident(cur[ip]) and ip not in pairs and old in prev and old not in taken:
            pairs[ip] = old
            taken.add(old)
    replaced = {ip for ip in cur if ip not in pairs and ip in prev and ip not in taken}
    return pairs, replaced


# --------------------------------------------------------------------------- #
# the comparison
# --------------------------------------------------------------------------- #
# "- module|type|target|443/tcp — why": one clause of an attack chain, by the finding that
# met it. A clause met by a fact ("- fact:...") names no finding.
_CLAUSE_RE = re.compile(r"^- ([^|\s]+)\|([^|\s]+)\|([^|\s]+)(?:\|(\d+)/\w+)?", re.MULTILINE)


class _Held(NamedTuple):
    """An earlier finding this run is held against."""
    finding: dict
    run: RunRecord
    ip: Optional[str]            # its device's address now; None: the device is not there


class _Change(NamedTuple):
    key: str
    finding: dict
    target: str                  # what it is about, by its address now


class Comparison:
    """`current` against `previous`; the baseline pass, the report's diff and the network
    map read their changes from here. `older` are the usable runs before `previous`, newest
    first. They are only read for what `previous` did not get to."""

    def __init__(self, current: dict, previous: dict, older: Iterable[dict] = ()) -> None:
        self.cur, self.prev = RunRecord(current), RunRecord(previous)
        self._own: Dict[int, Set[str]] = {}
        # A device that changed its address during this run is held against the earlier runs
        # once, by its main address.
        self.second = _second_addresses(self.cur.hosts, self.prev.hosts)
        self._cur_shared = self.cur.shared_macs - {
            _mac(self.cur.hosts[ip].get("mac")) for ip in self.second}
        then = {ip: a for ip, a in self.prev.hosts.items() if ip not in self._own_in(self.prev)}
        self.pairs, self.replaced = match_devices(
            {ip: a for ip, a in self.cur.hosts.items() if ip not in self.second}, then, {
                str(k["now_at"]): str(k.get("ip") or "") for k in self.cur.unanswered
                if k.get("now_at")})
        for ip in self.second:                       # it had both addresses then, too
            if ip in then and self._same_mac(ip, then[ip]) and ip not in self.pairs.values():
                self.pairs[ip] = ip
        self.now = {old: new for new, old in self.pairs.items()}     # previous ip -> current
        # Nothing recorded then: everything would look new, so nothing is called new.
        self.nothing_before = _is_empty(previous)
        self.hosts_comparable = bool(self.prev.hosts)
        self._older = islice(iter(older), LOOK_BACK)
        self._runs = [self.prev]
        self._references: Dict[str, Optional[Tuple[RunRecord, str]]] = {}

    # --- the earlier runs -----------------------------------------------------
    def _earlier(self) -> Iterator[RunRecord]:
        """The previous run, then the older ones, each read when it is asked for."""
        n = 0
        while True:
            if n == len(self._runs):
                run = next(self._older, None)
                if run is None:
                    return
                self._runs.append(RunRecord(run))
            yield self._runs[n]
            n += 1

    def _own_in(self, run: RunRecord) -> Set[str]:
        """The addresses of an earlier run that were the appliance's own and are not now. A host
        without a MAC may still be the appliance, in a run that does not name its own address."""
        if id(run) not in self._own:
            now = vantage.recorded(self.cur.run) or {
                ip for ip, a in self.cur.hosts.items() if not _mac(a.get("mac"))}
            self._own[id(run)] = vantage.own_addresses(run.run)[0] - now
        return self._own[id(run)]

    def _same_mac(self, ip: str, asset: dict) -> bool:
        """Has the host now at `ip` the MAC of this earlier one?"""
        mac = _mac(_dict(self.cur.hosts.get(ip)).get("mac"))
        return bool(mac) and mac == _mac(asset.get("mac"))

    def _address_in(self, run: RunRecord, ip: str) -> str:
        """Where the device that is now at `ip` was in an earlier run ("" = not recorded).
        Whatever replaced a device at its address is held against what was there."""
        if ip in self.second and not self._same_mac(ip, _dict(run.hosts.get(ip))):
            ip = self.second[ip]
        if ip not in self.cur.hosts:                 # a finding about an unrecorded address
            return ip if (ip in run.hosts or ip in run.targets) \
                and ip not in self._own_in(run) else ""
        if run is self.prev:
            return self.pairs.get(ip) or (ip if ip in self.replaced or ip in self.second else "")
        shared = self._cur_shared | run.shared_macs
        mac = _mac(self.cur.hosts[ip].get("mac"))
        if mac and mac not in shared and mac in run.by_mac:
            return run.by_mac[mac]
        other = _mac(_dict(run.hosts.get(ip)).get("mac"))
        contradicted = mac and other and mac != other \
            and not {mac, other} & (shared - run.moved_macs)
        return ip if ip in run.hosts and not contradicted and ip not in self._own_in(run) else ""

    def _sightings(self, ip: str) -> Iterator[Tuple[RunRecord, str]]:
        """The earlier runs that recorded the device now at `ip`, newest first, with the
        address it had there."""
        for run in self._earlier():
            there = self._address_in(run, ip)
            if there:
                yield run, there

    def _reference(self, ip: str) -> Optional[Tuple[RunRecord, str]]:
        """What a device is compared with: the newest earlier run that scanned its ports,
        else the newest one that recorded it at all."""
        if ip not in self._references:
            newest = None
            for run, there in self._sightings(ip):
                if run.scan_status(there) == "scanned":
                    newest = (run, there)
                    break
                newest = newest or (run, there)
            self._references[ip] = newest
        return self._references[ip]

    def _standing(self, target: str, known: Callable[[RunRecord, str], bool],
                  looked: Callable[[RunRecord, str], Optional[bool]]) -> str:
        """``"known"``, ``"new"`` or ``"first_checked"``: how the newest earlier run that
        looked stands to something seen now at `target`. Only a run that says it did not
        look is passed over for the one before it."""
        recorded = not _is_ip(target)
        for run, there in (self._sightings(target) if _is_ip(target)
                           else ((r, target) for r in self._earlier())):
            recorded = True
            if known(run, there):
                return "known"
            if looked(run, there) is not False:
                return "new"
        return "new" if not recorded and self._would_have_seen(target) else "first_checked"

    def _would_have_seen(self, ip: str) -> bool:
        """Would the previous run have recorded this device, had it been there?"""
        asset = self.cur.hosts.get(ip)
        return self.prev.searched(ip) and (
            asset is None or not _only_overheard(asset) or self.prev.listened is not False)

    # --- findings -------------------------------------------------------------
    def finding_changes(self) -> Dict[str, List[Tuple[str, dict]]]:
        """``{"new", "first_checked", "resolved", "not_checked"}``: lists of (key, finding).
        ``first_checked``: not reported before, but no earlier run is known to have looked."""
        return {group: [(c.key, c.finding) for c in rows] for group, rows in
                self._finding_changes.items()}

    @cached_property
    def _finding_changes(self) -> Dict[str, List[_Change]]:
        out: Dict[str, List[_Change]] = {
            "new": [], "first_checked": [], "resolved": [], "not_checked": []}
        now = {finding_key(f): f for f in self.cur.diffable}
        before = self._held_against()
        if not self.nothing_before:
            standing = {k: self._finding_standing(f) for k, f in now.items() if k not in before}
            for k in _derived_last(standing, now):
                if standing[k] != "known":          # as new as the newest thing it rests on
                    rest = {p for group in rests_on(now[k], now) for p in group}
                    parts = {standing.get(p) for p in rest}
                    if parts & {"new", "first_checked"}:
                        standing[k] = "new" if "new" in parts else "first_checked"
                    else:                   # a run that could not see all of that says nothing
                        standing[k] = self._finding_standing(now[k], [now[p] for p in rest])
            for k in sorted(standing):
                if standing[k] != "known":
                    out[standing[k]].append(_Change(k, now[k], str(now[k].get("target", ""))))
        old = {k: h.finding for k, h in before.items() if k not in now}
        gone = {k: self._is_gone(before[k]) for k, f in old.items() if not is_derived(f)}
        for k in _derived_last(old, old):
            gone[k] = self._derived_is_gone(before[k], before, gone)
        for k in sorted(gone):
            f = before[k].finding
            out["resolved" if gone[k] else "not_checked"].append(
                _Change(finding_key(f), f, before[k].ip or str(f.get("target", ""))))
        return out

    def _held_against(self) -> Dict[str, _Held]:
        """The earlier findings, under the key they would have today: those of the previous
        run, and for a device whose ports it did not scan also those of the newest run that
        did, but for what is known to have gone since."""
        out: Dict[str, _Held] = {}
        for f in self.prev.diffable:
            target = str(f.get("target", ""))
            if not _is_ip(target):
                ip: Optional[str] = ""
            elif target in self._own_in(self.prev):
                ip, target = None, f"{target} (then)"
            elif target in self.prev.hosts:
                ip = self.now.get(target)
                if not ip and target in self.pairs:      # another known device is there now
                    target = f"{target} (then)"
            else:
                ip = target if target in self.cur.hosts else None
            out[finding_key(f, ip or target)] = _Held(f, self.prev, ip)
        for ip in self.cur.hosts:
            if ip in self.second:
                continue
            run, there = self._reference(ip) or (self.prev, "")
            if run is self.prev:
                continue
            then = {finding_key(f, ip): f for f in run.diffable
                    if str(f.get("target", "")) == there
                    and str(f.get("module", "")) not in _EVENT_MODULES}
            gone = {k for k, f in then.items()
                    if not is_derived(f) and self._gone_since(f, ip, run)}
            gone |= {k for k, f in then.items() if is_derived(f) and any(
                group and group <= gone for group in rests_on(f, then, any_port=True))}
            for k, f in then.items():
                if k not in gone:
                    out.setdefault(k, _Held(f, run, ip))
        return out

    def _gone_since(self, f: dict, ip: str, run: RunRecord) -> bool:
        """Had the device at `ip` lost this finding of `run` before the current run? The newest
        run that can tell decides."""
        for later, there in self._sightings(ip):
            if later is run or finding_key(f, there) in later.keys:
                return False
            if later.settles(f, there, run):
                return True
        return False

    def _finding_standing(self, f: dict, rest: Sequence[dict] = ()) -> str:
        """`rest`: what `f` was concluded from. Only a run that could see all of that could
        have reported it."""
        if str(f.get("module", "")) in _EVENT_MODULES and f.get("type") not in _SIDE_DOORS:
            return "new"                            # it happened now

        def looked(run: RunRecord, there: str) -> Optional[bool]:
            if any(finding_key(p, there) not in run.keys
                   and run.looked_at(p, there, self.cur) is False for p in rest):
                return False
            if _is_chain(f):                        # what it rests on decides, later
                return not _is_ip(there) or run.scan_status(there) != "not_scanned"
            return self._was_checked(run, f, there)

        return self._standing(str(f.get("target", "")),
                              lambda run, there: finding_key(f, there) in run.keys, looked)

    def _was_checked(self, run: RunRecord, f: dict, there: str) -> Optional[bool]:
        """Did an earlier run check what `f`, a finding of this run, is about? One without CVE
        data could not list a CVE. It is new all the same when the software is known to have
        changed since, or the port to have been closed."""
        looked = run.looked_at(f, there, self.cur)
        service = _service_of(f)
        if looked is not False and service and f.get("module") == _MATCHER and _cve_of(f) \
                and run.lacked_cve_data(self.cur):
            then = run.services(there).get(service)
            now = self.cur.services(str(f.get("target", ""))).get(service)
            changed = _version_change(then, now or {}) if then else looked is True
            return looked if changed else False
        return looked

    def _is_gone(self, held: _Held) -> bool:
        """Did the current run look at what this earlier finding is about? Then it is gone."""
        f, run, ip = held
        return ip is not None and self.cur.settles(f, ip, run) is True

    def _derived_is_gone(self, held: _Held, before: Dict[str, _Held],
                         gone: Dict[str, bool]) -> bool:
        """A chain is broken, and a note about a CVE is settled, once everything one of its
        clauses may rest on is gone and nothing of that kind was left unchecked."""
        f, run, ip = held
        if ip and f.get("type") == "vuln_confirmed":
            service = _service_of(f)
            if self.cur.tested_negative(f, ip) or (
                    service and service not in self.cur.services(ip)
                    and self.cur.port_checked(ip, *service)):
                return True
        pool = {k: h.finding for k, h in before.items() if h.run is run}
        return any(group and all(gone.get(k) for k in group) for group in rests_on(f, pool)) \
            and not any(gone.get(k) is False for group in rests_on(f, pool, any_port=True)
                        for k in group)

    def vuln_changes(self) -> Dict[str, List[_Change]]:
        """The vulnerabilities behind :meth:`finding_changes`, each once however many modules
        report it: ``new``, ``first_checked``, ``resolved``, ``not_checked``. What is known to
        be exploited and was not reported as such before is in ``new_kev`` as well, or in
        ``first_checked_kev`` when no earlier run had looked."""
        out: Dict[str, List[_Change]] = {}
        found = [f for f in self.cur.findings if _is_vuln(f)]
        for suffix, exploited in (("", False), ("_kev", True)):
            best: Dict[tuple, Tuple[int, _Change]] = {}
            for f in found if not self.nothing_before else ():
                if _is_kev(f) or not exploited:
                    target = str(f.get("target", ""))
                    rank = ("known", "new", "first_checked").index(
                        self._vuln_standing(f, target, exploited))
                    vid = _vuln_id(f, target)
                    if vid not in best or rank < best[vid][0]:
                        best[vid] = (rank, _Change(finding_key(f), f, target))
            for rank, group in ((1, "new"), (2, "first_checked")):
                out[group + suffix] = sorted((c for r, c in best.values() if r == rank),
                                             key=lambda c: c.key)
        seen = {_vuln_id(f, str(f.get("target", ""))) for f in found}
        for group in ("not_checked", "resolved"):       # one open question is enough
            out[group] = []
            for c in self._finding_changes[group]:
                vid = _vuln_id(c.finding, c.target)
                if _is_vuln(c.finding) and vid not in seen:
                    seen.add(vid)
                    out[group].append(c)
        return out

    def _vuln_standing(self, f: dict, target: str, exploited: bool) -> str:
        """The standing of a vulnerability, or of its place on the list of exploited ones
        (a known CVE may be put on that list later)."""
        def listed(run: RunRecord, there: str) -> bool:
            return _vuln_id(f, there) in run.vulns

        def known(run: RunRecord, there: str) -> bool:
            return run.vulns[_vuln_id(f, there)] or not exploited if listed(run, there) else False

        return self._standing(target, known, lambda run, there: (
            listed(run, there) or self._was_checked(run, f, there)))

    def worse_findings(self) -> List[Tuple[dict, str]]:
        """``(finding, how severe it was)`` of what was reported before and has become more
        severe since, or was put on the list of exploited vulnerabilities."""
        before = self._held_against()
        listed = {c.key for c in self.vuln_changes()["new_kev"]}
        fresh = {c.key for group in ("new", "first_checked") for c in self._finding_changes[group]}
        out = []
        for f in self.cur.diffable:
            key = finding_key(f)
            then = before[key].finding if key in before else \
                None if key in fresh else self._last_report(f)
            if then is not None:
                was = coerce_severity(then.get("severity"))
                if key in listed or SEVERITY_RANK[coerce_severity(f.get("severity"))] \
                        > SEVERITY_RANK[was]:
                    out.append((f, was))
        return out

    def _last_report(self, f: dict) -> Optional[dict]:
        """A known finding as the newest earlier run that has it reported it."""
        for run, there in self._sightings(str(f.get("target", ""))):
            key = finding_key(f, there)
            if key in run.keys:
                return next(g for g in run.diffable if finding_key(g) == key)
        return None

    # --- hosts and services ---------------------------------------------------
    def host_changes(self) -> dict:
        out: dict = {"new_hosts": [], "returned_hosts": [], "first_checked_hosts": [],
                     "missing_hosts": [], "not_checked_hosts": [], "moved_hosts": [],
                     "replaced_hosts": [], "second_addresses": dict(self.second),
                     # the ones that the device did not have in the previous run
                     "added_addresses": [ip for ip in sorted(self.second, key=_ip_order)
                                         if self.hosts_comparable and ip not in self.pairs
                                         and self.pairs.get(self.second[ip]) != ip]}
        cur, prev = self.cur, self.prev
        if self.hosts_comparable:
            for ip in sorted(cur.hosts.keys() - self.second.keys(), key=_ip_order):
                if ip in self.replaced:
                    out["replaced_hosts"].append({
                        "host": ip, "from_mac": _mac(prev.hosts[ip].get("mac")),
                        "to_mac": _mac(cur.hosts[ip].get("mac"))})
                elif ip not in self.pairs:
                    run, there = next(self._sightings(ip), (None, ""))
                    if run is None:
                        out["new_hosts" if self._would_have_seen(ip)
                            else "first_checked_hosts"].append(ip)
                    elif prev.searched(ip):
                        out["returned_hosts"].append({
                            "host": ip, "from": there, "last_run": run.run.get("run_id"),
                            "last_seen": str(run.run.get("started_at") or "")})
                elif self.pairs[ip] != ip:
                    out["moved_hosts"].append({"host": ip, "from": self.pairs[ip],
                                               "mac": _mac(cur.hosts[ip].get("mac"))})
        silent_ids = {str(k.get("ip") or "") for k in cur.unanswered} \
            | {_mac(k.get("mac")) for k in cur.unanswered}
        for ip in sorted(prev.hosts, key=_ip_order):
            if ip in self.now or ip in self.replaced or ip in cur.left_out \
                    or self._still_here(ip) or self._was_appliance(ip):
                continue
            asset = prev.hosts[ip]
            if _only_overheard(asset) or not cur.searched(ip):
                out["not_checked_hosts"].append(ip)
                continue
            mac = _mac(asset.get("mac"))
            why = why_silent(cur.run, mac)
            out["missing_hosts"].append({
                "host": ip, "mac": mac, "name": str(asset.get("hostname") or ""),
                "vendor": str(asset.get("vendor") or ""),
                "ports": [_port_text(*k) for k in sorted(prev.services(ip))],
                "probed_directly": bool({ip, mac} & (silent_ids - {""})),
                "heard_on_wifi": bool(mac) and (mac in cur.others or why == "heard"),
                "own_hotspot": why == "hotspot"})
        return out

    def _still_here(self, ip: str) -> bool:
        """Was `ip` one of two addresses of a device that changed its lease during the previous
        run, and is that device still at the other one? The change must have been witnessed,
        i.e. one address turned up late: a repeater answers for several addresses as well."""
        hosts, other = self.prev.hosts, self._twins_then.get(ip, "")
        return bool(other) and self._same_mac(self.now.get(other, ""), hosts[ip]) \
            and any(_found(hosts[a]).get("late") for a in (ip, other))

    @cached_property
    def _twins_then(self) -> Dict[str, str]:
        """The two addresses of such a device, each naming the other."""
        pairs = _second_addresses(self.prev.hosts, {})
        return {**pairs, **{main: second for second, main in pairs.items()}}

    def _was_appliance(self, ip: str) -> bool:
        """Was this host of the previous run the appliance itself? One without a MAC that was
        only overheard is, when another of the runs knows the address as the appliance's."""
        if ip in self._own_in(self.prev):
            return True
        asset = self.prev.hosts[ip]
        return not asset.get("mac") and _only_overheard(asset) \
            and any(ip in self._own_in(run) for run in self._earlier())

    def service_changes(self) -> dict:
        out: dict = {"new_services": [], "first_checked_services": [], "closed_services": [],
                     "not_checked_services": [], "changed_versions": []}
        if not self.hosts_comparable:
            return out
        for ip in sorted(self.cur.hosts, key=_ip_order):
            now = self.cur.services(ip)
            reference = self._reference(ip)
            if ip in self.second:                    # only what its main address does not have
                now = {k: p for k, p in now.items()
                       if k not in self.cur.services(self.second[ip])}
            if reference is None:
                if self._would_have_seen(ip):
                    out["new_services"] += [_service(self.second.get(ip, ip), *k)
                                            for k in sorted(now)]
                continue
            run, there = reference
            before = run.services(there)
            for k in sorted(set(now) - set(before)):
                standing = self._standing(ip, lambda r, at: k in r.services(at),
                                          lambda r, at: r.port_checked(at, *k))
                if standing != "known":
                    out[f"{standing}_services"].append(_service(ip, *k))
            for k in sorted(set(before) - set(now)) if ip not in self.second else ():
                closed = self.cur.port_checked(ip, *k) is True
                out["closed_services" if closed else "not_checked_services"].append(
                    _service(ip, *k))
            for k in sorted(set(before) & set(now)):
                change = _version_change(before[k], now[k])
                if change:
                    out["changed_versions"].append(
                        {**_service(ip, *k), "from": change[0], "to": change[1]})
        return out

    # --- how good the comparison is ------------------------------------------
    def notes(self) -> List[str]:
        """What a reader must know before trusting the comparison; [] = like for like."""
        out = []
        why = unusable_reason(self.cur.run)
        if why:
            out.append(f"This run is incomplete ({why.replace('it ', '', 1)}): what is "
                       "missing from it may simply not have been checked.")
        if self.nothing_before:
            out.append("The previous run recorded nothing to compare with.")
        elif self.cur.hosts and not self.hosts_comparable:
            out.append("The previous run recorded no hosts, so hosts and services could "
                       "not be compared.")
        elif self.cur.looked_for_hosts and not self.prev.looked_for_hosts:
            out.append("The previous run did not search the network for hosts, so a host it "
                       "does not list is not known to be new.")
        elif _int(self.prev.discovery.get("still_finding")) \
                and self.cur.hosts.keys() - self.prev.hosts.keys():
            out.append("The previous run was still finding hosts when its search had to end, so "
                       "a host that is new here may have been there before.")
        a, b = self.prev.scope, self.cur.scope
        if a.size and b.size and a.text != b.text:
            verb = ("more" if b.size > a.size else "fewer" if b.size < a.size else "different")
            out.append(f"This run checked {verb} ports than the previous one ({b.text}; "
                       f"before: {a.text}).")
        if self.prev.networks and self.cur.networks and \
                _net_set(self.prev.networks) != _net_set(self.cur.networks):
            out.append("The two runs covered different networks; only addresses inside "
                       "both were compared.")
        for deaf, run, which, so in (
                (self.prev, self.cur, "The previous run", "a network there is not known to be new"),
                (self.cur, self.prev, "This run", "a network that is missing there may still be "
                                                  "there")):
            if not self.nothing_before and "5" not in deaf.bands_heard \
                    and deaf.on_air("2.4") and not deaf.on_air("5") and run.on_air("5"):
                out.append(f"{which} did not hear 5 GHz, so {so}.")
        for run, which, so in (
                (self.cur.run, "this run", "a missing device may only have been cut off"),
                (self.prev.run, "the previous run",
                 "a device that is new here may only have been cut off then")):
            if minutes := _disturbed(run):
                out.append(f"The radio was disturbed for {minutes} min while {which} searched "
                           f"the network, so {so}.")
        return out


def _disturbed(run: dict) -> int:
    """For how many minutes the radio was disturbed while this run searched for hosts; 0 when it
    was not, for less than a minute, or when the run searched for none."""
    stats = _dict(run.get("stats"))
    seconds = number(_dict(_dict(stats.get("radio")).get("jam")).get("disturbed_s"), 0)
    searched = any(s.get("module") == _RECON for s in _rows(stats.get("steps")))
    return max(1, round(seconds / 60)) if searched and seconds >= 60 else 0


def _first_heard(run: dict) -> Dict[str, float]:
    """``{MAC: epoch}``: when the radio guard first heard the devices that are new in this run."""
    guard = _dict(_dict(_dict(run.get("stats")).get("radio")).get("guard"))
    return {_mac(n.get("mac")): number(n["first"]) for n in _rows(guard.get("new"))
            if number(n.get("first"), 0) > 0}


def _on_day(at: float) -> str:
    """"on 14 March at 03:12", in the box's own time."""
    try:
        then = datetime.fromtimestamp(at)
    except (ValueError, OverflowError, OSError):
        return "at an unknown time"
    return f"on {then.day} {then:%B} at {then:%H:%M}"


def why_silent(run: dict, mac: str) -> str:
    """What the radio of the box knows about a device that did not answer this run: it opened a
    hotspot of its own ("hotspot"), it was heard on the own Wi-Fi ("heard"), or nothing ("").
    Everybody who shows a missing device asks here, so all give the same reason. A device beside
    whose hotspot it was heard in the network, or one that is only "probably" the owner of the
    hotspot, gets no reason: the feature itself does not claim more."""
    mac = _mac(mac)
    radio = _dict(_dict(_dict(run).get("stats")).get("radio"))
    if not mac or not radio:
        return ""
    for d in _rows(_dict(radio.get("doors")).get("doors")):
        if _mac(_dict(d.get("device")).get("mac")) == mac and d.get("kind") == "hotspot" \
                and d.get("sure") is True and not d.get("imitated") \
                and d.get("where") not in ("beside", "back"):
            return "hotspot"
    called = _dict(radio.get("rollcall"))
    heard = [*_rows(called.get("missing")), *_rows(_dict(called.get("asked")).get("back"))]
    return "heard" if any(_mac(r.get("mac")) == mac for r in heard) else ""


def _derived_last(keys: Iterable[str], findings: Dict[str, dict]) -> List[str]:
    """The derived findings among `keys`, attack chains after the notes they may rest on."""
    return sorted((k for k in keys if is_derived(findings[k])),
                  key=lambda k: _is_chain(findings[k]))


def rests_on(f: dict, pool: Dict[str, dict], any_port: bool = False) -> List[Set[str]]:
    """The findings a derived one rests on, as groups of keys of `pool`: for an attack chain
    one group per clause, for a note about a CVE whatever reports that CVE on the host."""
    if not _is_chain(f):
        return [{k for k, g in pool.items() if _is_vuln(g) and not is_derived(g)
                 and _cve_of(g) == _cve_of(f) and g.get("target") == f.get("target")}]
    return [{k for k, g in pool.items()
             if (g.get("module"), g.get("type"), str(g.get("target"))) == clause[:3]
             and (any_port or not clause[3] or _port_of(g).partition("/")[0] == clause[3])}
            for clause in _CLAUSE_RE.findall(str(f.get("evidence", "")))]


def _net_set(networks: list) -> set:
    """The networks as a set, without those inside another one of the same list."""
    return {n for n in networks if not any(
        n != o and n.version == o.version and n.subnet_of(o) for o in networks)}


def _port_text(port: int, proto: str) -> str:
    return str(port) if proto == "tcp" else f"{port}/{proto}"


def _service(ip: str, port: int, proto: str) -> dict:
    rec = {"host": ip, "port": str(port)}
    if proto != "tcp":
        rec["proto"] = proto
    return rec


def exact_version(service: dict) -> str:
    """The version of a service; "" when the scan found out none, or only a range."""
    version = str(service.get("version") or "").strip()
    return "" if is_vague(version) else version


def _version_change(before: dict, now: dict) -> Optional[Tuple[str, str]]:
    """(from, to) when the software or its version differs. A version one of the two scans
    did not find out is a gap in that scan, not a change, and neither is a range (nmap calls
    the same Samba "4.6.2" on one day and "3.X - 4.X" on another) nor another way to write
    the same product (nmap's "Apache httpd" is "Apache" in the server's own header)."""
    def read(p):
        return str(p.get("product") or "").strip(), exact_version(p)
    (p1, v1), (p2, v2) = read(before), read(now)
    if v1 and v2:                              # ("2.4.1 (Unix)" only says more than "2.4.1")
        changed = v1 != v2 and not f"{v1} ".startswith(f"{v2} ") \
            and not f"{v2} ".startswith(f"{v1} ")
    else:
        a, b = p1.lower(), p2.lower()
        same_source = all(p.get("product_source") in (None, "", "nmap") for p in (before, now))
        changed = bool(a and b) and same_source and not (a.startswith(b) or b.startswith(a))
    return (f"{p1} {v1}".strip(), f"{p2} {v2}".strip()) if changed else None


def compute_changes(current: dict, previous: Optional[dict],
                    older: Iterable[dict] = ()) -> dict:
    """Pure diff → a structured change summary. ``previous`` None => first run. ``older``:
    see :class:`Comparison`."""
    summary = {
        "has_previous": previous is not None, "nothing_before": False,
        "previous_run_id": (previous or {}).get("run_id"),
        "previous_started_at": str((previous or {}).get("started_at") or ""),
        "notes": [], "passed_over": [],
        "new_hosts": [], "returned_hosts": [], "first_checked_hosts": [], "missing_hosts": [],
        "not_checked_hosts": [], "moved_hosts": [], "replaced_hosts": [], "second_addresses": {},
        "added_addresses": [],
        "new_services": [], "first_checked_services": [], "closed_services": [],
        "not_checked_services": [], "changed_versions": [],
        "new_vulns": [], "first_checked_vulns": [], "resolved_vulns": [],
        "not_checked_vulns": [], "new_kev": [], "new_chains": [], "first_checked_chains": [],
        "findings": {},
    }
    if previous is None:
        return summary
    cmp = Comparison(current, previous, older)
    summary["nothing_before"] = cmp.nothing_before
    summary["notes"] = cmp.notes()
    summary.update(cmp.host_changes())
    summary.update(cmp.service_changes())
    changes, vulns = cmp.finding_changes(), cmp.vuln_changes()

    def record(key: str, f: dict) -> dict:
        return {"key": key, "target": f.get("target", ""), "title": f.get("title", ""),
                "severity": str(f.get("severity", "info")), "kev": _is_kev(f), "tags": _tags(f)}

    for group in ("new", "first_checked"):
        summary[f"{group}_vulns"] = [record(c.key, c.finding) for c in vulns[group]]
        summary[f"{group}_chains"] = [record(k, f) for k, f in changes[group] if _is_chain(f)]
    # An exploited vulnerability is announced the first time it is reported, also when
    # nobody had looked there before.
    summary["new_kev"] = [{**record(c.key, c.finding), "first_checked": group != "new_kev"}
                          for group in ("new_kev", "first_checked_kev") for c in vulns[group]]
    for group in ("resolved", "not_checked"):
        summary[f"{group}_vulns"] = [
            {"key": c.key, "target": c.finding.get("target", ""),
             "title": c.finding.get("title", "")} for c in vulns[group]]
    summary["findings"] = {group: [k for k, _f in rows] for group, rows in changes.items()}
    return summary


# --------------------------------------------------------------------------- #
# the terminal pass
# --------------------------------------------------------------------------- #
def _run_dict(run) -> dict:
    try:
        return dataclasses.asdict(run)
    except Exception:  # noqa: BLE001
        return {}


def _current(ctx, run) -> dict:
    """The run so far, with what the orchestrator only saves at the end."""
    current = _run_dict(run)
    # Every step is done by now; only the finish time is still to be written.
    current["finished_at"] = current.get("finished_at") or utcnow_iso()
    stats = current["stats"] = _dict(current.get("stats"))
    scope = [str(s) for s in _list(getattr(ctx, "scope", None))]
    nets = []
    for entry in scope:
        try:
            nets.append(str(ipaddress.ip_network(entry, strict=False)))
        except ValueError:
            continue                    # a name; its addresses are listed beside it
    options = getattr(ctx, "enrichment", None)
    if hasattr(options, "as_dict"):
        stats.setdefault("enrichment", options.as_dict())
    if nets:
        stats.setdefault("scope", nets)
        stats.setdefault("target_ips", nets)
    return current


def _plural(n: int, one: str) -> str:
    return f"{n} {one}{'' if n == 1 else 's'}"


def _listing(items: Iterable[str], limit: int = MAX_ROWS) -> str:
    items = list(items)
    return ", ".join(items[:limit]) + (f" and {len(items) - limit} more"
                                       if len(items) > limit else "")


def _by_host(services: List[dict]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for s in services:
        out.setdefault(s["host"], []).append(_port_text(s["port"], s.get("proto", "tcp")))
    return out


def _host_label(ip: str, name: str = "") -> str:
    return f"{ip} ({name})" if name else ip


class _Writer:
    """Adds change findings, at most MAX_ROWS of a type."""

    def __init__(self, store) -> None:
        self._store = store
        self._rows: Dict[str, int] = {}
        self._left: Dict[str, List[str]] = {}
        self.count = 0

    def add(self, ftype: str, target: str, title: str, detail: str, tags: List[str]) -> None:
        self._rows[ftype] = self._rows.get(ftype, 0) + 1
        if self._rows[ftype] > MAX_ROWS:
            self._left.setdefault(ftype, []).append(target)
            return
        self._write(ftype, target, title, detail, tags)

    def _write(self, ftype, target, title, detail, tags) -> None:
        self._store.add_finding(module="core.baseline", type=ftype, severity=Severity.INFO,
                                target=target, title=title, detail=detail,
                                tags=["baseline", "change", *tags])
        self.count += 1

    def finish(self, target: str) -> None:
        for ftype, targets in self._left.items():
            what = ftype.replace("change_", "").replace("_", " ")
            self._write(ftype, target or "(run)", f"{len(targets)} more: {what}",
                        "Not listed one by one: " + _listing(dict.fromkeys(targets), 200) + ".",
                        ["more"])


def run_baseline(ctx) -> None:
    """Terminal pass entry point. Gated by ``baseline_enabled``; never raises
    anything the caller cannot absorb (the caller is failure-isolated too)."""
    cfg = ctx.config
    if not bool(getattr(cfg, "baseline_enabled", True)):
        return
    run = getattr(ctx.store, "run", None)
    if run is None:
        return
    current = _current(ctx, run)

    from reporting.history import earlier_runs
    earlier = earlier_runs(current, cfg)         # newest first, each read when it is needed
    try:
        previous, passed = pick_previous(current, earlier)
    except Exception as e:  # noqa: BLE001
        log.error("baseline: looking up the previous run failed: %s", e)
        previous, passed = None, []

    summary = compute_changes(current, previous,
                              (r for r in earlier if not _passed_over(r) and not _is_empty(r)))
    summary["passed_over"] = passed
    ctx.store.set("baseline", summary)
    if not summary["has_previous"]:
        ctx.log.info("baseline: no earlier usable run of this workflow and target%s — "
                     "baseline established",
                     f" ({len(passed)} unfinished or empty)" if passed else "")
        return
    _save_summary(ctx, summary)

    out = _Writer(ctx.store)
    _write_hosts(out, summary, present_hosts(current), current, device_names.load(cfg))
    _write_services(out, summary)
    _write_findings(out, summary)
    _write_not_checked(out, summary, str(current.get("target") or ""))
    out.finish(str(current.get("target") or ""))
    ctx.log.info("baseline: %d change finding(s) vs run %s", out.count,
                 summary["previous_run_id"])


def _save_summary(ctx, summary: dict) -> None:
    """The short form, saved with the run as ``stats["changes"]``. ``findings`` is what the
    report's diff shows (``reporting.history.diff_runs``)."""
    annotate = getattr(ctx.store, "annotate", None)
    if annotate is None:
        return
    annotate("changes", {
        "previous_run_id": summary["previous_run_id"],
        "previous_started_at": summary["previous_started_at"],
        "notes": list(summary["notes"]), "passed_over": summary["passed_over"][:10],
        "counts": {k: len(v) for k, v in {**summary, "new_services": _newly_open(summary)}.items()
                   if isinstance(v, list) and k not in ("notes", "passed_over")},
        "findings": {group: {"count": len(keys), "keys": keys[:MAX_KEYS]}
                     for group, keys in summary["findings"].items()},
        "missing_hosts": [h["host"] for h in summary["missing_hosts"]],
        "not_checked_hosts": list(summary["not_checked_hosts"])})


def _about(asset: dict) -> str:
    return ", ".join(str(asset[k]) for k in ("hostname", "device_type", "vendor", "mac")
                     if asset.get(k))


def _write_hosts(out: _Writer, s: dict, hosts: Dict[str, dict], run: dict,
                 names: Dict[str, str] = {}) -> None:
    """``names``: what the owner calls a device, or Sentinel one of its own, by its key."""
    def given(ip: str) -> str:
        return names.get(device_names.key_of(ip, hosts.get(ip, {})), "")
    radio, heard = _dict(run.get("stats")).get("radio"), _first_heard(run)
    ports = _by_host(s["new_services"])
    also = {main: f" It also had the address {second} during this run."
            for second, main in s["second_addresses"].items()}
    for ip in s["new_hosts"]:
        about, first = _about(hosts.get(ip, {})), heard.get(_mac(hosts.get(ip, {}).get("mac")))
        out.add("change_new_host", ip, f"New host since last run: {_host_label(ip, given(ip))}",
                "This host was not present in the previous comparable run."
                + (f" {about}." if about else "")
                + (f" Its radio was first heard {_on_day(first)}." if first else "")
                + (f" Open ports: {_listing(ports[ip])}." if ports.get(ip) else "")
                + also.get(ip, ""),
                ["new-host"])
    for h in s["returned_hosts"]:
        a = hosts.get(h["host"], {})
        name = given(h["host"]) or str(a.get("hostname") or a.get("vendor") or "")
        out.add("change_host_returned", h["host"],
                f"Host is back: {_host_label(h['host'], name)}",
                "The previous scan of this kind did not see it. The last scan of this kind that "
                f"did was on {h['last_seen'][:16].replace('T', ' ')} UTC"
                + (f", at {h['from']}" if h["from"] != h["host"] else "") + "."
                + also.get(h["host"], ""), ["host-returned"])
    for h in s["replaced_hosts"]:
        out.add("change_host_replaced", h["host"],
                f"A different device answers at {h['host']}",
                f"The hardware address changed from {h['from_mac']} to {h['to_mac']}. Usual "
                "causes: the address was given to another device, or a phone that changes "
                "its MAC.", ["host-replaced"])
    for h in s["moved_hosts"]:
        out.add("change_host_moved", h["host"], f"Host moved from {h['from']} to {h['host']}",
                f"The same device ({h['mac']}) had another address in the previous run."
                + also.get(h["host"], ""),
                ["host-moved"])
    told = {*s["new_hosts"], *(h["host"] for h in s["returned_hosts"] + s["moved_hosts"])}
    for ip in s["added_addresses"]:
        main = s["second_addresses"][ip]
        if main not in told:                     # nothing above has named it
            out.add("change_second_address", ip,
                    f"{_host_label(main, str(hosts.get(main, {}).get('hostname') or ''))} "
                    f"also answers at {ip}",
                    f"Both addresses belong to the hardware address {_mac(hosts[main].get('mac'))}. "
                    "Usual cause: the device got a new address during the scan. A Wi-Fi repeater "
                    "that speaks for a device behind it looks the same.", ["second-address"])
    for h in s["missing_hosts"]:
        detail = "It was present in the previous comparable run and did not respond in this one"
        detail += (", not even to a direct probe" if h["probed_directly"] else "") + "."
        tags = ["host-missing"]
        if h["own_hotspot"]:
            detail += " It has opened its own hotspot."
            tags.append("own-hotspot")
        elif h["heard_on_wifi"]:
            tags += ["heard-on-wifi"] if radio else []
            detail += (" Its Wi-Fi radio was heard during this run, so it is switched on and "
                       "in range.")
        elif _disturbed(run):
            detail += " The radio was disturbed for a part of that time."
        else:
            detail += " It may be switched off, asleep or gone."
        if h["ports"]:
            detail += f" Open ports last time: {_listing(h['ports'])}; not checked this time."
        out.add("change_host_missing", h["host"],
                f"Host did not respond: {_host_label(h['host'], h['name'] or h['vendor'])}",
                detail, tags)


def _newly_open(s: dict) -> List[dict]:
    """The ports that were opened since. Those of a new host belong to its own entry."""
    fresh = set(s["new_hosts"])
    return [p for p in s["new_services"] if p["host"] not in fresh]


def _write_services(out: _Writer, s: dict) -> None:
    groups = ((_newly_open(s), "change_new_service", "new-service",
               ("New open port", "New open ports"),
               "Not open when this host was last checked."),
              (s["closed_services"], "change_service_closed", "service-closed",
               ("Port no longer open:", "Ports no longer open:"),
               "Open when this host was last checked; checked again and not open now."))
    for services, ftype, tag, titles, detail in groups:
        for ip, ports in _by_host(services).items():
            out.add(ftype, ip, f"{titles[len(ports) > 1]} {_listing(ports, 12)} on {ip}",
                    f"{detail} Ports: {_listing(ports)}.",
                    [tag] + [f"port:{p.partition('/')[0]}" for p in ports[:20]])
    for c in s["changed_versions"]:
        port = _port_text(c["port"], c.get("proto", "tcp"))
        out.add("change_service_version", c["host"],
                f"Service version changed on {c['host']}:{port}",
                f"{c['from']} -> {c['to']}", ["version", f"port:{c['port']}"])


def _write_findings(out: _Writer, s: dict) -> None:
    for v in s["new_vulns"]:
        out.add("change_new_vuln", v["target"], f"New vulnerability since last run: {v['title']}",
                f"Newly matched this run (severity {v['severity']}"
                + (", KEV-listed" if v["kev"] else "") + ").",
                ["new-vuln", f"sev:{v['severity']}"]
                + [t for t in v["tags"] if t.startswith("cve:") or t == "kev"])
    for v in s["new_kev"]:
        out.add("change_new_kev", v["target"],
                f"New KEV-listed exposure since last run: {v['title']}" if not v["first_checked"]
                else f"KEV-listed exposure reported for the first time: {v['title']}",
                "This known-exploited (CISA KEV) vulnerability was not reported, or not yet "
                "on the list, in the previous run." if not v["first_checked"] else
                "This known-exploited (CISA KEV) vulnerability was never reported before. No "
                "earlier run had checked for it here, so it may be older than this run.",
                ["new-kev", "kev", f"sev:{v['severity']}"]
                + [t for t in v["tags"] if t.startswith("cve:")])
    for c in s["new_chains"]:
        out.add("change_new_chain", c["target"],
                f"New attack chain since last run: {c['title']}",
                f"A correlation chain (severity {c['severity']}) appeared that was not "
                "present in the previous run.", ["new-chain", f"sev:{c['severity']}"])
    for v in s["resolved_vulns"]:
        out.add("change_resolved_vuln", v["target"], f"Resolved since last run: {v['title']}",
                "Reported when this was last checked; it was checked again and is gone.",
                ["resolved"])


def _write_not_checked(out: _Writer, s: dict, target: str) -> None:
    """ONE finding for everything the comparison could not settle, so that silence is
    never read as "fixed", nor a first look as "new"."""
    parts = list(s["notes"])
    if s["not_checked_hosts"]:
        parts.append(f"{_plural(len(s['not_checked_hosts']), 'earlier host')} not looked for: "
                     f"{_listing(s['not_checked_hosts'])}.")
    if s["not_checked_services"]:
        ports = _by_host(s["not_checked_services"])
        parts.append(f"{_plural(len(s['not_checked_services']), 'earlier open port')} not "
                     "checked again: " + "; ".join(
                         f"{ip}: {_listing(p, 12)}" for ip, p in list(ports.items())[:MAX_ROWS])
                     + ".")
    if s["not_checked_vulns"]:
        n = len(s["not_checked_vulns"])
        parts.append(f"{_plural(n, 'earlier vulnerability finding')} not proven to be gone: "
                     "not checked again, or the same software still answers there.")
    if s["first_checked_hosts"] or s["first_checked_services"]:
        ports = _by_host(s["first_checked_services"])
        parts.append("Looked at for the first time, so not known to be new: " + "; ".join(
            s["first_checked_hosts"][:MAX_ROWS]
            + [f"{ip}: {_listing(p, 12)}" for ip, p in list(ports.items())[:MAX_ROWS]]) + ".")
    first = s["first_checked_vulns"] + s["first_checked_chains"]
    if first:
        parts.append(f"{_plural(len(first), 'finding')} reported for the first time where no "
                     "earlier run is known to have looked, or had the CVE data for it, so not "
                     "known to be new: "
                     + _listing([f"{v['title']} ({v['target']})" for v in first], 12) + ".")
    if not parts:
        return
    if s["passed_over"]:
        parts.append(f"{_plural(len(s['passed_over']), 'newer run')} passed over because "
                     "unfinished or empty.")
    out.add("change_not_checked", target or "(run)",
            f"Compared with {s['previous_run_id']}: some things could not be compared",
            " ".join(parts), ["not-checked"])
