# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Data schema for Sentinel results.

One run -> one `RunResult` -> one JSON file. Everything here is a plain
dataclass of JSON-friendly types (str-enums, string timestamps, lists/dicts) so
`json.dumps(dataclasses.asdict(run), default=str)` just works.
"""
from __future__ import annotations

import ipaddress
import math
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from functools import lru_cache
from typing import Any, Dict, Iterable, List, Optional, Tuple


class Severity(str, Enum):
    """Severity levels. Subclassing str means `Severity.HIGH` serializes to
    the bare string "high" with no special encoder."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# Numeric order for sorting findings in reports (higher = worse).
SEVERITY_RANK: Dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


NO_TIME = -math.inf                      # what moment says of no time: older than everything


def utcnow_iso() -> str:
    """ISO-8601 UTC timestamp string (seconds precision, trailing 'Z')."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_order(run: Any) -> Tuple[float, str]:
    """Sort key for runs: when they started, then their id. A start that is missing or is
    no date counts as older than every real one, so that a damaged file can never pass for
    the latest scan."""
    return moment(_field(run, "started_at", "")), str(_field(run, "run_id", ""))


def run_end(run: Any) -> Tuple[str, str]:
    """``(how, why)`` a run ended, as its file tells it. How: "complete", "stopped", "error",
    "unfinished" when no end is recorded (it still runs, or was cut off), or "" for a finished
    one from before v5. Those kept no status; one that was stopped has the engine's note."""
    stats = _stats(run)
    status, why = stats.get("status"), str(stats.get("status_reason") or "")
    if status != "error" and not _field(run, "finished_at"):
        return "unfinished", why
    if status in ("complete", "stopped", "error"):
        return status, why
    for f in _items(_field(run, "findings")):
        if _field(f, "module") == "orchestrator" and "stopped" in _items(_field(f, "tags")):
            return "stopped", str(_field(f, "detail") or _field(f, "title") or "")
    return "", why


def moment(value: Any) -> float:
    """An ISO time as seconds; NO_TIME when it is none."""
    return _seconds(str(value))


@lru_cache(maxsize=4096)                 # comparing runs asks for the same few hundred
def _seconds(text: str) -> float:
    try:
        t = datetime.fromisoformat(text.strip())
        return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp()
    except (ValueError, OverflowError):
        return NO_TIME


def _slug_workflow(workflow: str) -> str:
    """Lowercase the workflow, collapsing any non-alphanumeric run to '-'."""
    s = re.sub(r"[^a-z0-9]+", "-", str(workflow).lower()).strip("-")
    return s or "workflow"


def _slug_target(target: str) -> str:
    """Filesystem-safe target slug: '/' and ':' -> '-', strip anything outside
    [a-z0-9._-]. e.g. '10.77.1.0/24' -> '10.77.1.0-24'."""
    s = str(target).strip().lower().replace("/", "-").replace(":", "-")
    return re.sub(r"[^a-z0-9._-]+", "", s).strip("-")


def make_run_id(workflow: str, target: str = "") -> str:
    """Human-readable, filesystem-safe, time-sortable, unique run id.

    Shape: ``YYYY-MM-DD_HH-MM_<workflow>_<target>_<shortid>`` e.g.
    ``2026-10-09_18-28_quick-recon_10.77.1.0-24_e369d6``. The minute-precision
    timestamp keeps ids lexically time-sortable; the 6-char uuid keeps them
    unique. The target segment is omitted when empty (e.g. wireless runs).
    """
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M")
    parts = [stamp, _slug_workflow(workflow)]
    tgt = _slug_target(target)
    if tgt:
        parts.append(tgt)
    parts.append(uuid.uuid4().hex[:6])
    return "_".join(parts)


# The time in a run id. The first runs had 20261009T182800_ in place of 2026-10-09_18-28_.
_ID_TIME = re.compile(r"(\d{4})-?(\d\d)-?(\d\d)[_T](\d\d)-?(\d\d)(?:\d\d)?_")


def id_moment(run_id: Any) -> float:
    """The minute a scan began in, by its id, for a result file that does not tell it any more;
    NO_TIME when this is no run id."""
    m = _ID_TIME.match(str(run_id))
    return moment("{}-{}-{}T{}:{}".format(*m.groups())) if m else NO_TIME


_SPELLED = {"wifi": "Wi-Fi", "esp": "ESP", "ids": "IDS", "recheck": "check after a repair"}


RECHECK = "recheck"                        # the workflow of a check after a repair


def is_recheck(run: Any) -> bool:
    """A check after a repair asks one device for a few ports. It is a run like any other, but
    it must not pass for the last scan of the network."""
    return isinstance(run, dict) and run.get("workflow") == RECHECK


def workflow_title(name: Any) -> str:
    """A workflow as people read it: "quick_recon" -> "Quick recon", "wifi_scan" ->
    "Wi-Fi scan"."""
    text = " ".join(_SPELLED.get(w.lower(), w)
                    for w in str(name or "").replace("_", " ").split()) or "scan"
    return text[0].upper() + text[1:]


RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def valid_run_id(run_id) -> bool:
    """True iff run_id is a non-empty, filesystem-safe id (no path separators, no
    '..', leading alphanumeric). Gate a caller-supplied id with this before it is
    used to build the results-file path."""
    return (isinstance(run_id, str) and bool(run_id)
            and ".." not in run_id and "/" not in run_id and "\\" not in run_id
            and bool(RUN_ID_RE.match(run_id)))


def coerce_severity(value) -> str:
    """Accept a Severity or a str; return the canonical lowercase string.

    Unknown strings fall back to "info" rather than raising — a plugin should
    never crash a run over a typo'd severity.
    """
    if isinstance(value, Severity):
        return value.value
    s = str(value).strip().lower()
    return s if s in SEVERITY_RANK else Severity.INFO.value


@dataclass
class Finding:
    finding_id: str
    module: str
    type: str
    severity: str                      # canonical lowercase; see coerce_severity
    target: str
    title: str
    detail: str = ""
    evidence: str = ""
    timestamp: str = field(default_factory=utcnow_iso)
    tags: List[str] = field(default_factory=list)


@dataclass
class Asset:
    ip: str                            # host IP, or a BSSID/station MAC for Wi-Fi assets
    alive: bool = False
    mac: str = ""
    vendor: str = ""
    hostname: str = ""
    open_ports: List[int] = field(default_factory=list)
    os_guess: str = ""
    # --- enriched recon detail (red.recon_nmap); all optional, default-empty so
    # older assets / other modules are unaffected and old result JSONs that lack
    # them read back fine (readers must use .get with defaults). ---
    os_accuracy: Optional[int] = None  # best OS match accuracy %, or None
    device_type: str = ""              # ONE coherent guess (never two labels)
    device_confidence: str = ""        # "high" | "medium" | "low" (heuristic)
    device_reasoning: str = ""         # short "why" for the device_type guess
    # per-port rich detail: [{port, proto, state, service, product, version,
    # extrainfo, banner}] — open_ports (above) stays the simple int list.
    ports: List[Dict] = field(default_factory=list)
    scripts: Dict = field(default_factory=dict)   # NSE: "script-id" -> output (truncated+noted)
    tls: Dict = field(default_factory=dict)        # optional cert summary
    http: Dict = field(default_factory=dict)       # optional {server, title}
    # --- wireless (red.wifi_scan); defaults keep host assets byte-identical ---
    kind: str = "host"                 # "host" | "wifi_ap" | "wifi_client"
    ssid: str = ""                     # AP network name (ESSID)
    channel: str = ""                  # Wi-Fi channel (string; "" = unknown)
    encryption: str = ""               # e.g. "WPA2", "WEP", "OPEN"
    signal: str = ""                   # signal/power as reported (dBm string)
    # --- generic per-module metadata (additive; defaults keep other assets
    # byte-identical). e.g. blue.esp_sensor stashes the ESP's latest
    # heartbeat/status here (mode, channel, frames_seen, uptime, alive, ...).
    extra: Dict = field(default_factory=dict)
    # --- provenance (Scan Engine v5; additive). HOW this asset is known to exist:
    # liveness-evidence tokens such as "arp-unicast", "arp-sweep", "nmap-ping",
    # "passive", "neighbour" (see core.hostdisc.METHOD_LABELS). A list field, so
    # the store unions evidence from every module / pass that saw the host.
    discovered_by: List[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# counting hosts: ONE definition, for every page, report and comparison
# --------------------------------------------------------------------------- #
# asset kind -> the counter it belongs to (a kind not listed here counts as "other").
_KIND_COUNTER = {"wifi_ap": "wifi_aps", "wifi_client": "wifi_clients",
                 "esp_sensor": "sensors", "sensor": "sensors"}
EXTRA_COUNTERS = ("wifi_aps", "wifi_clients", "sensors", "other")
_IP_RANGE_RE = re.compile(r"(\d+\.\d+\.\d+\.)(\d+)-(?:\d+\.\d+\.\d+\.)?(\d+)")


def _field(obj: Any, name: str, default: Any = None) -> Any:
    """Read a field of a dataclass or of the dict it was saved as."""
    value = obj.get(name) if isinstance(obj, dict) else getattr(obj, name, None)
    return default if value is None else value


def _items(value: Any) -> list:
    return list(value) if isinstance(value, (list, tuple, set)) else []


def _stats(run: Any) -> dict:
    stats = _field(run, "stats", {})
    return stats if isinstance(stats, dict) else {}


def _spec_networks(spec: Any) -> Optional[list]:
    """The networks a target/scope text names; None when part of it is a name."""
    out: list = []
    for tok in re.split(r"[,\s]+", str(spec or "").strip()):
        if not tok:
            continue
        m = _IP_RANGE_RE.fullmatch(tok)
        try:
            if m:
                pieces = list(ipaddress.summarize_address_range(
                    ipaddress.ip_address(m.group(1) + m.group(2)),
                    ipaddress.ip_address(m.group(1) + m.group(3))))
                # Every address of a range is a host. The ends of a CIDR read as network
                # and broadcast address, so those are listed by themselves as well (the
                # orchestrator writes a run's scope the same way).
                out += pieces + [ipaddress.ip_network(end) for n in pieces
                                 if n.num_addresses > 2 for end in (n[0], n[-1])]
            else:
                out.append(ipaddress.ip_network(tok, strict=False))
        except (ValueError, TypeError):
            return None
    return out


def run_networks(run: Any) -> list:
    """The networks a run was pointed at: its target plus any declared scope. Empty
    when that cannot be told (a Wi-Fi run, an unresolved name) = no boundary."""
    stats = _stats(run)
    nets = _spec_networks(_field(run, "target", ""))
    if nets is None:                             # a hostname: what it resolved to
        nets = _spec_networks(",".join(map(str, _items(stats.get("target_ips")))))
        if not nets:
            return []
    for entry in _items(stats.get("scope")):
        more = _spec_networks(entry)
        if more is None:
            return []
        nets.extend(more)
    return nets


def _ip(value: Any):
    try:
        return ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None


def _no_device(ip) -> bool:
    return ip.is_multicast or ip.is_unspecified or str(ip) == "255.255.255.255"


class HostBounds:
    """Which addresses can be a device: those inside `networks` (none given = anywhere),
    except the first and last address of a real network. Which ones those are is decided
    by ``core.triggers.scope_edges``, as for a running scan; `connected` are the networks
    the appliance was part of."""

    def __init__(self, networks: Iterable = (), connected: Iterable = ()) -> None:
        from core.triggers import scope_edges          # it imports this module
        self.networks = list(networks or ())
        self._edges = scope_edges(map(str, self.networks), map(str, connected or ()))

    def place(self, value: Any) -> str:
        """``"host"``, ``"edge"`` (a network, broadcast or multicast address: never a
        device), ``"outside"``, or "" when `value` is not an IP address."""
        ip = _ip(value)
        if ip is None:
            return ""
        if _no_device(ip) or ip in self._edges:
            return "edge"
        return "host" if not self.networks or any(ip in n for n in self.networks) else "outside"


def _host_kind(run: Any) -> list:
    return [a for a in _items(_field(run, "assets", []))
            if str(_field(a, "kind", "") or "host") == "host"]


def run_bounds(run: Any) -> HostBounds:
    """The :class:`HostBounds` of one run. A target that describes none of the hosts the
    run recorded is no boundary for them."""
    nets = run_networks(run)
    ips = [ip for a in _host_kind(run) for ip in [_ip(_field(a, "ip", ""))]
           if ip is not None and not _no_device(ip)]
    if ips and not any(ip in n for ip in ips for n in nets):
        nets = []
    network = _stats(run).get("network")
    return HostBounds(nets, _items(_field(network, "lans", [])) if network else ())


def host_assets(run: Any) -> list:
    """The assets of a run (RunResult or loaded JSON) that are IP hosts in the scanned
    network, whether or not they were alive. Wi-Fi stations, sensors and broadcast
    addresses are not hosts."""
    bounds = run_bounds(run)
    return [a for a in _host_kind(run) if bounds.place(_field(a, "ip", "")) == "host"]


def is_up(asset: Any) -> bool:
    """Did this host answer? An open port is an answer too, also when the module that
    found it did not set ``alive``."""
    return bool(_field(asset, "alive", False) or _field(asset, "open_ports", None))


def host_counts(run: Any) -> Dict[str, int]:
    """How many of what a run saw, from its assets, so it is right for old result files
    too (their stored ``hosts_up`` also counted Wi-Fi stations):

      hosts_up      IP hosts that answered (see is_up)   <- THE host count
      hosts_total   IP hosts recorded, alive or not
      wifi_aps / wifi_clients / sensors
      other         anything else, incl. broadcast and out-of-network addresses
      assets_total  every asset

    A run without assets (or whose assets carry no liveness) falls back to the stored
    ``hosts_up``."""
    assets = [a for a in _items(_field(run, "assets", [])) if a is not None]
    hosts = host_assets(run)
    out = {"hosts_up": sum(map(is_up, hosts)),
           "hosts_total": len(hosts), "wifi_aps": 0, "wifi_clients": 0, "sensors": 0,
           "other": 0, "assets_total": len(assets)}
    for a in assets:
        kind = str(_field(a, "kind", "") or "host")
        if kind != "host":
            out[_KIND_COUNTER.get(kind, "other")] += 1
    out["other"] += sum(1 for a in assets
                        if str(_field(a, "kind", "") or "host") == "host") - len(hosts)
    unknown = hosts and all(isinstance(a, dict) and "alive" not in a for a in hosts)
    if isinstance(run, dict) and (unknown or not assets):
        stats = run.get("stats")
        try:
            out["hosts_up"] = int((stats if isinstance(stats, dict) else {}).get("hosts_up") or 0)
        except (TypeError, ValueError, OverflowError):
            pass
    return out


@dataclass
class RunResult:
    run_id: str
    workflow: str
    target: str
    started_at: str
    schema_version: int = 1
    finished_at: str = ""
    findings: List[Finding] = field(default_factory=list)
    assets: List[Asset] = field(default_factory=list)
    stats: Dict = field(default_factory=dict)

    def compute_stats(self) -> None:
        """Recompute `stats` from current findings/assets. Called at finalize."""
        by_sev = {k: 0 for k in SEVERITY_RANK}
        for f in self.findings:
            # coerce_severity always returns a key present in by_sev, so += is safe.
            by_sev[coerce_severity(f.severity)] += 1
        self.stats = self.stats if isinstance(self.stats, dict) else {}
        counts = host_counts(self)
        core = {
            "hosts_up": counts["hosts_up"],        # IP hosts only (see host_counts)
            "assets_total": len(self.assets),
            "findings_total": len(self.findings),
            "findings_by_severity": by_sev,
        }
        # What else was seen, each under its own name and only when there is any, so a
        # plain network run serialises exactly as before (readers: .get(name, 0)).
        core.update({k: counts[k] for k in EXTRA_COUNTERS if counts[k]})
        # Run-level records a module attached through Store.annotate() (e.g. recon's
        # discovery coverage) live beside the counters and survive a recompute.
        kept = {k: v for k, v in self.stats.items()
                if k not in core and k not in EXTRA_COUNTERS}
        self.stats = {**core, **kept}
