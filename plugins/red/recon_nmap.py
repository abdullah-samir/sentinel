# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""red.recon_nmap — Nmap recon (Phase 1).

Real host discovery + port / service (+ OS, when privileged) scan of the run
target via python-nmap (explicit arg list, never shell=True).

Scan profile (fast vs full):
  * fast  — top ~100 ports, no ``-sV`` (service NAME only, from nmap's port
            table), no ``-O``. The default for /24-or-larger targets, where a
            full version scan is too slow on the Pi.
  * full  — top-1000 ports + ``-sV`` service/version (and ``-O`` when
            privileged). The default for a single host / small range.
Mode precedence: CLI flag (``--fast``/``--full``) overrides config
(``nmap_fast``), which overrides the target-size auto-default.

Privilege: ``-sS`` (SYN) + ``-O`` require ``config.nmap_privileged`` ("Privileged
scan mode"). The elevation comes from root when the process is root, else from the
tightly-scoped ``sudo nmap`` grant (deploy/sudoers.d/sentinel-wifi) — the dashboard
never runs as root. With privileged mode off, those options are refused up front.

Host discovery: ``config.nmap_pn`` (``--pn`` / ``SENTINEL_NMAP_PN``) adds ``-Pn``,
which skips host discovery and treats every address as up. Useful for hosts that
drop ping, but **much slower on a large CIDR** (every host is fully scanned).
Composes with fast/full and privileged.

Timeout: ``config.nmap_timeout`` maps to nmap ``--host-timeout``; nmap finishes
cleanly and every host that completed in time is saved (partial results are
kept, not discarded, and a timed-out host never errors the run).

Emits one Asset per up host (``alive=True``, open_ports, os_guess, mac/vendor
when on-link) and one Finding per open service, weighting cleartext/legacy
exposures highest.
"""
from __future__ import annotations

import ipaddress
import os
import re
from shutil import which
from typing import List, Optional, Tuple

from core.module import Module, Manifest
from core.registry import register
from core.schema import Severity

FAST_TOP_PORTS = 100
FULL_TOP_PORTS = 1000

# Stage-1 "thorough" host discovery: probe every common way a live host answers,
# not just nmap's default (ICMP echo + TCP SYN 443 + TCP ACK 80 + ICMP timestamp),
# so a host that drops ICMP or those two ports is still found. A SUPERSET of the
# default -sn probes, so it never finds FEWER hosts.
#
# PRIVILEGE MATTERS: the raw-socket probes (ICMP -PE/-PP/-PM, TCP ACK -PA, UDP -PU)
# need root. Unprivileged nmap does not merely downgrade -PU — it ABORTS the whole
# scan ("UDP Ping (-PU) only works if you are root ... QUITTING!"), which would yield
# ZERO hosts. So the probe mix is privilege-aware: privileged (root / scoped sudo)
# gets the full multi-protocol set; unprivileged gets TCP SYN pings only, which nmap
# downgrades to a working TCP connect ping across many ports — still a superset of
# the default -sn's two TCP probes, so it never finds fewer hosts. (ARP ping also
# needs raw sockets; nmap uses it automatically on-link on the privileged path.)
_THOROUGH_DISCOVERY_TCP_PORTS = (
    "21,22,23,25,53,80,110,135,139,143,443,445,993,995,1723,3306,3389,5900,8080")
_THOROUGH_DISCOVERY_PROBES_PRIV = [
    "-PE", "-PP", "-PM",                                   # ICMP echo / timestamp / netmask
    f"-PS{_THOROUGH_DISCOVERY_TCP_PORTS}",                 # TCP SYN ping
    "-PA80,443,3389",                                      # TCP ACK ping (stateless-FW traversal)
    "-PU53,67,123,135,137,138,161,500,520,631,1434",       # UDP ping (root only)
]
_THOROUGH_DISCOVERY_PROBES_UNPRIV = [
    f"-PS{_THOROUGH_DISCOVERY_TCP_PORTS}",                 # TCP connect ping (no root needed)
]

# Common UDP service ports, roughly by real-world prevalence. A UDP scan (-sU) across
# all 65535 ports can never finish under a per-host timeout, so when a UDP technique
# meets an all-ports (-p-) selection we bound UDP to the top-N of this list while TCP
# keeps full coverage. Deliberately excludes the ephemeral range (>=32768) — those are
# transient client sockets, not services.
UDP_TOP_PORTS = [
    53, 67, 68, 69, 88, 111, 123, 135, 136, 137, 138, 139, 161, 162, 177, 192, 199,
    389, 407, 427, 443, 445, 464, 497, 500, 514, 515, 518, 520, 593, 623, 626, 631,
    749, 750, 996, 997, 998, 999, 1022, 1023, 1025, 1026, 1027, 1028, 1029, 1030,
    1194, 1433, 1434, 1645, 1646, 1701, 1718, 1719, 1812, 1813, 1900, 2000, 2048,
    2049, 2123, 2152, 2222, 3283, 3456, 4444, 4500, 5000, 5060, 5353, 5355, 5632,
    9200, 10000, 11211, 17185, 20031, 30718, 31337,
]
LARGE_TARGET_HOSTS = 256   # /24 (or larger) => fast by default


def _classify(port: int, name: str, blob: str) -> Tuple[Severity, str]:
    """Severity + reason for an open service, keyed by nmap service name then
    port. `blob` is the lowercased name+product+version+extrainfo, used to spot
    SMBv1. Works with name-only data (fast mode) or full version strings."""
    n = name.lower()
    if n == "telnet" or port == 23:
        return Severity.HIGH, "Telnet exposes credentials in cleartext"
    if n in ("ftp", "ftp-data") or port in (20, 21):
        return Severity.HIGH, "FTP exposes credentials in cleartext"
    if n in ("exec", "login", "shell", "rlogin", "rsh") or port in (512, 513, 514):
        return Severity.HIGH, "Legacy r-service (cleartext remote access)"
    if n in ("microsoft-ds", "netbios-ssn", "smb") or port in (139, 445):
        if any(t in blob for t in ("smbv1", "smb1", "nt lm 0.12", "smb 1.0")):
            return Severity.HIGH, "SMBv1 enabled (legacy, exploitable)"
        return Severity.MEDIUM, "SMB file sharing exposed"
    if n in ("ms-sql-s", "mysql", "postgresql", "mongodb", "redis", "oracle-tns") \
            or port in (1433, 3306, 5432, 27017, 6379, 1521):
        return Severity.MEDIUM, "Database/cache service exposed to the network"
    if n == "ms-wbt-server" or port == 3389:
        return Severity.MEDIUM, "Remote Desktop (RDP) exposed"
    if n == "vnc" or 5900 <= port <= 5905:
        return Severity.MEDIUM, "VNC remote desktop exposed"
    if n in ("http", "http-alt", "http-proxy") or port in (80, 8000, 8080):
        return Severity.LOW, "Plaintext HTTP (no TLS)"
    if n in ("https", "ssh", "domain", "smtps", "imaps", "pop3s") or port in (22, 443):
        return Severity.INFO, "Service present"
    return Severity.INFO, "Open service"


def _is_large_target(target: str) -> bool:
    """True when `target` covers /24-or-larger (>=256 addresses). A single host
    or a hostname is small."""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False
    return net.num_addresses >= LARGE_TARGET_HOSTS


def _is_multi_host_target(target: str) -> bool:
    """True when `target` is a range/subnet of more than one address. A single
    IP, a /32-/128, or a hostname is single-host (host discovery adds nothing)."""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False                       # hostname / unparseable -> single host
    return net.num_addresses > 1


def _ip_sort_key(host: str):
    """Deterministic ordering: numeric by IP where possible, else lexical."""
    try:
        return (0, int(ipaddress.ip_address(host)))
    except ValueError:
        return (1, host)


# --------------------------------------------------------------------------- #
# enriched parsing + unified device-type inference (pure, unit-testable)
# --------------------------------------------------------------------------- #
_SCRIPT_MAX = 2000           # truncate a single NSE script's output beyond this

# nmap's own osclass "type" -> a friendly label (used when -O ran and matched).
_NMAP_TYPE_LABELS = {
    "general purpose": "Computer / general-purpose host",
    "router": "Router", "broadband router": "Router",
    "wap": "Wireless access point", "printer": "Printer",
    "storage-misc": "NAS / storage", "firewall": "Firewall", "switch": "Switch",
    "webcam": "IP camera", "media device": "Media device", "phone": "Phone",
    "game console": "Game console", "pda": "Mobile device",
    "specialized": "Specialized device", "power-device": "Power device",
    "bridge": "Bridge", "load balancer": "Load balancer",
}


def _truncate(s: str, limit: int = _SCRIPT_MAX) -> str:
    s = str(s)
    if len(s) <= limit:
        return s
    return s[:limit] + f"\n… [truncated {len(s) - limit} chars]"


def _concise_error(e) -> str:
    """A short, report-safe error string. A killed/timed-out nmap raises with the raw
    (often 20 KB, bytes-repr) partial XML as its message; never put that in a finding."""
    msg = str(e)
    if "<?xml" in msg or "<nmaprun" in msg or "<hosthint" in msg or len(msg) > 300:
        return "nmap produced no parseable output (interrupted, timed out, or crashed)."
    return msg


def _heur(label: str, confidence: str, why: str) -> dict:
    return {"device_type": label, "device_confidence": confidence,
            "device_reasoning": f"{why} (heuristic)"}


def infer_device_type(open_ports, services=None, vendor: str = "",
                      nmap_os_type: str = "", nmap_matched: bool = False) -> dict:
    """ONE coherent device-type guess with confidence + a short 'why'.

    Prefers nmap's own OS/device classification when ``-O`` ran AND matched
    (high confidence); otherwise falls back to port/service/MAC-vendor heuristics
    (clearly marked heuristic). Never returns two competing labels. Pure — no
    nmap object needed, so it unit-tests with and without OS data.
    """
    ports = {int(p) for p in (open_ports or [])}
    services = {int(k): str(v or "").lower() for k, v in (services or {}).items()}
    svc = " ".join(services.values())
    vlow = (vendor or "").lower()

    # 1) Trust nmap's fingerprint when it actually matched.
    if nmap_matched and nmap_os_type:
        key = nmap_os_type.strip().lower()
        label = _NMAP_TYPE_LABELS.get(key, nmap_os_type.strip().title())
        return {"device_type": label, "device_confidence": "high",
                "device_reasoning": f"nmap OS fingerprint classified this device as "
                                    f"'{nmap_os_type.strip()}'"}

    def has(*ps):
        return any(p in ports for p in ps)

    # 2) Heuristics — most specific first; the FIRST match wins (one guess).
    if has(9100, 515, 631) or "jetdirect" in svc or "printer" in svc or "ipp" in svc:
        return _heur("Printer", "medium", "print service port(s) open (9100/515/631)")
    if has(111, 2049) or "nfs" in svc:
        return _heur("NAS / file server", "medium", "NFS/portmapper port(s) open (111/2049)")
    if has(32400):
        return _heur("Media server", "medium", "Plex media-server port open (32400)")
    if has(1900) or "upnp" in svc or "ssdp" in svc:
        return _heur("Router / IoT gateway", "medium", "UPnP/SSDP present (1900)")
    if any(v in vlow for v in ("ubiquiti", "tp-link", "netgear", "mikrotik",
                               "asustek", "d-link", "zyxel", "aruba", "cisco")):
        return _heur("Router / access point", "medium", f"network-equipment MAC vendor ({vendor})")
    if has(53) and (has(80, 443, 23) or len(ports) <= 3):
        return _heur("Router / DNS gateway", "low", "DNS service open (53)")
    if has(3389) or has(445, 139):
        return _heur("Windows host", "medium", "SMB/RDP port(s) open (445/139/3389)")
    if "raspberry" in vlow:
        return _heur("Single-board computer (Raspberry Pi)", "medium", f"MAC vendor {vendor}")
    if has(22) and not has(80, 443, 8080, 8443):
        return _heur("Server / host (SSH)", "low", "SSH open, no web service")
    if has(80, 443, 8080, 8443):
        return _heur("Web server / appliance", "low", "HTTP(S) service open")
    if ports:
        return _heur("Networked host", "low",
                     f"{len(ports)} open port(s), no distinctive signature")
    return _heur("Host", "low", "no open ports observed")


def _first_cpe(info: dict) -> str:
    """nmap's CPE for a port, if any. python-nmap may expose it as a string or a
    list; return the first application/OS CPE string, else ''. Captured so
    blue.vuln_match (P4) can match on the authoritative CPE."""
    raw = info.get("cpe")
    if not raw:
        return ""
    cands = raw if isinstance(raw, (list, tuple)) else [raw]
    for c in cands:
        s = str(c or "").strip()
        if s.startswith("cpe:"):
            return s
    return ""


def _port_detail(proto: str, port: int, info: dict) -> dict:
    name = info.get("name", "") or ""
    product = info.get("product", "") or ""
    version = info.get("version", "") or ""
    extrainfo = info.get("extrainfo", "") or ""
    banner = " ".join(x for x in (product, version, extrainfo) if x)
    detail = {"port": int(port), "proto": proto, "state": info.get("state", "") or "",
              "service": name, "product": product, "version": version,
              "extrainfo": extrainfo, "banner": banner}
    # Additive: only present when nmap actually reported a CPE, so ports without
    # one serialize exactly as before (recon output unchanged by this capture).
    cpe = _first_cpe(info)
    if cpe:
        detail["cpe"] = cpe
    return detail


def _parse_ssl_cert(output: str) -> dict:
    d = {}
    for line in str(output).splitlines():
        line = line.strip()
        for key in ("Subject:", "Issuer:", "Not valid before:", "Not valid after:"):
            if line.startswith(key):
                d[key.rstrip(":").lower().replace(" ", "_")] = line[len(key):].strip()
    return d


def _extract_tls_http(scripts: dict):
    """Pull an optional TLS cert summary + HTTP server/title from NSE output."""
    tls, http = {}, {}
    for sid, out in scripts.items():
        low = sid.lower()
        if "ssl-cert" in low and not tls:
            tls = _parse_ssl_cert(out)
        if "http-title" in low:
            first = next((ln for ln in str(out).splitlines() if ln.strip()), "")
            http["title"] = first.strip()[:200]
        if "http-server-header" in low:
            http["server"] = str(out).strip()[:200]
    return tls, http


# --------------------------------------------------------------------------- #
# full option set: presets, safe arg building, validation, honest estimator
# --------------------------------------------------------------------------- #
# Presets seed an option set; the existing fast/full modes map onto quick/standard.
# A preset is a starting point — explicit per-field options still override it.
PRESETS = {
    "quick":    {"fast": True,  "version": False, "os": False, "scripts": "",
                 "ports": ("top", FAST_TOP_PORTS), "intensity": None},
    "standard": {"fast": False, "version": True,  "os": None,  "scripts": "default",
                 "ports": ("top", FULL_TOP_PORTS), "intensity": None},
    "thorough": {"fast": False, "version": True,  "os": None,  "scripts": "default,safe,discovery",
                 "ports": ("top", FULL_TOP_PORTS), "intensity": 7},
    "deep":     {"fast": False, "version": True,  "os": None,  "scripts": "default,safe,discovery",
                 "ports": ("all", None), "intensity": None},
}

_TECHNIQUE_FLAG = {"syn": "-sS", "connect": "-sT", "udp": "-sU", "ack": "-sA"}
_ROOT_TECHNIQUES = {"syn", "udp", "ack"}       # raw-socket techniques: need root
_INTRUSIVE_CATEGORIES = {"vuln", "intrusive", "exploit", "brute", "dos"}


def _validate_plan(scan_types: List[str], privileged: bool, explicit_os: bool) -> None:
    """Reject genuinely-incompatible combos with a clear reason (never silently).
    UDP (-sU) may run alongside one TCP method (e.g. SYN + UDP = -sS -sU), but nmap
    accepts only ONE TCP scan type — connect (-sT), syn (-sS) and ack (-sA) are all
    TCP scan types, so at most one of the three may be picked."""
    picked = [s for s in scan_types if s]
    for st in picked:
        if st not in _TECHNIQUE_FLAG:
            raise ValueError(f"unknown scan technique: {st!r}")
        if st in _ROOT_TECHNIQUES and not privileged:
            raise ValueError(f"the {st} scan technique ({_TECHNIQUE_FLAG[st]}) requires "
                             "root/privileged mode")
    tcp = [s for s in picked if s in ("connect", "syn", "ack")]
    if len(tcp) > 1:
        raise ValueError("nmap accepts only one TCP scan type — pick at most one of "
                         f"connect/syn/ack (you picked {', '.join(tcp)}); udp can be "
                         "added alongside.")
    if explicit_os and not privileged:
        raise ValueError("OS detection (-O) requires root/privileged mode")


def _resolve_plan(config, target: str, privileged: bool) -> dict:
    """Merge the preset (or fast/full default) with explicit per-field options
    into one normalized plan. Raises ValueError on an incompatible combo."""
    preset = (getattr(config, "nmap_preset", "") or "").strip().lower()
    if preset in PRESETS:
        base = dict(PRESETS[preset])
        fast = base["fast"]
    else:
        fast = config.nmap_fast if config.nmap_fast is not None else _is_large_target(target)
        base = {"fast": fast, "version": (not fast), "os": (None if not fast else False),
                "scripts": "", "ports": ("top", FAST_TOP_PORTS if fast else FULL_TOP_PORTS),
                "intensity": None}

    raw_st = (getattr(config, "nmap_scan_type", "") or "").strip().lower()
    scan_types = [s for s in re.split(r"[,\s]+", raw_st) if s]
    explicit_os = config.nmap_os is True
    _validate_plan(scan_types, privileged, explicit_os)
    if scan_types:
        # de-dupe, preserve order; one or more techniques run together (-sS -sU …)
        seen: List[str] = []
        for s in scan_types:
            if s not in seen:
                seen.append(s)
        techniques = [_TECHNIQUE_FLAG[s] for s in seen]
    else:
        techniques = ["-sS" if privileged else "-sT"]

    # Port-selection precedence (explicit full-port selection wins over a preset's
    # top-ports): the all-ports flag -> -p- unconditionally; then an explicit
    # custom -p spec (a deliberate narrowing); then a preset that itself selects
    # all ports (e.g. "deep") -> -p-, so a lingering top_ports value never
    # downgrades it; then an explicit top_ports; else the preset/default.
    base_all_ports = base["ports"][0] == "all"
    if getattr(config, "nmap_all_ports", False):
        ports = ("all", None)
    elif (getattr(config, "nmap_port_spec", "") or "").strip():
        ports = ("custom", config.nmap_port_spec.strip())
    elif base_all_ports:
        ports = ("all", None)
    elif config.nmap_top_ports and config.nmap_top_ports > 0:
        ports = ("top", config.nmap_top_ports)
    else:
        ports = base["ports"]

    # Treat an empty string the same as None ("unset") — bool("") would wrongly
    # read a blank field as an explicit "version off" and silently starve -sV.
    _ver = config.nmap_version
    version = bool(_ver) if _ver not in (None, "") else bool(base["version"])
    intensity = config.nmap_version_intensity
    if intensity is None:
        intensity = base.get("intensity")

    _os = config.nmap_os
    if _os not in (None, ""):
        os_on = bool(_os) and privileged
    else:
        base_os = base["os"]
        os_on = privileged if base_os is None else (bool(base_os) and privileged)

    scripts = (getattr(config, "nmap_scripts", "") or "").strip() or base.get("scripts", "")

    # -T5 ("insane") drops packets and hurts UDP accuracy on a /24, worsening the
    # host-timeout kills; clamp it to -T4 ("aggressive") for large targets.
    timing = config.nmap_timing or "4"
    timing_clamped = False
    if _is_large_target(target) and str(timing) == "5":
        timing = "4"
        timing_clamped = True            # reflected in the launcher so T5->T4 is visible

    # Keep an all-ports (-p-) TCP sweep from crawling under packet loss / heavy concurrent
    # load: without a floor, nmap's congestion control can slow the 65535-port SYN sweep to
    # a crawl and the per-host timeout then truncates it to 0 open TCP — the dominant cause
    # of the run-to-run TCP swings. A modest floor bounds it (tens of seconds/host on a LAN,
    # measured). It applies ONLY to an actual all-ports TCP port scan — never a ping-only
    # run, and never a UDP sweep (UDP is always a bounded top-N, where forcing a rate would
    # only defeat nmap's UDP congestion control) — and only when the operator set none.
    ping_only = bool(getattr(config, "nmap_ping_only", False))
    has_tcp_scan = (not ping_only) and any(t in ("-sS", "-sT", "-sA") for t in techniques)
    explicit_min_rate = int(getattr(config, "nmap_min_rate", 0) or 0)
    min_rate = explicit_min_rate
    min_rate_derived = False
    if not explicit_min_rate and ports[0] == "all" and has_tcp_scan:
        min_rate = _ALL_PORTS_MIN_RATE
        min_rate_derived = True

    return {"fast": fast, "techniques": techniques, "privileged": bool(privileged),
            "ping_only": ping_only,
            "thorough_discovery": bool(getattr(config, "nmap_thorough_discovery", False)),
            "pn": bool(config.nmap_pn), "ports": ports, "version": version,
            "intensity": intensity, "os": os_on, "scripts": scripts,
            "traceroute": bool(getattr(config, "nmap_traceroute", False)),
            "reason": bool(getattr(config, "nmap_reason", False)),
            "min_rate": min_rate, "min_rate_derived": min_rate_derived,
            "max_retries": getattr(config, "nmap_max_retries", None),
            "udp_top_ports": getattr(config, "nmap_udp_top_ports", 80),
            "timing": timing, "timing_clamped": timing_clamped,
            "timeout": config.nmap_timeout,
            "broad_timeout_floor": getattr(config, "nmap_broad_timeout_floor", 1800)}


_MAX_PORT = 65535
# A top/custom port count above this is a "broad" sweep whose per-host scan does
# not finish in a small fixed --host-timeout (see _effective_host_timeout). The
# default fast/full sets (top-100 / top-1000) stay below it and keep 300s.
_BROAD_PORT_THRESHOLD = 1024
# A count this large is effectively a full-range sweep (-p-), so it gets the same
# generous floor as 'all' rather than the half floor — e.g. '-p 1-65535' == '-p-'.
_VERY_BROAD_PORTS = 32768
# Derived --min-rate floor for all-ports (-p-) scans when the operator sets none. Keeps
# the 65535-port SYN sweep from crawling under loss so the per-host timeout cannot
# truncate it to 0 TCP. Modest (gentle on a LAN); nmap still goes faster when it can.
_ALL_PORTS_MIN_RATE = 1000


def _safe_int(v) -> Optional[int]:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _custom_port_count(spec: str) -> int:
    """Approximate the number of ports a custom -p spec covers (ranges expanded,
    OPEN-ENDED ranges resolved: '1-'/'-5000'/'-' span to the port bounds). Used
    ONLY to classify breadth for the host-timeout floor; a genuinely unparseable
    token returns 0 (treated as narrow, so a weird spec never inflates timeout)."""
    total = 0
    for tok in str(spec or "").split(","):
        tok = tok.strip()
        if not tok:
            continue
        # strip a protocol prefix like "T:" / "U:" nmap accepts in -p specs
        if ":" in tok:
            tok = tok.split(":", 1)[1]
            tok = tok.strip()
            if not tok:
                continue                      # a bare "T:" segment contributes nothing
        if "-" in tok:
            lo_s, _, hi_s = tok.partition("-")
            lo = 1 if lo_s.strip() == "" else _safe_int(lo_s)
            hi = _MAX_PORT if hi_s.strip() == "" else _safe_int(hi_s)
            if lo is None or hi is None:
                return 0
            total += max(0, hi - lo + 1)
        elif tok.isdigit():
            total += 1
        else:
            return 0
    return total


def _breadth_from_count(n: int) -> str:
    if n > _VERY_BROAD_PORTS:
        return "all"                          # effectively a full-range sweep
    if n > _BROAD_PORT_THRESHOLD:
        return "broad"
    return "narrow"


def _port_breadth(ports) -> str:
    """Classify a plan's port selection as 'all' (-p- or a near-full range),
    'broad' (>1024 ports), or 'narrow' (default top-100/1000, a small custom set).
    Decides the host-timeout floor only — never the scan itself."""
    kind, val = ports
    if kind == "all":
        return "all"
    if kind == "top":
        n = _safe_int(val)
        return _breadth_from_count(n) if n is not None else "narrow"
    if kind == "custom":
        return _breadth_from_count(_custom_port_count(val))
    return "narrow"


def _effective_host_timeout(plan: dict) -> int:
    """The per-host --host-timeout to actually emit. A configured POSITIVE timeout
    is RAISED (never lowered) to a floor adequate for the port breadth, so a wide
    sweep is not silently truncated the way a fixed 300s budget truncates an
    all-ports SYN sweep across a /24 (hosts come back up-but-0-ports). 0 (disabled)
    stays disabled; a narrow sweep keeps the configured value unchanged."""
    try:
        configured = int(plan.get("timeout") or 0)
    except (TypeError, ValueError):
        configured = 0
    if configured <= 0:
        return configured                      # disabled stays disabled, any breadth
    breadth = _port_breadth(plan.get("ports", ("top", 0)))
    if breadth == "narrow":
        return configured
    try:
        floor = int(plan.get("broad_timeout_floor") or 0)
    except (TypeError, ValueError):
        floor = 0
    if floor <= 0:
        return configured                      # floor disabled -> keep raw timeout
    if breadth == "all":
        return max(configured, floor)
    # "broad" (>1024 ports but not -p-): half the all-ports floor, still >> 300s
    return max(configured, max(floor // 2, 1))


def _udp_top_csv(plan: dict) -> str:
    """A bounded, comma-joined UDP top-N port list (never -p-). A -sU sweep across
    all 65535 ports never finishes under a per-host timeout, so UDP is always capped
    to the most prevalent services (configurable via `udp_top_ports`, default 80)."""
    try:
        n = int(plan.get("udp_top_ports") or 80)
    except (TypeError, ValueError):
        n = 80
    n = max(1, min(n, len(UDP_TOP_PORTS)))
    return ",".join(str(p) for p in UDP_TOP_PORTS[:n])


def _args_from_plan(plan: dict) -> List[str]:
    """Build the nmap argument list from a resolved plan (list, never shell=True)."""
    timing = f"-T{plan['timing']}"
    timeout = []
    eff_timeout = _effective_host_timeout(plan)
    if eff_timeout and eff_timeout > 0:
        timeout = [f"--host-timeout {eff_timeout}s"]

    if plan["ping_only"]:
        # -sn: host discovery only; nmap ignores ports/version/os/scripts here.
        parts = ["-sn"]
        if plan["pn"]:
            parts.append("-Pn")
        return parts + [timing] + timeout

    parts = list(plan["techniques"])
    if plan["pn"]:
        parts.append("-Pn")
    kind, val = plan["ports"]
    techs = plan["techniques"]
    has_udp = "-sU" in techs
    has_tcp = any(t in ("-sT", "-sS", "-sA") for t in techs)
    if has_udp and kind == "all":
        # -sU across all 65535 ports never completes under a per-host timeout (every
        # host exhausts its budget and reports 0 ports). Keep TCP at all-ports but cap
        # UDP to a bounded top-N list. nmap's -p takes a per-protocol split: T:<tcp>
        # applies to TCP scan types, U:<udp> to -sU. Emit each protocol segment only
        # when its scan type is present (nmap errors on T: ports without a TCP scan).
        udp_csv = _udp_top_csv(plan)
        parts.append(f"-p T:-,U:{udp_csv}" if has_tcp else f"-p U:{udp_csv}")
    elif kind == "split":
        # Two-phase stage-3 per-protocol split: open TCP ports (for -sV) alongside a
        # bounded UDP top-N list. val = (tcp_csv, udp_csv). A protocol segment is
        # emitted only when BOTH its csv is non-empty AND its scan type is present,
        # so nmap never sees T:/U: ports without the matching -s* technique.
        tcp_csv, udp_csv = val
        segs = []
        if tcp_csv and has_tcp:
            segs.append(f"T:{tcp_csv}")
        if udp_csv and has_udp:
            segs.append(f"U:{udp_csv}")
        if segs:
            parts.append("-p " + ",".join(segs))
    elif kind == "all":
        parts.append("-p-")
    elif kind == "custom":
        parts.append(f"-p {val}")
    else:
        parts.append(f"--top-ports {val}")
    if plan["version"]:
        parts.append("-sV")
        inten = plan["intensity"]
        if inten is not None:
            try:
                n = int(inten)
                if 0 <= n <= 9:
                    parts.append(f"--version-intensity {n}")
            except (TypeError, ValueError):
                pass
    # --version-intensity without -sV is silently omitted (handled above), not an error.
    if plan["os"]:
        parts.append("-O")
    cats = [c.strip() for c in (plan["scripts"] or "").split(",") if c.strip()]
    if cats == ["default"]:
        parts.append("-sC")
    elif cats:
        parts.append(f"--script={','.join(cats)}")
    if plan.get("traceroute"):
        parts.append("--traceroute")
    if plan.get("reason"):
        parts.append("--reason")
    try:
        mr = int(plan.get("min_rate") or 0)
        if mr > 0:
            parts.append(f"--min-rate {mr}")
    except (TypeError, ValueError):
        pass
    mx = plan.get("max_retries")
    if mx is not None and str(mx) != "":
        try:
            n = int(mx)
            if 0 <= n <= 10:
                parts.append(f"--max-retries {n}")
        except (TypeError, ValueError):
            pass
    parts.append(timing)
    return parts + timeout


def estimate_cost(config, target: str = "") -> dict:
    """Honest relative cost: a category (fast|moderate|slow|very-slow) + the named
    cost drivers present + an intrusiveness flag. No false-precision minutes — all
    options stay selectable; this only informs."""
    drivers: List[str] = []
    intrusive = False
    preset = (getattr(config, "nmap_preset", "") or "").strip().lower()
    st = (getattr(config, "nmap_scan_type", "") or "").lower()
    scripts = (getattr(config, "nmap_scripts", "") or "").lower()
    all_ports = bool(getattr(config, "nmap_all_ports", False)) or preset == "deep"
    large = _is_large_target(target)
    # Two-phase recon runs whenever there is a TCP technique (UDP is folded into the
    # per-host stage 3 as a bounded sweep, not the single-pass path), but not for a
    # pure-UDP or -sn host-discovery-only run.
    has_tcp_tech = (not st.strip()) or any(t in st for t in ("syn", "connect", "ack"))
    two_phase = (bool(getattr(config, "nmap_two_phase", True))
                 and has_tcp_tech and not getattr(config, "nmap_ping_only", False))

    # Is a -sV version scan likely to run? (mirrors the auto fast/full defaults)
    fast_mode = config.nmap_fast if config.nmap_fast is not None else large
    if preset == "quick":
        fast_mode = True
    elif preset in ("standard", "thorough", "deep"):
        fast_mode = False
    version_likely = (bool(config.nmap_version) if config.nmap_version is not None
                      else not fast_mode)

    very = slow = False
    if "udp" in st:
        drivers.append("UDP scan"); very = True
    if all_ports:
        drivers.append("all 65535 ports"); very = True
    if any(c in scripts for c in _INTRUSIVE_CATEGORIES):
        drivers.append("vuln/intrusive NSE scripts"); intrusive = True; slow = True
    if large:
        drivers.append("large subnet")
        # Two-phase limits the slow -sV pass to open ports, so a large subnet no
        # longer forces "slow" on its own; the port-state sweep is the cheap part.
        if not two_phase:
            slow = True
    inten = getattr(config, "nmap_version_intensity", None)
    try:
        if inten is not None and int(inten) >= 7:
            drivers.append("high version-detection intensity"); slow = True
    except (TypeError, ValueError):
        pass
    if getattr(config, "nmap_pn", False) and large:
        drivers.append("-Pn over a large subnet"); slow = True
    if two_phase and version_likely:
        drivers.append("two-phase recon (version scan limited to open ports)")

    if very:
        category = "very-slow"
    elif slow:
        category = "slow"
    else:
        category = "fast" if (preset == "quick" or fast_mode) else "moderate"
    return {"category": category, "drivers": drivers, "intrusive": intrusive}


# Human-facing nmap flag -> label, for the launcher's effective-state readout.
_TECH_LABEL = {"-sS": "SYN", "-sT": "connect", "-sA": "ACK", "-sU": "UDP",
               "-sn": "ping-only"}


def effective_recon(config, target: str = "") -> dict:
    """Resolve the recon plan that WILL run under `config` and return a compact,
    human-facing summary — so the launcher can REFLECT the derived -sV / -O /
    technique / port state (which the profile + preset + depth decide) instead of
    leaving the raw controls showing a blank 'scan-scope default'. Never raises."""
    try:
        privileged = bool(getattr(config, "nmap_privileged", False))
        plan = _resolve_plan(config, target or "", privileged)
    except Exception:  # noqa: BLE001 — a readout must never break the page
        return {}
    kind, val = plan.get("ports", ("top", 1000))
    if kind == "all":
        ports = "all 65535"
    elif kind == "top":
        ports = "top %s" % val
    elif kind == "custom":
        ports = "custom (%s)" % (val or "")
    else:
        ports = str(val or kind)
    if plan.get("ping_only"):
        techs = ["ping-only (no ports)"]
    else:
        techs = [_TECH_LABEL.get(t, t) for t in plan.get("techniques", [])]
    return {
        "version": bool(plan.get("version")),
        "os": bool(plan.get("os")),
        "techniques": techs,
        "ports": ports,
        "intensity": plan.get("intensity") if plan.get("version") else None,
        "scripts": bool((plan.get("scripts") or "").strip()),
        "timing": plan.get("timing") or "",
        "timing_clamped": bool(plan.get("timing_clamped")),
        "min_rate": int(plan.get("min_rate") or 0),
        "min_rate_derived": bool(plan.get("min_rate_derived")),
        "discovery": (
            ("thorough (ICMP + TCP SYN/ACK + UDP probes)" if plan.get("privileged")
             else "thorough (TCP SYN probes)") if plan.get("thorough_discovery")
            else "default (ARP / ping)"),
        "thorough_discovery": bool(plan.get("thorough_discovery")),
    }


def _scan_descriptor(plan: dict) -> str:
    """Honest one-line description of what the resolved plan WILL actually do, for the
    run log. The raw fast/full base flag alone is misleading once the depth/profile has
    derived -sV / -O / all-ports / thorough-discovery on top of it — e.g. a /24 keeps
    the 'fast' base sizing yet runs -p- + -sV + -O, so logging 'fast mode' reads as if
    the scan were shallow when it is the heaviest one."""
    kind, val = plan.get("ports", ("top", 0))
    if kind == "all":
        parts = ["all 65535 ports"]
    elif kind == "top":
        parts = [f"top-{val} ports"]
    elif kind == "custom":
        parts = ["custom ports"]
    else:
        parts = ["ports"]
    techs = [_TECH_LABEL.get(t, t) for t in plan.get("techniques", [])]
    if techs:
        parts.append("/".join(techs))
    if plan.get("version"):
        parts.append("-sV")
    if plan.get("os"):
        parts.append("-O")
    if plan.get("thorough_discovery"):
        parts.append("thorough discovery")
    return " + ".join(parts)


@register
class ReconNmap(Module):
    manifest = Manifest(
        name="red.recon_nmap",
        category="red",
        title="Nmap recon",
        description="Host discovery, ports, service/OS fingerprint",
        requires_tools=["nmap"],
        provides=["assets", "open_services"],
        phase="1",
        display="Recon (nmap)",
    )

    def is_available(self, ctx) -> Tuple[bool, str]:
        if which("nmap") is None:
            return (False, "nmap not installed")
        try:
            import nmap  # noqa: F401  (python-nmap; lazy so discovery never fails)
        except Exception as e:  # noqa: BLE001
            return (False, f"python-nmap not importable: {e}")
        # Audit guard: reject an incompatible option combo up front with a clear
        # reason, so the orchestrator records a clean skip rather than erroring.
        if ctx is not None and getattr(ctx, "config", None) is not None:
            try:
                _resolve_plan(ctx.config, getattr(ctx, "target", "") or "",
                              self._privileged(ctx))
            except ValueError as e:
                return (False, str(e))
        return (True, "")

    # --- scan planning ----------------------------------------------------
    def _effective_fast(self, ctx, target: str) -> bool:
        cfg = ctx.config
        if cfg.nmap_fast is not None:            # explicit config / CLI override
            return bool(cfg.nmap_fast)
        return _is_large_target(target)          # auto: fast for /24-or-larger

    def _privileged(self, ctx) -> bool:
        """Whether privileged nmap (SYN -sS / OS -O) is permitted. Gated by the
        operator's "Privileged scan mode" (config.nmap_privileged). The elevation
        itself comes either from already being root OR, when not root, from the
        scoped `sudo nmap` grant (see _use_sudo + deploy/sudoers.d/sentinel-wifi)
        — so the dashboard never has to run as root."""
        return bool(ctx.config.nmap_privileged)

    def _use_sudo(self, ctx) -> bool:
        """Run nmap through the scoped sudo grant when privileged is requested and
        we are not already root. Root already has raw sockets; otherwise SYN/OS
        detection needs the tightly-scoped (NOPASSWD, nmap-only) sudoers rule."""
        return bool(ctx.config.nmap_privileged) and os.geteuid() != 0

    def _build_args(self, ctx, target: str) -> Tuple[str, bool]:
        """Return (nmap argument string, fast?). Delegates to the unified plan
        resolver so presets + the full option set all flow through one path;
        with everything at its defaults this reproduces the fast/full args
        exactly. Raises ValueError on an incompatible combo."""
        privileged = self._privileged(ctx)
        plan = _resolve_plan(ctx.config, target, privileged)
        try:
            configured = int(plan.get("timeout") or 0)
        except (TypeError, ValueError):
            configured = 0
        effective = _effective_host_timeout(plan)
        if configured > 0 and effective > configured:
            ctx.log.info(
                "recon: raised --host-timeout %ds -> %ds so the %s port sweep isn't "
                "truncated (hosts-up/0-ports trap); tune with nmap_broad_timeout_floor",
                configured, effective, _port_breadth(plan["ports"]))
        return " ".join(_args_from_plan(plan)), plan["fast"]

    # --- staged-scan arg builders (two-phase, P3) -------------------------
    def _discovery_args(self, plan: dict) -> str:
        """Stage 1: nmap -sn -n host discovery only (ARP on-link / ping remote).
        No -Pn here (stage 1 is skipped when -Pn is set). When the plan asks for
        thorough discovery, add the multi-probe mix (ICMP + TCP SYN/ACK + UDP) so a
        host that only answers one probe type is still found — a SUPERSET of nmap's
        default probes, so it never finds fewer hosts than the plain sweep."""
        parts = ["-sn", "-n", f"-T{plan['timing']}"]
        if plan.get("thorough_discovery"):
            parts.extend(_THOROUGH_DISCOVERY_PROBES_PRIV if plan.get("privileged")
                         else _THOROUGH_DISCOVERY_PROBES_UNPRIV)
        if plan["timeout"] and plan["timeout"] > 0:
            parts.append(f"--host-timeout {plan['timeout']}s")
        return " ".join(parts)

    def _fast_args(self, plan: dict) -> str:
        """Stage 2: the SAME port scan as today for this privilege/preset — same
        technique, same port selection (incl. -p- / top-ports), same timing —
        but WITHOUT -sV / -O / NSE, so version detection never runs here."""
        p = dict(plan)
        p["version"] = False
        p["os"] = False
        p["scripts"] = ""
        p["ping_only"] = False
        return " ".join(_args_from_plan(p))

    def _sv_args(self, plan: dict, ports_csv: str, include_udp: bool = False) -> str:
        """Stage 3: -sV + the plan's enrichment (OS when privileged, NSE), limited to
        the open TCP ports found in stage 2 (nmap -p <sorted csv>). When the plan also
        asked for UDP, a bounded UDP top-N sweep runs ALONGSIDE in the same per-host
        call (a T:<open>,U:<bounded> split) instead of collapsing the whole run into a
        slow single pass. `ports_csv` may be empty (host had no open TCP) — then only
        the UDP sweep runs, and the TCP techniques are dropped so nmap gets no bare
        T: ports."""
        p = dict(plan)
        p["ping_only"] = False
        # Stage 3 is a TARGETED scan of the few open TCP ports (+ a bounded UDP top-N),
        # never a 65535-port sweep — so the all-ports --min-rate floor does not belong
        # here; forcing a rate on the bounded -sU sweep only hurts UDP accuracy.
        p["min_rate"] = 0
        tcp_techs = [t for t in plan["techniques"] if t != "-sU"]
        udp_csv = _udp_top_csv(plan) if include_udp else ""
        if include_udp and udp_csv:
            techs = (list(tcp_techs) if ports_csv else [])
            techs.append("-sU")
            p["techniques"] = techs
            p["ports"] = ("split", (ports_csv, udp_csv))
        else:
            p["techniques"] = tcp_techs                 # TCP-only -sV on open ports
            p["ports"] = ("custom", ports_csv)
        # The stage-3 ports are a short list (narrow breadth), so the host-timeout floor
        # would leave it at the raw configured value — fine for a TCP-only -sV, but the
        # UDP sweep + -O routinely exceed it, time the host out and (pre-backfill) erased
        # its TCP table. Ports are now preserved regardless, but give enrichment room to
        # FINISH: raise the per-host timeout toward the breadth floor when UDP or -O runs.
        try:
            configured = int(p.get("timeout") or 0)
        except (TypeError, ValueError):
            configured = 0
        if configured > 0 and (p.get("os") or (include_udp and udp_csv)):
            try:
                floor = int(p.get("broad_timeout_floor") or 0)
            except (TypeError, ValueError):
                floor = 0
            if floor > 0:
                # UDP is the costly part -> half the all-ports floor; -O alone -> lighter.
                want = (floor // 2 if (include_udp and udp_csv)
                        else min(floor, max(configured * 2, 600)))
                p["timeout"] = max(configured, want)
        return " ".join(_args_from_plan(p))

    def _scan(self, ctx, target: str, arguments: str, use_sudo: bool):
        """One nmap subprocess via python-nmap (explicit args, never shell=True).
        Raises on failure; callers isolate into a module_error finding. On failure
        the raw (possibly truncated) nmap output is attached to the exception as
        `_nmap_raw` so a caller can salvage the hosts nmap discovered before it died."""
        import nmap
        scanner = nmap.PortScanner()
        try:
            scanner.scan(hosts=target, arguments=arguments, sudo=use_sudo)
        except Exception as e:  # noqa: BLE001
            try:
                e._nmap_raw = scanner.get_nmap_last_output()
            except Exception:  # noqa: BLE001
                e._nmap_raw = None
            raise
        return scanner

    @staticmethod
    def _open_tcp_ports(scanner, host: str) -> List[int]:
        """Sorted set of OPEN TCP ports for `host` in a scanner result. TCP only —
        two-phase never touches UDP (left to the single-pass path)."""
        try:
            data = scanner[host]
        except Exception:  # noqa: BLE001
            return []
        ports: List[int] = []
        if "tcp" in data.all_protocols():
            for raw_port, info in data["tcp"].items():
                if info.get("state") == "open":
                    ports.append(int(raw_port))
        return sorted(set(ports))

    # --- run --------------------------------------------------------------
    def run(self, ctx) -> None:
        target = (ctx.target or "").strip()
        if not target:
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status",
                severity=Severity.INFO, target="(no target)",
                title="Nmap recon skipped (no target)",
                detail="No network target was provided to scan.", tags=["recon"],
            )
            return

        try:
            arguments, fast = self._build_args(ctx, target)
            plan = _resolve_plan(ctx.config, target, self._privileged(ctx))
        except ValueError as e:
            ctx.log.warning("recon: invalid scan options: %s", e)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.INFO,
                target=target, title="Nmap recon skipped (invalid options)",
                detail=str(e), tags=["recon", "skipped"])
            return

        # Two-phase applies whenever there is a TCP technique. The flow runs the fast
        # discovery + port-state stages TCP-only, then does -sV/-O/NSE on the open TCP
        # ports; when the plan ALSO asked for UDP, a bounded UDP top-N sweep is folded
        # into that per-host stage 3 (see _run_two_phase). This is the critical fix for
        # the "hosts-up / 0-ports" regression: previously any UDP technique forced the
        # single-pass path, which ran -sV/-O/--script across ALL 65535 ports in one go
        # and timed out per host. Only a pure-UDP plan (no TCP) or -sn stays single-pass.
        tcp_present = any(t != "-sU" for t in plan["techniques"])
        if (bool(getattr(ctx.config, "nmap_two_phase", True))
                and not plan["ping_only"] and tcp_present):
            return self._run_two_phase(ctx, target, plan, fast)
        return self._run_single_pass(ctx, target, arguments, plan)

    # --- single-pass (the pre-P3 path; byte-identical when two-phase off) --
    def _run_single_pass(self, ctx, target: str, arguments: str, plan: dict) -> None:
        import nmap

        arguments = arguments + self._exclude_arg(target)   # never scan ourselves/edges
        ctx.log.info("recon: scanning %s (%s) — nmap %s",
                     target, _scan_descriptor(plan), arguments)
        if ctx.config.nmap_pn:
            ctx.log.info("recon: -Pn active — host discovery skipped; every address "
                         "is treated as up (slower on large CIDRs)")

        try:
            use_sudo = self._use_sudo(ctx)
            if use_sudo:
                ctx.log.info("recon: privileged scan via scoped `sudo nmap` "
                             "(dashboard is not root; SYN/OS need raw sockets)")
            scanner = nmap.PortScanner()
            scanner.scan(hosts=target, arguments=arguments, sudo=use_sudo)
        except Exception as e:  # noqa: BLE001 — a scan failure must not crash the run
            raw = None
            try:
                raw = scanner.get_nmap_last_output()
            except Exception:  # noqa: BLE001
                raw = getattr(e, "_nmap_raw", None)
            recovered = self._salvage_partial(ctx, target, raw, bool(ctx.config.nmap_pn))
            if recovered:
                ctx.log.warning("recon: nmap interrupted — salvaged %d host(s) from "
                                "partial output", recovered)
                ctx.store.add_finding(
                    module=self.manifest.name, type="module_status", severity=Severity.INFO,
                    target=target, title="Partial recon — nmap interrupted",
                    detail=(f"nmap was interrupted (timeout or kill) before finishing; "
                            f"recovered {recovered} live host(s) already discovered. "
                            f"Results may be partial."),
                    evidence=f"nmap {arguments} {target}", tags=["recon", "partial"])
            else:
                ctx.log.error("nmap scan failed: %s", _concise_error(e))
                ctx.store.add_finding(
                    module=self.manifest.name, type="module_error",
                    severity=Severity.LOW, target=target, title="Nmap scan failed",
                    detail=_concise_error(e), evidence=f"nmap {arguments} {target}",
                    tags=["recon", "error"],
                )
            return

        # -sS appears iff the scan is privileged; privileged on-link scans use
        # nmap's ARP discovery (finds ping-silent hosts) and report MAC/vendor.
        privileged = "-sS" in arguments.split()
        if privileged:
            ctx.log.info("recon: privileged scan — nmap uses ARP discovery for on-link "
                         "hosts (finds ping-silent devices) and reports MAC/vendor")
        else:
            ctx.log.info("recon: unprivileged scan — MAC/vendor unavailable "
                         "(ARP/OS detection need root)")

        hosts = scanner.all_hosts()
        pn = bool(ctx.config.nmap_pn)
        up_count = 0
        dropped = 0
        svc_count = 0
        discovered_hosts = []
        for host in hosts:
            data = scanner[host]
            if data.state() != "up":
                continue
            emitted = self._record_host(ctx, scanner, host, pn)
            if emitted is None:          # -Pn address with no response -> not alive
                dropped += 1
                continue
            up_count += 1
            svc_count += emitted
            discovered_hosts.append(host)

        # Feed results forward to later chained steps (e.g. Full Audit): the
        # discovered hosts + their open ports land in the store's scratch space so
        # a following module can consume them without the operator retyping a
        # target. Other workflows simply never read these keys.
        if discovered_hosts:
            open_ports = {a.ip: list(a.open_ports)
                          for a in ctx.store.assets()
                          if a.ip in set(discovered_hosts) and a.open_ports}
            ctx.store.set("recon.hosts", discovered_hosts)
            ctx.store.set("recon.open_ports", open_ports)

        if pn:
            ctx.log.info('recon: under -Pn, "alive" = responded with >=1 open/closed port '
                         "or a MAC (not merely pinged); %d alive, %d no-response "
                         "address(es) dropped", up_count, dropped)
        # Hosts that hit --host-timeout are simply absent/down here; the scan
        # still finished cleanly and everything that completed is saved.
        ctx.log.info("recon: complete — %d host(s) up (of %d scanned), %d open service(s)",
                     up_count, len(hosts), svc_count)

    # --- two-phase (P3): discover live hosts -> fast ports -> targeted -sV --
    def _run_two_phase(self, ctx, target: str, plan: dict, fast: bool) -> None:
        cfg = ctx.config
        use_sudo = self._use_sudo(ctx)
        pn = bool(cfg.nmap_pn)
        full_args = " ".join(_args_from_plan(plan))   # for logging / error evidence
        # Stages 1-2 (host discovery + fast port state) are TCP-only; UDP (if asked)
        # is folded into the per-host stage 3 as a bounded top-N sweep, so it never
        # drives the cheap discovery pass across all UDP ports.
        udp_present = any(t == "-sU" for t in plan["techniques"])
        tcp_plan = dict(plan)
        tcp_plan["techniques"] = [t for t in plan["techniques"] if t != "-sU"]

        # Optional fast-backend seam. Only nmap is implemented; anything else
        # (e.g. "rustscan") falls back to the nmap stage-2 scan with a notice —
        # never crash, never add a dependency or sudoers entry.
        backend = (getattr(cfg, "nmap_fast_backend", "nmap") or "nmap").strip().lower()
        if backend != "nmap":
            if backend == "rustscan" and which("rustscan") is None:
                ctx.log.info("recon: fast backend 'rustscan' not installed — "
                             "falling back to the nmap stage-2 port scan")
            else:
                ctx.log.info("recon: fast backend %r not available — using the nmap "
                             "stage-2 port scan", backend)
            backend = "nmap"

        ctx.log.info("recon: two-phase scan of %s (%s) — host-discovery -> "
                     "port-state sweep -> targeted -sV on open ports only",
                     target, _scan_descriptor(plan))
        if use_sudo:
            ctx.log.info("recon: privileged scan via scoped `sudo nmap` "
                         "(dashboard is not root; SYN/OS need raw sockets)")

        multi = _is_multi_host_target(target)
        do_discovery = bool(getattr(cfg, "nmap_host_discovery", True)) and multi and not pn
        if pn:
            ctx.log.info("recon: -Pn active — stage 1 (host discovery) skipped; "
                         "every address treated as up")
        elif not multi:
            ctx.log.info("recon: single-host target — stage 1 (host discovery) skipped")

        live: Optional[List[str]] = None
        try:
            excl = self._exclude_arg(target)       # never probe ourselves/edges
            # --- Stage 1: host discovery (live-host gating) ---
            if do_discovery:
                disc = self._scan(ctx, target, self._discovery_args(tcp_plan) + excl, use_sudo)
                live = sorted((h for h in disc.all_hosts() if disc[h].state() == "up"),
                              key=_ip_sort_key)
                ctx.log.info("recon: stage 1 — %d live host(s) of %d probed",
                             len(live), len(disc.all_hosts()))
                if not live:
                    ctx.log.info("recon: complete (two-phase) — no live hosts to scan")
                    return
            # --- Stage 2: fast port discovery (no -sV/-O/NSE) ---
            # When stage 1 ran, `live` already excludes us; when it didn't (e.g. -Pn),
            # stage 2 scans the raw range, so apply --exclude there too.
            stage2_target = " ".join(live) if live is not None else target
            stage2_args = self._fast_args(tcp_plan) + ("" if live is not None else excl)
            s2 = self._scan(ctx, stage2_target, stage2_args, use_sudo)
        except Exception as e:  # noqa: BLE001 — a scan failure must not crash the run
            # Salvage any hosts nmap found before it died, AND keep the stage-1 live
            # hosts (discovered before stage-2 failed) so downstream still has targets.
            recovered = self._salvage_partial(ctx, target, getattr(e, "_nmap_raw", None),
                                              pn)
            existing = {a.ip for a in ctx.store.assets()}
            salvaged_live = 0
            for h in (live or []):
                if h not in existing and not self._is_local_ip(ctx, h):
                    ctx.store.add_asset(ip=h, alive=True)
                    existing.add(h)
                    salvaged_live += 1
            total = recovered + salvaged_live
            if total:
                ctx.log.warning("recon: nmap interrupted — kept %d live host(s) from "
                                "stage 1 + salvaged %d from partial output",
                                salvaged_live, recovered)
                ctx.store.add_finding(
                    module=self.manifest.name, type="module_status", severity=Severity.INFO,
                    target=target, title="Partial recon — nmap interrupted",
                    detail=(f"nmap was interrupted (timeout or kill) before finishing; kept "
                            f"{total} live host(s) already discovered. Results may be partial."),
                    evidence=f"nmap {full_args} {target}", tags=["recon", "partial"])
            else:
                ctx.log.error("nmap scan failed: %s", _concise_error(e))
                ctx.store.add_finding(
                    module=self.manifest.name, type="module_error", severity=Severity.LOW,
                    target=target, title="Nmap scan failed", detail=_concise_error(e),
                    evidence=f"nmap {full_args} {target}", tags=["recon", "error"])
            return

        s2_hosts = set(s2.all_hosts())
        if live is not None:
            candidates = [h for h in live if h in s2_hosts]       # keep live order (sorted)
        else:
            candidates = sorted((h for h in s2.all_hosts() if s2[h].state() == "up"),
                                key=_ip_sort_key)

        # Stage 3 runs only when the plan asks for enrichment beyond TCP port state
        # (version/OS/scripts) OR a UDP sweep was requested. In pure fast mode with no
        # UDP there is nothing extra to learn, so the stage-2 result IS the answer
        # (identical to today's fast scan).
        needs_enrichment = bool(plan["version"] or plan["os"] or plan["scripts"] or udp_present)

        up_count = dropped = svc_count = 0
        self._stage3_restored = 0            # TCP ports a truncated stage-3 dropped
        self._stage3_dropped = 0             # hosts stage-3 OMITTED -> recorded from stage-2
        self._host_errors = 0                # hosts a per-host error forced us to skip
        up_zero_tcp = 0                      # up hosts with zero open TCP (all-ports health)
        discovered_hosts: List[str] = []
        for host in candidates:
            try:
                if s2[host].state() != "up":
                    continue
            except Exception:  # noqa: BLE001 — host unexpectedly absent from stage-2 result
                continue
            open_ports = self._open_tcp_ports(s2, host)
            scanner_for_host = s2
            # Enrich a host when it has open TCP ports to -sV, OR UDP was asked for
            # (a host with no open TCP can still have open UDP services worth finding).
            if (open_ports or udp_present) and needs_enrichment:
                ports_csv = ",".join(str(p) for p in open_ports)
                try:
                    # --- Stage 3: targeted -sV on open TCP ports (+ bounded UDP) ---
                    scanner_for_host = self._scan(
                        ctx, host, self._sv_args(plan, ports_csv, include_udp=udp_present),
                        use_sudo)
                except Exception as e:  # noqa: BLE001 — isolate one host's -sV failure
                    ctx.log.error("recon: stage-3 -sV scan of %s failed (%s); keeping "
                                  "stage-2 port data", host, e)
                    scanner_for_host = s2
            # Backfill from stage-2 only when stage-3 actually ran (a different scanner);
            # when it fell back to s2 there is nothing extra to recover.
            try:
                emitted = self._record_host(
                    ctx, scanner_for_host, host, pn,
                    base_scanner=(s2 if scanner_for_host is not s2 else None))
            except Exception as e:  # noqa: BLE001 — ONE host must never abort the run
                # Final safety net: _record_host already falls back to stage-2 on a
                # missing host, so this catches only truly unexpected per-host errors.
                # Skip the host and keep going so every later host is still scanned.
                ctx.log.warning("recon: recording %s failed (%s); skipping it so the "
                                "rest of the run completes", host, e)
                self._host_errors += 1
                continue
            if emitted is None:           # -Pn address with no genuine liveness
                dropped += 1
                continue
            up_count += 1
            svc_count += emitted
            discovered_hosts.append(host)
            if not open_ports:               # up, but the stage-2 TCP sweep found nothing
                up_zero_tcp += 1

        # Feed discovered hosts + open ports forward to chained steps (as single-pass).
        if discovered_hosts:
            open_ports = {a.ip: list(a.open_ports)
                          for a in ctx.store.assets()
                          if a.ip in set(discovered_hosts) and a.open_ports}
            ctx.store.set("recon.hosts", discovered_hosts)
            ctx.store.set("recon.open_ports", open_ports)

        if pn:
            ctx.log.info('recon: under -Pn, "alive" = responded with >=1 open/closed port '
                         "or a MAC; %d alive, %d no-response address(es) dropped",
                         up_count, dropped)
        restored = int(getattr(self, "_stage3_restored", 0) or 0)
        if restored:
            # Surface the self-heal so a user comparing runs sees WHY an earlier wide
            # UDP/-O scan looked empty, and how to avoid the truncation next time.
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.INFO,
                target=target,
                title=f"Recovered {restored} TCP port(s) from stage-3 timeout",
                detail=("A targeted stage-3 scan (service/OS detection, plus the UDP sweep "
                        "when UDP was requested) hit its per-host timeout on some hosts and "
                        f"returned them with no TCP ports; recon restored {restored} "
                        "confirmed-open TCP port(s) from the fast port-scan stage so "
                        "enrichment is not starved. To cut the truncation itself, raise the "
                        "per-host timeout, drop the UDP technique, or narrow the port range."),
                evidence=f"stage3_restored={restored}", tags=["recon", "two-phase", "timeout"])
        dropped3 = int(getattr(self, "_stage3_dropped", 0) or 0)
        if dropped3:
            # Breadcrumb for run-to-run variance: these hosts kept their fast-stage TCP
            # ports but stage-3 omitted them, so they carry no service version / OS. This
            # is WHY a host can show ports-without-versions, or enumerate more next run.
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.INFO,
                target=target,
                title=f"{dropped3} host(s) lost service/OS detail (stage-3 did not complete)",
                detail=("These hosts stopped responding during their targeted stage-3 scan, "
                        "so recon kept the TCP ports confirmed in the fast stage but could "
                        "not attach service versions or OS guesses. That is why they may "
                        "show ports without versions, and why a later run can enumerate more "
                        "on the same host. Re-running recon, narrowing the port range, or "
                        "dropping the UDP technique usually recovers the detail."),
                evidence=f"stage3_dropped={dropped3}", tags=["recon", "two-phase", "enrichment"])
        herr = int(getattr(self, "_host_errors", 0) or 0)
        if herr:
            # Replaces the old failure mode: a per-host error used to escape as a bare
            # KeyError, crash recon ("red.recon_nmap errored") and lose every later host.
            # Now it is isolated per host — but the host IS dropped (nothing persisted), so
            # say so honestly rather than claiming its data was kept.
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.LOW,
                target=target,
                title=f"Dropped {herr} host(s) after an unexpected scan error",
                detail=("One or more hosts raised an unexpected error while their results "
                        "were being recorded and were dropped from this run so the rest still "
                        "completed. Their ports/services are NOT in these results. This is "
                        "rare; if it recurs for the same host, capture the run log and re-scan "
                        "that host on its own."),
                evidence=f"host_errors={herr}", tags=["recon", "two-phase", "host-error"])
        # Honest coverage caveat: under an all-ports (-p-) TCP sweep, most live hosts
        # returning ZERO open TCP almost always means the 65535-port sweep did not finish
        # within the per-host timeout (heavy concurrent load or dropped SYN-ACKs), not that
        # the hosts have no TCP. This is the dominant cause of run-to-run port swings.
        is_all_ports = (plan.get("ports") or (None,))[0] == "all"
        has_tcp = any(t in ("-sS", "-sT") for t in (plan.get("techniques") or []))
        if is_all_ports and has_tcp and up_count >= 3 and up_zero_tcp >= max(2, (up_count * 3) // 5):
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.LOW,
                target=target,
                title=(f"TCP discovery may be incomplete — {up_zero_tcp}/{up_count} live "
                       "host(s) had 0 open TCP under an all-ports sweep"),
                detail=("Most live hosts returned zero open TCP ports during the all-ports "
                        "(-p-) SYN sweep, although hosts on a real network normally expose "
                        "TCP services. This usually means the 65535-port sweep did not finish "
                        "within the per-host timeout — common when the appliance is under a "
                        "heavy concurrent enrichment run, or the network is dropping SYN-ACKs "
                        "— and it is the main reason TCP results swing between runs. recon now "
                        "sets a --min-rate floor for all-ports scans to keep the sweep bounded; "
                        "if this persists, re-run recon on its own, lower the enrichment depth, "
                        "or scan a narrower port range (top-ports instead of every port)."),
                evidence=(f"up_zero_tcp={up_zero_tcp}/{up_count}; all_ports; "
                          f"min_rate={plan.get('min_rate')}"),
                tags=["recon", "two-phase", "coverage"])
        ctx.log.info("recon: complete (two-phase) — %d host(s) up, %d open service(s)"
                     "%s%s%s%s", up_count, svc_count,
                     f", restored {restored} from stage-3 timeout" if restored else "",
                     f", {dropped3} lost stage-3 detail" if dropped3 else "",
                     f", dropped {herr} on per-host error" if herr else "",
                     f", {up_zero_tcp}/{up_count} with 0 TCP (all-ports)"
                     if (is_all_ports and has_tcp and up_zero_tcp) else "")

    def _record_host(self, ctx, scanner, host: str, pn: bool, base_scanner=None):
        """Emit one Asset + per-service Findings for a host, or return None to
        drop it. `base_scanner` (stage-2) backfills any open TCP port a truncated
        stage-3 dropped, so enrichment truncation never erases a real service.

        Under -Pn there is no host discovery, so nmap marks *every* scanned
        address "up". An address is only kept when it shows genuine liveness —
        a responsive (open/closed) port, a MAC (ARP reply), a hostname, or an OS
        match — so dead addresses that -Pn forced "up" are not counted as hosts.
        Default discovery already reports only live hosts, so nothing is dropped
        there. Returns the number of open-service findings emitted, or None when
        the host was dropped."""
        # Never fold the appliance into a RANGE scan's results (its own listening
        # services + ephemeral sockets are noise and spawn self-enumeration). An
        # explicit single-host scan OF the appliance is a deliberate choice, so it
        # is allowed through.
        if self._is_local_ip(ctx, host) and _is_multi_host_target(ctx.target or ""):
            ctx.log.debug("recon: skipping %s — the appliance's own address", host)
            return None
        try:
            data = scanner[host]
        except Exception:  # noqa: BLE001
            # The per-host stage-3 scan can OMIT a host that went down under the heavy
            # stage-2 sweep (constrained IoT like an ESP often stops answering after a
            # -p- SYN flood), so scanner[host] raises KeyError. Fall back to the stage-2
            # scanner so the host and its confirmed-open ports survive — instead of a
            # bare KeyError escaping to crash the whole recon module ("red.recon_nmap
            # errored") and truncating every host after it in the loop.
            if base_scanner is not None:
                try:
                    data = base_scanner[host]
                    base_scanner = None      # recording FROM stage-2 now; no backfill left
                    # Breadcrumb: this host kept its stage-2 TCP ports but lost stage-3
                    # service/OS detail (see the post-loop 'lost service/OS detail' notice).
                    self._stage3_dropped = getattr(self, "_stage3_dropped", 0) + 1
                except Exception:  # noqa: BLE001
                    return None
            else:
                return None

        # MAC / vendor (populated by nmap's ARP on a privileged on-link scan)
        addresses = data.get("addresses", {}) or {}
        mac = addresses.get("mac", "")
        vendor_map = data.get("vendor", {}) or {}
        vendor = vendor_map.get(mac, "") if mac else ""
        try:
            hostname = data.hostname() or ""
        except Exception:  # noqa: BLE001
            hostname = ""

        # OS guess: best osmatch by accuracy (only when -O was used = full+priv).
        # Also capture the accuracy (nullable) and nmap's own device "type".
        os_guess = ""
        os_accuracy = None
        nmap_os_type = ""
        osmatch = data.get("osmatch", []) or []
        if osmatch:
            try:
                best = max(osmatch, key=lambda m: int(m.get("accuracy", 0)))
            except Exception:  # noqa: BLE001
                best = osmatch[0]
            os_guess = best.get("name", "")
            try:
                acc = best.get("accuracy")
                os_accuracy = int(acc) if acc not in (None, "") else None
            except (TypeError, ValueError):
                os_accuracy = None
            osclass = best.get("osclass") or []
            if osclass and isinstance(osclass[0], dict):
                nmap_os_type = osclass[0].get("type", "") or ""

        # One pass: collect open ports + pending findings, and note whether the
        # host answered any probe (an open OR closed port proves it is alive; a
        # "filtered"/unanswered port does not). _ingest is shared with the stage-2
        # backfill below so a port is processed identically wherever it came from.
        open_ports: List[int] = []
        pending: List[dict] = []
        port_details: List[dict] = []
        scripts: dict = {}
        services: dict = {}
        responsive_port = False
        seen: set = set()                      # (proto, port) already ingested

        def _ingest(proto: str, raw_port, info: dict) -> None:
            nonlocal responsive_port
            state = info.get("state", "")
            if state in ("open", "closed"):
                responsive_port = True
            if state != "open":
                return
            port = int(raw_port)
            if (proto, port) in seen:          # richer stage-3 data already ingested
                return
            seen.add((proto, port))
            open_ports.append(port)
            name = info.get("name", "") or ""
            product = info.get("product", "") or ""
            version = info.get("version", "") or ""
            extrainfo = info.get("extrainfo", "") or ""
            port_details.append(_port_detail(proto, port, info))
            services[port] = name
            # per-port NSE output (present only when -sC/scripts ran)
            pscripts = info.get("script") or {}
            if isinstance(pscripts, dict):
                for sid, out in pscripts.items():
                    scripts[f"{sid} ({port}/{proto})"] = _truncate(out)
            blob = " ".join(x for x in (name, product, version, extrainfo) if x).lower()
            sev, reason = _classify(port, name, blob)
            svc = " ".join(x for x in (product, version, extrainfo) if x)
            tags = ["network", "open_service"] + ([name] if name else [])
            pending.append(dict(
                type="open_service", severity=sev, target=host,
                title=f"{name or 'unknown'} ({port}/{proto}) open",
                detail=reason, evidence=f"{port}/{proto} {name} {svc}".strip(),
                tags=tags,
            ))

        for proto in data.all_protocols():
            if proto not in ("tcp", "udp", "sctp"):
                continue
            for raw_port, info in sorted(data[proto].items()):
                _ingest(proto, raw_port, info)

        # Stage-2 TCP backfill. A timed-out stage-3 (its slow UDP / -O sweep hit the
        # per-host --host-timeout) returns the host with an EMPTY tcp table, silently
        # dropping the open TCP ports stage-2 already confirmed — the "hosts-up /
        # 0-ports" trap that starves every downstream enrichment. Re-ingest any open
        # TCP port the base (stage-2) scanner saw that the primary (stage-3) result
        # lost, so enrichment truncation can never erase a real service. Stage-3's
        # richer -sV/-O data still wins for the ports it kept (ingested first; the
        # (proto,port) dedupe skips them here).
        restored = 0
        if base_scanner is not None:
            try:
                bdata = base_scanner[host]
            except Exception:  # noqa: BLE001
                bdata = None
            if bdata is not None and "tcp" in bdata.all_protocols():
                for raw_port, info in sorted(bdata["tcp"].items()):
                    if info.get("state") == "open" and ("tcp", int(raw_port)) not in seen:
                        _ingest("tcp", raw_port, info)
                        restored += 1
        if restored:
            ctx.log.warning("recon: %s — stage-3 enrichment dropped %d confirmed TCP "
                            "port(s) to its host-timeout; restored from stage-2 port scan",
                            host, restored)
            self._stage3_restored = getattr(self, "_stage3_restored", 0) + restored

        # host-level NSE scripts (e.g. smb-os-discovery) when scripts ran
        for hs in (data.get("hostscript") or []):
            if isinstance(hs, dict) and hs.get("id"):
                scripts[hs["id"]] = _truncate(hs.get("output", ""))

        responded = responsive_port or bool(mac) or bool(hostname) or bool(os_guess)
        if pn and not responded:
            ctx.log.debug("recon: %s returned nothing under -Pn; dropping (not alive)", host)
            return None

        for pf in pending:
            ctx.store.add_finding(module=self.manifest.name, **pf)
        open_ports = sorted(set(open_ports))
        device = infer_device_type(open_ports, services, vendor,
                                   nmap_os_type=nmap_os_type, nmap_matched=bool(osmatch))
        tls, http = _extract_tls_http(scripts)
        ctx.store.add_asset(
            ip=host, alive=True, open_ports=open_ports,
            os_guess=os_guess, os_accuracy=os_accuracy, mac=mac, vendor=vendor,
            hostname=hostname, ports=port_details, scripts=scripts, tls=tls, http=http,
            device_type=device["device_type"],
            device_confidence=device["device_confidence"],
            device_reasoning=device["device_reasoning"],
        )
        ctx.log.info("recon: %s up, %d port(s), device=%s (%s)",
                     host, len(open_ports), device["device_type"], device["device_confidence"])
        return len(pending)

    # --- partial-result salvage ------------------------------------------
    def _salvage_partial(self, ctx, target: str, raw_output, pn: bool) -> int:
        """Recover hosts from a killed/timed-out nmap's partial XML so a scan that
        is interrupted mid-flight still yields its already-discovered hosts (instead
        of discarding everything). Returns the number of hosts recovered. Parses both
        completed <host> elements and ARP-discovered <hosthint> blocks. Never raises."""
        recovered: set = set()
        try:
            if isinstance(raw_output, (bytes, bytearray)):
                xml = raw_output.decode("utf-8", "replace")
            else:
                xml = str(raw_output or "")
        except Exception:  # noqa: BLE001
            return 0
        if "<nmaprun" not in xml:
            return 0
        # 1) Re-parse completed <host> results: truncate to the last </host> and
        #    close the document so python-nmap can parse the valid prefix.
        try:
            idx = xml.rfind("</host>")
            if idx != -1:
                # python-nmap's parser requires a <runstats><finished> element; a
                # killed nmap never wrote one, so synthesise a minimal one before
                # closing the document.
                repaired = (xml[:idx + len("</host>")]
                            + '\n<runstats><finished time="0" elapsed="0"/>'
                            '<hosts up="0" down="0" total="0"/></runstats>\n</nmaprun>\n')
                import nmap
                s = nmap.PortScanner()
                s.analyse_nmap_xml_scan(nmap_xml_output=repaired)
                for host in s.all_hosts():
                    try:
                        if s[host].state() != "up" or self._is_local_ip(ctx, host):
                            continue
                        if self._record_host(ctx, s, host, pn) is not None:
                            recovered.add(host)
                    except Exception:  # noqa: BLE001 — one host must not abort salvage
                        continue
        except Exception as e:  # noqa: BLE001
            ctx.log.debug("recon salvage: host re-parse failed: %s", e)
        # 2) Recover ARP-discovered live hosts from <hosthint> blocks (these appear
        #    before any <host> result, so they survive truncation). Regex is more
        #    robust than an XML parser against a cut-off document.
        try:
            import re as _re
            net_edge = self._network_edge_ips(target)
            for block in _re.findall(r"<hosthint>.*?</hosthint>", xml, _re.DOTALL):
                if 'state="up"' not in block:
                    continue
                mip = _re.search(r'addr="([0-9.]+)"\s+addrtype="ipv4"', block)
                if not mip:
                    continue
                ip = mip.group(1)
                if ip in recovered or ip in net_edge or self._is_local_ip(ctx, ip):
                    continue
                mmac = _re.search(r'addr="([0-9A-Fa-f:]+)"\s+addrtype="mac"'
                                  r'(?:\s+vendor="([^"]*)")?', block)
                mac = mmac.group(1) if mmac else ""
                vendor = (mmac.group(2) if mmac and mmac.lastindex and mmac.group(2) else "")
                ctx.store.add_asset(ip=ip, alive=True, mac=mac, vendor=vendor)
                recovered.add(ip)
        except Exception as e:  # noqa: BLE001
            ctx.log.debug("recon salvage: hosthint parse failed: %s", e)
        return len(recovered)

    @staticmethod
    def _network_edge_ips(target: str) -> set:
        """The network + broadcast addresses of a CIDR target (never real hosts)."""
        import ipaddress
        try:
            net = ipaddress.ip_network(target.strip(), strict=False)
            if net.num_addresses > 2:
                return {str(net.network_address), str(net.broadcast_address)}
        except ValueError:
            pass
        return set()

    @staticmethod
    def _is_local_ip(ctx, ip: str) -> bool:
        """True if `ip` belongs to this appliance (so recon never scans/records
        itself). Fail-open: any error -> treat as non-local (never drop real hosts)."""
        try:
            from core.scope import local_ips
            return ip in local_ips()
        except Exception:  # noqa: BLE001
            return False

    @staticmethod
    def _exclude_arg(target: str) -> str:
        """`--exclude <csv>` of the appliance's own in-range IP(s) plus the CIDR
        network + broadcast, so a RANGE scan never probes itself or the edge
        addresses (the source of the 'scanner NSE-enumerates 10.10.1.99' noise).
        '' for a single-host target or when nothing applies. Fail-open."""
        try:
            import ipaddress
            net = ipaddress.ip_network(target.strip(), strict=False)
            if net.num_addresses <= 2:
                return ""                     # single host — nothing to exclude
            excludes = {str(net.network_address), str(net.broadcast_address)}
            try:
                from core.scope import local_ips
                for ip in local_ips():
                    try:
                        if ipaddress.ip_address(ip) in net:
                            excludes.add(ip)
                    except ValueError:
                        continue
            except Exception:  # noqa: BLE001
                pass
            return f" --exclude {','.join(sorted(excludes))}" if excludes else ""
        except ValueError:
            return ""
