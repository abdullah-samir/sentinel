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
which skips host discovery and scans every address. Useful for hosts that drop ping,
but **much slower on a large CIDR**. On a directly connected network nmap still asks
each address of a range by ARP and leaves out the silent ones (the report names them);
a single address is scanned in any case. Composes with fast/full and privileged.

Timeout: ``config.nmap_timeout`` maps to nmap ``--host-timeout``; nmap finishes
cleanly and every host that completed in time is saved (partial results are
kept, not discarded, and a timed-out host never errors the run).

Emits one Asset per up host (``alive=True``, open_ports, os_guess, mac/vendor
when on-link) and one Finding per open service, weighting cleartext/legacy
exposures highest.

Scan Engine v5 — the staged flow (see ``_run_two_phase``):

  1. DISCOVERY   a ``core.hostdisc`` campaign, not one ``nmap -sn`` pass: known-host
                 unicast re-probe + paced ARP sweeps + nmap ping + a passive listener,
                 unioned in rounds until nothing new appears. Every host found is
                 recorded as an asset AT ONCE, with how it was found.
  2. PORTS       hosts already proven alive are scanned with ``-Pn --send-ip`` (never
                 re-pinged: a missed second ARP used to silently drop live hosts). A
                 wide sweep runs in two tiers — top-1000 + IoT + previously-open ports
                 first, then the rest — in chunks sized so a per-host timeout cannot
                 truncate them.
  3. IDENTITY    one tiny UDP pass asks every host the services that name a device
                 (NetBIOS, SNMP, SSDP, mDNS).
  4. SERVICES    ``-sV`` / ``-O`` / NSE for all hosts in batches (one nmap for many
                 hosts, not one per host), with an explicit, vetted script list. A
                 host nmap gives up on is rescanned alone for its versions.
  5. UDP         when asked for, its own pass with its own budget — it can no longer
                 time out the TCP results.
  6. LATE HOSTS  the listener ran through all of it: hosts that appeared meanwhile
                 are scanned too.
"""
from __future__ import annotations

import dataclasses
import ipaddress
import logging
import os
import re
import time
from shutil import which
from typing import Dict, List, Optional, Tuple

from core.device_kinds import is_small_system, system_name
from core.hostdisc import WIFI_CEILING
from core.identity import clean_text
from core.module import Module, Manifest
from core.nse import (SCRIPT_CRASHED, already_reported, checks_vuln, judge, record_verdict,
                      says_nothing, script_failed, verdicts)
from core.oui import is_small_device, maker_for
from core.radio import link
from core.registry import register
from core.schema import Severity, run_networks
from core.tripwire.view import own_doors

log = logging.getLogger("sentinel.red.recon_nmap")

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

# --- Scan Engine v5 tuning ---------------------------------------------------------
# Hosts per service/OS/script (stage 4) nmap call. Measured on the lab: a batch costs
# about the same wall time whatever its size (it is bounded by the slowest service
# probe + the script timeout, ~4-5 min), so one batch of 24 replaces 24 serial scans.
_ENRICH_BATCH_HOSTS = 24
# A batch shares ONE wall clock: every host's --host-timeout keeps running while the
# slowest host in its group is probed. The per-host budget for a batch is therefore
# never below this, or a single slow service would time out its neighbours.
_ENRICH_MIN_HOST_TIMEOUT = 1200
# Ceiling for a derived-rate sweep, in packets/second PER HOST of the chunk: keeps a
# -p- sweep from bursting far past what a Wi-Fi link or a small IoT stack can absorb.
_PER_HOST_PPS = 400
_IDENTITY_HOST_TIMEOUT = 120
_IDENTITY_SCRIPT_TIMEOUT = 30
_MAX_RESCUE_ROUNDS = 2      # late-joiner passes at the end of a scan


def _classify(port: int, name: str, blob: str, tls: bool = False,
              guessed: bool = False) -> Tuple[Severity, str]:
    """Severity + reason for an open service, keyed by nmap service name then
    port. `blob` is the lowercased name+product+version+extrainfo, used to spot
    SMBv1. Works with name-only data (fast mode) or full version strings."""
    # `tls`: nmap reached the service through TLS. `guessed`: the name comes from the port
    # number alone, so nothing may be claimed about how the service behaves.
    n = name.lower()
    if tls and n in ("http", "http-alt", "http-proxy", "https", "ssl"):
        return Severity.INFO, "Web service over TLS (HTTPS)"
    if guessed and n in ("http", "http-alt", "http-proxy"):
        return Severity.INFO, "Probably a web service (known by its port number, not verified)"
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
    if n == "mqtt" or port == 1883:
        return Severity.MEDIUM, "MQTT broker exposed (commonly without authentication or TLS)"
    if n == "snmp":
        return Severity.MEDIUM, "SNMP exposed (v1/v2c community strings travel in cleartext)"
    if n == "tftp":
        return Severity.MEDIUM, "TFTP exposed (no authentication)"
    if n == "esp-ota":
        return Severity.LOW, "Over-the-air firmware update service exposed"
    if n in ("anydesk", "teamviewer"):
        return Severity.LOW, "Remote-access software reachable from the network"
    if n in ("netbios-ns", "llmnr"):
        return Severity.LOW, "Legacy name resolution enabled (NetBIOS/LLMNR poisoning risk)"
    return Severity.INFO, "Open service"


def _target_networks(target: str) -> list:
    """The networks ONE target stands for: an address, a CIDR, or the blocks that make up
    a last-octet range (10.0.0.1-50). [] for a hostname and for a list of hosts."""
    t = str(target or "").strip()
    return [] if re.search(r"[,\s]", t) else run_networks({"target": t})


def _address_count(target: str) -> int:
    """How many addresses a target covers; 0 for a hostname."""
    return sum(n.num_addresses for n in ipaddress.collapse_addresses(_target_networks(target)))


def _is_large_target(target: str) -> bool:
    """True when `target` covers /24-or-larger (>=256 addresses). A single host
    or a hostname is small."""
    return _address_count(target) >= LARGE_TARGET_HOSTS


def _is_multi_host_target(target: str) -> bool:
    """True when `target` is a range/subnet of more than one address. A single
    IP, a /32-/128, or a hostname is single-host (host discovery adds nothing)."""
    return _address_count(target) > 1


def _ip_sort_key(host: str):
    """Deterministic ordering: numeric by IP where possible, else lexical."""
    try:
        return (0, int(ipaddress.ip_address(host)))
    except ValueError:
        return (1, host)


def _names(hosts, most: int = 40) -> str:
    """Hosts for a sentence: in address order, each once, a long list cut."""
    hosts = sorted(set(hosts), key=_ip_sort_key)
    return ", ".join(hosts[:most]) + (" …" if len(hosts) > most else "")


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


_GENERIC_NMAP_TYPES = frozenset({"general purpose", "specialized"})


def _tells_something(sid: str, output) -> bool:
    """Is a script's output a fact about the host, not a crash or "nothing found"? A verdict
    always is."""
    out = str(output or "")
    return any(v.given for v in verdicts(out)) \
        or not (script_failed(sid, out) or says_nothing(sid, out))


_MAX_CLOCK_ERROR_S = 60      # nmap rounds, and first answers are only known to the second


def _booted_at(uptime) -> Optional[float]:
    """When the host started, by nmap's own calculation ({"lastboot": "Thu Jan  1 12:00:00
    2099"}, local time), as seconds since the epoch. None when it does not say."""
    try:
        return time.mktime(time.strptime(uptime["lastboot"], "%a %b %d %H:%M:%S %Y"))
    except (KeyError, TypeError, ValueError, OverflowError):
        return None


def _truncate(s: str, limit: int = _SCRIPT_MAX) -> str:
    s = str(s)
    if len(s) <= limit:
        return s
    return s[:limit] + f"\n… [truncated {len(s) - limit} chars]"


def _concise_error(e) -> str:
    """A short, report-safe error string. A killed/timed-out nmap raises with the raw
    (often 20 KB, bytes-repr) partial XML as its message; never put that in a finding.
    What nmap itself said is quoted by python-nmap, line ends and all."""
    said = getattr(e, "value", None)
    msg = " ".join((said if isinstance(said, str) else str(e)).split())
    if msg in ("", "b''") or "<?xml" in msg or "<nmaprun" in msg or "<hosthint" in msg \
            or len(msg) > 300:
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


def _all_cpes(info: dict, px=None) -> List[str]:
    """Every CPE nmap reported for a port. python-nmap keeps only ONE per port (the
    last — usually the operating-system CPE), so the raw-XML extras (`px`) are
    preferred when available; python-nmap's value is the fallback."""
    out: List[str] = []
    for c in (list(getattr(px, "cpes", None) or [])):
        if c not in out:
            out.append(c)
    raw = info.get("cpe")
    for c in (raw if isinstance(raw, (list, tuple)) else [raw]):
        t = str(c or "").strip()
        if t.startswith("cpe:") and t not in out:
            out.append(t)
    return out


def _first_cpe(info: dict, px=None) -> str:
    """The CPE blue.vuln_match should match on: the APPLICATION CPE (with a version
    when there is one) out of all nmap reported for the port — not merely the last
    one, which for 'Dropbear sshd 2012.55' is 'cpe:/o:linux:linux_kernel'. '' if none."""
    from core.nmap_xml import best_cpe
    return best_cpe(_all_cpes(info, px))


def _port_detail(proto: str, port: int, info: dict, px=None) -> dict:
    name = info.get("name", "") or ""
    product = info.get("product", "") or ""
    version = info.get("version", "") or ""
    extrainfo = info.get("extrainfo", "") or ""
    banner = " ".join(x for x in (product, version, extrainfo) if x)
    detail = {"port": int(port), "proto": proto, "state": info.get("state", "") or "",
              "service": name, "product": product, "version": version,
              "extrainfo": extrainfo, "banner": banner}
    # Additive: only present when nmap actually reported the value, so ports without
    # it serialize exactly as before (recon output unchanged by this capture).
    cpes = _all_cpes(info, px)
    if cpes:
        detail["cpe"] = _first_cpe(info, px)
        if len(cpes) > 1:
            detail["cpes"] = cpes
    conf = getattr(px, "conf", None)
    if conf is None:
        try:
            conf = int(info.get("conf")) if info.get("conf") not in (None, "") else None
        except (TypeError, ValueError):
            conf = None
    if conf is not None:
        detail["conf"] = conf
    for key in ("method", "tunnel", "devicetype", "ostype"):
        val = getattr(px, key, "") if px is not None else ""
        if val:
            detail[key] = val
    # nmap says nothing about a port it has no name for. Every scanned port has a method, so
    # that it can be told from one that was only heard in the network's traffic.
    detail.setdefault("method", "table")
    return detail


def _parse_ssl_cert(output: str) -> dict:
    d = {}
    for line in str(output).splitlines():
        line = line.strip()
        for key in ("Subject:", "Issuer:", "Not valid before:", "Not valid after:"):
            if line.startswith(key):
                d[key.rstrip(":").lower().replace(" ", "_")] = clean_text(line[len(key):], 500)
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
            http["title"] = clean_text(first, 200)
        if "http-server-header" in low:
            http["server"] = clean_text(out, 200)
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
    # nmap's --top-ports can only pick from its services file (~8400 TCP entries), so a
    # bigger N — the dashboard stores 65535 for "every port" — silently scans far fewer.
    # It means "all", and must get what an all-ports sweep gets (rate floor, chunks…).
    if ports[0] == "top" and (_safe_int(ports[1]) or 0) > _NMAP_TOP_PORTS_MAX:
        ports = ("all", None)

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
    # The same holds on ANY Wi-Fi path, whatever the target size: T5's 300 ms probe
    # timeout and 2 retries read ordinary 802.11 retransmission as "filtered".
    timing = config.nmap_timing or "4"
    timing_clamped = False
    wireless = _route_is_wireless(target)
    if str(timing) == "5" and (_is_large_target(target) or wireless):
        timing = "4"
        timing_clamped = True            # reflected in the launcher so T5->T4 is visible

    # At a gentle timing all 65535 ports take from 11 minutes (T2) to 2 hours (T0) per host,
    # and twice that on a silent one: such a scan checks the most important ports instead.
    ping_only = bool(getattr(config, "nmap_ping_only", False))
    cut_from = None
    udp_top = getattr(config, "nmap_udp_top_ports", 80)
    udp_short = ports[0] == "all" and _udp_only(techniques)
    if str(timing) in _GENTLE_PPS and not ping_only:
        if udp_short:                    # the same short list as at the other timings
            ports = ("custom", "U:" + _udp_top_csv({"udp_top_ports": udp_top}))
        short = _most_important(ports, techniques)
        if short != ports:
            cut_from, ports = ports, short

    # Keep an all-ports (-p-) TCP sweep from crawling under packet loss / heavy concurrent
    # load: without a floor, nmap's congestion control can slow the 65535-port SYN sweep to
    # a crawl and the per-host timeout then truncates it to 0 open TCP — the dominant cause
    # of the run-to-run TCP swings. A modest floor bounds it (tens of seconds/host on a LAN,
    # measured). It applies ONLY to an actual all-ports TCP port scan — never a ping-only
    # run, and never a UDP sweep (UDP is always a bounded top-N, where forcing a rate would
    # only defeat nmap's UDP congestion control) — and only when the operator set none, and
    # did not choose a gentle timing.
    has_tcp_scan = (not ping_only) and any(t in ("-sS", "-sT", "-sA") for t in techniques)
    explicit_min_rate = int(getattr(config, "nmap_min_rate", 0) or 0)
    min_rate = explicit_min_rate
    min_rate_derived = False
    if not explicit_min_rate and has_tcp_scan and str(timing) not in _GENTLE_PPS \
            and _port_breadth(_tcp_part(ports)) != "narrow":
        min_rate = _ALL_PORTS_MIN_RATE
        min_rate_derived = True

    # How hard stage 1 looks for hosts. An explicit plan wins; otherwise the depth
    # decides: thorough when the profile asked for thorough discovery, quick for the
    # quick preset, standard for everything else. "classic" is the pre-v5 single
    # nmap ping pass (no memory, no listener, no repeated rounds).
    thorough_discovery = bool(getattr(config, "nmap_thorough_discovery", False))
    discovery_plan = (getattr(config, "nmap_discovery_plan", "") or "").strip().lower()
    if discovery_plan not in DISCOVERY_PLANS:
        discovery_plan = ("thorough" if thorough_discovery
                          else "quick" if preset == "quick" else "standard")
    try:
        script_timeout = max(0, int(getattr(config, "nmap_script_timeout", 60) or 0))
    except (TypeError, ValueError):
        script_timeout = 60

    return {"fast": fast, "techniques": techniques, "privileged": bool(privileged),
            "ping_only": ping_only,
            "thorough_discovery": thorough_discovery,
            "discovery_plan": discovery_plan,
            "discovery_memory": bool(getattr(config, "nmap_discovery_memory", True)),
            "discovery_passive": bool(getattr(config, "nmap_discovery_passive", True)),
            "identity": bool(getattr(config, "nmap_identity", True)),
            "script_timeout": script_timeout, "wireless": wireless,
            "pn": bool(config.nmap_pn), "ports": ports, "cut_from": cut_from,
            "version": version, "intensity": intensity, "os": os_on, "scripts": scripts,
            "traceroute": bool(getattr(config, "nmap_traceroute", False)),
            "reason": bool(getattr(config, "nmap_reason", False)),
            "min_rate": min_rate, "min_rate_derived": min_rate_derived,
            "max_retries": getattr(config, "nmap_max_retries", None),
            "udp_top_ports": udp_top, "udp_short": udp_short,
            "sweep_small": bool(getattr(config, "nmap_full_sweep_small_devices", False)),
            "resweep_days": _safe_int(getattr(config, "nmap_full_resweep_days", 7)) or 0,
            "timing": timing, "timing_clamped": timing_clamped,
            "timeout": config.nmap_timeout,
            "broad_timeout_floor": getattr(config, "nmap_broad_timeout_floor", 1800)}


DISCOVERY_PLANS = ("quick", "standard", "thorough", "classic")
_WIRELESS_CACHE: Dict[str, Tuple[float, bool]] = {}


def _route_is_wireless(target: str) -> bool:
    """True when the appliance reaches `target` over a Wi-Fi interface. Cached for a
    minute (the launcher resolves the plan on every option change). Never raises."""
    key = str(target or "")
    now = time.monotonic()
    hit = _WIRELESS_CACHE.get(key)
    if hit is not None and now - hit[0] < 60.0:
        return hit[1]
    try:
        from core import hostdisc
        val = bool(hostdisc.route_is_wireless(key))
    except Exception:  # noqa: BLE001 — a timing hint must never break planning
        val = False
    if len(_WIRELESS_CACHE) > 64:
        _WIRELESS_CACHE.clear()
    _WIRELESS_CACHE[key] = (now, val)
    return val


_MAX_PORT = 65535
_NMAP_TOP_PORTS_MAX = 8300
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


def _split_port_spec(spec) -> Tuple[str, str]:
    """``(tcp, udp)`` parts of an nmap -p spec, by nmap's own rule: ports without a
    prefix go to every protocol, and a ``T:`` / ``U:`` prefix holds until the next one."""
    tcp: List[str] = []
    udp: List[str] = []
    cur = ""
    for tok in str(spec or "").split(","):
        tok = tok.strip()
        if len(tok) >= 2 and tok[1] == ":" and tok[0].upper() in "TUSP":
            cur, tok = tok[0].upper(), tok[2:].strip()
        if not tok:
            continue
        if cur in ("", "T"):
            tcp.append(tok)
        if cur in ("", "U"):
            udp.append(tok)
    return ",".join(tcp), ",".join(udp)


def _tcp_part(ports) -> tuple:
    kind, val = ports
    return ("custom", _split_port_spec(val)[0]) if kind == "custom" else ports


def _udp_only(techniques: List[str]) -> bool:
    return all(t == "-sU" for t in techniques)


def _checked_ports(plan: dict) -> str:
    """The port selection of a plan in words. UDP alone never gets all 65535 ports: a short
    list stands for them (see _args_from_plan)."""
    if plan.get("udp_short"):
        return f"{len(_udp_top_csv(plan).split(','))} most common UDP ports"
    return _port_text(plan.get("ports") or ("top", 0))


def _most_important(ports: tuple, techniques: List[str]) -> tuple:
    """A selection that is too long for a gentle timing, cut to its most important ports; a
    shorter one as it is. The operator's own list is never widened, and next to a TCP scan
    its UDP part has a limit of its own (_udp_csv)."""
    from core import portsets
    custom = ports[0] == "custom"
    tcp, udp = _split_port_spec(ports[1]) if custom else ("", "")
    udp_only = _udp_only(techniques) or (custom and not tcp)
    chosen = udp if udp_only else tcp
    if _port_count(("custom", chosen) if custom else ports) <= _SMALL_DEVICE_MAX_PORTS:
        return ports
    if not custom:
        return ("top", FULL_TOP_PORTS)
    best = portsets.compress(set(portsets.expand(chosen)) & set(
        UDP_TOP_PORTS if udp_only else portsets.top_tcp(FULL_TOP_PORTS)))
    if not best:                              # service names: nmap looks up those few
        return ports
    if udp_only:
        return ("custom", "U:" + best)
    return ("custom", f"T:{best},U:{udp}" if udp and "-sU" in techniques else best)


def _long_range(plan: dict) -> tuple:
    """The TCP ports of a plan when they are too many for one quick pass, else ()."""
    if plan.get("ping_only") or not any(t != "-sU" for t in plan.get("techniques") or ()):
        return ()
    ports = _tcp_part(plan["ports"])
    return ports if _port_breadth(ports) != "narrow" else ()


def _breadth_from_count(n: int) -> str:
    if n > _VERY_BROAD_PORTS:
        return "all"                          # effectively a full-range sweep
    if n > _BROAD_PORT_THRESHOLD:
        return "broad"
    return "narrow"


def _port_count(ports: tuple) -> int:
    """How many ports a selection covers; one that cannot be read counts as all of them."""
    kind, val = ports
    if kind == "all" or not val:
        return _MAX_PORT if kind == "all" else 0
    return (_safe_int(val) if kind == "top" else _custom_port_count(val)) or _MAX_PORT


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
    ports = plan.get("ports", ("top", 0))
    breadth = _port_breadth(ports)
    pace = _gentle_pace(plan)
    if pace:
        # room for a probe and three retries per port, or a silent host never finishes
        kind, val = ports
        n = sum(map(_custom_port_count, val)) if kind == "split" else _port_count(ports)
        configured = max(configured, 4 * n // pace)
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
    pace = _gentle_pace(plan)
    timing = "-T3" if pace else f"-T{plan['timing']}"
    timeout = []
    eff_timeout = _effective_host_timeout(plan)
    if eff_timeout and eff_timeout > 0:
        timeout = [f"--host-timeout {eff_timeout}s"]
    elif str(plan["timing"]) == "5":
        timeout = ["--host-timeout 0"]     # -T5 carries its own 15-minute limit otherwise

    if plan["ping_only"]:
        # -sn: host discovery only; nmap ignores ports/version/os/scripts here.
        parts = ["-sn"]
        if plan["pn"]:
            parts.append("-Pn")
        if pace:
            parts.append(f"--max-rate {pace}")
        return parts + [timing] + timeout

    parts = list(plan["techniques"])
    # Hosts stage 1 already proved alive are never pinged again: a second ARP lost on
    # Wi-Fi used to drop a live host silently. --send-ip additionally lets the KERNEL
    # resolve the MAC (its neighbour entry was just refreshed by discovery) instead of
    # nmap's own one-shot ARP, which is the request that gets lost.
    skip_ping = plan.get("skip_ping") or ""
    if skip_ping == "send-ip":
        parts += ["-Pn", "--send-ip"]
    elif plan["pn"] or skip_ping == "pn":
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
        # Service pass, split per protocol: open TCP ports (for -sV) alongside a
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
        tries = _safe_int(plan.get("os_tries"))
        if tries and 1 <= tries <= 5:
            parts.append(f"--max-os-tries {tries}")
    script_arg = _script_arg(plan.get("scripts") or "")
    if script_arg:
        parts.append(script_arg)
        st = _safe_int(plan.get("script_timeout"))
        if st and st > 0:
            parts.append(f"--script-timeout {st}s")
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
    cap = _safe_int(plan.get("max_rate")) or (_rate_ceiling(plan) if pace else 0)
    if cap and cap > 0:
        parts.append(f"--max-rate {cap}")
    if pace and (plan["version"] or plan["os"] or script_arg):
        parts.append(f"--max-parallelism {_GENTLE_PARALLEL}")
    mx = plan.get("max_retries")
    if mx is not None and str(mx) != "":
        try:
            n = int(mx)
            if 0 <= n <= 10:
                parts.append(f"--max-retries {n}")
        except (TypeError, ValueError):
            pass
    group = _safe_int(plan.get("min_hostgroup"))
    if group and group > 1:
        parts.append(f"--min-hostgroup {group}")
    biggest = _safe_int(plan.get("max_hostgroup"))
    if biggest and biggest > 0:
        parts.append(f"--max-hostgroup {biggest}")
    parts.append(timing)
    return parts + timeout


def _script_arg(selection: str) -> str:
    """The nmap ``--script`` argument for a category/script selection ('' = none).

    Handing nmap a raw category is not safe: a script carries SEVERAL categories, so
    even plain ``-sC`` runs http-open-proxy / socks-open-proxy (tagged ``external``:
    they fetch a third-party site through the target), and ``safe,discovery`` runs
    the scripts that are also ``intrusive`` / ``dos`` / ``brute``. The selection is
    therefore resolved against nmap's own script database into an explicit id list
    with those removed (see core.nse). Without a script database the same policy is
    expressed as a short boolean selector. Fails closed: no scripts rather than
    unvetted ones."""
    cats = [c.strip() for c in str(selection or "").split(",") if c.strip()]
    if not cats:
        return ""
    try:
        from core import nse
        excluded = nse.RECON_EXCLUDED_NSE_CATEGORIES
        db = nse.script_db()
        if db:
            ids = nse.resolve_scripts(cats, exclude_categories=excluded,
                                      deny=nse.RECON_DENIED_SCRIPTS, db=db)
            return "--script=" + ",".join(ids) if ids else ""
        # No database to vet against: let nmap's own selector apply the exclusions.
        terms = []
        expr = nse.category_expression(cats, excluded)
        if expr:
            terms.append(expr)
        # Names and wildcards are dropped: without the database nobody can tell whether
        # they belong to a category that must never run here.
        # quoted: python-nmap shlex-splits the argument string
        return '--script="' + ",".join(terms) + '"' if terms else ""
    except Exception:  # noqa: BLE001 — never let script planning break a scan
        return ""


def estimate_cost(config, target: str = "") -> dict:
    """Honest relative cost: a category (fast|moderate|slow|very-slow) + the named
    cost drivers present + an intrusiveness flag. No false-precision minutes — all
    options stay selectable; this only informs."""
    drivers: List[str] = []
    intrusive = False
    preset = (getattr(config, "nmap_preset", "") or "").strip().lower()
    st = (getattr(config, "nmap_scan_type", "") or "").lower()
    scripts = (getattr(config, "nmap_scripts", "") or "").lower()
    try:
        plan = _resolve_plan(config, target, bool(getattr(config, "nmap_privileged", False)))
    except ValueError:                 # options that do not go together: the scan will say so
        plan = {}
    ports, pace = _long_range(plan), _gentle_pace(plan)
    large = _is_large_target(target)
    # Two-phase recon runs whenever there is a TCP technique (UDP is folded into the
    # port sweep as a bounded call, not the single-pass path), but not for a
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
    if ports:
        drivers.append(_port_text(ports))
        slow, very = True, very or _port_breadth(ports) == "all"
    if pace and not plan["ping_only"]:
        drivers.append(f"timing T{plan['timing']}: "
                       + (_gentle_time(plan) or f"at most {pace} packets/s"))
        slow, very = True, very or pace < _GENTLE_PPS["2"]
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
    if plan["udp_short"]:
        ports = _checked_ports(plan)
    if plan["cut_from"]:
        ports = (f"{_port_text(plan['ports'])} instead of {_port_text(plan['cut_from'])} "
                 f"(timing T{plan['timing']})")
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
        "discovery": _discovery_text(plan, target or ""),
        "discovery_plan": plan.get("discovery_plan") or "standard",
        "thorough_discovery": bool(plan.get("thorough_discovery")),
        "identity": bool(plan.get("identity") and plan.get("privileged")
                         and not plan.get("ping_only")
                         and not (plan.get("pn") and _is_multi_host_target(target or ""))),
        "wireless": bool(plan.get("wireless")),
        "gentle_time": _gentle_time(plan),
        "max_rate": 0 if plan.get("ping_only") else _rate_ceiling(plan),
        "max_rate_why": (f"at timing T{plan['timing']}" if _gentle_pace(plan)
                         else "over Wi-Fi" if plan.get("wireless") else ""),
        "small_devices": ("" if plan.get("ping_only") or _udp_only(plan["techniques"])
                          or _port_count(_tcp_part(plan["ports"]))
                          <= _SMALL_DEVICE_MAX_PORTS else
                          "full range" if plan.get("sweep_small")
                          else "priority and IoT ports only"),
    }


_DISCOVERY_TEXT = {
    "classic": "classic (one nmap ping pass)",
    "quick": "quick (known hosts + ARP sweep + nmap ping + listener; more rounds while new "
             "hosts turn up, usually within a minute)",
    "standard": "standard (known hosts + ARP sweeps + nmap ping + listener; more rounds while "
                "new hosts turn up, usually within 2 minutes)",
    "thorough": "thorough (known hosts + ARP sweeps + nmap ping + listener; at least 3 rounds "
                "and more while new hosts turn up, usually within 5 minutes)",
}


def _asks_by_arp(plan: dict) -> bool:
    """nmap can send its own ARP requests only as root."""
    return bool(plan.get("privileged")) or os.geteuid() == 0


def _discovery_text(plan: dict, target: str = "") -> str:
    """One line saying how stage 1 will look for hosts under this plan."""
    if plan.get("pn"):
        if target and not _is_multi_host_target(target):
            return "skipped (-Pn: the address is scanned whether or not it answers)"
        if not _asks_by_arp(plan):
            return "skipped (-Pn: every address is scanned whether or not it answers)"
        return ("skipped (-Pn: addresses are scanned unasked, but on the local network nmap "
                "leaves out those that do not answer its ARP request)")
    if target and not _is_multi_host_target(target):
        return ("nmap's own ping" if plan.get("discovery_plan") == "classic"
                else "one host: a direct check (unicast ARP on the local network), else "
                     "nmap's own ping")
    text = _DISCOVERY_TEXT.get(plan.get("discovery_plan") or "standard",
                               _DISCOVERY_TEXT["standard"])
    if plan.get("thorough_discovery"):
        text += (" + ICMP/TCP/UDP ping probes" if plan.get("privileged")
                 else " + TCP ping probes")
    return text


def _scan_descriptor(plan: dict) -> str:
    """Honest one-line description of what the resolved plan WILL actually do, for the
    run log. The raw fast/full base flag alone is misleading once the depth/profile has
    derived -sV / -O / all-ports / thorough-discovery on top of it — e.g. a /24 keeps
    the 'fast' base sizing yet runs -p- + -sV + -O, so logging 'fast mode' reads as if
    the scan were shallow when it is the heaviest one."""
    kind, val = plan.get("ports", ("top", 0))
    if plan.get("udp_short"):
        parts = [_checked_ports(plan)]
    elif kind == "all":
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


def _port_text(ports) -> str:
    """Short human description of a port selection (run log / coverage record)."""
    try:
        kind, val = ports
    except (TypeError, ValueError):
        return "ports"
    if kind == "all":
        return "all 65535 ports"
    if kind == "top":
        return f"top-{val} ports"
    if kind == "custom":
        spec = str(val or "")
        if len(spec) > 48:
            n = _custom_port_count(spec)
            return f"{n} selected ports" if n else "custom ports"
        return f"ports {spec}"
    return "ports"


# --------------------------------------------------------------------------- #
# several nmap results, one view (Scan Engine v5)
# --------------------------------------------------------------------------- #
_STATE_RANK = {"open": 3, "closed": 2}
_EMPTY = (None, "", [], {})


def _port_rank(info: dict) -> Tuple[int, int]:
    info = info or {}
    state = str(info.get("state", "") or "")
    rich = 1 if (info.get("product") or info.get("version")) else 0
    return (_STATE_RANK.get(state, 1 if state else 0), rich)


def _merge_port(a: dict, b: dict) -> dict:
    """The better of two records for the same port — an answer beats silence, a
    probed service beats a table guess — keeping whatever only the other one has."""
    best, other = (a, b) if _port_rank(a) >= _port_rank(b) else (b, a)
    out = dict(best or {})
    for k, v in (other or {}).items():
        if k in ("state", "reason", "script"):
            continue
        if out.get(k) in _EMPTY and v not in _EMPTY:
            out[k] = v
    sa = best.get("script") if isinstance((best or {}).get("script"), dict) else {}
    sb = other.get("script") if isinstance((other or {}).get("script"), dict) else {}
    if sa or sb:
        out["script"] = {**sb, **sa}
    return out


class _MergedHost(dict):
    """One host's data unioned across several python-nmap results (same surface)."""

    def __init__(self):
        super().__init__()
        self._state = ""
        self._hostname = ""

    def state(self):
        return self._state or "down"

    def hostname(self):
        return self._hostname

    def all_protocols(self):
        return [p for p in ("ip", "tcp", "udp", "sctp") if p in self]


class _MergedScan:
    """Several nmap results presented as ONE python-nmap-like scanner.

    A wide port sweep is several nmap calls (tiers, chunks, a retry); the service
    pass, the UDP pass and the identity pass are separate calls too. This is their
    union: a host is "up" when any result says so, and a port keeps its best state
    (open > closed > anything else). Earlier scanners win ties, so pass the richest
    first. `only` restricts the merge to one host (a cheap per-host view)."""

    def __init__(self, scanners, extras_of=None, only: Optional[str] = None):
        from core.nmap_xml import NmapRun
        self._hosts: Dict[str, _MergedHost] = {}
        self._sentinel_extras = NmapRun()
        for sc in scanners or ():
            if sc is None:
                continue
            try:
                names = [only] if only is not None else list(sc.all_hosts())
            except Exception:  # noqa: BLE001
                continue
            try:
                ex = extras_of(sc) if extras_of is not None else None
            except Exception:  # noqa: BLE001
                ex = None
            for h in names:
                try:
                    data = sc[h]
                except Exception:  # noqa: BLE001 — host absent from this result
                    continue
                try:
                    self._absorb(h, data)
                    if ex is not None and h in ex.hosts:
                        self._absorb_extra(h, ex.hosts[h])
                except Exception:  # noqa: BLE001 — one odd record must not lose the rest
                    continue

    def _absorb(self, h: str, data) -> None:
        cur = self._hosts.get(h)
        if cur is None:
            cur = self._hosts[h] = _MergedHost()
        try:
            state = data.state() or ""
        except Exception:  # noqa: BLE001
            state = ""
        if state == "up" or not cur._state:
            cur._state = state
        if not cur._hostname:
            try:
                cur._hostname = data.hostname() or ""
            except Exception:  # noqa: BLE001
                pass
        for key in ("addresses", "vendor"):
            src = data.get(key) or {}
            if isinstance(src, dict) and src:
                merged = dict(cur.get(key) or {})
                for k, v in src.items():
                    if v not in _EMPTY and merged.get(k) in _EMPTY:
                        merged[k] = v
                cur[key] = merged
        for key in ("osmatch", "uptime"):
            if not cur.get(key) and data.get(key):
                cur[key] = data.get(key)
        scripts = [hs for hs in (data.get("hostscript") or [])
                   if isinstance(hs, dict) and hs.get("id")]
        if scripts:
            have = list(cur.get("hostscript") or [])
            ids = {hs.get("id") for hs in have}
            have += [hs for hs in scripts if hs.get("id") not in ids]
            cur["hostscript"] = have
        for proto in data.all_protocols():
            if proto not in ("tcp", "udp", "sctp"):
                continue
            table = cur.setdefault(proto, {})
            for raw_port, info in (data[proto] or {}).items():
                try:
                    port = int(raw_port)
                except (TypeError, ValueError):
                    continue
                info = info if isinstance(info, dict) else {}
                table[port] = _merge_port(table[port], info) if port in table else dict(info)

    def _absorb_extra(self, h: str, hx) -> None:
        mine = self._sentinel_extras.hosts.get(h)
        if mine is None:
            self._sentinel_extras.hosts[h] = dataclasses.replace(
                hx, ports=dict(hx.ports), extraports=dict(hx.extraports),
                hostnames=list(hx.hostnames), os_cpes=list(hx.os_cpes))
            return

        def rank(px):
            return (_STATE_RANK.get(px.state, 0), bool(px.cpes), px.method == "probed")

        for key, px in hx.ports.items():
            old = mine.ports.get(key)
            if old is None or rank(px) > rank(old):
                mine.ports[key] = px
        for st, n in hx.extraports.items():
            mine.extraports[st] = max(mine.extraports.get(st, 0), n)
        if not mine.mac:
            mine.mac, mine.vendor = hx.mac, hx.vendor
        for hn in hx.hostnames:
            if hn not in mine.hostnames:
                mine.hostnames.append(hn)
        for cpe in hx.os_cpes:
            if cpe not in mine.os_cpes:
                mine.os_cpes.append(cpe)
        if mine.distance is None:
            mine.distance = hx.distance
        if mine.uptime_s is None:
            mine.uptime_s = hx.uptime_s

    def all_hosts(self) -> List[str]:
        return list(self._hosts)

    def __getitem__(self, h):
        return self._hosts[h]

    def __contains__(self, h) -> bool:
        return h in self._hosts


def _balanced(items, size: int) -> List[List[str]]:
    """Split `items` into the fewest chunks of at most `size`, evenly filled."""
    items = list(items or [])
    if not items:
        return []
    size = max(1, int(size))
    n = -(-len(items) // size)
    base, extra = divmod(len(items), n)
    out: List[List[str]] = []
    i = 0
    for k in range(n):
        step = base + (1 if k < extra else 0)
        out.append(items[i:i + step])
        i += step
    return out


# Devices with tiny TCP stacks (microcontrollers, core.oui.is_small_device): a fast SYN
# sweep makes them drop packets, stall or reboot — and they are somebody's light switch.
# They are swept at a fixed per-host pace instead of sharing the big chunk's rate.
# Measured against 10 ESP8266/ESP32 nodes on Wi-Fi: ~400 packets/s IN TOTAL is answered
# without a single loss, however many of them share it; 800/s loses a third of the
# replies and 1500/s more than half (a router on the same link: none at 2500/s).
_FRAGILE_RATE = (300, 400)    # packets/second for ALL fragile hosts of a call together
_SILENT_RATE = 2000           # hosts that answered none of the priority ports
# Every probe and every answer crosses the air at least twice (more behind a repeater on
# the same channel), and what suffers is not the scanned host but the whole Wi-Fi: a
# 700-1050 packets/s sweep of seven ESPs made four OTHER devices lose their connection
# within two minutes, while 800/s to a router or PC, or 400/s to the ESPs, cost nobody
# anything. So over Wi-Fi there is a ceiling, and no single call runs for long.
_WIFI_CEILING = WIFI_CEILING  # packets/second for the whole scan over a wireless path
_WIFI_UDP_CEILING = 300
_WIFI_CALL_SECONDS = 240      # then: save, check the neighbours, honour Stop
_BREAKER_PAUSE_S = 20.0
_SMALL_DEVICE_MAX_PORTS = 10000   # a longer range is not swept on microcontrollers
_MAX_SOLO_RETRIES = 6         # hosts re-swept alone after running out of time in a group
_MAX_SERVICE_PORTS = 300      # more open ports than this = a tarpit / SYN proxy, not services
_TARPIT_SAMPLE = 100          # how many of its ports the service pass still looks at
_STATED_PORTS = 64            # of so many named ports per host the record says how they were
_MAX_CUSTOM_UDP = 1000        # a wider operator UDP list is replaced by the top-N (and said)
_ASSUMED_SWEEP_PPS = 500      # planning rate for a sweep with no higher --min-rate
# nmap's own T0, T1 and T2 keep ONE probe under way for a whole group, with 5 minutes, 15 s
# or 0.4 s between two: no scan of a network ends that way, and a minimum rate that ends it
# takes the choice back. Here each is a ceiling for the rate of the probes instead.
_GENTLE_PPS = {"0": 10, "1": 30, "2": 100}
_GENTLE_PARALLEL = 4          # services or scripts at a time (--max-rate does not hold those)
_GENTLE_BATCH_HOSTS = 6       # hosts per service call then: it takes longer on one clock


def _gentle_pace(plan: dict) -> int:
    """The packets per second that a gentle timing (T0-T2) stands for, 0 for the others."""
    return _GENTLE_PPS.get(str(plan.get("timing")), 0)


def _about(seconds: float) -> str:
    n, unit = (max(1, round(seconds)), "second") if seconds < 90 else (
        round(seconds / 60), "minute")
    return f"{n} {unit}" + ("" if n == 1 else "s")


def _gentle_time(plan: dict) -> str:
    """How long the port checks of one device take at a gentle timing ("" at the others):
    one probe per port when it answers, up to three more when it does not."""
    if not _gentle_pace(plan) or plan.get("ping_only"):
        return ""
    tcp = _tcp_part(plan["ports"])
    udp_only = all(t == "-sU" for t in plan["techniques"]) or not _port_count(tcp)
    ports, pace = (plan["ports"], _udp_ceiling(plan)) if udp_only else (tcp, _rate_ceiling(plan))
    n = _custom_port_count(ports[1]) if ports[0] == "custom" else _port_count(ports)
    if not n:                                        # service names: nmap knows how many
        return ""
    if not udp_only and _port_breadth(ports) != "narrow":
        n += FULL_TOP_PORTS                          # a pass of its own before the long one
    return (f"about {_about(n / pace)} of port checks per device, up to "
            f"{_about(4 * n / pace)} on one that stays silent")


def _cut_text(plan: dict) -> str:
    """Why a gentle timing checks fewer ports than were asked for ("" when it does not)."""
    asked = plan.get("cut_from")
    if not asked:
        return ""
    pace, what = _rate_ceiling(plan), _port_text(asked)
    return (f"At timing T{plan['timing']} the port scan sends at most {pace} packets per second. "
            f"{what[0].upper()}{what[1:]} would take {_about(_port_count(asked) / pace)} or more "
            f"per host that way, so it is limited to the most important of them "
            f"({_port_text(plan['ports'])}). Choose T3 or faster to check them all.")


def _rate_ceiling(plan: dict) -> int:
    """Packets per second a TCP port scan may send in total; 0 = no ceiling. A gentle timing
    sets one and so does Wi-Fi. Only a minimum rate the operator set above it raises it."""
    cap = _gentle_pace(plan) or (_WIFI_CEILING if plan.get("wireless") else 0)
    chosen = 0 if plan.get("min_rate_derived") else _safe_int(plan.get("min_rate")) or 0
    return max(cap, chosen) if cap else 0


def _udp_ceiling(plan: dict) -> int:
    """The same for UDP, on which no minimum rate is ever forced."""
    return min((pps for pps in (_gentle_pace(plan), _WIFI_UDP_CEILING
                                if plan.get("wireless") else 0) if pps), default=0)


def _paced(plan: dict) -> dict:
    """The plan for ONE nmap call that does everything, held to its ceiling. The hosts of a
    group share its rate but each has its own clock, so fewer go together."""
    cap = _rate_ceiling(plan)
    if not cap or plan.get("ping_only"):
        return plan
    if "-sU" in plan["techniques"]:
        cap = _udp_ceiling(plan)
    out = {**plan, "max_rate": cap, "min_rate": min(_safe_int(plan.get("min_rate")) or 0, cap)}
    out["max_hostgroup"] = _hosts_per_call(plan, plan["ports"], cap)
    return out


def _hosts_per_call(plan: dict, ports: tuple, pps: float, seconds: float = 0,
                    probes: int = 1) -> int:
    """How many hosts may share one nmap call at `pps`, so that it is through in half its
    host timeout (nmap reports no port at all of a host that reaches it) and in `seconds`
    when given. 0 = any number."""
    timeout = _effective_host_timeout({**plan, "ports": ports})
    budget = min((s for s in (0.5 * timeout, seconds) if s > 0), default=0)
    return max(1, int(budget * pps / max(1, _port_count(ports) * probes))) if budget else 0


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
        return " ".join(_args_from_plan(_paced(plan))), plan["fast"]

    # --- staged-scan arg builders (Scan Engine v5) ------------------------
    def _discovery_args(self, plan: dict) -> str:
        """Stage 1 nmap pass: -sn -n host discovery only (ARP on-link / ping remote).
        No -Pn here (stage 1 is skipped when -Pn is set). When the plan asks for
        thorough discovery, add the multi-probe mix (ICMP + TCP SYN/ACK + UDP) so a
        host that only answers one probe type is still found — a SUPERSET of nmap's
        default probes, so it never finds fewer hosts than the plain sweep. This is
        ONE of the campaign's methods (see _discover), not the whole of stage 1."""
        pace = _gentle_pace(plan)
        parts = ["-sn", "-n", "-T3" if pace else f"-T{plan['timing']}"]
        if plan.get("thorough_discovery"):
            parts.extend(_THOROUGH_DISCOVERY_PROBES_PRIV if plan.get("privileged")
                         else _THOROUGH_DISCOVERY_PROBES_UNPRIV)
        # All hosts of a ping pass share one clock: at a gentle pace it would run out first.
        if plan["timeout"] and plan["timeout"] > 0 and not pace:
            parts.append(f"--host-timeout {plan['timeout']}s")
        return " ".join(parts)

    def _fast_args(self, plan: dict, ports=None, skip_ping: str = "",
                   min_rate: Optional[int] = None, max_rate: int = 0,
                   hosts: int = 1) -> str:
        """Stage 2: the plan's own port scan — same technique, same port selection
        (incl. -p- / top-ports), same timing — but WITHOUT -sV / -O / NSE, so version
        detection never runs here. `ports` overrides the selection for one tier of a
        wide sweep; `skip_ping` ("send-ip" | "pn") marks hosts already proven alive;
        `min_rate` / `max_rate` pace one chunk."""
        p = dict(plan)
        p["version"] = False
        p["os"] = False
        p["scripts"] = ""
        p["ping_only"] = False
        if ports is not None:
            p["ports"] = ports
        if min_rate is not None:
            p["min_rate"] = min_rate
        if max_rate:
            p["max_rate"] = max_rate
        if skip_ping:
            p["skip_ping"] = skip_ping
        if hosts > 1:
            # One host group: nmap would otherwise split a chunk (first group: 8 hosts)
            # and hand the whole chunk's packet rate to the one or two left over.
            p["min_hostgroup"] = hosts
        return " ".join(_args_from_plan(p))

    def _sv_args(self, plan: dict, ports_csv: str, include_udp: bool = False,
                 skip_ping: str = "", hosts: int = 1) -> str:
        """Stage 4: -sV + the plan's enrichment (OS when privileged, NSE), limited to
        the open TCP ports found in stage 3 (nmap -p <sorted csv>). `hosts` > 1 is a
        BATCH: one nmap for many hosts over the union of their open ports (a closed
        port costs one reset; -sV and NSE only ever touch open ones).

        `include_udp` folds a bounded UDP top-N sweep into the same call (a
        T:<open>,U:<bounded> split) — kept for callers that want one combined call;
        the staged scan runs UDP as its own pass (_udp_args) so a slow UDP sweep can
        no longer time out the TCP result. `ports_csv` may be empty (host had no open
        TCP) — then only the UDP sweep runs, and the TCP techniques are dropped so
        nmap gets no bare T: ports."""
        p = dict(plan)
        p["ping_only"] = False
        # A TARGETED scan of the few open TCP ports (+ a bounded UDP top-N), never a
        # 65535-port sweep — so the all-ports --min-rate floor does not belong here.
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
        # The ports are a short list (narrow breadth), so the host-timeout floor would
        # leave it at the raw configured value — fine for a TCP-only -sV, but the UDP
        # sweep + -O routinely exceed it. Give enrichment room to FINISH.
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
        if hosts > 1:
            # Every host of a group shares ONE wall clock: the budget must cover the
            # slowest member, or a single unrecognised service times out its neighbours.
            p["min_hostgroup"] = hosts
            if configured > 0:
                p["timeout"] = max(int(p.get("timeout") or 0), _ENRICH_MIN_HOST_TIMEOUT)
        if skip_ping:
            p["skip_ping"] = skip_ping
        if p.get("os"):
            p["os_tries"] = 2          # two fingerprint attempts, not five
        return " ".join(_args_from_plan(p))

    def _udp_args(self, plan: dict, skip_ping: str = "", hosts: int = 1,
                  udp_only: bool = False, services: str = "", light: bool = False) -> str:
        """Stage 5, two steps. First (no `services`) a plain -sU sweep: which UDP ports
        answer. Then, with `services` = the ports to look at, -sV / NSE on just those —
        version detection also probes every port that stays silent, so running it over
        the whole list let a handful of firewalled hosts time out everyone's result.
        `light` = a quick look (no scripts) at ports that did not answer the sweep.

        With a TCP technique in the plan the sweep is bounded: the UDP part of the
        operator's own port spec, else the top-N list (never -p- on UDP). A UDP-ONLY
        plan keeps its own selection."""
        p = dict(plan)
        p["ping_only"] = False
        p["min_rate"] = 0                       # never force a rate on UDP
        p["max_rate"] = _udp_ceiling(plan)
        p["techniques"] = ["-sU"]
        p["os"] = False                         # OS detection belongs to the TCP pass
        if services:
            p["ports"] = ("split", ("", services))
            if light:
                p["version"], p["intensity"], p["scripts"] = True, 2, ""
        else:
            p["version"], p["scripts"] = False, ""
            if not udp_only:
                p["ports"] = ("split", ("", self._udp_csv(plan)))
        configured = _safe_int(p.get("timeout")) or 0
        if configured > 0:
            floor = _safe_int(p.get("broad_timeout_floor")) or 0
            budget = max(configured, floor // 2 if floor > 0 else configured)
            if hosts > 1:
                budget = max(budget, _ENRICH_MIN_HOST_TIMEOUT)
            p["timeout"] = budget
        if hosts > 1:
            p["min_hostgroup"] = hosts
        if skip_ping:
            p["skip_ping"] = skip_ping
        return " ".join(_args_from_plan(p))

    @staticmethod
    def _udp_csv(plan: dict) -> str:
        """The UDP ports a mixed TCP+UDP plan sweeps: the operator's own when the port
        spec names some (and it is not a huge range), else the top-N list."""
        spec = str(plan.get("udp_spec") or "")
        if spec and 0 < _custom_port_count(spec) <= _MAX_CUSTOM_UDP:
            return spec
        return _udp_top_csv(plan)

    def _identity_args(self, plan: dict, skip_ping: str = "pn") -> str:
        """Stage 3: ask a host the four UDP services whose answer NAMES it — NetBIOS
        (137), SNMP (161), SSDP/UPnP (1900), mDNS (5353). Four probes and five small
        scripts per host: seconds for a whole LAN."""
        from core import portsets
        parts = ["-sU", "-Pn"]
        if skip_ping == "send-ip":
            parts.append("--send-ip")
        parts.append("-p U:" + ",".join(str(x) for x in portsets.IDENTITY_UDP))
        parts.append("--script=" + ",".join(portsets.IDENTITY_SCRIPTS))
        parts.append(f"--script-timeout {_IDENTITY_SCRIPT_TIMEOUT}s")
        parts.append("--max-retries 2")
        pace = _gentle_pace(plan)
        if pace:
            parts.append(f"--max-rate {pace} --max-parallelism {_GENTLE_PARALLEL}")
        parts.append("-T3" if pace else f"-T{plan['timing']}")
        parts.append(f"--host-timeout {_IDENTITY_HOST_TIMEOUT}s")
        return " ".join(parts)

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
        stopped = self._extras(scanner).error
        if stopped:
            # nmap closes its XML neatly even when it quits half-way ("exit=error"), so
            # python-nmap reports success and the hosts it never reached look clean.
            e = RuntimeError(f"nmap stopped early: {stopped}")
            e._nmap_raw = scanner.get_nmap_last_output()
            raise e
        return scanner

    @staticmethod
    def _extras(scanner):
        """What python-nmap drops from the XML (every CPE, timed-out hosts, closed-port
        counts, service confidence…), parsed once per scanner. Empty for an object
        with no raw output (a test double), so callers degrade to python-nmap alone."""
        from core import nmap_xml
        if scanner is None:
            return nmap_xml.NmapRun()
        cached = getattr(scanner, "_sentinel_extras", None)
        if cached is not None:
            return cached
        run = nmap_xml.from_scanner(scanner)
        try:
            scanner._sentinel_extras = run
        except Exception:  # noqa: BLE001
            pass
        return run

    @staticmethod
    def _open_tcp_ports(scanner, host: str) -> List[int]:
        """Sorted set of OPEN TCP ports for `host` in a scanner result. TCP only."""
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

    def _answered(self, scanners: List, host: str) -> bool:
        """Did `host` answer at least one TCP probe in any of these results? Under -Pn
        nmap calls EVERY address up, so "up" proves nothing; its port totals do. A
        result without raw XML falls back to the state python-nmap reports."""
        seen = [(sc, self._extras(sc).hosts.get(host)) for sc in scanners]
        known = [hx for _sc, hx in seen if hx is not None]
        if known:
            return any(hx.responded() for hx in known)
        return any(self._is_up(sc, host) for sc, _hx in seen)

    @staticmethod
    def _is_up(scanner, host: str) -> bool:
        try:
            return scanner[host].state() == "up"
        except Exception:  # noqa: BLE001
            return False

    # --- run --------------------------------------------------------------
    def run(self, ctx) -> None:
        self._lans = None                    # see _connected
        target = (ctx.target or "").strip()
        if not target:
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status",
                severity=Severity.INFO, target="(no target)",
                title="Nmap recon skipped (no target)",
                detail="No network target was provided to scan.", tags=["recon", "skipped"],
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

        if any(n.version == 6 for n in _target_networks(target)):
            # nmap without -6 scans nothing and still exits cleanly: say so instead of
            # reporting an empty network.
            ctx.log.warning("recon: %s is an IPv6 target — not supported", target)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.LOW,
                target=target, title="Nmap recon skipped (IPv6 targets are not supported)",
                detail="Host discovery and the staged scan work on IPv4 addresses. "
                       "Nothing was scanned: give an IPv4 address or CIDR.",
                tags=["recon", "skipped", "coverage"])
            return

        if plan["cut_from"] and not ctx.store.get("recon.hosts"):     # said once per run
            ctx.log.info("recon: %s", _cut_text(plan))
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.INFO,
                target=target, title=f"Full port range left out at timing T{plan['timing']}",
                detail=_cut_text(plan), evidence="ports_left_out=" + _port_text(plan["cut_from"]),
                tags=["recon", "coverage"])

        # The staged scan (discover -> identify -> ports -> services -> UDP) runs
        # whenever there is something to stage: a TCP port scan to narrow, or a host
        # discovery to do properly. That includes ping-only and UDP-only plans — they
        # need the SAME robust discovery, or a host that misses nmap's single ARP is
        # simply absent. Only an explicit `nmap_two_phase = False`, or a plan with
        # neither a TCP scan nor a discovery (-Pn / discovery off), takes the legacy
        # single nmap pass. A long port range never does: in one call there is no moment
        # to leave small devices out, or to stop when the network suffers.
        tcp_scan = any(t != "-sU" for t in plan["techniques"]) and not plan["ping_only"]
        long_range = tcp_scan and _port_count(_tcp_part(plan["ports"])) > _SMALL_DEVICE_MAX_PORTS
        staged = bool(getattr(ctx.config, "nmap_two_phase", True))
        discovery = bool(getattr(ctx.config, "nmap_host_discovery", True)) and not plan["pn"]
        if long_range or (staged and (tcp_scan or discovery)):
            return self._run_two_phase(ctx, target, plan, fast)
        return self._run_single_pass(ctx, target, arguments, plan)

    # --- single-pass (the pre-P3 path; one nmap call for everything) -------
    def _run_single_pass(self, ctx, target: str, arguments: str, plan: dict) -> None:
        import nmap

        arguments = arguments + self._exclude_arg(target)   # never scan ourselves/edges
        ctx.log.info("recon: scanning %s (%s) — nmap %s",
                     target, _scan_descriptor(plan), arguments)
        if ctx.config.nmap_pn:
            ctx.log.info("recon: -Pn active — host discovery skipped (slower on large CIDRs)")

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
        dropped: List[str] = []
        svc_count = 0
        discovered_hosts = []
        for host in hosts:
            data = scanner[host]
            if data.state() != "up":
                continue
            emitted = self._record_host(ctx, scanner, host, pn)
            if emitted is None:          # -Pn address with no response -> not alive
                dropped.append(host)
                continue
            up_count += 1
            svc_count += emitted
            discovered_hosts.append(host)

        # Feed results forward to later chained steps: the discovered hosts + their
        # open ports land in the store's scratch space.
        self._publish_hosts(ctx, discovered_hosts)

        if pn:
            ctx.log.info('recon: under -Pn, "alive" = responded with >=1 open/closed port '
                         "or a MAC (not merely pinged); %d alive, %d no-response "
                         "address(es) dropped", up_count, len(dropped))
            if not plan["ping_only"]:
                self._silent_addresses(ctx, target, self._dropped_by_nmap(target, [scanner]),
                                       dropped)
        # Hosts that hit --host-timeout are simply absent/down here; the scan
        # still finished cleanly and everything that completed is saved.
        ctx.log.info("recon: complete — %d host(s) up (of %d scanned), %d open service(s)",
                     up_count, len(hosts), svc_count)

    def _publish_hosts(self, ctx, hosts: List[str]) -> None:
        """Hand the live hosts + their open ports to later steps through the store's
        scratch space. A UNION with what an earlier recon in this run published: a
        triggered single-host rescan must not shrink the list back to one host."""
        if not hosts:
            return
        try:
            known = [h for h in (ctx.store.get("recon.hosts") or []) if isinstance(h, str)]
            merged = sorted(set(known) | set(hosts), key=_ip_sort_key)
            wanted = set(merged)
            open_ports = dict(ctx.store.get("recon.open_ports") or {})
            for a in ctx.store.assets():
                if a.ip in wanted and a.open_ports:
                    open_ports[a.ip] = list(a.open_ports)
            ctx.store.set("recon.hosts", merged)
            ctx.store.set("recon.open_ports", open_ports)
        except Exception as e:  # noqa: BLE001 — a handoff must never fail the scan
            ctx.log.debug("recon: could not publish the host list: %s", e)

    # --- the staged scan (Scan Engine v5) ---------------------------------
    def _run_two_phase(self, ctx, target: str, plan: dict, fast: bool) -> None:
        """Discover -> identify -> sweep ports -> services -> UDP -> late joiners (see
        the module docstring). A scan failure never crashes the run, and the discovery
        campaign (its listener + the per-LAN memory) is always closed."""
        self._stage3_restored = 0            # TCP ports a truncated service pass dropped
        self._stage3_dropped = 0             # hosts the service pass OMITTED
        self._host_errors = 0                # hosts a per-host error forced us to skip
        self._campaign = None
        self._disc_started = time.time()     # what first_seen_s counts from
        self._evidence: Dict[str, object] = {}
        self._disc_names: Dict[str, str] = {}
        self._sweep_errors: List[dict] = []
        self._timed_out: List[str] = []      # by the service pass
        self._sweep_timeouts: List[str] = [] # by a port-sweep call (and its solo retry)
        self._no_first: set = set()          # hosts whose first ports brought no answer at all
        self._stage_errors: List[dict] = []  # service / UDP calls that did not finish
        self._disc_errors: List[dict] = []   # nmap discovery passes that failed
        self._versions_only: List[str] = []  # got versions on the second try, no OS/scripts
        self._tarpits: Dict[str, int] = {}   # host -> open ports (implausibly many)
        self._priv = bool(plan.get("privileged"))
        self._was_stopped = False            # the operator pressed Stop during this scan
        self._not_swept_note = ""            # why part of a raw target was left out
        self._gentle: List[str] = []
        self._named = 0
        self._side = None                    # what the identity pass learned (merged)
        self._full_done: set = set()         # hosts whose full range was swept to the end
        self._full_kept: Dict[str, str] = {} # small devices trusted from an earlier sweep
        self._not_finished: List[str] = []   # the long sweep ended before reaching them
        self._small_spared: List[str] = []   # small devices left out of the long sweep
        self._full_silent: List[str] = []    # answered the first ports and nothing during it
        self._health: Dict[str, int] = {}    # host -> an open port it answered on before it
        self._check_pps = min(100, _gentle_pace(plan) or 100)     # how fast they are asked
        self._dropped_off: List[str] = []    # hosts that stopped answering: no more long sweeps
        self._went_quiet: set = set()        # the same, but too few of them to end anything
        # An earlier scan of this run may have had to stop its long sweep: still valid.
        self._tripped_before = bool(ctx.store.get("recon.stopped_answering"))
        self._known_before = set(ctx.store.get("recon.hosts") or [])
        self._port_asked: set = set()        # hosts a port-sweep call was aimed at
        self._unnamed: set = set()           # hosts the names pass could not ask
        self._no_arp: List[str] = []         # local addresses nmap itself left out under -Pn
        self._no_reply: List[str] = []       # addresses it scanned under -Pn without any answer
        try:
            self._staged_scan(ctx, target, plan)
        finally:
            camp, self._campaign = self._campaign, None
            if camp is not None:
                try:
                    camp.close()
                except Exception:  # noqa: BLE001
                    pass

    def _staged_scan(self, ctx, target: str, plan: dict) -> None:
        cfg = ctx.config
        use_sudo = self._use_sudo(ctx)
        pn = bool(cfg.nmap_pn)
        full_args = " ".join(_args_from_plan(plan))   # for logging / error evidence
        ping_only = bool(plan["ping_only"])
        # Discovery + the port-state sweep are TCP-only; UDP (if asked) is its own
        # bounded pass afterwards, so it never drives the cheap stages across UDP.
        tcp_plan = dict(plan)
        tcp_plan["techniques"] = [t for t in plan["techniques"] if t != "-sU"]
        if plan["ports"][0] == "custom":
            tcp_csv, udp_csv = _split_port_spec(plan["ports"][1])
            if "-sU" in plan["techniques"]:
                plan = {**plan, "udp_spec": udp_csv}
            if tcp_csv:
                tcp_plan["ports"] = ("custom", tcp_csv)
            elif udp_csv and "-sU" in plan["techniques"]:
                tcp_plan["techniques"] = []           # the operator named UDP ports only
        tcp_present = bool(tcp_plan["techniques"])

        # Optional fast-backend seam. Only nmap is implemented; anything else
        # (e.g. "rustscan") falls back to nmap's own port sweep with a notice —
        # never crash, never add a dependency or sudoers entry.
        backend = (getattr(cfg, "nmap_fast_backend", "nmap") or "nmap").strip().lower()
        if backend != "nmap":
            if backend == "rustscan" and which("rustscan") is None:
                ctx.log.info("recon: fast backend 'rustscan' not installed — "
                             "nmap does the port sweep")
            else:
                ctx.log.info("recon: fast backend %r not available — nmap does the port "
                             "sweep", backend)

        ctx.log.info("recon: two-phase scan of %s (%s) — host discovery -> names -> "
                     "port sweep -> service/OS detail on open ports only",
                     target, _scan_descriptor(plan))
        if use_sudo:
            ctx.log.info("recon: privileged scan via scoped `sudo nmap` "
                         "(dashboard is not root; SYN/OS need raw sockets)")
        if plan.get("timing_clamped"):
            ctx.log.info("recon: timing T5 lowered to T4 (%s)",
                         "the target is reached over Wi-Fi" if plan.get("wireless")
                         else "large target")

        multi = _is_multi_host_target(target)
        listed = [] if multi else self._host_list(target)
        single_ip = "" if multi else (" ".join(listed) or self._single_ip(target))
        discovery = bool(getattr(cfg, "nmap_host_discovery", True)) and not pn
        if pn:
            ctx.log.info("recon: -Pn active — stage 1 (host discovery) skipped")
        elif not multi:
            ctx.log.info("recon: single-host target — stage 1 (host discovery) skipped")

        timings: Dict[str, float] = {}
        t_all = time.monotonic()
        excl = self._exclude_arg(target)       # never probe ourselves/edges
        live: Optional[List[str]] = None       # None => nmap decides liveness itself
        res = None
        nmap_error = None

        # --- Stage 1: host discovery -------------------------------------
        classic = plan.get("discovery_plan") == "classic"
        if discovery and (multi or (single_ip and not classic)):
            t = time.monotonic()
            res, nmap_error = self._discover(ctx, target, plan, tcp_plan, use_sudo,
                                             multi, excl)
            timings["discovery"] = round(time.monotonic() - t, 1)
            if res is not None and self._campaign is not None:
                try:
                    self._add_known_live(ctx, target, listed)
                    res = self._campaign.result()
                except Exception as e:  # noqa: BLE001 — an extra source, never required
                    ctx.log.debug("recon: hosts seen by other modules not added: %s", e)
        if res is not None:
            self._evidence = dict(res.hosts)
            if multi:
                live = res.live()
                ctx.log.info("recon: stage 1 — %d live host(s) found in %.0fs",
                             len(live), timings["discovery"])
                if not live:
                    if nmap_error is not None:
                        ctx.log.error("nmap scan failed: %s", _concise_error(nmap_error))
                        ctx.store.add_finding(
                            module=self.manifest.name, type="module_error",
                            severity=Severity.LOW, target=target, title="Nmap scan failed",
                            detail=_concise_error(nmap_error),
                            evidence=f"nmap {full_args} {target}", tags=["recon", "error"])
                        return
                    self._discovery_findings(ctx, target, res)
                    self._discovery_gap(ctx, target)
                    self._annotate(ctx, target, plan, res, multi, timings, t_all, None)
                    ctx.log.info("recon: complete (two-phase) — no live hosts to scan")
                    return
            else:
                sure = [ip for ip in res.live()
                        if listed or getattr(res.hosts[ip], "confirmed", False)]
                if sure:
                    live = sure
                    ctx.log.info("recon: scanning %s without a second ping (%s)",
                                 ", ".join(sure), "hosts seen earlier in this run" if listed
                                 else "it answered a direct probe")
        if live:
            self._record_discovery(ctx, live)
            self._checkpoint(ctx)
            if self._campaign is not None and self._campaign.hold():
                ctx.log.debug("recon: holding the addresses of the hosts found")

        # No evidence and nothing to stage (a ping-only or UDP-only scan of one host
        # that did not answer the direct check): nmap's single call decides.
        if live is None and (ping_only or not tcp_present):
            return self._run_single_pass(ctx, target, full_args, plan)

        tot = {"hosts": [], "scanned": 0, "svc": 0, "zero_tcp": 0,
               "unswept": [], "unanswered": [], "enriched": 0, "late": []}
        if ping_only:
            tot["hosts"] = list(live or [])
            self._finish(ctx, target, plan, tcp_plan, res, multi, tot, timings, t_all)
            return

        if not self._scan_hosts(ctx, target, live, plan, tcp_plan, use_sudo, excl, tot,
                                timings, full_args):
            # Every port-sweep call failed (already reported): still record what
            # discovery learned, and that none of these hosts was port-scanned.
            tot["hosts"], tot["unswept"] = list(live or []), list(live or [])
            if res is not None and multi:
                self._discovery_findings(ctx, target, res)
            self._annotate(ctx, target, plan, res, multi, timings, t_all, tot)
            return

        # --- Stage 6: hosts that appeared while we were scanning ----------
        camp = self._campaign
        elapsed = time.monotonic() - t_all
        if camp is not None and live is not None and multi and not self._stopped(ctx):
            for rnd in range(_MAX_RESCUE_ROUNDS):
                t = time.monotonic()
                try:
                    fresh = camp.checkpoint(sweep=(rnd == 0 and elapsed >= 180))
                except Exception:  # noqa: BLE001
                    fresh = []
                ips = [h.ip for h in fresh if h.ip not in self._evidence]
                for h in fresh:
                    self._evidence[h.ip] = h
                timings["late_check"] = round(timings.get("late_check", 0.0)
                                              + time.monotonic() - t, 1)
                if not ips:
                    break
                ips = sorted(ips, key=_ip_sort_key)
                ctx.log.info("recon: %d host(s) appeared during the scan — scanning them "
                             "too: %s", len(ips), ", ".join(ips))
                tot["late"] += ips
                self._record_discovery(ctx, ips)
                if not self._scan_hosts(ctx, target, ips, plan, tcp_plan, use_sudo, excl,
                                        tot, timings, full_args):
                    tot["hosts"] += ips
                    tot["unswept"] += ips

        self._finish(ctx, target, plan, tcp_plan, res, multi, tot, timings, t_all)

    def _stopped(self, ctx) -> bool:
        """Has the operator asked this run to stop? Checked between nmap calls: what has
        been found by then is still recorded."""
        if not getattr(self, "_was_stopped", False):
            try:
                ask = getattr(ctx, "should_stop", None)
                self._was_stopped = bool(ask()) if callable(ask) else False
            except Exception:  # noqa: BLE001
                self._was_stopped = False
            if self._was_stopped:
                ctx.log.warning("recon: stop requested — finishing with what is known so far")
        return self._was_stopped

    @staticmethod
    def _host_list(target: str) -> List[str]:
        """The addresses of a follow-up aimed at several hosts at once ("a b c"), or []."""
        toks = [t for t in re.split(r"[,\s]+", (target or "").strip()) if t]
        if len(toks) < 2:
            return []
        try:
            return sorted({str(ipaddress.IPv4Address(t)) for t in toks}, key=_ip_sort_key)
        except ValueError:
            return []

    def _add_known_live(self, ctx, target: str, listed: List[str]) -> None:
        """Hosts another module of this run already saw (Zeek, Suricata, Kismet…), and
        the addresses a follow-up was explicitly aimed at, are scanned even when the
        discovery campaign got no answer from them."""
        from core.hostdisc import PASSIVE, HostEvidence
        camp = self._campaign
        wanted: Dict[str, object] = {ip: None for ip in listed}
        nets = [] if listed else _target_networks(target)
        for a in ctx.store.assets():
            if getattr(a, "kind", "host") not in ("", "host") or not a.alive:
                continue
            try:
                inside = a.ip in wanted or any(ipaddress.ip_address(a.ip) in n for n in nets)
            except ValueError:
                continue
            if inside:
                wanted[a.ip] = a
        skip = self._exclude_ips(target)
        for ip, a in wanted.items():
            if ip in camp.hosts or ip in skip:
                continue
            camp.hosts[ip] = HostEvidence(
                ip=ip, mac=(getattr(a, "mac", "") or "").lower(),
                vendor=getattr(a, "vendor", "") or "",
                methods=list(getattr(a, "discovered_by", None) or [PASSIVE]),
                first_round="seen earlier in this run", confirmed=False)

    # --- stage 1 ----------------------------------------------------------
    def _discover(self, ctx, target: str, plan: dict, tcp_plan: dict, use_sudo: bool,
                  multi: bool, excl: str):
        """Run the discovery campaign. Returns (DiscoveryResult | None, nmap error |
        None). The campaign stays open (self._campaign) so its listener keeps running
        for the rest of the scan. Never raises."""
        try:
            import core.hostdisc as hd
            name = plan.get("discovery_plan") or "standard"
            classic = name == "classic"
            if multi:
                dplan = dataclasses.replace(
                    hd.plan_for("standard" if classic else name), name=name,
                    passive=bool(plan.get("discovery_passive", True)) and not classic,
                    use_known=bool(plan.get("discovery_memory", True)) and not classic)
            else:
                # One host: a direct liveness check only — never an extra nmap ping
                # pass, and no listener for a check that lasts seconds.
                dplan = dataclasses.replace(
                    hd.plan_for("quick"), name="single-host", nmap=False, passive=False,
                    use_known=bool(plan.get("discovery_memory", True)))
            pace = _gentle_pace(plan)
            if pace:
                dplan = dataclasses.replace(dplan, sweep_rate=min(dplan.sweep_rate, pace))
            known = None
            if dplan.use_known:
                try:
                    known = hd.KnownHosts(hd.KnownHosts.path_for(ctx.config))
                except Exception:  # noqa: BLE001 — memory is an assist, never required
                    known = None
            state = {"error": None}
            names = self._disc_names

            # The campaign's rate counts ADDRESSES (what an access point drops is the
            # broadcast ARP for each). As root nmap sends just that ARP; without root it
            # connects to every port of the ping list, all of them after that one ARP.
            per_address = 1 if tcp_plan.get("privileged") else (
                len(_THOROUGH_DISCOVERY_TCP_PORTS.split(","))
                if tcp_plan.get("thorough_discovery") else 2)

            def nmap_ping(specs, hints):
                args = self._discovery_args(tcp_plan)
                rate = (_safe_int(hints.get("rate")) or 0) * per_address
                if hints.get("onlink"):
                    # Explicit on-link addresses (ours already left out), paced: a
                    # fast broadcast-ARP burst is what an access point drops.
                    hosts = " ".join(hd.compact_targets(specs))
                else:
                    hosts = " ".join(specs)
                    args += excl
                    if not hints.get("local"):             # beyond a router nothing is broadcast
                        rate = 0
                if pace:
                    rate = min(rate or pace, pace)
                elif plan.get("wireless"):
                    rate = min(rate or _WIFI_CEILING, _WIFI_CEILING)
                if rate > 0:
                    args += f" --max-rate {rate}"
                try:
                    sc = self._scan(ctx, hosts, args, use_sudo)
                except Exception as e:  # noqa: BLE001 — keep what nmap found before it died
                    state["error"], why = e, _concise_error(e)
                    self._disc_errors.append({
                        "specs": list(specs), "error": why,
                        "onlink": bool(hints.get("onlink") or hints.get("local"))})
                    ctx.log.warning("recon: discovery nmap pass failed (%s)", why)
                    saved = hd.PingHosts(
                        hd.parse_nmap_ping_xml(getattr(e, "_nmap_raw", None) or ""))
                    if not saved:              # nobody counts as asked, and the search goes on
                        raise RuntimeError(why) from e
                    saved.problem = (f"nmap ping pass failed: {why.rstrip('.')}; hosts it had "
                                     "not reached may be missing")
                    return saved
                found = {}
                for h in sc.all_hosts():
                    try:
                        d = sc[h]
                        if d.state() != "up":
                            continue
                        mac = (d.get("addresses", {}) or {}).get("mac", "") or ""
                        vend = (d.get("vendor", {}) or {}).get(mac, "") if mac else ""
                        found[h] = {"mac": mac, "vendor": vend}
                        hn = d.hostname() or ""
                        if hn:
                            names[h] = hn
                    except Exception:  # noqa: BLE001
                        continue
                return found

            camp = hd.Campaign(
                [target], plan=dplan, backend=(hd.NullBackend() if classic else None),
                nmap_ping=(nmap_ping if multi else None), known=known,
                exclude=self._exclude_ips(target),
                progress=lambda msg: ctx.log.info("recon: %s", msg),
                should_stop=lambda: self._stopped(ctx),
                hold=None if classic else getattr(ctx, "hold", None))
            self._campaign = camp
            self._disc_started = time.time()
            return camp.run(), state["error"]
        except Exception as e:  # noqa: BLE001 — discovery must never crash a run
            ctx.log.warning("recon: host discovery campaign unavailable (%s); nmap "
                            "decides liveness on its own", e)
            return None, None

    def _record_discovery(self, ctx, hosts: List[str]) -> None:
        """Every host stage 1 found is an asset AT ONCE, with how it was found — a
        host can no longer vanish because a later stage could not reach it."""
        first_seen = dict(ctx.store.get("recon.first_seen") or {})     # by the clock, per run
        for ip in hosts:
            ev = self._evidence.get(ip)
            if ev is None or self._is_local_ip(ctx, ip):
                continue
            try:
                fields = {"alive": True, "discovered_by": list(ev.methods),
                          "extra": {"discovery": {
                              "methods": list(ev.methods), "confirmed": bool(ev.confirmed),
                              "late": bool(ev.late), "round": ev.first_round,
                              "first_seen_s": round(float(ev.first_seen_s), 1)}}}
                mac = (ev.mac or "").upper()
                if mac:
                    fields["mac"] = mac
                    vendor = ev.vendor or self._vendor(ctx, mac)
                    if vendor:
                        fields["vendor"] = vendor
                name = self._disc_names.get(ip, "")
                if name:
                    fields["hostname"] = name
                ctx.store.add_asset(ip=ip, **fields)
                first_seen.setdefault(ip, self._disc_started + float(ev.first_seen_s))
            except Exception as e:  # noqa: BLE001 — one odd record must not stop the scan
                ctx.log.debug("recon: could not record discovered host %s: %s", ip, e)
        ctx.store.set("recon.first_seen", first_seen)

    def _vendor(self, ctx, mac: str) -> str:
        """MAC vendor, '' when unknown (the kernel's neighbour table — where most
        discovery evidence comes from — carries none)."""
        try:
            return maker_for(mac, ctx.config)
        except Exception as e:  # noqa: BLE001 — a name must not stop the scan
            ctx.log.debug("recon: no maker for a hardware address: %s", e)
            return ""

    @staticmethod
    def _checkpoint(ctx) -> None:
        """Save what is known so far (the store's save is atomic), so a long scan is
        visible while it runs and survives an interruption."""
        try:
            ctx.store.save()
        except Exception:  # noqa: BLE001
            pass

    def _connected(self) -> List:
        """The networks this device reaches without a router, read once per scan. The kernel
        is asked, not the discovery campaign: every mode needs to know, also those without
        one (-Pn, the classic plan)."""
        if getattr(self, "_lans", None) is None:
            self._lans = []
            for _ in range(3):            # a busy system may leave one question unanswered
                try:
                    from core import hostdisc
                    self._lans = [n for n in hostdisc.default_backend().local_networks() if n.arp]
                except Exception as e:  # noqa: BLE001 — then no address counts as a local one
                    log.debug("recon: could not read the connected networks: %s", e)
                if self._lans:
                    break
            else:
                log.warning("recon: no connected network found — no address counts as local, so "
                            "the scan cannot check whether devices still answer")
        return self._lans

    def _onlink(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n.network and ip != n.address for n in self._connected())

    def _neighbour(self, ip: str) -> Tuple[str, str]:
        """``(MAC, state)`` of a local address in the kernel's neighbour table."""
        try:
            from core import hostdisc
            for n in self._connected():
                if ipaddress.ip_address(ip) in n.network:
                    for addr, mac, state in hostdisc.default_backend().neigh_show(n.iface):
                        if addr == ip and mac:
                            return mac.upper(), state
        except Exception:  # noqa: BLE001 — then its hardware address stays unknown
            pass
        return "", ""

    def _hardware(self, ctx, scanners, host: str) -> Tuple[str, str, bool]:
        """``(MAC, maker, sure)`` of `host`: from the first of these nmap results that has it,
        else from discovery, else from the kernel, which is who reached a host that nmap did
        not ask by ARP. `sure`: it answered with that address during this scan."""
        mac, vendor, sure = "", "", True
        for sc in scanners:
            try:
                data = sc[host]
            except Exception:  # noqa: BLE001 — not in this result
                continue
            hx = self._extras(sc).hosts.get(host)
            mac = (data.get("addresses") or {}).get("mac") or (hx.mac if hx is not None else "")
            if mac:
                vendor = (data.get("vendor") or {}).get(mac) or (
                    hx.vendor if hx is not None and hx.mac == mac else "")
                break
        ev = (getattr(self, "_evidence", None) or {}).get(host)
        seen = (getattr(ev, "mac", "") or "").upper()
        mac = mac or seen
        if not mac:
            # An entry we just used is checked by the kernel at once. One that is neither
            # being checked nor lost has been answered for.
            mac, state = self._neighbour(host)
            sure = state in ("REACHABLE", "STALE")
        if mac and not vendor:
            vendor = (getattr(ev, "vendor", "") if seen == mac.upper() else "") \
                or self._vendor(ctx, mac)
        return mac, vendor or "", bool(mac) and sure

    # --- stages 2-5 for one set of hosts ----------------------------------
    def _scan_hosts(self, ctx, target: str, live: Optional[List[str]], plan: dict,
                    tcp_plan: dict, use_sudo: bool, excl: str, tot: dict,
                    timings: Dict[str, float], full_args: str) -> bool:
        """Identity -> port sweep -> services -> UDP -> record, for `live` (the hosts
        stage 1 proved alive) or, when `live` is None, for the raw target with nmap
        deciding liveness. False only when the port sweep failed outright (already
        reported)."""
        pn = bool(ctx.config.nmap_pn)
        multi = _is_multi_host_target(target)
        udp_present = "-sU" in plan["techniques"]
        tcp_present = bool(tcp_plan["techniques"])

        def timed(key: str, started: float) -> None:
            timings[key] = round(timings.get(key, 0.0) + time.monotonic() - started, 1)

        # --- Stage 2: names (it is seconds, and names matter most) --------
        side = None
        fragile: set = set()
        if self._stopped(ctx):
            pass
        elif plan.get("identity") and plan.get("privileged") and (live or (live is None
                                                                         and not multi)):
            t = time.monotonic()
            ident = self._identity_pass(ctx, target, live, plan, use_sudo)
            if ident:
                side = self._side = _MergedScan(ident, self._extras)
                if live is None:
                    # nmap's ping has not been asked yet, but a host that just told us
                    # its name is alive whatever that ping would say.
                    live = self._proven_by_name(ctx, side) or None
                fragile = self._identity_interim(ctx, side, live)
            timed("identity", t)
        remembered = self._remembered_ports()
        for h in (live or []):
            ev = self._evidence.get(h)
            vendor = (getattr(ev, "vendor", "") or "") if ev is not None else ""
            if not vendor and ev is not None and getattr(ev, "mac", ""):
                vendor = self._vendor(ctx, ev.mac.upper())
            if is_small_device(vendor, open_ports=remembered.get(h) or ()):
                fragile.add(h)

        # --- Stage 3: TCP port state (no -sV/-O/NSE) ---------------------
        s2 = None
        if tcp_present:
            t = time.monotonic()
            errors_before = len(self._sweep_errors)
            sweeps = self._port_sweep(ctx, target, live, tcp_plan, use_sudo, excl, fragile)
            timed("port_sweep", t)
            if not sweeps and len(self._sweep_errors) > errors_before:
                self._sweep_failed(ctx, target, live, full_args, pn)
                return False
            s2 = _MergedScan(sweeps, self._extras)

        if live is not None:
            candidates = list(live)            # a live host is NEVER dropped from here on
        else:
            candidates = sorted((h for h in s2.all_hosts() if self._is_up(s2, h)),
                                key=_ip_sort_key)
        open_tcp = {h: (self._open_tcp_ports(s2, h) if s2 is not None else [])
                    for h in candidates}
        # --- Stage 4: service / OS / scripts, batched ---------------------
        enriched: Dict[str, object] = {}
        if tcp_present and (plan["version"] or plan["os"] or plan["scripts"]):
            targets = [h for h in candidates if open_tcp[h]]
            if targets:
                t = time.monotonic()
                enriched = self._enrich(ctx, targets, open_tcp, plan, use_sudo)
                timed("services", t)
                for h, sc in enriched.items():
                    hx = self._extras(sc).hosts.get(h)
                    if self._is_up(sc, h) and not (hx is not None and hx.timedout):
                        tot["enriched"] += 1

        # --- Stage 5: UDP, on its own budget ------------------------------
        udp_m = None
        if udp_present and candidates:
            t = time.monotonic()
            udp = self._udp_pass(ctx, candidates, plan, use_sudo, udp_only=not tcp_present)
            timed("udp", t)
            if udp:
                udp_m = _MergedScan(udp, self._extras)
        self._note_not_open(tot, candidates, plan, remembered,
                            (sweeps if tcp_present else []) + ((udp or []) if udp_m else []))

        # --- record -------------------------------------------------------
        for host in candidates:
            swept = s2 is not None and self._is_up(s2, host)
            if tcp_present and not swept and host in self._evidence:
                tot["unswept"].append(host)
            elif swept and not self._answered(sweeps, host):
                tot["unanswered"].append(host)
            sc4 = enriched.get(host)
            base = None
            if sc4 is not None and self._has_host(sc4, host):
                # The service pass is the primary; the port sweep is the base that
                # restores any confirmed-open port a truncated pass lost.
                primary = _MergedScan([sc4, udp_m, side], self._extras, only=host)
                base = s2
            else:
                primary = _MergedScan([udp_m, side, s2 if swept else None], self._extras,
                                      only=host)
                if sc4 is not None and host in primary:
                    # The service pass OMITTED this host (it stopped answering under
                    # the probes): it keeps the ports the sweep confirmed, without
                    # versions — see the 'lost service/OS detail' notice.
                    self._stage3_dropped += 1
            if host not in primary:
                # alive (stage 1) but no nmap call returned anything for it
                if host in self._evidence:
                    tot["hosts"].append(host)
                continue
            try:
                emitted = self._record_host(ctx, primary, host, pn, base_scanner=base)
            except Exception as e:  # noqa: BLE001 — ONE host must never abort the run
                # Final safety net: this catches only truly unexpected per-host errors.
                # Skip the host and keep going so every later host is still recorded.
                ctx.log.warning("recon: recording %s failed (%s); skipping it so the "
                                "rest of the run completes", host, e)
                self._host_errors += 1
                continue
            if emitted is None:               # -Pn address with no genuine liveness
                if host in self._evidence:
                    tot["hosts"].append(host)
                else:
                    self._no_reply.append(host)
                    tot["unanswered"] = [h for h in tot["unanswered"] if h != host]
                continue
            tot["scanned"] += 1 if (swept or not tcp_present) else 0
            tot["svc"] += emitted
            tot["hosts"].append(host)
            if swept and not open_tcp[host]:         # up, but the TCP sweep found nothing
                tot["zero_tcp"] += 1
        self._checkpoint(ctx)
        return True

    def _note_not_open(self, tot: dict, hosts: List[str], plan: dict,
                       remembered: Dict[str, List[int]], scanners: List) -> None:
        """Say of the ports that somebody asks about by name how they were not open: "closed"
        is an answer (nothing runs there), "filtered" is silence. They are the ports of a
        short list of the operator's, and those that were open on this host before."""
        from core.portsets import expand
        spec = plan["ports"][1] if plan["ports"][0] == "custom" else ""
        listed = [(port, proto) for proto, part in zip(("tcp", "udp"), _split_port_spec(spec))
                  if 0 < _custom_port_count(part) <= _STATED_PORTS
                  for port in expand(part)]
        for host in hosts:
            extras = [x for x in (self._extras(sc).hosts.get(host) for sc in scanners) if x]
            wanted = [*listed, *((p, "tcp") for p in list(remembered.get(host) or ()))]
            states = {}
            for port, proto in dict.fromkeys(wanted[:_STATED_PORTS]):
                said = {x.state_of(port, proto) for x in extras} - {""}
                if said and "open" not in said:
                    states[f"{port}/{proto}"] = "closed" if "closed" in said else "filtered"
            if states:
                tot.setdefault("not_open", {})[host] = states

    def _proven_by_name(self, ctx, side) -> List[str]:
        """Hosts of a raw target that answered the name queries: recorded as alive."""
        found = []
        try:
            from core.hostdisc import NAME_REPLY, HostEvidence
            for h in side.all_hosts():
                if self._answered_udp(side, h) and not self._is_local_ip(ctx, h):
                    self._evidence[h] = HostEvidence(ip=h, methods=[NAME_REPLY],
                                                     confirmed=True)
                    found.append(h)
            if found:
                self._record_discovery(ctx, found)
        except Exception as e:  # noqa: BLE001 — then nmap's own ping decides, as before
            ctx.log.debug("recon: name replies not used as evidence: %s", e)
            return []
        return sorted(found, key=_ip_sort_key)

    # --- stage 2: identity ------------------------------------------------
    def _identity_pass(self, ctx, target: str, live: Optional[List[str]], plan: dict,
                       use_sudo: bool, retry: bool = True) -> List:
        """One tiny UDP pass that asks every host who it is. Best effort: a failure
        here only costs the names."""
        if live is None:
            groups = [("send-ip" if self._insisted(target, plan) else "pn", [target])]
        else:
            groups = self._split_by_path(live, 32 if _gentle_pace(plan) else 128)
        scanners = []
        n = sum(len(b) for _s, b in groups)
        ctx.log.info("recon: stage 2 — asking %d host(s) to name themselves%s", n,
                     " (NetBIOS / SNMP / UPnP / mDNS)" if retry else " once more")
        for skip, batch in groups:
            try:
                sc = self._scan(ctx, " ".join(batch), self._identity_args(plan, skip), use_sudo)
            except Exception as e:  # noqa: BLE001
                ctx.log.warning("recon: identity pass failed for %d host(s) (%s); "
                                "continuing without their names", len(batch),
                                _concise_error(e))
                if retry:                       # else the first call did ask them
                    self._unnamed |= set(batch)
                continue
            scanners.append(sc)
            asked = self._extras(sc).hosts
            self._unnamed -= set(batch)
            self._unnamed |= {h for h in batch if getattr(asked.get(h), "timedout", False)}
            if live is None or not retry:
                continue
            # UDP over Wi-Fi is lossy: a host that said nothing is asked once more
            # (about one device per scan was left nameless by a single lost reply).
            silent = [h for h in batch if not self._answered_udp(scanners[-1], h)]
            if silent:
                scanners += self._identity_pass(ctx, target, silent, plan, use_sudo,
                                                retry=False)
        return scanners

    @staticmethod
    def _answered_udp(scanner, host: str) -> bool:
        try:
            data = scanner[host]
            return bool(data.get("hostscript")) or any(
                i.get("state") == "open" for i in (data["udp"].values()
                                                   if "udp" in data.all_protocols() else ()))
        except Exception:  # noqa: BLE001
            return False

    def _identity_interim(self, ctx, side, live: Optional[List[str]]) -> set:
        """Record what the identity pass learned straight away (names in the live
        view within the first minute) and return the hosts it showed to be small
        embedded devices, which the port sweep then paces gently."""
        fragile: set = set()
        named = 0
        hosts = live if live is not None else side.all_hosts()
        for h in hosts:
            try:
                rec = self._collect(ctx, side, h)
                if rec is None or not rec["scripts"]:
                    continue
                named += 1 if rec["hostname"] else 0
                if is_small_device(device_type=rec["device"]["device_type"]):
                    fragile.add(h)
                if h in self._evidence:
                    self._emit(ctx, h, rec, findings=False)
                label = rec["hostname"] or "(no name)"
                ctx.log.info("recon: %s is %s — %s", h, label,
                             rec["device"]["device_type"] or "unidentified device")
            except Exception as e:  # noqa: BLE001
                ctx.log.debug("recon: identity record for %s failed: %s", h, e)
        self._named += named
        ctx.log.info("recon: stage 2 — %d host(s) named themselves", named)
        return fragile

    def _interim(self, ctx, hosts: List[str], scanners: List) -> None:
        """Write assets (no findings yet) from what the scan knows so far."""
        for h in hosts:
            if h not in self._evidence:
                continue                      # liveness not proven: decided at the end
            try:
                view = _MergedScan(scanners, self._extras, only=h)
                rec = self._collect(ctx, view, h)
                if rec is not None:
                    self._emit(ctx, h, rec, findings=False)
            except Exception as e:  # noqa: BLE001
                ctx.log.debug("recon: interim record for %s failed: %s", h, e)

    # --- stage 3: the port sweep ------------------------------------------
    def _port_sweep(self, ctx, target: str, live: Optional[List[str]], tcp_plan: dict,
                    use_sudo: bool, excl: str, fragile: set) -> List:
        """TCP port state for every host. Returns the scanners that produced data
        (empty when every call failed). A host something already proved alive is never
        pinged again — not by the first call and not by a later one: every extra ping is
        one more chance to lose a live host. On-link hosts go through the kernel's
        neighbour table (-Pn --send-ip), routed ones use plain -Pn."""
        scanners: List = []
        remembered = self._remembered_ports()

        def known_ports(hosts) -> List[int]:
            out = set()
            for h in hosts:
                out.update(remembered.get(h) or [])
            return sorted(out)

        if live is None:
            ip = self._single_ip(target)
            # Under -Pn on a range only addresses that answer the first tier get the long
            # one, so that tier must include the ports IoT devices answer on.
            wide_list = bool(tcp_plan.get("pn")) and self._several(target)
            self._sweep_group(ctx, scanners, target, None,
                              "send-ip" if self._insisted(target, tcp_plan) else "",
                              wide_list or bool(self._local_part(target)),
                              known_ports([ip]) if ip else [], tcp_plan, use_sudo, excl,
                              fragile)
            # Every address was asked by the first call; a failed one names no hosts.
            if wide_list and scanners and all(e["hosts"] for e in self._sweep_errors):
                self._no_arp = self._dropped_by_nmap(target, scanners)
            return scanners
        for skip, members in self._split_by_path(live, len(live)):
            self._sweep_group(ctx, scanners, "", members, skip, skip == "send-ip",
                              known_ports(members), tcp_plan, use_sudo, excl, fragile)
        return scanners

    def _insisted(self, target: str, plan: dict) -> bool:
        """-Pn for ONE local address: it is asked even when it does not answer nmap's own ARP
        request, which -Pn alone does not switch off. Never for a range: every dead address
        in it would count as up."""
        return bool(plan.get("pn")) and self._onlink(self._single_ip(target))

    def _local_part(self, target: str) -> List:
        """The parts of a target that are on directly connected networks."""
        nets = [ipaddress.ip_network(h) for h in self._host_list(target)] \
            or _target_networks(target)
        return [min(net, lan.network, key=lambda n: n.num_addresses)
                for net in nets for lan in self._connected()
                if net.version == 4 and net.overlaps(lan.network)]

    def _dropped_by_nmap(self, target: str, scanners: List) -> List[str]:
        """The local addresses of a -Pn range that nmap says nothing about: with root rights it
        still asks for each by ARP before it scans, and leaves out the ones that do not answer."""
        told = {h for sc in scanners for h in sc.all_hosts()} | self._exclude_ips(target) \
            | {lan.address for lan in self._connected()}
        return [ip for net in self._local_part(target) if net.num_addresses <= 65536
                for ip in map(str, net) if ip not in told]

    def _remembered_ports(self) -> Dict[str, List[int]]:
        try:
            return self._campaign.remembered_ports() if self._campaign is not None else {}
        except Exception:  # noqa: BLE001
            return {}

    @staticmethod
    def _sweep_tiers(plan: dict, lan: bool, remembered: List[int]) -> List[Tuple[str, tuple]]:
        """The TCP port selections to sweep, in order: ``[(label, ports)]``.

        * A custom -p spec is the operator's deliberate choice: never widened. A long
          one still gets its high-value ports checked first.
        * A narrow top-N on the LOCAL network also covers the IoT / home-automation
          ports nmap's list does not contain (an ESPHome node answers only on 6053,
          Home Assistant on 8123) and the ports seen open here before.
        * A wide sweep (-p- / top-N > 1024) is all-or-nothing per host, so the
          high-value ports go FIRST in a pass of seconds; the long sweep follows.
        """
        from core import portsets
        ports = plan["ports"]
        kind, val = ports
        if kind == "custom":
            if _port_breadth(ports) == "narrow":
                return [("", ports)]
            wanted = set(portsets.expand(val))
            first_ports = [p for p in (portsets.expand(portsets.priority_tcp(remembered))
                                       if lan else portsets.top_tcp(FULL_TOP_PORTS))
                           if p in wanted]
            return ([("priority", ("custom", portsets.compress(first_ports)))]
                    if first_ports else []) + [("full", ports)]
        if _port_breadth(ports) == "narrow":
            base = portsets.top_tcp(val) if (lan and kind == "top") else []
            if base:
                return [("", ("custom", portsets.with_local_extras(base, remembered)))]
            return [("", ports)]
        first = (("custom", portsets.priority_tcp(remembered)) if lan
                 else ("top", FULL_TOP_PORTS))
        return [("priority", first), ("full", ports)]

    def _chunks(self, plan: dict, ports: tuple, hosts: List[str], fragile: set,
                silent: set, wide: bool, lan: bool = False) -> List[dict]:
        """Split one tier into nmap calls by how the hosts behave, because hosts that
        share a call share its pace AND its per-host clock:

        * sturdy hosts together, at the floor rate (nmap goes faster when it can);
        * hosts that answered nothing so far apart, with few retries — a host that never
          replies otherwise convinces nmap the network is congested and slows the rest;
        * microcontrollers apart, at the total rate they were measured to answer.

        Each call is cut to finish in about half its own timeout (nmap reports no port of a
        host that reaches it), a long one over Wi-Fi within a few minutes at a rate the
        network can carry. A rate the operator set is the minimum for all but the
        microcontrollers."""
        wifi, ceiling = bool(plan.get("wireless")), _rate_ceiling(plan)
        derived = bool(plan.get("min_rate_derived"))
        rate = _safe_int(plan.get("min_rate")) or 0
        adaptive = derived or not rate

        def capped(pps):
            return min(pps, ceiling) if (ceiling and pps) else pps

        mute = [h for h in hosts if h in silent] if (adaptive and wide) else []
        weak = [h for h in hosts if h in fragile and h not in mute]
        rest = set(weak) | set(mute)
        strong = [h for h in hosts if h not in rest]

        def fit(members: List[str], pps: float, probes: int = 1) -> List[List[str]]:
            most = _hosts_per_call(plan, ports, pps, _WIFI_CALL_SECONDS if wifi and wide else 0,
                                   probes)
            return _balanced(members, most or len(members))

        def chunk(members, floor=None, top=0, retries=None, note=""):
            return {"hosts": members, "min_rate": floor, "max_rate": top,
                    "retries": retries, "gentle": note == "gentle", "silent": note == "silent"}

        out: List[dict] = []
        # what the group is sure to get: the short pass has a lower floor than the long one
        sure = max(rate if (wide or not derived) else 0, _ASSUMED_SWEEP_PPS)
        for ch in fit(strong, capped(sure)):
            floor = capped(min(rate, len(ch) * _PER_HOST_PPS)) if (derived and wide) else (
                0 if derived else None)
            retries = None
            if adaptive and not wide and (lan or _gentle_pace(plan)):
                # Which hosts are mute is not known yet, and a few of them make nmap slow
                # everyone down (9 hosts x 1000 ports took 150 s). A gentle floor and
                # three retries keep the short pass short without costing accuracy.
                floor, retries = capped(min(500, 100 * len(ch))), 3
            out.append(chunk(ch, floor, ceiling, retries))
        tries = 1 if wifi else 2                      # airtime is what a mute host costs
        for ch in fit(mute, capped(_SILENT_RATE), probes=tries):
            out.append(chunk(ch, capped(_SILENT_RATE), ceiling, tries - 1, "silent"))
        slow, fast = (min(pps, _gentle_pace(plan) or pps) for pps in _FRAGILE_RATE)
        for ch in fit(weak, slow):
            out.append(chunk(ch, slow, fast, None if wide else 2, "gentle"))
        return out

    def _silent_hosts(self, scanners: List, hosts: List[str]) -> set:
        """Hosts nmap reported on but got not one answer from (neither open nor a
        refusal). Needs nmap's own port totals; without them nobody is called silent, and
        a call that ran out of time does not count: nmap keeps those totals to itself."""
        out = set()
        for h in hosts:
            seen = [hx for hx in (self._extras(sc).hosts.get(h) for sc in scanners)
                    if hx and not hx.timedout]
            if seen and not any(hx.responded() for hx in seen):
                out.add(h)
        return out

    def _sweep_group(self, ctx, scanners: List, raw_target: str, hosts: Optional[List[str]],
                     skip: str, lan: bool, remembered: List[int], tcp_plan: dict,
                     use_sudo: bool, excl: str, fragile: set) -> None:
        """Sweep one group of hosts (or the raw target when `hosts` is None) through
        every tier, appending each scanner that returned data."""
        tiers = self._sweep_tiers(tcp_plan, lan, remembered)
        derived = bool(tcp_plan.get("min_rate_derived"))
        mark = len(scanners)
        through: set = set()             # hosts whose call of this tier got to its end

        def call(label, ports, ch, plan, part="") -> List[str]:
            """One nmap call; returns the hosts that ran out of time."""
            members = ch["hosts"]
            floor = ch["min_rate"]
            if ch["retries"] is not None and plan.get("max_retries") in (None, ""):
                plan = {**plan, "max_retries": ch["retries"]}
            args = self._fast_args(plan, ports=ports, skip_ping=skip, min_rate=floor,
                                   max_rate=ch["max_rate"], hosts=len(members or ()))
            if members is None:
                where, n, args = raw_target, raw_target, args + excl
            else:
                where, n = " ".join(members), f"{len(members)} host(s)"
            if label == "priority":
                what = "priority ports first"
            elif label == "full":
                what = "the full selection — " + _port_text(ports)
            elif ports != tcp_plan["ports"]:
                what = (_port_text(tcp_plan["ports"]) + " + local IoT / previously "
                        "seen ports (" + _port_text(ports) + ")")
            else:
                what = _port_text(ports)
            pace = ""
            if ch["gentle"]:
                self._gentle += [h for h in members if h not in self._gentle]
                pace = f", small devices at the {floor}-{ch['max_rate']} packets/s they can answer"
            elif ch["silent"]:
                pace = ", hosts that answered nothing so far"
            elif label == "full" and floor:
                pace = f", >= {floor} packets/s"
            ctx.log.info("recon: stage 3 — port sweep of %s: %s%s%s", n, what, part, pace)
            failed = False
            self._port_asked.update(members or ())
            try:
                sc = self._scan(ctx, where, args, use_sudo)
            except Exception as e:  # noqa: BLE001 — keep what this call found
                failed = True
                raw = getattr(e, "_nmap_raw", None)
                sc = self._salvage_scanner(raw)
                self._sweep_errors.append({"exc": e, "raw": raw, "args": args,
                                           "tier": label or "ports",
                                           "hosts": list(members or [])})
                ctx.log.warning("recon: a port-sweep call failed (%s)%s", _concise_error(e),
                                " — kept the hosts it had finished" if sc else "")
            if sc is None:
                return []
            scanners.append(sc)
            extras, slow = self._extras(sc), []
            for h in (members if members is not None else sc.all_hosts()):
                self._port_asked.add(h)
                # a host that answers on an ESPHome / ESP-OTA / Tuya port is a
                # microcontroller: pace the long sweep for it
                if is_small_device(open_ports=self._open_tcp_ports(sc, h)):
                    fragile.add(h)
                hx = extras.hosts.get(h)
                if hx is not None and hx.timedout:
                    slow.append(h)                  # nmap reports NO ports for such a host
                    continue
                heard = label == "full" and self._answered([sc], h)
                if heard:
                    self._went_quiet.discard(h)
                if failed or not self._has_host(sc, h):
                    continue
                through.add(h)
                if heard:                           # the long range has the first ports in it
                    self._sweep_timeouts = [x for x in self._sweep_timeouts if x != h]
                    if ports[0] == "all" and members is not None:
                        self._full_done.add(h)
            if members is not None:
                # A wide sweep is many calls over many minutes: save the ports each call
                # confirmed, so they are visible — and survive an interruption — long
                # before the last call returns.
                self._interim(ctx, [h for h in members if self._is_up(sc, h)],
                              list(scanners) + [getattr(self, "_side", None)])
                self._checkpoint(ctx)
            return slow

        def sweep(label, ports, chunks, plan) -> Tuple[List[str], List[str]]:
            """The calls of a tier one after the other. Returns the hosts that ran out of
            time, and those it did not get to: Stop, or the network suffered."""
            wide, slow = label == "full", []
            for i, ch in enumerate(chunks, 1):
                if self._stopped(ctx) or (wide and i > 1
                                          and self._network_suffers(ctx, use_sudo)):
                    return slow, [h for c in chunks[i - 1:] for h in c["hosts"]]
                if wide and self._campaign is not None:
                    self._campaign.verify(ch["hosts"])   # still there, and where?
                slow += call(label, ports, ch, plan,
                             f" (part {i}/{len(chunks)})" if len(chunks) > 1 else "")
            if wide and not self._stopped(ctx):
                self._network_suffers(ctx, use_sudo)     # the last call counts too
            return slow, []

        cap = _rate_ceiling(tcp_plan)
        # what a call that sets no minimum rate of its own is reckoned to send
        usual = max(_ASSUMED_SWEEP_PPS, 0 if derived else _safe_int(tcp_plan.get("min_rate")) or 0)
        usual = min(usual, cap) if cap else usual
        a_range = hosts is None and self._several(raw_target)
        for label, ports in tiers:
            wide = label == "full"
            first = scanners[mark:]                  # what the first ports showed
            if hosts is None and first:
                # The first tier of a raw target showed who is there: from here on it is
                # a list of hosts like any other — chunked, paced, and not pinged again.
                hosts, skip = self._responders(ctx, first, raw_target, tcp_plan)
                lan = lan or bool(hosts)
            members = hosts if hosts is not None else (
                [] if a_range else [self._single_ip(raw_target) or raw_target])
            if self._stopped(ctx):
                if wide:
                    self._cut_short(members)
                continue
            if wide:
                if hosts is None and a_range and _port_count(ports) > _SMALL_DEVICE_MAX_PORTS:
                    return                           # the first call failed: nobody is known
                known_from = first + ([self._side] if self._side is not None else [])
                fragile.update(h for h in members if is_small_device(
                    self._hardware(ctx, known_from, h)[1]))
                members = self._long_sweep_hosts(ctx, members, ports, tcp_plan, fragile)
                if members and (self._dropped_off or self._tripped_before):
                    ctx.log.info("recon: no long port sweep of %d host(s) — devices stopped "
                                 "answering earlier in this scan", len(members))
                    self._cut_short(members)
                    continue
            if hosts is None and (members or a_range):
                plan = {**tcp_plan, "max_hostgroup": _hosts_per_call(tcp_plan, ports, usual)}
                if tcp_plan.get("pn") and a_range:
                    # mostly dead addresses: small groups, or they time out together
                    plan["max_hostgroup"] = min(32, plan["max_hostgroup"] or 32)
                    if tcp_plan.get("max_retries") in (None, ""):
                        plan["max_retries"] = 1
                floor = tcp_plan.get("min_rate") if wide else (0 if derived else None)
                self._ran_out(call(label, ports, {
                    "hosts": None, "min_rate": min(floor, cap) if cap and floor else floor,
                    "max_rate": cap, "retries": None, "gentle": False, "silent": False},
                    plan), wide)
                continue
            if not members:
                continue
            silent = self._silent_hosts(first, members) if wide else set()
            paced = fragile if (lan or wide) else set()
            chunks = self._chunks(tcp_plan, ports, members, paced, silent, wide, lan)
            if wide:
                seconds = sum(len(c["hosts"]) * _port_count(ports) / (c["min_rate"] or usual)
                              for c in chunks)
                ctx.log.info("recon: stage 3 — the long sweep: %d host(s) in %d call(s), up to "
                             "about %d min%s", len(members), len(chunks),
                             max(1, round(seconds / 60)), "" if not cap else
                             f" (at most {cap} packets/s"
                             + (" over Wi-Fi)" if tcp_plan.get("wireless") else ")"))
                if self._start_health_check(ctx, first, use_sudo):
                    self._cut_short(members)
                    continue
            through.clear()
            start = len(scanners)
            slow, left = sweep(label, ports, chunks, tcp_plan)
            if wide:
                self._cut_short(left)

            def one_more(which: List[str], why: str, plan: dict) -> List[str]:
                """Another try for a few hosts, each in a call of its own. Returns those that
                ran out of time in it."""
                which = which[:_MAX_SOLO_RETRIES]
                if not which or self._stopped(ctx) or self._dropped_off:
                    return []
                ctx.log.info("recon: %s — sweeping again, one by one: %s", why,
                             ", ".join(which))
                return sweep(label, ports, [c for h in which for c in self._chunks(
                    tcp_plan, ports, [h], paced, set(), wide, lan)], plan)[0]

            # A host that ran out of time shared its clock with the rest of its call.
            timeout = _effective_host_timeout({**tcp_plan, "ports": ports})
            one_more([h for h in slow if h not in silent],
                     f"{len(slow)} host(s) ran out of time in a group",
                     {**tcp_plan, "timeout": 2 * timeout})
            late, slow = slow, [h for h in slow if h not in through]
            self._ran_out(slow, wide)
            if not (wide and first):
                self._no_first |= {h for h in members if not self._answered(scanners[start:], h)}
            if wide:
                # One that answered the first ports and nothing since slept through its turn.
                known = silent | set(slow) | set(self._not_finished) | {
                    h for e in self._sweep_errors for h in e["hosts"]}
                mute = self._unheard(scanners[start:], [
                    h for h in members if h not in known and self._answered(first, h)])
                slow = one_more([h for h in mute if h not in self._went_quiet | set(late)],
                                f"{len(mute)} host(s) answered nothing during the long sweep",
                                tcp_plan)
                self._ran_out(slow, wide)
                self._full_silent += self._unheard(scanners[start:],
                                                   [h for h in mute if h not in slow])

    def _several(self, target: str) -> bool:
        return _is_multi_host_target(target) or bool(self._host_list(target))

    def _unheard(self, scanners: List, hosts: List[str]) -> List[str]:
        """The hosts these nmap results hold no answer from: left out, or silent."""
        silent = self._silent_hosts(scanners, hosts)
        return [h for h in hosts if h in silent
                or not any(self._has_host(sc, h) for sc in scanners)]

    def _ran_out(self, hosts: List[str], long_sweep: bool) -> None:
        """Remember the hosts nmap gave up on for lack of time."""
        self._sweep_timeouts += [h for h in hosts if h not in self._sweep_timeouts]
        if not long_sweep:
            self._no_first |= set(hosts)

    def _cut_short(self, hosts: List[str]) -> None:
        """Remember the hosts that get no long sweep any more, only their first ports."""
        self._not_finished += [h for h in hosts if h in self._port_asked
                               and h not in self._not_finished]

    def _responders(self, ctx, scanners: List, raw_target: str, plan: dict):
        """``(hosts, skip)`` for the long tier of a raw target, from what its first tier
        showed. None as hosts keeps the raw target (one -Pn address that is still
        silent: the operator insisted). Under -Pn on a range only addresses that
        answered something get the long sweep — the rest would take days."""
        pn = bool(plan.get("pn"))
        multi = self._several(raw_target)
        up = sorted({h for sc in scanners for h in sc.all_hosts() if self._is_up(sc, h)},
                    key=_ip_sort_key)
        hosts = [h for h in up if not pn or self._answered(scanners, h)]
        if pn and not hosts and not multi:
            if not self._insisted(raw_target, plan):
                return None, ""
            # Local, asked, and still without a hardware address: nobody is there.
            there = self._neighbour(self._single_ip(raw_target))[0]
            return (None, "send-ip") if there else ([], "")
        if pn and multi and len(hosts) < len(up):
            self._not_swept_note = (
                f"{len(up) - len(hosts)} address(es) answered none of the priority ports and "
                "were not swept over the full range")
            ctx.log.info("recon: %s", self._not_swept_note)
        return hosts, ("send-ip" if hosts and all(self._onlink(h) for h in hosts) else "pn")

    def _long_sweep_hosts(self, ctx, hosts: List[str], ports: tuple, plan: dict,
                          fragile: set) -> List[str]:
        """Who gets the long tier. Microcontrollers do not, unless the operator asked for
        it: their known ports, the priority list and the IoT ports were checked a moment
        ago, and minutes of packets each can take them (and their neighbours) off the
        Wi-Fi. When they are included, one completed sweep is trusted for
        `nmap_full_resweep_days` (same MAC)."""
        if _port_count(ports) <= _SMALL_DEVICE_MAX_PORTS:
            return hosts
        small = [h for h in hosts if h in fragile]
        if small and not plan.get("sweep_small"):
            self._small_spared += [h for h in small if h not in self._small_spared]
            ctx.log.info("recon: %d small device(s) get the priority and IoT ports only — a "
                         "sweep of the full range can knock them off the Wi-Fi", len(small))
            return [h for h in hosts if h not in small]
        if ports[0] != "all":
            return hosts
        try:
            done = self._campaign.full_sweeps(plan.get("resweep_days") or 0) \
                if self._campaign is not None else {}
        except Exception:  # noqa: BLE001
            done = {}
        kept = {h: done[h] for h in small if h in done}
        if kept:
            self._full_kept.update(kept)
            ctx.log.info("recon: %d small device(s) had all 65535 ports swept in the last %d "
                         "day(s) — not repeating that part for them (set the re-sweep "
                         "interval to 0 to force it)", len(kept), plan.get("resweep_days"))
        return [h for h in hosts if h not in kept]

    # --- the circuit breaker ----------------------------------------------
    def _answering(self, ctx, use_sudo: bool) -> set:
        """Which of the health-check hosts still answer on a port known to be open: one
        tiny nmap call (one port each, slow, a few retries)."""
        if not self._health:
            return set()
        ports = sorted(set(self._health.values()))
        seconds = max(20, 4 * len(self._health) * len(ports) // self._check_pps)
        args = ("-sS" if self._priv else "-sT") + " -Pn --send-ip -p " + ",".join(
            str(p) for p in ports) + (f" --max-retries 3 --max-rate {self._check_pps} -T4 "
                                      f"--host-timeout {seconds}s")
        try:
            sc = self._scan(ctx, " ".join(self._health), args, use_sudo)
        except Exception as e:  # noqa: BLE001 — a failed check is not evidence of harm
            ctx.log.debug("recon: health check failed: %s", e)
            return set(self._health)
        return {h for h, port in self._health.items() if port in self._open_tcp_ports(sc, h)}

    def _start_health_check(self, ctx, scanners: List, use_sudo: bool) -> bool:
        """Before a long sweep: the hosts to watch are those that showed an open port, now or
        in an earlier part of this scan. True when so many of them are silent already that it
        must not start. One that is silent by itself is not watched any further: a phone that
        fell asleep says nothing about the network."""
        known = dict(self._health)
        for sc in scanners:
            for h in sc.all_hosts():
                ports = self._open_tcp_ports(sc, h)
                if ports and self._onlink(h):
                    known.setdefault(h, ports[0])
        self._health = dict(sorted(known.items(), key=lambda kv: _ip_sort_key(kv[0]))[:48])
        if self._network_suffers(ctx, use_sudo):
            return True
        self._health = {h: p for h, p in self._health.items() if h not in self._went_quiet}
        return False

    def _network_suffers(self, ctx, use_sudo: bool) -> bool:
        """Do the hosts that answered a moment ago still answer? Asked before a long sweep,
        between its calls and after it. When several stopped — and still do after a pause —
        the scan is what changed, so it ends here. Being thorough is not worth taking a home
        offline."""
        if self._dropped_off:
            return True
        if not self._health:
            return False
        limit = max(2, -(-len(self._health) // 7))              # one in seven, at least two
        silent = set(self._health) - self._answering(ctx, use_sudo)
        if len(silent) >= limit:
            ctx.log.warning("recon: some hosts stopped answering during the port scan — pausing")
            if self._campaign is not None:
                self._campaign.verify(silent)    # one that only forgot our address is not gone
            time.sleep(_BREAKER_PAUSE_S)
            silent = set(self._health) - self._answering(ctx, use_sudo)
        if len(silent) < limit:
            self._went_quiet = (self._went_quiet - set(self._health)) | silent
            return False
        self._dropped_off = sorted(silent, key=_ip_sort_key)
        ctx.store.set("recon.stopped_answering", list(self._dropped_off))
        ctx.log.warning("recon: %d host(s) no longer answer (%s) — ending the port sweep to "
                        "protect the network", len(silent), ", ".join(self._dropped_off))
        return True

    def _sweep_failed(self, ctx, target: str, live: Optional[List[str]], full_args: str,
                      pn: bool) -> None:
        """Every port-sweep call failed. Keep what there is — the hosts stage 1 found,
        plus anything in nmap's partial output — and say so."""
        last = self._sweep_errors[-1] if self._sweep_errors else {}
        e = last.get("exc") or RuntimeError("nmap returned no data")
        recovered = self._salvage_partial(ctx, target, last.get("raw"), pn)
        existing = {a.ip for a in ctx.store.assets()}
        kept = 0
        for h in (live or []):
            if self._is_local_ip(ctx, h):
                continue
            if h not in existing:
                ctx.store.add_asset(ip=h, alive=True)
                existing.add(h)
            kept += 1
        if kept or recovered:
            ctx.log.warning("recon: nmap interrupted — kept %d live host(s) from "
                            "stage 1 + salvaged %d from partial output", kept, recovered)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.LOW,
                target=target, title="Partial recon — nmap interrupted",
                detail=(f"The port scan did not complete ({_concise_error(e)}); kept "
                        f"{max(kept, recovered)} live host(s) already discovered. Their open "
                        "ports are unknown."),
                evidence=f"nmap {full_args} {target}", tags=["recon", "partial"])
            self._publish_hosts(ctx, list(live or []))
        else:
            ctx.log.error("nmap scan failed: %s", _concise_error(e))
            ctx.store.add_finding(
                module=self.manifest.name, type="module_error", severity=Severity.LOW,
                target=target, title="Nmap scan failed", detail=_concise_error(e),
                evidence=f"nmap {full_args} {target}", tags=["recon", "error"])

    # --- stage 4: services / OS / scripts ---------------------------------
    def _split_by_path(self, hosts: List[str], size: int) -> List[Tuple[str, List[str]]]:
        """Batches of hosts that share a way of skipping the ping: on-link hosts go
        through the kernel's neighbour table (--send-ip), routed ones just skip it."""
        lan = [h for h in hosts if self._onlink(h)]
        far = [h for h in hosts if not self._onlink(h)]
        return [(skip, batch) for skip, members in (("send-ip", lan), ("pn", far))
                for batch in _balanced(members, size)]

    def _enrich(self, ctx, hosts: List[str], open_tcp: Dict[str, List[int]], plan: dict,
                use_sudo: bool) -> Dict[str, object]:
        """-sV / -O / NSE on the open TCP ports, MANY hosts per nmap call. Returns
        ``{host: scanner}`` for every host a call returned something for (a scanner may
        still lack a host — the recorder then falls back to the port sweep).

        A batch that dies, or a host that runs out of time, gets one more try with
        versions alone (no OS detection, no scripts: they may be what broke it).
        Whatever stays without service detail is remembered and reported."""
        out: Dict[str, object] = {}
        light = dict(plan)
        if plan["version"]:
            light.update(os=False, scripts="", intensity=min(
                5, 7 if _safe_int(plan.get("intensity")) is None else int(plan["intensity"])))

        def call(skip: str, batch: List[str], p: dict, again: bool, note: str = "") -> None:
            if self._stopped(ctx):
                return
            ports = sorted(set().union(*(self._service_ports(open_tcp[h], h) for h in batch)))
            csv = ",".join(str(x) for x in ports)
            if len(csv) > 4000:
                from core import portsets
                csv = portsets.compress(ports)
            if again and (_safe_int(p.get("timeout")) or 0) > 0:
                p = {**p, "timeout": max(int(p["timeout"]), _ENRICH_MIN_HOST_TIMEOUT)}
            ctx.log.info("recon: stage 4 — service/OS detail for %d host(s) on %d open "
                         "port(s)%s", len(batch), len(ports), note)
            reason = ""
            try:
                sc = self._scan(ctx, " ".join(batch),
                                self._sv_args(p, csv, skip_ping=skip, hosts=len(batch)), use_sudo)
            except Exception as e:  # noqa: BLE001 — isolate one batch's failure
                reason = _concise_error(e)
                ctx.log.error("recon: the service scan of %s failed (%s); keeping what "
                              "the port sweep found", ", ".join(batch), reason)
                sc = self._salvage_scanner(getattr(e, "_nmap_raw", None))
            got = [h for h in batch if sc is not None and (not reason or self._has_host(sc, h))]
            extras = self._extras(sc)
            slow = []
            for h in got:
                hx = extras.hosts.get(h)
                late = hx is not None and hx.timedout
                if late:
                    slow.append(h)
                if h not in out or not late:
                    out[h] = sc
            lost = [h for h in batch if h not in got]
            if again:
                if lost:
                    self._stage_errors.append({"stage": "services", "hosts": lost,
                                               "reason": reason})
                self._timed_out += [h for h in slow if h not in self._timed_out]
                self._versions_only += [h for h in got if h not in slow
                                        and h not in self._versions_only]
                return
            # one more try, in smaller groups, for whatever this call did not deliver
            for members, why in ((slow, "ran out of time"), (lost, "were lost when nmap failed")):
                if not members:
                    continue
                ctx.log.info("recon: stage 4 — %d host(s) %s; retrying their service "
                             "versions without OS detection / scripts: %s", len(members), why,
                             ", ".join(members))
                for part in _balanced(members, max(1, (len(batch) + 1) // 2)):
                    call(skip, part, light, True, " (second try)")

        normal = [h for h in hosts if len(open_tcp[h]) <= _MAX_SERVICE_PORTS]
        batches = self._split_by_path(
            normal, _GENTLE_BATCH_HOSTS if _gentle_pace(plan) else _ENRICH_BATCH_HOSTS)
        for i, (skip, batch) in enumerate(batches, 1):
            call(skip, batch, plan, False,
                 f" (batch {i}/{len(batches)})" if len(batches) > 1 else "")
        for h in hosts:
            if h not in normal:                     # never let one tarpit hold up a batch
                self._tarpits[h] = len(open_tcp[h])
                call("send-ip" if self._onlink(h) else "pn", [h], light, True,
                     " (implausibly many open ports: a sample)")
        return out

    @staticmethod
    def _service_ports(ports: List[int], host: str = "") -> List[int]:
        """The open ports worth asking for a service. A host "open" on hundreds of ports
        is a tarpit or a SYN proxy: only its high-value ports are looked at."""
        if len(ports) <= _MAX_SERVICE_PORTS:
            return list(ports)
        from core import portsets
        first = set(portsets.top_tcp(FULL_TOP_PORTS))
        ranked = sorted(ports, key=lambda p: (p not in first, p))
        return sorted(ranked[:_TARPIT_SAMPLE])

    # --- stage 5: UDP -----------------------------------------------------
    def _udp_pass(self, ctx, hosts: List[str], plan: dict, use_sudo: bool,
                  udp_only: bool) -> List:
        """The UDP scan on its own budget, batched, in two steps: which ports answer,
        then what runs on them. A failure here costs only the UDP results — and is
        reported. Returns scanners, richest first."""
        swept: List = []
        rich: List = []

        def call(batch, args, stage):
            reason = ""
            try:
                sc = self._scan(ctx, " ".join(batch), args, use_sudo)
            except Exception as e:  # noqa: BLE001
                reason = _concise_error(e)
                ctx.log.error("recon: UDP pass failed for %d host(s) (%s); TCP results are "
                              "unaffected", len(batch), reason)
                sc = self._salvage_scanner(getattr(e, "_nmap_raw", None))
            extras = self._extras(sc)
            lost = [h for h in batch if reason and not (sc is not None and self._has_host(sc, h))]
            late = [h for h in batch if getattr(extras.hosts.get(h), "timedout", False)]
            if lost or late:
                self._stage_errors.append({"stage": stage, "hosts": sorted(set(lost + late)),
                                           "reason": reason or "ran out of time"})
            return sc

        size, pace = 32, _gentle_pace(plan)
        if pace:                                     # a batch must fit its clock at that pace
            size = min(size, _hosts_per_call(
                {**plan, "timeout": _ENRICH_MIN_HOST_TIMEOUT},
                plan["ports"] if udp_only else ("custom", self._udp_csv(plan)), pace, probes=3))
        batches = self._split_by_path(hosts, size) if not self._stopped(ctx) else []
        for i, (skip, batch) in enumerate(batches, 1):
            ctx.log.info("recon: stage 5 — UDP sweep of %d host(s)%s", len(batch),
                         f" (batch {i}/{len(batches)})" if len(batches) > 1 else "")
            sc = call(batch, self._udp_args(plan, skip_ping=skip, hosts=len(batch),
                                            udp_only=udp_only), "udp")
            if sc is not None:
                swept.append(sc)
        if not swept or not (plan["version"] or plan["scripts"]) or self._stopped(ctx):
            return swept
        view = _MergedScan(swept, self._extras)
        sure: Dict[str, List[int]] = {}
        maybe: Dict[str, List[int]] = {}
        for h in view.all_hosts():
            for port, info in (view[h]["udp"].items() if "udp" in view[h].all_protocols() else ()):
                if info.get("state") == "open":
                    sure.setdefault(h, []).append(int(port))
                elif info.get("state") == "open|filtered":
                    maybe.setdefault(h, []).append(int(port))
        for found, light, what in ((sure, False, "service detail on the ports that answered"),
                                   (maybe if plan["version"] else {}, True,
                                    "a quick look at the ports that stayed silent")):
            for skip, batch in self._split_by_path(sorted(found, key=_ip_sort_key), 8):
                ports = sorted(set().union(*(found[h] for h in batch)))
                ctx.log.info("recon: stage 5 — UDP: %s (%d host(s), %d port(s))", what,
                             len(batch), len(ports))
                sc = call(batch, self._udp_args(
                    plan, skip_ping=skip, hosts=len(batch), light=light,
                    services=",".join(str(p) for p in ports)), "udp services")
                if sc is not None:
                    rich.append(sc)
        return rich + swept

    # --- wrap-up ----------------------------------------------------------
    def _finish(self, ctx, target: str, plan: dict, tcp_plan: dict, res, multi: bool,
                tot: dict, timings: Dict[str, float], t_all: float) -> None:
        pn = bool(ctx.config.nmap_pn)
        hosts = sorted(set(tot["hosts"]), key=_ip_sort_key)
        up_count, scanned, svc_count = len(hosts), tot["scanned"], tot["svc"]
        up_zero_tcp = tot["zero_tcp"]
        self._publish_hosts(ctx, hosts)

        # remember the open TCP ports per device: the next sweep checks them first
        camp = self._campaign
        if camp is not None and hosts:
            try:
                wanted, memory = set(hosts), {}
                for a in ctx.store.assets():
                    if a.ip in wanted:
                        tcp = [int(p["port"]) for p in (a.ports or [])
                               if isinstance(p, dict) and p.get("proto") == "tcp"
                               and p.get("state", "open") == "open"
                               and p.get("port") is not None]
                        if tcp:
                            memory[a.ip] = tcp
                camp.remember_ports(memory)
                camp.remember_full_sweep(self._full_done - set(self._sweep_timeouts))
            except Exception as e:  # noqa: BLE001
                ctx.log.debug("recon: port memory not updated: %s", e)

        if pn:
            ctx.log.info('recon: under -Pn, "alive" = responded with >=1 open/closed port '
                         "or a MAC; %d alive, %d no-response address(es) dropped",
                         up_count, len(self._no_reply))
        restored = int(getattr(self, "_stage3_restored", 0) or 0)
        if restored:
            # Surface the self-heal so a user comparing runs sees WHY an earlier wide
            # scan looked empty, and how to avoid the truncation next time.
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.INFO,
                target=target,
                title=f"Recovered {restored} TCP port(s) the service pass did not return",
                detail=("Service/OS detection came back without some ports the port sweep had "
                        "just confirmed open (the host ran out of time or stopped answering); "
                        f"recon kept those {restored} port(s), without version details. If this "
                        "keeps happening, raise the per-host timeout or lower the "
                        "version-detection intensity."),
                evidence=f"ports kept from the port sweep: {restored}",
                tags=["recon", "two-phase", "timeout"])
        dropped3 = int(getattr(self, "_stage3_dropped", 0) or 0)
        if dropped3:
            # Breadcrumb for run-to-run variance: these hosts kept their sweep-stage TCP
            # ports but the service pass omitted them, so they carry no version / OS.
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.INFO,
                target=target,
                title=f"{dropped3} host(s) lost service/OS detail: no answer during that scan",
                detail=("These hosts stopped responding during the service/OS detection "
                        "pass, so recon kept the TCP ports confirmed by the port sweep but "
                        "could not attach service versions or OS guesses. That is why they "
                        "may show ports without versions, and why a later run can enumerate "
                        "more on the same host. Re-running recon usually recovers the detail."),
                evidence=f"hosts without service detail: {dropped3}",
                tags=["recon", "two-phase", "enrichment"])
        herr = int(getattr(self, "_host_errors", 0) or 0)
        if herr:
            # A per-host error is isolated, and the host's final record IS missing —
            # say so honestly rather than claiming its data was kept.
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.LOW,
                target=target,
                title=f"Dropped {herr} host(s) after an unexpected scan error",
                detail=("One or more hosts raised an unexpected error while their results "
                        "were being recorded and were dropped from the final recording so the "
                        "rest still completed. Their service/OS detail is NOT in these results "
                        "(a host found by discovery stays listed, with whatever the port sweep "
                        "had already confirmed). This is rare; if it recurs for the same host, "
                        "capture the run log and re-scan that host on its own."),
                evidence=f"host_errors={herr}", tags=["recon", "two-phase", "host-error"])
        unswept = sorted(set(tot["unswept"]), key=_ip_sort_key)
        never = self._not_reached(tot)
        asked = [h for h in unswept if h not in never]
        if asked:
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.LOW,
                target=target,
                title=f"{len(asked)} live host(s) could not be port-scanned",
                detail=("These hosts answered host discovery (so they are on the network and "
                        "are listed as assets) but returned nothing to the port scan. That is "
                        "typical of a device that sleeps between transmissions (a phone, a "
                        "battery sensor) or dropped off Wi-Fi mid-scan. Their open ports are "
                        "unknown — not 'none': " + ", ".join(asked[:40])
                        + (" …" if len(asked) > 40 else "")),
                evidence="not_port_scanned=" + ",".join(asked[:60]),
                tags=["recon", "two-phase", "coverage"])
        if never:
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.LOW,
                target=target,
                title=f"{len(never)} live host(s) not reached before the scan was stopped",
                detail=("These hosts were found on the network, but the scan was stopped "
                        "before any of their ports were checked. Their open ports are "
                        "unknown — not 'none': " + ", ".join(never[:40])
                        + (" …" if len(never) > 40 else "")),
                evidence="not_port_scanned=" + ",".join(never[:60]),
                tags=["recon", "two-phase", "coverage"])
        mute = sorted(set(tot["unanswered"]) - set(unswept) - set(self._sweep_timeouts),
                      key=_ip_sort_key)
        if mute:
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.INFO,
                target=target,
                title=f"{len(mute)} live host(s) answered none of the port probes",
                detail=("These hosts are on the network, but not one probed TCP port replied — "
                        "neither open nor closed. Either a firewall drops everything, or the "
                        "device was asleep (phones and battery sensors do this between "
                        "transmissions). Read their empty port list as 'unknown', not as "
                        "'nothing open': " + ", ".join(mute[:40])
                        + (" …" if len(mute) > 40 else "")),
                evidence="no_port_answer=" + ",".join(mute[:60]),
                tags=["recon", "two-phase", "coverage"])
        self._stage_gaps(ctx, target)
        self._discovery_gap(ctx, target)
        if self._was_stopped:
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.LOW,
                target=target, title="Recon was stopped before it finished",
                detail=("The run was stopped. Everything found up to that point is "
                        "kept; ports, services and hosts that were still to be checked are "
                        "missing, not absent."),
                evidence="stopped=1", tags=["recon", "two-phase", "coverage"])
        if self._sweep_errors:
            bad = sorted({h for err in self._sweep_errors for h in err.get("hosts", [])},
                         key=_ip_sort_key)
            tiers = sorted({str(err.get("tier") or "ports") for err in self._sweep_errors})
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.LOW,
                target=target,
                title=(f"Port sweep incomplete — {len(self._sweep_errors)} nmap call(s) "
                       "did not finish"),
                detail=("Part of the port sweep was interrupted or failed ("
                        + ", ".join(tiers) + " tier). Results from the calls that completed "
                        "are kept, but the affected host(s) may have open ports that were "
                        "never probed"
                        + (": " + ", ".join(bad[:40]) if bad else "") + ". "
                        + _concise_error(self._sweep_errors[-1].get("exc"))),
                evidence=f"failed_sweep_calls={len(self._sweep_errors)}; tiers={','.join(tiers)}",
                tags=["recon", "two-phase", "partial"])
        moved = self._moved(ctx, tot.get("late") or [])
        self._sweep_gaps(ctx, target, plan, moved)
        small = self._narrowed_hosts()["small_devices_spared"]
        if small:
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.INFO,
                target=target,
                title=f"Full port range not swept on {len(small)} small device(s)",
                detail=("Microcontroller-class devices (smart switches, sensors) have a tiny "
                        "network stack, and minutes of port probes can take them — and other "
                        "devices on the same Wi-Fi — offline. This scan checked their known "
                        "ports, the priority list and the usual IoT ports: "
                        + ", ".join(small[:40]) + (" …" if len(small) > 40 else "")
                        + ". The option 'Full port sweep on small devices' includes them."),
                evidence="small_devices_spared=" + ",".join(small[:60]),
                tags=["recon", "two-phase", "coverage"])
        if self._full_kept:
            kept = sorted(self._full_kept, key=_ip_sort_key)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.INFO,
                target=target,
                title=f"Full port range not repeated on {len(kept)} small device(s)",
                detail=("All 65535 ports of these microcontroller-class devices were swept in "
                        "an earlier scan, and that takes minutes of slow, gentle probing per "
                        "device. This scan checked their known ports and the priority list; "
                        "the full range was last swept: "
                        + ", ".join(f"{h} on {self._full_kept[h][:10]}" for h in kept[:40])
                        + ". Set the re-sweep interval to 0 days to force a full sweep."),
                evidence="full_range_from_memory=" + ",".join(kept[:60]),
                tags=["recon", "two-phase", "coverage"])
        # Honest coverage caveat: under an all-ports (-p-) TCP sweep, most live hosts
        # returning ZERO open TCP almost always means the 65535-port sweep did not finish
        # within the per-host timeout (heavy concurrent load or dropped SYN-ACKs), not that
        # the hosts have no TCP. This is the dominant cause of run-to-run port swings.
        is_all_ports = (plan.get("ports") or (None,))[0] == "all"
        has_tcp = any(t in ("-sS", "-sT") for t in (plan.get("techniques") or []))
        if is_all_ports and has_tcp and scanned >= 3 \
                and up_zero_tcp >= max(2, (scanned * 3) // 5):
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.LOW,
                target=target,
                title=(f"TCP discovery may be incomplete — {up_zero_tcp}/{scanned} live "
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
                evidence=(f"up_zero_tcp={up_zero_tcp}/{scanned}; all_ports; "
                          f"min_rate={plan.get('min_rate')}"),
                tags=["recon", "two-phase", "coverage"])
        if res is not None and multi:
            final = res
            try:
                final = camp.result() if camp is not None else res
            except Exception:  # noqa: BLE001
                final = res
            quiet = set(tot["unswept"]) | set(tot["unanswered"])
            self._discovery_findings(ctx, target, final, late=tot.get("late") or [],
                                     answered=[h for h in hosts if h not in quiet],
                                     new_address=moved)
            res = final
        self._annotate(ctx, target, plan, res, multi, timings, t_all, tot)
        ctx.log.info("recon: complete (two-phase) — %d host(s) up, %d open service(s)"
                     "%s%s%s%s%s in %.0fs", up_count, svc_count,
                     f", restored {restored} port(s) the service pass lost" if restored else "",
                     f", {dropped3} without service detail" if dropped3 else "",
                     f", dropped {herr} on per-host error" if herr else "",
                     f", {len(unswept)} not port-scanned" if unswept else "",
                     f", {up_zero_tcp}/{scanned} with 0 TCP (all-ports)"
                     if (is_all_ports and has_tcp and up_zero_tcp) else "",
                     time.monotonic() - t_all)

    def _not_reached(self, tot: Optional[dict]) -> List[str]:
        """Live hosts no port probe was sent to, because the scan was stopped before."""
        if not self._was_stopped:
            return []
        return sorted(set((tot or {}).get("unswept") or []) - self._port_asked, key=_ip_sort_key)

    @staticmethod
    def _moved(ctx, late: List[str]) -> Dict[str, str]:
        """The `late` addresses (in the order they appeared) of a device that this scan had
        already found at another one: {late address: the one before}. A hardware address that
        speaks for several devices, as a repeater's does, says nothing about them."""
        try:
            from core.device_match import Sighting, clean_mac, shared_macs
            seen = [Sighting(0, 0.0, a.ip, clean_mac(a.mac), asset=dataclasses.asdict(a))
                    for a in ctx.store.assets() if a.kind == "host" and a.mac]
            shared = shared_macs(seen)
            macs = {s.ip: s.mac for s in seen if s.mac and s.mac not in shared}
            holder = {mac: ip for ip, mac in macs.items() if ip not in late}
            moved = {}
            for ip in late:
                if ip in macs and holder.setdefault(macs[ip], ip) != ip:
                    moved[ip] = holder[macs[ip]]
            return moved
        except Exception as e:  # noqa: BLE001 — wording only
            ctx.log.debug("recon: could not tell which devices moved: %s", e)
            return {}

    def _sweep_gaps(self, ctx, target: str, plan: dict,
                    moved: Optional[Dict[str, str]] = None) -> None:
        """Say on which hosts the port sweep did not get through all its ports, and why."""
        def note(key, hosts, title, detail, severity=Severity.LOW, kind="module_status",
                 tags=("coverage",)):
            ctx.store.add_finding(
                module=self.manifest.name, type=kind, severity=severity, target=target,
                title=title, detail=detail,
                evidence=f"{key}=" + ",".join(sorted(set(hosts), key=_ip_sort_key)[:60]),
                tags=["recon", "two-phase", *tags])

        slow = set(self._sweep_timeouts)
        early, late = slow & self._no_first, slow - self._no_first
        if slow:
            note("sweep_timed_out", slow,
                 f"{len(slow)} host(s) ran out of time during the port sweep",
                 "nmap gave up on these hosts before their port range was finished, and then it "
                 "reports none of the ports of that part."
                 + (f" No TCP ports are known for: {_names(early)}." if early else "")
                 + (f" Only the first, most important ports were checked on: {_names(late)}."
                    if late else ""))
        cut = set(self._not_finished)
        if self._dropped_off:
            note("stopped_answering", self._dropped_off,
                 ("Long port sweep ended early: " if cut else "")
                 + f"{len(self._dropped_off)} device(s) stopped answering during the port scan",
                 "These devices answered at first and no longer did, also after a pause: "
                 f"{_names(self._dropped_off)}. "
                 + ("The long port sweep was ended to protect the network. " if cut else "")
                 + "Check that they work; one that does not come back by itself within 15 "
                 "minutes needs to be switched off and on."
                 + (f" Not swept over the full range: {_names(cut)}." if cut else ""),
                 Severity.MEDIUM, "scan_side_effect", ("coverage", "side-effect"))
        elif cut and self._tripped_before:
            note("long_sweep_unfinished", cut, f"No long port sweep on {len(cut)} host(s)",
                 "Devices stopped answering earlier in this run, so no other long port sweep "
                 "was started, to protect the network. Not swept over the full range: "
                 f"{_names(cut)}.")
        quiet = self._went_quiet - set(self._dropped_off)
        if quiet:
            note("went_quiet", quiet,
                 f"{len(quiet)} device(s) stopped answering during the port scan",
                 "They answered the first port checks and did not when asked again. A phone or a "
                 "battery device that fell asleep does that. Check that any other one still "
                 f"works: {_names(quiet)}.", tags=("side-effect",))
        mute = set(self._full_silent)
        if mute:
            left = {old: new for new, old in (moved or {}).items() if old in mute}
            asleep = mute - set(left)
            note("long_sweep_no_answer", mute,
                 f"{len(mute)} host(s) did not answer the long port sweep",
                 "These hosts answered the first, most important ports and nothing during the "
                 "sweep of the whole range. Their ports outside that first list are unknown, "
                 f"not closed: {_names(mute)}."
                 + (" Later in the scan the same device was seen at another address, so it "
                    "probably got a new one: " + ", ".join(
                        f"{old} at {left[old]}" for old in sorted(left, key=_ip_sort_key)[:40])
                    + "." if left else "")
                 + (" A device that fell asleep does that"
                    + (f" too: {_names(asleep)}." if left else ".") if asleep else ""))
        if self._not_swept_note:
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.INFO,
                target=target, title="Full port sweep limited to addresses that answered",
                detail="Host discovery was switched off (-Pn). " + self._not_swept_note + ".",
                evidence="pn_range", tags=["recon", "two-phase", "coverage"])
        self._silent_addresses(ctx, target, self._no_arp, self._no_reply)

    def _silent_addresses(self, ctx, target: str, unasked: List[str], silent: List[str]) -> None:
        """The addresses of a -Pn range that are not in the results: `unasked` ones nmap itself
        left out, `silent` ones were scanned and answered nothing."""
        from core.hostdisc import compact_targets
        for key, ips, title, why, end in (
                ("no_arp_answer", unasked, "local address(es) gave no answer and were not "
                 "port-scanned", "but on the local network nmap still asks for each address of a "
                 "range before it scans it. These did not answer", " Scanned as a target of its "
                 "own, an address is checked in any case."),
                ("no_reply", silent, "address(es) gave no answer to the port scan",
                 "so addresses were scanned without asking first. These answered none of the "
                 "probes and are not listed as hosts", "")):
            if not ips or not self._several(target):
                continue
            specs = compact_targets(ips)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.INFO,
                target=target, title=f"{len(ips)} {title}",
                detail=(f"Host discovery was switched off (-Pn), {why}: " + ", ".join(specs[:40])
                        + (" …" if len(specs) > 40 else "") + ". Most of them are unused; a "
                        "device that was asleep at that moment is missing from this report." + end),
                evidence=f"{key}=" + ",".join(specs[:60]), tags=["recon", "coverage"])

    def _stage_gaps(self, ctx, target: str) -> None:
        """Say which hosts ended up without names, service or UDP detail, and why."""
        nameless = self._unnamed & {a.ip for a in ctx.store.assets()}
        if nameless:
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.LOW,
                target=target,
                title=f"{len(nameless)} host(s) could not be asked for their names",
                detail=("The check that asks devices what they are called (NetBIOS, SNMP, UPnP, "
                        "mDNS) failed or ran out of time on them, so they may be listed without "
                        f"a name although they have one: {_names(nameless)}."),
                evidence="names_incomplete=" + ",".join(
                    sorted(nameless, key=_ip_sort_key)[:60]),
                tags=["recon", "two-phase"])
        lost = [h for e in self._stage_errors if e["stage"] == "services" for h in e["hosts"]]
        late = [h for h in self._timed_out if h not in lost]
        if lost or late:
            why = next((e["reason"] for e in self._stage_errors
                        if e["stage"] == "services" and e["reason"]), "")
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.LOW,
                target=target,
                title=f"Service detection incomplete on {len(set(lost + late))} host(s)",
                detail=("The open ports of these hosts are known, but what runs on them could "
                        "not be determined (tried twice), so vulnerability matching has no "
                        "versions to work with there. "
                        + (f"nmap failed: {_names(lost)}" + (f" ({why})" if why else "") + ". "
                           if lost else "")
                        + (f"Ran out of time: {_names(late)}." if late else "")),
                evidence=f"services_failed={len(set(lost))}; services_timed_out={len(set(late))}",
                tags=["recon", "two-phase", "coverage"])
        udp = [h for e in self._stage_errors if e["stage"] == "udp" for h in e["hosts"]]
        named = [h for e in self._stage_errors if e["stage"] == "udp services"
                 for h in e["hosts"] if h not in udp]
        if udp or named:
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.LOW,
                target=target,
                title=f"UDP scan incomplete on {len(set(udp + named))} host(s)",
                detail=((f"No UDP result for: {_names(udp)} — their UDP services are unknown, "
                         "not absent. " if udp else "")
                        + (f"UDP ports found but not identified on: {_names(named)}. "
                           if named else "") + "TCP results are unaffected."),
                evidence=f"udp_incomplete={len(set(udp))}; udp_unidentified={len(set(named))}",
                tags=["recon", "two-phase", "coverage"])
        for h, n in sorted(self._tarpits.items(), key=lambda kv: _ip_sort_key(kv[0])):
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.INFO,
                target=h, title=f"{n} TCP ports appear open — probably not real services",
                detail=("A host that accepts connections on this many ports is normally a "
                        "tarpit, a port-spoofing tool, or a firewall that completes the "
                        f"handshake itself. Service detection looked at {_TARPIT_SAMPLE} "
                        "high-value ports only."),
                evidence=f"open_tcp={n}", tags=["recon", "two-phase", "coverage"])

    def _discovery_gap(self, ctx, target: str) -> None:
        """An nmap ping pass over addresses beyond the local network that failed: nothing
        else covers those. Local ones are asked again, and the campaign itself names the
        ones it did not get to."""
        gaps = [e for e in self._disc_errors if not e["onlink"]]
        if not gaps:
            return
        specs = sorted({sp for e in gaps for sp in e["specs"]})
        ctx.store.add_finding(
            module=self.manifest.name, type="module_status", severity=Severity.LOW,
            target=target, title="Host discovery incomplete",
            detail=("The ping scan of " + ", ".join(specs[:20]) + " did not finish ("
                    + gaps[-1]["error"] + "). Hosts there that no other method saw are "
                    "missing from this report."),
            evidence="discovery_failed=" + ",".join(specs[:20]),
            tags=["recon", "discovery", "coverage"])

    def _discovery_findings(self, ctx, target: str, res, late=(), answered=(),
                            new_address: Optional[Dict[str, str]] = None) -> None:
        """What stage 1 learned that a reader should know. Only for a real multi-method
        campaign (an on-link target): for a routed target discovery is one nmap pass,
        as it always was, and there is nothing to add."""
        try:
            if res is None or not getattr(res, "onlink_addresses", 0):
                return
            from core import hostdisc as hd
            labels = getattr(hd, "METHOD_LABELS", {})
            by = res.by_method()
            single = res.single_source()
            n = len(res.hosts)
            how = ", ".join(f"{labels.get(m, m)}: {c}" for m, c in
                            sorted(by.items(), key=lambda kv: (-kv[1], kv[0])))
            skipped = "; ".join(f"{labels.get(m, m)} not used ({why})"
                                for m, why in sorted(res.methods_skipped.items()))
            ctx.store.add_finding(
                module=self.manifest.name, type="host_discovery", severity=Severity.INFO,
                target=target, title=f"Host discovery: {n} live host(s) found",
                detail=(f"{n} host(s) found in {len(res.rounds)} round(s) and "
                        f"{res.elapsed_s:.0f}s ({res.plan} plan, "
                        f"{res.onlink_addresses - res.unasked_addresses} address(es) probed). "
                        + "".join(f"{s} " for s in res.shortfalls())
                        + f"Seen by — {how or 'no method'}. "
                        + (f"{len(single)} host(s) were confirmed by one method (a host that "
                           "is found is not probed again by the others). " if single else "")
                        + (skipped + ". " if skipped else "")
                        + " ".join(str(n).rstrip(".") + "." for n in (res.notes or [])[:5])),
                evidence="; ".join(f"{r.get('label')}: +{r.get('new')} ({r.get('total')} total, "
                                   f"{r.get('seconds')}s)" for r in res.rounds)[:1500],
                tags=["recon", "discovery"])
            moved = [k for k in (res.known_unresponsive or []) if k.get("now_at")]
            silent = [k for k in (res.known_unresponsive or []) if not k.get("now_at")]
            if silent:
                rows = [f"{k.get('ip')} ({k.get('mac')}"
                        + (f", {k.get('vendor')}" if k.get("vendor") else "")
                        + (f", last seen {str(k.get('last_seen'))[:10]}" if k.get("last_seen") else "")
                        + ")" for k in silent]
                ctx.store.add_finding(
                    module=self.manifest.name, type="known_host_silent", severity=Severity.INFO,
                    target=target,
                    title=f"{len(silent)} previously seen host(s) did not respond",
                    detail=("These devices were alive on this network in an earlier scan and "
                            "did not answer a direct (unicast ARP) probe this time: powered "
                            "off, asleep, or gone. " + "; ".join(rows[:40])
                            + (" …" if len(rows) > 40 else "")),
                    evidence="known_unresponsive=" + ",".join(str(k.get("ip")) for k in silent[:60]),
                    tags=["recon", "discovery", "absent"])
            if moved:
                ctx.store.add_finding(
                    module=self.manifest.name, type="known_host_moved", severity=Severity.INFO,
                    target=target,
                    title=f"{len(moved)} previously seen address(es) now answer elsewhere",
                    detail=("The hardware address last seen at the old IP is alive at another "
                            "one: a new DHCP lease, or a Wi-Fi repeater answering for several "
                            "devices. " + "; ".join(f"{k.get('ip')} -> {k.get('now_at')}"
                                                    for k in moved[:40])),
                    evidence="moved=" + ",".join(f"{k.get('ip')}>{k.get('now_at')}"
                                                 for k in moved[:60]),
                    tags=["recon", "discovery"])
            for c in (res.mac_conflicts or []):
                macs = [str(m).upper() for m in (c.get("macs") or [])]
                ctx.store.add_finding(
                    module=self.manifest.name, type="arp_anomaly", severity=Severity.LOW,
                    target=str(c.get("ip") or target),
                    title="Address answered from more than one MAC",
                    detail=("Two different hardware addresses claimed this IP during one "
                            "discovery campaign. The usual cause is harmless — a Wi-Fi "
                            "repeater or mesh node that rewrites client MACs — but the same "
                            "signature is produced by an IP address conflict and by ARP "
                            "spoofing, so it is worth one look: " + ", ".join(
                                f"{m} ({self._vendor(ctx, m) or 'unknown vendor'})" for m in macs)),
                    evidence="macs=" + ",".join(macs), tags=["recon", "discovery", "arp"])
            # a host the port scan got an answer from has been confirmed after all
            loose = [ip for ip, h in res.hosts.items()
                     if not h.confirmed and ip not in set(answered)]
            if loose:
                loose = sorted(loose, key=_ip_sort_key)
                ctx.store.add_finding(
                    module=self.manifest.name, type="host_unconfirmed", severity=Severity.INFO,
                    target=target,
                    title=f"{len(loose)} host(s) seen on the wire but not answering probes",
                    detail=("These addresses transmitted while the scan was listening but did "
                            "not answer a direct probe afterwards (a device that sleeps, or "
                            "one that just left). They are listed as assets; their ports "
                            "could not be checked: " + ", ".join(loose[:40])),
                    evidence="unconfirmed=" + ",".join(loose[:60]),
                    tags=["recon", "discovery"])
            if new_address:
                new = sorted(new_address, key=_ip_sort_key)
                ctx.store.add_finding(
                    module=self.manifest.name, type="known_host_moved", severity=Severity.INFO,
                    target=target,
                    title=f"{len(new)} device(s) seen at another address during the scan",
                    detail=("The same hardware address turned up at a second address, usually "
                            "because the device got a new DHCP lease, so these are not listed "
                            "as hosts that appeared: " + "; ".join(
                                f"the device at {new_address[ip]} was later also seen at {ip}"
                                for ip in new[:40])
                            + ". A Wi-Fi repeater that answers for a device behind it, or ARP "
                              "spoofing, can look the same."),
                    evidence="moved=" + ",".join(f"{new_address[ip]}>{ip}" for ip in new[:60]),
                    tags=["recon", "discovery"])
            late = sorted(set(late or []) - set(new_address or {}), key=_ip_sort_key)
            if late:
                ctx.store.add_finding(
                    module=self.manifest.name, type="host_late", severity=Severity.INFO,
                    target=target,
                    title=f"{len(late)} host(s) appeared while the scan was running",
                    detail=("These hosts were not on the network (or not answering) during "
                            "host discovery and showed up later: "
                            + ", ".join(late[:40])),
                    evidence="late=" + ",".join(late[:60]), tags=["recon", "discovery"])
        except Exception as e:  # noqa: BLE001 — reporting on discovery must never fail a scan
            ctx.log.debug("recon: discovery findings skipped: %s", e)

    def _narrowed_hosts(self) -> Dict[str, List[str]]:
        """The hosts on which only the first, most important ports were checked, by the key
        of the coverage record that says why."""
        return {key: sorted(set(hosts) - self._no_first, key=_ip_sort_key) for key, hosts in (
            ("small_devices_spared", self._small_spared),
            ("long_sweep_unfinished", self._not_finished),
            ("long_sweep_timed_out", self._sweep_timeouts),
            ("long_sweep_no_answer", self._full_silent))}

    def _annotate(self, ctx, target: str, plan: dict, res, multi: bool,
                  timings: Dict[str, float], t_all: float, tot: Optional[dict]) -> None:
        """Persist HOW the scan went (the run-level record the report's coverage
        section reads). A later single-host rescan in the same run adds a line to
        `rescans`; it never replaces the record of the main scan."""
        try:
            annotate = getattr(ctx.store, "annotate", None)
            annotation = getattr(ctx.store, "annotation", None)
            if annotate is None or annotation is None:
                return
            seconds = round(time.monotonic() - t_all, 1)
            prev = dict(annotation("recon", {}) or {})
            follow_up = getattr(ctx, "trigger", None) is not None or (
                not multi and prev.get("target") not in (None, "", target))
            if follow_up:
                rescans = list(prev.get("rescans") or [])
                missed = set((tot or {}).get("unswept") or [])
                reached = set((tot or {}).get("hosts") or []) - missed
                for ip in (self._host_list(target) or [self._single_ip(target) or target]):
                    rescans.append({"target": ip, "seconds": seconds,
                                    "services": len([a for x in ctx.store.assets()
                                                     if x.ip == ip for a in x.open_ports]),
                                    # (a host NAME cannot be looked up by address)
                                    "swept": ip in reached if self._single_ip(ip)
                                    else bool(reached)})
                prev["rescans"] = rescans[-50:]
                # What was not checked on a host that only this scan has seen is part of the
                # record like the gaps of the main scan.
                for key, ips in self._narrowed_hosts().items():
                    new = set(ips) - self._known_before
                    if new:
                        prev[key] = sorted(new | set(prev.get(key) or []), key=_ip_sort_key)
                if self._dropped_off:
                    prev["stopped_answering"] = list(self._dropped_off)
                annotate("recon", prev)
                return
            if res is not None and multi:
                annotate("discovery", res.as_dict())
            camp = self._campaign
            tot = tot or {}
            record = {
                "target": target, "seconds": seconds, "stages": dict(timings),
                "ports": _checked_ports(plan),
                "ports_left_out": _cut_text(plan),
                "techniques": [_TECH_LABEL.get(t, t) for t in plan.get("techniques", [])],
                "discovery_plan": plan.get("discovery_plan") or "",
                "hosts_alive": len(set(tot.get("hosts") or [])),
                "hosts_port_scanned": int(tot.get("scanned") or 0),
                "hosts_with_service_detail": int(tot.get("enriched") or 0),
                "services_requested": bool(plan.get("version") or plan.get("os")
                                           or plan.get("scripts")),
                "open_services": int(tot.get("svc") or 0),
                "not_port_scanned": sorted(set(tot.get("unswept") or []), key=_ip_sort_key),
                "timed_out": sorted(set(self._timed_out), key=_ip_sort_key),
                "versions_only": sorted(set(self._versions_only), key=_ip_sort_key),
                "gently_paced": sorted(set(self._gentle), key=_ip_sort_key),
                "late": sorted(set(tot.get("late") or []), key=_ip_sort_key),
                # of these, the ones that are a device already found: {address: earlier one}
                "moved": self._moved(ctx, tot.get("late") or []),
                "named": int(self._named),
                "failed_sweep_calls": len(self._sweep_errors),
                # whose ports those calls were about; None = not known (a raw target)
                "failed_sweep_hosts": (sorted({h for e in self._sweep_errors
                                               for h in e["hosts"]}, key=_ip_sort_key)
                                       if all(e.get("hosts") for e in self._sweep_errors)
                                       else None),
                "udp_ports": (_port_text(("custom", self._udp_csv(plan)))
                              if "-sU" in (plan.get("techniques") or [])
                              and len(plan["techniques"]) > 1 else ""),
                "no_port_answer": sorted(set(tot.get("unanswered") or []), key=_ip_sort_key),
                # {address: {"23/tcp": "closed" | "filtered"}}, see _note_not_open
                "not_open": dict(tot.get("not_open") or {}),
                "service_detail_failed": sorted(
                    {h for e in self._stage_errors if e["stage"] == "services"
                     for h in e["hosts"]}, key=_ip_sort_key),
                "udp_incomplete": sorted(
                    {h for e in self._stage_errors if e["stage"] == "udp" for h in e["hosts"]},
                    key=_ip_sort_key),
                "excluded": sorted(self._excluded_in(target), key=_ip_sort_key),
                "not_reached": self._not_reached(tot),     # of not_port_scanned: never asked
                "names_incomplete": sorted(self._unnamed & set(tot.get("hosts") or []),
                                           key=_ip_sort_key),
                "sweep_timed_out": sorted(set(self._sweep_timeouts), key=_ip_sort_key),
                "full_range_from_memory": dict(self._full_kept),
                **self._narrowed_hosts(),
                # also those of an earlier scan of this run, for which this one held back
                "stopped_answering": list(ctx.store.get("recon.stopped_answering") or []),
                "restored_ports": int(getattr(self, "_stage3_restored", 0) or 0),
                "wireless": bool(plan.get("wireless")),
                # how well the appliance itself was connected; None over a cable
                "wifi_dbm": link.here() if getattr(ctx.config, "radio_enabled", True) is not False
                            else None,
                "stopped": bool(self._was_stopped),
                "interfaces": (camp.interfaces() if camp is not None else []),
                "rescans": list(prev.get("rescans") or []),
            }
            annotate("recon", record)
            if camp is not None and multi:
                from core.scope import local_ips
                gateway = camp.backend.default_gateway()[0]
                nets = _target_networks(target)

                def inside(ip) -> bool:
                    return any(ipaddress.ip_address(ip) in n for n in nets)
                annotate("network", {
                    "gateway": gateway if gateway and inside(gateway) else "",
                    "scanner_ips": sorted(filter(inside, local_ips()), key=_ip_sort_key),
                    # The networks the target is a part of: their first and last address
                    # are no hosts, those of the target itself may well be.
                    "lans": sorted({str(ln.network) for ln in camp.backend.local_networks()
                                    if any(ln.network.overlaps(n) for n in nets)})})
        except Exception as e:  # noqa: BLE001
            ctx.log.debug("recon: coverage record not written: %s", e)

    # --- recording --------------------------------------------------------
    def _collect(self, ctx, scanner, host: str, base_scanner=None) -> Optional[dict]:
        """Everything known about `host` from `scanner` (+ the port-sweep
        `base_scanner`, which restores any open TCP port a truncated service pass
        lost), as one record. None when neither holds the host. No side effects."""
        fallback = False
        try:
            data = scanner[host]
        except Exception:  # noqa: BLE001
            # The service pass can OMIT a host that stopped answering under the sweep
            # (constrained IoT like an ESP), so scanner[host] raises KeyError. Fall
            # back to the port-sweep scanner so the host and its confirmed-open ports
            # survive — instead of a bare KeyError escaping to crash the module.
            if base_scanner is None:
                return None
            try:
                data = base_scanner[host]
            except Exception:  # noqa: BLE001
                return None
            scanner, base_scanner, fallback = base_scanner, None, True
        hx = self._extras(scanner).hosts.get(host)
        ev = (getattr(self, "_evidence", None) or {}).get(host)

        mac, vendor, there = self._hardware(ctx, [scanner] + (
            [base_scanner] if base_scanner is not None else []), host)
        try:
            hostname = data.hostname() or ""
        except Exception:  # noqa: BLE001
            hostname = ""
        if not hostname and hx is not None and hx.hostnames:
            hostname = hx.hostnames[0][0]
        if not hostname:
            hostname = (getattr(self, "_disc_names", None) or {}).get(host, "")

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

        # One pass over the ports. An open OR closed port proves the host answered; a
        # "filtered"/unanswered port does not. _ingest is shared with the port-sweep
        # backfill so a port is processed identically wherever it came from.
        port_details: List[dict] = []
        scripts: dict = {}
        vulns: List[tuple] = []                # (script, port, proto, output) with a verdict
        undone: List[tuple] = []               # vulnerability checks that could not look
        responsive_port = False
        # The false doors of the Tripwire are no services of this box: they count as seen.
        ip, doors = own_doors(ctx.config)
        false = doors if host == ip else {}
        seen: set = {("tcp", port) for port in false}      # (proto, port) already ingested

        def _heard(sid: str, output, port: Optional[int] = None, proto: str = "tcp") -> None:
            out = str(output or "")
            if any(v.given for v in verdicts(out)):            # read before it is cut
                vulns.append((sid, port, proto, out))
            elif (script_failed(sid, out) or verdicts(out)) and checks_vuln(sid):
                undone.append((sid, port, proto, out))
            if _tells_something(sid, out):
                scripts[sid if port is None else f"{sid} ({port}/{proto})"] = _truncate(out)

        def _ingest(proto: str, raw_port, info: dict, extras=hx) -> None:
            nonlocal responsive_port
            state = info.get("state", "")
            if state in ("open", "closed"):
                responsive_port = True
            if state != "open":
                return
            port = int(raw_port)
            if (proto, port) in seen:          # richer service-pass data already ingested
                return
            seen.add((proto, port))
            px = extras.ports.get((proto, port)) if extras is not None else None
            port_details.append(_port_detail(proto, port, info, px))
            pscripts = info.get("script") or {}     # per-port NSE output, when scripts ran
            if isinstance(pscripts, dict):
                for sid, out in pscripts.items():
                    _heard(sid, out, port, proto)

        for proto in data.all_protocols():
            if proto not in ("tcp", "udp", "sctp"):
                continue
            for raw_port, info in sorted(data[proto].items()):
                _ingest(proto, raw_port, info)

        # Port-sweep TCP backfill. A timed-out service pass returns the host with an
        # EMPTY tcp table, silently dropping the open TCP ports the sweep already
        # confirmed — the "hosts-up / 0-ports" trap that starves every downstream
        # enrichment. Re-ingest any open TCP port the base scanner saw that the primary
        # lost. The primary's richer -sV/-O data still wins for the ports it kept.
        restored = 0
        refused = {int(p) for p, i in (data["tcp"].items() if "tcp" in data.all_protocols()
                                       else ()) if i.get("state") == "closed"}
        if base_scanner is not None:
            try:
                bdata = base_scanner[host]
            except Exception:  # noqa: BLE001
                bdata = None
            if bdata is not None and "tcp" in bdata.all_protocols():
                bx = self._extras(base_scanner).hosts.get(host)
                for raw_port, info in sorted(bdata["tcp"].items()):
                    if info.get("state") == "open" and ("tcp", int(raw_port)) not in seen:
                        _ingest("tcp", raw_port, info, bx)
                        if int(raw_port) in refused:
                            # it answered the service pass — with a refusal
                            port_details[-1]["note"] = ("open during the port sweep, closed "
                                                        "when its service was checked")
                        else:
                            restored += 1
                    elif info.get("state") in ("open", "closed"):
                        responsive_port = True

        # host-level NSE scripts (e.g. smb-os-discovery, nbstat) when scripts ran
        for hs in (data.get("hostscript") or []):
            if isinstance(hs, dict) and hs.get("id") and not false:
                _heard(hs["id"], hs.get("output", ""))

        responded = (responsive_port or there or bool(hostname) or bool(os_guess)
                     or ev is not None or (hx is not None and hx.responded()))

        # Who the host says it is (mDNS / NetBIOS / UPnP / SNMP / TLS / HTTP), and
        # the right label for ports nmap could only guess from its table.
        ident = None
        try:
            from core import identity as _identity
            ident = _identity.identify(scripts, port_details, vendor,
                                       [hostname] if hostname else [], address=host)
        except Exception as e:  # noqa: BLE001 — identity is an enrichment, never required
            ctx.log.debug("recon: identity inference failed for %s: %s", host, e)
        if ident:
            for d in port_details:
                fix = (ident.get("services") or {}).get(f"{d['port']}/{d['proto']}")
                if not fix or not fix.get("service"):
                    continue
                if d.get("service") and d["service"] != fix["service"]:
                    d["service_nmap"] = d["service"]       # what nmap's port table said
                d["service"] = fix["service"]
                d["service_source"] = fix.get("source", "")
                if fix.get("hint"):
                    d["hint"] = fix["hint"]
                if fix.get("source") != "port-table":      # the host itself said so
                    if fix.get("product") and not d.get("product"):
                        d["product"] = fix["product"]
                    if fix.get("version") and not d.get("version"):
                        d["version"] = fix["version"]
                    d["banner"] = " ".join(x for x in (d.get("product"), d.get("version"),
                                                       d.get("extrainfo")) if x)

        open_ports: List[int] = []
        services: dict = {}
        pending: List[dict] = []
        for d in port_details:
            port, proto = d["port"], d["proto"]
            name, product = d.get("service") or "", d.get("product") or ""
            version, extrainfo = d.get("version") or "", d.get("extrainfo") or ""
            open_ports.append(port)
            services[port] = name
            blob = " ".join(x for x in (name, product, version, extrainfo) if x).lower()
            guessed = d.get("service_source") == "port-table"
            sev, reason = _classify(port, name, blob, tls=d.get("tunnel") == "ssl",
                                    guessed=guessed)
            if guessed and "not verified" not in reason:
                reason += " (service recognised by its port number, not verified)"
            svc = " ".join(x for x in (product, version, extrainfo) if x)
            tags = ["network", "open_service"] + ([name] if name else [])
            pending.append(dict(
                type="open_service", severity=sev, target=host,
                title=f"{name or 'unknown'} ({port}/{proto}) open",
                detail=reason, evidence=f"{port}/{proto} {name} {svc}".strip(),
                tags=tags,
            ))
        open_ports = sorted(set(open_ports))

        device = infer_device_type(open_ports, services, vendor,
                                   nmap_os_type=nmap_os_type, nmap_matched=bool(osmatch))
        # nmap's catch-all classes ("general purpose", "specialized") say almost
        # nothing: they must not outrank an answer that names the kind of device. Neither
        # does the class of a gadget nmap only borrowed the name of (see system_name).
        generic = bool(osmatch) and (nmap_os_type.strip().lower() in _GENERIC_NMAP_TYPES
                                     or system_name(os_guess, vendor) != os_guess)
        if generic and "windows" in os_guess.lower():
            device = {"device_type": "Windows computer", "device_confidence": "high",
                      "device_reasoning": f"nmap OS fingerprint matched {os_guess}"}
            generic = False
        elif generic and is_small_system(os_guess):
            device = {"device_type": "IoT device", "device_confidence": "medium",
                      "device_reasoning": "nmap OS fingerprint matched "
                                          f"{system_name(os_guess, vendor)}, which only "
                                          "small devices run"}
            generic = False
        extra: dict = {}
        nmap_os_guess = ""
        if ident:
            rank = {"high": 3, "medium": 2, "low": 1}
            mine = rank.get(ident.get("device_confidence") or "", 0)
            theirs = 1 if generic else rank.get(device.get("device_confidence") or "", 0)
            if ident.get("device_type") and (mine > theirs or (mine == theirs and mine >= 2)):
                device = {"device_type": ident["device_type"],
                          "device_confidence": ident["device_confidence"],
                          "device_reasoning": ident["device_reasoning"]}
            if not hostname and ident.get("hostname"):
                hostname = ident["hostname"]
            if ident.get("os") and ident["os"] != os_guess:
                # What the host says it runs beats a TCP-stack fingerprint (nmap calls
                # every ESP32 the first gadget in its database with that lwIP stack).
                nmap_os_guess, os_guess, os_accuracy = os_guess, ident["os"], None
            if ident.get("names") or ident.get("facts"):
                extra["identity"] = {"names": ident.get("names") or [],
                                     "facts": ident.get("facts") or {}}
        plain = system_name(os_guess, vendor)
        if plain != os_guess:
            nmap_os_guess, os_guess = os_guess, plain
        if hx is not None:
            seen_by_nmap = {"os_guess": nmap_os_guess} if nmap_os_guess else {}
            # a gadget nmap only borrowed the name of is not this device's hardware
            cpes = [c for c in hx.os_cpes if not (nmap_os_guess and c.startswith("cpe:/h:"))]
            if cpes:
                seen_by_nmap["os_cpes"] = cpes[:8]
            # Many systems start their TCP timestamps at a random value: a host that answered
            # before it "started" shows that nmap's estimate is one of those.
            booted = _booted_at(data.get("uptime"))
            first_seen = (ctx.store.get("recon.first_seen") or {}).get(host)
            if hx.uptime_s is not None and not (
                    booted and first_seen and booted > first_seen + _MAX_CLOCK_ERROR_S):
                seen_by_nmap["uptime_s"] = hx.uptime_s
            if hx.distance is not None:
                seen_by_nmap["distance"] = hx.distance
            if seen_by_nmap:
                extra["nmap"] = seen_by_nmap
        tls, http = _extract_tls_http(scripts)
        return {"open_ports": open_ports, "ports": port_details, "scripts": scripts,
                "pending": pending, "vulns": vulns, "undone": undone,
                "mac": mac, "vendor": vendor, "hostname": hostname,
                "os_guess": os_guess, "os_accuracy": os_accuracy, "device": device,
                "tls": tls, "http": http, "extra": extra, "responded": responded,
                "restored": restored, "fallback": fallback}

    def _emit(self, ctx, host: str, rec: dict, findings: bool = True) -> int:
        """Write a collected record to the store: the asset always, the per-service
        findings only for the final record (an interim record must not duplicate them)."""
        if findings:
            for pf in rec["pending"]:
                ctx.store.add_finding(module=self.manifest.name, **pf)
            self._script_verdicts(ctx, host, rec)
        device = rec["device"]
        fields = dict(
            ip=host, alive=True, open_ports=rec["open_ports"],
            os_guess=rec["os_guess"], os_accuracy=rec["os_accuracy"], mac=rec["mac"],
            vendor=rec["vendor"], hostname=rec["hostname"], ports=rec["ports"],
            scripts=rec["scripts"], tls=rec["tls"], http=rec["http"],
            device_type=device["device_type"],
            device_confidence=device["device_confidence"],
            device_reasoning=device["device_reasoning"],
        )
        if rec["extra"]:
            fields["extra"] = rec["extra"]
        ctx.store.add_asset(**fields)
        if findings:
            ctx.log.info("recon: %s up, %d port(s), device=%s (%s)", host,
                         len(rec["open_ports"]), device["device_type"],
                         device["device_confidence"])
        return len(rec["pending"])

    def _script_verdicts(self, ctx, host: str, rec: dict) -> None:
        """What the vulnerability checks among the scripts said, in the words and tags of
        red.nse_enum, which then does not report the same thing again."""
        for sid, port, proto, out in rec["vulns"]:
            # A result about the host as a whole came through its SMB ports.
            tcp = [port] if port is not None and proto == "tcp" else [
                p for p in (139, 445) if port is None and p in rec["open_ports"]]
            if tcp:
                record_verdict(ctx.store, sid, host, tcp)
            bad = [v for v in verdicts(out) if v.bad]
            at = port if port is None or proto == "tcp" else f"{port}/{proto}"
            if not bad or already_reported(ctx.store, host, at, sid):
                continue
            severity, title, tags = judge(ctx.config, bad, port, proto)
            ctx.store.add_finding(
                module=self.manifest.name, type="nse_vuln", severity=severity, target=host,
                title=title, detail=out.strip()[:1500], evidence=f"nmap --script {sid}",
                tags=["nse", sid, *tags] + ([f"port:{at}"] if at is not None else []))
        for sid, port, proto, out in rec["undone"]:
            where = host if port is None else f"{host}:{port}"
            said = " ".join(out.split())
            what = (f"crashed on {where}" if said.startswith(SCRIPT_CRASHED)
                    else f"gave up on {where} ({said[:200]})")
            # (a note, no error: the scan itself went well)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.INFO,
                target=host, title="NSE vulnerability check not done",
                detail=(f"{sid} {what} during recon. Unless a later step ran it again, it is "
                        "not known whether the vulnerability is there."),
                evidence=f"{where} nmap --script {sid}", tags=["recon", "nse", "coverage"])

    def _record_host(self, ctx, scanner, host: str, pn: bool, base_scanner=None):
        """Emit one Asset + per-service Findings for a host, or return None to
        drop it. `base_scanner` (the port sweep) backfills any open TCP port a
        truncated service pass dropped, so enrichment truncation never erases a real
        service.

        Under -Pn there is no host discovery, so nmap marks *every* scanned
        address "up". An address is only kept when it shows genuine liveness —
        a responsive (open/closed) port, a MAC (ARP reply), a hostname, an OS
        match, or stage-1 evidence — so dead addresses that -Pn forced "up" are not
        counted as hosts. Default discovery already reports only live hosts, so
        nothing is dropped there. Returns the number of open-service findings
        emitted, or None when the host was dropped."""
        # Never fold the appliance into a RANGE scan's results (its own listening
        # services + ephemeral sockets are noise and spawn self-enumeration). An
        # explicit single-host scan OF the appliance is a deliberate choice, so it
        # is allowed through.
        if self._is_local_ip(ctx, host) and _is_multi_host_target(ctx.target or ""):
            ctx.log.debug("recon: skipping %s — the appliance's own address", host)
            return None
        rec = self._collect(ctx, scanner, host, base_scanner)
        if rec is None:
            return None
        if rec["fallback"]:
            # Breadcrumb: this host kept its port-sweep TCP ports but lost the service
            # pass (see the 'lost service/OS detail' notice at the end of the run).
            self._stage3_dropped = getattr(self, "_stage3_dropped", 0) + 1
        if rec["restored"]:
            ctx.log.warning("recon: %s — the service scan did not return %d confirmed TCP "
                            "port(s); kept from the port sweep",
                            host, rec["restored"])
            self._stage3_restored = getattr(self, "_stage3_restored", 0) + rec["restored"]
        if pn and not rec["responded"]:
            ctx.log.debug("recon: %s returned nothing under -Pn; dropping (not alive)", host)
            return None
        return self._emit(ctx, host, rec)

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
        """The network + broadcast addresses inside a CIDR or range (never real hosts).

        They belong to the NETWORK, not to the target: the first and last address of a
        /26 cut out of a directly connected /24 are ordinary hosts. Only for a CIDR that
        is not part of a connected network are its own edges assumed; a range
        (10.0.0.1-50) names addresses, not a network."""
        nets = _target_networks(target)
        if not nets or any(n.version != 4 for n in nets) or _address_count(target) <= 2:
            return set()
        net = nets[0] if "-" not in target else None
        edges = {net.network_address, net.broadcast_address} if net else set()
        try:
            from core import hostdisc
            for ln in hostdisc.default_backend().local_networks():
                lan = ln.network
                if lan.version != 4 or lan.num_addresses <= 2:
                    continue
                own = {e for e in (lan.network_address, lan.broadcast_address)
                       if any(e in n for n in nets)}
                if net and net != lan and net.subnet_of(lan):
                    return {str(e) for e in own}
                edges |= own
        except Exception:  # noqa: BLE001 — unknown interfaces: assume the target's edges
            pass
        return {str(e) for e in edges}

    def _excluded_in(self, target: str) -> set:
        """Addresses of a CIDR or range that were left out on purpose (for the record)."""
        if not _is_multi_host_target(target):
            return set()
        nets = _target_networks(target)
        return {ip for ip in self._exclude_ips(target)
                if any(ipaddress.ip_address(ip) in n for n in nets)}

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
        """`--exclude <csv>` of the appliance's own IP(s) plus the network's edge
        addresses, so a RANGE scan never probes itself or the broadcast address (the
        source of the 'scanner NSE-enumerates itself' noise). '' for one literal
        address or a hostname (an explicit choice), or when nothing applies. Fail-open."""
        t = target.strip()
        try:
            from core.scope import local_ips
            own = {str(ip) for ip in local_ips()}
        except Exception:  # noqa: BLE001
            own = set()
        nets = _target_networks(t)
        if not nets:
            if re.search(r"[A-Za-z]", t):
                return ""                         # a hostname
            # a list of hosts, or a form of range only nmap understands: which addresses
            # it covers is nmap's business, so every address of ours is excluded
            return f" --exclude {','.join(sorted(own))}" if own else ""
        if not _is_multi_host_target(t):
            return ""
        excludes = set(ReconNmap._network_edge_ips(t))
        for ip in own:
            try:
                if any(ipaddress.ip_address(ip) in n for n in nets):
                    excludes.add(ip)
            except ValueError:
                continue
        return f" --exclude {','.join(sorted(excludes))}" if excludes else ""

    @staticmethod
    def _has_host(scanner, host: str) -> bool:
        try:
            scanner[host]
            return True
        except Exception:  # noqa: BLE001
            return False

    @staticmethod
    def _single_ip(target: str) -> str:
        """The address when `target` is exactly one IP (an address or a /32), else ''.
        A hostname is '' on purpose: resolving it is nmap's job, and the liveness
        check must never trigger a DNS lookup of its own."""
        nets = _target_networks(target)
        return str(nets[0].network_address) if _address_count(target) == 1 else ""

    def _exclude_ips(self, target: str) -> set:
        """Addresses host discovery must never probe or report: the appliance's own
        and the network/broadcast pair of a CIDR target. Fail-open."""
        out = set(self._network_edge_ips(target))
        try:
            from core.scope import local_ips
            out |= set(local_ips())
        except Exception:  # noqa: BLE001
            pass
        return out

    @staticmethod
    def _salvage_scanner(raw_output):
        """A python-nmap scanner built from the COMPLETED <host> records of a killed
        or timed-out nmap's partial XML, or None when nothing is usable."""
        try:
            if isinstance(raw_output, (bytes, bytearray)):
                xml = raw_output.decode("utf-8", "replace")
            else:
                xml = str(raw_output or "")
            if "<nmaprun" not in xml:
                return None
            idx = xml.rfind("</host>")
            if idx == -1:
                return None
            if "</nmaprun>" not in xml:
                xml = (xml[:idx + len("</host>")]
                       + '\n<runstats><finished time="0" elapsed="0"/>'
                       '<hosts up="0" down="0" total="0"/></runstats>\n</nmaprun>\n')
            import nmap
            s = nmap.PortScanner()
            s.analyse_nmap_xml_scan(nmap_xml_output=xml)
            return s if s.all_hosts() else None
        except Exception:  # noqa: BLE001
            return None
