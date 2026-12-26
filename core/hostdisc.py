# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core/hostdisc.py — the host-discovery campaign (Scan Engine v5).

WHY THIS EXISTS
---------------
A single ``nmap -sn`` pass is not a census. Measured on the lab /24 over Wi-Fi
(2026-12-22, 22 hosts present): eleven sweeps of the same subnet returned between
10 and 20 hosts each and no two agreed; the *union* of all of them was 22. The
"everything" scan was built on one such pass, so it routinely knew fewer hosts
than a ten-second sweep run a minute later.

The cause is physical, not a bug in nmap. On-link, a privileged ``nmap -sn`` is
an ARP scan (it ignores -PE/-PS/-PA/-PU), and an ARP request is a *broadcast*.
An access point delivers broadcasts unacknowledged, at a basic rate, only at
DTIM beacons — and many APs rate-limit them. A sleeping or busy station simply
misses the frame, and nmap's retransmissions are faster than the next DTIM. A
*unicast* frame is different: the AP buffers it for a sleeping station and the
link layer retries it until it is acknowledged. Measured: a unicast ARP re-probe
of the hosts the appliance already knew found 21 of 21 in seven seconds, where
broadcast sweeps found 12-20 in 10-50 s.

WHAT IT DOES
------------
``Campaign`` unions several INDEPENDENT sources of liveness evidence, in rounds,
until a round adds nothing new or the plan's time is up (``still_finding``):

  arp-unicast  re-probe every (ip, mac) pair the appliance has seen before (a
               persisted, per-LAN cache) by seeding the kernel neighbour entry
               in PROBE state — the kernel then sends unicast ARP solicits and
               the entry turns REACHABLE only on a live reply. A stale pair can
               never produce a false positive: nothing answers for it.
  arp-sweep    one UDP datagram to every not-yet-found on-link address, paced;
               the kernel broadcasts the ARP requests (3 tries, 1 s apart) and
               the neighbour table is harvested. Needs no privileges. Left out on a
               connected network too large for it (``Plan.max_sweep_addresses``);
               every other method still runs there.
  nmap-ping    the classic ``nmap -sn`` pass (supplied by the caller): paced ARP
               on-link, ICMP/TCP/UDP probes for routed targets. The ``hints`` it is
               given say which: {"onlink": True, "rate"} explicit addresses of a
               connected network; {"onlink": False, "local": True, "rate"} a large
               connected network, or a part of it, as a CIDR; {"onlink": False,
               "rate"} routed (unpaced). "rate" is how many addresses per second
               the first two may ask at most.
  passive      a tshark listener for the whole campaign (and, if the caller
               keeps the campaign open, the whole scan): any in-scope host that
               speaks — gratuitous ARP, mDNS, SSDP, DHCP, NetBIOS — is evidence.
  neighbour    a host the kernel learned about on its own during the campaign
               (the host contacted the appliance).

Every address is probed only if it is inside the declared targets and is not one
of the appliance's own addresses. Nothing here port-scans; this module answers
exactly one question — "which addresses are alive right now?" — and records HOW
each one was found so the report can say so. Static (PERMANENT / NOARP) neighbour
entries are an administrator's decision and are never replaced.

Everything that touches the system (``ip``, sockets, tshark, the clock) lives
behind ``SystemBackend`` so tests drive the campaign against a simulated LAN.
"""
from __future__ import annotations

import fcntl
import ipaddress
import json
import logging
import math
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from itertools import combinations
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from core import portsets
from core.state import make_folder, new_file, to_folder_owner

log = logging.getLogger("sentinel.hostdisc")

# --- method tokens (persisted on assets + shown in reports: keep them stable) --
ARP_UNICAST = "arp-unicast"
ARP_SWEEP = "arp-sweep"
NMAP_PING = "nmap-ping"
PASSIVE = "passive"
NEIGHBOUR = "neighbour"
NAME_REPLY = "name-reply"      # recon's name queries, for a target the campaign cannot probe

# How a device was noticed, for people (report, dashboard). The labels stand after "Found
# by:", in front of a number of hosts and before "was not used".
METHOD_LABELS: Dict[str, str] = {
    ARP_UNICAST: "Asking the device directly",
    ARP_SWEEP: "Calling every address",
    NMAP_PING: "Ping",
    PASSIVE: "Listening to the network",
    NEIGHBOUR: "Recent contact with the appliance",
    NAME_REPLY: "Asking for its name",
}
# ... and how a host may have come into a run besides: the roll call heard its radio.
FOUND_LABELS: Dict[str, str] = {**METHOD_LABELS, "radio": "Heard on Wi-Fi, then asked"}

_VALID_STATES = ("REACHABLE", "STALE", "DELAY", "PROBE")
_HOLD_EVERY_S = 10.0                         # kernel entries age after 15-45 s
# A microcontroller forgets the appliance's address after five minutes, others sooner. One
# question gets lost now and then, so it is asked several times within that time.
_REMIND_EVERY_S = 60.0
_REMIND_WAIT_S = 1.2                         # one question, a second to who missed it
# A datagram makes the kernel re-check an entry it still holds: 5 s delay, 3 tries 1 s apart.
_KERNEL_RECHECK_S = 9.0
_PINNED_STATES = ("PERMANENT", "NOARP")     # set by an administrator: read, never replaced
_ASKING_STATES = ("INCOMPLETE", "DELAY", "PROBE")    # the kernel's own request is under way
_ALL_STATES = _VALID_STATES + _PINNED_STATES + ("FAILED", "INCOMPLETE", "NONE")
_MAC_RE = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
_IFACE_RE = re.compile(r"[A-Za-z0-9_.\-]{1,15}")

# NOTE: both patterns are applied with fullmatch(). "$" would accept a trailing
# newline, and these values are written into `ip -batch` lines.
# TCP ports for the unprivileged / routed connect-ping (a host answers a ping on
# any of them with either a SYN-ACK or a RST).
PING_TCP_PORTS = "21,22,23,25,53,80,110,135,139,143,443,445,993,995,1723,3306,3389,5900,8080"
PING_ACK_PORTS = "80,443,3389"
PING_UDP_PORTS = "53,123,137,161,1900,5353"

# What the passive listener captures: BROADCAST ARP (who-has / gratuitous) and any
# IPv4 broadcast or multicast frame (mDNS, SSDP, DHCP, NetBIOS, vendor beacons).
# Deliberately NOT unicast: an ARP reply addressed to the appliance is the answer
# to one of our own probes, and counting it would relabel every active hit as
# "passive". Low volume on a LAN.
_PASSIVE_BPF = "(ether broadcast and (arp or ip)) or (ip and ether multicast)"
_PASSIVE_SESSION_RESET = 20000      # tshark -M: bound dissector memory on long runs
# tshark keeps every captured frame in a temporary file (/tmp is RAM on the appliance)
# until it exits. Only the addresses at the front of a frame matter, so frames are cut
# short, and tshark is replaced after a fixed number of them: about 7 MB at most,
# however long the scan and however busy the network.
_PASSIVE_SNAPLEN = 96
_PASSIVE_MAX_PACKETS = 50000
_PASSIVE_MIN_CYCLE_S = 30.0         # a flood ends a cycle early: rest until this is over
_PASSIVE_MAX_HOSTS = 4096           # addresses held between two drains
_MAX_OVERHEARD = 1024               # unproven addresses one campaign accepts

# A connected network too large for the kernel sweep is left to whole-network nmap
# passes. Silent addresses get two ARP requests each, so this rate ends one pass in
# about _LOCAL_PASS_S seconds.
_LOCAL_PASS_S = 120.0
_LOCAL_PROBES = 2
_LOCAL_MIN_PASSES = 2               # one broadcast pass is never a census
# An access point repeats every broadcast to all its devices, at its slowest speed. So over
# Wi-Fi a pass asks no more addresses than this per second and takes longer, in several
# calls; once _LOCAL_PATIENCE times the plan's budget is used up, the rest is left out.
_WIFI_BROADCAST_RATE = 100
_LOCAL_PATIENCE = 12
# Packets per second for all that is sent over Wi-Fi, whatever it is: above this, OTHER
# devices of the network lose their connection (measured with the port scan).
WIFI_CEILING = 800

_PROBE_BATCH = 256                  # neighbour entries seeded at once (the kernel holds ~1024)
_MAX_PROBE_MACS = 4                 # different MACs tried for one address


# --------------------------------------------------------------------------- #
# small pure helpers
# --------------------------------------------------------------------------- #
def norm_mac(mac) -> str:
    """Canonical lowercase colon MAC, or "" when `mac` is not a usable UNICAST
    station address (malformed, all-zero, broadcast, or group/multicast bit set).
    Strict on purpose: validated MACs are the only thing ever written into an
    ``ip -batch`` line, so nothing else can reach the privileged command."""
    m = str(mac or "").strip().lower().replace("-", ":")
    if not _MAC_RE.fullmatch(m):
        return ""
    if m in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return ""
    if int(m[:2], 16) & 0x01:            # group bit -> multicast, never a station
        return ""
    return m


def _v4_number(ip: str) -> int:
    """An IPv4 address as a number, -1 for anything else. As strict as ``ipaddress`` and
    much faster: this runs for every entry of the neighbour table at every poll."""
    try:
        return int.from_bytes(socket.inet_pton(socket.AF_INET, ip), "big")
    except (OSError, ValueError, TypeError):
        return -1


def _ip_key(ip: str):
    n = _v4_number(ip)
    if n >= 0:
        return (0, n)
    try:
        return (0, int(ipaddress.ip_address(ip)))
    except ValueError:
        return (1, 0)


def sort_ips(ips: Iterable[str]) -> List[str]:
    """Numeric (not lexical) IP order, so .9 sorts before .10."""
    return sorted(ips, key=lambda i: (_ip_key(i), i))


def compact_targets(ips: Iterable[str]) -> List[str]:
    """Collapse IPv4 addresses into nmap target specs, merging runs that differ only
    in the last octet: ``10.0.0.2, .3, .4, .9`` -> ``["10.0.0.2-4", "10.0.0.9"]``.
    Keeps a /24's worth of "everything not found yet" to a handful of arguments
    instead of 250. Anything that is not a plain IPv4 address passes through."""
    v4: List[ipaddress.IPv4Address] = []
    other: List[str] = []
    for ip in ips:
        try:
            v4.append(ipaddress.IPv4Address(str(ip).strip()))
        except ValueError:
            if str(ip).strip():
                other.append(str(ip).strip())
    out: List[str] = []
    run: List[ipaddress.IPv4Address] = []

    def flush() -> None:
        if not run:
            return
        first, last = run[0], run[-1]
        out.append(str(first) if first == last
                   else f"{first}-{int(last) & 0xFF}")

    for addr in sorted(set(v4)):
        if run and int(addr) == int(run[-1]) + 1 and int(addr) >> 8 == int(run[0]) >> 8:
            run.append(addr)
            continue
        flush()
        run = [addr]
    flush()
    return out + other


_HOSTNAME_RE = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
                          r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?")


def valid_target_spec(spec) -> bool:
    """True for an IP address, a CIDR, a host name or an nmap last-octet range
    (``10.0.0.1-20``, which has the shape of a host name). Everything else is refused
    before it can reach a command line — above all anything starting with "-", which
    nmap would read as an option (and nmap may be running as root)."""
    s = str(spec or "")
    if not s or s.startswith("-") or len(s) > 253:
        return False
    if re.fullmatch(r"[0-9A-Fa-f:.]+(?:/[0-9.]{1,15})?", s):
        try:
            ipaddress.ip_network(s, strict=False)
            return True
        except ValueError:
            pass
    # Digits and dots only, yet no address: a typo, or the old shorthand forms the
    # resolver would silently expand to some other address.
    return bool(_HOSTNAME_RE.fullmatch(s)) and not re.fullmatch(r"[0-9.]+", s)


_MAX_REMEMBERED_PORTS = 64


def _clean_ports(ports) -> List[int]:
    """Sorted unique valid port numbers (junk dropped), capped. Never raises,
    whatever a cache file or a caller hands over: one bad ``tcp`` value must not
    discard the whole known-hosts cache. Over the cap, the ports go first that the
    first-tier scan checks anyway: the memory is for the unusual ones."""
    if isinstance(ports, (str, bytes, int, float)):
        ports = (ports,)                    # one value, not a sequence of characters
    out = set()
    try:
        for p in ports or ():
            if isinstance(p, bool) or (isinstance(p, float) and not p.is_integer()):
                continue
            try:
                n = int(p)
            except (TypeError, ValueError, OverflowError):
                continue
            if 0 < n <= 65535:
                out.add(n)
    except TypeError:                       # not iterable
        pass
    if len(out) > _MAX_REMEMBERED_PORTS:
        usual = set(portsets.expand(portsets.priority_tcp()))
        out = sorted(out, key=lambda p: (p in usual, p))[:_MAX_REMEMBERED_PORTS]
    return sorted(out)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# --------------------------------------------------------------------------- #
# data
# --------------------------------------------------------------------------- #
@dataclass
class LocalNet:
    """One directly-connected IPv4 network of the appliance."""
    iface: str
    network: ipaddress.IPv4Network
    address: str                      # the appliance's own address on it
    arp: bool = True                  # False for tunnels / point-to-point / NOARP


@dataclass
class HostEvidence:
    ip: str
    mac: str = ""
    vendor: str = ""
    methods: List[str] = field(default_factory=list)   # ordered, unique
    first_round: str = ""             # label of the round that first saw it
    first_seen_s: float = 0.0         # seconds after the campaign started
    confirmed: bool = False           # answered a direct probe (not just overheard)
    late: bool = False                # first seen after the initial campaign

    def as_dict(self) -> Dict:
        return {"ip": self.ip, "mac": self.mac, "vendor": self.vendor,
                "methods": list(self.methods), "first_round": self.first_round,
                "first_seen_s": round(self.first_seen_s, 1),
                "confirmed": self.confirmed, "late": self.late}


@dataclass(frozen=True)
class Plan:
    """How hard to look. After the known-host re-probe come active broadcast rounds (ARP
    sweep / nmap ping, alternating) until one finds nobody new, or the budget is used up."""
    name: str = "standard"
    min_rounds: int = 2               # always run at least this many active rounds
    max_rounds: int = 3               # beyond this many, one round with nothing new is enough
    dry_rounds: int = 1               # stop after N consecutive rounds with nothing new
    budget_s: float = 120.0           # soft wall clock (checked between rounds)
    sweep_rate: float = 15.0          # datagrams/second for the ARP sweep
    nmap_rate: int = 20               # addresses/second for the on-link nmap pass
    settle_s: float = 3.5             # wait after a sweep (kernel: 3 solicits, 1 s apart)
    probe_wait_s: float = 4.0         # wait for the unicast re-probe
    passive: bool = True
    use_known: bool = True
    nmap: bool = True
    max_sweep_addresses: int = 1024   # above this the kernel sweep (only that) is skipped


# Measured on Wi-Fi: 10/s found 18 of 22 hosts in the first sweep, 25/s found 12,
# 50/s found 5 — a fast sweep looks like a broadcast storm to the AP. The plans
# therefore trade speed for pace rather than for probe count.
PLANS: Dict[str, Plan] = {
    "quick": Plan(name="quick", min_rounds=1, max_rounds=2, dry_rounds=1,
                  budget_s=45.0, sweep_rate=20.0, nmap_rate=40),
    "standard": Plan(name="standard", min_rounds=2, max_rounds=3, dry_rounds=1,
                     budget_s=120.0, sweep_rate=15.0, nmap_rate=20),
    "thorough": Plan(name="thorough", min_rounds=3, max_rounds=6, dry_rounds=2,
                     budget_s=300.0, sweep_rate=10.0, nmap_rate=15),
}


def plan_for(name: str) -> Plan:
    """The discovery plan for a thoroughness name; unknown -> standard."""
    return PLANS.get(str(name or "").strip().lower(), PLANS["standard"])


@dataclass
class DiscoveryResult:
    hosts: Dict[str, HostEvidence] = field(default_factory=dict)
    rounds: List[Dict] = field(default_factory=list)
    elapsed_s: float = 0.0
    plan: str = "standard"
    onlink_addresses: int = 0
    routed_specs: List[str] = field(default_factory=list)
    methods_used: List[str] = field(default_factory=list)
    methods_skipped: Dict[str, str] = field(default_factory=dict)
    known_candidates: int = 0
    # [{"ip", "mac", "last_seen", "vendor"}]; plus "now_at": "<ip>" when that MAC answered
    # at another address (the device moved, or a repeater speaks for several).
    known_unresponsive: List[Dict] = field(default_factory=list)
    mac_conflicts: List[Dict] = field(default_factory=list)   # [{"ip", "macs": [...]}]
    # How many hosts the last round still found when the rounds ended: more may be missing.
    still_finding: int = 0
    # The parts of a large connected network that no nmap pass got to, and their size.
    unasked: List[str] = field(default_factory=list)
    unasked_addresses: int = 0
    notes: List[str] = field(default_factory=list)

    def live(self) -> List[str]:
        return sort_ips(self.hosts)

    def by_method(self) -> Dict[str, int]:
        """How many hosts each method saw (a host found three ways counts three
        times — this is the per-method yield, not a partition)."""
        out: Dict[str, int] = {}
        for h in self.hosts.values():
            for m in h.methods:
                out[m] = out.get(m, 0) + 1
        return out

    def first_by_method(self) -> Dict[str, int]:
        """Partition of the hosts by the method that found each one FIRST."""
        out: Dict[str, int] = {}
        for h in self.hosts.values():
            m = h.methods[0] if h.methods else "unknown"
            out[m] = out.get(m, 0) + 1
        return out

    def single_source(self) -> List[str]:
        """Hosts only ONE method ever saw — the ones a single-method scan would
        have a real chance of missing."""
        return sort_ips(ip for ip, h in self.hosts.items() if len(h.methods) == 1)

    def shortfalls(self) -> List[str]:
        """What the search did not get done, as sentences for people."""
        n, out = self.still_finding, []
        if n:
            out.append(f"The last round still found {n} device{'' if n == 1 else 's'}; more "
                       "may be missing.")
        if self.unasked:
            out.append("The search did not get to " + ", ".join(self.unasked) + ": a device "
                       "there is listed only if it was heard or known before. Scan that part "
                       "as a target of its own.")
        return out

    def as_dict(self) -> Dict:
        return {
            "plan": self.plan,
            "hosts": len(self.hosts),
            "elapsed_s": round(self.elapsed_s, 1),
            "onlink_addresses": self.onlink_addresses,
            "routed_specs": list(self.routed_specs),
            "rounds": [dict(r) for r in self.rounds],
            "methods_used": list(self.methods_used),
            "methods_skipped": dict(self.methods_skipped),
            "by_method": self.by_method(),
            "first_by_method": self.first_by_method(),
            "single_source": self.single_source(),
            "late": sort_ips(ip for ip, h in self.hosts.items() if h.late),
            "unconfirmed": sort_ips(ip for ip, h in self.hosts.items() if not h.confirmed),
            "known_candidates": self.known_candidates,
            "known_unresponsive": [dict(k) for k in self.known_unresponsive],
            "mac_conflicts": [dict(c) for c in self.mac_conflicts],
            "still_finding": self.still_finding,
            "unasked": list(self.unasked),
            "unasked_addresses": self.unasked_addresses,
            "notes": list(self.notes),
        }


# --------------------------------------------------------------------------- #
# the per-LAN known-hosts cache
# --------------------------------------------------------------------------- #
_NEVER = datetime.min.replace(tzinfo=timezone.utc)
_SITE = "site-"                     # key tail of a LAN stored without a gateway MAC
_UNPLACED = "unplaced"              # key tail of the hosts whose LAN could not be told


class _UnusableCache(Exception):
    """The cache file exists but cannot be used (corrupt, or not ours to read)."""


def _stamp(value) -> str:
    """`value` when it is a readable timestamp, else ""."""
    return str(value) if _parse_iso(value) is not None else ""


def _clean_host(rec) -> Optional[Dict]:
    """One stored host with every field checked, or None when it is of no use."""
    if not isinstance(rec, dict):
        return None
    mac = norm_mac(rec.get("mac"))
    if not mac:
        return None
    try:
        count = max(0, int(rec.get("count") or 0))
    except (TypeError, ValueError, OverflowError):
        count = 0
    vendor = rec.get("vendor")
    out = {"mac": mac, "vendor": vendor[:120] if isinstance(vendor, str) else "",
           "first_seen": _stamp(rec.get("first_seen")),
           "last_seen": _stamp(rec.get("last_seen")) or _stamp(rec.get("first_seen")),
           "count": count}
    prev = norm_mac(rec.get("prev_mac"))
    if prev and prev != mac:
        out["prev_mac"] = prev
    tcp = _clean_ports(rec.get("tcp"))
    if tcp:
        out["tcp"] = tcp
    if _stamp(rec.get("full_tcp")):
        out["full_tcp"] = str(rec["full_tcp"])
    return out


def _seen_at(rec: Dict, name: str = "last_seen") -> datetime:
    return _parse_iso(rec.get(name)) or _NEVER


def _merge_host(old: Dict, new: Dict) -> Dict:
    """Two records of one address as one: the more recently seen wins (`new` on a
    tie). Port memory belongs to the DEVICE, so it is united while the MAC is the
    same and dropped with the old device otherwise; the old MAC is kept as
    ``prev_mac``, because an address that changed hands once may change back."""
    win, lose = (new, old) if _seen_at(new) >= _seen_at(old) else (old, new)
    out = dict(win)
    out["vendor"] = win.get("vendor") or ""
    prev = win.get("prev_mac")
    if win["mac"] == lose["mac"]:
        prev = prev or lose.get("prev_mac")
        out["vendor"] = out["vendor"] or lose.get("vendor") or ""
        out["count"] = max(win.get("count") or 0, lose.get("count") or 0)
        firsts = [r["first_seen"] for r in (old, new) if r.get("first_seen")]
        out["first_seen"] = min(firsts, key=_parse_iso) if firsts else ""
        tcp = _clean_ports(_clean_ports(win.get("tcp")) + _clean_ports(lose.get("tcp")))
        if tcp:
            out["tcp"] = tcp
        full = max(old, new, key=lambda r: _seen_at(r, "full_tcp")).get("full_tcp")
        if full:
            out["full_tcp"] = full
    else:
        prev = prev or lose["mac"]
    out.pop("prev_mac", None)
    if prev and prev != out["mac"]:
        out["prev_mac"] = prev
    return out


class KnownHosts:
    """Persisted ``ip -> mac`` memory, per LAN, of every host the appliance has
    seen alive. It is what makes the unicast re-probe possible: a pair from here
    is only ever a CANDIDATE — it is reported alive solely on a live reply.

    A LAN is keyed ``"<network>|<gateway mac>"`` so two sites that reuse the same
    RFC1918 range never share a record. A LAN whose gateway MAC is not known (the
    appliance's default route is elsewhere) is keyed ``"<network>|"`` or
    ``"<network>|site-<id>"``: such a record says nothing about WHERE it was made, so
    the campaign relies on it only after some of its pairs have answered. Hosts of which
    not even that much is known (one device scanned by itself) share the record
    ``"<network>|unplaced"``. It describes no LAN: each host in it stands for itself.
    Entries not seen alive for ``max_age_days`` are dropped.

    Several processes share the file (the scan, the dashboard, a ``sudo`` run):
    ``save()`` merges with what is on disk under a lock. A malformed record costs only
    itself; a file that cannot be used at all is kept beside the new one as ``.bad``.
    Nothing here raises.
    """

    VERSION = 1
    LOCK_WAIT_S = 5.0
    # LANs of one address range kept apart without a gateway MAC. Beyond it the smallest
    # are given up as LANs, not as hosts: those move to the unplaced record.
    MAX_UNIDENTIFIED = 32

    def __init__(self, path, max_age_days: int = 60, max_per_lan: int = 4096) -> None:
        self.path = Path(path)
        self.max_age_days = max_age_days
        self.max_per_lan = max_per_lan
        self._lans: Dict[str, Dict[str, Dict]] = {}
        self._folds: List[Tuple] = []    # records joined here, not yet on disk
        self._lock = threading.Lock()
        self.load()

    @staticmethod
    def path_for(config) -> Path:
        return Path(config.root) / "data" / "state" / "known_hosts.json"

    @staticmethod
    def lan_key(network, gateway_mac: str = "") -> str:
        return f"{network}|{norm_mac(gateway_mac)}"

    @staticmethod
    def unplaced_key(network) -> str:
        """The record of the hosts whose LAN could not be told."""
        return f"{network}|{_UNPLACED}"

    # -- reading --------------------------------------------------------------
    def _read(self) -> Dict[str, Dict[str, Dict]]:
        """The records on disk, each one checked by itself. Raises _UnusableCache for a
        file that is corrupt, of a newer format or not readable by this user, OSError for
        trouble that says nothing about the file (no descriptors left, an I/O error)."""
        try:
            data = self.path.read_bytes()
        except FileNotFoundError:
            return {}
        except PermissionError as e:
            raise _UnusableCache(f"not readable by this user ({e.strerror})") from None
        try:
            raw = json.loads(data)
        except (ValueError, RecursionError) as e:
            raise _UnusableCache(f"corrupt ({e})") from None
        version = raw.get("version") if isinstance(raw, dict) else None
        if isinstance(version, (int, float)) and version > self.VERSION:
            raise _UnusableCache(f"in the format of a later release (version {version})")
        stored = raw.get("lans") if isinstance(raw, dict) else None
        if not isinstance(stored, dict):
            raise _UnusableCache("corrupt (not a known-hosts file)")
        lans: Dict[str, Dict[str, Dict]] = {}
        dropped = 0
        for key, rec in stored.items():
            table = rec.get("hosts") if isinstance(rec, dict) else None
            try:
                net = ipaddress.IPv4Network(key.partition("|")[0])
            except ValueError:
                net = None
            if net is None or not isinstance(table, dict):
                dropped += 1
                continue
            hosts = {}
            for ip, h in table.items():
                clean = _clean_host(h)
                try:
                    inside = ipaddress.IPv4Address(ip) in net
                except ValueError:
                    inside = False
                if clean is None or not inside:
                    dropped += 1
                else:
                    hosts[ip] = clean
            if hosts:
                lans[key] = hosts
        if dropped and not lans:         # nothing survived: a layout this code does not know
            raise _UnusableCache(f"without one usable record ({dropped} malformed)")
        if dropped:
            log.warning("known-hosts cache %s: ignored %d malformed record(s)", self.path,
                        dropped)
        return lans

    def load(self) -> None:
        try:
            lans = self._read()
        except (_UnusableCache, OSError) as e:
            # Never fatal, and nothing is overwritten: save() moves the file aside.
            log.warning("known-hosts cache %s could not be used: %s", self.path, e)
            lans = {}
        with self._lock:
            self._lans = lans

    def records(self, network, gateway_mac: str = "") -> Dict[str, Dict[str, Dict]]:
        """Every record that MAY describe this LAN, ``key -> {ip: host}``. With a known
        gateway MAC: the record under that key (this LAN, for certain) and the ones
        saved without a gateway MAC. Without: every record of the address range. Only
        the first kind is identified; the caller has to prove any other (and the unplaced
        record is about no LAN at all)."""
        prefix = f"{network}|"
        gw = norm_mac(gateway_mac)
        cutoff = _utcnow() - timedelta(days=self.max_age_days)
        out: Dict[str, Dict[str, Dict]] = {}
        with self._lock:
            for key, lan in self._lans.items():
                if not key.startswith(prefix):
                    continue
                tail = key[len(prefix):]
                if gw and tail != gw and norm_mac(tail):
                    continue                              # another gateway: another LAN
                hosts = {ip: dict(h) for ip, h in lan.items()
                         if not h.get("last_seen") or _seen_at(h) >= cutoff}
                if hosts:
                    out[key] = hosts
        return out

    def candidates(self, network, gateway_mac: str = "") -> Dict[str, Dict]:
        """``ip -> {mac, last_seen, ...}`` worth probing on this LAN. With a known
        gateway MAC that is this LAN's own record and nothing else. Without one, every
        record of the range is merged, freshest wins: addresses to TRY, which may
        belong to another site (see ``records``)."""
        found = self.records(network, gateway_mac)
        gw = norm_mac(gateway_mac)
        if gw:
            return found.get(self.lan_key(network, gw), {})
        out: Dict[str, Dict] = {}
        for hosts in found.values():
            for ip, h in hosts.items():
                if ip not in out or _seen_at(h) >= _seen_at(out[ip]):
                    out[ip] = h
        return out

    # -- learning -------------------------------------------------------------
    def new_key(self, network) -> str:
        """An unused key for a LAN that has no gateway MAC and matches no record."""
        key = self.lan_key(network)
        with self._lock:
            return f"{key}{_SITE}{uuid.uuid4().hex[:8]}" if self._lans.get(key) else key

    def record(self, network, gateway_mac: str, hosts: Iterable[HostEvidence], *,
               key: str = "", seen: Optional[Dict[str, datetime]] = None) -> int:
        """Remember every host that has a MAC as alive: now, or at ``seen[ip]``. A host
        whose evidence is only overheard traffic is skipped — anyone can broadcast a
        frame that claims an address. When another MAC held the address before, that one
        is kept as ``prev_mac``. `key` names the record to use instead of the one of
        (network, gateway). Returns how many were recorded."""
        key = key or self.lan_key(network, gateway_mac)
        try:
            net = ipaddress.ip_network(str(network), strict=False)
        except ValueError:
            return 0
        now = _utcnow()
        n = 0
        with self._lock:
            lan = self._lans.setdefault(key, {})
            for h in hosts:
                mac = norm_mac(h.mac)
                if not mac or (h.methods and not h.confirmed):
                    continue
                try:
                    if ipaddress.ip_address(h.ip) not in net:
                        continue
                except ValueError:
                    continue
                at = (seen or {}).get(h.ip) or now
                prev = lan.get(h.ip)
                if prev is not None and _seen_at(prev) > now:
                    at = _seen_at(prev)       # the clock was set back since: this is the later one
                when = _iso(at)
                same = prev is not None and prev["mac"] == mac
                rec = {"mac": mac, "vendor": (h.vendor or "")[:120], "first_seen": when,
                       "last_seen": when, "count": (prev["count"] if same else 0) + 1}
                lan[h.ip] = _merge_host(prev, rec) if prev is not None else rec
                n += 1
        return n

    @staticmethod
    def _is_device(rec: Optional[Dict], ip: str, macs: Optional[Dict[str, str]]) -> bool:
        """True when `rec` may take what was learned about `ip`: it exists and, if the
        caller says which MAC (`macs`) that was, it is about that one. The address may
        have changed hands, in another process's scan, while this one was running."""
        return rec is not None and (macs is None or norm_mac(macs.get(ip)) == rec["mac"])

    def remember_ports(self, network, gateway_mac: str, ports: Dict[str, Iterable[int]], *,
                       key: str = "", macs: Optional[Dict[str, str]] = None) -> int:
        """Remember the open TCP ports seen on already-recorded hosts of this LAN
        (a union with what was known, capped). The next all-ports sweep checks
        these first, so a service on an unusual port is found in seconds even if
        the long sweep is cut short. `macs` (ip -> MAC that was scanned) keeps them off a
        device that has taken the address over since. Returns how many hosts were updated."""
        key = key or self.lan_key(network, gateway_mac)
        n = 0
        with self._lock:
            lan = self._lans.get(key) or {}
            for ip, plist in (ports or {}).items():
                rec = lan.get(str(ip))
                if not self._is_device(rec, str(ip), macs):
                    continue
                merged = _clean_ports(_clean_ports(rec.get("tcp")) + _clean_ports(plist))
                if merged and merged != rec.get("tcp"):
                    rec["tcp"] = merged
                    n += 1
        return n

    def remember_full_sweep(self, network, gateway_mac: str, ips: Iterable[str], *,
                            key: str = "", macs: Optional[Dict[str, str]] = None) -> int:
        """Note that every TCP port of these already-recorded hosts was swept, to
        completion, just now. `macs` as in ``remember_ports``."""
        now, n = _iso(_utcnow()), 0
        with self._lock:
            lan = self._lans.get(key or self.lan_key(network, gateway_mac)) or {}
            for ip in ips or ():
                rec = lan.get(str(ip))
                if self._is_device(rec, str(ip), macs):
                    rec["full_tcp"] = now
                    n += 1
        return n

    # -- joining records --------------------------------------------------------
    @staticmethod
    def _fold(lans: Dict[str, Dict[str, Dict]], sources: Iterable[str], into: str,
              pairs: Optional[Dict[str, str]] = None) -> int:
        """Move the hosts of the `sources` records into the record `into`; with `pairs`
        (ip -> mac) only those devices. Returns how many moved."""
        n = 0
        for key in sources:
            table = lans.get(key) if key != into else None
            for ip in list(table or ()):
                if pairs is not None and pairs.get(ip) != table[ip]["mac"]:
                    continue
                target = lans.setdefault(into, {})
                h = table.pop(ip)
                target[ip] = _merge_host(h, target[ip]) if ip in target else h
                n += 1
            if table is not None and not table:
                del lans[key]
        return n

    def fold(self, sources: Iterable[str], into: str,
             pairs: Optional[Dict[str, str]] = None) -> int:
        """Join records that were proven to be about one LAN (see ``_fold``). ``save()``
        repeats it on the file, whose old copies would otherwise bring them back."""
        job = (tuple(sources), into, None if pairs is None else dict(pairs))
        with self._lock:
            n = self._fold(self._lans, *job)
            if n:
                self._folds.append(job)
        return n

    # -- writing --------------------------------------------------------------
    def _prune(self, lans: Dict[str, Dict[str, Dict]]) -> Dict[str, Dict[str, Dict]]:
        """Drop what is too old (or has no date to judge it by) and hold every table to
        its limit, freshest first. The records of LANs without a gateway MAC are limited
        in number too, but only the records: their hosts stay on file."""
        cutoff = _utcnow() - timedelta(days=self.max_age_days)
        out: Dict[str, Dict[str, Dict]] = {}
        for key, hosts in lans.items():
            kept = {ip: h for ip, h in hosts.items() if _seen_at(h) >= cutoff}
            if kept:
                out[key] = kept
        sites: Dict[str, List[str]] = {}
        for key in out:
            net, _sep, tail = key.partition("|")
            if tail != _UNPLACED and not norm_mac(tail):
                sites.setdefault(net, []).append(key)
        for net, keys in sites.items():
            # Largest first: a whole network is worth more as a record than a few hosts.
            keys.sort(key=lambda k: (len(out[k]), max(map(_seen_at, out[k].values()))),
                      reverse=True)
            surplus = keys[self.MAX_UNIDENTIFIED:]
            if surplus:
                n = self._fold(out, surplus, self.unplaced_key(net))
                log.info("known-hosts cache: more than %d networks %s without a gateway MAC; "
                         "the %d smallest are no longer told apart (their %d host(s) are kept)",
                         self.MAX_UNIDENTIFIED, net, len(surplus), n)
        for key, hosts in out.items():
            if len(hosts) > self.max_per_lan:
                newest = sorted(hosts.items(), key=lambda kv: _seen_at(kv[1]), reverse=True)
                out[key] = dict(newest[: self.max_per_lan])
                log.info("known-hosts cache: %s holds more than %d hosts; the %d seen longest "
                         "ago were dropped", key, self.max_per_lan,
                         len(hosts) - self.max_per_lan)
        return out

    @contextmanager
    def _file_lock(self):
        """Hold the lock other processes honour too. It is a file of its own: the cache
        itself is replaced on every save. TimeoutError when it cannot be had."""
        path = self.path.with_name(f".{self.path.name}.lock")
        try:
            fd = new_file(path)
        except FileExistsError:                       # O_NOFOLLOW: see new_file
            fd = os.open(path, os.O_CLOEXEC | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            deadline = time.monotonic() + self.LOCK_WAIT_S
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("another process holds the lock") from None
                    time.sleep(0.05)
            yield
        finally:
            os.close(fd)                              # releases the lock

    def _set_aside(self, why: str) -> None:
        """Keep an unusable file as ``<name>.bad`` (``.bad.1`` ... when taken)."""
        names = [f"{self.path.name}.bad"] + [f"{self.path.name}.bad.{i}" for i in range(1, 10)]
        free = next((n for n in names if not os.path.lexists(self.path.with_name(n))), names[-1])
        os.replace(self.path, self.path.with_name(free))
        log.warning("known-hosts cache %s is %s; kept as %s, starting a new one",
                    self.path, why, free)

    def save(self) -> bool:
        """Merge with the file on disk (per address: the freshest record wins, ports are
        united; records joined since the last save are joined there too) and replace it
        atomically. False on failure, with the file untouched."""
        tmp = ""
        try:
            make_folder(self.path.parent)
            with self._file_lock():
                try:
                    disk = self._read()
                except _UnusableCache as e:
                    self._set_aside(str(e))
                    disk = {}
                with self._lock:
                    folds = len(self._folds)
                    for job in self._folds:
                        self._fold(disk, *job)
                    for key, hosts in self._lans.items():
                        lan = disk.setdefault(key, {})
                        for ip, h in hosts.items():
                            lan[ip] = _merge_host(lan[ip], h) if ip in lan else h
                    self._lans = self._prune(disk)
                    payload = json.dumps(
                        {"version": self.VERSION,
                         "lans": {k: {"hosts": v} for k, v in self._lans.items()}},
                        indent=2, sort_keys=True)
                fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=".tmp-known-",
                                           suffix=".json")
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(payload)
                    fh.flush()
                    to_folder_owner(fh.fileno(), self.path.parent)
                    os.fsync(fh.fileno())             # it runs on a battery
                os.replace(tmp, self.path)
                tmp = ""
                with self._lock:
                    del self._folds[:folds]
            return True
        except OSError as e:
            log.warning("known-hosts cache %s not saved: %s", self.path, e)
            return False
        finally:
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass


# --------------------------------------------------------------------------- #
# output parsers (pure — unit-tested on canned text)
# --------------------------------------------------------------------------- #
def parse_neigh(output: str) -> List[Tuple[str, str, str]]:
    """``ip -4 neigh show dev X`` -> [(ip, mac, state)]. mac is "" when the entry
    has no link-layer address (FAILED / INCOMPLETE)."""
    out: List[Tuple[str, str, str]] = []
    for line in (output or "").splitlines():
        toks = line.split()
        if not toks:
            continue
        try:
            ipaddress.IPv4Address(toks[0])
        except ValueError:
            continue
        mac = ""
        if "lladdr" in toks:
            i = toks.index("lladdr")
            if i + 1 < len(toks):
                mac = norm_mac(toks[i + 1])
        state = next((t for t in reversed(toks) if t in _ALL_STATES), "")
        if state:
            out.append((toks[0], mac, state))
    return out


def parse_addrs(output: str) -> List[Tuple[str, str]]:
    """``ip -o -4 addr show`` -> [(iface, "a.b.c.d/len")]."""
    out: List[Tuple[str, str]] = []
    for line in (output or "").splitlines():
        toks = line.split()
        # "<idx>: <iface> inet <ip>/<prefix> ..."
        if len(toks) >= 4 and toks[2] == "inet":
            out.append((toks[1], toks[3]))
    return out


def parse_link_routes(output: str) -> List[Tuple[str, str]]:
    """``ip -4 route show`` -> [(iface, "a.b.c.d/len")] of the directly connected networks.
    Of several routes to one network the kernel uses the first."""
    out: List[Tuple[str, str]] = []
    for line in (output or "").splitlines():
        toks = line.split()
        if "dev" in toks[1:-1] and "via" not in toks:
            out.append((toks[toks.index("dev") + 1], toks[0]))
    return out


def parse_default_gateway(output: str) -> Tuple[str, str]:
    """``ip -4 route show default`` -> (gateway ip, iface); ("", "") if none."""
    for line in (output or "").splitlines():
        toks = line.split()
        if toks[:1] == ["default"] and "via" in toks and "dev" in toks:
            try:
                return toks[toks.index("via") + 1], toks[toks.index("dev") + 1]
            except IndexError:
                continue
    return "", ""


def parse_nmap_ping_xml(xml_text: str) -> Dict[str, Dict[str, str]]:
    """nmap ``-sn -oX -`` output -> {ip: {"mac", "vendor"}} for hosts that are up.
    Tolerates a truncated document (a killed nmap) by parsing what is complete."""
    found: Dict[str, Dict[str, str]] = {}
    if isinstance(xml_text, (bytes, bytearray)):
        xml_text = bytes(xml_text).decode("utf-8", "replace")
    text = str(xml_text or "")
    try:
        root = ET.fromstring(text)
        hosts = root.findall("host")
    except (ET.ParseError, ValueError):                 # ValueError: not encodable text
        # A killed nmap: keep every complete <host>, and the <hosthint> blocks it
        # writes as soon as an ARP reply arrives (they precede the <host> results,
        # so they are all that survives an early kill).
        hosts = []
        for chunk in re.findall(r"<hosthint>.*?</hosthint>|<host[ >].*?</host>", text,
                                flags=re.S):
            try:
                hosts.append(ET.fromstring(chunk))
            except (ET.ParseError, ValueError):
                continue
    for host in hosts:
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue
        ip, mac, vendor = "", "", ""
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr", "")
            elif addr.get("addrtype") == "mac":
                mac = norm_mac(addr.get("addr", ""))
                vendor = addr.get("vendor", "") or ""
        if ip:
            found[ip] = {"mac": mac, "vendor": vendor}
    return found


def nmap_ping_args(*, onlink: bool, privileged: bool, timing: str = "4",
                   rate: int = 20, ceiling: int = 0) -> List[str]:
    """Arguments for ONE nmap host-discovery pass.

    on-link + root  -> a paced ARP scan. The pace is the point: nmap's default
                       ARP burst outruns the AP's broadcast delivery, and measured
                       completeness roughly doubles at <= 20 packets/second.
    routed + root   -> every probe type, because ARP cannot cross a router.
    unprivileged    -> a TCP connect ping across common ports (all nmap can do).

    `rate`: on-link addresses per second; without root each of them costs a packet for
    every port. `ceiling`: packets per second no pass may go above (0: none).
    """
    args = ["-sn", "-n", f"-T{timing}"]
    pace = max(1, int(rate)) if onlink else 0
    if not privileged:
        args.append(f"-PS{PING_TCP_PORTS}")
        pace *= len(PING_TCP_PORTS.split(","))
    elif not onlink:
        args += ["-PE", "-PP", "-PM", f"-PS{PING_TCP_PORTS}",
                 f"-PA{PING_ACK_PORTS}", f"-PU{PING_UDP_PORTS}"]
    if ceiling:
        pace = min(pace or ceiling, ceiling)
    if pace:
        args += ["--max-rate", str(pace)]
    return args + (["--max-retries", "3"] if onlink and privileged else [])


# --------------------------------------------------------------------------- #
# passive listener
# --------------------------------------------------------------------------- #
class PassiveCapture:
    """A background tshark that reports the IPv4 source of every ARP / broadcast /
    multicast frame. Unprivileged for members of the ``wireshark`` group. Never
    raises; an unusable tshark simply yields ``start() -> (False, reason)``.

    Safe to leave running for hours: frames are cut to their headers, tshark (and the
    temporary file it writes them to) is replaced after a fixed number of frames, and
    only addresses inside `networks` are kept, up to a limit."""

    TERM_WAIT_S = 3.0                 # how long tshark may take to obey a SIGTERM

    def __init__(self, iface: str, own_macs: Iterable[str] = (),
                 own_ips: Iterable[str] = (), popen: Callable = subprocess.Popen,
                 networks: Optional[Iterable] = None) -> None:
        self.iface = iface
        self._own = {norm_mac(m) for m in own_macs if norm_mac(m)}
        self._own_ips = {str(i) for i in own_ips if i}
        self._popen = popen
        self._proc = None
        self._errfile = None
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()           # the table
        self._proc_lock = threading.Lock()      # which child is current
        self._ranges: Optional[List[Tuple[int, int]]] = None
        self._fresh: Dict[str, str] = {}
        self._stop = threading.Event()
        self.frames = 0
        self.ended = ""                         # why it stopped by itself, if it did
        if networks is not None:
            self.restrict(networks)

    def restrict(self, networks: Iterable) -> None:
        """Keep only sources inside these IPv4 networks (what was already heard from
        elsewhere is forgotten)."""
        nets = ipaddress.collapse_addresses(ipaddress.IPv4Network(str(n), strict=False)
                                            for n in networks)
        ranges = [(int(n.network_address), int(n.broadcast_address)) for n in nets]
        with self._lock:
            self._ranges = ranges
            self._fresh = {ip: m for ip, m in self._fresh.items() if self._in_scope(ip)}

    def _in_scope(self, ip: str) -> bool:
        try:
            n = int(ipaddress.IPv4Address(ip))
        except ValueError:
            return False
        return self._ranges is None or any(lo <= n <= hi for lo, hi in self._ranges)

    def _argv(self) -> List[str]:
        return ["tshark", "-i", self.iface, "-n", "-l", "-Q",
                "-s", str(_PASSIVE_SNAPLEN), "-c", str(_PASSIVE_MAX_PACKETS),
                "-M", str(_PASSIVE_SESSION_RESET),
                "-f", _PASSIVE_BPF, "-T", "fields", "-E", "separator=/t",
                "-e", "eth.src", "-e", "arp.src.proto_ipv4", "-e", "ip.src",
                "-e", "arp.dst.proto_ipv4"]

    def _spawn(self):
        return self._popen(self._argv(), stdout=subprocess.PIPE, stderr=self._errfile,
                           text=True, errors="replace", bufsize=1)

    def _last_error(self) -> str:
        try:
            self._errfile.seek(0)
            return (self._errfile.read() or "").strip().splitlines()[-1]
        except Exception:  # noqa: BLE001
            return ""

    def start(self) -> Tuple[bool, str]:
        if not _IFACE_RE.fullmatch(self.iface or ""):
            return (False, f"invalid interface name {self.iface!r}")
        if shutil.which("tshark") is None:
            return (False, "tshark not installed")
        try:
            # stderr goes to a file, not a pipe: nobody reads it while the capture
            # runs, and a full pipe would stall tshark on a long scan.
            self._errfile = tempfile.TemporaryFile(mode="w+")
            self._proc = self._spawn()
        except Exception as e:  # noqa: BLE001
            self.stop()
            return (False, f"tshark failed to start: {e}")
        time.sleep(0.4)
        if self._proc.poll() is not None:
            err = self._last_error()
            self.stop()
            return (False, f"tshark exited immediately ({err or 'no capture permission?'})")
        self._thread = threading.Thread(target=self._reader, name="hostdisc-passive",
                                        daemon=True)
        self._thread.start()
        return (True, "")

    def _take(self, line: str) -> None:
        """One frame: ``eth.src  arp source  ip source  arp target``."""
        self.frames += 1
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 3:
            return
        mac = norm_mac(parts[0].split(",")[0])
        ip = (parts[1] or parts[2]).split(",")[0].strip()
        if not mac or mac in self._own or not ip or ip == "0.0.0.0":
            return
        # "who-has <appliance>" is a host answering one of OUR probes, not
        # an unsolicited announcement; the neighbour table covers that case.
        if len(parts) > 3 and parts[3].split(",")[0].strip() in self._own_ips:
            return
        with self._lock:
            if self._in_scope(ip) and (ip in self._fresh
                                       or len(self._fresh) < _PASSIVE_MAX_HOSTS):
                self._fresh[ip] = mac

    def _reader(self) -> None:
        """Read one tshark after another until stop(), or until one of them fails."""
        while True:
            with self._proc_lock:
                proc = self._proc
            if proc is None:
                return
            began = time.monotonic()
            try:
                for line in proc.stdout:
                    if self._stop.is_set():
                        break
                    self._take(line)
            except Exception:  # noqa: BLE001 — a dying tshark must not surface
                pass
            self._close(proc.stdout)
            if self._stop.is_set():
                return                               # stop() ends and collects the child
            code = self._reap(proc, grace=5.0)
            if code != 0:
                self.ended = self._last_error() or f"tshark ended with code {code}"
                return
            # The frame limit was reached. Under a flood that takes seconds, so rest: the
            # scan needs this processor more than the listener does.
            self._stop.wait(max(0.0, _PASSIVE_MIN_CYCLE_S - (time.monotonic() - began)))
            with self._proc_lock:
                if self._stop.is_set():
                    return
                try:
                    self._proc = self._spawn()
                except Exception as e:  # noqa: BLE001
                    self._proc = None
                    self.ended = f"tshark failed to restart: {e}"
                    return

    def _reap(self, proc, grace: float = 0.0) -> Optional[int]:
        """Make sure `proc` is over and collected (never a zombie); its exit code.
        `grace`: how long it may take to end by itself first."""
        try:
            for end, wait_s in ((None, grace), (proc.terminate, self.TERM_WAIT_S),
                                (proc.kill, 5.0)):
                if end is not None:
                    end()
                try:
                    if wait_s > 0:
                        proc.wait(timeout=wait_s)
                    if proc.poll() is not None:
                        break
                except subprocess.TimeoutExpired:
                    continue
            return proc.poll()
        except Exception as e:  # noqa: BLE001
            log.debug("passive listener: could not end tshark: %s", e)
            return None

    @staticmethod
    def _close(stream) -> None:
        try:
            if stream is not None:
                stream.close()
        except Exception:  # noqa: BLE001
            pass

    def drain(self) -> Dict[str, str]:
        """``ip -> mac`` heard since the previous drain."""
        with self._lock:
            out, self._fresh = self._fresh, {}
        return out

    def stop(self) -> None:
        """End the capture and collect the child process. Idempotent."""
        self._stop.set()
        with self._proc_lock:
            proc, self._proc = self._proc, None
        if proc is not None:
            self._reap(proc)
            if self._thread is None:                 # otherwise the reader closes it
                self._close(proc.stdout)
        if self._thread is not None:
            self._thread.join(timeout=3)
        errfile, self._errfile = self._errfile, None
        self._close(errfile)


# --------------------------------------------------------------------------- #
# the system backend (every side effect lives here)
# --------------------------------------------------------------------------- #
class SystemBackend:
    """Real implementation over ``ip``, UDP sockets and tshark."""

    def now(self) -> float:
        return time.monotonic()

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            time.sleep(seconds)

    # -- read-only inventory ------------------------------------------------
    @staticmethod
    def _run(argv: List[str], timeout: float = 6.0, stdin: Optional[str] = None):
        try:
            p = subprocess.run(argv, input=stdin, capture_output=True, text=True,
                               timeout=timeout, check=False)
            return p.returncode, p.stdout or "", p.stderr or ""
        except FileNotFoundError:
            return 127, "", f"{argv[0]} not found"
        except subprocess.TimeoutExpired:
            return 124, "", f"{argv[0]} timed out"
        except Exception as e:  # noqa: BLE001
            return 1, "", str(e)

    @staticmethod
    def _arp_capable(iface: str) -> bool:
        """True for a broadcast L2 interface (Ethernet/Wi-Fi) with ARP enabled —
        not loopback, a tunnel (tailscale/tun), point-to-point or NOARP."""
        base = Path("/sys/class/net") / iface
        try:
            if (base / "type").read_text().strip() != "1":      # ARPHRD_ETHER
                return False
            flags = int((base / "flags").read_text().strip(), 16)
        except (OSError, ValueError):
            return False
        IFF_UP, IFF_LOOPBACK, IFF_POINTOPOINT, IFF_NOARP = 0x1, 0x8, 0x10, 0x80
        return bool(flags & IFF_UP) and not flags & (IFF_LOOPBACK | IFF_POINTOPOINT | IFF_NOARP)

    @staticmethod
    def is_wireless(iface: str) -> bool:
        """True when `iface` is a Wi-Fi interface (lossy, half-duplex: scan
        timing that is fine on a wire drops answers here)."""
        if not _IFACE_RE.fullmatch(str(iface or "")):
            return False
        base = Path("/sys/class/net") / iface
        try:
            return (base / "wireless").is_dir() or (base / "phy80211").exists()
        except OSError:
            return False

    def local_networks(self) -> List[LocalNet]:
        """The connected networks. Where two interfaces are on the same one (cable and
        Wi-Fi), the one the kernel sends by comes first."""
        _rc, out, _err = self._run(["ip", "-o", "-4", "addr", "show"])
        nets: List[LocalNet] = []
        for iface, cidr in parse_addrs(out):
            if iface == "lo" or not _IFACE_RE.fullmatch(iface):
                continue
            try:
                ifc = ipaddress.ip_interface(cidr)
            except ValueError:
                continue
            nets.append(LocalNet(iface=iface, network=ifc.network, address=str(ifc.ip),
                                 arp=self._arp_capable(iface)))
        if any(a.arp and b.arp and a.iface != b.iface and a.network.overlaps(b.network)
               for a, b in combinations(nets, 2)):
            _rc, out, _err = self._run(["ip", "-4", "route", "show"])
            order = parse_link_routes(out) + [(ln.iface, str(ln.network)) for ln in nets]
            nets.sort(key=lambda ln: (-ln.network.prefixlen,       # as the kernel chooses
                                      order.index((ln.iface, str(ln.network)))))
        return nets

    def own_macs(self) -> List[str]:
        macs = []
        try:
            for dev in Path("/sys/class/net").iterdir():
                try:
                    macs.append((dev / "address").read_text().strip())
                except OSError:
                    continue
        except OSError:
            pass
        return [m for m in (norm_mac(x) for x in macs) if m]

    def default_gateway(self) -> Tuple[str, str]:
        _rc, out, _err = self._run(["ip", "-4", "route", "show", "default"])
        return parse_default_gateway(out)

    def neigh_show(self, iface: str) -> List[Tuple[str, str, str]]:
        if not _IFACE_RE.fullmatch(iface or ""):
            return []
        # "nud all": without it ip leaves NOARP entries out, and one of an administrator's
        # static entries would look like an address nobody has claimed.
        _rc, out, _err = self._run(["ip", "-4", "neigh", "show", "dev", iface, "nud", "all"])
        return parse_neigh(out)

    # -- active stimuli -----------------------------------------------------
    def neigh_probe(self, iface: str, pairs: Sequence[Tuple[str, str]]) -> Tuple[bool, str]:
        """Seed each (ip, mac) as a neighbour entry in PROBE state: the kernel
        sends unicast ARP solicits to that MAC and the entry becomes REACHABLE
        only on a live reply. One privileged ``ip -batch`` call for all pairs."""
        return self._neigh_set(iface, pairs, "probe")

    def neigh_hold(self, iface: str, pairs: Sequence[Tuple[str, str]],
                   hold: bool = True) -> Tuple[bool, str]:
        """Declare (ip, mac) entries valid for now without sending anything (`hold`), or
        hand them back to the kernel as unverified (STALE)."""
        return self._neigh_set(iface, pairs, "reachable" if hold else "stale")

    def _neigh_set(self, iface: str, pairs: Sequence[Tuple[str, str]],
                   nud: str) -> Tuple[bool, str]:
        """One ``ip -batch`` that puts every pair into neighbour state `nud`. Every value
        is validated before it reaches the command."""
        if not _IFACE_RE.fullmatch(iface or ""):
            return (False, f"invalid interface name {iface!r}")
        lines = []
        for ip, mac in pairs:
            m = norm_mac(mac)
            try:
                ipaddress.IPv4Address(ip)
            except ValueError:
                continue
            if m:
                lines.append(f"neigh replace {ip} lladdr {m} dev {iface} nud {nud}")
        if not lines:
            return (True, "")
        argv = ["ip", "-force", "-batch", "-"]
        if os.geteuid() != 0:
            argv = ["sudo", "-n", *argv]
        rc, _out, err = self._run(argv, timeout=20.0, stdin="\n".join(lines) + "\n")
        if rc == 0:
            return (True, "")
        low = err.lower()
        if rc in (124, 127) or any(w in low for w in (
                "password", "not allowed", "sudo", "not permitted", "permission denied")):
            return (False, (err.strip().splitlines() or ["ip neigh replace not permitted"])[-1])
        # -force keeps going past a single bad line; a non-zero rc with no
        # privilege error means SOME entries were refused, the rest were seeded.
        return (True, (err.strip().splitlines() or [""])[-1])

    def udp_poke(self, ips: Sequence[str], rate: float,
                 tick: Optional[Callable[[], bool]] = None) -> int:
        """Send one empty UDP datagram (discard port) to each address, paced at
        `rate`/second. The datagram is irrelevant; what matters is that the kernel
        must resolve each neighbour first. `tick` is called about once a second
        and may return True to abort. Returns how many were sent."""
        interval = 1.0 / max(0.5, float(rate))
        sent = 0
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        except OSError:
            return 0
        try:
            sock.setblocking(False)
            next_tick = self.now() + 1.0
            for ip in ips:
                try:
                    sock.sendto(b"", (ip, 9))
                except OSError:
                    pass
                sent += 1
                self.sleep(interval)
                if tick is not None and self.now() >= next_tick:
                    next_tick = self.now() + 1.0
                    if tick():
                        break
        finally:
            sock.close()
        return sent

    # -- passive ------------------------------------------------------------
    def passive_start(self, iface: str):
        """A started ``PassiveCapture`` or ``(None, reason)``."""
        cap = PassiveCapture(iface, own_macs=self.own_macs(),
                             own_ips=[n.address for n in self.local_networks()])
        ok, reason = cap.start()
        return (cap, "") if ok else (None, reason)


class NullBackend(SystemBackend):
    """A backend with no local networks and no side effects. With it a campaign
    degrades to exactly one caller-supplied nmap pass — the pre-v5 behaviour — so
    unit tests of the callers never touch the real network."""

    def local_networks(self) -> List[LocalNet]:
        return []

    def own_macs(self) -> List[str]:
        return []

    def default_gateway(self) -> Tuple[str, str]:
        return "", ""

    def neigh_show(self, iface: str) -> List[Tuple[str, str, str]]:
        return []

    def neigh_probe(self, iface, pairs) -> Tuple[bool, str]:
        return (False, "null backend")

    def neigh_hold(self, iface, pairs, hold: bool = True) -> Tuple[bool, str]:
        return (False, "null backend")

    def udp_poke(self, ips, rate, tick=None) -> int:
        return 0

    def passive_start(self, iface: str):
        return (None, "null backend")

    def is_wireless(self, iface: str) -> bool:      # type: ignore[override]
        return False

    def sleep(self, seconds: float) -> None:
        return None


def default_backend() -> SystemBackend:
    """The backend a campaign uses when none is injected. A seam: the test suite
    replaces it with ``NullBackend`` so no test can reach the live network."""
    return SystemBackend()


# --------------------------------------------------------------------------- #
# keeping the way to a host open
# --------------------------------------------------------------------------- #
class AddressHold:
    """Keeps hosts that were found reachable, in both directions, until ``close()``. One
    per run: the steps after recon talk to the same hosts, some of them an hour later.

    Our side: a kernel entry ages out after ~30 s, the kernel re-checks it with three
    unicast probes, and when the scan's own traffic (or Wi-Fi) eats those, it falls back to
    BROADCAST ARP — the request this network loses most. From then on every probe to that
    host is dropped inside the appliance and looks like "no answer from any port". So the
    entries are declared valid again every few seconds; nothing is sent for that.

    Their side: the hosts forget the appliance's address, too, and call for it by broadcast.
    What reminds them otherwise are those very checks of the kernel. So every host is asked
    directly once a minute, one small packet that carries our address.

    A host that really left simply does not answer. Never held: a static entry, and one the
    kernel has learned another MAC for since. Never raises."""

    def __init__(self, backend: Optional["SystemBackend"] = None) -> None:
        self._backend = backend
        self._pairs: Dict[str, Tuple[str, str]] = {}     # ip -> (iface, mac); "" = let go
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def backend(self) -> "SystemBackend":
        if self._backend is None:
            self._backend = default_backend()
        return self._backend

    @property
    def active(self) -> bool:
        return self._thread is not None

    def held(self) -> List[str]:
        return [ip for ip, (_iface, mac) in list(self._pairs.items()) if mac]

    def mac(self, ip: str) -> str:
        """The address `ip` is held at, "" when it is not held."""
        return self._pairs.get(ip, ("", ""))[1]

    def add(self, hosts: Dict[str, Tuple[str, str]]) -> bool:
        """Hold ``ip -> (iface, mac)`` as well. False when nothing can be held: no
        privilege, or no host on a connected network."""
        with self._lock:
            if self._stop.is_set():
                return False
            for ip, (iface, mac) in hosts.items():
                if iface and mac and ip not in self._pairs:
                    self._pairs[ip] = (iface, mac)
            if not self.refresh():
                if self._thread is None:         # not permitted: then nothing is held
                    self._pairs = {}
                return False
            if self._thread is None:
                self._thread = threading.Thread(target=self._keep, name="address-hold",
                                                daemon=True)
                self._thread.start()
            return True

    def _keep(self) -> None:
        reminded = time.monotonic()
        while not self._stop.wait(_HOLD_EVERY_S):
            if time.monotonic() - reminded >= _REMIND_EVERY_S:
                self.remind()
                reminded = time.monotonic()
            else:
                self.refresh()

    def _kernel(self) -> Dict[str, Tuple[str, str]]:
        """``ip -> (mac, state)`` as the kernel has it now."""
        out: Dict[str, Tuple[str, str]] = {}
        for iface in {iface for iface, _mac in self._pairs.values()}:
            try:
                out.update((ip, (mac, state))
                           for ip, mac, state in self.backend.neigh_show(iface))
            except Exception:  # noqa: BLE001
                continue
        return out

    def _by_iface(self, ips: Optional[Iterable[str]] = None) -> Dict[str, List[Tuple[str, str]]]:
        """The entries to write, per interface. The kernel's table is read first: what
        changed there since is newer than ours."""
        kernel = self._kernel()
        out: Dict[str, List[Tuple[str, str]]] = {}
        for ip in (list(self._pairs) if ips is None else ips):
            iface, mac = self._pairs.get(ip, ("", ""))
            now, state = kernel.get(ip, ("", ""))
            if now and now != mac:
                self._pairs[ip] = (iface, "")    # it moved: left to the kernel from now on
            elif mac and state not in _PINNED_STATES:
                out.setdefault(iface, []).append((ip, mac))
        return out

    def _write(self, groups: Dict[str, List[Tuple[str, str]]], hold: bool = True) -> bool:
        ok = False
        for iface, items in groups.items():
            try:
                ok = self.backend.neigh_hold(iface, items, hold)[0] or ok
            except Exception as e:  # noqa: BLE001 — an aid, never a reason to fail
                log.debug("neighbour hold failed: %s", e)
        return ok

    def refresh(self) -> bool:
        """Declare the entries valid again. True when at least one is held."""
        with self._lock:
            return not self._stop.is_set() and self._write(self._by_iface())

    def remind(self) -> None:
        """Ask every held host directly, which tells it our address again. Whether it
        answers or not, its entry stays."""
        with self._lock:
            if self._stop.is_set():
                return
            groups = self._by_iface()
            try:
                for iface, items in groups.items():
                    self.backend.neigh_probe(iface, items)
                self.backend.sleep(_REMIND_WAIT_S)
            except Exception as e:  # noqa: BLE001
                log.debug("neighbour reminder failed: %s", e)
            self._write(self._by_iface())        # before the kernel gives up on one

    def verify(self, ips: Iterable[str], wait_s: float, rate: float) -> Dict[str, str]:
        """Ask the held hosts `ips` directly whether they are still there, and re-learn the
        address of any that moved to another MAC — which is what happens to every device
        when the appliance itself roams between two access points. Returns ``ip -> mac`` of
        the hosts that answered. A few seconds."""
        found: Dict[str, str] = {}
        with self._lock:
            if self._stop.is_set():
                return found
            try:
                kernel = self._kernel()
                want: Dict[str, Dict[str, str]] = {}
                for ip in ips:
                    iface, mac = self._pairs.get(ip, ("", ""))
                    now, state = kernel.get(ip, ("", ""))
                    if not iface or state in _PINNED_STATES:
                        continue
                    want.setdefault(iface, {})[ip] = now or mac
                    if now and now != mac:
                        self._pairs[ip] = (iface, "")    # it moved: held if it answers there
                for iface, pairs in want.items():
                    self.backend.neigh_probe(iface, list(pairs.items()))
                    seen = self._await_reachable(iface, set(pairs), wait_s)
                    lost = [ip for ip in pairs if ip not in seen]
                    if lost:                     # another MAC now? ask everybody, once
                        self.backend.udp_poke(lost, rate)
                        seen.update(self._await_reachable(iface, set(lost), 3.0))
                    self._pairs.update((ip, (iface, mac)) for ip, mac in seen.items())
                    found.update(seen)
                self._write(self._by_iface([ip for pairs in want.values() for ip in pairs]))
            except Exception as e:  # noqa: BLE001
                log.debug("neighbour verification failed: %s", e)
        return found

    def _await_reachable(self, iface: str, ips: set, seconds: float) -> Dict[str, str]:
        out: Dict[str, str] = {}
        deadline = self.backend.now() + max(0.0, seconds)
        while True:
            for ip, mac, state in self.backend.neigh_show(iface):
                if ip in ips and state == "REACHABLE" and mac:
                    out[ip] = mac
            if len(out) >= len(ips) or self.backend.now() >= deadline:
                return out
            self.backend.sleep(0.4)

    def release(self, ips: Iterable[str]) -> Dict[str, Tuple[str, str]]:
        """Let go of `ips`, for somebody who wants to find out whether they are alive: an
        entry WE keep valid says nothing about that. Returns what was held, for ``add``."""
        with self._lock:
            mine = [ip for ip in ips if self.mac(ip)]
            self._write(self._by_iface(mine), hold=False)
            return {ip: self._pairs.pop(ip) for ip in mine}

    def close(self) -> None:
        """Hand all entries back as unverified, so that nothing — above all the next
        scan — mistakes an address WE kept valid for proof that the host is alive."""
        self._stop.set()
        thread, self._thread = self._thread, None
        with self._lock:
            if thread is not None:
                self._write(self._by_iface(), hold=False)
            self._pairs = {}
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)


# --------------------------------------------------------------------------- #
# the campaign
# --------------------------------------------------------------------------- #
NmapPing = Callable[[List[str], Dict], Dict[str, Dict[str, str]]]


class PingHosts(dict):
    """What an nmap ping pass found, ``ip -> {"mac", "vendor"}``. ``problem`` tells a
    person why hosts may be missing ("" after a pass that got through). A pass that failed
    and found nobody raises instead: an empty result means that nobody answered."""
    problem = ""


@dataclass(frozen=True)
class _BigNet:
    """The in-scope part of a connected network that is too large to be swept address
    by address. Kept as a range: a /16 must not become 65,536 table entries."""
    iface: str
    network: ipaddress.IPv4Network
    first: int                        # inclusive, without the connected network's own
    last: int                         # network / broadcast address

    def parts(self, size: int) -> List["_BigNet"]:
        """The same range cut into networks of at most `size` addresses."""
        prefix = max(self.network.prefixlen, 33 - size.bit_length())
        return [_BigNet(self.iface, net, max(self.first, int(net.network_address)),
                        min(self.last, int(net.broadcast_address)))
                for net in self.network.subnets(new_prefix=prefix)]


@dataclass(eq=False)                  # compared by identity
class _LanRecord:
    """One known-hosts record that may describe a LAN being scanned."""
    lan: LocalNet
    key: str
    hosts: Dict[str, Dict]            # the in-scope part of it
    size: int                         # how many hosts all of it has

    @property
    def gateway(self) -> str:
        """The MAC of the gateway it is filed under, "" when there is none."""
        return norm_mac(self.key.partition("|")[2])

    @property
    def unplaced(self) -> bool:
        """True for the hosts whose LAN could not be told: no LAN's record at all."""
        return self.key.partition("|")[2] == _UNPLACED


class Campaign:
    """One discovery campaign over `targets` (IPs / CIDRs / last-octet ranges such as
    10.0.0.1-20 / hostnames).

    ``run()`` performs the initial campaign and returns a ``DiscoveryResult``.
    A caller with a long job may keep the campaign open and call
    ``checkpoint()`` later: the passive listener keeps running, and hosts that
    appear after the initial campaign are returned as late joiners. ``close()``
    stops the listener and persists what was learned. ``hold`` is the run's
    AddressHold; without one, ``hold()`` lasts until ``close()``. Never raises.
    """

    def __init__(self, targets: Sequence[str], *, plan: Optional[Plan] = None,
                 backend: Optional[SystemBackend] = None,
                 nmap_ping: Optional[NmapPing] = None,
                 known: Optional[KnownHosts] = None,
                 exclude: Iterable[str] = (),
                 progress: Optional[Callable[[str], None]] = None,
                 should_stop: Optional[Callable[[], bool]] = None,
                 hold: Optional[AddressHold] = None) -> None:
        self.plan = plan or PLANS["standard"]
        self.backend = backend or default_backend()
        self._nmap_ping = nmap_ping if self.plan.nmap else None
        self._known = known if self.plan.use_known else None
        self._progress = progress or (lambda _msg: None)
        self._should_stop = should_stop or (lambda: False)
        self._notes: List[str] = []
        self._targets: List[str] = []
        refused: List[str] = []
        for t in (targets or []):
            for spec in re.split(r"[,\s]+", str(t).strip()):
                if spec:
                    (self._targets if valid_target_spec(spec) else refused).append(spec)
        if refused:
            self._notes.append(
                "ignored, not an address, network or host name: "
                + ", ".join(repr(r[:60]) for r in refused[:10])
                + (f" and {len(refused) - 10} more" if len(refused) > 10 else ""))
        self._exclude = {str(e).strip() for e in (exclude or []) if str(e).strip()}

        self.hosts: Dict[str, HostEvidence] = {}
        self._rounds: List[Dict] = []
        self._skipped: Dict[str, str] = {}
        self._used: List[str] = []
        self._addr: Dict[str, str] = {}          # on-link in-scope address -> iface
        self._big: List[_BigNet] = []            # on-link, in scope, too large for _addr
        self._big_calls: List[Tuple[_BigNet, int]] = []   # one pass: (part, packets/s)
        self._big_asked: Dict[_BigNet, int] = {}          # part -> passes that got to it
        self._still_finding = 0                  # see DiscoveryResult
        self._edges: set = set()                 # network / broadcast addresses in scope
        self._nets: List[ipaddress.IPv4Network] = []   # parsed target networks
        self._opaque: List[str] = []             # specs only nmap understands
        self._routed: List[str] = []             # specs with an off-link part
        self._routed_done = False
        self._lans: List[LocalNet] = []          # connected networks that are in scope
        self._ifaces: List[str] = []             # their interfaces (unique, ordered)
        self._own: set = set()
        self._gateway = ("", "")
        self._kernel: Dict[str, str] = {}        # ip -> mac the kernel itself had/has
        self._pinned: set = set()                # static neighbour entries: hands off
        self._own_keeper = hold is None          # else it is the run's, and outlives us
        self._keeper = hold or AddressHold(self.backend)
        self._let_go: Dict[str, Tuple[str, str]] = {}    # held before this campaign began
        self._holding = False
        self._seeded: Dict[str, set] = {}        # ip -> macs that must turn REACHABLE
        self._stim: Dict[str, str] = {}          # ip -> last stimulus applied
        self._answered: Dict[str, str] = {}      # ip -> mac that answered a direct probe
        self._answered_at: Dict[str, datetime] = {}
        self._records: List[_LanRecord] = []     # what memory has about these LANs
        self._new_keys: Dict[Tuple[str, str], str] = {}   # LAN -> record opened for it
        self._stale: Dict[str, str] = {}         # ip -> mac of an old, unproven kernel entry
        self._tries: Dict[str, List[str]] = {}   # ip -> macs worth a probe, best first
        self._verify: Dict[str, str] = {}        # overheard ip -> mac awaiting a probe
        self._conflicts: Dict[str, List[str]] = {}
        self._passive: Dict[str, PassiveCapture] = {}
        self._deaf: set = set()                  # interfaces whose listener died
        self._overheard = 0
        self._overheard_note = False
        self._unicast_ok = True
        self._t0 = 0.0
        self._initial_elapsed: Optional[float] = None
        self._round_label = "start"
        self._in_initial = True
        self._closed = False
        self._expanded = False
        self._ran = False

    # -- bookkeeping ----------------------------------------------------------
    def _elapsed(self) -> float:
        return max(0.0, self.backend.now() - self._t0)

    def _say(self, msg: str) -> None:
        try:
            self._progress(msg)
        except Exception:  # noqa: BLE001 — a logging hook must never break discovery
            pass

    def _use(self, method: str) -> None:
        if method not in self._used:
            self._used.append(method)

    def _note(self, text: str) -> None:
        """Put `text` on record, once however often it happens."""
        if text and text not in self._notes:
            self._notes.append(text)

    def _accept(self, ip: str) -> bool:
        """True when `ip` is inside the declared targets and is not us."""
        if ip in self._own or ip in self._exclude:
            return False
        if self._iface_of(ip):
            return True
        if ip in self._edges:           # a broadcast address "answers" for its network
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if any(addr in n for n in self._nets):
            return True
        return bool(self._opaque)       # nmap was only ever handed in-scope specs

    def _mark(self, ip: str, method: str, mac: str = "", vendor: str = "",
              confirmed: bool = True) -> bool:
        """Record evidence that `ip` is alive. True when the host is NEW."""
        if not self._accept(ip):
            return False
        mac = norm_mac(mac)
        h = self.hosts.get(ip)
        new = h is None
        if new:
            h = HostEvidence(ip=ip, first_round=self._round_label,
                             first_seen_s=self._elapsed(), late=not self._in_initial)
            self.hosts[ip] = h
        if method not in h.methods:
            h.methods.append(method)
        if mac and h.mac and mac != h.mac:
            # One address answered for by two different stations during a single
            # campaign: an address conflict, a failover pair — or ARP spoofing.
            seen = self._conflicts.setdefault(ip, [h.mac])
            if mac not in seen:
                seen.append(mac)
        # A MAC that answered replaces one that was only overheard, never the reverse.
        if mac and (not h.mac or (confirmed and ip not in self._answered)):
            h.mac = mac
        if mac and confirmed and h.mac == mac:
            self._answered[ip] = mac
            self._answered_at[ip] = _utcnow()
        if vendor and not h.vendor:
            h.vendor = vendor
        h.confirmed = h.confirmed or confirmed
        self._use(method)
        return new

    def _is_confirmed(self, ip: str) -> bool:
        h = self.hosts.get(ip)
        return h is not None and h.confirmed

    def _iface_of(self, ip: str) -> str:
        """The interface `ip` is directly reached through, "" when it is routed, out of
        scope, excluded or our own."""
        if not isinstance(ip, str):
            return ""
        iface = self._addr.get(ip)
        if iface or not self._big:
            return iface or ""
        if ip in self._own or ip in self._exclude:
            return ""
        n = _v4_number(ip)
        return next((b.iface for b in self._big if b.first <= n <= b.last), "")

    # -- target expansion -----------------------------------------------------
    def _expand(self) -> None:
        if self._expanded:
            return
        self._expanded = True
        try:
            locals_ = list(self.backend.local_networks())
        except Exception as e:  # noqa: BLE001
            locals_ = []
            self._notes.append(f"could not read local networks: {e}")
        self._own = {n.address for n in locals_}
        try:
            self._gateway = self.backend.default_gateway()
        except Exception:  # noqa: BLE001
            self._gateway = ("", "")

        for entry in self._targets:
            nets = _ipv4_networks(entry)
            is_range = bool(nets) and "-" in entry
            if not nets and ":" not in entry:
                try:                                   # a hostname -> its address
                    nets = _ipv4_networks(socket.gethostbyname(entry))
                except (OSError, ValueError):
                    pass
            if not nets:
                self._opaque.append(entry)             # IPv6, or notation only nmap knows
                self._routed.append(entry)
                continue
            self._nets += nets
            outside = [net for net in nets if not self._add_onlink(net, locals_)]
            if outside and is_range:                   # as nmap writes it: 10.0.0.1-20
                self._routed += compact_targets(str(a) for net in outside for a in net)
            elif outside:
                self._routed.append(entry if nets[0].num_addresses == 1 else str(nets[0]))
        # Nested targets (a /16 and a /20 of it): the outer one covers both.
        self._big = [b for b in self._big if not any(
            o is not b and o.iface == b.iface and o.network.supernet_of(b.network)
            for o in self._big)]
        rate = self._big_rate()
        for big in self._big:
            pace = min(rate, _WIFI_BROADCAST_RATE) if self._on_wifi(big.iface) else rate
            self._big_calls += [(part, pace) for part in
                                big.parts(int(pace * _LOCAL_PASS_S / _LOCAL_PROBES))]

    def _add_onlink(self, net: ipaddress.IPv4Network, locals_: List[LocalNet]) -> bool:
        """Take the directly connected part of `net` into the campaign. True when that is
        all of it. Only the first and last address of the CONNECTED network are no hosts;
        those of a target cut out of it (a /26, a range) are ordinary ones.

        An address belongs to the first of `locals_` that has it. The kernel sends by that
        one only: another interface on the same network neither gets the answers nor could
        hold the addresses, so it stays out of the campaign."""
        covered = False
        for ln in locals_:
            if not ln.arp or not net.overlaps(ln.network):
                continue
            inside = ln.network.supernet_of(net)
            covered = covered or inside
            inter = net if inside else ln.network
            edges = ((ln.network.network_address, ln.network.broadcast_address)
                     if ln.network.prefixlen < 31 else ())
            self._edges |= {str(a) for a in edges}
            if inter.num_addresses > self.plan.max_sweep_addresses + 2:
                first, last = int(inter.network_address), int(inter.broadcast_address)
                big = _BigNet(ln.iface, inter, first + (inter.network_address in edges),
                              last - (inter.broadcast_address in edges))
                carries = not any(b.iface != ln.iface and b.network.supernet_of(inter)
                                  for b in self._big)
                if carries and big not in self._big:
                    self._big.append(big)
            else:
                carries = False
                for addr in inter:
                    ip = str(addr)
                    if addr in edges or ip in self._own or ip in self._exclude:
                        continue
                    carries |= self._addr.setdefault(ip, ln.iface) == ln.iface
            if not carries:
                continue
            if ln not in self._lans:
                self._lans.append(ln)
            if ln.iface not in self._ifaces:
                self._ifaces.append(ln.iface)
        return covered

    def _big_notes(self) -> List[str]:
        if not self._big:
            return []
        n = min((self._big_asked.get(part, 0) for part, _rate in self._big_calls), default=0)
        ways = [f"{n} nmap pass{'' if n == 1 else 'es'}"] if n else (
            ["an nmap pass over a part"] if self._big_asked else [])
        ways += ["a re-probe of the hosts seen before"] if self._records else []
        ways += ["listening"] if self.plan.passive and PASSIVE not in self._skipped else []
        return [", ".join(str(b.network) for b in self._big)
                + f": larger than {self.plan.max_sweep_addresses} addresses, so the paced ARP "
                "sweep was left out and a quiet host is easier to miss; methods used: "
                + (", ".join(ways) or "none")]

    def _onlink_addresses(self) -> int:
        """How many directly connected addresses are in scope."""
        if not self._big:
            return len(self._addr)
        return sum(map(self._addresses, self._big)) + sum(
            1 for n in map(_v4_number, self._addr)
            if not any(b.first <= n <= b.last for b in self._big))

    def _addresses(self, big: _BigNet) -> int:
        """How many addresses of a large network, or of a part of it, are in scope."""
        return big.last - big.first + 1 - sum(
            big.first <= n <= big.last for n in map(_v4_number, self._own | self._exclude))

    def _lan_id(self, ln: LocalNet) -> Tuple[str, str]:
        """(network, gateway mac) identifying the LAN behind `ln` for the cache."""
        gw_ip, gw_if = self._gateway
        gw_mac = ""
        if gw_ip and gw_if == ln.iface:
            gw_mac = self._kernel.get(gw_ip, "")
            if not gw_mac:
                try:
                    for ip, mac, _state in self.backend.neigh_show(ln.iface):
                        if ip == gw_ip and mac:
                            gw_mac = self._kernel[ip] = mac
                            break
                except Exception:  # noqa: BLE001
                    pass
        return str(ln.network), gw_mac

    # -- neighbour table ------------------------------------------------------
    def _poll(self) -> set:
        """Harvest the kernel neighbour table. REACHABLE is the proof of life; a
        valid entry the kernel learned on its own (not one we seeded, and not one
        that was already there) means the host contacted the appliance. Returns the
        addresses the kernel is still asking about."""
        asking: set = set()
        for iface in self._ifaces:
            try:
                entries = self.backend.neigh_show(iface)
            except Exception:  # noqa: BLE001
                continue
            for ip, mac, state in entries:
                if self._iface_of(ip) != iface:
                    continue
                if state in _ASKING_STATES:
                    asking.add(ip)
                if not mac or self._keeper.mac(ip) == mac:
                    continue                    # held: REACHABLE because hold() says so
                if state == "REACHABLE":
                    self._kernel[ip] = mac
                    self._mark(ip, self._stimulus(ip), mac)
                elif state in _VALID_STATES and ip not in self.hosts:
                    if mac in self._seeded.get(ip, ()):
                        continue                # ours / pre-existing: needs REACHABLE
                    self._kernel[ip] = mac
                    if self._mark(ip, NEIGHBOUR, mac, confirmed=False):
                        self._verify[ip] = mac
        return asking

    def _stimulus(self, ip: str) -> str:
        """What made `ip` answer: the last probe sent to it, or nothing of ours."""
        return self._stim.get(ip) or (NMAP_PING if self._pinged(ip) else NEIGHBOUR)

    def _asked(self, ip: str) -> bool:
        """True when this campaign probed `ip`, so that its silence means something."""
        return bool(self._stim.get(ip)) or self._pinged(ip)

    def _pinged(self, ip: str) -> bool:
        """True when an nmap pass over a large network got to `ip`."""
        n = _v4_number(ip)
        return ip not in self._addr and any(p.first <= n <= p.last for p in self._big_asked)

    def _note_pinned(self) -> None:
        """Look up the static neighbour entries right before any are written: an
        administrator's PERMANENT / NOARP entry (often an anti-spoofing measure) must
        not be replaced by a remembered MAC."""
        for iface in self._ifaces:
            try:
                self._pinned.update(ip for ip, _mac, state in self.backend.neigh_show(iface)
                                    if state in _PINNED_STATES and self._iface_of(ip) == iface)
            except Exception:  # noqa: BLE001
                continue

    def _wait_polling(self, seconds: float, watch: Optional[Iterable[str]] = None) -> None:
        """Poll every half second for `seconds`; return early once every watched
        address has answered (and thereby told its MAC)."""
        deadline = self.backend.now() + max(0.0, seconds)
        watch = set(watch or ())
        while True:
            self._poll()
            if self._should_stop():
                return
            if watch and all(ip in self._answered for ip in watch):
                return
            if self.backend.now() >= deadline:
                return
            self.backend.sleep(0.5)

    # -- stimuli --------------------------------------------------------------
    def _unicast(self, pairs: Dict[str, str]) -> List[str]:
        """Seed validated (ip, mac) pairs for a unicast ARP probe. Returns the
        addresses that could NOT be seeded (unprivileged, or the protected
        gateway) so the caller can fall back to an ordinary datagram."""
        by_iface: Dict[str, List[Tuple[str, str]]] = {}
        leftover: List[str] = []
        gw_ip = self._gateway[0]
        for ip, mac in pairs.items():
            # The uplink gateway is seeded only with a MAC the KERNEL itself holds,
            # never one from memory or overheard on the wire: a wrong (or spoofed)
            # MAC there would blackhole the appliance's own traffic.
            if ip == gw_ip and self._kernel.get(ip) != mac:
                leftover.append(ip)
                continue
            by_iface.setdefault(self._iface_of(ip), []).append((ip, mac))
        for iface, plist in by_iface.items():
            ok, why = (False, "unavailable")
            if self._unicast_ok:
                try:
                    ok, why = self.backend.neigh_probe(iface, plist)
                except Exception as e:  # noqa: BLE001
                    ok, why = False, str(e)
            if ok:
                for ip, mac in plist:
                    self._seeded.setdefault(ip, set()).add(mac)
                    self._stim[ip] = ARP_UNICAST
            else:
                if self._unicast_ok:
                    self._unicast_ok = False
                    self._skipped[ARP_UNICAST] = (
                        f"could not seed neighbour entries ({why}); known hosts were "
                        "re-probed with ordinary datagrams instead")
                leftover += [ip for ip, _mac in plist]
        return leftover

    def _reprobe(self, pairs: Dict[str, str]) -> None:
        """Unicast-probe (ip, mac) pairs that are not confirmed alive yet; whatever
        cannot be seeded gets a plain datagram instead and the kernel picks the ARP form
        itself (unicast for an entry it still holds, broadcast otherwise)."""
        self._note_pinned()
        pairs = {ip: norm_mac(mac) for ip, mac in pairs.items()
                 if self._iface_of(ip) and ip not in self._pinned
                 and not self._is_confirmed(ip) and norm_mac(mac)}
        if not pairs:
            return
        began = self.backend.now()
        ips = sort_ips(pairs)
        for i in range(0, len(ips), _PROBE_BATCH):
            if i and (self._should_stop() or self._over(began)):
                return
            self._reprobe_batch({ip: pairs[ip] for ip in ips[i:i + _PROBE_BATCH]})

    def _over(self, began: float) -> bool:
        """True when a re-probe that started at `began` has used its share of time."""
        return self.backend.now() - began >= self.plan.budget_s / 2

    def _reprobe_batch(self, pairs: Dict[str, str]) -> None:
        leftover = self._unicast(pairs)
        wait = self.plan.probe_wait_s
        if leftover:
            for ip in leftover:
                self._stim[ip] = ARP_UNICAST if self._kernel.get(ip) else ARP_SWEEP
            try:
                self.backend.udp_poke(sort_ips(leftover), max(self.plan.sweep_rate, 20.0))
            except Exception:  # noqa: BLE001
                pass
            wait = max(wait, _KERNEL_RECHECK_S)
        self._wait_polling(wait, watch=pairs)

    def _probe_known(self, ips: Iterable[str]) -> None:
        """Directly probe known addresses with the MACs on file for them, one MAC at a
        time (the kernel holds one entry per address)."""
        tried: Dict[str, set] = {ip: set() for ip in ips}
        began = self.backend.now()
        for wave in range(_MAX_PROBE_MACS):
            pairs = {}
            for ip, done in tried.items():
                left = [m for m in self._tries.get(ip, ()) if m not in done]
                if left and not self._is_confirmed(ip):
                    pairs[ip] = left[0]
                    done.add(left[0])
            if not pairs or self._should_stop():
                return
            # Datagrams carry no MAC: without the privilege, once is enough.
            if wave and (not self._unicast_ok or self._over(began)):
                return
            self._reprobe(pairs)
            self._plan_known_probes()       # the answers may have shown which record is ours

    def _check_pinned(self) -> None:
        """Hosts behind a static neighbour entry. Their entry is left alone, and it never
        changes state, so neither the re-probe nor the sweep can tell whether they are
        up; an nmap ping can (it sends its own ARP requests)."""
        todo = sort_ips(ip for ip in self._pinned
                        if self._iface_of(ip) and not self._is_confirmed(ip))
        if not todo:
            return
        if self._nmap_ping is None:
            self._notes.append(
                f"{len(todo)} address(es) have a static neighbour entry, which is never "
                "touched; without an nmap ping pass they could not be checked")
        elif not self._should_stop():
            self._ping(todo, {"onlink": True, "rate": self.plan.nmap_rate})

    def _sweep(self) -> int:
        todo = sort_ips(ip for ip in self._addr
                        if ip not in self.hosts and ip not in self._pinned)
        if not todo:
            return 0
        for ip in todo:
            self._stim[ip] = ARP_SWEEP

        def tick() -> bool:
            self._poll()
            return self._should_stop()

        try:
            self.backend.udp_poke(todo, self.plan.sweep_rate, tick)
        except Exception as e:  # noqa: BLE001
            self._note(f"ARP sweep failed: {e}")
        self._wait_polling(self.plan.settle_s)
        return len(todo)

    def _big_rate(self) -> int:
        """Packets/second that take one pass over the large networks in about two
        minutes (never slower than the plan's ordinary pace)."""
        return max(self.plan.nmap_rate, math.ceil(
            sum(b.network.num_addresses for b in self._big) * _LOCAL_PROBES / _LOCAL_PASS_S))

    def _out_of_patience(self) -> bool:
        """True once the passes over a large network have had all the time they get."""
        return bool(self._big) and self._elapsed() >= _LOCAL_PATIENCE * self.plan.budget_s

    def _ping_big(self) -> int:
        """One nmap pass over the large networks, as far as the time allows. Returns how
        many addresses were asked."""
        probed = 0
        for i, (part, rate) in enumerate(self._big_calls, 1):
            if self._should_stop() or self._out_of_patience():
                break
            if len(self._big_calls) > 1:
                self._say(f"host discovery: asking {part.network}, part {i} of "
                          f"{len(self._big_calls)}")
            if self._ping([str(part.network)], {"onlink": False, "local": True, "rate": rate}):
                self._big_asked[part] = self._big_asked.get(part, 0) + 1
                probed += self._addresses(part)
            self._poll()
        return probed

    def _ping(self, specs: List[str], hints: Dict) -> bool:
        """One call of the caller's nmap ping pass, its answers recorded. False when it
        failed: then nobody was asked."""
        try:
            found = self._nmap_ping(list(specs), dict(hints)) or {}
        except Exception as e:  # noqa: BLE001 — one failed pass is not the end
            self._note(f"nmap ping pass failed: {e}")
            return False
        self._note(getattr(found, "problem", ""))
        if hints["onlink"]:
            for ip in specs:
                self._stim[ip] = NMAP_PING
        for ip, info in found.items():
            info = info or {}
            self._mark(str(ip), NMAP_PING, info.get("mac", ""), info.get("vendor", ""))
        return True

    def _nmap(self) -> int:
        if self._nmap_ping is None:
            return 0
        probed = 0
        remaining = sort_ips(ip for ip in self._addr if ip not in self.hosts)
        if remaining and self._ping(remaining, {"onlink": True, "rate": self.plan.nmap_rate}):
            probed += len(remaining)
        probed += self._ping_big()
        if self._routed and not self._routed_done:
            self._routed_done = True
            if self._ping(self._routed, {"onlink": False, "rate": self.plan.nmap_rate}):
                probed += len(self._routed)
        self._poll()
        self._learn_macs()
        return probed

    def _learn_macs(self) -> None:
        """Make the kernel resolve the hosts that are up but have not told their MAC. nmap
        reports none without root, and by the end of a long pass the kernel no longer
        vouches for the first hosts it found (an entry is REACHABLE for about 30 s). A host
        without a MAC could not be remembered, nor could its ports."""
        todo = sort_ips(ip for ip, h in self.hosts.items()
                        if h.confirmed and ip not in self._answered and ip not in self._pinned
                        and self._iface_of(ip))
        if not todo or self._should_stop():
            return
        began = self.backend.now()

        def tick() -> bool:
            self._poll()
            return self._should_stop() or self._over(began)

        try:
            self.backend.udp_poke(todo, self.plan.sweep_rate, tick)
        except Exception:  # noqa: BLE001
            pass
        deadline = self.backend.now() + _KERNEL_RECHECK_S
        while not self._poll().isdisjoint(todo) and self.backend.now() < deadline \
                and not self._should_stop():
            self.backend.sleep(0.5)

    def _drain_passive(self) -> None:
        for iface, cap in list(self._passive.items()):
            try:
                heard = cap.drain()
            except Exception:  # noqa: BLE001
                continue
            ended = getattr(cap, "ended", "")
            if ended and iface not in self._deaf:
                self._deaf.add(iface)
                self._notes.append(f"the passive listener on {iface} stopped early: {ended}")
            for ip, mac in heard.items():
                if self._iface_of(ip) != iface:
                    continue                    # out of scope, off-link or ours
                if ip in self.hosts:
                    h = self.hosts[ip]
                    if PASSIVE not in h.methods:
                        h.methods.append(PASSIVE)
                        self._use(PASSIVE)
                    m = norm_mac(mac)
                    if m and h.mac and m != h.mac:
                        seen = self._conflicts.setdefault(ip, [h.mac])
                        if m not in seen:
                            seen.append(m)
                    continue
                # One station can claim any number of addresses for free.
                if self._overheard >= _MAX_OVERHEARD:
                    if not self._overheard_note:
                        self._overheard_note = True
                        self._notes.append(
                            f"more than {_MAX_OVERHEARD} addresses were only overheard; the "
                            "rest were ignored (address spoofing looks like this)")
                    continue
                if self._mark(ip, PASSIVE, mac, confirmed=False):
                    self._overheard += 1
                    self._verify[ip] = mac

    def _confirm_overheard(self) -> None:
        """Turn 'overheard' into 'answered': directly probe each host known only
        from passive evidence. A reply upgrades it to confirmed and fixes its MAC."""
        pending = {ip: mac for ip, mac in self._verify.items()
                   if ip in self.hosts and not self.hosts[ip].confirmed}
        self._verify = {}
        if not pending:
            return
        self._reprobe(pending)
        # The frame may have lied about the MAC (or been rewritten by a repeater): give
        # the device remembered at that address its own chance to answer.
        other = [ip for ip, mac in pending.items() if not self._is_confirmed(ip)
                 and set(self._tries.get(ip, ())) - {norm_mac(mac)}]
        if other and self._unicast_ok:
            self._probe_known(other)

    # -- phases ---------------------------------------------------------------
    def _start_passive(self) -> None:
        if not self._ifaces:
            return
        if not self.plan.passive:
            self._skipped[PASSIVE] = "disabled by the discovery plan"
            return
        for iface in self._ifaces:
            try:
                cap, reason = self.backend.passive_start(iface)
            except Exception as e:  # noqa: BLE001
                cap, reason = None, str(e)
            if cap is None:
                self._skipped[PASSIVE] = reason or "listener unavailable"
                continue
            self._passive[iface] = cap
            if hasattr(cap, "restrict"):         # keep nothing from outside the targets
                scope = [ln.network if n.supernet_of(ln.network) else n
                         for ln in self._lans if ln.iface == iface
                         for n in self._nets if n.overlaps(ln.network)]
                try:
                    cap.restrict(scope)
                except Exception as e:  # noqa: BLE001
                    log.debug("listener scope not set: %s", e)

    def _revalidate(self) -> None:
        """Round 0. Re-prove everything already known: entries already in the
        kernel table (a STALE entry can be hours old — never trusted as-is) and
        the cached pairs for this LAN."""
        self._round_label = "known-host re-probe"
        t = self.backend.now()
        before = len(self.hosts)
        for iface in self._ifaces:
            try:
                entries = self.backend.neigh_show(iface)
            except Exception:  # noqa: BLE001
                entries = []
            for ip, mac, state in entries:
                if self._iface_of(ip) != iface or not mac:
                    if ip == self._gateway[0] and mac:
                        self._kernel[ip] = mac          # gateway outside the targets
                    continue
                self._kernel[ip] = mac
                if state == "REACHABLE":
                    self._mark(ip, NEIGHBOUR, mac)         # proven in the last ~30 s
                elif state in _VALID_STATES:
                    self._seeded.setdefault(ip, set()).add(mac)     # must be re-proven
                    self._stale[ip] = mac
        if self._known is not None:
            for ln in self._lans:
                net, gw_mac = self._lan_id(ln)
                try:
                    recs = self._known.records(net, gw_mac)
                except Exception:  # noqa: BLE001
                    recs = {}
                for key, hosts in recs.items():
                    mine = {ip: h for ip, h in hosts.items() if self._iface_of(ip) == ln.iface}
                    if mine:
                        self._records.append(_LanRecord(ln, key, mine, len(hosts)))
        self._plan_known_probes()
        cands = [ip for ip in self._tries if not self._is_confirmed(ip)]
        if cands:
            self._say(f"host discovery: re-probing {len(cands)} known host(s) directly "
                      "(unicast ARP)")
            self._probe_known(cands)
        self._note_pinned()
        self._check_pinned()
        new = len(self.hosts) - before
        if cands or new:
            self._rounds.append({"label": self._round_label, "method": ARP_UNICAST,
                                 "probed": len(cands), "new": new,
                                 "total": len(self.hosts),
                                 "seconds": round(self.backend.now() - t, 1)})
            self._say(f"host discovery: {new} host(s) alive from {len(cands)} known "
                      f"candidate(s) in {self.backend.now() - t:.0f}s")

    # -- what memory says, and whether it is about this LAN -------------------
    def _plan_known_probes(self) -> None:
        """Which MACs to try at each known address: the kernel's own first, then the
        remembered ones. Records already shown to be about this LAN go before the others,
        the MAC on file before the one it replaced, newer sightings before older ones."""
        ours = {rec for ln in self._lans for rec in self._proven(ln)}
        rows: Dict[str, List[Tuple]] = {ip: [] for ip in self._stale}
        for rec in self._records:
            for ip, h in rec.hosts.items():
                for older, mac in enumerate((h["mac"], h.get("prev_mac"))):
                    if mac:
                        rows.setdefault(ip, []).append(
                            (rec not in ours, older, -_seen_at(h).timestamp(), mac))
        for ip, found in rows.items():
            macs = [self._stale[ip]] if ip in self._stale else []
            macs = list(dict.fromkeys(macs + [row[-1] for row in sorted(found)]))
            # One try for the uplink gateway: it is only ever seeded with the kernel's
            # own MAC (see _unicast), so a second one could change nothing.
            self._tries[ip] = macs[:1] if ip == self._gateway[0] else macs

    def _on_file(self, ln: LocalNet) -> List[_LanRecord]:
        """The records that may describe `ln`. One filed under another gateway than the
        one that is there cannot."""
        net, gw_mac = self._lan_id(ln)
        own = KnownHosts.lan_key(net, gw_mac)
        return [r for r in self._records
                if r.lan is ln and not (gw_mac and r.gateway and r.key != own)]

    def _pairs(self, rec: _LanRecord) -> set:
        """The addresses whose device, as the record has it, answered in this campaign."""
        return {ip for ip, h in rec.hosts.items()
                if ip in self._answered and self._answered[ip] in (h["mac"], h.get("prev_mac"))}

    @staticmethod
    def _enough(answered: int, remembered: int) -> bool:
        """The proof a record needs: two answers, or half of its hosts below four."""
        return answered >= (2 if remembered >= 4 else max(1, (remembered + 1) // 2))

    def _proven(self, ln: LocalNet, whole: bool = False) -> List[_LanRecord]:
        """The records known to describe `ln`, best first. The gateway's MAC settles it.
        Without one, sites that share an address range look alike, so a record has to prove
        itself: ``_enough`` of its pairs answered. A pair that vouched for a better record
        does not count twice: what travels with the appliance (a laptop, a phone) answers at
        every site. `whole` measures the proof against the entire record instead of its part
        in scope; that is asked before records are joined."""
        net, gw_mac = self._lan_id(ln)
        own = KnownHosts.lan_key(net, gw_mac) if gw_mac else ""
        found = sorted(((self._pairs(r), r) for r in self._on_file(ln) if not r.unplaced),
                       key=lambda f: (f[1].key != own, -len(f[0]), f[1].size))
        out: List[_LanRecord] = []
        vouched: set = set()
        for pairs, rec in found:
            if rec.key == own or self._enough(len(pairs - vouched),
                                              rec.size if whole else len(rec.hosts)):
                out.append(rec)
                vouched |= pairs
        return out

    def _memory(self) -> Dict[str, Dict]:
        """``ip -> record``: everything on file in the records proven to be about these
        LANs, put together. Of the unplaced hosts (and of a record that only repeats what a
        better one says) just the devices that answered themselves: the same MAC at the same
        address is the same device, wherever it was when it was filed."""
        out: Dict[str, Dict] = {}
        for ln in self._lans:
            proven = self._proven(ln)
            for rec in self._on_file(ln):
                ours = rec in proven
                if not (ours or rec.unplaced
                        or self._enough(len(self._pairs(rec)), len(rec.hosts))):
                    continue
                for ip, h in rec.hosts.items():
                    mac = self._answered.get(ip)
                    if h["mac"] == mac or (ours and mac is None):
                        out[ip] = _merge_host(out[ip], h) if ip in out else h
        return out

    def _worth_a_late_probe(self) -> List[str]:
        """The known addresses, without those of other sites: once a LAN has a record that
        is proven to be its own, addresses only unproven ones mention are left alone."""
        elsewhere: set = set()
        for ln in self._lans:
            proven = self._proven(ln)
            if proven:
                here = {ip for r in self._on_file(ln) if r in proven or r.unplaced
                        for ip in r.hosts}
                elsewhere |= {ip for r in self._records if r.lan is ln for ip in r.hosts} - here
        return [ip for ip in self._tries if ip in self._stale or ip not in elsewhere]

    def _places(self, ln: LocalNet, alive: List[str]) -> Dict[str, str]:
        """``ip -> key`` of the record each of these hosts of `ln` belongs in. What is on
        file about them, or about this LAN, under another key is moved along.

        The gateway's record takes them all, or else the best one that is proven. Without
        either nothing says where this is: a host stays in a record that has it already;
        of the others, two or more open a record of their own (they were seen together, so
        they are at one site) and a single one joins the unplaced hosts. A record for every
        device that is ever scanned alone would crowd out the ones that describe a LAN."""
        net, gw_mac = self._lan_id(ln)
        loose = KnownHosts.unplaced_key(net)
        slot = (ln.iface, net)
        opened = self._new_keys.get(slot, "")
        sure = self._proven(ln, whole=True)
        if gw_mac or sure:
            home = KnownHosts.lan_key(net, gw_mac) if gw_mac else sure[0].key
            self._known.fold([r.key for r in sure if not r.gateway] + [opened], home)
            where = dict.fromkeys(alive, home)
        else:
            where = {ip: r.key for r in reversed(self._proven(ln)) for ip in self._pairs(r)}
            new = [ip for ip in alive if ip not in where]
            if len(new) > 1 and not opened:
                opened = self._new_keys[slot] = self._known.new_key(net)
            where.update(dict.fromkeys(new, opened or loose))
        for key in {where[ip] for ip in alive} - {loose}:
            self._known.fold([loose], key,
                             {ip: self._answered[ip] for ip in alive if where[ip] == key})
        return where

    def _unproven_notes(self) -> List[str]:
        """What is on file about a LAN without a known gateway MAC and was not used."""
        out = []
        for ln in self._lans:
            if self._lan_id(ln)[1]:
                continue
            asked = [(len(self._pairs(r)), sum(map(self._asked, r.hosts)), r)
                     for r in self._on_file(ln)]
            sites = [a for a in asked if a[1] and not a[2].unplaced]
            if sites and not self._proven(ln):
                answered, n, _rec = max(sites, key=lambda a: a[0])
                out.append(
                    f"the remembered hosts of {ln.network} were not relied on: the gateway's "
                    f"MAC is not known there and only {answered} of {n} remembered addresses "
                    "answered, so this may be another site that uses the same addresses")
            missing = sum(1 for _a, _n, r in asked if r.unplaced for ip in r.hosts
                          if ip not in self.hosts and self._asked(ip))
            if missing:
                out.append(
                    f"{missing} address(es) of {ln.network} remembered from scans too small to "
                    "tell the site did not answer; they may belong to another site, so they "
                    "are not reported as missing")
        return out

    def _active_round(self, n: int, kind: str) -> int:
        self._round_label = f"round {n} ({'ARP sweep' if kind == 'sweep' else 'nmap ping'})"
        t = self.backend.now()
        before = len(self.hosts)
        probed = self._sweep() if kind == "sweep" else self._nmap()
        self._drain_passive()
        self._confirm_overheard()
        new = len(self.hosts) - before
        self._rounds.append({"label": self._round_label,
                             "method": ARP_SWEEP if kind == "sweep" else NMAP_PING,
                             "probed": probed, "new": new, "total": len(self.hosts),
                             "seconds": round(self.backend.now() - t, 1)})
        self._say(f"host discovery {self._round_label}: {probed} address(es) probed, "
                  f"+{new} new ({len(self.hosts)} total)")
        return new

    def run(self) -> DiscoveryResult:
        """The initial campaign. Safe to call once; never raises."""
        if self._ran:
            return self.result()
        self._ran = True
        self._t0 = self.backend.now()
        try:
            self._expand()
            # What the run keeps valid is no sign of life: find out anew.
            self._let_go = self._keeper.release(
                [ip for ip in self._keeper.held() if self._iface_of(ip)])
            if not self.plan.use_known:
                self._skipped[ARP_UNICAST] = "disabled by the discovery plan"
            if not self.plan.nmap:
                self._skipped[NMAP_PING] = "disabled by the discovery plan"
            self._start_passive()
            n = 0
            if self._addr or self._big:
                self._revalidate()
                kinds = ["sweep"] if self._addr else []
                kinds += ["nmap"] if self._nmap_ping is not None else []
                # A large connected network gets nmap passes only, and never just one.
                passes = _LOCAL_MIN_PASSES if self._big and self._nmap_ping else 0
                # Every method gets its turn: a sweep that failed, or found nobody new,
                # says nothing about what the other one would find.
                least = max(self.plan.min_rounds, len(kinds), passes * len(kinds))
                new = dry = failed = 0              # new: by the last round that worked
                while kinds and not self._should_stop():
                    if not self._big and all(ip in self.hosts for ip in self._addr) \
                            and (self._routed_done or not self._routed):
                        break                       # every address is accounted for
                    enough = 1 if n >= self.plan.max_rounds else self.plan.dry_rounds
                    if self._out_of_patience() or n >= least and (
                            dry >= enough or failed >= len(kinds)
                            or self._elapsed() >= self.plan.budget_s):
                        self._still_finding = new
                        break
                    kind = kinds[n % len(kinds)]
                    n += 1
                    found = self._active_round(n, kind)
                    if found or kind == "sweep" or self._rounds[-1]["probed"]:
                        new, failed = found, 0
                        dry = 0 if found else dry + 1
                    else:
                        failed += 1                 # an nmap that failed proves nothing
                if not kinds and self._passive:     # listening is all that is left
                    self._wait_polling(min(30.0, self.plan.budget_s / 2))
            # Routed targets are not subject to broadcast loss: one full-probe
            # nmap pass is the whole job (and is the ONLY pass when nothing is
            # on-link — exactly the pre-v5 behaviour).
            if self._routed and not self._routed_done and not self._should_stop():
                if self._nmap_ping is not None:
                    self._active_round(n + 1, "nmap")
                else:
                    self._notes.append(
                        "targets outside the directly connected networks were not "
                        "probed: no nmap ping pass is available")
            self._drain_passive()
            self._confirm_overheard()
            self._poll()
        except Exception as e:  # noqa: BLE001 — discovery must never crash a run
            log.exception("host discovery campaign failed")
            self._notes.append(f"campaign error: {e}")
        self._in_initial = False
        self._initial_elapsed = self._elapsed()
        self._persist()
        res = self.result()
        self._say(f"host discovery complete: {len(res.hosts)} host(s) in "
                  f"{res.elapsed_s:.0f}s ("
                  + ", ".join(f"{k} {v}" for k, v in sorted(res.by_method().items()))
                  + ")")
        return res

    def checkpoint(self, sweep: bool = False) -> List[HostEvidence]:
        """Hosts that appeared since the last call: drains the listener, harvests
        the neighbour table, gives every known-but-silent pair another unicast
        chance and (optionally) runs one more ARP sweep. Cheap; never raises."""
        if self._closed or not self._ran:
            return []
        before = set(self.hosts)
        self._round_label = "late check"
        t = self.backend.now()
        try:
            self._drain_passive()
            self._poll()
            self._probe_known(ip for ip in self._worth_a_late_probe()
                              if not self._is_confirmed(ip))
            sweep = sweep and bool(self._addr) and not self._should_stop()
            if sweep:
                self._sweep()
            self._drain_passive()
            self._confirm_overheard()
            if sweep and not self._big and len(self.hosts) == len(before) \
                    and not self._should_stop():
                self._still_finding = 0          # a round that found nobody new, after all
        except Exception as e:  # noqa: BLE001
            self._notes.append(f"late check error: {e}")
        fresh = [self.hosts[ip] for ip in sort_ips(set(self.hosts) - before)]
        if fresh:
            if self._holding:
                self.hold()                      # these too
            self._rounds.append({"label": "late check", "method": "late",
                                 "probed": 0, "new": len(fresh), "total": len(self.hosts),
                                 "seconds": round(self.backend.now() - t, 1)})
            self._say(f"host discovery: {len(fresh)} late host(s) appeared during the "
                      "scan: " + ", ".join(h.ip for h in fresh))
        return fresh

    # -- facts the port scans need ------------------------------------------
    def wireless(self) -> bool:
        """True when any in-scope host is reached over a Wi-Fi interface."""
        return any(map(self._on_wifi, self._ifaces))

    def _on_wifi(self, iface: str) -> bool:
        try:
            return bool(self.backend.is_wireless(iface))
        except Exception:  # noqa: BLE001
            return False

    def interfaces(self) -> List[str]:
        return list(self._ifaces)

    def remembered_ports(self) -> Dict[str, List[int]]:
        """Open TCP ports remembered for the hosts found alive, for hosts whose MAC
        is still the one the ports were seen on. Nothing when memory cannot be shown to
        be about this LAN (see ``_proven``)."""
        out: Dict[str, List[int]] = {}
        for ip, rec in self._memory().items():
            h = self.hosts.get(ip)
            if h is None or not rec.get("tcp"):
                continue
            if h.mac and rec.get("mac") and h.mac != rec.get("mac"):
                continue
            out[ip] = list(rec["tcp"])
        return out

    def full_sweeps(self, max_age_days: float) -> Dict[str, str]:
        """``ip -> ISO time`` of the last COMPLETED all-ports sweep, for hosts alive
        now whose MAC is unchanged and whose sweep is at most this old."""
        out: Dict[str, str] = {}
        if not max_age_days or max_age_days <= 0:
            return out
        cutoff = _utcnow() - timedelta(days=float(max_age_days))
        for ip, rec in self._memory().items():
            h, when = self.hosts.get(ip), _parse_iso(rec.get("full_tcp"))
            if h is None or when is None or when < cutoff or not h.mac \
                    or h.mac != rec.get("mac"):
                continue
            out[ip] = str(rec["full_tcp"])
        return out

    def remember_full_sweep(self, ips: Iterable[str]) -> None:
        """Hand back which hosts had every TCP port swept to completion."""
        ips = list(ips or ())
        if self._known is None or not ips:
            return
        self._remember(ips, lambda net, key, mine: self._known.remember_full_sweep(
            net, "", mine, key=key, macs=self._answered))

    def remember_ports(self, ports: Dict[str, Iterable[int]]) -> None:
        """Hand the open TCP ports found by the scan back to the per-LAN cache."""
        if self._known is None or not ports:
            return
        self._remember(ports, lambda net, key, mine: self._known.remember_ports(
            net, "", {ip: ports[ip] for ip in mine}, key=key, macs=self._answered))

    def _remember(self, ips: Iterable[str],
                  write: Callable[[str, str, List[str]], object]) -> None:
        """Store what the port scan learned about `ips`, but only for hosts whose MAC
        answered: facts about a device nobody identified must not land on another. Hosts
        and facts go to disk in ONE save, so the merge there judges them together."""
        try:
            where = self._record_alive()
            groups: Dict[Tuple[str, str], List[str]] = {}
            for ip in ips:
                if ip in where:
                    groups.setdefault(where[ip], []).append(ip)
            for (net, key), mine in groups.items():
                write(net, key, mine)
            self._known.save()
        except Exception as e:  # noqa: BLE001
            log.debug("port memory not updated: %s", e)

    def _record_alive(self) -> Dict[str, Tuple[str, str]]:
        """Put the hosts that ANSWERED into the cache (not on disk yet); returns ``ip ->
        (network, key)`` of the record each is in. One that was only overheard is not proof
        of anything: a single forged frame would replace a good MAC."""
        out: Dict[str, Tuple[str, str]] = {}
        for ln in self._lans:
            alive = [ip for ip in self._answered if self._iface_of(ip) == ln.iface
                     and ipaddress.ip_address(ip) in ln.network]
            where = self._places(ln, alive) if alive else {}
            for key in sorted({where[ip] for ip in alive}):
                self._known.record(ln.network, "", [self.hosts[ip] for ip in alive
                                                    if where[ip] == key],
                                   key=key, seen=self._answered_at)
            out.update((ip, (str(ln.network), where[ip])) for ip in alive)
        return out

    def _persist(self) -> None:
        """Write the hosts that answered to the cache file."""
        if self._known is None:
            return
        try:
            self._record_alive()
            self._known.save()
        except Exception as e:  # noqa: BLE001
            log.debug("known-hosts cache not updated: %s", e)

    # -- keeping the way to a host open --------------------------------------
    def hold(self) -> bool:
        """Keep every host found alive reachable (``AddressHold``) until ``close()``, or for
        as long as the hold this campaign was given lasts. Not held: a MAC that was only
        overheard, and the uplink gateway — the kernel could not follow it to a new MAC (the
        appliance roams to a repeater, a cable is moved), and that would cut the appliance
        off until the scan ends. False when the kernel table cannot be changed."""
        if self._closed:
            return False
        found = {ip: (self._iface_of(ip), h.mac) for ip, h in list(self.hosts.items())
                 if h.confirmed and h.mac and ip != self._gateway[0] and ip not in self._pinned
                 and (PASSIVE not in h.methods or ip in self._answered)}
        self._holding = self._keeper.add({**self._let_go, **found})
        return self._holding

    def verify(self, ips: Iterable[str]) -> List[str]:
        """Which of the held hosts `ips` still answer (``AddressHold.verify``)."""
        if self._closed:
            return []
        alive = self._keeper.verify(ips, self.plan.probe_wait_s, self.plan.sweep_rate)
        for ip, mac in alive.items():
            if mac == self._answered.get(ip):
                self._answered_at[ip] = _utcnow()
        return sort_ips(alive)

    def close(self) -> None:
        """Stop the passive listener, release the held addresses and persist the cache.
        Idempotent."""
        if self._closed:
            return
        self._closed = True
        if self._own_keeper:
            self._keeper.close()
        elif self._let_go:
            self._keeper.add(self._let_go)
        for cap in self._passive.values():
            try:
                cap.stop()
            except Exception:  # noqa: BLE001
                pass
        self._passive = {}
        self._persist()

    def __enter__(self) -> "Campaign":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def _silent(self) -> List[Dict]:
        """Remembered hosts of this LAN that did not answer. ``now_at`` is added when the
        device's MAC answered at another address: it is not gone. That is a new lease or a
        repeater answering for several devices, which cannot be told apart here, so the old
        pair stays on file. Of several addresses the one new to that MAC is named."""
        memory = self._memory()
        holds: Dict[str, List[str]] = {}
        for ip in sort_ips(self._answered):
            holds.setdefault(self._answered[ip], []).append(ip)
        out = []
        for ip in sort_ips(memory):
            if ip in self.hosts or not self._asked(ip):
                continue                          # alive, or never asked: not "silent"
            rec = memory[ip]
            row = {"ip": ip, "mac": rec["mac"], "last_seen": rec.get("last_seen", ""),
                   "vendor": rec.get("vendor", "")}
            elsewhere = holds.get(rec["mac"], [])
            if elsewhere:
                row["now_at"] = next((o for o in elsewhere if o not in memory), elsewhere[0])
            out.append(row)
        return out

    def result(self) -> DiscoveryResult:
        elapsed = self._initial_elapsed
        if elapsed is None:
            elapsed = self._elapsed() if self._ran else 0.0
        unasked = [part for part, _rate in self._big_calls if part not in self._big_asked]
        return DiscoveryResult(
            hosts=dict(self.hosts), rounds=[dict(r) for r in self._rounds],
            elapsed_s=elapsed, plan=self.plan.name,
            onlink_addresses=self._onlink_addresses(), routed_specs=list(self._routed),
            methods_used=list(self._used), methods_skipped=dict(self._skipped),
            known_candidates=len({ip for r in self._records for ip in r.hosts}),
            known_unresponsive=self._silent(),
            mac_conflicts=[{"ip": ip, "macs": list(macs)}
                           for ip, macs in sorted(self._conflicts.items(),
                                                  key=lambda kv: _ip_key(kv[0]))],
            still_finding=self._still_finding,
            unasked=[str(net) for net in ipaddress.collapse_addresses(
                part.network for part in unasked)],
            unasked_addresses=sum(map(self._addresses, unasked)),
            notes=self._notes + self._big_notes() + self._unproven_notes())


def _ipv4_networks(spec: str) -> List[ipaddress.IPv4Network]:
    """The IPv4 addresses `spec` names, as networks: an address, a CIDR or a last-octet
    range (``10.0.0.1-20``, ``10.0.0.1-10.0.0.20``). ``[]`` for a host name and for junk."""
    m = re.fullmatch(r"((?:\d{1,3}\.){3})(\d{1,3})-(?:\1)?(\d{1,3})", spec)
    try:
        if m:
            return list(ipaddress.summarize_address_range(
                ipaddress.IPv4Address(m.group(1) + m.group(2)),
                ipaddress.IPv4Address(m.group(1) + m.group(3))))
        return [ipaddress.IPv4Network(spec, strict=False)]
    except ValueError:
        return []


def route_is_wireless(target: str, backend: Optional[SystemBackend] = None) -> bool:
    """True when the appliance reaches `target` (IP / CIDR / last-octet range; the first
    of several) over a Wi-Fi interface: an on-link target through that network's
    interface, anything else through the default route. False when it cannot be told."""
    be = backend or default_backend()
    nets = _ipv4_networks((re.split(r"[,\s]+", str(target or "").strip()) or [""])[0])
    try:
        iface = ""
        if nets:
            for ln in be.local_networks():
                if ln.arp and any(net.overlaps(ln.network) for net in nets):
                    iface = ln.iface
                    break
        if not iface:
            iface = be.default_gateway()[1]
        return bool(iface) and bool(be.is_wireless(iface))
    except Exception:  # noqa: BLE001 — a timing hint must never break a scan
        return False


def discover(targets: Sequence[str], **kwargs) -> DiscoveryResult:
    """One-shot campaign: run, close, return the result."""
    camp = Campaign(targets, **kwargs)
    try:
        return camp.run()
    finally:
        camp.close()


# --------------------------------------------------------------------------- #
# a self-contained nmap ping pass (for callers without python-nmap: the
# dashboard's quick sweep and the CLI below)
# --------------------------------------------------------------------------- #
# nmap under sudo is ended by ``timeout``: its SIGTERM goes to sudo, which passes it on
# (since 1.9.13 also when, as here, the sender is in sudo's own process group). The SIGKILL
# of a subprocess timeout cannot be passed on; it would end sudo alone and leave nmap
# running as root. A sudo that is still there this many seconds later is killed.
_KILL_AFTER_S = 5


def _nmap_failure(err: str, code: int) -> str:
    """Why nmap did not run or did not finish, as one clause, from its error output."""
    lines = [ln.strip().rstrip(".") for ln in err.splitlines()]
    lines = [ln for ln in lines
             if ln and ln != "QUITTING!" and "unable to resolve host" not in ln]
    refusal = next((ln for ln in lines if ln.startswith(("sudo: ", "Sorry, "))), "")
    if refusal:
        why = refusal[6:] if refusal.startswith("sudo: ") else "no rule allows it"
        return (f"sudo did not let it run as root ({why}); the rule for nmap is in "
                "deploy/sudoers.d/sentinel-wifi")
    if lines:
        return f"nmap reported: {lines[-1][:200]}"
    return f"nmap ended with exit code {code} and gave no reason"


def nmap_ping_cli(*, privileged: Optional[bool] = None, timing: str = "4",
                  exclude: Iterable[str] = (), timeout: float = 240.0,
                  ceiling: int = 0) -> NmapPing:
    """Build an ``nmap_ping`` callable that shells out to nmap (``sudo -n`` when
    privileged and not already root) and parses its XML. `ceiling`: see ``nmap_ping_args``.

    After `timeout` seconds nmap is ended, under sudo too, and the hosts it had reported
    are returned (``PingHosts``, with the reason in ``problem``). A pass that failed and
    found nothing raises RuntimeError. Both texts are for people."""
    root = os.geteuid() == 0
    priv = root if privileged is None else bool(privileged)
    excl = sort_ips({str(e) for e in exclude if str(e).strip()})

    def _run(specs: List[str], hints: Dict) -> PingHosts:
        # The last line of defence for a command that may run as root: nothing that
        # nmap could read as an option gets onto it, whoever the caller is.
        specs = [s for s in specs or () if valid_target_spec(s)]
        if not specs:
            return PingHosts()
        if shutil.which("nmap") is None:
            raise RuntimeError("nmap is not installed")
        paced = bool(hints.get("onlink") or hints.get("local"))
        argv = ["nmap", *nmap_ping_args(onlink=paced, privileged=priv, timing=timing,
                                        rate=int(hints.get("rate") or 20), ceiling=ceiling),
                "-oX", "-"]
        if excl:
            argv += ["--exclude", ",".join(excl)]
        argv += compact_targets(specs) if hints.get("onlink") else list(specs)
        patience = timeout
        if priv and not root:
            # --foreground: a Ctrl-C in the terminal still reaches sudo and nmap
            argv = ["timeout", "--foreground", f"--kill-after={_KILL_AFTER_S}",
                    str(max(0.1, timeout)), "sudo", "-n", *argv]
            patience += 2 * _KILL_AFTER_S
        began = time.monotonic()
        err, code = "", 0
        try:
            p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                               errors="replace", timeout=patience, check=False)
            out, err, code = p.stdout or "", p.stderr or "", p.returncode
            stopped = code != 0 and time.monotonic() - began >= timeout
        except subprocess.TimeoutExpired as e:
            # The partial output is BYTES here even with text=True (the timeout is
            # raised before the pipe is decoded); the parser takes either, and
            # salvages the hosts nmap had already reported.
            out, stopped = e.stdout or "", True
        except (OSError, ValueError) as e:
            raise RuntimeError("nmap could not be started: "
                               f"{getattr(e, 'strerror', None) or e}") from e
        found = PingHosts(parse_nmap_ping_xml(out))
        if stopped:
            found.problem = f"nmap was stopped after {timeout:.0f} s, before it was through"
        elif code:
            found.problem = _nmap_failure(err, code)
            if not found:
                raise RuntimeError(found.problem)
        if found.problem:
            found.problem += "; hosts it had not reached may be missing"
        return found

    return _run


def _main(argv: Optional[List[str]] = None) -> int:      # pragma: no cover - manual tool
    import argparse
    ap = argparse.ArgumentParser(description="Sentinel host-discovery campaign")
    ap.add_argument("targets", nargs="+", help="IP / CIDR / range (10.0.0.1-20) / hostname")
    ap.add_argument("--plan", default="standard", choices=sorted(PLANS))
    ap.add_argument("--no-known", action="store_true", help="ignore the known-hosts cache")
    ap.add_argument("--no-nmap", action="store_true")
    ap.add_argument("--no-passive", action="store_true")
    ap.add_argument("--unprivileged", action="store_true")
    ap.add_argument("--cache", default="", help="known-hosts cache path")
    ap.add_argument("--json", action="store_true")
    ns = ap.parse_args(argv)
    import dataclasses
    plan = dataclasses.replace(plan_for(ns.plan), use_known=not ns.no_known,
                               nmap=not ns.no_nmap, passive=not ns.no_passive)
    known = None
    if not ns.no_known:
        path = ns.cache
        if not path:
            from core.config import Config
            path = KnownHosts.path_for(Config.from_env())
        known = KnownHosts(path)
    res = discover(ns.targets, plan=plan, known=known,
                   nmap_ping=None if ns.no_nmap else nmap_ping_cli(
                       privileged=not ns.unprivileged,
                       ceiling=WIFI_CEILING if any(map(route_is_wireless, ns.targets)) else 0),
                   progress=lambda m: print(m, flush=True))
    if ns.json:
        print(json.dumps(res.as_dict(), indent=2))
        return 0
    for ip in res.live():
        h = res.hosts[ip]
        print(f"  {ip:<15} {h.mac or '-':<17} {'+'.join(h.methods):<40} "
              f"{h.first_round}{'' if h.confirmed else '  (unconfirmed)'}")
    if res.known_unresponsive:
        print("  known but silent: " + ", ".join(
            k["ip"] + (f" (now at {k['now_at']})" if k.get("now_at") else "")
            for k in res.known_unresponsive))
    for m, why in res.methods_skipped.items():
        print(f"  skipped {m}: {why}")
    for note in res.shortfalls() + res.notes:
        print(f"  note: {note}")
    return 0


if __name__ == "__main__":                               # pragma: no cover
    raise SystemExit(_main())
