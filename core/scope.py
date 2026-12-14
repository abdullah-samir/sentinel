# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Authorized scope — the one boundary (Scan Engine L4).

Scope is the maintainer's explicit definition of their lab: one or more
hosts/CIDRs. It is the single boundary for ACTIVE work — every active follow-up
(recon, detect, nse_enum, vhost_enum, pd_scan, cve_verify, …), including hosts
discovered deep in the enrichment loop or via cert-SAN/DNS, must lie inside it.
Fail-closed: anything that cannot be PROVEN in-scope is rejected.

This module is pure and host-reusable:
  * ``parse_scope`` — validate + normalize a string/list into canonical entries.
  * ``this_network`` — the "this network" preset: the LAB interface subnet(s),
    EXCLUDING the uplink's subnet (so a scan never reaches toward the internet).
  * ``in_scope`` / ``scope_lock_ok_multi`` — fail-closed membership used by the
    trigger guardrails when a run carries an explicit scope list.

Default scope is EMPTY: the maintainer must declare it (the launcher does not
guess). With an empty scope the guardrails fall back to the single launch target
exactly as before — so a run that sets no scope is byte-identical to today.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import subprocess
from typing import Iterable, List, Optional, Tuple, Union

from core.triggers import scope_lock_ok

log = logging.getLogger("sentinel.scope")

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$")
_IPISH_RE = re.compile(r"^[0-9a-fA-F:.\/]+$")
_SPLIT_RE = re.compile(r"[,\s]+")


def _validate_entry(entry: str) -> str:
    """Validate ONE scope entry as IP / CIDR / hostname; return canonical form.
    Raises ValueError on anything invalid (fail-closed)."""
    t = (entry or "").strip()
    if not t:
        raise ValueError("empty scope entry")
    try:
        return str(ipaddress.ip_network(t, strict=False))
    except ValueError:
        pass
    if _IPISH_RE.match(t):
        raise ValueError(f"malformed IP/CIDR in scope: {entry!r}")
    if _HOSTNAME_RE.match(t):
        return t
    raise ValueError(f"invalid scope entry (not an IP/CIDR or hostname): {entry!r}")


def parse_scope(value: Union[str, Iterable[str], None]) -> List[str]:
    """Parse a scope value (comma/space/newline-separated string, or an iterable)
    into a deduped, validated list of canonical entries. Empty input -> []."""
    if value is None:
        return []
    if isinstance(value, str):
        raw = [p for p in _SPLIT_RE.split(value.strip()) if p]
    else:
        raw: List[str] = []
        for item in value:
            raw.extend(p for p in _SPLIT_RE.split(str(item).strip()) if p)
    out: List[str] = []
    seen = set()
    for entry in raw:
        canon = _validate_entry(entry)
        if canon not in seen:
            seen.add(canon)
            out.append(canon)
    return out


# --- "this network" preset --------------------------------------------------
def _iface_networks() -> List[Tuple[str, str]]:
    """[(iface, cidr)] for each IPv4 address on the host (loopback excluded).
    Module-level so tests monkeypatch it without a real host."""
    out: List[Tuple[str, str]] = []
    try:
        p = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True,
                           text=True, timeout=5, check=False)
    except Exception:  # noqa: BLE001
        return out
    for line in (p.stdout or "").splitlines():
        parts = line.split()
        # "<idx>: <iface> inet <ip>/<prefix> ..."
        if len(parts) >= 4 and parts[2] == "inet":
            iface, cidr = parts[1], parts[3]
            if iface == "lo":
                continue
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            out.append((iface, str(net)))
    return out


def local_ips() -> set:
    """This appliance's own interface IP addresses (IPv4 + IPv6), so recon/NSE never
    scan or enumerate the scanner itself. Loopback excluded. Empty set on any failure
    (fail-open: a detection miss must never drop real hosts). Module-level so tests
    monkeypatch it without a real host."""
    out: set = set()
    for fam in ("-4", "-6"):
        try:
            p = subprocess.run(["ip", "-o", fam, "addr", "show"], capture_output=True,
                               text=True, timeout=5, check=False)
        except Exception:  # noqa: BLE001
            continue
        for line in (p.stdout or "").splitlines():
            parts = line.split()
            # "<idx>: <iface> inet <ip>/<prefix> ..."
            if len(parts) >= 4 and parts[2] in ("inet", "inet6"):
                if parts[1] == "lo":
                    continue
                addr = parts[3].split("/")[0].split("%")[0].strip()
                if addr and not addr.startswith("127.") and addr != "::1":
                    out.add(addr)
    return out


def _uplink_iface() -> str:
    from core.state import default_route_iface, ssh_iface
    return (default_route_iface() or "") or (ssh_iface() or "")


def this_network(config=None, *, interfaces: Optional[List[Tuple[str, str]]] = None,
                 uplink_iface: Optional[str] = None) -> List[str]:
    """The LAB subnet(s): every connected IPv4 network EXCEPT the uplink's.

    A pinned ``config.lab_subnet`` wins when set. ``interfaces`` and
    ``uplink_iface`` are injectable for tests."""
    pin = (getattr(config, "lab_subnet", "") or "").strip() if config is not None else ""
    if pin:
        try:
            return [str(ipaddress.ip_network(pin, strict=False))]
        except ValueError:
            log.warning("lab_subnet pin %r is not a valid network — ignoring", pin)
    nets = interfaces if interfaces is not None else _iface_networks()
    uplink = uplink_iface if uplink_iface is not None else _uplink_iface()
    out: List[str] = []
    seen = set()
    for iface, cidr in nets:
        if iface == uplink:
            continue                      # never the internet-facing subnet
        if cidr not in seen:
            seen.add(cidr)
            out.append(cidr)
    return out


# --- membership (fail-closed) -----------------------------------------------
def in_scope(target: str, scope: Iterable[str]) -> bool:
    ok, _ = scope_lock_ok_multi(target, list(scope))
    return ok


def scope_lock_ok_multi(task_target: str, scope: List[str]) -> Tuple[bool, str]:
    """Fail-closed scope-lock against a LIST: allow when the task target is
    provably inside ANY scope entry. Empty scope -> reject (nothing is in bounds).
    Reuses the single-entry proof so the semantics match exactly."""
    scope = [s for s in (scope or []) if s]
    if not scope:
        return (False, "scope-lock: no scope declared (fail-closed)")
    if not (task_target or "").strip():
        return (False, "scope-lock: empty task target (fail-closed)")
    for entry in scope:
        ok, _ = scope_lock_ok(task_target, entry)
        if ok:
            return (True, "")
    return (False, f"scope-lock: {task_target} outside declared scope {scope}")
