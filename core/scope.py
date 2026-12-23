# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Authorized scope — the one boundary (Scan Engine L4).

Scope is the maintainer's explicit definition of their lab: one or more
hosts/CIDRs. It is the single boundary for ACTIVE work — every active follow-up
(recon, detect, nse_enum, vhost_enum, pd_scan, cve_verify, …), including hosts
discovered deep in the enrichment loop or via cert-SAN/DNS, must lie inside it.
Fail-closed: anything that cannot be PROVEN in-scope is rejected.

This module is pure and host-reusable:
  * ``parse_scope`` — validate + normalize a string/list into canonical entries:
    addresses, networks, last-octet ranges and host names.
  * ``this_network`` — the "this network" preset: the private subnet(s) the
    appliance is plugged into. A separate lab interface wins over the uplink; VPN
    overlays, point-to-point links, container bridges and the appliance's own
    hotspots never count.
  * ``is_scannable_host`` / ``HostFilter`` — can this address be a machine to record
    or assess at all? (not the appliance, a broadcast or multicast address, …)
  * ``in_scope`` / ``scope_lock_ok_multi`` — fail-closed membership used by the
    trigger guardrails when a run carries an explicit scope list.

Default scope is EMPTY: the maintainer must declare it (the launcher does not
guess). With an empty scope the guardrails fall back to the single launch target
exactly as before — so a run that sets no scope is byte-identical to today.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import subprocess
from typing import Dict, Iterable, List, Optional, Tuple, Union

from core.triggers import AddressFilter, scope_edges, scope_lock_ok

log = logging.getLogger("sentinel.scope")

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$")
# A range within one last octet, as nmap takes it (10.0.0.1-50) or written out
# (10.0.0.1-10.0.0.50). core.orchestrator turns it into the addresses it stands for.
_RANGE_RE = re.compile(r"((?:\d{1,3}\.){3})(\d{1,3})-((?:\d{1,3}\.){3})?(\d{1,3})")
# Digits, dots and hyphens with a dot among them, or hex digits with a colon or a slash.
_ADDRESS_LIKE_RE = re.compile(r"[0-9-]*\.[0-9.-]*|[0-9a-fA-F.]*[:/][0-9a-fA-F:./]*")
_NUMBER_RE = re.compile(r"[0-9]+|0[xX][0-9a-fA-F]+")
_SPLIT_RE = re.compile(r"[,\s]+")


def _short_range(text: str) -> str:
    """A valid last-octet range in its short form; '' for anything else."""
    m = _RANGE_RE.fullmatch(text)
    if m is None or m.group(3) not in (None, m.group(1)):
        return ""
    try:
        first, last = (ipaddress.IPv4Address(m.group(1) + octet) for octet in m.group(2, 4))
    except ValueError:
        return ""
    return f"{first}-{m.group(4)}" if first <= last else ""


def mistyped_address(text: str) -> bool:
    """Was ``text``, which is no valid address, meant as one? True for numbers, dots and
    hyphens (10.0.0.300, 10.0.0.1-300), for hex digits with a colon or a slash, and for an
    IPv4 address with a slip in one part (10.0.0.5b).

    As a host name it would stand for nothing, or for somebody else: a resolver reads
    "10.1" and "0x7f000001" as addresses. Hex digits alone prove nothing: "cafe", "db" and
    "dead.beef" are names."""
    parts = text.split(".")
    numbers = sum(bool(_NUMBER_RE.fullmatch(part)) for part in parts)
    return (bool(_ADDRESS_LIKE_RE.fullmatch(text)) or numbers == len(parts)
            or (len(parts) == 4 and numbers == 3))


def _validate_entry(entry: str) -> str:
    """Validate ONE scope entry as IP / CIDR / last-octet range / hostname; return its
    canonical form. Raises ValueError on anything invalid (fail-closed)."""
    t = (entry or "").strip()
    if not t:
        raise ValueError("empty scope entry")
    try:
        return str(ipaddress.ip_network(t, strict=False))
    except ValueError:
        pass
    address_range = _short_range(t)
    if address_range:
        return address_range
    if mistyped_address(t):
        hint = " (a range is written 10.0.0.1-50, within one last octet)" if "-" in t else ""
        raise ValueError(f"malformed IP/CIDR in scope: {entry!r}{hint}")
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
def unread_limit(scope: Optional[Iterable[str]]) -> str:
    """Why a run with the declared ``scope`` must not start, or "": SENTINEL_SCOPE is set,
    but it names no network or host. The run would then be bounded by its own target only,
    while whoever set it counts on the limit."""
    if scope or not os.environ.get("SENTINEL_SCOPE", "").strip():
        return ""
    return ("SENTINEL_SCOPE is not a list of networks or hosts, so nothing would limit the run "
            "to your lab. Correct it in deploy/sentinel.env.")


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


def connected_networks() -> List[str]:
    """The IPv4 subnets this appliance is directly attached to: on these, a frame's
    MAC address is the sending host's own. [] on any failure."""
    try:
        return [cidr for _iface, cidr in _iface_networks()]
    except Exception:  # noqa: BLE001
        return []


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


# Interfaces that never lead to the network the appliance is plugged into: VPN
# overlays, tunnels, dial-up links and container/VM bridges.
_VIRTUAL_IFACE_RE = re.compile(
    r"^(tailscale|wg|tun|tap|ppp|zt|ipsec|utun|nordlynx|docker|podman|br-|veth|virbr|lx[cd]"
    r"|cni|flannel)", re.IGNORECASE)


def _is_lan(iface: str, cidr: str) -> bool:
    """True for a private subnet on a real network interface. A /31 or /32 is a
    point-to-point link, and 100.64.0.0/10 (carrier NAT, Tailscale) is not private
    address space, so neither describes a LAN."""
    if _VIRTUAL_IFACE_RE.match(iface or ""):
        return False
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    return (net.num_addresses > 2 and net.is_private
            and not (net.is_link_local or net.is_loopback))


def _own_hotspots(config) -> set:
    """The subnets of the hotspots this appliance is running. Whoever joins one is there
    to manage or set up the appliance, not to be assessed. It is running when it is
    switched on and its gateway address is ours: another device can share a connection on
    the very same subnet (NetworkManager's default), and that one is a network to offer."""
    if config is None:
        return set()
    try:
        from core import mgmt_ap, provisioning
        manage, setup = mgmt_ap.load_mgmt_ap(config), provisioning.load_provisioning(config)
        hotspots = [(manage["mgmt_ap_enabled"], manage["mgmt_ap_ip"], manage["mgmt_ap_prefix"]),
                    (setup["provisioning_enabled"], setup["ap_ip"], setup["ap_prefix"])]
        ours = local_ips() if any(on for on, _ip, _prefix in hotspots) else set()
        return {str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
                for on, ip, prefix in hotspots if on and ip in ours}
    except Exception as e:  # noqa: BLE001 — the preset must work without these settings
        log.warning("could not tell the appliance's own hotspots apart: %s", e)
        return set()


def uplink_network() -> str:
    """The /24 around the address the appliance uses towards the internet, "" without one.
    The kernel is only asked for the way there: no packet is sent."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return str(ipaddress.ip_network(f"{s.getsockname()[0]}/24", strict=False))
    except (OSError, ValueError):
        return ""


def this_network(config=None, *, interfaces: Optional[List[Tuple[str, str]]] = None,
                 uplink_iface: Optional[str] = None) -> List[str]:
    """The private subnet(s) the appliance is plugged into.

    A pinned ``config.lab_subnet`` wins. Otherwise a separate lab interface is
    preferred over the uplink; when the appliance has only the one network, that IS
    the lab, so the uplink's own private subnet is offered. A public uplink address
    never is, nor is a hotspot of the appliance's own. ``interfaces`` and
    ``uplink_iface`` are injectable for tests."""
    pin = (getattr(config, "lab_subnet", "") or "").strip() if config is not None else ""
    if pin:
        try:
            return [str(ipaddress.ip_network(pin, strict=False))]
        except ValueError:
            log.warning("lab_subnet pin %r is not a valid network — ignoring", pin)
    nets = interfaces if interfaces is not None else _iface_networks()
    uplink = uplink_iface if uplink_iface is not None else _uplink_iface()
    hotspots = _own_hotspots(config)
    lans = [(iface, cidr) for iface, cidr in nets
            if _is_lan(iface, cidr) and cidr not in hotspots]
    uplink_nets = {cidr for iface, cidr in lans if iface == uplink}
    # A subnet reached over the uplink too (wired and Wi-Fi on one LAN) is no separate lab.
    lab = [cidr for iface, cidr in lans if iface != uplink and cidr not in uplink_nets]
    return list(dict.fromkeys(lab or [cidr for _iface, cidr in lans]))


# --- can this address be a host at all? -------------------------------------
class HostFilter:
    """Decides whether an address may be recorded or assessed as a host.

    ``scope`` None = no membership test; a list (even an empty one) is enforced
    fail-closed. ``private_only`` additionally demands a private address, for a sensor
    that runs without any declared boundary: an internet server it overheard is not
    part of the inventory. ``own`` (the appliance's addresses) and ``networks`` (the
    connected subnets, whose edges are not hosts either) default to this machine's and
    are read once, so build one filter per pass and reuse it."""

    def __init__(self, scope: Optional[Iterable[str]] = None, *,
                 own: Optional[Iterable[str]] = None,
                 networks: Optional[Iterable[str]] = None,
                 private_only: bool = False) -> None:
        self._scope = None if scope is None else [str(s) for s in scope if s]
        self._private_only = private_only
        self._addresses = AddressFilter(
            self._scope or (),
            own_addresses=None if own is None else lambda: own,
            connected_networks=None if networks is None else lambda: networks)
        self._seen: Dict[str, str] = {}

    def problem(self, ip) -> str:
        """Why ``ip`` is not a host to record ('' when it is one): ``not-an-address``,
        ``own-address``, ``not-a-host`` or ``out-of-scope``."""
        text = str(ip or "").strip()
        if text not in self._seen:
            self._seen[text] = self._problem(text)
        return self._seen[text]

    def _problem(self, text: str) -> str:
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            return "not-an-address"
        reason = self._addresses.problem(text)
        if reason:
            return reason.split(":", 1)[0]
        if addr.is_link_local or addr.is_reserved:
            return "not-a-host"
        if self._scope is not None and not scope_lock_ok_multi(text, self._scope)[0]:
            return "out-of-scope"
        if self._private_only and not addr.is_private:
            return "out-of-scope"
        return ""

    def __call__(self, ip) -> bool:
        return not self.problem(ip)


def is_scannable_host(ip: str, scope: Optional[Iterable[str]] = None, *,
                      own: Optional[Iterable[str]] = None,
                      networks: Optional[Iterable[str]] = None) -> bool:
    """True when ``ip`` can be a host to record or scan: a unicast address that is not
    the appliance's own, loopback, link-local, unspecified, multicast, or the network/
    broadcast address of a subnet up to /30 — and, when ``scope`` is given, lies inside
    it. ``scope=[]`` is fail-closed (nothing is in bounds). To test many addresses build
    one :class:`HostFilter` instead."""
    return HostFilter(scope, own=own, networks=networks)(ip)


def recording_boundary(ctx, sensor_scope: str = "") -> List[str]:
    """What a passive sensor may record hosts from: its own scope setting, else the
    run's effective scope, else the launch target. [] = the run declares no boundary."""
    entries = [p for p in _SPLIT_RE.split(str(sensor_scope or "").strip()) if p]
    if entries:
        return entries
    for declared in (getattr(ctx, "scope", None),
                     getattr(getattr(ctx, "config", None), "scope", None)):
        if declared:
            return [str(s) for s in declared if s]
    target = str(getattr(ctx, "target", "") or "").strip()
    try:
        return [str(ipaddress.ip_network(target, strict=False))]
    except ValueError:
        return []


def sensor_filter(ctx, sensor_scope: str = "") -> HostFilter:
    """The :class:`HostFilter` a passive sensor records hosts with (see
    :func:`recording_boundary`)."""
    boundary = recording_boundary(ctx, sensor_scope)
    return HostFilter(boundary or None, private_only=not boundary)


# --- membership (fail-closed) -----------------------------------------------
def in_scope(target: str, scope: Iterable[str]) -> bool:
    """True when ``target`` is provably a host inside one of the scope entries.

    A multicast or unspecified address is no host, nor is a network or broadcast
    address. Those belong to a real network, not to the way a scope is written down: a
    /26 cut out of the connected /24, or a block that a range was split into, begins and
    ends with ordinary hosts (see :func:`core.triggers.scope_edges`)."""
    entries = [s for s in scope if s]
    if not scope_lock_ok_multi(target, entries)[0]:
        return False
    try:
        addr = ipaddress.ip_address(str(target).strip())
    except ValueError:
        return True                       # a hostname, matched as an exact string
    if addr.is_multicast or addr.is_unspecified:
        return False
    # Reading the interfaces costs a subprocess: do it only when the answer hangs on it.
    return addr not in scope_edges(entries) \
        or addr not in scope_edges(entries, connected_networks())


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
