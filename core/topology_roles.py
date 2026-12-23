# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who is the router and who is the appliance: one answer for every network map.

Pure, dependency-free, deterministic. Turns a run's asset records into L3 host rows
tagged with a ``role`` and a /24 ``subnet`` label. :func:`pick_gateway` is the rule of
the report's map (``reporting.topology``) as well, so the dashboard page and the PDF
report never disagree (a test compares them):

* ``core``     — the Sentinel appliance itself (its IP is in ``scanner_ips``).
* ``gateway``  — the one first hop: the address the run recorded as its way out; when it
  recorded none, the host that most clearly identified itself as a router; else the .1 of
  the scanned network, when a host holds it. Those two are a conclusion or a guess.
* ``endpoint`` — every other discovered host.

MAC-only Wi-Fi rows and anything that is not a valid IPv4 host are dropped (a
topology is an L3 view). Output is sorted by IP, so a given run always renders
the same map.
"""
from __future__ import annotations

import ipaddress
from collections import Counter
from typing import Iterable, List, Optional, Tuple

# device_type keywords that mark a host as the gateway/router (first match wins).
# Kept here as the single source of truth; reporting.topology imports it.
GW_WORDS = ("router", "gateway", "access point", "wap")
_CONFIDENCE = {"high": 0, "medium": 1, "": 1, "low": 2}


def _attr(obj, key, default=None):
    """Read ``key`` from a dict OR a dataclass/obj (run JSON gives dicts; a live
    Store gives Asset objects)."""
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _ipv4(s) -> Optional[ipaddress.IPv4Address]:
    try:
        return ipaddress.IPv4Address(str(s).strip())
    except ValueError:
        return None


def _network(s) -> Optional[ipaddress.IPv4Network]:
    try:
        return ipaddress.IPv4Network(str(s).strip(), strict=False)
    except ValueError:
        return None


def slash24(ip) -> str:
    """The /24 label for an IPv4 address (e.g. '10.77.1.0/24'), or '' if not IPv4.
    A grouping key for the UI, NOT a measured next hop."""
    a = _ipv4(ip)
    return "" if a is None else str(_network(f"{a}/24"))


def is_gateway_type(device_type: str) -> bool:
    dt = str(device_type or "").lower()
    return any(w in dt for w in GW_WORDS)


def host_rows(assets) -> List[dict]:
    """One row per IPv4 asset, in address order, without a role yet."""
    rows: List[dict] = []
    for a in assets or []:
        addr = _ipv4(_attr(a, "ip", "") or "")
        if addr is None:
            continue                      # drop MAC-only Wi-Fi rows / non-IPv4
        ports = _attr(a, "open_ports", [])
        rows.append({
            "ip": str(addr),
            "vendor": str(_attr(a, "vendor", "") or ""),
            "hostname": str(_attr(a, "hostname", "") or ""),
            "mac": str(_attr(a, "mac", "") or ""),
            "device_type": str(_attr(a, "device_type", "") or ""),
            "device_confidence": str(_attr(a, "device_confidence", "") or "").lower(),
            "open_ports": list(ports) if isinstance(ports, (list, tuple, set)) else [],
            "subnet": slash24(addr),
        })
    rows.sort(key=lambda r: int(_ipv4(r["ip"])))
    return rows


def primary_network(ips: Iterable, target: str = "",
                    scope: Iterable = ()) -> Optional[ipaddress.IPv4Network]:
    """The network a map is about: the run's target when that is one network (a single
    host stands for its /24), else the /24 that most of the hosts are in."""
    net = _network(target)
    if net is not None:
        return _network(slash24(net.network_address)) if net.prefixlen >= 31 else net
    counts = Counter(s for s in map(slash24, ips) if s)
    declared = {_network(s) for s in scope or ()}

    def order(name: str) -> tuple:
        n = _network(name)
        return (-counts[name], n not in declared, not n.network_address.is_private,
                int(n.network_address))
    return _network(min(counts, key=order)) if counts else None


def pick_gateway(rows: List[dict], primary: Optional[ipaddress.IPv4Network],
                 gateway_ip: str = "") -> Tuple[Optional[dict], str]:
    """``(row, how)``: the router among ``rows`` and how it is known: ``"known"`` (the
    run recorded this address as its way out), ``"type"`` (it identified itself),
    ``"weak-type"`` (it may be one) or ``"dot1"`` (only its address suggests it).
    ``(None, "")`` when nothing points to one, or when the recorded one is in this network
    but not among the rows: then nobody else is it. The last two kinds are guesses; whoever
    shows them must say so."""
    if primary is None:
        return None, ""
    here = sorted((r for r in rows if _ipv4(r["ip"]) in primary),
                  key=lambda r: int(_ipv4(r["ip"])))
    for r in here:
        if gateway_ip and r["ip"] == gateway_ip:
            return r, "known"
    recorded = _ipv4(gateway_ip)
    if recorded is not None and recorded in primary:
        return None, ""
    routers = [r for r in here if is_gateway_type(r["device_type"])]
    if routers:
        def rank(r: dict) -> tuple:
            typ, addr = r["device_type"].lower(), int(_ipv4(r["ip"]))
            return (_CONFIDENCE.get(r["device_confidence"], 1),
                    0 if ("router" in typ or "gateway" in typ) else 1,     # an AP last
                    0 if addr & 0xFF in (1, 254) else 1, addr)
        best = min(routers, key=rank)
        return best, "weak-type" if best["device_confidence"] == "low" else "type"
    # The .1 convention only means something when the network really has a ".1" first
    # address (a /25 starting at .128 does not).
    dot1 = int(primary.network_address) + 1
    if dot1 & 0xFF == 1:
        for r in here:
            if int(_ipv4(r["ip"])) == dot1:
                return r, "dot1"
    return None, ""


def topology_hosts(assets, scanner_ips=frozenset(), *, target: str = "",
                   scope: Iterable = (), gateway_ip: str = "") -> List[dict]:
    """Per-host rows for a topology view, each with ip/vendor/hostname/mac/device_type/
    device_confidence/open_ports/subnet/role. Deterministic (sorted by IP). One host is
    tagged ``gateway``; appliance IPs are ``core``; the rest ``endpoint``."""
    own = frozenset(scanner_ips or ())
    rows = host_rows(assets)
    gateway, _how = pick_gateway(
        rows, primary_network([r["ip"] for r in rows], target, scope), gateway_ip)
    for r in rows:
        r["role"] = "core" if r["ip"] in own else "gateway" if r is gateway else "endpoint"
    return rows
