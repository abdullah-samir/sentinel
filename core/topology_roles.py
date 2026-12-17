# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Shared network-role derivation for the topology views.

Pure, dependency-free, deterministic. Turns a run's asset records into L3 host
rows tagged with a ``role`` (core | gateway | endpoint) and a /24 ``subnet``
label, using the SAME gateway heuristic the report map (``reporting.topology``)
uses so the dashboard page and the PDF report never disagree:

* ``core``     — the Sentinel appliance itself (its IP is in ``scanner_ips``).
* ``gateway``  — the one first-hop: the lowest-IP host whose ``device_type`` reads
  router-ish (:data:`GW_WORDS`); else the dominant /24's ``.1`` when present.
* ``endpoint`` — every other discovered host.

MAC-only Wi-Fi rows and anything that is not a valid IPv4 host are dropped (a
topology is an L3 view). Output is sorted by IP, so a given run always renders
the same map.
"""
from __future__ import annotations

import ipaddress
from collections import Counter
from typing import List, Optional

# device_type keywords that mark a host as the gateway/router (first match wins).
# Kept here as the single source of truth; reporting.topology imports it.
GW_WORDS = ("router", "gateway", "access point", "wap")


def _attr(obj, key, default=None):
    """Read ``key`` from a dict OR a dataclass/obj (run JSON gives dicts; a live
    Store gives Asset objects)."""
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _ipv4(s) -> Optional[ipaddress.IPv4Address]:
    try:
        return ipaddress.IPv4Address(str(s).strip())
    except Exception:  # noqa: BLE001
        return None


def slash24(ip) -> str:
    """The /24 label for an IPv4 address (e.g. '10.10.1.0/24'), or '' if not IPv4.
    A grouping key for the UI, NOT a measured next hop."""
    a = _ipv4(ip)
    if a is None:
        return ""
    return str(ipaddress.ip_network(f"{a}/24", strict=False))


def is_gateway_type(device_type: str) -> bool:
    dt = (device_type or "").lower()
    return any(w in dt for w in GW_WORDS)


def topology_hosts(assets, scanner_ips=frozenset()) -> List[dict]:
    """Per-host rows for a topology view, each with ip/vendor/hostname/mac/
    device_type/open_ports/subnet/role. Deterministic (sorted by IP). One host is
    tagged ``gateway``; appliance IPs are ``core``; the rest ``endpoint``."""
    scanner_ips = frozenset(scanner_ips or ())
    rows: List[dict] = []
    for a in assets or []:
        ip = str(_attr(a, "ip", "") or "").strip()
        addr = _ipv4(ip)
        if addr is None:
            continue                      # drop MAC-only Wi-Fi rows / non-IPv4
        ports = _attr(a, "open_ports", []) or []
        rows.append({
            "ip": ip,
            "_sort": int(addr),
            "vendor": str(_attr(a, "vendor", "") or ""),
            "hostname": str(_attr(a, "hostname", "") or ""),
            "mac": str(_attr(a, "mac", "") or ""),
            "device_type": str(_attr(a, "device_type", "") or ""),
            "open_ports": [p for p in ports],
            "subnet": slash24(ip),
        })
    rows.sort(key=lambda r: r["_sort"])

    gw_ip = _pick_gateway(rows)
    for r in rows:
        if r["ip"] in scanner_ips:
            r["role"] = "core"
        elif r["ip"] == gw_ip:
            r["role"] = "gateway"
        else:
            r["role"] = "endpoint"
        del r["_sort"]
    return rows


def _pick_gateway(rows: List[dict]) -> Optional[str]:
    """The single gateway IP: the lowest-IP router-ish host, else the dominant
    /24's .1 if a host holds it. ``rows`` must already be IP-sorted."""
    for r in rows:
        if is_gateway_type(r["device_type"]):
            return r["ip"]
    subs = Counter(r["subnet"] for r in rows if r["subnet"])
    if not subs:
        return None
    dominant = subs.most_common(1)[0][0]
    try:
        dot1 = str(ipaddress.ip_network(dominant).network_address + 1)
    except Exception:  # noqa: BLE001
        return None
    return dot1 if any(r["ip"] == dot1 for r in rows) else None
