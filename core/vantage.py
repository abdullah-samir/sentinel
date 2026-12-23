# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which of the hosts in a scan is the appliance itself.

A scanner learns the hardware address of every neighbour from their ARP replies, but
never its own, so in its own scans the appliance is "a host without a MAC". Its address
changes with every network it joins, so over time it shows up as several nameless hosts.

New runs record their own addresses (``stats.network.scanner_ips``). For older ones
:func:`appliance_addresses` works them out from the runs themselves, carefully: calling
someone else's computer "this appliance" would hide a real device, so when it is not
clear the answer is "nobody". :func:`own_addresses` is the answer for one run, which the
network map and the report both use. Pure, no I/O, never raises.
"""
from __future__ import annotations

import ipaddress
from typing import Dict, Iterable, List, Sequence, Tuple

from core.schema import host_assets, is_up

# With this many neighbours whose MAC is known, a missing one is a statement.
_MIN_NEIGHBOURS = 3
# Sources that only overheard a host. They never record a MAC, so its absence means nothing.
_ACTIVE_MARKS = ("services", "discovery", "ports")


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _net(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    return str(ipaddress.ip_network(f"{ip}/{24 if addr.version == 4 else 64}", strict=False))


def is_loopback(ip) -> bool:
    try:
        return ipaddress.ip_address(str(ip).strip()).is_loopback
    except ValueError:
        return False


def recorded(run: dict) -> set:
    """The addresses the run says it was made from (empty for runs before v5)."""
    facts = _dict(_dict(_dict(run).get("stats")).get("network"))
    own = facts.get("scanner_ips")
    return {str(ip).strip() for ip in own if ip} if isinstance(own, (list, tuple, set)) else set()


def _was_scanned(asset: dict) -> bool:
    """An active check answered for it, so its MAC would be known if it had one to show."""
    extra = _dict(asset.get("extra"))
    if not extra.get("observed_by"):
        return bool(asset.get("open_ports") or asset.get("ports") or asset.get("os_guess")
                    or asset.get("device_type"))
    # Recon found it AND something overheard it: recon's own conclusions are there too.
    return bool(asset.get("device_type") or asset.get("os_guess"))


def _candidates(run: dict) -> Dict[str, List[str]]:
    """network -> scanned hosts without a MAC, where their neighbours all have one."""
    with_mac: Dict[str, int] = {}
    without: Dict[str, List[str]] = {}
    for a in host_assets(run):
        if not isinstance(a, dict):
            continue
        ip = str(a.get("ip") or "").strip()
        net = _net(ip)
        if not net or is_loopback(ip):
            continue
        if str(a.get("mac") or "").strip():
            with_mac[net] = with_mac.get(net, 0) + 1
        elif _was_scanned(a):
            without.setdefault(net, []).append(ip)
    return {net: ips for net, ips in without.items() if with_mac.get(net, 0) >= _MIN_NEIGHBOURS}


def appliance_addresses(runs: Sequence[dict], current: Iterable[str] = ()) -> List[set]:
    """For each run (same order) the addresses the appliance had in it. ``current`` are
    the ones it has now; they settle a run in which more than one host could be meant."""
    out: List[set] = []
    unclear: List[tuple] = []
    known = {str(ip).strip() for ip in current or () if ip}
    for pos, run in enumerate(runs):
        own: set = set()
        out.append(own)
        try:
            said = recorded(run)
            own.update(said)
            known |= said
            if said:
                continue
            for ips in _candidates(run).values():
                if len(ips) == 1:
                    own.add(ips[0])
                    known.add(ips[0])
                else:
                    unclear.append((pos, ips))
        except Exception:  # noqa: BLE001 — one odd run must not decide about the others
            continue
    for pos, ips in unclear:
        out[pos].update(ip for ip in ips if ip in known)
    return out


def own_addresses(run: dict, now: Iterable[str] = ()) -> Tuple[set, bool]:
    """The appliance's addresses in one run, and whether the run said so itself. An older
    one did not; then it is the host that :func:`appliance_addresses` recognises, else the
    address the appliance has ``now``, unless another device (one with a hardware address: a
    scanner never learns its own) had it at the time."""
    said = recorded(run)
    if said:
        return said, True
    now = {str(ip).strip() for ip in now or () if ip}
    taken = {str(a.get("ip")).strip() for a in host_assets(run)
             if isinstance(a, dict) and a.get("mac") and (is_up(a) or "alive" not in a)}
    return appliance_addresses([run], now)[0] or now - taken, False
