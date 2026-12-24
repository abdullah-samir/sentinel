# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which of the hosts seen in many scans are the same device.

A device is known by its hardware address (MAC); its network address changes with the
DHCP lease. Two kinds of sighting have no usable MAC and are matched by address:

* the scan recorded none (no root rights, a routed network, the appliance itself). It
  belongs to the device that held the address nearest in time, unless the same scan shows
  that device somewhere else; failing that, to the one device with the same name;
* the MAC speaks for several devices, as with a Wi-Fi repeater that puts its own on
  everything behind it. One device can answer at two addresses in one scan too (its lease
  changed half way, or it has IPv6 as well), so that alone proves nothing: what the two
  addresses said has to disagree.

Pure, no I/O, never raises on odd data.
"""
from __future__ import annotations

import ipaddress
import math
from bisect import bisect_left
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Collection, Dict, List, Sequence, Tuple

from core.device_kinds import certainty, kind_of
from core.hostdisc import norm_mac
from core.schema import NO_TIME as UNKNOWN_TIME
from core.schema import host_assets, host_counts, is_up

SELF = "self"                    # the key of the appliance, which never sees its own MAC
_CLIENT_PORTS_FROM = 32768       # overheard numbers up here belong to a connection, not a service
_NO_NAMES = {"localhost", "unknown", "none", "null", "host", "workgroup"}


@dataclass
class Sighting:
    """One host in one scan."""
    run: int                     # which scan (any number that is its own)
    when: float                  # seconds, UNKNOWN_TIME when the scan does not say
    ip: str
    mac: str = ""
    own: bool = False            # one of the appliance's own addresses
    asset: dict = field(default_factory=dict)


def clean_ip(value) -> str:
    """One spelling per address ("FE80::0:1" -> "fe80::1"); other text as it is."""
    return _one_spelling(str(value if value is not None else "").strip())


@lru_cache(maxsize=4096)                 # the same few addresses in every scan
def _one_spelling(text: str) -> str:
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text


def clean_mac(value) -> str:
    """"AA-BB-CC-00-11-22" -> "aa:bb:cc:00:11:22"; "" for what is no device's address."""
    return norm_mac(value)


def _family(ip: str) -> int:
    return 6 if ":" in ip else 4


def _list(v) -> list:
    return list(v) if isinstance(v, (list, tuple, set)) else []


def _names(asset: dict) -> Dict[str, set]:
    """source -> what it calls the host. Names from different sources differ for one
    device too (its own "Hall lamp", the router's "ESP-1A2B3C")."""
    extra = asset.get("extra")
    identity = extra.get("identity") if isinstance(extra, dict) else None
    out: Dict[str, set] = {}
    for n in _list(identity.get("names") if isinstance(identity, dict) else None):
        if isinstance(n, dict) and n.get("name"):
            out.setdefault(str(n.get("source") or ""), set()).add(_plain(n["name"]))
    if not out and asset.get("hostname"):
        out["hostname"] = {_plain(asset["hostname"])}
    return out


def _plain(name) -> str:
    return str(name).strip().lower().split(".")[0]


def _own_names(asset: dict) -> set:
    """Everything the host is called, without what any device may be called."""
    names = set().union(*_names(asset).values())
    if asset.get("hostname"):
        names.add(_plain(asset["hostname"]))
    return {n for n in names if len(n) > 2 and n not in _NO_NAMES and not n.isdigit()}


def _tcp_ports(asset: dict) -> set:
    listed = [p for p in _list(asset.get("ports")) if isinstance(p, dict)]
    numbers = [p.get("port") for p in listed if str(p.get("proto") or "tcp").lower() == "tcp"
               and str(p.get("state") or "open").lower() == "open"] \
        if listed else _list(asset.get("open_ports"))
    return {n for n in numbers if isinstance(n, int) and 0 < n < _CLIENT_PORTS_FROM}


def _says_other(a: dict, b: dict) -> bool:
    """One source gives the two hosts different names, or both showed what kind of device
    they are and the kinds differ."""
    names, others = _names(a), _names(b)
    if any(not names[source] & others[source] for source in names.keys() & others.keys()):
        return True
    return all(certainty(x.get("device_type"), x.get("device_reasoning")) == 2 for x in (a, b)) \
        and kind_of(a.get("device_type")) != kind_of(b.get("device_type"))


def contradict(a: dict, b: dict) -> bool:
    """Do two hosts of ONE scan have to be different devices? They say so, or each has a
    service that the other lacks."""
    here, there = _tcp_ports(a), _tcp_ports(b)
    return _says_other(a, b) or bool(here - there and there - here)


def shared_macs(sightings: Sequence[Sighting]) -> set:
    """MACs that speak for several devices, judged by the IPv4 addresses they had within
    ONE scan. Three or more are never one device's changing lease."""
    groups: Dict[tuple, Dict[str, Sighting]] = {}
    for s in sightings:
        if s.mac and _family(s.ip) == 4:
            groups.setdefault((s.run, s.mac), {})[s.ip] = s
    shared = set()
    for (_run, mac), at in groups.items():
        if len(at) > 2 or (len(at) == 2 and contradict(*(s.asset for s in at.values()))):
            shared.add(mac)
    return shared


def main_address_first(ip: str, asset: dict) -> tuple:
    """Sorts the addresses one device had within ONE scan: the one where it showed open
    ports, else the one it was found at last. IPv4 goes before IPv6."""
    extra = asset.get("extra")
    found = extra.get("discovery") if isinstance(extra, dict) else None
    when = found.get("first_seen_s") if isinstance(found, dict) else None
    return (not asset.get("open_ports"), _family(ip),
            -when if isinstance(when, (int, float)) else 0.0)


def addresses_by_mac(hosts: Dict[str, dict]) -> Dict[str, List[str]]:
    """MAC -> the addresses it had in one scan (`hosts`: address -> asset), the main one
    first. Whether they are one device is for :func:`shared_macs` to say."""
    out: Dict[str, List[str]] = {}
    for ip in sorted(hosts, key=lambda ip: main_address_first(ip, hosts[ip])):
        mac = clean_mac(hosts[ip].get("mac"))
        if mac:
            out.setdefault(mac, []).append(ip)
    return out


def same_mac(hosts: Dict[str, dict]) -> Tuple[List[List[str]], List[List[str]]]:
    """The addresses of one scan that have a MAC in common: ``(those of one device each,
    those behind which there may be several)``, a repeater's for example."""
    groups = {mac: ips for mac, ips in addresses_by_mac(hosts).items() if len(ips) > 1}
    shared = shared_macs([Sighting(0, UNKNOWN_TIME, ip, mac, asset=hosts[ip])
                          for mac, ips in groups.items() for ip in ips])
    return ([ips for mac, ips in groups.items() if mac not in shared],
            [ips for mac, ips in groups.items() if mac in shared])


def device_count(run: dict) -> int:
    """How many devices the hosts of a saved run are. ``hosts_up`` counts addresses, and a
    device whose lease changed during the scan answered at two."""
    up = {str(a.get("ip")): a for a in host_assets(run) if isinstance(a, dict) and is_up(a)}
    hosts_up = host_counts(run)["hosts_up"]
    if len(up) != hosts_up:
        return hosts_up                    # an old run that only stored the number
    return hosts_up - sum(len(ips) - 1 for ips in same_mac(up)[0])


def _nearest(sightings: Sequence[Sighting], held: List[int], when: float) -> tuple:
    """``(distance, index)`` of the one of the `held` sightings (oldest first) that is
    nearest in time to `when`, the later of two."""
    i = 0 if when == UNKNOWN_TIME else bisect_left(held, when, key=lambda n: sightings[n].when)
    distance, _later, n = min((_apart(sightings[n].when, when), -sightings[n].when, n)
                              for n in (held[j] for j in (i - 1, i) if 0 <= j < len(held)))
    return distance, n


def _apart(a: float, b: float) -> float:
    return math.inf if UNKNOWN_TIME in (a, b) else abs(a - b)


def assign(sightings: Sequence[Sighting], own_known: Collection[int] = ()) -> List[str]:
    """The key of the device behind every sighting, in the same order: :data:`SELF`, a MAC,
    or the address where nothing better is known. `own_known`: the scans that recorded the
    appliance's own addresses, so that any other address in them is somebody else's. In the
    others it was only worked out, and may have changed during the scan."""
    shared = shared_macs(sightings)
    keys = [SELF if s.own else "" if s.mac in shared else s.mac for s in sightings]

    held: Dict[str, Dict[str, List[int]]] = {}         # address -> device -> its sightings
    seen_at: Dict[tuple, set] = {}                     # (scan, device, IPv4/6) -> addresses
    for i in sorted(range(len(sightings)), key=lambda n: sightings[n].when):
        s, key = sightings[i], keys[i]
        if key:
            held.setdefault(s.ip, {}).setdefault(key, []).append(i)
            seen_at.setdefault((s.run, key, _family(s.ip)), set()).add(s.ip)

    def settle(claims: List[tuple]) -> None:
        """The best founded claims first: a device is at one address per scan only."""
        for _distance_, key, _ip_, i in sorted(claims):
            s = sightings[i]
            places = seen_at.setdefault((s.run, key, _family(s.ip)), set())
            if not keys[i] and (key == SELF or places <= {s.ip}):
                keys[i] = key
                places.add(s.ip)

    def open_ones():                                   # neither known nor behind a repeater
        return ((i, s) for i, s in enumerate(sightings) if not keys[i] and not s.mac)

    claims = []
    for i, s in open_ones():
        for key, there in held.get(s.ip, {}).items():
            distance, n = _nearest(sightings, there, s.when)
            if (key != SELF or s.run not in own_known) \
                    and not _says_other(s.asset, sightings[n].asset):
                claims.append((distance, key, s.ip, i))
    settle(claims)
    if any(True for _ in open_ones()):
        owners = _by_name(sightings, keys)
        settle([(0.0, owners[name], s.ip, i) for i, s in open_ones()
                for name in sorted(_own_names(s.asset)) if name in owners])
    return [key or s.ip for key, s in zip(keys, sightings)]


def _by_name(sightings: Sequence[Sighting], keys: Sequence[str]) -> Dict[str, str]:
    """name -> the one device that goes by it. A name two hosts had in one scan, or two
    devices ever had, names nobody."""
    bearers: Dict[str, set] = {}
    in_scan: Dict[tuple, set] = {}
    for s, key in zip(sightings, keys):
        for name in _own_names(s.asset):
            if key and key != SELF:
                bearers.setdefault(name, set()).add(key)
            in_scan.setdefault((s.run, name), set()).add(key or s.ip)
    crowded = {name for (_run, name), hosts in in_scan.items() if len(hosts) > 1}
    return {name: next(iter(who)) for name, who in bearers.items()
            if len(who) == 1 and name not in crowded}
