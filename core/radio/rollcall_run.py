# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Roll call: the two lists out of one run, a saved one or ``ctx.store.to_dict()``, and the
comparison with everything the address book and the own network know.

Like ``rollcall_match.py`` it reads no clock and no file and sends nothing. A run can be old,
cut short or damaged: what is not there is left out.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field, replace
from typing import (Any, Collection, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence,
                    Set, Tuple)

from core import bands, ears_words, vantage
from core.device_match import main_address_first, same_mac
from core.oui import mac_key
from core.radio import protocol
from core.radio.files import number
from core.radio.known import Device, Home, Known
from core.radio.rollcall_match import UNKNOWN, Call, Heard, Host, compare, merge, why
from core.schema import host_assets, is_up, moment, run_networks

# Who heard it, as the scan's modules sign -> the ear, and the step in which it listened. The
# first runs did not sign: there was only the adapter. Any other name is no ear of the run: the
# radio guard notes on hosts what the board knows, and the board is asked by the roll call itself.
EARS = {"airodump-ng": "adapter", "kismet": "kismet", "esp": "board"}
STEPS = {"adapter": "red.wifi_scan", "kismet": "blue.kismet_monitor", "board": "blue.esp_sensor"}
RECON = "red.recon_nmap"
TOOK_MAX = 1e7             # seconds: a damaged file may say anything
CHANNELS = 13              # over which the adapter hopped in a run that does not say it
WHOLE = 28                 # a target of at least this size, for a run that names no own network
SEARCH_S = 100.0           # how long a search for hosts asks, for a run that does not say


@dataclass
class Lists:
    """What one run says about who is there."""
    hosts: List[Host] = field(default_factory=list)          # one per device, without the Pi
    heard: List[Heard] = field(default_factory=list)         # on whatever access point
    taken: Dict[str, str] = field(default_factory=dict)      # address -> MAC ("" = not known)
    shared: Dict[str, int] = field(default_factory=dict)     # MAC -> hosts it answers for
    asked: List[Tuple[float, float]] = field(default_factory=list)       # when it asked for hosts
    ears: Dict[str, Tuple[float, float]] = field(default_factory=dict)   # ear -> when it listened
    aired: Set[str] = field(default_factory=set)             # access points that were heard
    by: Set[str] = field(default_factory=set)                # the ears that heard anything
    bands: Dict[str, str] = field(default_factory=lambda: ears_words.of(None))   # how, on each
    each: Optional[Dict[str, float]] = None                  # band -> seconds on every channel
    nets: list = field(default_factory=list)                 # the networks it asked
    whole: bool = True                                       # ... are the whole own network

    def covers(self, ip: str) -> bool:
        """Did the run ask at this address? A run that names no network is no boundary."""
        try:
            return not self.nets or any(ipaddress.ip_address(ip) in n for n in self.nets)
        except ValueError:
            return False


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def dicts(value: Any) -> List[dict]:
    """The rows of a list that are what they should be; [] for anything else."""
    return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []


def _dbm(value: Any) -> Optional[int]:
    """"-61" -> -61. None for "" and "-1": then only an access point has spoken to it."""
    try:
        return protocol.strength(int(str(value).strip()))
    except ValueError:
        return None


# --------------------------------------------------------------------------- #
# when did the scan ask?
# --------------------------------------------------------------------------- #
def step_time(started: float, steps: Iterable[Mapping], module: str
              ) -> Optional[Tuple[float, float]]:
    """From when to when a step of the run worked. A run keeps only how long each step and its
    follow-ups took, so the times are added up. Right to a few seconds."""
    at = started
    for step in steps:
        took = min(number(step.get("seconds"), 0.0), TOOK_MAX)
        if step.get("module") == module:
            return (at, at + took) if step.get("status") == "ran" and took > 0 else None
        at += took + min(number(step.get("chain_seconds"), 0.0), TOOK_MAX)
    return None


def asked_times(recon: Tuple[float, float], stages: Mapping) -> List[Tuple[float, float]]:
    """When the search for hosts really asked: for a minute and a half at the start of recon,
    and once more at its very end. The hours in between belong to the ports."""
    since, until = recon
    first, late = (number(stages.get(k), 0.0) for k in ("discovery", "late_check"))
    out = [(since, min(until, since + (first if first > 0 else SEARCH_S)))]
    return out + [(max(since, until - late), until)] if late > 0 else out


# --------------------------------------------------------------------------- #
# reading a run
# --------------------------------------------------------------------------- #
def did_answer(asset: Mapping) -> bool:
    """Did this host answer a question? One of which only its calls to everybody were overheard
    is on the network, too, but nobody could check it."""
    if asset.get("open_ports"):
        return True
    found = _dict(asset.get("extra")).get("discovery")
    if isinstance(found, dict):
        return found.get("confirmed") is True
    by = asset.get("discovered_by")                          # a run from before v5
    return not isinstance(by, (list, tuple)) or list(by) != ["passive"]


def _whole(run: Mapping) -> bool:
    """Did the run ask in every network of ours, and not only at one device of it? Only its
    target tells: a declared scope says where it may ask, not where it did."""
    if not run.get("target"):
        return True                                          # a Wi-Fi survey: it asked nobody
    asked = [n for n in run_networks({"target": run["target"]}) if n.version == 4]
    lans, own = _dict(_dict(run.get("stats")).get("network")).get("lans"), []
    for lan in lans if isinstance(lans, list) else ():
        try:
            own.append(ipaddress.IPv4Network(str(lan)))
        except ValueError:
            continue
    return all(any(lan.subnet_of(n) for n in asked) for lan in own) if own \
        else any(n.prefixlen <= WHOLE for n in asked)


def read_run(run: Mapping) -> Lists:
    out = Lists(nets=run_networks(run), whole=_whole(run))
    wifi = _dict(run.get("stats")).get("wifi")
    if isinstance(wifi, dict):
        out.bands, out.each = ears_words.of(wifi), ears_words.each(wifi)
    _read_times(run, out)
    _read_hosts(run, out)
    at: Dict[str, str] = {}                # access point -> its band
    for a in dicts(run.get("assets")):
        _read_radio(a, out, at)
    # A device is on the band of its access point, which may come later in the list.
    out.heard = [replace(h, band=at.get(h.bssid, h.band)) for h in out.heard]
    if "board" in out.by:
        out.bands["2.4"] = ears_words.LISTENED
    return out


def _read_times(run: Mapping, out: Lists) -> None:
    stats, started = _dict(run.get("stats")), moment(run.get("started_at"))
    if started <= 0:
        return
    steps = dicts(stats.get("steps"))
    recon = step_time(started, steps, RECON)
    if recon:
        out.asked = asked_times(recon, _dict(_dict(stats.get("recon")).get("stages")))
    for ear, module in STEPS.items():
        when = step_time(started, steps, module)
        if when:
            out.ears[ear] = when


def _read_hosts(run: Mapping, out: Lists) -> None:
    """One entry for each device: one whose address changed in the middle of the scan has two
    addresses, and a repeater may answer for several devices."""
    own, _said = vantage.own_addresses(run)
    up = {str(a.get("ip")): a for a in host_assets(run)
          if isinstance(a, dict) and is_up(a) and str(a.get("ip")) not in own}
    out.taken = {ip: mac_key(a.get("mac")) for ip, a in up.items()}
    one, several = same_mac(up)
    first = {ip: ips[0] for ips in one for ip in ips}
    answered = {first.get(ip, ip) for ip, a in up.items() if did_answer(a)}
    out.shared = {out.taken[ips[0]]: len(ips) for ips in several}
    for ip in sorted(up, key=lambda ip: main_address_first(ip, up[ip])):
        if first.get(ip, ip) == ip:
            out.hosts.append(Host(out.taken[ip], ip, ip in answered))


def _band(channel: Any) -> str:
    """The band of a channel as it is saved, "2.4" when it is not known."""
    try:
        return bands.band(int(str(channel).split(",")[0])) or "2.4"
    except ValueError:
        return "2.4"


def _read_radio(a: Mapping, out: Lists, at: Dict[str, str]) -> None:
    """What the ears noted on this asset. A device is either a host that is on the air as well,
    or an entry of its own."""
    extra, kind = _dict(a.get("extra")), a.get("kind")
    wifi = _dict(extra.get("wifi"))
    by = EARS.get(str(wifi.get("seen_by") or extra.get("observed_by") or "airodump-ng"))
    if by is None:
        return
    if wifi.get("role") == "client":
        row = a.get("mac"), wifi.get("ap"), wifi.get("ssid"), wifi.get("signal")
    elif kind == "wifi_client":
        row = a.get("mac") or a.get("ip"), extra.get("bssid"), a.get("ssid"), a.get("signal")
    elif wifi.get("role") == "access point" or kind == "wifi_ap":
        bssid = mac_key(wifi.get("ap") or a.get("mac") or a.get("ip"))
        if bssid:
            out.aired.add(bssid)
            out.by.add(by)
            at[bssid] = _band(wifi.get("channel") or a.get("channel"))
        return
    else:
        return
    mac, bssid, ssid, signal = row
    if mac_key(mac):
        dbm, (since, until) = _dbm(signal), out.ears.get(by, (0.0, 0.0))
        out.by.add(by)
        out.heard.append(Heard(mac_key(mac), mac_key(bssid), protocol.text(ssid), dbm, since,
                               until, (by,), dbm is not None,
                               band=_band(wifi.get("channel") or a.get("channel"))))


def listened(lists: Lists) -> Tuple[Dict[str, float], str]:
    """How many seconds the ears of the run spent on an own channel of each band, and which ear
    it was: "board", "adapter", "both", or "" when nobody heard anything at all. The adapters'
    time is less than their steps took, because they hop over all channels. 0 seconds: this run
    does not say how long."""
    board, adapter = "board" in lists.by, bool(lists.by - {"board"})
    took = {ear: until - since for ear, (since, until) in lists.ears.items()}
    alone = took.pop("board", 0.0)
    each = dict(lists.each or {"2.4": sum(took.values()) / CHANNELS, "5": 0.0})
    if not adapter:
        each = dict.fromkeys(each, 0.0)
    each["2.4"] += alone if board else 0.0
    return each, "both" if board and adapter else "board" if board else \
        "adapter" if adapter else ""


# --------------------------------------------------------------------------- #
# comparing
# --------------------------------------------------------------------------- #
def own_points(home: Home) -> FrozenSet[str]:
    """The access points whose devices are ours: never one that only stands beside an own one,
    which is often the router's guest network."""
    return frozenset(b for b in home.points if home.tie(b) in ("own", "through"))


def ours(lists: Lists, bssids: Collection[str]) -> List[Heard]:
    """Everybody on the own access points, and every host of the scan that was heard itself:
    one that was just changing its access point is on the air, too."""
    known = {h.mac for h in lists.hosts if h.mac}
    return [h for h in merge(lists.heard)
            if h.bssid in bssids or (h.itself and h.mac in known)]


def from_table(table: Tuple[List[dict], List[dict]], seconds: float, bssids: Collection[str],
               at: float = 0.0) -> List[Heard]:
    """The rows of ``core.airodump.listen``: the devices on the own access points, and those
    access points themselves. ``at``: when it ended (epoch seconds). Without it nobody can tell
    later how fresh this is, and :func:`settle` will not call anybody "still here"."""
    points, clients = table
    since, out = at - seconds if at else 0.0, []
    where = {mac_key(p.get("bssid")): _band(p.get("channel")) for p in points}
    for p in points:
        bssid = mac_key(p.get("bssid"))
        if bssid in bssids and (p.get("beacons") or _dbm(p.get("signal")) is not None):
            out.append(Heard(bssid, bssid, protocol.text(p.get("essid")), _dbm(p.get("signal")),
                             since, at, ("adapter",), band=where[bssid]))
    for c in clients:
        mac, bssid, dbm = mac_key(c.get("mac")), mac_key(c.get("bssid")), _dbm(c.get("signal"))
        if mac and bssid in bssids:
            out.append(Heard(mac, bssid, "", dbm, since, at, ("adapter",), dbm is not None,
                             band=where.get(bssid, "2.4")))
    return out


def from_rows(rows: Any) -> List[Heard]:
    """What the live part answers to ``heard``, as :class:`Heard` again."""
    out = []
    for r in dicts(rows):
        if mac_key(r.get("mac")):
            ears = r.get("ears") if isinstance(r.get("ears"), (list, tuple)) else ()
            out.append(Heard(
                mac_key(r["mac"]), mac_key(r.get("bssid")), protocol.text(r.get("ssid")),
                protocol.strength(r.get("rssi")), number(r.get("first"), 0.0),
                number(r.get("last"), 0.0), tuple(map(str, ears)), r.get("itself") is True,
                str(r.get("then") or UNKNOWN), number(r.get("quiet")), r.get("proven") is True,
                "5" if r.get("band") == "5" else "2.4"))
    return out


def call_of(heard: Sequence[Heard], lists: Lists, home: Home, known: Known) -> Call:
    """:func:`compare` with everything the base knows."""
    link = home.link
    main = {link.bssid, link.ssid} | {b for b, p in home.points.items()
                                      if p.ssid and p.ssid == link.ssid} if link else set()
    return compare(heard, lists.hosts, bssids=own_points(home), main=main - {""},
                   aired=lists.aired, router=home.router[1], own_radios=home.own,
                   last_ip={d.mac: d.ip for d in known.devices
                            if d.mac and d.ip and d.here is not False},
                   shared=lists.shared)


def reasons(stations: Iterable[Heard], call: Call, lists: Lists, known: Known
            ) -> List[Tuple[Heard, Optional[Device], str]]:
    """Each of them with its entry in the address book and what :func:`why` says. With
    ``[*call.silent, *call.later, *call.hinted]`` these are the rows for ``ask_again``."""
    return [(s, device, why(s, device, lists.taken, lists.covers, call.places.get(s.mac, "")))
            for s in stations for device in (known.exact(s.mac),)]


__all__ = ["Lists", "asked_times", "call_of", "did_answer", "from_rows", "from_table",
           "listened", "ours", "own_points", "read_run", "reasons", "step_time"]
