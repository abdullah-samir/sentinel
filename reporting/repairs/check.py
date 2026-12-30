# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A check after a repair: what it has to scan, and what its answer is worth.

:func:`plan` turns one thing to do into a run of the workflow ``recheck``: the present
address of the one device, the few ports it is about, some others that were open before (they
answer the question whether the device is there at all), and only the follow-up checks that
found something. The options are those of the Scan page, so the run goes through the ordinary
engine with all its locks and limits.

:func:`verdict` reads the answer. It has five values and says "repaired" only for what
``proof`` calls proven.
"""
from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from core import hostdisc
from core.device_match import clean_mac
from reporting.repairs import decisions
from reporting.repairs.cases import CHECK, Case, Device, Story, port_text
from reporting.repairs.proof import UNSEEN, Answer, Held, Port
from reporting.repairs.rules import load as load_rules

log = logging.getLogger("sentinel.repairs")

REPAIRED, STILL, UNPROVEN, BACK, UNCHECKED, RUNNING = (
    "repaired", "still_there", "not_proven", "came_back", "not_checked", "running")
CONTROL_PORTS = 4                          # others that were open, to see that it is there
MOST_PORTS = 24
# What each module needs switched on, of the categories of core.enrichment.
_NEEDS = {"red.detect": ("detect",), "red.pd_scan": ("detect",), "red.nse_enum": ("nse",),
          "blue.vuln_match": ("cve_match",),
          "red.cve_verify": ("cve_match", "cve_verify", "exploit_lookup")}
# Rough seconds, for "about a minute": the search and the ports, then each part.
_SECONDS = {"": 25, "every port": 100, "udp": 15, "detect": 15, "nse": 60, "cve_match": 5,
            "cve_verify": 60, "pd": 120}
# The best reason first, when several faults give several.
_REASONS = ("unfinished", "other_device", "which_device", "no_answer", "moved", "wanders",
            "silent", "not_open", "cve_data", "no_version", "no_old_version", "no_detail",
            "not_matched", "not_checked", "address", "overheard", "on_air")


@dataclass
class Plan:
    """One check, ready to be started; or why there can be none."""
    target: str = ""
    ports: List[Port] = field(default_factory=list)
    every_port: bool = False
    options: Dict[str, Any] = field(default_factory=dict)
    seconds: int = 0
    why_not: str = ""                      # a sentence; "" = it can be started
    workflow: str = CHECK


class Verdict(NamedTuple):
    value: str
    why: str = ""                          # a reason of ``proof``
    facts: Dict[str, Any] = {}
    at: str = ""
    run_id: str = ""
    gone: int = 0                          # faults of this thing to do that are proven gone
    left: int = 0


def neighbours() -> Dict[str, str]:
    """Which hardware address the system has noted for each network address. It only reads the
    table that is there; nothing is sent. Never raises."""
    try:
        backend = hostdisc.default_backend()
        return {ip: mac for net in backend.local_networks()
                for ip, mac, state in backend.neigh_show(net.iface)
                if mac and str(state).upper() not in ("FAILED", "INCOMPLETE")}
    except Exception as e:  # noqa: BLE001 — the last known address is used then
        log.debug("the table of neighbours cannot be read: %s", e)
        return {}


def address(device: Device, neighbours: Mapping[str, str] = {},
            wanted: Sequence[str] = ()) -> Tuple[str, str]:
    """``(where the device is now, "")``, or ``("", why it is not known)``. `neighbours`: the
    hardware address behind each network address, as the system knows them at the moment.
    Addresses change; without this look the check would ask somebody else's device. `wanted`:
    of a device with several addresses, those where the faults are, the best first."""
    mine = clean_mac(device.key)
    now = {ip: clean_mac(mac) for ip, mac in neighbours.items() if clean_mac(mac)}
    for ip in wanted:
        if now.get(ip, mine if ip in device.addresses else None) == mine:
            return ip, ""
    if not mine:
        return device.ip, "" if device.ip else "It is not known where this device is."
    if now.get(device.ip) in (mine, None):
        elsewhere = [] if now.get(device.ip) else [ip for ip, m in now.items() if m == mine]
        return (elsewhere or [device.ip])[0], ""
    found = [ip for ip, mac in now.items() if mac == mine]
    if found:
        return found[0], ""
    return "", (f"Another device has the address {device.ip} now, and it is not known where this "
                "one is. An ordinary scan of the network finds it again.")


def _ports_of(case: Case, held: List[Held], ip: str) -> List[Port]:
    """The ports it is about, the other usual ones of such a service, and the control ports.
    `ip`: the address that will be asked."""
    about = [h.port for h in held if h.port]
    seen = max((h.seen for h in held), key=lambda look: (look.ip == ip, look.number), default=None)
    # A fault without a port (a check of the whole device) needs what the device offered.
    whole = any(h.port is None for h in held)
    usual = case.action.usual_ports or load_rules().usual_ports(
        h.seen.open.get(h.port) or {"port": h.port[0]} for h in held if h.port)
    others = sorted((p for p in (seen.open if seen else {}) if p not in about
                     and p[1] == "tcp"), key=lambda p: (p[0] >= 32768, p[0]))
    extra = others if whole and not case.action.usual_ports else others[:CONTROL_PORTS]
    return list(dict.fromkeys([*about, *usual, *extra]))[:MOST_PORTS]


def _spec(ports: List[Port]) -> str:
    """The ports as nmap reads them: "23,80" or "T:23,80,U:161"."""
    tcp = [str(p) for p, proto in ports if proto == "tcp"]
    udp = [str(p) for p, proto in ports if proto == "udp"]
    return ",".join(tcp) if not udp else ",".join(
        ([f"T:{','.join(tcp)}"] if tcp else []) + [f"U:{','.join(udp)}"])


def plan(case: Case, device: Device, *, root: bool, neighbours: Mapping[str, str] = {}) -> Plan:
    """What a check of this thing to do has to scan. `root`: may nmap use raw packets?"""
    if case.action.listen_only:
        return Plan(why_not=case.action.listen_only)
    if not case.open:
        return Plan(why_not="It is repaired already.")
    held = [p.held for i in case.open for p in i.places.values()]
    # One scan asks one address. The other ones get their turn when nothing is left here.
    beside = Counter(h.seen.ip for h in held if h.seen.beside)
    target, unknown = address(device, neighbours, [ip for ip, _n in beside.most_common()])
    if unknown:
        return Plan(why_not=unknown)
    ports = _ports_of(case, held, target)
    udp = any(proto == "udp" for _p, proto in ports)
    if udp and not root:
        if all(h.port and h.port[1] == "udp" for h in held):
            return Plan(why_not="This service answers only to a scan with full rights (root), "
                                "and scans run without them here.")
        ports, udp = [p for p in ports if p[1] == "tcp"], False
    findings = case.reports()
    modules = {str(f.get("module") or "") for f in findings}
    needs = {c for m in modules for c in _NEEDS.get(m, ())}
    if any(str(f.get("type") or "").startswith("nse_") for f in findings):
        needs.add("nse")
    kinds = sorted({k for h in held for k in h.seen.record.nse_categories}) if "nse" in needs \
        else []
    every = any(h.moves and (not h.port or h.port[1] == "tcp") for h in held)
    pd = "red.pd_scan" in modules
    options = {
        "profile": "paranoid", "enabled_categories": sorted(needs), "nse_categories": kinds,
        "nmap_version": "on", "nmap_os": "off", "nmap_preset": "", "nmap_top_ports": 0,
        "nmap_all_ports": every, "nmap_port_spec": "" if every else _spec(ports),
        "nmap_scan_type": ("syn,udp" if udp else ""), "pd_enabled": pd, "alert_enabled": False,
        "baseline_enabled": False,
        "repair": case.id}
    parts = ["", *needs, *(["every port"] if every else []), *(["udp"] if udp else []),
             *(["pd"] if pd else [])]
    return Plan(target, ports, every, options, sum(_SECONDS.get(p, 0) for p in parts))


# --------------------------------------------------------------------------- #
# the verdict
# --------------------------------------------------------------------------- #
def verdict(case: Case, story: Story, data: Optional[dict] = None,
            running: str = "") -> Verdict:
    """What is known about one thing to do. `data`: the decisions (they name its last check).
    `running`: the run that is going on at this moment."""
    gone = sum(i.gone is not None for i in case.items.values())
    left = len(case.open)
    noted = decisions.last_check(data, case) if data else None
    run_id = str((noted or {}).get("run_id") or "")
    if run_id and run_id == running:
        return Verdict(RUNNING, run_id=run_id, gone=gone, left=left)
    if not case.open:
        end = case.periods[-1].until
        return Verdict(REPAIRED, at=end.at, run_id=end.run_id, gone=gone)
    result = story.checks.get((run_id, case.device))
    if result is not None and result.moment.number >= case.first.number:
        again = max((i.last for i in case.open), key=lambda m: m.number)
        if again.number >= result.moment.number:
            return Verdict(STILL, at=again.at, run_id=again.run_id, gone=gone, left=left)
        answer = _reason(case, result)
        return Verdict(UNPROVEN, answer.why, answer.facts, result.moment.at, run_id, gone, left)
    if case.periods[-1].came_back:
        since = case.periods[-1].since
        return Verdict(BACK, at=since.at, run_id=since.run_id, gone=gone, left=left)
    return Verdict(UNCHECKED, at=case.last.at, run_id=case.last.run_id, gone=gone, left=left)


def _reason(case: Case, result) -> Answer:
    """Why the check proves nothing about what is left."""
    if result.broken or not result.finished:
        return Answer("", "unfinished", {"reason": result.broken or "it did not finish"})
    if not result.seen:
        return Answer("", "other_device" if result.other else "no_answer")
    where = (case.action.id, case.subject)
    left = {i.key for i in case.open}
    given = [a for (w, sign), places in result.answers.items() if w == where and sign in left
             for a in places.values() if not a.proven and a.value != UNSEEN]
    return min(given, key=lambda a: _REASONS.index(a.why) if a.why in _REASONS else 99,
               default=Answer("", "not_checked"))

