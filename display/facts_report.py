# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What a scan has found, for the pages Results, Devices and Changes: its findings as issues,
its devices, and what is different from the scan before.

Nothing is judged here. Grade, counts, advice, names and comparison come from the functions
and records that the report and the dashboard use. What is done here is making it fit: one
line for one thing, however many findings, ports or devices it was found on.

A result file can be megabytes, so each is read once and only what the panel shows is kept.
"""
from __future__ import annotations

import logging
import re
from dataclasses import replace
from datetime import timezone
from itertools import islice
from pathlib import Path
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from core import device_names
from core.baseline import finding_key, open_services
from core.device_kinds import ROUTERS, judge, maker, short_name, system_name, wording
from core.device_match import clean_mac, same_mac
from core.findings import finding_class, finding_tags, is_about_this_network
from core.radio import KEYS, protocol, record
from core.radio.words import needs_look
from core.schema import (SEVERITY_RANK, coerce_severity, host_assets, is_recheck, is_up,
                         run_networks, valid_run_id)
from core.vantage import own_addresses
from dashboard.asset_view import service_word
from display.facts import Facts, Source, _count, _runs, _time, summary
from display.model import (Change, Changes, Device, FirstThing, Issue, Port, RadioNote,
                           Receipt, Report)
from display.words import few
from reporting import receipt, risk
from reporting.receipt import words as sent
from reporting.receipt.read import NONE as NO_RECEIPT
from reporting.receipt.read import PARTLY
from reporting.repairs import report as repairs
from reporting.history import earlier_runs, parse_result
from reporting.remediation import remediation_for, split_remediation
from reporting.topology import GUESSES, find_router, known_facts

log = logging.getLogger("sentinel.panel.facts")

ISSUES = 30                     # the most that are kept of a scan; how many more there are is said
LOOK_BACK = 50                  # result files that are looked through for one with devices
OLDER = 25                      # earlier scans that are looked through for what is solved
LONG = 260                      # letters of an explanation: a screen and a half
NOTED = 12                      # lines that are kept of what one radio feature has noted
RECORD = 180                    # ... of what a CVE record says, which is written for experts

NO_EARLIER = "There is no earlier scan of the same kind and target to compare it with."
SWITCHED_OFF = "Comparing scans is switched off in the settings."
CUT_OFF = "It ended early, so it was not compared with an earlier scan."
ON_CLIENTS = "Attackers use it, but against client programs, not against a service like this."


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value) -> list:
    return list(value) if isinstance(value, (list, tuple)) else []


def _findings(run: dict) -> List[dict]:
    return [{**f, "type": str(f.get("type") or ""), "tags": _list(f.get("tags"))}
            for f in _list(run.get("findings")) if isinstance(f, dict)]


def _rank(f: dict) -> int:
    return SEVERITY_RANK[coerce_severity(f.get("severity"))]


def _plural(n: int, one: str, many: str = "") -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def _listing(items: Sequence[str], limit: int) -> str:
    left = len(items) - limit
    return ", ".join(items[:limit]) + (f" and {left} more" if left > 0 else "")


def _cut(text: str, limit: int = LONG) -> str:
    """``text`` on one line, ended after a sentence if one ends in its second half."""
    text = " ".join(str(text).split())
    if len(text) <= limit:
        return text
    end = text.rfind(". ", limit // 2, limit)
    return text[:end + 1] if end > 0 else text[:limit].rsplit(" ", 1)[0].rstrip(" ,;:") + "…"


# --------------------------------------------------------------------------- #
# who is who
# --------------------------------------------------------------------------- #
class Who:
    """The devices of one scan, and what to call them. ``names``: core.device_names."""

    def __init__(self, run: dict, names: Dict[str, str]) -> None:
        self.hosts = {str(a["ip"]): a for a in host_assets(run)
                      if isinstance(a, dict) and is_up(a)}
        # a device whose address changed during the scan answered at two
        self.main = {ip: ips[0] for ips in same_mac(self.hosts)[0] for ip in ips}
        gateway, own = known_facts(_dict(run.get("stats")))
        self.own = own or own_addresses(run)[0]
        self.router, self.router_how = find_router(run, gateway)
        shared = device_names.shared_in(self.hosts)
        self.keys = {ip: device_names.key_of(ip, a, ip in self.own, shared)
                     for ip, a in self.hosts.items()}
        self.names = names
        self.owner = risk.wifi_owner(run)
        self._by_mac = {mac: self.main.get(ip, ip) for ip, a in self.hosts.items()
                        if (mac := clean_mac(a.get("mac"))) and mac not in shared}
        # The hotspot of an own device is called after the device: anybody can send its name.
        self._radios = {str(a.get("mac") or a.get("ip") or "").lower(): called
                        for a in _list(run.get("assets")) if isinstance(a, dict)
                        and (called := protocol.text(_dict(a.get("extra")).get("hotspot_of"), 64)
                             or str(a.get("ssid") or ""))}

    def name(self, ip: str) -> str:
        """The owner's name for the device, else its own, "" when it has none."""
        asset = self.hosts.get(ip)
        if asset is None:
            return ""
        given = self.names.get(self.keys[ip])
        if given or ip in self.own:
            return given or "This appliance"
        extra = _dict(asset.get("extra"))
        said = [n.get("name") if isinstance(n, dict) else n for part in ("identity", "passive")
                for n in _list(_dict(extra.get(part)).get("names"))]
        return short_name(asset.get("hostname") or next(filter(None, said), ""))

    def called(self, ip: str) -> str:
        return self.name(ip) or ip

    def place(self, f: dict) -> Tuple[str, str]:
        """``(address, what to call it)`` of what a finding is about. The address is "" for
        what has none: a Wi-Fi network, or the scan as a whole."""
        target = self.owner(f) or str(f.get("target") or "").strip()
        ip = self.main.get(target, target)
        if ip not in self.hosts:
            ip = self._by_mac.get(clean_mac(target), ip)
        if ip in self.hosts or risk.ip_sort_key(ip)[0] == 0:
            return ip, self.called(ip)
        return "", self._radios.get(target.lower(), "" if target.startswith("(") else target)


# --------------------------------------------------------------------------- #
# issues: what was found, one line for one thing
# --------------------------------------------------------------------------- #
_SOFTWARE = re.compile(r"CVE-[\d-]+(?: \[KEV\])? — (.+?)(?: \(\d+/\w+\))?$", re.IGNORECASE)
_PORT = re.compile(r"\s*\(\d{1,5}/(?:tcp|udp|sctp)\)")
_TRAFFIC = re.compile(r"\s*\([^()]* -> [^()]*\)")           # who spoke to whom, in an IDS alert
_ABOUT_THE_MATCH = re.compile(          # said in plainer words below, or of use only at a desk
    r"Potential match to verify[^.]*, based on the reported version only\.\s*"
    r"|Matched by product name: the CVE lists it as \S+\s*")
_REMARK = re.compile(r"\s*\([^()]*\)\.?$")
_LINK = re.compile(r"\s*Details: https?://\S+")


def relevant(run: dict, who: Who) -> List[dict]:
    """The findings the grade and the counts are made of, without the ones that only inform."""
    return [f for f in _findings(run) if _rank(f)
            and (is_about_this_network(f) or who.owner(f))]


def _title(f: dict) -> str:
    """What was found, in the report's words, without the device and the port: they are
    beside it."""
    text, target = risk.in_words(f), str(f.get("target") or "")
    if f.get("type") == "open_service":         # its detail, also when a remark makes it long
        said = " ".join(str(f.get("detail") or "").split())
        said = said if len(said) <= 90 else _REMARK.sub("", said)
        text = said if 0 < len(said) <= 90 else text
    text = _PORT.sub("", text)
    if target and text.endswith(target):
        text = re.sub(r"(?:\s+[—–-]|\s+on|\s+to)?\s*$", "", text[:-len(target)]) or text
    return text[:1].upper() + text[1:] or "Something without a name"


def _what(f: dict) -> object:
    """What tells a finding from others on the same device, wherever on it that is."""
    return risk.cve_of(f) or (f.get("type"), _title(f))


def issues_of(findings: Iterable[dict], who: Who) -> List[Issue]:
    """One issue for the same thing on one device: on two of its ports, or as the several
    CVEs of one piece of software, which one update removes."""
    findings = list(findings)
    software: Dict[tuple, str] = {}
    for f in findings:
        found = _SOFTWARE.match(str(f.get("title") or ""))
        if found and risk.cve_of(f):
            software.setdefault((who.place(f), risk.cve_of(f)), found[1])
    groups: Dict[tuple, List[dict]] = {}
    for f in findings:
        place, cve = who.place(f), risk.cve_of(f)
        what = ("path", _title(f)) if risk.is_chain_finding(f) else \
            ("cve", software.get((place, cve)) or cve) if cve else _what(f)
        groups.setdefault((place, what), []).append(f)
    return sorted((_issue(place, what, fs) for (place, what), fs in groups.items()), key=order)


def order(i: Issue) -> tuple:
    """The worst first; among equals the ways in, then what is used in attacks."""
    return (-SEVERITY_RANK[i.severity], not i.path, not i.exploited, -len(i.devices), i.title,
            risk.ip_sort_key(i.address))


def _issue(place: Tuple[str, str], what: tuple, findings: List[dict]) -> Issue:
    # what matched the CVE knows the product, a note about it does not
    main = [f for f in findings if _SOFTWARE.match(str(f.get("title") or ""))] or findings
    worst = max(main, key=_rank)
    advice = remediation_for(worst) or {}
    title, detail = _holes(findings, what[1]) if what[0] == "cve" else \
        (_title(worst), _meaning(worst, str(advice.get("risk") or "")))
    fix = _LINK.sub("", str(advice.get("fix") or ""))
    return Issue(title, coerce_severity(max(findings, key=_rank).get("severity")), place[1],
                 place[0], detail, f"In general: {fix}" if advice.get("general") else fix,
                 any(risk.is_kev_finding(f) for f in findings), what[0] == "path",
                 about=about(worst))


# Findings of the steps that were there before the radio features, and which one knows more.
_WIFI_ALARMS = ("deauth_flood_src", "deauth_flood_aggregate", "evil_twin", "wireless_alert")


def about(f: dict) -> str:
    """The radio feature that knows more of what was found, "" for none."""
    tags = finding_tags(f)
    if "radio" in tags:
        return next((key for key in KEYS if key in tags), "")
    return "proof" if f.get("type") in _WIFI_ALARMS else ""


def _meaning(f: dict, why: str) -> str:
    """Why it matters, then what the finding itself says, unless that is its title or a
    line for a log."""
    said = _TRAFFIC.sub("", split_remediation(f.get("detail"))[0])
    if said == risk.in_words(f) or said.startswith("nuclei template"):
        said = ""
    return _cut(f"{why} {said}")


def _holes(findings: List[dict], software: str) -> Tuple[str, str]:
    """Title and explanation for the CVEs of one piece of software."""
    cves: Dict[str, List[dict]] = {}
    for f in sorted(findings, key=_rank, reverse=True):
        cves.setdefault(risk.cve_of(f), []).append(f)
    tags = {cve: {t for f in fs for t in finding_tags(f)} for cve, fs in cves.items()}
    tested = [cve for cve, t in tags.items() if t & {"cve-verified", "confirmed"}]
    public = [cve for cve, t in tags.items() if "exploit-available" in t]
    first, one = next(iter(cves)), len(cves) == 1
    clients = ON_CLIENTS if any({"kev", "client-only"} <= t for t in tags.values()) else ""
    named = software.upper() != first
    title = (f"{first} in {software}" if named else _title(cves[first][0])) if one else \
        f"{len(cves)} vulnerabilities in {software}"
    about = next((text for f in cves[first] if f.get("type") == "vuln" and (
        text := _ABOUT_THE_MATCH.sub("", str(f.get("detail") or "")).strip())), "")
    judged = "Judged by the version number alone: check it first."
    if one:
        said = ["A test confirmed it." if tested else
                "A test did not confirm it." if "tested-negative" in tags[first] else judged,
                "Attack code for it is public." if public else "", clients, _cut(about, RECORD)]
    else:
        numbers = [cve.removeprefix("CVE-") for cve in cves]
        said = [f"A test confirmed {_listing(tested, 3)}." if tested else judged,
                f"Attack code is public for {_listing(public, 3)}." if public else "",
                clients, f"The worst is {first}. {_cut(about, RECORD)}",
                f"CVE numbers: {_listing(numbers, 4)}."]
    return title, " ".join(" ".join(filter(None, said)).split())


def together(issues: Iterable[Issue]) -> List[Issue]:
    """As the report does it: the same thing on several devices is one line."""
    groups: Dict[tuple, List[Issue]] = {}
    for i in issues:
        same = (i.title, i.severity, i.detail, i.fix, i.exploited, i.path)
        groups.setdefault(same if i.address else (*same, i.where), []).append(i)
    out = []
    for same in groups.values():
        i, places = same[0], sorted({x.address for x in same}, key=risk.ip_sort_key)
        out.append(i if len(places) < 2 else replace(
            i, where=_plural(len(places), "device"), address="", devices=tuple(places)))
    return sorted(out, key=order)


# --------------------------------------------------------------------------- #
# devices
# --------------------------------------------------------------------------- #
def _ports(asset: dict) -> Tuple[Port, ...]:
    """The open ones, as the dashboard lists them: without the callers' ends of overheard
    connections."""
    out = []
    for (number, proto), p in sorted(open_services(asset).items()):
        if proto not in ("tcp", "udp"):
            continue
        service = service_word({**p, "port": number}) or str(p.get("service") or "")
        product = f"{p['product']} {p.get('version') or ''}" if p.get("product") else ""
        out.append(Port(number, proto, "" if service in ("unknown", "tcpwrapped") else service,
                        " ".join(product.split())))
    return tuple(out)


def _kind(asset: dict, own: bool, router_how: str) -> str:
    """What it is, in the report's words. ``router_how``: how it is known to be the router,
    "" when it is not."""
    said = asset.get("device_type") or ""
    kind = judge(said, asset.get("vendor"), _list(asset.get("open_ports")), mac=asset.get("mac"),
                 reasoning=asset.get("device_reasoning"), os_guess=asset.get("os_guess"),
                 confidence=asset.get("device_confidence"), is_self=own,
                 is_gateway=bool(router_how))[0]
    return "Probably the router" if router_how in GUESSES and kind in ROUTERS else \
        wording(kind, said)


def _gap(assessed: dict) -> str:
    """Why nothing, or not everything, is known about its ports, as a sentence."""
    if assessed.get("status", "scanned") == "scanned":
        return ""
    why = str(assessed.get("reason") or "its ports were not scanned").rstrip(".")
    return f"{why[:1].upper()}{why[1:]}."


def devices_of(run: dict, who: Who, graded: dict, issues: Iterable[Issue]) -> Tuple[Device, ...]:
    """Every device that answered; those with the worst issue first."""
    found: Dict[str, List[Issue]] = {}
    for i in issues:
        found.setdefault(i.address, []).append(i)
    fresh = {who.main.get(ip, ip) for f in _findings(run) if f.get("type") == "change_new_host"
             for ip in [str(f.get("target"))]}
    out, keys = [], set()
    for ip, a in who.hosts.items():
        if who.main.get(ip, ip) != ip:
            continue
        key, own = who.keys[ip], ip in who.own
        key = key if key not in keys else ip            # the appliance can have two addresses
        keys.add(key)
        out.append(Device(
            key, who.name(ip), ip, clean_mac(a.get("mac")), maker(a.get("vendor")),
            _kind(a, own, who.router_how if ip == who.router else ""),
            system_name(a.get("os_guess"), a.get("vendor")), _ports(a),
            tuple(found.get(ip, ())), ip in fresh, own,
            _gap(_dict(_dict(graded["hosts"].get(ip)).get("assessed")))))
    return tuple(sorted(out, key=lambda d: (-SEVERITY_RANK.get(d.worst, 0), not d.name,
                                            d.name.lower(), risk.ip_sort_key(d.address))))


# --------------------------------------------------------------------------- #
# what is different from the scan before
# --------------------------------------------------------------------------- #
_NAMED_PORTS = re.compile(r"Ports: (.+)\.$")
_IN_BRACKETS = re.compile(r"\(([^()]+)\)$")


# told of findings, which are listed as problems, and of what was not checked: see _notes
_TOLD_ELSEWHERE = ("change_new_vuln", "change_new_kev", "change_new_chain",
                   "change_resolved_vuln", "change_not_checked")


def changes_of(run: dict, who: Who, earlier: Callable[[], Iterator[dict]], names: Dict[str, str],
               enabled: bool = True) -> Changes:
    """What the comparison at the end of the scan (core.baseline) has recorded. ``earlier()``:
    the scan it was compared with, then the ones before that; only they can name what is
    solved or gone."""
    saved = _dict(_dict(run.get("stats")).get("changes"))
    told = [f for f in _findings(run) if finding_class(f) == "change"]
    if not saved and not told:
        ended = _dict(run.get("stats")).get("status") in ("stopped", "error")
        return Changes(reason=NO_EARLIER if enabled and not ended else
                       CUT_OFF if enabled else SWITCHED_OFF)
    first = next(earlier(), None)
    then = Who(first, names) if first and first.get("run_id") == saved.get("previous_run_id") \
        else None
    listed = [f for f in told if "more" not in _list(f.get("tags"))]
    fresh, left = _new_problems(run, saved, listed)
    items = [Change("problem", i.title, i.where, i.severity, address=i.address)
             for i in together(issues_of((f for f in relevant(run, who) if fresh(f)), who))]
    said = [_said(f, who, then) for f in listed if f.get("type") not in _TOLD_ELSEWHERE]
    solved, unnamed = _solved(run, saved, listed, who, earlier, names)
    items += [*filter(None, said), *solved]
    left += said.count(None) + sum(int(found[0]) for f in told if f not in listed
                                   if (found := re.match(r"\d+", str(f.get("title")))))
    return Changes(_time(saved.get("previous_started_at")), tuple(items),
                   notes=_notes(saved, left, unnamed))


def _new_problems(run: dict, saved: dict, told: List[dict]) -> Tuple[Callable, int]:
    """A test for "this finding is new", and how many new ones it cannot know. The record
    names the first hundred; vulnerabilities and attack paths are announced one by one too."""
    group = _dict(_dict(saved.get("findings")).get("new"))
    keys = set(map(str, _list(group.get("keys"))))
    announced: Set[tuple] = set()
    for f in told:
        if f.get("type") in ("change_new_vuln", "change_new_kev", "change_new_chain"):
            title = str(f.get("title") or "").partition(": ")[2]
            announced.add((str(f.get("target")), risk.cve_of(f) or title))

    def fresh(f: dict) -> bool:
        return finding_key(f) in keys or (str(f.get("target")), risk.cve_of(f) or str(
            f.get("title"))) in announced
    known = sum(1 for f in _findings(run) if finding_key(f) in keys or fresh(f))
    return fresh, max(0, _count(group.get("count")) - known)


def _said(f: dict, who: Who, then: Optional[Who]) -> Optional[Change]:
    """A change of a device or its ports, from the note about it."""
    kind, target, title = str(f.get("type")), str(f.get("target") or ""), str(f.get("title") or "")
    detail = str(f.get("detail") or "")
    ip = who.main.get(target, target)
    name, about = who.called(ip), maker(_dict(who.hosts.get(ip)).get("vendor"))
    address = ip if ip in who.hosts else ""

    if kind == "change_host_replaced":
        return Change("device", name, "in place of another", address=address)
    if kind in ("change_new_host", "change_host_returned"):
        return Change("back" if kind == "change_host_returned" else "device", name,
                      ip if name != ip else about, address=address)
    if kind == "change_host_moved":
        was = re.search(r"from (\S+)", title)
        return Change("back", name, f"was at {was[1]}" if was else "moved", address=address)
    if kind == "change_second_address":
        return Change("back", name, f"also at {target}", address=address)
    if kind == "change_host_missing":
        known = then.name(target) if then else ""
        brackets = _IN_BRACKETS.search(title)
        known = known or (brackets[1] if brackets else "")
        tags = finding_tags(f)
        why = "opened a hotspot" if "own-hotspot" in tags else \
            "heard on Wi-Fi" if "heard-on-wifi" in tags else ""
        return Change("gone", known or target, target if known else "", why=why)
    ports = _NAMED_PORTS.search(detail)
    if kind in ("change_new_service", "change_service_closed") and ports:
        closed = kind == "change_service_closed"
        words = _listing(_port_words(ports[1], who.hosts.get(ip)), 6)
        return Change("port", f"{'Closed' if closed else 'Now open'}: {words}", name, good=closed,
                      address=address)
    if kind == "change_service_version":
        return Change("port", f"Port {title.rpartition(':')[2]}: {detail.replace('->', 'to')}",
                      name, address=address)
    return None


def _port_words(listed: str, asset: Optional[dict]) -> List[str]:
    """"80, 53/udp" as "80 Web", "53/udp DNS"."""
    words = {}
    for p in _ports(asset or {}):
        words[str(p.number) if p.proto == "tcp" else f"{p.number}/{p.proto}"] = p.service
    return [" ".join(filter(None, (port, words.get(port)))) for port in listed.split(", ")]


def _solved(run: dict, saved: dict, told: List[dict], who: Who,
            earlier: Callable[[], Iterator[dict]], names: Dict[str, str]
            ) -> Tuple[List[Change], int]:
    """What is solved, and how many findings are gone that no earlier scan can name. The
    record only has keys: of findings of the scan before or, for a device that it had not
    scanned, of an older one."""
    group = _dict(_dict(saved.get("findings")).get("resolved"))
    keys = set(map(str, _list(group.get("keys"))))
    left, out = max(len(keys), _count(group.get("count"))), []
    now, all_of_them = {key: ip for ip, key in who.keys.items()}, left

    def device(whose: Who, f: dict) -> str:
        ip, name = whose.place(f)
        return whose.keys.get(ip) or ip or name
    # the same thing can be left on another port of the device: then it is not solved
    still = {(device(who, f), _what(f)) for f in relevant(run, who)}
    for past in earlier() if keys else ():
        known = keys & {finding_key(f) for f in _findings(past)}
        if known:
            keys, left, then = keys - known, left - len(known), Who(past, names)
            gone = [f for f in relevant(past, then) if finding_key(f) in known
                    and (device(then, f), _what(f)) not in still]
            out += [Change("solved", i.title, i.where, good=True,
                           address=now.get(then.keys.get(i.address, ""), ""))
                    for i in together(issues_of(gone, then))]
        if not keys:
            break
    if left == all_of_them:                         # the files are gone: what was written down
        for f in told:
            if f.get("type") == "change_resolved_vuln":
                title = str(f.get("title") or "").partition(": ")[2]
                out.append(Change("solved", _title({**f, "title": title}),
                                  who.called(str(f.get("target"))), good=True))
                left -= 1
    return out, max(0, left)


def _notes(saved: dict, left: int, unnamed: int) -> Tuple[str, ...]:
    """What the comparison could not settle: silence would read as "fixed" or "not new"."""
    counts, found = _dict(saved.get("counts")), _dict(saved.get("findings"))

    def several(group: str) -> str:
        n = {what: _count(counts.get(f"{group}_{key}")) for what, key in (
            ("device", "hosts"), ("port", "services"))}
        n["finding"] = _count(_dict(found.get(group)).get("count"))
        return ", ".join(_plural(k, what) for what, k in n.items() if k)
    again, first = several("not_checked"), several("first_checked")
    return (*map(str, _list(saved.get("notes"))),
            *([f"Not checked again, so not known to be gone: {again}."] if again else []),
            *([f"Looked at for the first time, so not known to be new: {first}."]
              if first else []),
            *([f"Also gone: {_plural(unnamed, 'finding')} of earlier scans."]
              if unnamed else []),
            *([f"{_plural(left, 'more change')} in the dashboard."] if left else []))


# --------------------------------------------------------------------------- #
# a whole scan
# --------------------------------------------------------------------------- #
def _load(config, run_id) -> Optional[dict]:
    """The record of a scan, None without one. An id that is no plain file name is none."""
    if not valid_run_id(run_id):
        return None
    path = Path(config.results_dir) / f"{run_id}.json"
    try:
        run = parse_result(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    return run if isinstance(run, dict) else None


def build(run: dict, config, names: Dict[str, str], *, compare: bool = True) -> Optional[Report]:
    """Everything the panel shows of a scan; None for one that has not ended. ``compare``:
    with what is different from the scan before."""
    escalate = bool(config.correlate_risk_escalation)
    scan = summary(run, escalate)
    if scan is None:
        return None
    who, stats = Who(run, names), _dict(run.get("stats"))
    issues = issues_of(relevant(run, who), who)
    lines = together(issues)
    began, ended = _time(run.get("started_at")), _time(run.get("finished_at"))
    changes = Changes()
    if compare:
        before = _load(config, _dict(stats.get("changes")).get("previous_run_id"))

        def earlier() -> Iterator[dict]:
            if before:
                yield before
            yield from islice(earlier_runs(run, config), OLDER)
        changes = changes_of(run, who, earlier, names, bool(config.baseline_enabled))
    return Report(
        str(run.get("run_id") or ""), str(run.get("workflow") or ""),
        str(_dict(stats.get("enrichment")).get("profile") or ""), scan,
        int((ended - began).total_seconds()) if began and ended and ended >= began else None,
        tuple(lines[:ISSUES]), max(0, len(lines) - ISSUES),
        devices_of(run, who, risk.grade_run(run, enabled=escalate), issues), changes,
        sum(1 for f in _findings(run) if finding_class(f) == "wireless"
            and not is_about_this_network(f) and not who.owner(f)), _radio(run),
        _repairs(run, config), _receipt(run, who))


def _repairs(run: dict, config) -> Tuple[FirstThing, ...]:
    """The three best things to do after this scan; none when they cannot be worked out."""
    try:
        return tuple(FirstThing(r["title"], r["on"], f"{r['ends']} {r['moves']}", r["severity"])
                     for r in repairs.first(run, config, 3)[0])
    except Exception as e:  # noqa: BLE001 - the report is worth having without them
        log.warning("the panel has no repairs of this scan (%s)", type(e).__name__)
        return ()


def _receipt(run: dict, who: Who) -> Optional[Receipt]:
    """What this scan has sent; None for one from before that was counted."""
    r = receipt.read(run)
    if r is None:
        return None
    if r.state == NO_RECEIPT:
        return Receipt(sent.lead(r), ("none was written", "none"))
    n = r.outside
    if not n and r.state == PARTLY:
        line = "only a part is counted", "a part only"
    elif not r.packets:
        line = ("nothing was sent",)
    elif not n and sent.needs_look(r):
        line = ("look at the count",)
    else:
        line = f"{n:,} went elsewhere" if r.single else f"{n:,} left the network", \
            f"{n:,} outside", f"{few(n)} outside"
    numbers = [("Packets", f"{r.packets:,}"), ("Devices", f"{r.asked:,}"),
               ("Fastest second", f"{r.busiest:,}"), ("Went elsewhere" if r.single else "Left the network", f"{n:,}"),
               ("Questions for names", f"{r.lookups:,}")]
    return Receipt(
        sent.lead(r), line, sent.needs_look(r),
        tuple(filter(None, (sent.part(r), sent.lost(r), *(
            said for said, bad in sent.cards(r) if bad)))), tuple(numbers),
        tuple(f"{p.packets:,} to {p.address}" for p in r.places[:NOTED]),
        tuple(f"{who.called(d.ip)}: {sent.length(d.silent.seconds)}" for d in r.silent[:NOTED]))


def _radio(run: dict) -> Tuple[RadioNote, ...]:
    """What the radio features have noted in this scan, what needs a look first."""
    out = []
    for key, r in record.of(run).items():
        headline = protocol.text(r.get("headline"), 80)
        if not headline:
            continue
        lines, silent = [], 0
        if key == "rollcall":
            missing = [d for d in _list(r.get("missing")) if isinstance(d, dict)]
            silent = _count(r.get("missing_n")) if r.get("apart") is not True else 0
            lines = [": ".join(filter(None, (protocol.text(d.get("name"), 40),
                                             protocol.text(d.get("why"), 160)))) for d in missing]
        elif key == "doors":
            lines = [protocol.text(d.get("title"), 80) for d in _list(r.get("doors"))
                     if isinstance(d, dict)]
        out.append(RadioNote(key, headline, str(r.get("level")), protocol.text(r.get("why"), 400),
                             tuple(filter(None, lines))[:NOTED], needs_look(key, r), silent))
    return tuple(sorted(out, key=lambda n: not n.look))


def _searched(run: dict) -> bool:
    """Did it look at more than one address? What is known after a scan of a single device
    is no list of the devices."""
    networks = run_networks(run)
    return not networks or any(n.num_addresses > 1 for n in networks)


def read_report(facts: Facts) -> dict:
    """The newest scan that has ended, and the newest that has looked for devices and found
    some. A file is read again only when it has changed; the one of the running scan changes
    after each step and is left alone."""
    names = device_names.load(facts.config)
    known, seen = facts.cache.get("report", (None, {}))
    if known != names:
        seen = {}
    running = facts.values("scan").get("running")
    before = running.since.astimezone(timezone.utc).strftime("%Y%m%d%H%M") \
        if running and running.since else ""
    kept, report, hosts, single = {}, None, None, None
    for stamp, mtime, size, path in _runs(facts)[:LOOK_BACK]:
        if before and stamp >= before:
            continue
        key = (path.name, mtime, size)
        kept[key] = seen[key] if key in seen else _read(path, facts.config, names)
        found, wide = kept[key]
        report = report or found
        if found and found.devices:
            single = single or found
            if wide:
                hosts = found
                break
    facts.cache["report"] = (names, kept)
    return {"report": report, "hosts": hosts or single}


def _read(path: Path, config, names: Dict[str, str]) -> Tuple[Optional[Report], bool]:
    try:
        run = parse_result(path.read_text(encoding="utf-8"))
        if is_recheck(run):                        # one device and a few ports
            return None, False
        return build(run, config, names), _searched(run)
    except Exception as e:  # noqa: BLE001 - one damaged file must not cost all the others
        log.error("the result %s cannot be shown (%s)", path.name, type(e).__name__)
        return None, False


def read_one(config, run_id: str) -> Optional[Report]:
    """Any earlier scan, for the history. None when it cannot be read any more."""
    run = _load(config, run_id)
    return build(run, config, device_names.load(config), compare=False) if run else None


SOURCES = (
    Source("report", read_report, 5, 30, ("results", "devices", "changes"), 3, late=True,
           direct=True),
)
