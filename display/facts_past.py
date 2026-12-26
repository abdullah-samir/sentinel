# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The scans that are over, the ones that are planned, and the Wi-Fi the last one heard.

A result file can be megabytes, so each is read once and only the few values that are shown
are kept, by the file's name, time and size. The file of the scan that is running now is not
opened. The words are those of the report and of the dashboard's schedule page.
"""
from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from core import device_names
from core.device_kinds import ROUTERS, kind_of, maker, radio_owner
from core.device_match import addresses_by_mac, clean_mac
from core.enrichment import SWITCHED_OFF
from core.radio import hearing, record
from core.radio.protocol import text
from core.workflows import depth_for, load_workflows
from dashboard.config import config_path
from dashboard.schedule import describe_when
from display import facts as base
from display.facts_report import about
from display.model import Air, Issue, Past, Planned, Radio
from display.words import first_clause
from reporting import risk
from reporting.remediation import remediation_for, split_remediation

log = logging.getLogger("sentinel.panel.facts")

SCANS = 15                                      # that the history has
LOOK_BACK = 60                                  # files, for the last scan that heard Wi-Fi
LISTS = ("blue.kismet_monitor", "red.wifi_scan")        # the steps that list networks
WATCHES = ("blue.kismet_monitor", "blue.esp_sensor")    # ... and those that notice attacks
LISTENS = tuple(dict.fromkeys(LISTS + WATCHES))
TROUBLE = ("module_error", "module_status", "skipped", "esp_sensor_busy")  # said by the step


@dataclass(frozen=True)
class Digest:
    """What is kept of a result file."""
    past: Past
    air: Optional[Air] = None                   # None: it had nothing to do with Wi-Fi
    listened: bool = False                      # False: it was meant to, and could not


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _rows(value) -> List[dict]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _line(value) -> str:
    return " ".join(str(value or "").split())


# --------------------------------------------------------------------------- #
# what is over
# --------------------------------------------------------------------------- #
def digest(run: dict, run_id: str, escalate: bool, workflows: dict,
           names: Dict[str, str]) -> Optional[Digest]:
    """The values of one result, None for a scan that has not ended."""
    scan = base.summary(run, escalate)
    if scan is None:
        return None
    began, ended = base._time(run.get("started_at")), base._time(run.get("finished_at"))
    took = int((ended - began).total_seconds()) if began and ended else -1
    workflow = str(run.get("workflow") or "")
    past = Past(run_id, workflow, _line(_dict(_dict(run.get("stats")).get("enrichment"))
                                        .get("profile")),
                scan, took if took >= 0 else None, began, workflow in workflows)
    return Digest(past, *_wifi(run, past, names))


def read_past(facts: "base.Facts") -> dict:
    names, workflows = device_names.load(facts.config), load_workflows(facts.config)
    setting = (names, sorted(workflows))
    if facts.cache.get("past setting") != setting:      # a device or workflow was renamed
        facts.cache["past setting"], facts.cache["past"] = setting, {}
    known = facts.cache["past"]
    running = facts.values("scan").get("running")
    before = running.since.astimezone(timezone.utc).strftime("%Y%m%d%H%M") \
        if running and running.since else ""
    seen, history, heard = {}, [], []
    for stamp, mtime, size, path in base._runs(facts)[:LOOK_BACK]:
        if before and stamp >= before:
            continue
        key = (path.name, mtime, size)
        if key not in known:
            known[key] = _read(facts, path, workflows, names)
        one = seen[key] = known[key]
        if one is None:
            continue
        history.append(one.past)
        if one.air:
            heard.append(one)
        if len(history) >= SCANS and any(h.listened and h.air.listed for h in heard):
            break
    facts.cache["past"] = seen                          # what was deleted is forgotten
    return {"history": tuple(history[:SCANS]), "air": _newest(heard)}


def _read(facts: "base.Facts", path, workflows: dict, names: dict) -> Optional[Digest]:
    try:
        return digest(json.loads(path.read_bytes()), path.stem,
                      bool(facts.config.correlate_risk_escalation), workflows, names)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as e:
        log.warning("a scan result cannot be read (%s): %s", type(e).__name__, path.name)
        return None


# --------------------------------------------------------------------------- #
# Wi-Fi
# --------------------------------------------------------------------------- #
def _newest(heard: List[Digest]) -> Optional[Air]:
    """The last scan that listened, from the newest to the oldest in ``heard``. When it could
    not list the networks, those of the last one that could, each with its own time. When none
    of them could listen, only the reason."""
    if not heard:
        return None
    now = next((h.air for h in heard if h.listened), Air())
    if heard[0].air.note:                       # the latest attempt; it may be a later one
        now = replace(now, note=heard[0].air.note, noted=heard[0].air.at)
    if not now.listed:
        last = next((h.air for h in heard if h.air.listed), Air())
        now = replace(now, radios=last.radios, clients=last.clients, listed=last.listed)
    return now


def _wifi(run: dict, past: Past, names: Dict[str, str]) -> Tuple[Optional[Air], bool]:
    """What a scan heard on Wi-Fi, and whether it listened at all. (None, False) when that was
    not its task. Results from before the steps were recorded speak through what they hold."""
    steps = {s.get("module"): s for s in _rows(_dict(run.get("stats")).get("steps"))
             if s.get("module") in LISTENS and SWITCHED_OFF not in str(s.get("reason"))}
    radios, clients = _radios(run, names)
    alarms = _alarms(run, radios)
    ran = [module for module in LISTENS if steps.get(module, {}).get("status") == "ran"]
    said = {str(f.get("module")): _line(f.get("title")) for f in _rows(run.get("findings"))
            if f.get("type") in TROUBLE}
    able = {module for module in ran if module not in said}
    listened = bool(able or radios or clients or alarms)
    if not steps and not listened:
        return None, False
    # a step that ran into trouble and names no network has not found that there are none
    listed = bool(radios or clients or able & set(LISTS))
    return Air(past.scan.title, past.scan.at, radios, alarms, clients if listed else None,
               past.scan.at if listed else None, _shortcoming(steps, ran, said),
               watched=bool(alarms or able & set(WATCHES)),
               hearing=hearing.shown(record.of(run).get("ears"))), listened


def _shortcoming(steps: Dict[str, dict], ran: List[str], said: Dict[str, str]) -> str:
    """Why the list of networks is missing or not complete; "" when it is fine. ``said``: the
    steps that reported trouble, and what they called it."""
    ran = [module for module in ran if module in LISTS]
    if not ran:
        return next((_line(first_clause(str(s.get("reason") or "")))
                     for module, s in steps.items() if module in LISTS and s.get("reason")), "")
    return said[ran[0]] if all(module in said for module in ran) else ""


def _dbm(value) -> Optional[int]:
    """A signal strength; airodump writes -1 for one it does not know."""
    try:
        n = int(float(str(value).split()[0]))
    except (ValueError, IndexError, OverflowError):
        return None
    return n if -120 <= n < -1 else None


def _radios(run: dict, names: Dict[str, str]) -> Tuple[Tuple[Radio, ...], int]:
    """The networks, and how many devices were heard on Wi-Fi. A device that the scan knows
    from the network as well is a host in the result, not a second time a client."""
    assets = _rows(run.get("assets"))
    hosts = {str(a.get("ip")): a for a in assets if (a.get("kind") or "host") == "host"}
    at = [_dict(_dict(a.get("extra")).get("wifi")) for a in hosts.values()]
    joined = [clean_mac(w.get("ap")) for w in at if w.get("role") == "client"]
    joined += [clean_mac(_dict(a.get("extra")).get("bssid")) for a in assets
               if a.get("kind") == "wifi_client"]
    # Results from before that was recorded do not say who is in which network: not "nobody".
    counted = any(joined) or not joined
    problems, out = _own_problems(run), []
    by_mac = [(ips[0], mac) for mac, ips in addresses_by_mac(hosts).items()]
    routers = [ip for ip, _ in by_mac if kind_of(
        hosts[ip].get("device_type"), hosts[ip].get("vendor"), hosts[ip].get("open_ports"))
        in ROUTERS]
    for a in assets:
        if a.get("kind") != "wifi_ap":
            continue
        extra, bssid = _dict(a.get("extra")), str(a.get("mac") or a.get("ip") or "")
        mac, host = clean_mac(bssid), radio_owner(bssid, by_mac, routers)   # as in the report
        hotspot = text(extra.get("hotspot_of"), 64)
        named = extra.get("own_by") == "name" and not host and not hotspot
        own = (extra.get("network") == "own" or bool(host)) and not named and not hotspot
        out.append(Radio(
            _line(a.get("ssid")), bssid, _line(a.get("channel")), _dbm(a.get("signal")),
            _line(a.get("encryption")), own, joined.count(mac) if mac and counted else None,
            maker(a.get("vendor")), _called(host, hosts, names), _line(extra.get("own_because")),
            _line(extra.get("wps")), problems.get(mac, ()) if own or named or hotspot else (),
            hotspot, named))
    out.sort(key=lambda r: (not r.own, not r.named, not r.hotspot, -(r.signal or -999), r.name,
                            r.bssid))
    return tuple(out), len(joined)


def _called(ip: str, hosts: Dict[str, dict], names: Dict[str, str]) -> str:
    """The owner's name for a scanned device, else its own, else its address."""
    asset = hosts.get(ip, {})
    return names.get(clean_mac(asset.get("mac")), "") or _line(asset.get("hostname")) or ip


def _own_problems(run: dict) -> Dict[str, Tuple[Issue, ...]]:
    """What is wrong with access points, by their address: open, WEP, WPS. Older results name
    the neighbours' as well."""
    out: Dict[str, Tuple[Issue, ...]] = {}
    for f in _rows(run.get("findings")):
        mac = clean_mac(f.get("target"))
        if f.get("type") in risk.NEARBY_WIFI_TYPES and mac:
            title = _line(f.get("title")).split(":")[0]         # the network's name follows
            out[mac] = (*out.get(mac, ()), _issue([f], title, str(f.get("target"))))
    return out


# --- alarms ------------------------------------------------------------------
_SOURCE = re.compile(r"^ESP: ")                 # which receiver it was is in the report
_CHANNEL = re.compile(r"^ch(?=\d+$)")
# In the evidence of a chain: the finding of a listening step, "- blue.esp_sensor|evil_twin|..."
_HEARD = re.compile(rf"^- (?:{'|'.join(map(re.escape, LISTENS))})\|", re.MULTILINE)
# Sentences of a sensor's finding that are for the record, not for a reader with a small screen.
_RECORD = re.compile(r"^(\d+ occurrence\(s\)|SSID=|The sensor rated|ESP evidence"
                     r"|Source addresses are easy)")


def _is_alarm(f: dict) -> bool:
    """Something that happened on the air, as opposed to how a network is set up. What the
    engine has rated "info" it has explained: it is in the report, but alarms nobody."""
    if not risk.finding_weight(f.get("severity")):
        return False
    if f.get("type") == "radio_new_device":     # a question: is it yours?
        return False
    if risk.is_chain_finding(f):
        return bool(_HEARD.search(str(f.get("evidence") or "")))
    return risk.finding_class(f) == "wireless" and f.get("type") not in risk.NEARBY_WIFI_TYPES


def _issue(findings: List[dict], title: str, where: str) -> Issue:
    """Findings that are the same thing at several addresses, told by the worst of them."""
    worst = max(findings, key=lambda f: risk.finding_weight(f.get("severity")))
    advice = remediation_for(worst) or {}
    said = re.split(r"(?<=[.!?]) (?=[A-Z0-9])", _line(split_remediation(worst.get("detail"))[0]))
    detail = " ".join(s for s in said if not _RECORD.match(s))
    return Issue(title, str(worst.get("severity") or "info").lower(), where,
                 str(worst.get("target") or "") if len(findings) == 1 else "",
                 detail or advice.get("risk", ""), advice.get("fix", ""),
                 path=risk.is_chain_finding(worst), about=about(worst))


def _alarms(run: dict, radios: Tuple[Radio, ...]) -> Tuple[Issue, ...]:
    same: Dict[str, List[dict]] = {}
    for f in _rows(run.get("findings")):
        if _is_alarm(f):
            title = _SOURCE.sub("", _line(f.get("title")))
            target = _line(f.get("target"))
            title = title.replace(target, "").strip(" —-:") if target else title
            same.setdefault(title or "Wi-Fi alarm", []).append(f)
    called = {r.bssid.lower(): r.hotspot or r.name for r in radios if r.hotspot or r.name}

    def where(findings: List[dict]) -> str:
        places = {called.get(t.lower(), _CHANNEL.sub("channel ", t))
                  for f in findings if (t := _line(f.get("target")))}
        return places.pop() if len(places) == 1 else f"{len(places)} places" if places else ""
    found = [_issue(findings, title, where(findings)) for title, findings in same.items()]
    return tuple(sorted(found, key=lambda i: (-risk.finding_weight(i.severity), not i.path)))


# --------------------------------------------------------------------------- #
# what is planned
# --------------------------------------------------------------------------- #
def _moment(value) -> Optional[datetime]:
    try:
        return datetime.fromtimestamp(float(value), timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _paused(config) -> bool:
    """Is the dashboard read-only? Then its schedule stands still. Its own reader is not used:
    that one makes a new key for the sessions when it finds none."""
    setting = os.environ.get("SENTINEL_DASH_READONLY")
    if setting is not None:
        return setting == "1"
    try:
        return bool(_dict(json.loads(config_path(config).read_bytes())).get("readonly"))
    except (OSError, ValueError):
        return False


def read_planned(facts: "base.Facts") -> dict:
    """The dashboard's schedule, the next one first. A file that cannot be understood raises:
    the page then says that it cannot be shown, and not that nothing is planned."""
    try:
        rows = json.loads((facts.config.root / "data" / "schedules.json").read_bytes())
    except FileNotFoundError:
        return {"planned": ()}
    workflows, paused = load_workflows(facts.config), _paused(facts.config)
    found = [_planned(facts.config, i, row, workflows, paused)
             for i, row in enumerate(rows if isinstance(rows, list) else [rows])
             if isinstance(row, dict) and isinstance(row.get("workflow"), str)]
    late = datetime.max.replace(tzinfo=timezone.utc)
    return {"planned": tuple(sorted(found, key=lambda p: (not p.waiting, p.next or late)))}


def _planned(config, i: int, row: dict, workflows: dict, paused: bool) -> Planned:
    options, workflow = _dict(row.get("options")), row["workflow"]
    scope = options.get("scope")
    scope = [str(s) for s in scope] if isinstance(scope, (list, tuple)) else \
        [str(scope)] if scope else []
    target = _line(row.get("target"))
    return Planned(
        base._title(workflow), target or ", ".join(scope), describe_when(row),
        _moment(row.get("next_run")), depth_for(config, workflow, options.get("profile")),
        _line(row.get("last_problem")), str(row.get("id") or i), workflow,
        base._time(row.get("last_run_at")), base._count(row.get("missed")),
        bool(row.get("waiting_since")), paused,
        workflow in workflows and (bool(target) or len(scope) < 2))


SOURCES = (
    base.Source("planned", read_planned, 10, 60, ("planned",), 3, direct=True),
    base.Source("past", read_past, 10, 60, ("history", "air"), 3, late=True, direct=True),
)
