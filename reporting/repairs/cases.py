# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The life of every thing to do, replayed from all stored runs.

One *case* is one deed for one device ("switch off Telnet on the TV box"). It holds *items*,
the single faults that the deed ends, and every item knows the *places* (ports) where it was
found. The runs are gone through from the oldest to the newest. A run that reports an item
renews it; for one that does not, ``proof`` says whether the run proves it gone.

What tells two faults apart is the device, the program or service or setting, and the CVE or
the check. The port is only where it was seen: some services open another one after each
restart, and one lasting fault must not look like a new one and a repaired one in every scan.
A fault that is there on two ports at once, or at two addresses of the device, has two places,
and both must be proven gone.

Nothing is stored: a deleted run takes its part of the story with it. Pure but for
:func:`load`, which reads the runs.
"""
from __future__ import annotations

import hashlib
import logging
import threading
from collections import Counter
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple

from core import vantage
from core.baseline import RunRecord, _is_kev, _rows, _service_of, _signature, _tag_value, rests_on
from core.device_kinds import called, certainty, describe, judge, short_name
from core.device_match import (SELF, Sighting, assign, clean_ip, clean_mac, main_address_first)
from core.findings import finding_class, is_chain_finding
from core.schema import RECHECK, SEVERITY_RANK, moment
from reporting import history, risk
from reporting.repairs.proof import GONE, Answer, Held, Look, Port, ask
from reporting.repairs.rules import OTHER, Action, Rules, is_conclusion, load as load_rules
from reporting.repairs.rules import updates_by_itself

log = logging.getLogger("sentinel.repairs")

CHECK = RECHECK
OLD_DAYS = 14                              # not seen for so long: the device is history
# One defect, told by two modules.
_SAME_CHECK = {"tls-expired": "tls-cert-expired"}


class Moment(NamedTuple):
    """When and in which run."""
    number: int                            # counted from the oldest run
    when: float
    at: str                                # as the run wrote it
    run_id: str


@dataclass
class Place:
    """Where an item was found, with everything the last run said about it there."""
    held: Held
    reports: List[dict]
    since: int = -1                        # number of the run that found it there first


@dataclass
class Item:
    """One fault of one device."""
    key: tuple
    first: Moment
    last: Moment
    sample: dict                           # the finding that speaks for it
    places: Dict[str, Place] = field(default_factory=dict)       # "23/tcp" -> open there
    notes: List[dict] = field(default_factory=list)  # what only repeats it (a public exploit)
    gone: Optional[Tuple[Moment, Dict[str, Answer]]] = None
    pending: Dict[str, Answer] = field(default_factory=dict)     # proven for some places so far
    returns: int = 0
    wanders: bool = False

    @property
    def open(self) -> bool:
        return bool(self.places)

    def reports(self) -> List[dict]:
        return [f for p in self.places.values() for f in p.reports] + self.notes


@dataclass
class Period:
    """From the day something was found to the day it was proven gone."""
    since: Moment
    until: Optional[Moment] = None
    answers: List[Tuple[Item, str, Answer]] = field(default_factory=list)
    came_back: bool = False                # it began with something that had been proven gone


@dataclass
class Case:
    """One thing to do on one device."""
    id: str
    device: str
    action: Action
    subject: str
    items: Dict[tuple, Item] = field(default_factory=dict)
    periods: List[Period] = field(default_factory=list)
    old_ids: Tuple[str, ...] = ()

    @property
    def open(self) -> List[Item]:
        return [i for i in self.items.values() if i.open]

    @property
    def returns(self) -> int:
        return sum(p.came_back for p in self.periods)

    def reports(self) -> List[dict]:
        return [f for i in self.open for f in i.reports()]

    @property
    def kev(self) -> bool:
        return any(map(_is_kev, self.reports()))

    @property
    def worst(self) -> str:
        found = self.reports() or [i.sample for i in self.items.values()]
        return max((str(f.get("severity") or "info").lower() for f in found),
                   key=lambda s: SEVERITY_RANK.get(s, 0), default="info")

    @property
    def first(self) -> Moment:
        return self.periods[-1].since

    @property
    def last(self) -> Moment:
        return max((i.last for i in self.open or self.items.values()), key=lambda m: m.number)


@dataclass
class Chain:
    """A conclusion from several findings: it ends with what it rests on."""
    finding: dict
    groups: List[Set[tuple]]               # one of each group must be there: (case id, item key)


@dataclass
class Device:
    key: str
    ip: str = ""
    name: str = ""
    kind: str = "unknown"
    vendor: str = ""
    system: str = ""
    mac: str = ""
    last: Optional[Moment] = None
    state: str = "here"                    # here | away | old, see _whereabouts
    cases: Dict[tuple, Case] = field(default_factory=dict)
    chains: Dict[str, Chain] = field(default_factory=dict)
    alarms: List[dict] = field(default_factory=list)   # of its last scan; nobody can repair them
    old_keys: Set[str] = field(default_factory=set)
    addresses: List[str] = field(default_factory=list)   # in its last ordinary scan, main one first
    opened: Set[Port] = field(default_factory=set)       # ports that some scan found open on it
    escalate: bool = True                  # do attack chains and used holes move its grade?

    @property
    def title(self) -> str:
        return self.name or called(self.kind, self.vendor)

    @property
    def href(self) -> str:
        from urllib.parse import quote
        return "" if self.key.startswith("wifi:") else f"/assets/{quote(self.key, safe='')}"


@dataclass
class CheckResult:
    """What one check (a run of the workflow ``recheck``) said about one device."""
    run_id: str
    moment: Moment
    finished: bool
    broken: str = ""
    seen: bool = False                     # the device answered at the address asked
    other: bool = False                    # somebody else did
    found: Set[tuple] = field(default_factory=set)                 # (case key, item key)
    answers: Dict[tuple, Dict[str, Answer]] = field(default_factory=dict)


@dataclass
class Story:
    """Everything the stored runs tell."""
    devices: Dict[str, Device]
    checks: Dict[Tuple[str, str], CheckResult]          # (run_id, device key)
    left_out: Counter                                    # reason -> findings of the last scan
    newest: Optional[Moment]                             # the last ordinary scan
    runs: int = 0
    # Which thing to do a finding belongs to: run_id -> finding_id -> case id
    filed: Dict[str, Dict[str, str]] = field(default_factory=dict)
    moments: List[Moment] = field(default_factory=list)                 # the oldest run first

    @property
    def cases(self) -> List[Case]:
        return [c for d in self.devices.values() for c in d.cases.values()]

    def find(self, case_id: str) -> Optional[Case]:
        """A case by its id, or by the first letters of it when they fit only one."""
        fits = [c for c in self.cases if case_id in (c.id, *c.old_ids)] or (
            [c for c in self.cases if c.id.startswith(case_id)] if len(case_id) > 2 else [])
        return fits[0] if len(fits) == 1 else None


@lru_cache(maxsize=4096)
def case_id(device: str, action: str, subject: str) -> str:
    return hashlib.sha256("|".join((device, action, subject)).encode()).hexdigest()[:8]


def port_text(port: Optional[Port]) -> str:
    return f"{port[0]}/{port[1]}" if port else ""


# --------------------------------------------------------------------------- #
# one run
# --------------------------------------------------------------------------- #
def _program(cpe: str, rules: Rules) -> str:
    """"cpe:/a:maker:product:1.2", "cpe:2.3:a:maker:product:1.2" or the tag's "maker:product"
    as "maker:product", under the one name that the table gives it."""
    text = cpe.replace("cpe:2.3:a:", "cpe:/a:")
    parts = (text[7:] if text.startswith("cpe:/a:") else "" if text.startswith("cpe:") else text)
    names = parts.lower().split(":")
    return rules.program(":".join(names[:2])) if len(names) > 1 and names[1] else ""


class _Found(NamedTuple):
    """A finding that asks for a deed, and what of it stays the same in every replay."""
    finding: dict
    action: Action
    program: str
    sign: tuple
    port: Optional[Port]
    ip: str                                # the address that it names
    radio: bool                            # it is about a Wi-Fi, not about an address
    note: bool                             # drawn from another finding (see is_conclusion)


class _Digest:
    """A run, read once: its record, and what the table says about its findings. That takes
    most of the time of a replay, and stays the same as long as the file and the table do."""

    def __init__(self, run: dict, rules: Rules) -> None:
        self.run, self.rules, self.record = run, rules, RunRecord(run)

    @cached_property
    def programs(self) -> Dict[str, Dict[Port, str]]:
        """address -> port -> "maker:product" of what answers there."""
        out: Dict[str, Dict[Port, str]] = {}
        for f in self.record.findings:
            program = _program(_tag_value(f, "cpe:"), self.rules)
            if program and _service_of(f):
                out.setdefault(str(f.get("target")), {})[_service_of(f)] = program
        for ip in self.record.hosts:
            for port, rec in self.record.services(ip).items():
                names = [_program(str(c), self.rules) for c in (*(rec.get("cpes") or ()),
                                                                rec.get("cpe") or "")]
                if any(names):
                    out.setdefault(ip, {}).setdefault(port, next(n for n in names if n))
        return out

    @cached_property
    def todo(self) -> List[_Found]:
        """The findings that ask for a deed."""
        by_cve: Dict[Tuple[str, str], str] = {}               # (host, CVE) -> program
        for f in self.record.findings:
            program = _program(_tag_value(f, "cpe:"), self.rules)
            if program:
                by_cve.setdefault((str(f.get("target")), _tag_value(f, "cve:").upper()), program)
        out = []
        for f in self.record.findings:
            if not (SEVERITY_RANK.get(str(f.get("severity")).lower()) or _is_kev(f)) \
                    or self.rules.why_left_out(f):
                continue                                  # (most are notes: the quick test first)
            host, cve = str(f.get("target")), _tag_value(f, "cve:").upper()
            program = (by_cve.get((host, cve), "") if cve else "") \
                or self.programs.get(host, {}).get(_service_of(f), "")
            radio = finding_class(f) == "wireless"
            if radio:
                f = dict(f, _own_wifi=True)
            action = self.rules.action_for(f)
            out.append(_Found(f, action, program, _sign(action, f, program), _service_of(f),
                              clean_ip(f.get("target")), radio, is_conclusion(f)))
        return out

    @cached_property
    def conclusions(self) -> Tuple[List[dict], List[dict]]:
        """Its attack chains and its alarms."""
        chains: List[dict] = []
        alarms: List[dict] = []
        for f in self.record.findings:
            if SEVERITY_RANK.get(str(f.get("severity")).lower()) and finding_class(f) == "security":
                if is_chain_finding(f):
                    chains.append(f)
                elif self.rules.why_left_out(f) == "events":
                    alarms.append(f)
        return chains, alarms


_DIGESTS: Dict[str, _Digest] = {}           # of the last replay, by run


def _digest(run: dict, rules: Rules) -> _Digest:
    """``reporting.history`` gives out the same dict as long as the file is the same, so after
    one more scan only that one has to be read."""
    known = _DIGESTS.get(str(run.get("run_id")))
    if known is None or known.run is not run or known.rules is not rules:
        known = _DIGESTS[str(run.get("run_id"))] = _Digest(run, rules)
    return known


@dataclass
class _Run:
    moment: Moment
    digest: _Digest
    check: bool
    sightings: List[Sighting] = field(default_factory=list)
    keys: Dict[str, str] = field(default_factory=dict)           # address -> device

    @property
    def record(self) -> RunRecord:
        return self.digest.record


def _sign(action: Action, f: dict, program: str) -> tuple:
    """What tells a fault from the others of the same deed: never the port."""
    cve = _tag_value(f, "cve:").upper()
    if action.id == "update" and cve:
        return ("cve", program, cve)
    kind = str(f.get("type") or "").replace("_", "-")
    kind = _SAME_CHECK.get(kind, kind)
    if kind == "open-service":
        return (kind,)
    return (kind, str(f.get("target") or "").lower() if finding_class(f) == "wireless" else "",
            _signature(f) if not kind.startswith("tls-") else "")


def _subject(found: _Found, kind: str) -> str:
    """What the thing to do is about, where a device may have several of the kind."""
    if found.action.per == "software" and updates_by_itself(kind):
        return found.program or (f"port {port_text(found.port)}" if found.port else "")
    if found.action.per == "finding":
        return "|".join(map(str, (found.finding.get("module"), *found.sign)))
    return ""


# --------------------------------------------------------------------------- #
# the replay
# --------------------------------------------------------------------------- #
class _Replay:
    def __init__(self, runs: Sequence[dict], rules: Rules) -> None:
        self.rules = rules
        self.runs: List[_Run] = []
        self.devices: Dict[str, Device] = {}
        self.checks: Dict[Tuple[str, str], CheckResult] = {}
        self.filed: Dict[str, Dict[str, str]] = {}
        for run in sorted(runs, key=lambda r: (moment(r.get("started_at")),
                                               str(r.get("run_id") or ""))):
            self._read(run)
        self._recognise()

    def _read(self, run: dict) -> None:
        try:
            n = len(self.runs)
            when = moment(run.get("started_at"))
            digest = _digest(run, self.rules)
            own = {clean_ip(ip) for ip in vantage.appliance_addresses([run])[0]}
            self.runs.append(_Run(
                Moment(n, when, str(run.get("started_at") or ""), str(run.get("run_id") or "")),
                digest, run.get("workflow") == CHECK, [
                    Sighting(n, when, clean_ip(ip), clean_mac(a.get("mac")),
                             clean_ip(ip) in own or vantage.is_loopback(ip), a)
                    for ip, a in digest.record.hosts.items()]))
        except Exception as e:  # noqa: BLE001 — one odd file must not empty the page
            log.warning("repairs: skipping run %s (%s)", run.get("run_id"), e)

    def _recognise(self) -> None:
        """Which device each host of each run is."""
        seen = [s for run in self.runs for s in run.sightings]
        keys = assign(seen, {r.moment.number for r in self.runs
                             if vantage.recorded(r.record.run)})
        for s, key in zip(seen, keys):
            self.runs[s.run].keys[s.ip] = key
            device = self.devices.setdefault(key, Device(key))
            if not s.mac and key not in (s.ip, SELF):
                device.old_keys.add(s.ip)
        for run in reversed(self.runs):                    # the newest news first
            for s in sorted(run.sightings, key=lambda s: main_address_first(s.ip, s.asset)):
                try:
                    self._describe(self.devices[run.keys[s.ip]], s, run)
                except Exception as e:  # noqa: BLE001 — see _read
                    log.warning("repairs: what run %s says about a device cannot be read (%s)",
                                run.moment.run_id, e)
        for device in self.devices.values():
            self._settle_kind(device)

    def _describe(self, d: Device, s: Sighting, run: _Run) -> None:
        a = s.asset
        d.last, d.ip = d.last or run.moment, d.ip or s.ip
        if not run.check and getattr(d, "_listed", run) is run:
            d._listed = run
            d.addresses.append(s.ip)
            if d.ip in d.addresses:                        # (a check asks one of them)
                d.ip = d.addresses[0]
        d.mac, d.vendor = d.mac or s.mac, d.vendor or str(a.get("vendor") or "")
        names = [a.get("hostname")] + [n.get("name") for n in _rows(
            ((a.get("extra") or {}).get("identity") or {}).get("names"))]
        d.name = d.name or next((short_name(n) for n in names if n), "")
        d.system = d.system or str(a.get("os_guess") or "")
        known = getattr(d, "_type", None)
        typ, why = a.get("device_type"), a.get("device_reasoning")
        if typ and (known is None or certainty(typ, why) > certainty(*known[:2])):
            d._type = (typ, why, a.get("device_confidence"))
        d._ports = getattr(d, "_ports", None) or [p for p, _proto in run.record.services(s.ip)]
        gateway = ((run.record.stats.get("network") or {}).get("gateway") or "")
        d._gateway = getattr(d, "_gateway", False) or bool(gateway) and s.ip == gateway

    @staticmethod
    def _settle_kind(d: Device) -> None:
        typ, why, sure = getattr(d, "_type", None) or ("", "", "")
        d.kind = judge(typ, d.vendor, getattr(d, "_ports", None) or [], mac=d.mac, reasoning=why,
                       confidence=sure, os_guess=d.system, is_self=d.key == SELF,
                       is_gateway=getattr(d, "_gateway", False))[0]
        if d.key == SELF:
            d.name = "This appliance"

    # --- the findings of a run, by device ---------------------------------------------
    def _owner_of(self, found: _Found, run: _Run, wifi) -> str:
        """The key of the device that a finding is about; "" for nobody of ours."""
        if not found.radio:
            return run.keys.get(found.ip, "")
        f = found.finding
        mac = clean_mac(_tag_value(f, "own_device:"))
        if mac:
            return mac if mac in self.devices else ""
        radio = str(f.get("target") or "").lower()
        host = run.keys.get(clean_ip(wifi(f)), "")
        if host:
            self.radios[radio] = host
        return host or self.radios.get(radio) or f"wifi:{radio}"

    def _found(self, run: _Run) -> Dict[str, List[Tuple[str, _Found]]]:
        """device key -> what this run found on it: (subject of the thing to do, finding)."""
        out: Dict[str, List[Tuple[str, _Found]]] = {}
        wifi = risk.wifi_owner(run.record.run)
        for found in run.digest.todo:
            owner = self._owner_of(found, run, wifi)
            if not owner:
                continue
            if owner not in self.devices:
                self.devices[owner] = Device(owner, name="Your Wi-Fi", kind="access_point",
                                             last=run.moment)
            out.setdefault(owner, []).append(
                (_subject(found, self.devices[owner].kind), found))
        return out

    def play(self) -> None:
        self.radios: Dict[str, str] = {}                   # radio address -> device
        for run in self.runs:
            try:
                self._step(run)
            except Exception as e:  # noqa: BLE001
                log.warning("repairs: skipping run %s (%s)", run.moment.run_id, e)

    def _step(self, run: _Run) -> None:
        found = self._found(run)
        at: Dict[str, List[Sighting]] = {}
        for s in run.sightings:
            at.setdefault(run.keys[s.ip], []).append(s)
        concluded, alarms = self._not_repairable(run)
        for key, device in self.devices.items():
            here = sorted(at.get(key, ()), key=lambda s: main_address_first(s.ip, s.asset))
            if not here and key not in found and not device.cases:
                continue
            looks = self._looks(run, device, here, {f.action.id for _s, f in found.get(key, ())})
            result = self._begin_check(run, device, looks[0], bool(here)) if run.check else None
            self._take_in(device, found.get(key, ()), looks, run.moment, result)
            self._ask_about(device, looks, run.moment, result, bool(here))
            if here and not run.check:
                device.alarms = alarms.get(key, [])
                self._conclusions(device, run, looks[0], concluded.get(key, ()))

    @staticmethod
    def _looks(run: _Run, device: Device, here: List[Sighting], found: Set[str]) -> List[Look]:
        """The device in this run, at each of its addresses, the main one first."""
        looks = [Look(run.record, ip, device.key, mac, run.moment.when, run.moment.number,
                      found=found, programs=run.digest.programs.get(ip, {}),
                      beside=[s.ip for s in here if s.ip != ip], opened=device.opened)
                 for ip, mac in [(s.ip, s.mac) for s in here] or [("", "")]]
        for look in looks:
            device.opened |= look.open.keys()
        return looks

    def _begin_check(self, run: _Run, device: Device, look: Look, seen: bool) -> CheckResult:
        target = clean_ip(run.record.run.get("target"))
        result = CheckResult(run.moment.run_id, run.moment,
                             finished=bool(run.record.run.get("finished_at")),
                             broken=look.broken, seen=seen,
                             other=not seen and run.keys.get(target, device.key) != device.key)
        self.checks[(run.moment.run_id, device.key)] = result
        return result

    def _take_in(self, device: Device, found: Iterable[Tuple[str, _Found]], looks: List[Look],
                 now: Moment, result: Optional[CheckResult]) -> None:
        """Renew or open what this run reports."""
        fresh: Dict[tuple, Dict[tuple, Place]] = {}
        notes: Dict[tuple, List[_Found]] = {}
        filed = self.filed.setdefault(now.run_id, {})
        for subject, f in found:
            where = (f.action.id, subject)
            filed[str(f.finding.get("finding_id") or "")] = case_id(device.key, *where)
            if f.note:
                notes.setdefault((where, f.sign), []).append(f)
            else:
                self._place(fresh.setdefault((where, f.sign), {}), f, looks)
        for what in notes.keys() - fresh.keys():      # nothing else tells it: it stands for itself
            for f in notes[what]:
                self._place(fresh.setdefault(what, {}), f, looks)
        for (where, sign), places in fresh.items():
            case = device.cases.get(where)
            if case is None:
                action = next(iter(places.values())).held.action
                case = device.cases[where] = Case(
                    case_id(device.key, *where), device.key, self.rules.action(action), where[1],
                    old_ids=tuple(case_id(k, *where) for k in sorted(device.old_keys)))
            self._renew(case, sign, places, now)
            item = case.items[sign]
            told = item.reports() if (where, sign) in notes else ()
            item.notes = [f.finding for f in notes.get((where, sign), ())
                          if f.finding not in told]
            if result is not None:
                result.found.add((where, sign))

    @staticmethod
    def _place(places: Dict[tuple, Place], f: _Found, looks: List[Look]) -> None:
        """Put a finding where it belongs: at its port, at the address that it names."""
        look = next((look for look in looks if look.ip == f.ip), looks[0])
        known = places.get((f.port, look.ip))
        if known is not None:
            known.reports.append(f.finding)
            return
        places[(f.port, look.ip)] = Place(Held(f.finding, look, f.port, f.program,
                                               action=f.action.id,
                                               usual_ports=f.action.usual_ports), [f.finding])

    @staticmethod
    def _known_as(item: Item, held: Held) -> List[str]:
        """The names of this place among those of the item: the same port at the same address,
        or at the addresses that the device had before it got this one."""
        same = {t: p.held.seen for t, p in item.places.items() if p.held.port == held.port}
        here = held.seen
        return [t for t, seen in same.items() if seen.ip == here.ip] or [
            t for t, seen in same.items() if seen.ip not in here.beside
            and here.ip not in seen.beside]

    @classmethod
    def _renew(cls, case: Case, sign: tuple, places: Dict[tuple, Place], now: Moment) -> None:
        item = case.items.get(sign)
        again = item is not None and not item.open
        if not any(i.open for i in case.items.values()):
            case.periods.append(Period(now, came_back=again))
        elif again:
            case.periods[-1].came_back = True
        if item is None:
            item = case.items[sign] = Item(sign, now, now, next(iter(places.values())).reports[0])
        if again:
            item.returns, item.gone = item.returns + 1, None
        item.last = now
        item.sample = next(iter(places.values())).reports[0]
        for place in places.values():
            port, known = port_text(place.held.port), cls._known_as(item, place.held)
            name = known[0] if known else port if port not in item.places \
                else f"{port} {place.held.seen.ip}"
            place.since = min((item.places.pop(t).since for t in known), default=now.number)
            place.held.wanders = item.wanders
            item.places[name] = place
            item.pending.pop(name, None)

    def _ask_about(self, device: Device, looks: List[Look], now: Moment,
                   result: Optional[CheckResult], seen: bool) -> None:
        """What does this run say about everything it did not report?"""
        for where, case in device.cases.items():
            for sign, item in case.items.items():
                for text, place in list(item.places.items()):
                    if place.held.seen.number == now.number:
                        continue                                    # just found there
                    if not seen and not str(place.held.finding.get("type")).startswith(
                            ("wifi_", "open_wifi")):
                        continue
                    answer = ask(place.held, looks, item.last.number == now.number,
                                 place.reports)
                    if result is not None:
                        result.answers.setdefault((where, sign), {})[text] = answer
                    if answer.value == GONE:
                        self._proven(case, item, text, answer, now)

    @staticmethod
    def _proven(case: Case, item: Item, text: str, answer: Answer, now: Moment) -> None:
        place = item.places.pop(text)
        item.pending[text] = answer
        if item.places:
            if any(p.since == now.number and p.held.port != place.held.port
                   for p in item.places.values()):                          # it has moved
                item.wanders = True
                for other in item.places.values():
                    other.held.wanders = True
            return
        item.gone, item.pending = (now, item.pending), {}
        item.sample = place.reports[0]
        period = case.periods[-1]
        period.answers += [(item, where, a) for where, a in item.gone[1].items()]
        if not case.open:
            period.until = now

    # --- conclusions and alarms ----------------------------------------------------------
    def _not_repairable(self, run: _Run) -> Tuple[Dict[str, list], Dict[str, list]]:
        """The attack chains of a run and its alarms, by device. No deed ends an alarm, but
        both count in the grade of the device."""
        out: Tuple[Dict[str, List[dict]], Dict[str, List[dict]]] = {}, {}
        for into, findings in zip(out, run.digest.conclusions):
            for f in findings:
                into.setdefault(run.keys.get(clean_ip(f.get("target")), ""), []).append(f)
        return out

    def _conclusions(self, device: Device, run: _Run, look: Look, chains: Iterable[dict]) -> None:
        for name, chain in list(device.chains.items()):
            if all(any(device.cases[w].items[s].last.number == look.number for w, s in group)
                   for group in chain.groups):
                del device.chains[name]             # its parts are here, and nobody concluded it
        pool = {str(i): f for i, f in enumerate(run.record.findings)} if chains else {}
        for f in chains:
            # A part of it that no deed ends (a note, an alarm) cannot end it either.
            groups = [g for g in (self._items_of(device, [pool[k] for k in group], look.number)
                                  for group in rests_on(f, pool)) if g]
            if groups:
                device.chains[str(f.get("type"))] = Chain(f, groups)
            else:
                device.alarms = device.alarms + [f]

    @staticmethod
    def _items_of(device: Device, findings: List[dict], number: int) -> Set[tuple]:
        return {(where, sign) for where, case in device.cases.items()
                for sign, item in case.items.items() if item.last.number == number
                and any(g is f or g.get("finding_id") == f.get("finding_id")
                        for g in item.reports() for f in findings)}


def _whereabouts(d: Device, runs: List[_Run], newest: float) -> str:
    """"away" when a later scan of its network looked and did not find it."""
    if d.key == SELF or d.last is None:
        return "here"
    if newest - d.last.when > OLD_DAYS * 86400:
        return "old"
    if d.key.startswith("wifi:"):
        return "here"
    for run in reversed(runs):
        if run.moment.number <= d.last.number:
            return "here"
        wide = any(n.num_addresses > 1 for n in run.record.networks)
        if wide and not run.check and run.record.searched(d.ip):
            return "away"
    return "here"


def build(runs: Iterable[dict], rules: Optional[Rules] = None, keep: bool = False,
          escalate: bool = True) -> Story:
    """The story of all things to do from these runs (any order; none is changed). `keep`: this
    is only a look at some of them, so what is remembered about the others stays. `escalate`:
    the setting that lets attack chains and used holes move a grade (``reporting.risk``)."""
    runs, rules = list(runs), rules or load_rules()
    for gone in () if keep else _DIGESTS.keys() - {str(r.get("run_id")) for r in runs}:
        _DIGESTS.pop(gone, None)
    replay = _Replay(runs, rules)
    replay.play()
    ordinary = [r for r in replay.runs if not r.check and r.record.run.get("finished_at")]
    newest = ordinary[-1] if ordinary else None
    last_scan = next((r for r in reversed(ordinary) if r.sightings), newest)
    left = Counter(rules.why_left_out(f) for f in last_scan.record.findings) if last_scan \
        else Counter()
    left.pop("", None)
    end = max((r.moment.when for r in replay.runs), default=0.0)
    # (One with nothing but an alarm has no thing to do, and counts in the grade all the same.)
    devices = {k: d for k, d in replay.devices.items() if d.cases or d.alarms or d.chains}
    for d in devices.values():
        d.state, d.escalate = _whereabouts(d, replay.runs, end), escalate
    return Story(devices, replay.checks, left, last_scan.moment if last_scan else None,
                 len(replay.runs), replay.filed, [r.moment for r in replay.runs])


def escalates(config) -> bool:
    return bool(getattr(config, "correlate_risk_escalation", True))


_told: Dict[str, Tuple[tuple, Story]] = {}      # results folder -> (its files, the story)
_telling = threading.Lock()


def load(config, running: str = "") -> Story:
    """The story of all stored runs, told anew only when one of them has changed. `running`:
    the run that is going on now; it saves its result again and again, and what it found counts
    when it has ended. Read the story, never change it."""
    folder = str(config.results_dir)
    with _telling:
        files = tuple((path.name, stamp) for path, stamp in history._files(config)
                      if path.stem != running or not running)
        known = _told.get(folder)
        if known is None or known[0] != files:
            known = (files, build((r for r in history.load_all_runs(config)
                                   if not running or r.get("run_id") != running),
                                  escalate=escalates(config)))
            _told.clear()                             # one appliance has one folder
            _told[folder] = known
        return known[1]
