# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The device inventory: what every scan together knows about the network.

One row per DEVICE. ``core.device_match`` decides which sightings are the same one: by MAC
across DHCP leases, by address where a scan recorded no MAC; the appliance itself, which
never sees its own, is one row (``SELF``) whatever address it had (``core.vantage``). Runs
are read newest first and the newest information wins, except that hearing a device never
replaces scanning it. Wi-Fi stations and sensors are listed apart: they are not hosts
(``core.schema.host_assets`` is the one definition).

Reads defensively (malformed result JSON is skipped). The result is cached and
recomputed when the set/mtimes of the result files change.
"""
from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Callable, Dict, Iterable, List, Optional
from urllib.parse import quote

from core import vantage
from core.baseline import RunRecord, finding_key, is_derived, open_services, rests_on
from core.device_kinds import certainty
from core.device_match import (SELF, Sighting, assign, clean_ip, clean_mac,
                               main_address_first)
from core.schema import SEVERITY_RANK, moment, run_networks
from reporting import history, risk
from reporting.topology import known_facts

log = logging.getLogger("sentinel.dashboard.assets")

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
KIND_LABEL = {"wifi_ap": "Wi-Fi access point", "wifi_client": "Wi-Fi client",
              "esp_sensor": "Sensor"}
_SCALARS = ("vendor", "hostname", "os_guess", "device_type", "device_confidence",
            "device_reasoning")
_WIFI_FIELDS = ("ssid", "channel", "encryption", "signal")


def _rank(sev) -> int:
    return SEVERITY_RANK.get(str(sev).lower(), 0)


def _sev_from_rank(r: int) -> str:
    for s in SEV_ORDER:
        if SEVERITY_RANK.get(s) == r:
            return s
    return "info"


def _signature(results_dir) -> tuple:
    try:
        return tuple(sorted((p.name, p.stat().st_mtime_ns)
                            for p in results_dir.glob("*.json")))
    except OSError:
        return ()


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _list(v) -> list:
    return list(v) if isinstance(v, (list, tuple, set)) else []


def ip_order(value) -> tuple:
    """Numeric order for addresses (.9 before .10); anything else after them."""
    try:
        ip = ipaddress.ip_address(str(value))
        return (0, ip.version, int(ip), "")
    except ValueError:
        return (1, 0, 0, str(value))


def _href(key: str) -> str:
    return "/assets/" + quote(key, safe="/:", errors="replace")


def _services(asset: dict) -> List[dict]:
    """The open ports of one sighting, with what is known about each. A sensor on the wire
    also files ICMP message numbers as "ports"; those are none."""
    rows = []
    for (port, proto), p in sorted(open_services(asset).items()):
        if proto not in ("tcp", "udp"):
            continue
        version = " ".join(str(p[k]) for k in ("product", "version", "extrainfo") if p.get(k))
        rows.append({"port": port, "proto": proto, "service": str(p.get("service") or ""),
                     "version": version or str(p.get("banner") or "")})
    return rows


def _heard(record: dict, key: str) -> str:
    """A field of a radio as text. airodump-ng writes the signal -1 for "unknown"."""
    text = str(record.get(key) or "")
    return "" if key == "signal" and text.split()[:1] == ["-1"] else text


def _names(asset: dict) -> List[dict]:
    """Every name the device goes by, with where it came from."""
    out, seen = [], set()

    def add(name, source):
        name = str(name or "").strip()
        if name and name.lower() not in seen:
            seen.add(name.lower())
            out.append({"name": name, "source": source})
    extra = _dict(asset.get("extra"))
    for n in _list(_dict(extra.get("identity")).get("names")):
        if isinstance(n, dict):
            add(n.get("name"), str(n.get("source") or ""))
    add(asset.get("hostname"), "")
    for n in _list(_dict(extra.get("passive")).get("names")):
        if isinstance(n, dict):
            add(n.get("name"), str(n.get("source") or "heard on the network"))
        else:
            add(n, "heard on the network")
    return out


def _method_label(token: str) -> str:
    from core.hostdisc import FOUND_LABELS
    return FOUND_LABELS.get(token, token.replace("-", " ").replace("_", " "))


def _found_by(asset: dict, scanned: bool) -> List[str]:
    """How a sighting came about. Runs from before discovery was recorded only show
    whether the host was scanned or overheard."""
    labels = [_method_label(str(m)) for m in _list(asset.get("discovered_by"))]
    if not labels:
        if scanned:
            labels.append("Answered a scan")
        if _dict(asset.get("extra")).get("observed_by"):
            labels.append("Seen in network traffic")
    return labels


@dataclass
class _Scan:
    """One run, as far as the inventory cares."""
    number: int
    run_id: str
    started: str
    when: float
    workflow: str
    record: RunRecord                    # what it looked at, and what it left out
    router: str                          # its address, "" when the run does not say (it only listened)


@dataclass
class _Seen(Sighting):
    """One host in one run."""
    scan: Optional[_Scan] = None
    status: str = "not_scanned"          # scanned | partial | not_scanned (risk.assess_host)
    services: List[dict] = field(default_factory=list)
    findings: List[dict] = field(default_factory=list)
    # what later scans that did not list it found about its Wi-Fi: (finding, _Scan)
    wifi_since: List[tuple] = field(default_factory=list)

    @property
    def scanned(self) -> bool:
        return self.status != "not_scanned"


def _finding_row(f: dict, scan: _Scan) -> dict:
    return {"severity": _sev_from_rank(_rank(f.get("severity", "info"))),
            "title": str(f.get("title") or ""), "detail": str(f.get("detail") or ""),
            "words": risk.in_words(f), "module": str(f.get("module") or ""), "run_id": scan.run_id,
            "started_at": scan.started, "unchecked": False, "gone_at": ""}


def _same_finding(f: dict) -> tuple:
    """What makes two reports about one device the same finding. A port has one finding of
    a kind, however its service was named that day; without a port the title tells them
    apart, and for Wi-Fi the radio: two may use one name."""
    return clean_mac(f.get("target")), _identity(
        *(str(f.get(k) or "") for k in ("module", "type", "title", "evidence")),
        tuple(map(str, _list(f.get("tags")))))


@lru_cache(maxsize=8192)                 # most findings are in every scan
def _identity(module: str, ftype: str, title: str, evidence: str, tags: tuple) -> tuple:
    key = finding_key({"module": module, "type": ftype, "title": title,
                       "evidence": evidence, "tags": tags}, "")
    return (key, "" if key.split("|")[3] else title)


_RADIO_ALARMS = ("blue.esp_sensor", "blue.kismet_monitor")
OPEN, GONE, UNKNOWN = "open", "gone", "unknown"


def _judge(f: dict, scan: _Scan, scans: List[_Scan], sightings: Iterable[_Seen] = (),
           doubt: bool = False) -> tuple:
    """``(standing, when it was found gone)`` of a finding of `scan` that nothing later
    reported. The later `sightings` of the device tell; about a Wi-Fi network every later one
    of the `scans` can, as long as it heard it."""
    about_wifi = bool(clean_mac(f.get("target")))
    if about_wifi:
        scanned = {n.scan.number for n in sightings if n.scanned}
        later = ((s, "", s.number in scanned) for s in scans if s.number < scan.number)
    else:
        later = ((n.scan, n.ip, n.scanned) for n in sightings if n.run < scan.number)
    for newer, ip, scanned_it in later:
        if about_wifi and newer.record.still_on_air(f):
            break
        gone = newer.record.settles(f, ip, scan.record)
        if gone:
            return GONE, newer.started
        doubt = doubt or (gone is None and scanned_it)
    return (UNKNOWN if doubt else OPEN), ""


class _Device:
    """One device, built from its sightings newest first.

    What an older scan found stays open until a newer one looked at the same thing again:
    a quick scan after a deep one disproves nothing it did not check."""

    def __init__(self, key: str, scans: List[_Scan]) -> None:
        self.key = key
        self.scans = scans                   # all there are, newest first
        self.ips: List[str] = []             # most recent first
        self.mac = ""
        self.scalars = {k: "" for k in _SCALARS}
        self.os_match = ""
        self.names: Dict[str, dict] = {}
        self.found_by: List[str] = []
        self.on_wifi: dict = {}              # its Wi-Fi connection, when a scan heard it
        self.ports: set = set()
        self.seen: List[_Seen] = []
        self.scan: Optional[_Seen] = None    # the newest one that checked its ports
        self.services: Dict[tuple, dict] = {}         # (port, proto) -> what is open
        self.findings: Dict[tuple, dict] = {}         # open: found, and not disproved since
        self.earlier: Dict[tuple, dict] = {}          # gone, or nobody can tell
        self.standing: Dict[tuple, str] = {}          # finding -> OPEN | GONE | UNKNOWN
        self.alarms: Dict[tuple, dict] = {}           # the newest report of each radio alarm
        self.history: List[dict] = []

    def add(self, s: _Seen) -> None:
        asset, scan = s.asset, s.scan
        if s.ip not in self.ips:
            self.ips.append(s.ip)
        self.mac = self.mac or s.mac
        if asset.get("device_type") and (not self.scalars["device_type"] or certainty(
                asset["device_type"], asset.get("device_reasoning")) > certainty(
                self.scalars["device_type"], self.scalars["device_reasoning"])):
            # A quick scan's "general-purpose host" does not undo an earlier "printer".
            # A type, how sure and why belong together.
            for k in ("device_type", "device_confidence", "device_reasoning"):
                self.scalars[k] = str(asset.get(k) or "")
        if asset.get("os_guess") and not self.scalars["os_guess"]:
            # nmap's guess comes with a match in per cent; what a device says itself does not
            self.os_match = str(asset.get("os_accuracy") or "")
        for k in ("vendor", "hostname", "os_guess"):
            self.scalars[k] = self.scalars[k] or str(asset.get(k) or "")
        for n in _names(asset):
            self.names.setdefault(n["name"].lower(), n)
        wifi = _dict(_dict(asset.get("extra")).get("wifi"))
        if wifi and not self.on_wifi:
            self.on_wifi = {**{k: _heard(wifi, k) for k in ("ssid", "channel", "signal")},
                            "started_at": scan.started}
        self.found_by = self.found_by or _found_by(asset, s.scanned)
        self._add_services(s)
        own = [(f, scan) for f in sorted(s.findings, key=is_derived)]    # after what it rests on
        for f, by in s.wifi_since + own:
            known = _same_finding(f)
            if f.get("module") in _RADIO_ALARMS:
                self.alarms.setdefault(known, f)
            if known not in self.standing:
                since = self.scan is not None and self.scan.scan.number < by.number
                row = {**_finding_row(f, by), "unchecked": since}
                self.standing[known], row["gone_at"] = self._stands(f, s, by, since)
                (self.findings if self.standing[known] == OPEN else self.earlier)[known] = row
        self.seen.append(s)
        if s.scanned:
            self.scan = self.scan or s
        worst = max((_rank(f.get("severity", "info")) for f in s.findings), default=0)
        self.history.append({"run_id": scan.run_id, "started_at": scan.started, "ip": s.ip,
                             "when": scan.when, "workflow": scan.workflow,
                             "open_ports": sorted({p["port"] for p in s.services}),
                             "worst": _sev_from_rank(worst), "scanned": s.scanned})

    def _add_services(self, s: _Seen) -> None:
        """The ports of the newest port scan are open, and so are those the device was heard
        using since. One that only an older scan found is, if no newer one checked it."""
        newer = [n for n in self.seen if n.scanned]
        for p in s.services:
            port = (p["port"], p["proto"])
            self.ports.add(p["port"])
            if not newer:
                if s.scanned or port not in self.services:
                    self.services[port] = dict(p, heard=not s.scanned, unchecked="")
            elif s.scanned and port not in self.services and all(
                    n.scan.record.port_checked(n.ip, *port) is False for n in newer):
                self.services[port] = dict(p, heard=False, unchecked=s.scan.started)

    def _stands(self, f: dict, s: _Seen, scan: _Scan, since: bool) -> tuple:
        """:func:`_judge` for one of its own, known from the sighting `s`. `since`: the device
        was scanned again after `scan` reported it."""
        if is_derived(f):                        # comes and goes with what it rests on
            parts = [[GONE if self._was_no_attack(s.findings[i]) else
                      self.standing.get(_same_finding(s.findings[i])) for i in group]
                     for group in rests_on(f, dict(enumerate(s.findings)))]
            if any(p and all(x == GONE for x in p) for p in parts):
                return GONE, ""
            if any(OPEN in p for p in parts):
                return OPEN, ""
            return (UNKNOWN if since else OPEN), ""
        a_note = _rank(f.get("severity")) == 0   # is news only while it is
        return _judge(f, scan, self.scans, self.seen, doubt=since and a_note)

    def _was_no_attack(self, f: dict) -> bool:
        """Is this an alarm of a radio sensor that a newer scan reports milder, or as the own
        access point's doing? Then a chain that took it for an attack is over, although the
        alarm itself is still there: a router sends such messages every day."""
        now = self.alarms.get(_same_finding(f)) if f.get("module") in _RADIO_ALARMS else None
        return now is not None and now is not f and (
            _rank(now.get("severity")) < _rank(f.get("severity"))
            or "deauth:own" in _list(now.get("tags")))

    def row(self) -> dict:
        def listed(found: Dict[tuple, dict]) -> List[dict]:
            newest_first = sorted(found.values(), key=lambda f: moment(f["started_at"]),
                                  reverse=True)
            return sorted(newest_first, key=lambda f: -_rank(f["severity"]))
        findings = listed(self.findings)
        services = [self.services[port] for port in sorted(self.services)]
        worst = max(map(_rank, (*(h["worst"] for h in self.history),
                                *(f["severity"] for f in (*findings, *self.earlier.values())))))
        current = {s["port"] for s in services}
        latest = self.scan.scan if self.scan else None
        told = next((s.run for s in self.seen if s.scan.router), None)     # which is the router
        return {
            "key": self.key, "href": _href(self.key), "kind": "host",
            "is_self": self.key == SELF, "on_wifi": self.on_wifi,
            "is_gateway": any(s.run == told and s.ip == s.scan.router for s in self.seen),
            "ip": self.ips[0], "ips": sorted(self.ips, key=ip_order), "mac": self.mac,
            **self.scalars, "os_match": self.os_match,
            "names": list(self.names.values()), "found_by": self.found_by,
            "services": services,
            "scan": {"run_id": latest.run_id, "started_at": latest.started,
                     "partial": self.scan.status == "partial"} if latest else None,
            "current_ports": sorted(current), "earlier_ports": sorted(self.ports - current),
            "open_ports": sorted(self.ports),           # ever seen open
            "worst": _sev_from_rank(worst), "worst_rank": worst,         # ever
            "current_worst": findings[0]["severity"] if findings else "info",
            "latest_run": latest.run_id if latest else self.history[0]["run_id"],
            "findings": findings, "earlier_findings": listed(self.earlier),
            "times_seen": len({h["run_id"] for h in self.history}),
            "last_seen": self.history[0]["started_at"],
            "first_seen": self.history[-1]["started_at"], "history": self.history,
        }


def _by_target(run: dict, owner: Callable[[dict], str]) -> Dict[str, List[dict]]:
    """Its findings by what they are about. One about the Wi-Fi of a host is there twice: for
    the host, and for the access point, which has a page of its own."""
    out: Dict[str, List[dict]] = {}
    for f in _list(run.get("findings")):
        if isinstance(f, dict) and risk.finding_class(f) not in ("notice", "change"):
            target = clean_ip(f.get("target")).lower()
            for about in {target, clean_ip(owner(f)) or target}:
                out.setdefault(about, []).append(f)
    return out


def _hosts_in(run: dict, scan: _Scan, hosts: Dict[str, dict], own: Iterable[str],
              reported: Dict[str, List[dict]]) -> List[_Seen]:
    """The sightings of one run. `reported`: its findings by target."""
    lists = {"unswept": risk.unswept_hosts(run), "cut_short": risk.cut_short_hosts(run),
             "silent": risk.silent_hosts(run)}
    own = {clean_ip(ip) for ip in own}
    out = []
    for name, asset in hosts.items():
        try:
            ip = clean_ip(name)
            findings = reported.get(ip, [])
            status = risk.assess_host(name, asset, findings, _dict(run.get("stats")), **lists,
                                      finished=bool(run.get("finished_at")))["status"]
            out.append(_Seen(run=scan.number, when=scan.when, ip=ip,
                             mac=clean_mac(asset.get("mac")),
                             own=ip in own or vantage.is_loopback(ip), asset=asset, scan=scan,
                             status=status, services=_services(asset), findings=findings))
        except Exception as e:  # noqa: BLE001 — one odd record must not hide the others
            log.warning("asset inventory: skipping %r in run %s (%s)", name, scan.run_id, e)
    return out


def _own_device(f: dict) -> str:
    """The device that a finding of blue.side_doors names, "" for any other finding."""
    return next((str(t)[11:] for t in _list(f.get("tags"))
                 if str(t).startswith("own_device:")), "")


def _hand_over(found: List[tuple], scan: _Scan, owner: Callable[[dict], str],
               sightings: List[_Seen]) -> List[tuple]:
    """Give findings about our Wi-Fi, by later scans that did not list its device, to that
    device. Only a scan that heard the same radio knows which it is. Returns the rest."""
    hosts, rest = {s.ip: s for s in sightings}, []
    macs = {s.mac: s for s in sightings if s.mac}
    for f, by in found:
        heard = str(f.get("target")).lower() in scan.record.others
        home = macs.get(_own_device(f)) or (hosts.get(clean_ip(owner(f))) if heard else None)
        (home.wifi_since if home else rest).append((f, by))
    return rest


def _other_row(key: str) -> dict:
    return {"key": key, "href": _href(key), "kind": "", "ip": key, "vendor": "", "hostname": "", **{k: "" for k in _WIFI_FIELDS},
            "worst_rank": 0, "status": {}, "history": [], "found": {}, "runs": set(),
            "proven": False}


def _add_other(rows: Dict[str, dict], scan: _Scan, asset: dict, findings: List[dict],
               scans: List[_Scan]) -> None:
    key, kind = str(asset["ip"]), str(asset["kind"])
    row = rows.setdefault(clean_mac(key) or key.lower(), _other_row(key))
    # A listener that only heard a phone may file it as an access point. One that is has a
    # network name, a channel or a cipher; short of that, being called a client counts.
    proven = kind == "wifi_ap" and any(asset.get(k) for k in ("ssid", "channel", "encryption"))
    if not row["kind"] or (proven and row["kind"] == "wifi_client") or (
            kind == "wifi_client" and row["kind"] == "wifi_ap" and not row["proven"]):
        row["kind"] = kind
    row["proven"] = row["proven"] or proven
    for k in ("vendor", "hostname", *_WIFI_FIELDS):
        row[k] = row[k] or _heard(asset, k)
    row["status"] = row["status"] or {
        k: v for k, v in _dict(asset.get("extra")).items()
        if isinstance(v, (str, int, float, bool)) and v != ""}
    worst = 0
    for f in findings:
        worst = max(worst, _rank(f.get("severity", "info")))
        if finding_key(f) not in row["found"]:
            row["found"][finding_key(f)] = {**_finding_row(f, scan),
                                            "gone_at": _judge(f, scan, scans)[1]}
    row["worst_rank"] = max(row["worst_rank"], worst)
    row["runs"].add(scan.run_id)
    row["history"].append({"run_id": scan.run_id, "started_at": scan.started, "ip": key,
                           "workflow": scan.workflow, "open_ports": [],
                           "worst": _sev_from_rank(worst)})


def _finish_other(row: dict, hosts_by_mac: Dict[str, dict]) -> dict:
    found = sorted(row.pop("found").values(), key=lambda f: -_rank(f["severity"]))
    host = hosts_by_mac.get(clean_mac(row["key"]))
    row.pop("proven")
    row.update(
        label=KIND_LABEL.get(row["kind"], row["kind"].replace("_", " ").capitalize()),
        worst=_sev_from_rank(row["worst_rank"]), current_worst=row["history"][0]["worst"],
        findings=found, times_seen=len(row.pop("runs")),
        last_seen=row["history"][0]["started_at"], first_seen=row["history"][-1]["started_at"],
        host={"ip": host["ip"], "href": host["href"]} if host else None)
    if host:                                  # the same device, seen by its radio
        row["href"] = _href(f"wifi/{row['key']}")
        host["wifi"] = {"label": row["label"], "href": row["href"], "ssid": row["ssid"],
                        "last_seen": row["last_seen"]}
    return row


def _searched(run: dict, record: RunRecord) -> List[str]:
    """The networks in which a run looked for hosts: its target. The scope it was declared to
    stay within can be larger, and nobody searched the rest of that."""
    aimed = run_networks({**run, "stats": {**_dict(run.get("stats")), "scope": []}})
    return list(map(str, aimed or record.networks))


def build(config) -> dict:
    """Every device of every saved run: ``{"hosts", "wireless", "sensors", "scans",
    "moved"}``. ``scans``: the runs that searched networks for hosts, newest first.
    ``moved``: address -> key of a device that was once known by that address only."""
    runs = sorted(history.load_all_runs(config), reverse=True,
                  key=lambda r: (moment(r.get("started_at")), str(r.get("run_id") or "")))
    own = vantage.appliance_addresses(runs)
    seen: List[_Seen] = []                   # newest first
    every: List[_Scan] = []                  # and so are these
    homeless: List[tuple] = []               # see _hand_over
    others: Dict[str, dict] = {}
    scans: List[dict] = []
    for number, run in enumerate(runs):
        try:
            record = RunRecord(run)
            scan = _Scan(number, str(run.get("run_id") or ""), str(run.get("started_at") or ""),
                         moment(run.get("started_at")), str(run.get("workflow") or ""),
                         record, known_facts(record.stats)[0])
            every.append(scan)
            owner = risk.wifi_owner(run)
            reported = _by_target(run, owner)
            sightings = _hosts_in(run, scan, scan.record.hosts, own[number], reported)
            seen += sightings
            homeless = _hand_over(homeless, scan, owner, sightings) + [
                (f, scan) for radio in record.others for f in reported.get(radio, ())
                if ("own_network" in _list(f.get("tags")) or _own_device(f)) and not owner(f)]
            # A run that only listened searched no network: that it does not name a device
            # does not mean the device was away.
            if scan.record.looked_for_hosts and scan.record.networks:
                scans.append({"run_id": scan.run_id, "started_at": scan.started,
                              "when": scan.when, "networks": _searched(run, scan.record)})
            for asset in _list(run.get("assets")):
                if isinstance(asset, dict) and asset.get("ip") \
                        and str(asset.get("kind") or "host") != "host":
                    about = list(reported.get(str(asset["ip"]).strip().lower(), []))
                    if asset["kind"] == "esp_sensor":         # what it detected, whoever did it
                        about += [f for found in reported.values() for f in found
                                  if f.get("module") == "blue.esp_sensor"]
                    _add_other(others, scan, asset, about, every)
        except Exception as e:  # noqa: BLE001 — one odd file must not empty the page
            log.warning("asset inventory: skipping run %s (%s)", run.get("run_id"), e)
    devices: Dict[str, _Device] = {}
    moved: Dict[str, str] = {}
    keys = assign(seen, {n for n, r in enumerate(runs) if vantage.recorded(r)})
    # A device can have two addresses in one run: the main one of them is its address now.
    for s, key in sorted(zip(seen, keys), key=lambda pair: (
            pair[0].run, main_address_first(pair[0].ip, pair[0].asset))):
        devices.setdefault(key, _Device(key, every)).add(s)
        if not s.mac and key not in (s.ip, SELF):
            moved.setdefault(s.ip, key)
    hosts = sorted((d.row() for d in devices.values()), key=lambda r: ip_order(r["ip"]))
    by_mac = {h["mac"]: h for h in hosts if h["mac"]}
    rows = sorted((_finish_other(r, by_mac) for r in others.values()),
                  key=lambda r: moment(r["last_seen"]), reverse=True)
    return {"hosts": hosts, "scans": scans,
            "moved": {ip: key for ip, key in moved.items() if ip not in devices},
            "wireless": [r for r in rows if r["kind"].startswith("wifi")],
            "sensors": [r for r in rows if not r["kind"].startswith("wifi")]}


def compute(config) -> list:
    """The IP hosts of the inventory, in address order."""
    return build(config)["hosts"]


def inventory(config, cache: dict) -> dict:
    """:func:`build`, cached; recomputed only when result files change."""
    sig = _signature(config.results_dir)
    if cache.get("sig") == sig and "data" in cache:
        return cache["data"]
    data = build(config)
    cache["sig"] = sig
    cache["data"] = data
    return data


def aggregate(config, cache: dict) -> list:
    """Cached :func:`compute`."""
    return inventory(config, cache)["hosts"]


def find(inv: dict, key: str) -> Optional[dict]:
    """The entry an asset URL names: its key, else the host now (or once) at that
    address. Never raises; None when unknown."""
    wanted = str(key or "").strip().lower()
    others = inv["wireless"] + inv["sensors"]
    if wanted.startswith("wifi/"):
        return next((r for r in others if r["key"].lower() == wanted[5:]), None)
    wanted = clean_mac(wanted) or clean_ip(wanted)
    for row in inv["hosts"] + others:
        if row["key"].lower() == wanted:
            return row
    return (next((h for h in inv["hosts"] if h["ip"].lower() == wanted), None)
            or next((h for h in inv["hosts"] if wanted in h["ips"]), None))


def invalidate(cache: dict) -> None:
    cache.pop("sig", None)
    cache.pop("data", None)
