# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the Topology page shows: one saved scan as a map of the network.

``payload`` turns a run file into plain data for the page and for ``/api/topology``: the
devices (name, kind, services, findings, what changed), the router they reach the internet
through, the groups they are drawn in, and the sentences the page prints. The page only
draws; every statement about the network is made here, from what the scan saved.

What keeps the map honest:

* A device is on the map when the scan really saw it (``core.baseline.present_hosts``, the
  rule of the asset page and of the change engine). An address that was only marked "up"
  is counted in a note, never drawn.
* The router is the one the run recorded. Without a record it is chosen by the report's
  rule (``core.topology_roles``), and a guess is called a guess.
* "Changes" come from the one change engine (``core.baseline.Comparison``). A device it
  did not see is "not seen in this scan", never "gone", and "nothing changed" is only said
  when both scans looked at the same things.
* No finding on a device whose ports were not checked does not read as "nothing wrong".

Run files can be megabytes, so each is parsed once and kept while it is unchanged. A
broken, old or tiny file gives an explained empty map, never an error.
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
import json
import logging
import re
import threading
from collections import Counter, OrderedDict
from pathlib import Path
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Tuple
from urllib.parse import quote

from core import baseline, device_names, topology_roles, vantage
from core.device_kinds import (GROUPS, KINDS, called, describe, group_of, in_sentence, judge,
                               short_name)
from core.radio import places, record
from core.radio.protocol import whole
from core.schema import (NO_TIME, SEVERITY_RANK, coerce_severity, host_assets, id_moment,
                         is_recheck, run_end, run_order, valid_run_id, workflow_title)
from dashboard.state import is_running
from reporting import risk
from reporting.topology import known_facts

log = logging.getLogger("sentinel.dashboard.topology")

ATTENTION = ("critical", "high", "medium")      # worst finding that needs somebody to look
# What a device can be marked with in the Changes view. It gets the first that applies; its
# notes say everything.
MARKS = ("new", "finding", "ports", "moved", "back", "resolved")
MAX_FINDINGS = 5                                # per device; the total is given beside them
MAX_NEW_FINDINGS = 4                            # among its changes, likewise
MAX_SERVICES = 60
MAX_DEVICES = 1500                              # drawn and listed; more is counted in a note
_KEEP_RUNS, _KEEP_MAPS = 6, 12
_LOOK_BACK = 40                                 # result files searched for a usable one

# group -> its icon and the word for it where there is little room
GROUP_LOOK = {"network": ("network", "Network"), "computers": ("monitor", "Computers"),
              "smart_home": ("bulb", "Smart home"), "personal": ("phone", "Phones"),
              "media": ("tv", "Media"), "unknown": ("question", "Unknown")}

# (port, protocol) -> what it is called, and what that means to somebody who does not know.
PORTS: Dict[Tuple[int, str], Tuple[str, str]] = {
    (21, "tcp"): ("FTP", "File transfer without encryption: passwords can be read on the way."),
    (22, "tcp"): ("SSH", "Encrypted remote login to a command line."),
    (23, "tcp"): ("Telnet", "Remote login without encryption: passwords can be read on the way."),
    (25, "tcp"): ("SMTP", "Mail server: accepts e-mail from other machines."),
    (53, "tcp"): ("DNS", "Looks up the addresses behind names for other devices."),
    (53, "udp"): ("DNS", "Looks up the addresses behind names for other devices."),
    (67, "udp"): ("DHCP", "Gives devices their address when they join the network."),
    (80, "tcp"): ("Web page", "A web page without encryption, often the settings of the device."),
    (110, "tcp"): ("POP3", "Mailbox access without encryption."),
    (111, "tcp"): ("RPC port mapper", "Tells other machines where services such as file sharing are."),
    (111, "udp"): ("RPC port mapper", "Tells other machines where services such as file sharing are."),
    (123, "udp"): ("NTP", "Tells other devices the time."),
    (135, "tcp"): ("Windows RPC", "Lets programs on different Windows machines talk to each other."),
    (137, "udp"): ("NetBIOS name", "Announces the name of a Windows machine."),
    (138, "udp"): ("NetBIOS", "Announces Windows machines and shares."),
    (139, "tcp"): ("File sharing (NetBIOS)", "The old way Windows shares files and printers."),
    (143, "tcp"): ("IMAP", "Mailbox access."),
    (161, "udp"): ("SNMP", "Reports the state of the device, often behind a well-known password."),
    (389, "tcp"): ("LDAP", "A directory of users and machines."),
    (443, "tcp"): ("Secure web page", "An encrypted web page, often the settings of the device."),
    (445, "tcp"): ("File sharing (SMB)", "How Windows shares files and printers."),
    (500, "udp"): ("VPN (IKE)", "Sets up VPN connections."),
    (515, "tcp"): ("Printing (LPD)", "Accepts print jobs."),
    (548, "tcp"): ("File sharing (AFP)", "The old way Macs share files."),
    (554, "tcp"): ("Video stream", "Live video, usually from a camera."),
    (631, "tcp"): ("Printing (IPP)", "Accepts print jobs."),
    (873, "tcp"): ("rsync", "Copies files between machines, often for backups."),
    (1194, "udp"): ("OpenVPN", "Accepts VPN connections."),
    (1433, "tcp"): ("SQL Server", "A Microsoft database."),
    (1723, "tcp"): ("PPTP", "An old kind of VPN that is no longer safe."),
    (1883, "tcp"): ("MQTT", "Passes messages between smart-home devices, without encryption."),
    (1900, "tcp"): ("UPnP", "Lets devices find each other and ask the router to open ports."),
    (1900, "udp"): ("UPnP", "Lets devices find each other and ask the router to open ports."),
    (2049, "tcp"): ("File sharing (NFS)", "How Linux machines share files."),
    (2375, "tcp"): ("Docker", "Controls the containers of this machine without a password."),
    (3232, "tcp"): ("ESP32 update", "Accepts new firmware over the network."),
    (3306, "tcp"): ("MySQL", "A database."),
    (3389, "tcp"): ("Remote Desktop", "Shows and controls the Windows desktop from elsewhere."),
    (4357, "tcp"): ("Home Assistant observer", "Shows whether Home Assistant is healthy."),
    (5060, "udp"): ("SIP", "Internet telephony."),
    (5351, "udp"): ("NAT-PMP", "Lets devices ask the router to open ports."),
    (5353, "udp"): ("mDNS", "Announces its name and services to the local network."),
    (5355, "tcp"): ("LLMNR", "Answers when a Windows machine asks the network for a name."),
    (5355, "udp"): ("LLMNR", "Answers when a Windows machine asks the network for a name."),
    (5357, "tcp"): ("Windows device discovery", "Lets Windows machines find printers and shares."),
    (5432, "tcp"): ("PostgreSQL", "A database."),
    (5555, "tcp"): ("Android debugging", "Gives full control of an Android device when it is open."),
    (5900, "tcp"): ("Screen sharing (VNC)", "Shows and controls the screen from elsewhere."),
    (5985, "tcp"): ("Windows remote management", "Lets an administrator control a Windows machine."),
    (6053, "tcp"): ("ESPHome", "Lets Home Assistant read and switch this device."),
    (6379, "tcp"): ("Redis", "An in-memory database, often without a password."),
    (6668, "tcp"): ("Tuya control", "Switches a Tuya smart device from the local network."),
    (7680, "tcp"): ("Windows Update sharing", "Passes Windows updates on to other PCs nearby."),
    (8008, "tcp"): ("Google Cast", "Receives video and music from phones."),
    (8009, "tcp"): ("Google Cast", "Receives video and music from phones."),
    (8080, "tcp"): ("Web page", "A web page on a second port, without encryption."),
    (8123, "tcp"): ("Home Assistant", "The web page of the system that controls the smart home."),
    (8266, "tcp"): ("ESP8266 update", "Accepts new firmware over the network."),
    (8443, "tcp"): ("Secure web page", "An encrypted web page on a second port."),
    (8883, "tcp"): ("MQTT (encrypted)", "Passes messages between smart-home devices."),
    (9100, "tcp"): ("Printing", "Prints whatever is sent to it."),
    (27017, "tcp"): ("MongoDB", "A database."),
    (32400, "tcp"): ("Plex", "Streams films and music to other devices."),
    (51820, "udp"): ("WireGuard", "Accepts VPN connections."),
    (57621, "tcp"): ("Spotify Connect", "Lets phones play music on this device."),
    (62078, "tcp"): ("Apple sync", "Used by an iPhone or iPad to sync with a computer."),
}
# The same service on a port of its own choice, by the name the scan gave it.
_SERVICE_PORT = {"ssh": (22, "tcp"), "telnet": (23, "tcp"), "ftp": (21, "tcp"),
                 "http": (80, "tcp"), "https": (443, "tcp"), "domain": (53, "tcp"),
                 "microsoft-ds": (445, "tcp"), "ms-wbt-server": (3389, "tcp"),
                 "vnc": (5900, "tcp"), "mysql": (3306, "tcp"), "postgresql": (5432, "tcp"),
                 "mqtt": (1883, "tcp"), "ipp": (631, "tcp"), "rtsp": (554, "tcp"),
                 "msrpc": (135, "tcp"), "upnp": (1900, "tcp"), "mdns": (5353, "udp"),
                 "redis": (6379, "tcp"), "mongodb": (27017, "tcp"), "smtp": (25, "tcp"),
                 "esphome-api": (6053, "tcp"), "rpcbind": (111, "tcp"), "nfs": (2049, "tcp")}


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _list(v) -> list:
    return list(v) if isinstance(v, (list, tuple, set)) else []


def _text(value, limit: int = 160) -> str:
    """One printable line. Names and titles come from devices on the network: control
    characters, halves of a character (no browser can be sent those) and the marks that
    reverse the direction of text are dropped."""
    s = "".join(c if c.isprintable() else " " if c.isspace() else "" for c in str(value or ""))
    s = " ".join(s.split())
    return s if len(s) <= limit else s[:limit - 1].rstrip() + "…"


def _sentence(text: str) -> str:
    text = text.strip()
    return text[:1].upper() + text[1:] + ("" if text[-1:] in ".!?…" else ".") if text else ""


def _net(text) -> Optional[ipaddress.IPv4Network]:
    """A real IPv4 network, or None: a single address is not one."""
    try:
        net = ipaddress.IPv4Network(str(text).strip(), strict=False)
    except ValueError:
        return None
    return net if net.prefixlen < 31 else None


def _inside(ip: str, net) -> bool:
    try:
        return net is not None and ipaddress.IPv4Address(ip) in net
    except ValueError:
        return False


def _once(rows: Iterable[dict]) -> List[dict]:
    """One row per device: a device that had two addresses in the scan has a row for each.
    The one that says most stands for it, with the worst finding of them all."""
    checked, out = ("scanned", "partial", "not_scanned"), {}
    for r in rows:
        other = out.get(r["key"])
        if other:
            best = min((other, r), key=lambda x: (x["role"] == "endpoint", checked.index(x["checked"])))
            r = {**best, "worst": max((other["worst"], r["worst"]), key=_rank)}
        out[r["key"]] = r
    return list(out.values())


def _count(n: int, one: str, many: str = "") -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def _the(n: int, noun: str) -> str:
    return f"the one {noun}" if n == 1 else f"the {n} {noun}s"


def _join(parts: List[str]) -> str:
    """"a", "a and b", "a, b and c"."""
    return parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1] \
        if parts else ""


def _rank(severity) -> int:
    return SEVERITY_RANK.get(str(severity or ""), -1)


def _port_text(port, proto: str = "tcp") -> str:
    return str(port) if proto == "tcp" else f"{port}/{proto}"


def _ports_text(ports: List[str]) -> str:
    return ("port " if len(ports) == 1 else "ports ") + _join(ports)


# --------------------------------------------------------------------------- #
# one device
# --------------------------------------------------------------------------- #
def _names(asset: dict) -> List[str]:
    """Every name the device goes by, in the order of the Assets page: its host name, then
    what else it said. A name is text or ``{"name", "source"}``, depending on which module
    saw it."""
    extra = _dict(asset.get("extra"))
    seen, out = set(), []
    for n in [asset.get("hostname"), *_list(_dict(extra.get("identity")).get("names")),
              *_list(extra.get("names")), *_list(_dict(extra.get("passive")).get("names"))]:
        name = _text(n.get("name") if isinstance(n, dict) else n, 80)
        low = name.lower()
        if not name or low in seen or low in (str(asset.get("ip")).lower(),
                                              str(asset.get("mac") or "").lower()):
            continue
        seen.add(low)
        out.append(name)
    return out


def _services(asset: dict) -> List[dict]:
    """Its open ports with a name and one plain sentence for each."""
    out = []
    for (port, proto), rec in sorted(baseline.open_services(asset).items()):
        if proto not in ("tcp", "udp"):
            continue
        said = _text(rec.get("service"), 40).lower()
        known = PORTS.get((port, proto)) or PORTS.get(_SERVICE_PORT.get(said, (0, "")))
        name, about = known or (said, "Not a port with a common use.")
        out.append({"port": port, "proto": proto, "name": name or "Unknown service",
                    "about": about, "change": "",
                    "version": _text(" ".join(str(rec[k]) for k in ("product", "version")
                                              if rec.get(k)), 80)})
    return out


def _device(ip: str, asset: dict, role: str = "endpoint", given: Optional[Dict[str, str]] = None,
            shared: Iterable[str] = (), **more) -> dict:
    """One row of the map. Every row has every key, so the page needs no special cases.
    ``given``: what the owner calls the devices (``core.device_names``); that comes first.
    ``shared``: the MACs that stand for several devices of the scan (``shared_in`` there)."""
    services = _services(asset)
    vendor, typ = _text(asset.get("vendor"), 300), _text(asset.get("device_type"), 300)
    kind, why = judge(typ, vendor, [s["port"] for s in services], mac=asset.get("mac"),
                      reasoning=_text(asset.get("device_reasoning"), 300),
                      confidence=_text(asset.get("device_confidence"), 10),
                      os_guess=_text(asset.get("os_guess"), 120),
                      is_self=role == "core", is_gateway=role == "gateway")
    key = device_names.key_of(ip, asset, role == "core", shared)
    numbers = {int(p) for p in _list(asset.get("open_ports"))
               if isinstance(p, int) or str(p).isdigit()}
    return {
        "id": ip, "ip": ip, "key": key, "vendor": _text(vendor, 80),
        "hostname": _text(asset.get("hostname"), 80), "mac": _text(asset.get("mac"), 20),
        "device_type": _text(typ, 80),
        "open_ports": sorted(numbers), "subnet": topology_roles.slash24(ip), "role": role,
        "kind": kind, "group": describe(kind).group,
        **_naming((given or {}).get(key, ""), _names(asset), role, kind, vendor), "tail": "",
        "worst": "", "findings": [], "findings_total": 0,
        "services": services[:MAX_SERVICES], "services_total": len(services),
        "why": why, "checked": "scanned", "checked_note": "", "change": None,
        "gap": "",              # why its ports were not (all) checked: see risk.assess_host
        "href": _href(key),
        "found": True,          # the scan saw it (else it is drawn from what else is known)
        "elsewhere": False,     # on another network than the router
        "place": "",            # where the owner found it: see _put_places
        **more,
    }


def _naming(own: str, names: List[str], role: str, kind: str, vendor: str) -> dict:
    """What the page prints under the disc, whether that is its own name, and every name.
    ``own``: what the owner calls the device; ``names``: what else it is called."""
    names = ([own] if own else []) + [n for n in names if n.lower() != own.lower()]
    named = bool(own or names and role != "core")
    return {"name": own or (short_name(names[0]) if named else called(kind, vendor)),
            "named": named, "names": names}


def _href(key: str) -> str:
    return "/assets/" + quote(key, safe="/:")


def _add_findings(row: dict, findings: List[dict]) -> None:
    rows = [{"severity": coerce_severity(f.get("severity", "info")),
             "title": _text(f.get("title"), 160) or "Finding without a title",
             "detail": _text(f.get("detail"), 280)} for f in findings]
    rows.sort(key=lambda f: -_rank(f["severity"]))
    row.update(findings=rows[:MAX_FINDINGS], findings_total=len(rows),
               worst=rows[0]["severity"] if rows else "")


def _findings_by_host(run: dict) -> Dict[str, List[dict]]:
    """What the scan found out about each address, without its notes about itself."""
    owner, out = risk.wifi_owner(run), {}
    for f in _list(run.get("findings")):
        if isinstance(f, dict) and risk.finding_class(f) not in ("notice", "change"):
            out.setdefault((owner(f) or str(f.get("target") or "")).strip().lower(), []).append(f)
    return out


# --------------------------------------------------------------------------- #
# the run files
# --------------------------------------------------------------------------- #
_HEAD = re.compile(r'"(run_id|workflow|target|started_at)"\s*:\s*("(?:[^"\\]|\\.)*")')


def _stat_key(path: Path) -> Optional[tuple]:
    try:
        st = path.stat()
    except OSError:
        return None
    return st.st_mtime_ns, st.st_size


class _RunFiles:
    """The result files of the appliance, each parsed once while it is unchanged."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self._runs: "OrderedDict[str, tuple]" = OrderedDict()   # path -> (stat, run | None)
        self._facts: Dict[str, tuple] = {}                      # path -> (stat, head, verdict)
        self.maps: "OrderedDict[tuple, dict]" = OrderedDict()   # finished payloads

    def newest_first(self, results: Path) -> List[tuple]:
        """``(path, stat key)`` of every result file, the scan that started last first. The
        time of the file is no guide: an old one is written again when it is marked as cut off."""
        found = [(p, _stat_key(p)) for p in Path(results).glob("*.json")
                 if not p.name.startswith(".")]              # the store's own temp files
        return sorted((f for f in found if f[1]), key=lambda f: run_order(self.head(*f)),
                      reverse=True)

    def load(self, path: Path, key: tuple) -> Optional[dict]:
        """The parsed run, or None when the file is not one."""
        hit = self._runs.get(str(path))
        if hit is None or hit[0] != key:
            try:
                run = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError, RecursionError) as e:
                log.warning("topology: %s cannot be read (%s)", path.name, e)
                run = None
            hit = self._runs[str(path)] = (key, run if isinstance(run, dict) else None)
        self._runs.move_to_end(str(path))
        while len(self._runs) > _KEEP_RUNS:
            self._runs.popitem(last=False)
        return hit[1]

    def _fact(self, path: Path, key: tuple) -> dict:
        hit = self._facts.get(str(path))
        if hit is None or hit[0] != key:
            if len(self._facts) > 4000:
                self._facts.clear()
            hit = self._facts[str(path)] = (key, {})
        return hit[1]

    def head(self, path: Path, key: tuple) -> dict:
        """run_id, workflow, target and started_at. They are the first things in the file,
        so choosing among a hundred runs does not take reading a hundred runs."""
        fact = self._fact(path, key)
        if "head" not in fact:
            try:
                with open(path, "rb") as fh:
                    text = fh.read(4096).decode("utf-8", "replace")
            except OSError:
                text = ""
            text = re.split(r'"(?:findings|assets|stats)"\s*:', text, maxsplit=1)[0]
            head: dict = {}
            for m in _HEAD.finditer(text):
                try:
                    head.setdefault(m.group(1), json.loads(m.group(2)))
                except ValueError:
                    continue
            fact["head"] = head if len(head) == 4 else {
                k: str((self.load(path, key) or {}).get(k) or "")
                for k in ("run_id", "workflow", "target", "started_at")}
        return fact["head"]

    def began(self, path: Path, key: tuple) -> float:
        """When its scan started. A damaged file cannot tell, but its name does."""
        head = self.head(path, key)
        return run_order(head)[0] if head["run_id"] else id_moment(path.stem)

    def fact(self, path: Path, key: tuple) -> dict:
        """What choosing a run takes, kept while the file is unchanged: has it ``devices``;
        were they ``probed``, not just overheard; is it ``comparable`` with a later scan,
        that is, did it finish and find any?"""
        fact = self._fact(path, key)
        if "devices" not in fact:
            run = self.load(path, key) or {}
            hosts = baseline.present_hosts(run)
            fact["devices"] = any(map(topology_roles.slash24, hosts))
            fact["probed"] = any(not _dict(a.get("extra")).get("observed_by")
                                 for a in hosts.values())
            fact["comparable"] = bool(hosts) and not baseline.unusable_reason(run)
        return fact


_files = _RunFiles()


def _previous(run: dict, own: tuple, files: List[tuple]
              ) -> Tuple[Optional[tuple], List[tuple], bool]:
    """``(before, older, probed)``: the scan to compare with, the ones before it, and whether
    :func:`_usable` must ask of those that they went looking for devices.

    The scan to compare with is the newest usable one of the same workflow and target, as in
    the report. Without one another kind of scan will do, if both went looking for devices:
    one that only overheard a few would make all the others look new."""
    here, target = run_order(run), str(run.get("target") or "")
    rows: Dict[bool, List[tuple]] = {True: [], False: []}
    for path, key in files:
        head = _files.head(path, key)
        when = run_order(head)
        if path != own[0] and NO_TIME < when[0] and when < here and head["target"] == target:
            rows[head["workflow"] == str(run.get("workflow") or "")].append((when, path, key))
    for same, found in rows.items():
        if same or _files.fact(*own)["probed"]:
            files = [(path, key) for _when, path, key in sorted(found, reverse=True)]
            before = next(_usable(files, not same), None)
            if before:
                return before, files[files.index(before) + 1:], not same
    return None, [], False


def _usable(files: Iterable[tuple], probed: bool) -> Iterator[tuple]:
    """Those that a later scan can be compared with. Each is read when it is its turn."""
    for path, key in files:
        fact = _files.fact(path, key)
        if fact["comparable"] and (fact["probed"] or not probed):
            yield path, key


# --------------------------------------------------------------------------- #
# what changed
# --------------------------------------------------------------------------- #
def _no_changes(reason: str) -> dict:
    return {"available": False, "text": reason, "compared": None, "notes": [], "missing": [],
            "counts": dict.fromkeys((*MARKS, "missing"), 0)}


def _day(ts) -> str:
    """"9 December", in the time zone of the appliance; "" when that is no date."""
    try:
        d = _dt.datetime.fromisoformat(str(ts).strip())
        d = (d if d.tzinfo else d.replace(tzinfo=_dt.timezone.utc)).astimezone()
    except (ValueError, OverflowError):
        return ""
    return f"{d.day} {d:%B}" + (f" {d.year}" if d.year != _dt.date.today().year else "")


def _changes(run: dict, before: dict, rows: Dict[str, dict], own: set,
             given: Optional[Dict[str, str]] = None, older: Iterable[dict] = (),
             running: bool = False) -> dict:
    """Marks every row with what changed since the scan ``before`` and returns the
    ``changes`` part of the payload. ``older``: the scans before that one, newest first; they
    tell a device that is back from a new one."""
    cmp = baseline.Comparison(run, before, older)
    if not cmp.hosts_comparable:
        return _no_changes("The earlier scan of this target recorded no devices, so there is "
                           "nothing to compare with.")
    hosts, services = cmp.host_changes(), cmp.service_changes()
    same_workflow = run.get("workflow") == before.get("workflow")
    notes: Dict[str, List[str]] = {}
    marks: Dict[str, set] = {}

    def note(ip: str, text: str, mark: str = "") -> None:
        notes.setdefault(ip, []).append(text)
        if mark:
            marks.setdefault(ip, set()).add(mark)

    # The appliance does not scan itself, so being listed says nothing about it.
    fresh = {ip: "The earlier scan did not see it." for ip in hosts["new_hosts"]}
    fresh.update({h["host"]: "Another device had this address in the earlier scan."
                  for h in hosts["replaced_hosts"]})
    alarming = [ip for ip in fresh.keys() - own if ip in rows and rows[ip]["worst"] in ATTENTION]
    for ip in fresh.keys() - own:
        note(ip, fresh[ip], "new")
        if ip in alarming:
            note(ip, f"It needs attention: the worst finding is {rows[ip]['worst']}.")
    for h in hosts["returned_hosts"]:
        if h["host"] not in own:
            day = _day(h["last_seen"])
            note(h["host"], "It is back: the earlier scan did not see it, but "
                 + (f"the one of {day} did" if day else "one before that did")
                 + (f", at {h['from']}" if h["from"] != h["host"] else "") + ".", "back")
    unasked = [ip for ip in hosts["first_checked_hosts"] if ip not in own]
    for ip in unasked:
        note(ip, "The earlier scan did not look for it, so it may have been here before.")
    for h in hosts["moved_hosts"]:
        note(h["host"], f"It had the address {h['from']} in the earlier scan.", "moved")
    for ip in hosts["added_addresses"]:
        if ip not in own:
            note(ip, f"Probably the same device as {hosts['second_addresses'][ip]}, which got "
                     "another address.", "moved")
    opened: Dict[str, List[str]] = {}
    closed: Dict[str, List[str]] = {}
    for name, out in (("new_services", opened), ("closed_services", closed)):
        for s in services[name]:
            if s["host"] not in fresh:
                out.setdefault(s["host"], []).append(_port_text(s["port"], s.get("proto", "tcp")))
    for ip, ports in opened.items():
        note(ip, f"Newly open: {_ports_text(ports)}.", "ports")
    for ip, ports in closed.items():
        note(ip, f"No longer open: {_ports_text(ports)}.", "ports")
    for s in services["changed_versions"]:
        if s["host"] in fresh:
            continue                      # what ran on the device before it says nothing
        note(s["host"], f"Port {_port_text(s['port'], s.get('proto', 'tcp'))} now runs "
             f"{_text(s['to'], 60) or 'something else'} (before: {_text(s['from'], 60) or 'unknown'}).",
             "ports")
    lesser: set = set()
    alarm = {ip: rows[ip]["worst"] for ip in alarming}  # how bad the worst new thing on it is
    unlike = bool(services["first_checked_services"] or services["not_checked_services"])
    kinds: set = set()             # "new", "worse": what the ones that need attention are
    if same_workflow:              # another kind of scan looks for other findings
        found, known = cmp.finding_changes(), rows.keys() - fresh.keys()
        then = {id(f) for f in cmp.prev.diffable}       # an older scan had other addresses
        new = _worst_first(run, [*(f for _key, f in found["new"]),
                                 *(dict(f, _was=was) for f, was in cmp.worse_findings())])
        for ip, f in [(ip, f) for ip in known for f in new.get(ip, []) if f["severity"] in ATTENTION]:
            alarm.setdefault(ip, f["severity"])
            kinds.add("worse" if f["was"] else "new")
        lesser = _finding_notes(
            note, known, new, _worst_first(run, (f for _key, f in found["first_checked"])),
            _worst_first(before, (f for _key, f in found["resolved"] if id(f) in then), cmp.now))
        unlike = unlike or bool(found["first_checked"] or found["not_checked"])
    blind = False
    for ip, row in rows.items():
        mark = next((m for m in MARKS if m in marks.get(ip, ())), "same")
        if row["checked"] != "scanned" and ip not in own:
            blind = True
            if not notes.get(ip):
                note(ip, "No change is known, but "
                     + ("its ports have not all been checked yet." if running else
                        "not all of its ports were checked."
                        if row["checked"] == "partial" or row["gap"] == "unfinished" else
                        "this scan has no port results for it."))
        row["change"] = {"state": mark, "notes": notes.get(ip, []), "alarm": alarm.get(ip, ""),
                         "opened": opened.get(ip, []), "closed": closed.get(ip, [])}
        for s in row["services"]:
            if _port_text(s["port"], s["proto"]) in opened.get(ip, []):
                s["change"] = "new"

    missing, shared = [], device_names.shared_in(cmp.prev.hosts)
    unseen = [h for h in hosts["missing_hosts"] if h["host"] not in own]
    for h in unseen:
        if not topology_roles.slash24(h["host"]):
            continue                      # known by an IPv6 address only
        ghost = _device(h["host"], _dict(cmp.prev.hosts.get(h["host"])), given=given,
                        shared=shared, id="was-" + h["host"], found=False)
        said = "Not seen in this scan. It may be switched off, asleep or out of reach."
        if h.get("probed_directly"):
            said = ("Not seen in this scan. It was asked directly and did not answer; it may be "
                    "switched off, asleep or out of reach.")
        if h.get("own_hotspot"):
            said = "Not seen in this scan. It has opened its own hotspot."
        elif h.get("heard_on_wifi"):
            said += " Its Wi-Fi radio was heard, so it is probably near."
        ghost.update(change={"state": "missing", "notes": [said], "alarm": "",
                             "opened": [], "closed": []},
                     checked="not_scanned", checked_note=said)
        missing.append(ghost)
    def devices(ips: Iterable[str]) -> int:         # one of them can have two addresses
        return len({rows[ip]["key"] for ip in ips})

    counts = {**{m: devices(ip for ip in marks if m in marks[ip] and ip in rows) for m in MARKS},
              "missing": len(missing)}
    undrawn = len(marks.keys() - rows.keys()) + len(unseen) - len(missing)
    # That this scan is not complete is said in every view, see _notes.
    remarks = [_scan_words(n) for n in cmp.notes() if not n.startswith("This run is incomplete")]
    if not same_workflow:
        remarks.append("The two scans were of different kinds, so a difference can also come "
                       "from how thoroughly each one looked.")
    unchecked = sum(1 for ip in hosts["not_checked_hosts"] if ip not in own)
    if unchecked:
        remarks.append(("This scan has not looked for " if running else "This scan did not look for ")
                       + f"{_count(unchecked, 'device')} of the earlier one"
                       + (" yet" if running else "") + ", so nothing is said about "
                       + ("it." if unchecked == 1 else "them."))
    if undrawn:
        remarks.append(f"{_count(undrawn, 'more device')} changed that this map does not draw.")
    if unlike and not running and not remarks:
        remarks.append("One of the two scans made checks that the other did not make, so this "
                       "comparison is not complete.")
    others = rows.keys() - own
    text = _changes_text(
        counts, alarming=devices(alarming), kinds=kinds, running=running, seen=devices(others),
        both=devices(ip for ip in others if ip in cmp.pairs), incomplete=bool(baseline.unusable_reason(run)),
        alike=not (remarks or unasked), blind=blind, lesser=len(lesser - marks.keys()))
    return {"available": True, "text": text, "notes": remarks, "missing": missing,
            "counts": counts,
            "compared": {"run_id": _text(before.get("run_id"), 200),
                         "workflow": _text(before.get("workflow"), 60),
                         "title": workflow_title(_text(before.get("workflow"), 60)),
                         "started_at": _text(before.get("started_at"), 40),
                         "same_workflow": same_workflow}}


def _scan_words(note: str) -> str:
    """A remark of the change engine or of the risk grading in the words of this page: a run
    is a scan here."""
    for old, new in (("previous run", "earlier scan"), ("previous one", "earlier one"),
                     ("This run", "This scan"), ("this run", "this scan"),
                     ("the run ended", "the scan ended"), ("two runs", "two scans")):
        note = note.replace(old, new)
    return _sentence(_text(note, 400))


def _worst_first(run: dict, found: Iterable[dict], now_at: Optional[Dict[str, str]] = None
                 ) -> Dict[str, List[dict]]:
    """Findings of ``run`` by the device they are about, the most severe one first.
    ``now_at``: where a device is now that had another address when they were made."""
    owner, out = risk.wifi_owner(run), {}
    for f in found:
        ip = owner(f) or str(f.get("target") or "")
        out.setdefault((now_at or {}).get(ip, ip), []).append(
            {"severity": coerce_severity(f.get("severity", "info")),
             "title": _text(f.get("title"), 100), "was": f.get("_was", "")})
    for rows in out.values():
        rows.sort(key=lambda f: -_rank(f["severity"]))
    return out


def _finding_notes(note, known: Iterable[str], new: dict, first_checked: dict, resolved: dict) -> set:
    """Notes how the findings of the ``known`` devices differ; those on which something of
    low severity does are returned. (On a new device every finding is new.) ``new``: also
    those that became worse, which say how severe they were."""
    lesser = set()
    for ip in known:
        news, gone = new.get(ip, []), resolved.get(ip, [])
        for f in news[:MAX_NEW_FINDINGS]:
            bad = f["severity"] in ATTENTION
            what = f"New {f['severity'] + ' ' if bad else ''}finding"
            if f["was"]:
                what = (f"This finding is {f['severity']} now (before: {f['was']})"
                        if _rank(f["severity"]) > _rank(f["was"]) else
                        "Now known to be exploited by attackers")
            note(ip, _sentence(f"{what}: {f['title']}"), "finding" if bad else "")
        more = news[MAX_NEW_FINDINGS:]
        worse = sum(1 for f in more if f["was"])
        if more:
            rest = [_count(len(more) - worse, "more new finding")] if len(more) > worse else []
            note(ip, "And " + _join(rest + [f"{worse} more that became worse"] * bool(worse)) + ".")
        for f in first_checked.get(ip, []):
            if f["severity"] in ATTENTION:
                note(ip, _sentence(f"The earlier scan did not check for this {f['severity']} "
                                   f"finding: {f['title']}"))
        for f in gone:
            if f["severity"] in ATTENTION:
                note(ip, _sentence(f"No longer reported ({f['severity']}): {f['title']}"), "resolved")
        if any(f["severity"] not in ATTENTION for f in [*news, *gone]):
            lesser.add(ip)
    return lesser


def _changes_text(counts: dict, *, alarming: int, kinds: set, running: bool, incomplete: bool,
                  seen: int, both: int, alike: bool, blind: bool, lesser: int) -> str:
    """The headline of the Changes view. "Nothing changed" is only said when both scans are
    complete, looked at the same things, and could see them."""
    parts = []
    if counts["new"]:
        parts.append(_count(counts["new"], "device is", "devices are") + " new"
                     + (f" ({alarming} {'needs' if alarming == 1 else 'need'} attention)" if alarming else ""))
    if counts["finding"]:
        parts.append(_count(counts["finding"], "known device has", "known devices have")
                     + (" a new or worse finding that needs attention" if len(kinds) == 2 else
                        " a finding that became worse" if "worse" in kinds else
                        " a new finding that needs attention"))
    if counts["back"]:
        parts.append(_count(counts["back"], "device is", "devices are") + " back")
    if counts["missing"]:
        parts.append(_count(counts["missing"], "device was", "devices were")
                     + " not seen in this scan")
    if counts["ports"]:
        parts.append(_count(counts["ports"], "device has changes in its",
                            "devices have changes in their") + " open ports")
    if counts["moved"]:
        parts.append(_count(counts["moved"], "device has", "devices have") + " a new address")
    if counts["resolved"]:
        parts.append(f"an earlier finding is no longer reported on {_count(counts['resolved'], 'device')}")
    if parts:
        return _sentence(("so far, " if running else "") + _join(parts))
    minor = f" Only minor findings differ, on {_count(lesser, 'device')}." if lesser else ""
    if running:
        return f"This scan is still running: no change so far on {_the(seen, 'device')} it has found.{minor}"
    if not both:
        return "The two scans have no device in common, so there is nothing to compare."
    if incomplete or not alike:
        return (f"No change was found on {_the(both, 'device')} that both scans saw"
                + (", but this scan is incomplete." if incomplete else ".") + minor)
    if blind:
        return ("No change was found: the same devices, and the same open ports wherever they "
                "could be checked." + minor)
    return ("The same devices with the same open ports." + minor if minor else
            "Nothing changed: the same devices with the same open ports.")


# --------------------------------------------------------------------------- #
# the router and the appliance
# --------------------------------------------------------------------------- #
def _unseen(run: dict, ip: str, running: bool) -> str:
    """Why the scan says nothing about an address that is known all the same."""
    if running:
        return "This scan has not seen it yet"
    return "This scan got no answer from it" if baseline.RunRecord(run).searched(ip) else \
        "This scan did not look at it"


def _router(rows: List[dict], net, gateway_ip: str, unseen: Callable[[str], str]) -> dict:
    """``{ip, how, assumed, why}``; no ip when nothing points to a router."""
    row, how = topology_roles.pick_gateway(rows, net, gateway_ip)
    if how != "known" and _inside(gateway_ip, net):
        return {"ip": gateway_ip, "how": "known", "assumed": False,
                "why": "The appliance sends its internet traffic through this address. "
                       + unseen(gateway_ip) + ", so nothing more is known."}
    if row is None:
        return {"ip": "", "how": "", "assumed": True,
                "why": "No device in this scan showed that it is a router. The lines only "
                       "mean that these devices share one network."}
    typ = _text(row["device_type"], 80)
    return {"ip": row["ip"], "how": how, "assumed": how in ("weak-type", "dot1"), "why": {
        "known": "The appliance sends its internet traffic through this address, so this is "
                 "measured, not guessed.",
        "type": f"It was recognised as “{typ}”.",
        "weak-type": f"A guess: it looks like “{typ}”, but the scan is not sure.",
        "dot1": f"A guess: {row['ip']} is the first address of the network, which is the "
                "one routers usually take."}[how]}


# --------------------------------------------------------------------------- #
# the sentences
# --------------------------------------------------------------------------- #
def _spread(run: dict, hosts: List[dict], net) -> List[Tuple[str, int]]:
    """``(network, how many of the devices are on it)``, the network of the router first. An
    address outside that one counts for the smallest network it is known to belong to: one the
    scan was pointed at, or one the appliance is part of; else for its /24."""
    stats = _dict(run.get("stats"))
    known = [n for n in map(_net, [*_list(_dict(stats.get("network")).get("lans")),
                                   *re.split(r"[,\s]+", str(run.get("target") or "")),
                                   *_list(stats.get("scope"))]) if n and n.prefixlen <= 24]
    tally: Counter = Counter()
    for h in hosts:
        tally[net if _inside(h["ip"], net) else
              max((n for n in known if _inside(h["ip"], n)), key=lambda n: n.prefixlen,
                  default=_net(h["subnet"]))] += 1
    return [(str(n), count) for n, count in
            sorted(tally.items(), key=lambda t: (t[0] != net, -t[1], t[0]))]


def _devices_text(hosts: List[dict], router: dict, nets: List[Tuple[str, int]], home: str,
                  own: set, labels: Counter, running: bool) -> str:
    """``nets``: see :func:`_spread`; ``home``: the network of the router; ``labels``: how many
    devices the map counts per group."""
    n, one = len(hosts), len(hosts) == 1
    they, reach, their = ("it", "reaches", "its") if one else ("they", "reach", "their")
    first = _count(n, "device was", "devices were") + " found" + (" so far" if running else "")
    if len(nets) == 1:
        first += f" on {nets[0][0]}"
    else:
        some = [f"{count} on {name}" for name, count in nets[:3]]
        if len(nets) > 3:
            some.append(f"{sum(c for _name, c in nets[3:])} on {_count(len(nets) - 3, 'other network')}")
        first += f": {_join(some)}"
    probably = "probably " if router["assumed"] else ""
    way = "through this appliance" if router["ip"] in own else f"through the router at {router['ip']}"
    if not router["ip"]:
        first += f". No router was recognised, so how {they} {reach} the internet is not known"
    elif nets[0][0] != home:
        first += (f". How {they} {reach} the internet is not known, because the router at "
                  f"{router['ip']} is on another network")
    elif len(nets) > 1:
        first += (f". Those on {home} {probably}reach the internet {way}; how the others do is "
                  "not known")
    elif one and hosts[0]["ip"] == router["ip"]:
        first += f": {probably}the router"
    elif router["ip"] in own:
        first += f", and this appliance is {their} way to the internet"
    else:
        first += f", and {they} {probably}{reach} the internet {way}"
    second = []
    others = [h for h in hosts if h["role"] == "endpoint"]
    groups = {h["group"] for h in others}
    if len(groups) == 1 and len(others) > 1:
        key, rest = next(iter(groups)), "them" if len(others) == n else "the others"
        second.append(f"none of {rest} could be identified" if key == "unknown" else
                      f"all of {rest} belong to one group: {in_sentence(GROUPS[key].label)}")
    elif groups:
        most = max(labels.values())
        biggest = [("“not identified”" if g.key == "unknown" else in_sentence(g.label)) + f" ({most})"
                   for g in GROUPS.values() if labels[g.key] == most]
        if most > 1 and len(biggest) < 3:
            second.append(f"the biggest group{' is' if len(biggest) == 1 else 's are'} {_join(biggest)}")
    alarms = [h for h in hosts if h["worst"] in ATTENTION]
    if len(alarms) == 1:
        second.append(f"one device needs attention: {alarms[0]['name']} at {alarms[0]['ip']}")
    elif alarms:
        second.append(f"{len(alarms)} devices need attention")
    else:
        second.append("no finding needs attention" + (" so far" if running else ""))
    return f"{first}. {_sentence(', and '.join(second))}"


def _risk_text(hosts: List[dict], running: bool) -> str:
    worst = Counter(h["worst"] for h in hosts)
    unread = [h for h in hosts if h["checked"] == "not_scanned"]
    unchecked, hidden = len(unread), Counter(h["worst"] for h in unread)
    alarms = [f"{worst[s]} {s}" for s in ATTENTION if worst[s]]
    n = sum(worst[s] for s in ATTENTION)
    text = (_count(n, "device needs", "devices need") + f" attention ({', '.join(alarms)})."
            if n else "No device has a finding of medium severity or higher"
            + (" so far." if running else "."))
    rest = [f"{count} {'has' if count == 1 else 'have'} {what}" for count, what in (
        (sum(worst[s] - hidden[s] for s in ("low", "info")), "only minor findings"),
        (worst[""] - hidden[""], "none")) if count]
    if rest:
        text += " " + _sentence(_join(rest))
    if unchecked:
        tried = any(h["gap"] not in ("never_probed", "discovery_only") for h in unread)
        them = _count(unchecked, "device")
        text += ((f" The ports of {them} have not been checked yet" if running else
                  f" The ports of {them} could not be checked" if tried else
                  f" This scan has no port results for {them}")       # an old one may not say why
                 + f"; {'it' if unchecked == 1 else 'they'} may still have problems.")
    return text


def _internet_text(router: dict, own: set, nets: List[Tuple[str, int]], home: str) -> str:
    text = "Everything outside this network. "
    if not router["ip"]:
        text += "This scan did not show which device leads there."
    elif nets[0][0] != home:
        text += "How the devices of this scan reach it is not known."
    else:
        text += (("The devices here " if len(nets) == 1 else f"The devices on {home} ")
                 + ("probably " if router["assumed"] else "") + "reach it through "
                 + ("this appliance." if router["ip"] in own else f"the router at {router['ip']}.")
                 + (" How the others do is not known." if len(nets) > 1 else ""))
    return text + " Sentinel scans your own network only, never the internet."


def _notes(run: dict, assets: List[dict], rows: List[dict], drawn: Iterable[str], dropped: int,
           running: bool) -> List[str]:
    """What a reader must know before trusting the picture. ``rows``: the devices it found;
    ``drawn``: the addresses that are on it, or would be if there was room."""
    out = []
    why = baseline.unusable_reason(run)
    if running:
        out.append("This scan is still running, so there may be more devices and findings than "
                   "are shown here.")
    elif why:
        out.append(f"This scan is incomplete ({why.replace('it ', '', 1)}), so devices may be "
                   "missing from the map.")
    inside = {str(a.get("ip")).strip() for a in host_assets(run) if isinstance(a, dict)}
    at: Dict[str, List[str]] = {}
    for r in rows:
        at.setdefault(r["key"], []).append(r["ip"])
    twice = [_join(ips) for ips in at.values() if len(ips) > 1]
    if twice:
        out.append(f"{_count(len(twice), 'device')} had two addresses in this scan and "
                   f"{'is' if len(twice) == 1 else 'are'} drawn at both, but counted once: "
                   + "; ".join(twice[:8]) + (f"; and {len(twice) - 8} more." if len(twice) > 8 else "."))
    six = [ip for ip in baseline.present_hosts(run) if not topology_roles.slash24(ip)]
    if six:
        out.append(f"{_count(len(six), 'more device has', 'more devices have')} only an IPv6 address, "
                   f"which this map does not draw. The asset page lists {'it' if len(six) == 1 else 'them'}.")
    silent = len(inside - set(drawn) - set(six))
    if silent:
        out.append(f"{_count(silent, 'more address is', 'more addresses are')} listed in this "
                   "scan, but nothing shows that a device answered there, so "
                   + ("it is" if silent == 1 else "they are") + " not drawn.")
    outside = {ip for ip in (str(a.get("ip") or "").strip() for a in assets
                             if str(a.get("kind") or "host") == "host")
               if topology_roles.slash24(ip) and ip not in inside}
    if outside:
        out.append(f"{_count(len(outside), 'address', 'addresses')} outside the scanned network "
                   "turned up in its traffic; these are not devices of this network.")
    unknown = record.of(run).get("rollcall", {}).get("unknown")
    n = whole(unknown.get("n")) if isinstance(unknown, dict) else None
    if n:
        out.append(f"{_count(n, 'unknown device was', 'unknown devices were')} heard on your Wi-Fi "
                   f"but did not answer, so {'it is' if n == 1 else 'they are'} not drawn.")
    if dropped:
        out.append(f"{dropped} more devices are not drawn here. The asset page lists all of them.")
    return out


# --------------------------------------------------------------------------- #
# the whole map
# --------------------------------------------------------------------------- #
_EMPTY = {
    "none": ("No scans yet", "Scan a network and its devices appear here as a map: the internet, "
                             "the router, and everything behind it."),
    "missing": ("This scan is not there any more", "It may have been deleted. Choose another "
                                                   "one from the list."),
    "unreadable": ("This scan cannot be read", "Its result file is damaged. Other scans are not "
                                               "affected; choose one from the list."),
    "radio": ("This scan has no network devices", "It only listened to radio. Wi-Fi stations and "
              "access points have no address on this network, so there is nothing to draw. "
              "What it heard is in its report."),
    "unfinished": ("No devices yet", "This scan has not finished. Devices appear here as soon as "
                                     "it finds them."),
    "cut": ("This scan did not finish", "It ended before it found any device. Choose another one "
                                        "from the list, or start a new scan."),
    "ipv6": ("Only IPv6 devices", "Every device that this scan found has an IPv6 address only, "
                                  "and this map does not draw those. The asset page lists them."),
    "nothing": ("This scan found no devices", "Nothing answered on the scanned network, or the "
                                              "scan was not a network scan."),
}


def _blank(key: str, run: Optional[dict] = None, running: bool = False) -> dict:
    title, text = _EMPTY[key]
    return {"run": _run_meta(run, running) if run else None, "hosts": [], "extra": [], "groups": [],
            "kinds": {}, "network": "", "router": None, "appliance": None,
            "changes": _no_changes(""),
            "texts": {"devices": text, "risk": "", "changes": "", "internet": ""},
            "notes": [], "empty": {"key": key, "title": title, "text": text}}


def _is_running(run: dict, active: Optional[dict]) -> bool:
    """Is this the scan that runs right now? ``active``: what the dashboard knows about that
    one, whoever started it."""
    return run_end(run)[0] == "unfinished" and is_running(run, active)


def _run_meta(run: dict, running: bool = False) -> dict:
    started = _text(run.get("started_at"), 40)
    return {"run_id": _text(run.get("run_id"), 200), "workflow": _text(run.get("workflow"), 60),
            "title": workflow_title(_text(run.get("workflow"), 60)),
            "target": _text(run.get("target"), 200), "started_at": started,
            "finished_at": _text(run.get("finished_at"), 40) or started,
            "complete": not baseline.unusable_reason(run), "running": running}


def _empty_reason(run: Optional[dict], running: bool = False) -> str:
    if run is None:
        return "unreadable"
    if baseline.present_hosts(run):
        return "ipv6"
    kinds = {str(a.get("kind") or "host") for a in _list(run.get("assets")) if isinstance(a, dict)}
    if kinds and "host" not in kinds:
        return "radio"
    if running:
        return "unfinished"
    return "nothing" if run.get("finished_at") else "cut"


def build(run: dict, before: Optional[dict], scanner_ips: Iterable = (),
          given: Optional[Dict[str, str]] = None, older: Iterable[dict] = (),
          running: bool = False) -> dict:
    """The map of one parsed run, compared with an earlier one (or None). ``older``: the
    usable runs before that one, newest first; only read for what it did not see. ``running``:
    the scan is still going on, so nothing that is missing may be called missing for good."""
    assets = [a for a in _list(run.get("assets")) if isinstance(a, dict)]
    stats = _dict(run.get("stats"))
    present = {ip: a for ip, a in baseline.present_hosts(run).items()
               if topology_roles.slash24(ip)}                      # IPv4 only
    if not present:
        return _blank(_empty_reason(run, running), run, running)
    order = topology_roles.host_rows(host_assets(run))             # in address order
    net = topology_roles.primary_network(
        [r["ip"] for r in order], str(run.get("target") or ""), map(str, _list(stats.get("scope"))))
    router = _router(order, net, known_facts(stats)[0], lambda ip: _unseen(run, ip, running))
    own, recorded = vantage.own_addresses(run, scanner_ips)

    def role(ip: str) -> str:
        return "core" if ip in own else "gateway" if ip == router["ip"] else "endpoint"

    findings, shared = _findings_by_host(run), device_names.shared_in(present)
    unswept, cut, silent = (risk.unswept_hosts(run), risk.cut_short_hosts(run),
                            risk.silent_hosts(run))
    rows: Dict[str, dict] = {}
    for ip in [r["ip"] for r in order if r["ip"] in present][:MAX_DEVICES]:
        about = findings.get(ip, [])
        row = rows[ip] = _device(ip, present[ip], role(ip), given, shared)
        _add_findings(row, about)
        seen = risk.assess_host(ip, present[ip], about, stats, unswept=unswept, cut_short=cut,
                                silent=silent, finished=bool(run.get("finished_at")))
        row.update(checked=seen["status"], gap=seen["gap"], checked_note=_scan_words(
            "This scan is still running and has not finished with this device"
            if running and seen["status"] != "scanned" else seen["reason"] or seen["note"]))

    # The router and the appliance belong on the map even when the scan did not list them
    # (the appliance never scans itself). They are drawn, but not counted as found, and
    # they have no link: maybe no scan ever listed them, and then they have no page.
    extra: List[dict] = []
    if router["ip"] and router["ip"] not in rows:
        extra.append(_device(router["ip"], {}, role(router["ip"]), given, found=False, href="",
                             checked="not_scanned",
                             checked_note=_sentence(_unseen(run, router["ip"], running))))
    mine = sorted((ip for ip in own if ip in rows or _inside(ip, net)),
                  key=lambda ip: (ip not in rows, int(ipaddress.IPv4Address(ip))))
    appliance = None
    if mine:
        ip = mine[0]
        appliance = {"ip": ip, "recorded": recorded or ip in rows}
        if ip not in rows and ip != router["ip"]:
            extra.append(_device(ip, {}, "core", given, found=False, href="",
                                 checked="not_scanned"))
    for row in [*rows.values(), *extra]:
        if row["role"] == "core":
            row["why"] = ("This is the Sentinel device that ran the scan. It does not scan itself."
                          if recorded or row["found"] else
                          "This is the Sentinel device that ran the scan. The scan did not record "
                          "its address, so this is the one it has now.")
        elif row["ip"] == router["ip"]:
            row["why"] = router["why"]

    changes = _no_changes("There is no earlier comparable scan of this target, so there is "
                          "nothing to compare with yet.")
    if before is not None:
        try:
            then, _said = vantage.own_addresses(before)
            changes = _changes(run, before, rows, own | then, given, older, running)
        except Exception:  # noqa: BLE001 — an odd earlier run must not cost the whole map
            log.exception("topology: %s could not be compared", run.get("run_id"))
            changes = _no_changes("The earlier scan could not be compared with this one.")

    everyone = [*rows.values(), *extra, *changes["missing"]]
    one_net = len({r["subnet"] for r in everyone}) == 1
    for row in everyone:
        parts = row["ip"].split(".")
        row["tail"] = "." + (parts[3] if one_net else ".".join(parts[2:]))
        row["elsewhere"] = not _inside(row["ip"], net)
    hosts = list(rows.values())
    drawn = Counter(group for group, _key in {
        (r["group"], r["key"]) for r in [*hosts, *extra] if r["ip"] != router["ip"]})
    ghosts = Counter(r["group"] for r in changes["missing"])
    devices = _once(hosts)
    network, nets = str(net) if net is not None else "", _spread(run, devices, net)
    return {
        "run": _run_meta(run, running), "hosts": hosts, "extra": extra, "network": network,
        "router": router, "appliance": appliance,
        "groups": [{"key": g.key, "label": g.label, "short": GROUP_LOOK[g.key][1],
                    "about": g.about, "icon": GROUP_LOOK[g.key][0], "count": drawn[g.key],
                    "missing": ghosts[g.key]}
                   for g in sorted(GROUPS.values(), key=lambda g: g.order)
                   if drawn[g.key] or ghosts[g.key]],
        "kinds": {k: {"label": KINDS[k].label, "icon": KINDS[k].icon, "about": KINDS[k].about,
                      "group": group_of(k).key}
                  for k in KINDS if any(r["kind"] == k for r in everyone)},
        "changes": changes,
        "texts": {"devices": _devices_text(devices, router, nets, network, own, drawn, running),
                  "risk": _risk_text(devices, running), "changes": changes["text"],
                  "internet": _internet_text(router, own, nets, network)},
        "notes": _notes(run, assets, hosts, [*present, *(r["ip"] for r in extra)],
                        max(0, len(present) - len(rows)), running),
        "empty": None,
    }


def _choose(files: List[tuple], results: Path, ref: str,
            active: Optional[dict]) -> Tuple[Optional[tuple], str, str]:
    """``((path, stat), note, reason)``: the file to show, a remark when that is not the
    newest one, and why there is nothing to show."""
    if ref != "latest":
        path = Path(results) / f"{ref}.json"
        key = _stat_key(path) if valid_run_id(ref) else None
        return ((path, key), "", "") if key else (None, "", "missing")
    # The answer to a repair is about one device. It is no map of the network.
    files = [f for f in files if not is_recheck(_files.head(*f))]
    if not files:
        return None, "", "none"
    # A scan that has only just started, or one that only listened to radio, must not
    # empty the map: the last scan that found devices stays until there is a newer one.
    last = max(files, key=lambda f: _files.began(*f))        # also when it is damaged
    for path, key in files[:_LOOK_BACK]:
        if _files.fact(path, key)["devices"]:
            if (path, key) == last:
                return last, "", ""
            newest = _files.load(*last) if _files.head(*last)["run_id"] else None
            why = {"unfinished": "The newest scan has not found any devices yet, so this is the "
                                 "one before it.",
                   "cut": "The newest scan ended before it found any device, so this is the last "
                          "one that did.",
                   "ipv6": "The newest scan found only devices without an IPv4 address, so this is "
                           "the last one with devices that can be drawn.",
                   "unreadable": "The newest result file cannot be read, so this is the last "
                                 "scan that found devices."}.get(
                _empty_reason(newest, _is_running(newest or {}, active)),
                "The newest scan found no network devices, so this is the last one that did.")
            return (path, key), why, ""
    return (last, "", "") if _files.head(*last)["run_id"] else (None, "", "unreadable")


def _put_places(data: dict, stands: Dict[str, dict]) -> dict:
    """The same map with the place of each device (``core.radio.places``), by its key."""
    def placed(rows: List[dict]) -> List[dict]:
        return [{**r, "place": _dict(stands.get(r["key"].lower())).get("place", "")} for r in rows]

    changes = data["changes"]
    return {**data, "hosts": placed(data["hosts"]), "extra": placed(data["extra"]),
            "changes": {**changes, "missing": placed(changes["missing"])}}


def with_keys(data: dict, devices: Iterable[dict], given: Dict[str, str],
              stands: Optional[Dict[str, dict]] = None) -> dict:
    """The same map with the keys and links of the asset inventory (``devices``: its hosts),
    and with the owner's name (``given``) and place (``stands``) for the device behind that key. They differ where a
    scan recorded no hardware address: whose address it was at the time is something the
    inventory knows from the other scans."""
    at = {(h["run_id"], h["ip"]): d["key"] for d in devices for h in d["history"]}

    def linked(rows: List[dict], run: Optional[dict]) -> List[dict]:
        out = []
        for r in rows:
            key = at.get(((run or {}).get("run_id"), r["ip"])) or r["key"]
            if key != r["key"]:
                # The owner's name for another device that is known by this address goes.
                other = given.get(r["key"], "").lower()
                names = [n for n in r["names"] if n.lower() != other or n == r["hostname"]]
                r = {**r, "key": key, "href": _href(key),
                     **_naming(given.get(key, ""), names, r["role"], r["kind"], r["vendor"])}
            out.append(r)
        return out

    changes = data["changes"]
    return _put_places({
        **data, "hosts": linked(data["hosts"], data["run"]),
        "changes": {**changes, "missing": linked(changes["missing"], changes["compared"])}},
        stands or {})


def choices(rows: Iterable[dict], chosen: str = "", most: int = 50) -> List[dict]:
    """The newest scans for the list on the page, from the run summaries, as printable text.
    A ``chosen`` one that is older gets an entry of its own, and so does a check after a repair,
    which is no map of the network."""
    out = []
    for r in rows:
        if r.get("run_id") and (len(out) < most and not is_recheck(r) or r["run_id"] == chosen):
            out.append({"run_id": _text(r["run_id"], 200), "started_at": _text(r.get("started_at"), 40),
                        "name": _text(r.get("name") or workflow_title(r.get("workflow")), 80),
                        "target": _text(r.get("target"), 80), "devices": r.get("devices_up", r.get("hosts_up")) or 0})
    return out


def payload(config, ref: str = "latest", scanner_ips: Iterable = frozenset(),
            active: Optional[dict] = None) -> dict:
    """Everything the page and ``/api/topology`` show for a run (its id, or ``latest`` for
    the newest one with devices). ``scanner_ips`` are the appliance's present addresses,
    used only for runs that did not record their own; ``active`` is the scan that runs right
    now (see :func:`dashboard.state.is_running`), if any.
    Never raises. The result is cached and shared: do not modify it."""
    try:
        with _files.lock:
            files = _files.newest_first(config.results_dir)
            chosen, note, reason = _choose(files, config.results_dir, str(ref or "latest"), active)
            if chosen is None:
                return _blank(reason)
            run = _files.load(*chosen)
            if run is None:
                return _blank("unreadable")
            before, older, probed = (_previous(run, chosen, files)
                                     if _files.fact(*chosen)["devices"] else (None, [], False))
            given, running = device_names.load(config), _is_running(run, active)
            stands = places.places(config)
            key = (chosen, before, tuple(older), note, running, frozenset(scanner_ips or ()),
                   tuple(sorted(given.items())),
                   tuple(sorted((k, v["place"]) for k, v in stands.items())))
            if key not in _files.maps:
                data = build(run, _files.load(*before) if before else None, scanner_ips, given,
                             (_files.load(*f) for f in _usable(older, probed)), running)
                data = _put_places(data, stands)
                if note:
                    data["notes"].insert(0, note)
                _files.maps[key] = data
                while len(_files.maps) > _KEEP_MAPS:
                    _files.maps.popitem(last=False)
            _files.maps.move_to_end(key)
            return _files.maps[key]
    except Exception:  # noqa: BLE001 — a page about the network must open whatever a file holds
        log.exception("topology: no map for %s", ref)
        return _blank("unreadable")
