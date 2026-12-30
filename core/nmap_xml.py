# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core/nmap_xml.py — the parts of nmap's XML that python-nmap throws away.

python-nmap is a fine launcher but a lossy parser. For every port it keeps ONE
CPE (the last one — usually the operating-system CPE, so the application CPE the
vulnerability matcher needs is gone), and it drops altogether:

  * ``timedout="true"`` — whether nmap gave up on a host (its ports are then
    simply absent, indistinguishable from "nothing open");
  * the ``<extraports>`` summary — how many ports were closed / filtered, i.e.
    whether a host answered at all and how much of the sweep is trustworthy;
  * service attributes ``tunnel`` (ssl), ``hostname``, ``devicetype``, ``ostype``;
  * every hostname nmap learned, with its type (user / PTR);
  * OS-class CPEs, uptime, network distance;
  * pre-scan and post-scan script output.

``parse()`` reads the raw XML (``PortScanner.get_nmap_last_output()``) and returns
those extras, keyed so the recon module can look them up beside python-nmap's
result. It tolerates a truncated document (a killed nmap) by parsing every
complete ``<host>`` it can find. Pure: no I/O, never raises.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

_HOST_RE = re.compile(r"<host[ >].*?</host>", re.S)


@dataclass
class PortExtra:
    state: str = ""
    reason: str = ""
    cpes: List[str] = field(default_factory=list)
    tunnel: str = ""                 # "ssl" when the service was reached through TLS
    hostname: str = ""               # a name the SERVICE announced about its host
    devicetype: str = ""
    ostype: str = ""
    method: str = ""                 # "probed" (-sV matched) | "table" (port-number guess)
    conf: Optional[int] = None       # nmap's confidence 0-10 (3 = table guess)
    servicefp: bool = False          # nmap printed an unrecognised-service fingerprint

    @property
    def app_cpe(self) -> str:
        """The CPE a vulnerability lookup wants: the application (``cpe:/a:``)
        when there is one, else the first of any kind."""
        return best_cpe(self.cpes)


@dataclass
class HostExtra:
    ip: str = ""
    status: str = ""
    reason: str = ""                 # why nmap considers it up (arp-response, user-set…)
    timedout: bool = False
    mac: str = ""
    vendor: str = ""
    hostnames: List[Tuple[str, str]] = field(default_factory=list)   # (name, type)
    ports: Dict[Tuple[str, int], PortExtra] = field(default_factory=dict)
    extraports: Dict[str, int] = field(default_factory=dict)         # state -> count
    # (protocol, state, "1-22,24-100"): the ports behind those counts
    summed_up: List[Tuple[str, str, str]] = field(default_factory=list)
    os_cpes: List[str] = field(default_factory=list)
    distance: Optional[int] = None
    uptime_s: Optional[int] = None
    seconds: Optional[int] = None    # wall time nmap spent on this host

    def responded(self) -> bool:
        """Did the host answer ANY port probe (open, closed with a reset, or
        "unfiltered" — the answer an ACK scan gets)?"""
        answers = ("open", "closed", "unfiltered")
        if any(p.state in answers for p in self.ports.values()):
            return True
        return any(self.extraports.get(st, 0) > 0 for st in answers)

    def state_of(self, port: int, proto: str = "tcp") -> str:
        """How nmap found this port ("closed", "filtered", "open"...), also when it only
        counted it with others; "" when it did not ask or does not say."""
        listed = self.ports.get((proto, port))
        if listed is not None and listed.state:
            return listed.state
        return next((state for p, state, ports in self.summed_up
                     if p == proto and _in_ranges(port, ports)), "")


def _in_ranges(port: int, text: str) -> bool:
    """Is the port in "1-22,24,80-90"?"""
    for part in text.split(","):
        first, _, last = part.partition("-")
        if first.isdigit() and int(first) <= port <= int(last if last.isdigit() else first):
            return True
    return False


@dataclass
class NmapRun:
    hosts: Dict[str, HostExtra] = field(default_factory=dict)
    prescripts: Dict[str, str] = field(default_factory=dict)
    postscripts: Dict[str, str] = field(default_factory=dict)
    elapsed_s: Optional[float] = None
    complete: bool = False           # nmap wrote its closing <runstats> block and no error
    error: str = ""                  # why nmap quit early (it still closes its XML properly)
    args: str = ""

    def timed_out(self) -> List[str]:
        return [ip for ip, h in self.hosts.items() if h.timedout]


def best_cpe(cpes) -> str:
    """Pick the CPE to match vulnerabilities against from all that nmap gave for
    one port: prefer an application CPE that carries a version, then any
    application CPE, then whatever is first. '' when there is none."""
    if isinstance(cpes, str):
        cpes = [cpes]                       # one CPE, not a sequence of characters
    try:
        cands = [str(c).strip() for c in (cpes or [])
                 if str(c or "").strip().startswith("cpe:")]
    except TypeError:                       # not iterable
        return ""
    if not cands:
        return ""
    apps = [c for c in cands if c.startswith(("cpe:/a:", "cpe:2.3:a:"))]

    def versioned(c: str) -> bool:
        # cpe:/a:vendor:product:VERSION   vs   cpe:2.3:a:vendor:product:VERSION:...
        parts = c.split(":")
        i = 5 if c.startswith("cpe:2.3:") else 4
        return len(parts) > i and parts[i] not in ("", "*", "-")

    for pool in ([c for c in apps if versioned(c)], apps, cands):
        if pool:
            return pool[0]
    return cands[0]


def _int(value) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _script_out(el) -> str:
    return (el.get("output", "") or "").strip()


def _parse_host(host) -> Optional[HostExtra]:
    hx = HostExtra()
    for addr in host.findall("address"):
        kind = addr.get("addrtype")
        if kind in ("ipv4", "ipv6") and not hx.ip:
            hx.ip = addr.get("addr", "") or ""
        elif kind == "mac":
            hx.mac = (addr.get("addr", "") or "").upper()
            hx.vendor = addr.get("vendor", "") or ""
    if not hx.ip:
        return None
    status = host.find("status")
    if status is not None:
        hx.status = status.get("state", "") or ""
        hx.reason = status.get("reason", "") or ""
    hx.timedout = (host.get("timedout", "") or "").lower() == "true"
    start, end = _int(host.get("starttime")), _int(host.get("endtime"))
    if start is not None and end is not None and end >= start:
        hx.seconds = end - start
    for hn in host.findall("hostnames/hostname"):
        name = (hn.get("name", "") or "").strip()
        if name and (name, hn.get("type", "") or "") not in hx.hostnames:
            hx.hostnames.append((name, hn.get("type", "") or ""))
    ports = host.find("ports")
    if ports is not None:
        for ex in ports.findall("extraports"):
            state = ex.get("state", "") or ""
            n = _int(ex.get("count")) or 0
            if state:
                hx.extraports[state] = hx.extraports.get(state, 0) + n
                hx.summed_up += [(why.get("proto") or "tcp", state, why.get("ports") or "")
                                 for why in ex.findall("extrareasons") if why.get("ports")]
        for port in ports.findall("port"):
            pid = _int(port.get("portid"))
            if pid is None:
                continue
            px = PortExtra()
            st = port.find("state")
            if st is not None:
                px.state = st.get("state", "") or ""
                px.reason = st.get("reason", "") or ""
            svc = port.find("service")
            if svc is not None:
                px.tunnel = svc.get("tunnel", "") or ""
                px.hostname = svc.get("hostname", "") or ""
                px.devicetype = svc.get("devicetype", "") or ""
                px.ostype = svc.get("ostype", "") or ""
                px.method = svc.get("method", "") or ""
                px.conf = _int(svc.get("conf"))
                px.servicefp = bool(svc.get("servicefp"))
                for cpe in svc.findall("cpe"):
                    text = (cpe.text or "").strip()
                    if text and text not in px.cpes:
                        px.cpes.append(text)
            hx.ports[(port.get("protocol", "tcp") or "tcp", pid)] = px
    for cpe in host.findall("os/osmatch[1]/osclass/cpe"):       # the best match, listed first
        text = (cpe.text or "").strip()
        if text and text not in hx.os_cpes:
            hx.os_cpes.append(text)
    dist = host.find("distance")
    if dist is not None:
        hx.distance = _int(dist.get("value"))
    up = host.find("uptime")
    if up is not None:
        hx.uptime_s = _int(up.get("seconds"))
    return hx


def _fromstring(text: str):
    """``ET.fromstring`` for text expat cannot be fed as it is: a lone surrogate
    (output decoded with ``surrogateescape``) is not encodable and raises a
    UnicodeEncodeError — not a ParseError — so it is replaced first."""
    try:
        return ET.fromstring(text)
    except UnicodeEncodeError:
        return ET.fromstring(text.encode("utf-8", "replace").decode("utf-8"))


def parse(xml_text) -> NmapRun:
    """Raw nmap XML -> the extras. Empty / garbage input -> an empty NmapRun."""
    run = NmapRun()
    if isinstance(xml_text, (bytes, bytearray)):
        xml_text = bytes(xml_text).decode("utf-8", "replace")
    text = str(xml_text or "")
    if "<nmaprun" not in text:
        return run
    hosts = []
    root = None
    try:
        root = _fromstring(text)
        hosts = root.findall("host")
    except ET.ParseError:
        for chunk in _HOST_RE.findall(text):
            try:
                hosts.append(_fromstring(chunk))
            except ET.ParseError:
                continue
    for host in hosts:
        try:
            hx = _parse_host(host)
        except Exception:  # noqa: BLE001 — one odd host must not lose the rest
            hx = None
        if hx is not None:
            run.hosts[hx.ip] = hx
    if root is not None:
        run.args = root.get("args", "") or ""
        for sc in root.findall("prescript/script"):
            if sc.get("id") and _script_out(sc):
                run.prescripts[sc.get("id")] = _script_out(sc)
        for sc in root.findall("postscript/script"):
            if sc.get("id") and _script_out(sc):
                run.postscripts[sc.get("id")] = _script_out(sc)
        fin = root.find("runstats/finished")
        if fin is not None:
            if (fin.get("exit") or "").lower() == "error":
                run.error = (fin.get("errormsg") or "").strip() or "nmap reported an error"
            run.complete = not run.error
            try:
                run.elapsed_s = float(fin.get("elapsed"))
            except (TypeError, ValueError):
                run.elapsed_s = None
    return run


def from_scanner(scanner) -> NmapRun:
    """The extras for a python-nmap ``PortScanner`` that has just scanned. An
    object without raw output (a test double) yields an empty NmapRun, so every
    caller degrades to exactly what python-nmap alone provides."""
    getter = getattr(scanner, "get_nmap_last_output", None)
    if getter is None:
        return NmapRun()
    try:
        return parse(getter())
    except Exception:  # noqa: BLE001
        return NmapRun()
