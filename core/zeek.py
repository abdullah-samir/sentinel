# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pure Zeek JSON-log parser (Scan Engine v3, Phase S1).

PASSIVE only: this module turns Zeek's observational logs (written with
``LogAscii::use_json=T``) into Sentinel facts/findings. It never touches the
network — it reads logs produced by ``blue.passive_intel`` (live ``zeek -i`` or
offline ``zeek -r``) and is unit-tested entirely from small committed fixtures.

Design:
  * pure functions over already-parsed records (a list of dicts per log), so the
    translation is deterministic and fixture-driven;
  * tolerate missing fields and ignore unknown logs — Zeek output varies by
    version/scripts;
  * cap records per log (``max_records``) to bound memory on a long capture;
  * REDACT credential-bearing HTTP fields (auth headers, cookies, basic-auth
    user/password) — a weakness is reported, the secret never is;
  * deterministic ordering of every emitted record.

What counts as a host or a service (a sensor must add truth, not phantoms):
  * a HOST is an address that was seen SENDING. Being talked to, or named in a DNS
    answer, proves nothing: a sweep of an empty /24 mentions 254 addresses;
  * never a host: the appliance itself, broadcast/multicast/link-local addresses, and
    anything outside the run's boundary (counted in ``ignored``, not listed);
  * a SERVICE is a port that ANSWERED: a TCP handshake completed by the responder, or a
    UDP reply. A port in the ephemeral range is the client's end of a flow unless Zeek
    recognised a protocol being served there after a handshake;
  * what was fetched THROUGH a proxy (names, pages, banners, certificates) describes the
    site that was asked for, never the proxy.

Log → output map (only fields that exist are used; absent ones are skipped):
  conn.log     → hosts, their MAC (policy script mac-logging), answered services
  dhcp.log     → MAC, name and vendor class of a client that got a lease
  dns.log      → names (unicast DNS, mDNS and reverse lookups) for hosts seen
  ntlm.log     → Windows computer names for hosts seen
  http.log     → web_app fact (redacted, capped); the Host header as a name
  ssl.log      → tls_cert fact (when a certificate was seen: TLS 1.3 encrypts it) +
                 findings (deprecated protocol / invalid cert); the SNI as a name
  x509.log     → subject, issuer, names and expiry of the certificates in ssl.log
  software.log → product+version on the service fact (medium confidence)
  notice.log   → finding via a documented severity map
  weird.log    → an info observation
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import shutil
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from core.hostdisc import norm_mac
from core.scope import HostFilter
from core.sensor import client_port

log = logging.getLogger("sentinel.zeek")

ZEEK_LOGS = ("conn", "dhcp", "dns", "ntlm", "http", "ssl", "x509", "software", "notice",
             "weird")

# Policy scripts loaded on top of Zeek's base set. Without them software.log, the
# certificate checks and the brute-force notices are simply never produced. The list is
# explicit, never Zeek's own "local" collection: that one also loads scripts that ask
# third parties about what they saw (file hashes sent to a malware registry, DNS and
# geo lookups of peers). Nothing here may cause a packet to be sent.
ZEEK_SCRIPTS = (
    "protocols/conn/mac-logging",
    "protocols/http/software",
    "protocols/ssh/software",
    "protocols/ftp/software",
    "protocols/smtp/software",
    "protocols/dhcp/software",
    "protocols/ssl/validate-certs",
    "protocols/ssl/expiring-certs",
    "protocols/ssl/weak-keys",
    "protocols/ssl/heartbleed",
    "protocols/ssh/detect-bruteforcing",
    "protocols/ftp/detect-bruteforcing",
)


def zeek_scripts(binary: str) -> List[str]:
    """The entries of :data:`ZEEK_SCRIPTS` this Zeek installation has. Zeek refuses to
    start over one unknown script, so names it does not ship are left out; [] when its
    script directory cannot be found (Zeek then runs with its base scripts)."""
    try:
        prefix = Path(shutil.which(binary) or binary).resolve().parent.parent
        policy = prefix / "share" / "zeek" / "policy"
        return [name for name in ZEEK_SCRIPTS
                if (policy / f"{name}.zeek").is_file() or (policy / name).is_dir()]
    except OSError:
        return []


# Zeek TLS/SSL versions considered deprecated (observed passively → a finding).
_DEPRECATED_TLS = {"SSLv2", "SSLv3", "TLSv10", "TLSv11", "TLS 1.0", "TLS 1.1"}

# validation_status strings that indicate a trust problem (Zeek/OpenSSL text).
_BAD_CERT_STATUS = {
    "self signed certificate": ("tls_self_signed", "medium", "Self-signed certificate"),
    "self signed certificate in certificate chain":
        ("tls_self_signed", "medium", "Self-signed certificate in chain"),
    "certificate has expired": ("tls_expired", "high", "Expired certificate"),
    "unable to get local issuer certificate":
        ("tls_untrusted", "medium", "Untrusted certificate issuer"),
    "unable to verify the first certificate":
        ("tls_untrusted", "medium", "Unverifiable certificate chain"),
}

# Documented Zeek notice → Sentinel severity map. Unknown notes default to "low"
# (a notice is noteworthy by definition, but not inherently a high exposure).
NOTICE_SEVERITY: Dict[str, str] = {
    "Scan::Address_Scan": "medium",
    "Scan::Port_Scan": "medium",
    "SSL::Invalid_Server_Cert": "medium",
    "SSL::Weak_Key": "high",
    "SSL::Old_Version": "medium",
    "SSL::Weak_Cipher": "medium",
    "SSL::Certificate_Expired": "high",
    "Heartbleed::SSL_Heartbeat_Attack": "critical",
    "Heartbleed::SSL_Heartbeat_Attack_Success": "critical",
    "SSH::Password_Guessing": "high",
    "FTP::Bruteforcing": "high",
    "Software::Vulnerable_Version": "high",
    "Scan::Random_Scan": "medium",
    "Traceroute::Detected": "low",
}
DEFAULT_NOTICE_SEVERITY = "low"

# Notices about the SERVER of a connection; every other notice is about its source.
_SERVER_NOTICES = ("SSL::", "Heartbleed::")
# A notice that repeats what ssl.log already became a finding for, on the same port.
_NOTICE_REPEATS: Dict[str, Set[str]] = {
    "SSL::Invalid_Server_Cert": {"tls_self_signed", "tls_expired", "tls_untrusted",
                                 "tls_invalid_cert"},
    "SSL::Certificate_Expired": {"tls_expired"},
    "SSL::Old_Version": {"tls_deprecated_protocol"},
}

_EVIDENCE_CAP = 2048


@dataclass
class ZeekResult:
    """``ignored`` counts what was seen but is not a host, a service or this run's
    business (keys: own-address, not-a-host, out-of-scope, not-open, client-port,
    findings); ``capped`` names the logs that were longer than the record cap."""

    hosts: List[dict] = field(default_factory=list)
    services: List[dict] = field(default_factory=list)
    web_apps: List[dict] = field(default_factory=list)
    tls_certs: List[dict] = field(default_factory=list)
    findings: List[dict] = field(default_factory=list)
    observations: List[dict] = field(default_factory=list)
    connections: int = 0
    ignored: Dict[str, int] = field(default_factory=dict)
    capped: List[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def in_scope(ip: str, scope: Iterable[str]) -> bool:
    """True iff ``ip`` lies within any CIDR/IP in ``scope``. Empty scope → False
    (no observed host is in scope unless explicitly authorized — fail-closed, so
    a passive observation never licenses active follow-up on its own)."""
    addr = _as_ip(ip)
    if addr is None:
        return False
    for entry in scope or ():
        net = _as_network(str(entry))
        if net is None:
            continue
        try:
            if addr in net:
                return True
        except TypeError:        # v4/v6 family mismatch
            continue
    return False


def _as_ip(value):
    try:
        return ipaddress.ip_address(str(value))
    except ValueError:
        return None


def _as_network(value: str):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _cap(s, n: int = _EVIDENCE_CAP) -> str:
    s = "" if s is None else str(s)
    return s if len(s) <= n else s[:n] + "…"


def _get(rec: dict, *names, default=""):
    for n in names:
        if n in rec and rec[n] not in (None, ""):
            return rec[n]
    return default


def _limit(records, max_records: int) -> List[dict]:
    if not isinstance(records, list):
        return []
    rows = [r for r in records if isinstance(r, dict)]
    return rows[:max_records] if max_records and max_records > 0 else rows


# --------------------------------------------------------------------------- #
# the parser
# --------------------------------------------------------------------------- #
class _Observed:
    """The hosts and services one pass can vouch for."""

    def __init__(self, scope, is_host: HostFilter, networks) -> None:
        self._scope = scope
        self._is_host = is_host
        self._networks = [n for n in (_as_network(str(x)) for x in networks) if n]
        self.hosts: Dict[str, dict] = {}
        self.services: Dict[Tuple[str, str, str], dict] = {}
        self._names: Dict[str, List[dict]] = defaultdict(list)
        self._macs: Dict[str, Counter] = defaultdict(Counter)     # ip -> MACs
        self._behind: Dict[str, Set[str]] = defaultdict(set)      # MAC -> ips
        self._ignored: Dict[str, Set] = defaultdict(set)

    # --- what may be recorded ----------------------------------------------
    def problem(self, ip) -> str:
        return self._is_host.problem(ip)

    def ignore(self, why: str, what) -> None:
        self._ignored[why].add(what)

    def ignored(self) -> Dict[str, int]:
        return {k: len(v) for k, v in sorted(self._ignored.items()) if v}

    def host(self, ip) -> Optional[dict]:
        """``ip`` was seen sending. Returns its record, or None when it is not a host
        this run may record."""
        ip = str(ip or "").strip()
        why = self.problem(ip)
        if why:
            if why != "not-an-address":
                self.ignore(why, ip)
            return None
        return self.hosts.setdefault(ip, {"ip": ip, "in_scope": in_scope(ip, self._scope)})

    def service(self, ip, port, proto: str) -> Optional[dict]:
        """``ip`` answered on ``port``."""
        number = _portnum(port)
        if not 0 < number < 65536 or self.host(ip) is None:
            return None
        ip = str(ip).strip()
        return self.services.setdefault((ip, str(number), proto), {
            "host": ip, "port": number, "proto": proto,
            "in_scope": in_scope(ip, self._scope)})

    # --- details about hosts, applied only to those that were seen ----------
    def name(self, ip, name, source: str) -> None:
        name = _clean_name(name)
        known = self._names[str(ip or "").strip()]
        if name and len(known) < 8 and all(n["name"].lower() != name.lower() for n in known):
            known.append({"name": name, "source": source})

    def mac(self, ip, mac) -> None:
        mac = norm_mac(mac)
        if mac and _as_ip(ip) is not None:
            self._macs[str(ip)][mac] += 1
            self._behind[mac].add(str(ip))

    def held_by_another(self, ip, mac) -> bool:
        """Did frames from ``ip`` carry some other MAC address than this one?"""
        macs = self._macs.get(str(ip))
        return bool(macs) and norm_mac(mac) not in macs

    def _own_mac(self, ip: str) -> str:
        """The MAC frames from ``ip`` carried, unless it belongs to a router in between:
        off the local network, one MAC stands for every address behind it."""
        macs = self._macs.get(ip)
        if not macs:
            return ""
        mac = macs.most_common(1)[0][0]
        addr = _as_ip(ip)
        on_link = any(addr.version == n.version and addr in n for n in self._networks)
        return mac if on_link or len(self._behind[mac]) == 1 else ""

    def finish(self) -> None:
        for ip, h in self.hosts.items():
            mac = self._own_mac(ip)
            if mac:
                h["mac"] = mac.upper()
            names = sorted(self._names.get(ip, ()), key=lambda n: _NAME_RANK[n["source"]])
            if names:
                h["names"] = names
                h["hostname"] = names[0]["name"]


# Best first: what a machine calls itself, then what others call it.
_NAME_RANK = {"dhcp": 0, "ntlm": 1, "mdns": 2, "ptr": 3, "dns": 4, "http-host": 5, "sni": 6}
_NAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,251}[A-Za-z0-9])?")


def _clean_name(value) -> str:
    """A host name from the wire, or '' — it is attacker-controlled text, so only plain
    host name characters pass."""
    name = str(value or "").strip().rstrip(".")
    if not _NAME_RE.fullmatch(name) or _as_ip(name) is not None \
            or name.lower() in ("localhost", "wpad", "isatap"):
        return ""
    return name


def parse_zeek_logs(logs: Dict[str, List[dict]], *, scope: Iterable[str] = (),
                    hosts: Optional[HostFilter] = None, networks: Iterable[str] = (),
                    max_records: int = 5000) -> ZeekResult:
    """Translate parsed Zeek logs into a :class:`ZeekResult`. Deterministic.

    ``scope`` only sets the ``in_scope`` marker (an authorized target of active
    follow-ups). ``hosts`` decides which addresses may be recorded at all; by default
    that is ``scope``, or any private address when no scope is given. ``networks`` are
    the subnets the sensor is directly connected to: there, a frame's MAC address is
    the host's own."""
    scope, networks = tuple(scope or ()), tuple(networks or ())
    is_host = hosts or HostFilter(scope or None, own=(), networks=networks,
                                  private_only=not scope)
    res = ZeekResult()
    seen = _Observed(scope, is_host, networks)
    rows = {name: _limit(logs.get(name), max_records) for name in ZEEK_LOGS}
    res.capped = [name for name in ZEEK_LOGS
                  if max_records and 0 < max_records <= len(logs.get(name) or ())]
    res.connections = len(rows["conn"])

    proxies, foreign = _proxied(rows["conn"], rows["http"])
    protos = {_uid(r): _proto(r) for r in rows["conn"] if _uid(r)}

    _parse_conn(rows["conn"], seen)
    _parse_dhcp(rows["dhcp"], seen)
    _parse_dns(rows["dns"], seen)
    _parse_ntlm(rows["ntlm"], seen)
    _parse_http(rows["http"], foreign, seen, res)
    foreign |= _parse_ssl(rows["ssl"], rows["x509"], protos, foreign, seen, res)
    _parse_software(rows["software"], proxies, seen)
    _parse_notice(rows["notice"], foreign, seen, res)
    _parse_weird(rows["weird"], seen, res)
    seen.finish()
    res.ignored = seen.ignored()

    # Deterministic output order.
    res.hosts = sorted(seen.hosts.values(), key=lambda h: _ipkey(h["ip"]))
    res.services = sorted(seen.services.values(),
                          key=lambda s: (_ipkey(s["host"]), s["port"], s["proto"]))
    res.web_apps.sort(key=lambda w: (_ipkey(w["host"]), int(_portnum(w.get("port", 0))),
                                     str(w.get("path", ""))))
    res.tls_certs.sort(key=lambda t: (_ipkey(t["host"]), int(_portnum(t.get("port", 0))),
                                      str(t.get("subject", ""))))
    res.findings.sort(key=lambda f: (str(f.get("type", "")), str(f.get("target", "")),
                                     str(f.get("title", ""))))
    res.observations.sort(key=lambda o: (str(o.get("type", "")), str(o.get("target", "")),
                                         str(o.get("title", ""))))
    return res


def _ipkey(ip: str):
    a = _as_ip(ip)
    return (a.version, int(a)) if a is not None else (9, str(ip))


def _portnum(p):
    try:
        return int(p)
    except (TypeError, ValueError):
        return 0


def _proto(r: dict) -> str:
    return str(_get(r, "proto", default="tcp")).lower()


def _uid(r: dict) -> str:
    """Zeek's id of the connection a row belongs to, the same in every log."""
    return str(_get(r, "uid"))


# conn_state values in which the responder accepted the connection.
_TCP_ACCEPTED = frozenset({"S1", "S2", "S3", "SF", "RSTO", "RSTR", "RSTRH", "SHR"})
# UDP protocols Zeek decodes with its DNS analyzer but that are not a DNS server.
_UDP_NAMES = {137: "netbios-ns", 138: "netbios-dgm", 5353: "mdns", 5355: "llmnr"}


def _spoke(r: dict, who: str) -> bool:
    """Did the originator ("orig") or the responder ("resp") of this flow send anything?
    ``history`` has a capital letter per kind of packet from the originator and a small
    one per kind from the responder."""
    packets = r.get(f"{who}_pkts")
    if isinstance(packets, (int, float)):
        return packets > 0
    history = str(r.get("history") or "")
    if history:
        return any(c.isupper() if who == "orig" else c.islower() for c in history)
    if who == "orig":
        return True                        # the flow exists because it sent something
    return str(r.get("conn_state") or "") in _TCP_ACCEPTED | {"REJ"}


def _served(r: dict, name: str) -> str:
    """'' when the responder's port is a service, else why it is not: ``not-open`` (no
    answer, or a refusal) or ``client-port``."""
    proto, port = str(r.get("proto") or "").lower(), _portnum(r.get("id.resp_p"))
    peer = _portnum(r.get("id.orig_p"))
    if not _spoke(r, "resp"):
        return "not-open"
    if proto == "udp":
        return "client-port" if client_port(port, proto, peer) else ""
    history, state = str(r.get("history") or ""), str(r.get("conn_state") or "")
    if "h" in history if history else state in _TCP_ACCEPTED:     # it sent a SYN-ACK
        return "" if name or not client_port(port) else "client-port"
    if state == "REJ" or "S" in history:   # attempted, and no SYN-ACK was captured
        return "" if "d" in history and not client_port(port) else "not-open"
    # The flow was already running when the capture began, so which side is the server is
    # Zeek's guess. Believe it only when the ports say the same.
    if client_port(port, proto, peer) or not peer > port:
        return "client-port"
    return "" if set(history) & set("ad") else "not-open"


def _service_name(value, port: int, proto: str) -> str:
    """One name out of Zeek's comma list ("gssapi,ntlm,smb", "-ssl" = disproved)."""
    names = [n for n in str(value or "").lower().replace(" ", "").split(",")
             if n and not n.startswith("-")]
    if proto == "udp" and port in _UDP_NAMES and (not names or "dns" in names):
        return _UDP_NAMES[port]
    outer = [n for n in names if n not in ("gssapi", "ntlm", "spnego", "dce_rpc")]
    if "smb" in outer:
        return "smb"
    return (outer or names or [""])[0]


def _parse_conn(records, seen: _Observed) -> None:
    for r in records:
        orig, resp, proto = _get(r, "id.orig_h"), _get(r, "id.resp_h"), _proto(r)
        if orig and _spoke(r, "orig"):
            seen.host(orig)
            seen.mac(orig, r.get("orig_l2_addr"))
        if not resp:
            continue
        if _spoke(r, "resp"):
            seen.host(resp)
            seen.mac(resp, r.get("resp_l2_addr"))
        else:                              # still say how much was addressed elsewhere
            why = seen.problem(resp)
            if why and why != "not-an-address":
                seen.ignore(why, resp)
        port = _portnum(r.get("id.resp_p"))
        if proto not in ("tcp", "udp") or not port or seen.problem(resp):
            continue                       # ICMP "ports" are message types
        name = _service_name(r.get("service"), port, proto)
        if name == "ftp-data":
            continue                       # a one-off transfer socket
        why = _served(r, name)
        if why:
            seen.ignore(why, (resp, port, proto))
            continue
        s = seen.service(resp, port, proto)
        if s is not None and name and not s.get("name"):
            s["name"] = name


def _parse_dhcp(records, seen: _Observed) -> None:
    for r in records:
        types = {str(t).upper() for t in (r.get("msg_types") or ())}
        in_use = _get(r, "client_addr") or (_get(r, "assigned_addr") if "ACK" in types else "")
        # A bare REQUEST names the address the client wants (usually the one it had). That
        # describes a host seen some other way; it does not prove there is one.
        ip, mac = in_use or _get(r, "requested_addr"), _get(r, "mac")
        if not ip or "NAK" in types or (not in_use and seen.held_by_another(ip, mac)):
            continue
        h = seen.host(ip) if in_use else None
        seen.mac(ip, mac)
        for key in ("host_name", "client_fqdn"):
            seen.name(ip, r.get(key), "dhcp")
        if h is not None and _get(r, "client_software"):
            h["dhcp_vendor_class"] = _cap(_get(r, "client_software"), 80)


_PTR_RE = re.compile(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.in-addr\.arpa",
                     re.IGNORECASE)


def _parse_dns(records, seen: _Observed) -> None:
    for r in records:
        query = str(_get(r, "query")).rstrip(".")
        if not query:
            continue
        answers = r.get("answers") or []
        if isinstance(answers, str):
            answers = [answers]
        ptr = _PTR_RE.fullmatch(query)
        if ptr:
            for ans in answers:
                seen.name(".".join(reversed(ptr.groups())), ans, "ptr")
            continue
        source = "mdns" if query.lower().endswith(".local") else "dns"
        for ans in answers:
            if _as_ip(ans) is not None:
                seen.name(ans, query, source)


def _parse_ntlm(records, seen: _Observed) -> None:
    for r in records:
        seen.name(_get(r, "id.orig_h"), r.get("hostname"), "ntlm")
        for key in ("server_dns_computer_name", "server_nb_computer_name"):
            seen.name(_get(r, "id.resp_h"), r.get(key), "ntlm")


# A whole URL where a path belongs: the client wants the server to go and fetch it.
_URL_RE = re.compile(r"[a-z][a-z0-9+.-]*://(\[[^\]]*\]|[^/:?#]*)", re.IGNORECASE)


def _for_another_site(r: dict) -> bool:
    """Is this HTTP request of the kind only a proxy gets?"""
    if str(_get(r, "method")).upper() == "CONNECT":
        return True
    url = _URL_RE.match(str(_get(r, "uri")))
    return url is not None and url.group(1).strip("[]") != str(_get(r, "id.resp_h"))


def _proxied(conn, http) -> Tuple[Set[Tuple[str, int]], Set[str]]:
    """The proxies at work (address, port), and the connections (uids) through them: the
    pages, certificates and banners in those come from the machine at the far end."""
    socks = [r for r in conn if "socks" in str(r.get("service") or "").lower()]
    asked = [r for r in http if _for_another_site(r)]
    obeyed = [r for r in asked if 200 <= _portnum(r.get("status_code")) < 400]
    proxies = {(str(_get(r, "id.resp_h")), _portnum(r.get("id.resp_p")))
               for r in socks + obeyed}
    return proxies, {_uid(r) for r in socks + asked} - {""}


def _parse_http(records, foreign: Set[str], seen: _Observed, res: ZeekResult) -> None:
    done: Set[tuple] = set()
    for r in records:
        resp, port = _get(r, "id.resp_h"), _get(r, "id.resp_p", default=None)
        answered = _get(r, "status_code", default=None) is not None \
            or bool(r.get("response_body_len"))
        if not resp or not answered:
            continue
        if seen.service(resp, port, "tcp") is None or _uid(r) in foreign \
                or _for_another_site(r):
            continue
        vhost = str(_get(r, "host"))
        seen.name(resp, vhost.rsplit(":", 1)[0] if vhost.count(":") == 1 else vhost,
                  "http-host")
        # The query string is dropped, not masked: it may carry a password or a token.
        path = str(_get(r, "uri", default="/") or "/").split("?", 1)[0].split("#", 1)[0]
        web = {
            "host": resp, "port": _portnum(port), "path": _cap(path, 256),
            "method": _cap(_get(r, "method"), 16),
            "status": _get(r, "status_code", default=""),
            "vhost": _cap(vhost, 256),
            "server": _cap(_get(r, "server"), 256),
            "user_agent": _cap(_get(r, "user_agent"), 256),
        }
        # Evidence is built ONLY from these named fields, so the ones that may hold a
        # secret (username, password, cookies, authorization) can never be copied.
        web["evidence"] = _cap("http " + " ".join(
            f"{k}={web[f]}" for k, f in (("host", "vhost"), ("method", "method"),
                                         ("server", "server"), ("status_code", "status"),
                                         ("uri", "path")) if web[f] not in (None, "")))
        key = (resp, web["port"], web["path"], web["method"], web["status"])
        if key not in done:
            done.add(key)
            res.web_apps.append(web)


def _day(value) -> str:
    """A Zeek timestamp (epoch seconds, or ISO text) as YYYY-MM-DD."""
    try:
        return datetime.fromtimestamp(float(value), timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError, OverflowError, OSError):
        return str(value or "")[:10]


def _names_of(value) -> List[str]:
    items = value if isinstance(value, list) else str(value or "").split(",")
    return [str(x).strip()[:253] for x in items if str(x).strip()][:20]


def _parse_ssl(records, x509, protos: Dict[str, str], foreign: Set[str], seen: _Observed,
               res: ZeekResult) -> Set[str]:
    """``protos`` is the transport protocol per connection uid; ssl.log does not say.
    Returns the uids of the handshakes in which the responder was not a server."""
    by_print = {str(c["fingerprint"]): c for c in x509 if c.get("fingerprint")}
    certs: Dict[tuple, dict] = {}
    calls: Set[str] = set()
    for r in records:
        resp, port = _get(r, "id.resp_h"), _portnum(r.get("id.resp_p"))
        version = str(_get(r, "version"))
        if not resp or _uid(r) in foreign or not (version or r.get("established")):
            continue                       # (without a ServerHello nothing answered)
        # TLS also runs over UDP, as DTLS and inside QUIC.
        dtls = version.upper().startswith("DTLS")
        proto = protos.get(_uid(r)) or ("udp" if dtls else "tcp")
        if "^" in str(r.get("ssl_history") or "") or (
                proto == "udp" and client_port(port, proto, _portnum(r.get("id.orig_p")))):
            # A call between two programs (WebRTC), each with a certificate made up for
            # the occasion. "^": the responder is even the client of the handshake.
            seen.ignore("client-port", (resp, port, proto))
            calls.add(_uid(r))
            continue
        s = seen.service(resp, port, proto)
        if s is None:
            continue
        if not s.get("name"):
            s["name"] = "ssl" if proto == "tcp" else "dtls" if dtls else "quic"
        cipher = _get(r, "cipher")
        server_name = _get(r, "server_name")
        seen.name(resp, server_name, "sni")
        # OpenSSL 3 writes "self-signed", older versions "self signed".
        status = str(_get(r, "validation_status")).strip().lower().replace("-", " ")
        prints = r.get("cert_chain_fps") or []
        leaf = by_print.get(str(prints[0]), {}) if isinstance(prints, list) and prints else {}
        cert = {"host": resp, "port": port, "proto": proto, "version": version,
                "cipher": _cap(cipher, 128), "server_name": _cap(server_name, 256),
                "subject": _cap(_get(r, "subject") or _get(leaf, "certificate.subject"), 256),
                "issuer": _cap(_get(r, "issuer") or _get(leaf, "certificate.issuer"), 256),
                "validation_status": _cap(status, 128)}
        if leaf:
            cert["san"] = _names_of(leaf.get("san.dns"))
            cert["not_after"] = _day(leaf.get("certificate.not_valid_after"))
        # Only a certificate that was seen is recorded as one. TLS 1.3 encrypts it and a
        # resumed session has none; a record without it would tell the next module that
        # this server's certificate is known.
        name = cert["subject"] or ", ".join(cert.get("san", []))
        key = (resp, port, name)
        if name and (key not in certs or (status and not certs[key]["validation_status"])):
            certs[key] = cert
        ev = _cap(f"TLS {version} {cipher} server_name={server_name} "
                  f"validation={status or 'n/a'}")
        if version and version.replace(".", "").replace(" ", "") in \
                {v.replace(".", "").replace(" ", "") for v in _DEPRECATED_TLS}:
            res.findings.append({
                "type": "tls_deprecated_protocol", "severity": "medium", "target": resp,
                "title": f"Deprecated TLS/SSL version {version} ({port}/{proto})",
                "detail": "A deprecated TLS/SSL version was observed in use passively.",
                "evidence": ev, "tags": ["tls", "passive", "zeek", f"port:{port}"]})
        if status and status not in ("ok", "", "n/a"):
            ftype, sev, label = _BAD_CERT_STATUS.get(
                status, ("tls_invalid_cert", "medium", "Invalid certificate"))
            res.findings.append({
                "type": ftype, "severity": sev, "target": resp,
                "title": f"{label} ({port}/{proto})",
                "detail": f"Zeek passively observed certificate validation: {status}.",
                "evidence": ev, "tags": ["tls", "certificate", "passive", "zeek",
                                         f"port:{port}"]})
    for (h, p, name), cert in certs.items():
        res.tls_certs.append(cert)
        res.observations.append({
            "type": "tls_certificate", "target": h,
            "title": f"TLS certificate seen on {p}/{cert['proto']}: {_cap(name, 80)}",
            "detail": f"issuer={cert['issuer']} not_after={cert.get('not_after', '')}",
            "evidence": _cap(f"subject={cert['subject']} issuer={cert['issuer']} "
                             f"names={','.join(cert.get('san', []))}"),
            "tags": ["tls", "certificate", "passive", "zeek", f"port:{p}"]})
    return calls - {""}


def _parse_software(records, proxies: Set[Tuple[str, int]], seen: _Observed) -> None:
    # The server program first: "X-Powered-By: PHP" must not name the web server.
    for r in sorted(records, key=lambda x: "APPSERVER" in str(x.get("software_type"))):
        hostip, name = _get(r, "host"), _get(r, "name")
        kind = str(_get(r, "software_type", default="SERVER")).upper()
        if not hostip or not name or not kind.endswith("SERVER") or kind.startswith("DHCP"):
            continue                         # a client program has no port of its own
        port = _portnum(_get(r, "host_p", "id.resp_p", default=None))
        if (hostip, port) in proxies:
            continue                         # the banner of a machine behind the proxy
        # A server banner came FROM this port, so the port answered.
        s = seen.service(hostip, port, "tcp")
        if s is None or s.get("product"):
            continue
        s["product"] = _cap(name, 128)
        version = _zeek_software_version(r)
        if version:
            s["version"] = version
        s["product_confidence"] = "medium"   # software.log is heuristic


def _zeek_software_version(r: dict) -> str:
    """The version number in the banner ("Apache/2.4.49 (Unix)" -> 2.4.49, "OpenSSH_9.2p1
    Debian-2" -> 9.2p1), else Zeek's own split of it; '' rather than a guess."""
    found = re.search(r"(?<![0-9.])\d+(?:\.\d+)+[A-Za-z0-9]*", str(_get(r, "unparsed_version")))
    if found:
        return found.group(0)[:64]
    nested = r.get("version") if isinstance(r.get("version"), dict) else {}
    parts = [nested.get(k, r.get(f"version.{k}")) for k in ("major", "minor", "minor2", "minor3")]
    return ".".join(str(v) for v in parts if v is not None)


def _parse_notice(records, foreign: Set[str], seen: _Observed, res: ZeekResult) -> None:
    reported = {(f["type"], f["target"], t) for f in res.findings for t in f["tags"]
                if t.startswith("port:")}
    for r in records:
        note = str(_get(r, "note"))
        if not note:
            continue
        src, dst = _get(r, "src", "id.orig_h"), _get(r, "dst", "id.resp_h")
        port, sub = _get(r, "p", "id.resp_p"), str(_get(r, "sub"))
        if any((ftype, dst, f"port:{port}") in reported
               for ftype in _NOTICE_REPEATS.get(note, ())):
            continue
        about_server = note.startswith(_SERVER_NOTICES)
        if about_server and _uid(r) in foreign:
            continue                         # a certificate that is not the responder's
        if not about_server and seen.problem(src) == "own-address":
            seen.ignore("findings", (note, src, dst))     # our own scan, seen from inside
            continue
        # An outsider guessing passwords is named alone; the victims are in the text.
        victims = re.findall(r"\d+(?:\.\d+){3}", sub) if note.startswith("SSH::") else []
        order = (dst, src) if about_server else (src, dst, *victims)
        target = next((str(ip) for ip in order if ip and not seen.problem(ip)), "")
        if not target:
            seen.ignore("findings", (note, src, dst))
            continue
        msg = _get(r, "msg")
        res.findings.append({
            "type": "ids_notice",
            "severity": NOTICE_SEVERITY.get(note, DEFAULT_NOTICE_SEVERITY),
            "target": target,
            "title": _cap(f"Zeek notice: {note}", 160),
            "detail": _cap(msg or note, 512),
            "evidence": _cap(f"note={note} msg={msg} sub={sub} src={src} dst={dst} "
                             f"p={port}"),
            "tags": ["zeek", "notice", "passive", f"note:{note}"]
                    + ([f"port:{port}"] if about_server and port else [])})


def _parse_weird(records, seen: _Observed, res: ZeekResult) -> None:
    counts: Counter = Counter()
    extra: Dict[tuple, str] = {}
    for r in records:
        name = _get(r, "name")
        if not name:
            continue
        target = next((str(ip) for ip in (_get(r, "id.orig_h"), _get(r, "id.resp_h"))
                       if ip and not seen.problem(ip)), "")
        if not target:
            seen.ignore("findings", (name, _get(r, "id.orig_h"), _get(r, "id.resp_h")))
            continue
        counts[(target, name)] += 1
        extra.setdefault((target, name), str(_get(r, "addl")))
    for (target, name), n in counts.items():
        addl = extra[(target, name)]
        res.observations.append({
            "type": "protocol_weird", "target": target,
            "title": _cap(f"Protocol anomaly: {name}", 160),
            "detail": _cap(addl or name, 256),
            "evidence": _cap(f"weird={name} addl={addl} seen={n}x"),
            "tags": ["zeek", "weird", "passive"]})


# --------------------------------------------------------------------------- #
# log loading (reads JSON-line .log files a zeek run produced)
# --------------------------------------------------------------------------- #
def load_zeek_logs(logdir, max_records: int = 5000) -> Dict[str, List[dict]]:
    """Read ``<logdir>/<name>.log`` (JSON lines, one object per line) for every
    known Zeek log present. Missing logs are skipped; a malformed line is skipped
    (never fatal). Caps each log at ``max_records``."""
    logdir = Path(logdir)
    out: Dict[str, List[dict]] = {}
    for name in ZEEK_LOGS:
        p = logdir / f"{name}.log"
        if not p.exists():
            continue
        rows: List[dict] = []
        try:
            with p.open(encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    try:
                        obj = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(obj, dict):
                        rows.append(obj)
                        if max_records and len(rows) >= max_records:
                            break
        except OSError as e:  # noqa: BLE001
            log.debug("zeek: could not read %s: %s", p, e)
            continue
        out[name] = rows
    return out
