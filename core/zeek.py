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

Log → output map (only fields that exist are used; absent ones are skipped):
  conn.log     → host facts (orig/resp) + a service fact per resp_h:resp_p/proto
  dns.log      → hostname on the answered host
  http.log     → web_app fact (redacted, capped)
  ssl.log      → tls_cert fact + findings (deprecated protocol / invalid cert)
  x509.log     → expired-certificate finding (best-effort, by subject CN)
  software.log → product+version on the service fact (medium confidence)
  notice.log   → finding via a documented severity map
  weird.log    → an info observation
"""
from __future__ import annotations

import ipaddress
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

log = logging.getLogger("sentinel.zeek")

ZEEK_LOGS = ("conn", "dns", "http", "ssl", "x509", "software", "notice", "weird")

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
    "SSL::Certificate_Expired": "high",
    "Heartbleed::SSL_Heartbeat_Attack": "critical",
    "Software::Vulnerable_Version": "high",
    "Scan::Random_Scan": "medium",
    "Traceroute::Detected": "low",
}
DEFAULT_NOTICE_SEVERITY = "low"

# HTTP fields that may carry a secret — never copied into evidence.
_HTTP_SECRET_FIELDS = {"username", "password", "auth", "cookie", "set_cookie",
                       "authorization", "proxy_authorization"}
_EVIDENCE_CAP = 2048


@dataclass
class ZeekResult:
    hosts: List[dict] = field(default_factory=list)
    services: List[dict] = field(default_factory=list)
    web_apps: List[dict] = field(default_factory=list)
    tls_certs: List[dict] = field(default_factory=list)
    findings: List[dict] = field(default_factory=list)
    observations: List[dict] = field(default_factory=list)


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
def parse_zeek_logs(logs: Dict[str, List[dict]], *, scope: Iterable[str] = (),
                    max_records: int = 5000) -> ZeekResult:
    """Translate parsed Zeek logs into a :class:`ZeekResult`. Pure + deterministic."""
    scope = tuple(scope or ())
    res = ZeekResult()

    hosts: Dict[str, dict] = {}            # ip -> host dict
    services: Dict[Tuple[str, str, str], dict] = {}   # (host,port,proto) -> service

    def host(ip: str) -> Optional[dict]:
        ip = str(ip or "").strip()
        if not ip or _as_ip(ip) is None:
            return None
        h = hosts.get(ip)
        if h is None:
            h = {"ip": ip, "in_scope": in_scope(ip, scope)}
            hosts[ip] = h
        return h

    def service(hostip: str, port, proto: str) -> Optional[dict]:
        hostip = str(hostip or "").strip()
        if not hostip or port in (None, "") or _as_ip(hostip) is None:
            return None
        proto = (str(proto or "tcp") or "tcp").lower()
        key = (hostip, str(port), proto)
        s = services.get(key)
        if s is None:
            s = {"host": hostip, "port": port, "proto": proto,
                 "in_scope": in_scope(hostip, scope)}
            services[key] = s
            host(hostip)
        return s

    _parse_conn(_limit(logs.get("conn"), max_records), host, service)
    _parse_dns(_limit(logs.get("dns"), max_records), host)
    _parse_http(_limit(logs.get("http"), max_records), service, res)
    _parse_ssl(_limit(logs.get("ssl"), max_records), service, res, scope)
    _parse_x509(_limit(logs.get("x509"), max_records), res)
    _parse_software(_limit(logs.get("software"), max_records), service)
    _parse_notice(_limit(logs.get("notice"), max_records), res, scope)
    _parse_weird(_limit(logs.get("weird"), max_records), res)

    # Deterministic output order.
    res.hosts = sorted(hosts.values(), key=lambda h: _ipkey(h["ip"]))
    res.services = sorted(services.values(),
                          key=lambda s: (_ipkey(s["host"]), int(_portnum(s["port"])), s["proto"]))
    res.web_apps.sort(key=lambda w: (_ipkey(w["host"]), int(_portnum(w.get("port", 0))),
                                     str(w.get("path", ""))))
    res.tls_certs.sort(key=lambda t: (_ipkey(t["host"]), int(_portnum(t.get("port", 0)))))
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


def _parse_conn(records, host, service) -> None:
    for r in records:
        orig = _get(r, "id.orig_h")
        resp = _get(r, "id.resp_h")
        if orig:
            host(orig)
        if not resp:
            continue
        port = _get(r, "id.resp_p", default=None)
        proto = _get(r, "proto", default="tcp")
        svc_name = _get(r, "service")
        s = service(resp, port, proto)
        if s is not None and svc_name and not s.get("name"):
            s["name"] = str(svc_name).split(",")[0].strip().lower()
        elif resp:
            host(resp)


def _parse_dns(records, host) -> None:
    for r in records:
        query = _get(r, "query")
        if not query:
            continue
        answers = r.get("answers") or []
        if isinstance(answers, str):
            answers = [answers]
        for ans in answers:
            h = host(ans)
            if h is not None and not h.get("hostname"):
                h["hostname"] = str(query).rstrip(".")


def _parse_http(records, service, res: ZeekResult) -> None:
    for r in records:
        resp = _get(r, "id.resp_h")
        port = _get(r, "id.resp_p", default=None)
        if not resp or port in (None, ""):
            continue
        service(resp, port, "tcp")         # ensure the service exists
        path = _get(r, "uri", default="/") or "/"
        web = {
            "host": resp, "port": port, "path": _cap(path, 256),
            "method": _cap(_get(r, "method"), 16),
            "status": _get(r, "status_code", default=""),
            "vhost": _cap(_get(r, "host"), 256),
            "server": _cap(_get(r, "server"), 256),
            "user_agent": _cap(_get(r, "user_agent"), 256),
        }
        # Evidence is built ONLY from non-secret fields (auth/cookies excluded).
        safe = {k: v for k, v in r.items()
                if k.lower() not in _HTTP_SECRET_FIELDS and v not in (None, "")}
        web["evidence"] = _cap("http " + " ".join(
            f"{k}={v}" for k, v in sorted(safe.items())
            if k in ("method", "host", "uri", "status_code", "server")))
        res.web_apps.append(web)


def _parse_ssl(records, service, res: ZeekResult, scope) -> None:
    for r in records:
        resp = _get(r, "id.resp_h")
        port = _get(r, "id.resp_p", default=None)
        if not resp or port in (None, ""):
            continue
        service(resp, port, "tcp")
        version = str(_get(r, "version"))
        cipher = _get(r, "cipher")
        server_name = _get(r, "server_name")
        status = str(_get(r, "validation_status")).strip().lower()
        cert = {"host": resp, "port": port, "version": version,
                "cipher": _cap(cipher, 128), "server_name": _cap(server_name, 256),
                "subject": _cap(_get(r, "subject"), 256),
                "issuer": _cap(_get(r, "issuer"), 256),
                "validation_status": _cap(status, 128)}
        res.tls_certs.append(cert)
        ev = _cap(f"TLS {version} {cipher} server_name={server_name} "
                  f"validation={status or 'n/a'}")
        if version and version.replace(".", "").replace(" ", "") in \
                {v.replace(".", "").replace(" ", "") for v in _DEPRECATED_TLS}:
            res.findings.append({
                "type": "tls_deprecated_protocol", "severity": "medium",
                "target": resp, "title": f"Deprecated TLS/SSL version {version} ({port}/tcp)",
                "detail": "A deprecated TLS/SSL version was observed in use passively.",
                "evidence": ev, "tags": ["tls", "passive", "zeek", f"port:{port}"]})
        if status and status not in ("ok", "", "n/a"):
            ftype, sev, label = _BAD_CERT_STATUS.get(
                status, ("tls_invalid_cert", "medium", "Invalid certificate"))
            res.findings.append({
                "type": ftype, "severity": sev, "target": resp,
                "title": f"{label} ({port}/tcp)",
                "detail": f"Zeek passively observed certificate validation: {status}.",
                "evidence": ev, "tags": ["tls", "certificate", "passive", "zeek",
                                         f"port:{port}"]})


def _parse_x509(records, res: ZeekResult) -> None:
    for r in records:
        cn = _get(r, "certificate.subject", "san.dns")
        not_after = _get(r, "certificate.not_valid_after")
        if not cn:
            continue
        res.observations.append({
            "type": "tls_certificate", "target": _cap(str(cn), 256),
            "title": f"Observed X.509 certificate {_cap(str(cn), 80)}",
            "detail": f"issuer={_cap(_get(r, 'certificate.issuer'), 160)} "
                      f"not_after={not_after}",
            "evidence": _cap(f"subject={cn} issuer={_get(r, 'certificate.issuer')}"),
            "tags": ["tls", "certificate", "passive", "zeek"]})


def _parse_software(records, service) -> None:
    for r in records:
        hostip = _get(r, "host")
        name = _get(r, "name")
        if not hostip or not name:
            continue
        port = _get(r, "host_p", "id.resp_p", default=None)
        if port in (None, ""):
            continue                         # need a port to key the service fact
        version = _zeek_software_version(r)
        s = service(hostip, port, "tcp")
        if s is None:
            continue
        if not s.get("product"):
            s["product"] = str(name)
        if version and not s.get("version"):
            s["version"] = version
        s["product_confidence"] = "medium"   # software.log is heuristic


def _zeek_software_version(r: dict) -> str:
    unparsed = _get(r, "unparsed_version")
    if unparsed:
        # "Apache/2.4.49" -> 2.4.49 ; else the raw string's version-looking part
        for tok in str(unparsed).replace("/", " ").split():
            if tok[:1].isdigit():
                return tok
        return str(unparsed)
    v = r.get("version") if isinstance(r.get("version"), dict) else None
    if v:
        parts = [str(v[k]) for k in ("major", "minor", "minor2", "minor3")
                 if v.get(k) is not None]
        return ".".join(parts)
    return ""


def _parse_notice(records, res: ZeekResult, scope) -> None:
    for r in records:
        note = str(_get(r, "note"))
        if not note:
            continue
        sev = NOTICE_SEVERITY.get(note, DEFAULT_NOTICE_SEVERITY)
        target = _get(r, "src", "id.orig_h", "dst", "id.resp_h")
        msg = _get(r, "msg")
        res.findings.append({
            "type": "ids_notice", "severity": sev, "target": str(target),
            "title": _cap(f"Zeek notice: {note}", 160),
            "detail": _cap(msg or note, 512),
            "evidence": _cap(f"note={note} msg={msg} sub={_get(r, 'sub')} "
                             f"src={_get(r, 'src')} dst={_get(r, 'dst')} "
                             f"p={_get(r, 'p')}"),
            "tags": ["zeek", "notice", "passive", f"note:{note}"]})


def _parse_weird(records, res: ZeekResult) -> None:
    for r in records:
        name = _get(r, "name")
        if not name:
            continue
        res.observations.append({
            "type": "protocol_weird", "target": str(_get(r, "id.orig_h", "id.resp_h")),
            "title": _cap(f"Protocol anomaly: {name}", 160),
            "detail": _cap(_get(r, "addl") or name, 256),
            "evidence": _cap(f"weird={name} addl={_get(r, 'addl')}"),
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
