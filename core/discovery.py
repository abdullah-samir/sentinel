# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core/discovery.py — turn observed names into new in-scope scan targets
(Scan Engine v4, Phase E4).

Pure + dependency-free. Extracts hostnames from TLS certificate subject CN / SAN
and from DNS (host-fact hostnames), keeps ONLY those bound to an IN-SCOPE IP, and
de-duplicates against targets already known — so discovery can expand coverage
without ever reaching outside the run's authorized scope. The active probing of
the resulting virtual hosts lives in ``red.vhost_enum`` (and pd_scan's vhost
mode); this module only decides WHAT is in scope and WORTH probing.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set

from core.triggers import scope_lock_ok
from core.zeek import in_scope as _passive_in_scope


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def clean_hostname(name: str) -> str:
    """Normalize a cert/DNS name: lowercase, strip a leading wildcard and a
    trailing dot, drop surrounding space. Returns '' for an empty/IP/invalid name."""
    n = (name or "").strip().rstrip(".").lower()
    if n.startswith("*."):
        n = n[2:]
    # '=' catches an un-parsed DN component (e.g. 'cn=host') that would otherwise
    # pass as a bogus hostname.
    if not n or _is_ip(n) or "." not in n or " " in n or "/" in n or "=" in n:
        return ""
    return n


def _subject_cn(raw: str) -> str:
    """Extract the CN value from a DN subject like 'CN=shop.example.com,O=Acme'
    (the CN RDN may not be first). Falls back to the first comma-component when the
    string carries no 'CN=' label."""
    for rdn in str(raw or "").split(","):
        rdn = rdn.strip()
        if rdn[:3].lower() == "cn=":
            return rdn[3:].strip()
    return str(raw or "").split(",")[0].strip()


def cert_hostnames(attrs: Dict) -> List[str]:
    """Hostnames from a tls_cert fact: SNI server_name + subject CN + SAN (comma or
    list). Cleaned, de-duplicated, deterministic order."""
    out: List[str] = []
    seen: Set[str] = set()

    def _add(raw):
        h = clean_hostname(raw)
        if h and h not in seen:
            seen.add(h)
            out.append(h)

    # The clean SNI (Zeek carries server_name alongside a DN-form subject) first.
    if attrs.get("server_name"):
        _add(attrs["server_name"])
    for key in ("subject_cn", "common_name", "cn"):
        if attrs.get(key):
            _add(attrs[key])
    if attrs.get("subject"):
        _add(_subject_cn(attrs["subject"]))     # DN subject -> strip the CN= label
    san = attrs.get("san") or attrs.get("subject_alt_names") or []
    if isinstance(san, str):
        san = san.split(",")
    for s in san:
        _add(s)
    return out


def host_hostname(attrs: Dict) -> str:
    """The DNS name carried on a host fact (Zeek dns.log / passive_intel), cleaned."""
    return clean_hostname(str(attrs.get("hostname", "") or ""))


def ip_in_scope(ip: str, launch_target: str, scope: Optional[Iterable[str]] = None) -> bool:
    """True when an IP is provably inside the run's launch scope OR a passive
    sensor's configured scope. Fail-closed (both checks reject on ambiguity)."""
    if not ip or not _is_ip(ip):
        return False
    ok, _ = scope_lock_ok(ip, (launch_target or "").strip())
    if ok:
        return True
    try:
        return bool(scope) and _passive_in_scope(ip, scope)
    except Exception:  # noqa: BLE001
        return False


@dataclass(frozen=True)
class VhostCandidate:
    ip: str
    port: Optional[int]
    vhost: str
    scheme: str = "https"
    source: str = ""

    def key(self) -> str:
        return f"{self.ip}|{self.port}|{self.vhost}"


_HTTPS_PORTS = {443, 8443, 9443, 4443, 993, 995, 465, 636, 990, 989}


def _scheme_for(port) -> str:
    try:
        return "https" if int(port) in _HTTPS_PORTS else "http"
    except (TypeError, ValueError):
        return "https"


def vhost_candidates(
    tls_cert_facts: Iterable,
    host_facts: Iterable,
    *,
    launch_target: str,
    scope: Optional[Iterable[str]] = None,
    known: Optional[Set[str]] = None,
) -> List[VhostCandidate]:
    """Build the in-scope, de-duplicated virtual-host candidates.

    * From each tls_cert fact (host=IP:port): every cert hostname becomes a
      candidate (ip, port, vhost) when the IP is in scope.
    * From each host fact carrying a DNS hostname: a candidate on port 443 (https)
      when the IP is in scope — the DNS name as a vhost on its own address.

    ``known`` holds candidate keys already present (so re-runs can't re-add them).
    Out-of-scope IPs are silently dropped. Deterministic order, de-duplicated.
    """
    known = set(known or ())
    seen: Set[str] = set()
    out: List[VhostCandidate] = []

    def _emit(ip, port, vhost, scheme, source):
        c = VhostCandidate(ip=ip, port=port, vhost=vhost, scheme=scheme, source=source)
        if c.key() in known or c.key() in seen:
            return
        seen.add(c.key())
        out.append(c)

    def _allowed(ip, a) -> bool:
        # In scope by CIDR/passive-scope, OR a sensor explicitly marked it in_scope.
        return ip_in_scope(ip, launch_target, scope) or bool(a.get("in_scope"))

    for f in tls_cert_facts:
        a = getattr(f, "attributes", f)
        ip = str(a.get("host", "") or "")
        port = a.get("port")
        if not ip or not _is_ip(ip) or not _allowed(ip, a):
            continue
        scheme = _scheme_for(port)
        for vh in cert_hostnames(a):
            _emit(ip, port, vh, scheme, "cert")

    for f in host_facts:
        a = getattr(f, "attributes", f)
        ip = str(a.get("ip", "") or "")
        vh = host_hostname(a)
        if not vh or not ip or not _is_ip(ip) or not _allowed(ip, a):
            continue
        _emit(ip, 443, vh, "https", "dns")

    out.sort(key=lambda c: (c.ip, c.port if c.port is not None else 0, c.vhost))
    return out
