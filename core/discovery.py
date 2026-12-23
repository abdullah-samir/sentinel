# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core/discovery.py — the host names a certificate or a DNS answer carries
(Scan Engine v4, Phase E4).

Pure + dependency-free. What becomes of the names, and which hosts may be asked for
them, is decided in ``red.vhost_enum`` and ``core.detect.names``.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Dict, List, Optional, Set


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


@dataclass(frozen=True)
class VhostCandidate:
    ip: str
    port: Optional[int]
    vhost: str
    scheme: str = "https"
    source: str = ""

    def key(self) -> str:
        return f"{self.ip}|{self.port}|{self.vhost}"
