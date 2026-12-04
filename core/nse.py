# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core/nse.py — Nmap Scripting Engine helpers (Scan Engine v4, Phase E3).

Pure + dependency-free: a curated service-type -> NSE-script registry and an
nmap XML parser. The plugin ``red.nse_enum`` shells out to nmap with the scripts
this module selects; everything here is unit-tested from canned XML.

Only the safe / default / discovery / vuln NSE categories are ever offered, and
only the subset the run enabled (``nse_categories``). Any script flagged
``intrusive`` is withheld unless the EXISTING offensive gate is open.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional

# The NSE categories a Sentinel run may select (mirrors enrichment.NSE_CATEGORY_CHOICES).
NSE_CATEGORIES: FrozenSet[str] = frozenset({"safe", "default", "discovery", "vuln"})


@dataclass(frozen=True)
class NseScript:
    id: str
    categories: FrozenSet[str]
    intrusive: bool = False


def _s(sid: str, cats: str, intrusive: bool = False) -> NseScript:
    return NseScript(sid, frozenset(cats.split()), intrusive)


# Curated service-key -> candidate scripts. Keys are coarse service families; a
# service name/port resolves to one or more families via ``service_keys``.
_SERVICE_SCRIPTS: Dict[str, List[NseScript]] = {
    "http": [
        _s("http-title", "safe default discovery"),
        _s("http-headers", "safe discovery"),
        _s("http-methods", "safe default"),
        _s("http-server-header", "safe discovery"),
        _s("http-enum", "discovery", intrusive=True),
    ],
    "ssl": [
        _s("ssl-cert", "safe default discovery"),
        _s("ssl-enum-ciphers", "safe discovery"),
    ],
    "ssh": [
        _s("ssh2-enum-algos", "safe discovery"),
        _s("ssh-hostkey", "safe default discovery"),
    ],
    "smb": [
        _s("smb-os-discovery", "safe default discovery"),
        _s("smb-security-mode", "safe default discovery"),
        _s("smb2-security-mode", "safe default discovery"),
        _s("smb-vuln-ms17-010", "vuln", intrusive=True),
    ],
    "dns": [
        _s("dns-nsid", "safe default discovery"),
        _s("dns-recursion", "safe default discovery"),
    ],
    "snmp": [
        _s("snmp-info", "safe default discovery"),
        _s("snmp-sysdescr", "default discovery"),
    ],
    "ftp": [
        _s("ftp-anon", "safe default"),
        _s("ftp-syst", "safe default discovery"),
    ],
    "smtp": [
        _s("smtp-commands", "safe default discovery"),
    ],
    "mysql": [
        _s("mysql-info", "safe default discovery"),
    ],
    "ms-sql": [
        _s("ms-sql-info", "safe default discovery"),
    ],
    "rdp": [
        _s("rdp-ntlm-info", "safe default discovery"),
    ],
}

# Coarse port -> service-family fallback when the service name is unknown.
_PORT_FAMILIES: Dict[int, List[str]] = {
    80: ["http"], 8080: ["http"], 8000: ["http"], 8008: ["http"], 8888: ["http"],
    8081: ["http"], 3000: ["http"], 5000: ["http"], 8443: ["http", "ssl"],
    443: ["http", "ssl"], 9443: ["http", "ssl"], 4443: ["http", "ssl"],
    993: ["ssl"], 995: ["ssl"], 465: ["ssl"], 636: ["ssl"], 990: ["ssl"], 989: ["ssl"],
    22: ["ssh"], 445: ["smb"], 139: ["smb"], 53: ["dns"], 161: ["snmp"],
    21: ["ftp"], 25: ["smtp"], 587: ["smtp"], 3306: ["mysql"], 1433: ["ms-sql"],
    3389: ["rdp"],
}

# Service-name token -> family (name wins over port when known).
_NAME_FAMILIES = {
    "http": ["http"], "http-proxy": ["http"], "http-alt": ["http"],
    "http-mgmt": ["http"], "webcache": ["http"], "www": ["http"],
    "https": ["http", "ssl"], "https-alt": ["http", "ssl"], "ssl/http": ["http", "ssl"],
    "ssl": ["ssl"], "imaps": ["ssl"], "pop3s": ["ssl"], "smtps": ["ssl", "smtp"],
    "ldaps": ["ssl"], "ftps": ["ssl", "ftp"],
    "ssh": ["ssh"], "microsoft-ds": ["smb"], "netbios-ssn": ["smb"], "smb": ["smb"],
    "domain": ["dns"], "dns": ["dns"], "snmp": ["snmp"], "ftp": ["ftp"],
    "smtp": ["smtp"], "mysql": ["mysql"], "ms-sql-s": ["ms-sql"], "ms-sql": ["ms-sql"],
    "mssql": ["ms-sql"], "rdp": ["rdp"], "ms-wbt-server": ["rdp"],
}


def service_keys(name: str, port: Optional[int]) -> List[str]:
    """Resolve a service name/port to curated script families (ordered, unique)."""
    out: List[str] = []
    n = (name or "").strip().lower()
    for fam in _NAME_FAMILIES.get(n, []):
        if fam not in out:
            out.append(fam)
    if not out:
        try:
            p = int(port) if port not in (None, "") else None
        except (TypeError, ValueError):
            p = None
        if p is not None:
            for fam in _PORT_FAMILIES.get(p, []):
                if fam not in out:
                    out.append(fam)
    return out


def select_scripts(name: str, port: Optional[int], categories, *, gate_ok: bool) -> List[str]:
    """NSE script ids for a service, restricted to the enabled ``categories``
    (intersected with the allowed set). Intrusive scripts are withheld unless
    ``gate_ok``. Deterministic (sorted, de-duplicated)."""
    cats = frozenset(categories or ()) & NSE_CATEGORIES
    if not cats:
        return []
    picked: List[str] = []
    seen = set()
    for fam in service_keys(name, port):
        for sc in _SERVICE_SCRIPTS.get(fam, []):
            if sc.intrusive and not gate_ok:
                continue
            if not (sc.categories & cats):
                continue
            if sc.id not in seen:
                seen.add(sc.id)
                picked.append(sc.id)
    return sorted(picked)


def script_is_vuln(script_id: str) -> bool:
    sc = _SCRIPT_INDEX.get(script_id)
    return bool(sc and "vuln" in sc.categories)


_SCRIPT_INDEX: Dict[str, NseScript] = {
    sc.id: sc for scs in _SERVICE_SCRIPTS.values() for sc in scs
}


@dataclass
class NseResult:
    host: str
    port: Optional[int]
    proto: str
    script_id: str
    output: str = ""


def parse_nmap_xml(xml_text: str) -> List[NseResult]:
    """Parse nmap ``-oX`` output into per-script results (host + port scripts).
    Tolerant: malformed XML or missing fields -> []. Deterministic order."""
    if not xml_text or not xml_text.strip():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    out: List[NseResult] = []
    for host in root.iter("host"):
        addr = ""
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6") or not addr:
                addr = a.get("addr", addr)
        # port-level scripts
        for port in host.iter("port"):
            try:
                pid = int(port.get("portid"))
            except (TypeError, ValueError):
                pid = None
            proto = port.get("protocol", "tcp")
            for sc in port.findall("script"):
                out.append(NseResult(addr, pid, proto,
                                     sc.get("id", ""), (sc.get("output", "") or "").strip()))
        # host-level scripts (hostscript)
        for hs in host.findall("hostscript"):
            for sc in hs.findall("script"):
                out.append(NseResult(addr, None, "",
                                     sc.get("id", ""), (sc.get("output", "") or "").strip()))
    return out
