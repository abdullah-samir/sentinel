# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""reporting/provenance.py — "how we found this" chains + asset relationships
(Scan Engine v4, Phase E8).

Pure + dependency-free, derived entirely from the result JSON (findings + assets)
so it is offline and safe on an empty run. Produces, for the most interesting
findings, a readable discovery chain (e.g. recon -> cert SAN -> vhost ->
nuclei-verified), plus lightweight asset relationships (name<->IP, same-subnet
clusters, shared vendor). The attack-path GRAPH is intentionally out of scope
here (future work).
"""
from __future__ import annotations

from typing import Dict, List

# finding type -> human-readable discovery chain.
_CHAIN_BY_TYPE = {
    "vhost_discovered": "recon → TLS cert SAN/CN → virtual-host discovery",
    "vhost_fingerprint": "recon → cert SAN → vhost → HTTP probe",
    "vhost_probe": "recon → cert SAN → vhost → ProjectDiscovery probe",
    "vuln_confirmed": "service version → CVE match → nuclei verification (confirmed)",
    "exploit_available": "service version → CVE match → Exploit-DB lookup",
    "nse_vuln": "service → NSE vuln script",
    "nse_info": "service → NSE deep enumeration",
    "rogue_device": "MAC observed → OUI vendor lookup → rogue-device signal",
    "device_identified": "MAC observed → OUI vendor lookup",
    "vuln": "service version → offline CVE match (EPSS/KEV)",
    "open_service": "host discovery → port/service scan",
}

# findings worth a provenance row (the "top findings"); others are routine.
_INTERESTING = {
    "vuln_confirmed", "exploit_available", "vhost_fingerprint", "vhost_probe",
    "vhost_discovered", "nse_vuln", "rogue_device", "vuln",
}

_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _tags(f: dict) -> List[str]:
    return [str(t) for t in (f.get("tags") or [])]


def provenance_chain(finding: dict) -> str:
    """A readable discovery chain for one finding ('' when nothing notable).
    Refines the base chain with discovery-source tags (cert vs DNS, verified,
    public exploit)."""
    ftype = str(finding.get("type", ""))
    chain = _CHAIN_BY_TYPE.get(ftype, "")
    tags = [t.lower() for t in _tags(finding)]
    if ftype in ("vhost_discovered", "vhost_fingerprint", "vhost_probe") and "dns" in tags:
        chain = chain.replace("cert SAN/CN", "DNS name").replace("cert SAN", "DNS name")
    if ftype == "vuln" and any(t.startswith("kev") or t == "kev" for t in tags):
        chain += " [KEV]"
    if "exploit-available" in tags and ftype != "exploit_available":
        chain += " + public exploit"
    return chain


def _subnet(ip: str) -> str:
    parts = ip.split(".")
    return ".".join(parts[:3]) + ".0/24" if len(parts) == 4 else ""


def relationships(assets: List[dict], findings: List[dict]) -> Dict[str, list]:
    """Lightweight asset relationships from result data. Deterministic; each list
    is empty when nothing relates."""
    # name <-> IP from vhost findings (tag vhost:<name>, target = IP).
    name_to_ip, seen = [], set()
    for f in findings:
        if not str(f.get("type", "")).startswith("vhost"):
            continue
        ip = str(f.get("target", "") or "")
        for t in _tags(f):
            if t.startswith("vhost:"):
                name = t.split(":", 1)[1]
                k = (name, ip)
                if name and ip and k not in seen:
                    seen.add(k)
                    name_to_ip.append({"name": name, "ip": ip})

    # same-/24 clusters (only clusters with >1 host).
    buckets: Dict[str, list] = {}
    for a in assets:
        ip = str(a.get("ip", "") or "")
        sn = _subnet(ip)
        if sn:
            buckets.setdefault(sn, []).append(ip)
    subnets = [{"subnet": sn, "hosts": sorted(set(ips))}
               for sn, ips in sorted(buckets.items()) if len(set(ips)) > 1]

    # shared vendor (only vendors on >1 host).
    vbuckets: Dict[str, list] = {}
    for a in assets:
        vendor = str(a.get("vendor", "") or "")
        ip = str(a.get("ip", "") or "")
        if vendor and ip:
            vbuckets.setdefault(vendor, []).append(ip)
    vendors = [{"vendor": v, "hosts": sorted(set(ips))}
               for v, ips in sorted(vbuckets.items()) if len(set(ips)) > 1]

    return {"name_to_ip": name_to_ip, "subnets": subnets, "vendors": vendors}


def build_discovery(findings: List[dict], assets: List[dict], *, limit: int = 12) -> Dict:
    """The E8 report block: top findings with a discovery chain + relationships.
    Each part is present only when it has data (so an empty run renders nothing)."""
    rows = []
    for f in findings:
        if str(f.get("type", "")) not in _INTERESTING:
            continue
        chain = provenance_chain(f)
        if not chain:
            continue
        rows.append({
            "title": str(f.get("title", "")),
            "target": str(f.get("target", "")),
            "severity": str(f.get("severity", "info")),
            "chain": chain,
        })
    rows.sort(key=lambda r: (-_SEV_RANK.get(r["severity"], 0), r["target"], r["title"]))
    rows = rows[:limit]
    rel = relationships(assets, findings)
    has_rel = any(rel.values())
    return {
        "provenance": rows,
        "relationships": rel if has_rel else {},
        "present": bool(rows) or has_rel,
    }
