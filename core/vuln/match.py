# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Offline CVE matching + prioritization (Scan Engine v2, Phase P4).

Given a service's product/version (and, preferably, its nmap CPE) this maps it to
CVEs in the local cache (core.vuln.db) and ranks them by real-world risk. CVSS and
EPSS are kept as SEPARATE signals and NEVER multiplied; ranking is KEV-listed
first, then EPSS descending, then CVSS descending.

Every match carries a confidence (high = exact CPE + explicit version range;
medium = product match + a clean simple-scheme compare; low = fuzzy). When the
version scheme is ambiguous/unparseable the row is SKIPPED, not guessed — the
engine prefers a miss over a false positive. All lookups are local SQLite; no
network is possible here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from core.vuln.db import VulnDB
from core.vuln.version import in_range

CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}

# EPSS asks for attribution wherever its scores are published (reports included).
EPSS_ATTRIBUTION = ("EPSS scores courtesy of the FIRST.org EPSS project "
                    "(https://www.first.org/epss/).")


@dataclass
class VulnMatch:
    cve: str
    cvss_version: str = ""
    cvss_base: Optional[float] = None
    cvss_severity: str = ""              # "" => unknown (CVE has no CVSS)
    description: str = ""
    epss: Optional[float] = None
    epss_percentile: Optional[float] = None
    kev: bool = False
    kev_date: str = ""
    ransomware: bool = False
    confidence: str = "low"
    matched_cpe: str = ""                # vendor:product[:version] we matched on
    rank: int = 0                        # 1-based priority (set by rank_matches)

    def severity_label(self) -> str:
        return self.cvss_severity or "unknown"


def _norm(s) -> str:
    return (str(s or "")).strip().lower()


def service_cpe(attrs: Dict) -> Optional[Tuple[str, str, str]]:
    """Extract (vendor, product, version) from a service fact's CPE, if present.
    nmap may give the CPE as a string or list; take the first application/OS one."""
    from core.vuln.sync import parse_cpe
    raw = attrs.get("cpe")
    if not raw:
        return None
    cands = raw if isinstance(raw, (list, tuple)) else [raw]
    for c in cands:
        part, vendor, product, version = parse_cpe(str(c))
        if product and part in ("a", "o", "h", ""):
            return (vendor, product, version)
    return None


def _product_tokens(product: str) -> List[str]:
    """Candidate cpe `product` tokens from a free-form nmap product string."""
    p = _norm(product)
    if not p:
        return []
    toks = []
    joined = "_".join(p.split())
    if joined:
        toks.append(joined)
    first = p.split()[0]
    if first and first not in toks:
        toks.append(first)
    return toks


def _confidence(have_cpe: bool, has_bounds: bool) -> str:
    if have_cpe and has_bounds:
        return "high"
    if have_cpe and not has_bounds:
        return "medium"          # product-wide vulnerable CPE, no version constraint
    if has_bounds:
        return "medium"          # product+version string with a real range compare
    return "low"


def match_service(db: VulnDB, *, product: str = "", version: str = "",
                  cpe=None, vendor: str = "",
                  min_confidence: str = "medium") -> List[VulnMatch]:
    """Return de-duplicated CVE matches for one service, filtered to >= the
    configured confidence. ``cpe`` is the service fact's CPE (preferred)."""
    min_rank = CONFIDENCE_RANK.get(_norm(min_confidence), 1)

    # Resolve the (vendor, product, version) + candidate query keys.
    have_cpe = False
    cpe_triple = service_cpe({"cpe": cpe}) if cpe else None
    if cpe_triple:
        have_cpe = True
        v_vendor, v_product, v_version = cpe_triple
        if version:                       # prefer the live -sV version if richer
            v_version = v_version or version
        query_keys = [(v_vendor, v_product)]
    else:
        v_vendor, v_product, v_version = _norm(vendor), "", _norm(version)
        query_keys = [(_norm(vendor), tok) for tok in _product_tokens(product)]

    best: Dict[str, VulnMatch] = {}        # cve -> best-confidence match
    for q_vendor, q_product in query_keys:
        for row in db.cpe_rows(q_vendor, q_product):
            decided = in_range(
                v_version,
                start=row["version_start"], start_incl=bool(row["vs_incl"]),
                end=row["version_end"], end_incl=bool(row["ve_incl"]),
                exact=row["exact_version"])
            if decided is None:
                continue                   # ambiguous scheme -> skip, never guess
            if decided is False:
                continue
            has_bounds = bool(row["version_start"] or row["version_end"]
                              or row["exact_version"])
            conf = _confidence(have_cpe, has_bounds)
            if CONFIDENCE_RANK[conf] < min_rank:
                continue
            cve = row["cve"]
            matched = f"{row['vendor']}:{row['product']}".strip(":")
            if v_version:
                matched = f"{matched}:{v_version}"
            cand = _enrich(db, cve, conf, matched)
            prev = best.get(cve)
            if prev is None or CONFIDENCE_RANK[conf] > CONFIDENCE_RANK[prev.confidence]:
                best[cve] = cand
    return list(best.values())


def _enrich(db: VulnDB, cve: str, confidence: str, matched_cpe: str) -> VulnMatch:
    m = VulnMatch(cve=cve, confidence=confidence, matched_cpe=matched_cpe)
    info = db.cve_info(cve)
    if info is not None:
        m.cvss_version = info["cvss_version"] or ""
        m.cvss_base = info["cvss_base"]
        m.cvss_severity = (info["cvss_severity"] or "")
        m.description = info["description"] or ""
    ep = db.epss_for(cve)
    if ep is not None:
        m.epss = ep["epss"]
        m.epss_percentile = ep["percentile"]
    kv = db.kev_for(cve)
    if kv is not None:
        m.kev = True
        m.kev_date = kv["date_added"] or ""
        m.ransomware = bool(kv["ransomware"])
    return m


def _priority_key(m: VulnMatch):
    """KEV first, then EPSS desc, then CVSS desc, then CVE id for determinism.
    (CVSS and EPSS stay separate signals — never multiplied.)"""
    return (
        0 if m.kev else 1,
        -(m.epss if m.epss is not None else -1.0),
        -(m.cvss_base if m.cvss_base is not None else -1.0),
        m.cve,
    )


def rank_matches(matches: List[VulnMatch]) -> List[VulnMatch]:
    """Sort by real-world priority and stamp a 1-based ``rank`` on each."""
    ordered = sorted(matches, key=_priority_key)
    for i, m in enumerate(ordered, start=1):
        m.rank = i
    return ordered


# --------------------------------------------------------------------------- #
# finding tag <-> struct (shared by blue.vuln_match and the report so the
# machine-readable vuln metadata rides in tags — additive, no schema change)
# --------------------------------------------------------------------------- #
def asof_tag(dates: Dict[str, str]) -> str:
    return "asof:" + ";".join(f"{k}={dates.get(k, '') or '-'}"
                              for k in ("nvd", "epss", "kev"))


def vuln_finding_tags(m: VulnMatch, port, dates: Dict[str, str]) -> List[str]:
    """Build the tag list carrying a vuln finding's machine-readable fields."""
    tags = ["vuln", f"cve:{m.cve}", f"conf:{m.confidence}", f"rank:{m.rank}"]
    if port not in (None, ""):
        tags.append(f"port:{port}")
    tags.append(f"cvss:{'' if m.cvss_base is None else m.cvss_base}")
    if m.cvss_version:
        tags.append(f"cvssv:{m.cvss_version}")
    tags.append(f"epss:{'' if m.epss is None else format(m.epss, '.5f')}")
    if m.epss_percentile is not None:
        tags.append(f"epsspct:{format(m.epss_percentile, '.5f')}")
    if m.kev:
        tags.append("kev")
    if m.ransomware:
        tags.append("ransomware")
    if m.matched_cpe:
        tags.append(f"cpe:{m.matched_cpe}")
    tags.append(asof_tag(dates))
    return tags


def parse_vuln_finding(finding: Dict) -> Optional[Dict]:
    """Decode an individual vuln finding (dict with tags/target) back into a row
    for the report. Returns None for non-vuln or rollup findings (no ``cve:``)."""
    tags = finding.get("tags") or []
    if "vuln" not in tags or "vuln-rollup" in tags:
        return None
    kv: Dict[str, str] = {}
    flags = set()
    for t in tags:
        if ":" in t:
            k, _, v = t.partition(":")
            kv[k] = v
        else:
            flags.add(t)
    if "cve" not in kv:
        return None

    def num(key):
        v = kv.get(key, "")
        try:
            return float(v) if v not in ("", None) else None
        except ValueError:
            return None

    dates = {}
    for part in (kv.get("asof", "")).split(";"):
        if "=" in part:
            k, _, v = part.partition("=")
            dates[k] = "" if v == "-" else v
    return {
        "cve": kv.get("cve", ""),
        "host": finding.get("target", ""),
        "port": kv.get("port", ""),
        "cvss": num("cvss"),
        "cvss_version": kv.get("cvssv", ""),
        "epss": num("epss"),
        "epss_percentile": num("epsspct"),
        "kev": "kev" in flags,
        "ransomware": "ransomware" in flags,
        "confidence": kv.get("conf", ""),
        "rank": int(kv["rank"]) if kv.get("rank", "").isdigit() else 0,
        "cpe": kv.get("cpe", ""),
        "severity": str(finding.get("severity", "") or "info"),
        "dates": dates,
    }
