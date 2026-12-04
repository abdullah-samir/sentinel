# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pure parsers for ProjectDiscovery tool output (Scan Engine v3, Phase S4).

httpx / tlsx / nuclei all emit JSONL. These pure functions turn that JSONL into
Sentinel-shaped records (web_app / tls_cert facts + findings, with CVEs carried
through from nuclei classifications). ``red.pd_scan`` runs the tools (injectable)
and feeds their output here. Fixture-driven + deterministic; no network.

Also holds the nuclei template-cache helpers behind ``sentinel pd-update``.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Dict, Iterable, List

log = logging.getLogger("sentinel.pd")

# nuclei info.severity → Sentinel severity (identity map; "unknown"→info).
_NUCLEI_SEV = {"info": "info", "low": "low", "medium": "medium",
               "high": "high", "critical": "critical", "unknown": "info"}
# Deprecated TLS versions tlsx may report.
_DEPRECATED_TLS = {"ssl30", "tls10", "tls11", "sslv3", "tlsv1.0", "tlsv1.1"}


def load_jsonl(text: str) -> List[dict]:
    """Parse JSONL text into a list of dicts (malformed lines skipped)."""
    out: List[dict] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def _s(v) -> str:
    return "" if v is None else str(v)


def _scheme_port(rec: dict) -> str:
    return _s(rec.get("scheme") or rec.get("url", "").split(":", 1)[0])


def parse_httpx(records: Iterable[dict]) -> List[dict]:
    """httpx -json → web_app records: {host, port, scheme, path, status, title,
    server, tech[]}."""
    out: List[dict] = []
    for r in records:
        if not isinstance(r, dict):
            continue
        host = _s(r.get("host") or r.get("input") or r.get("url"))
        # httpx 'host' can be an IP; prefer explicit fields
        host = _s(r.get("host")) or _s(r.get("input"))
        port = r.get("port") or ""
        if not host:
            continue
        tech = r.get("tech") or r.get("technologies") or []
        if isinstance(tech, str):
            tech = [tech]
        out.append({
            "host": host, "port": port, "scheme": _scheme_port(r), "path": "/",
            "status": r.get("status_code", r.get("status-code", "")),
            "title": _s(r.get("title"))[:256],
            "server": _s(r.get("webserver") or r.get("server"))[:256],
            "tech": [str(t) for t in tech][:20],
        })
    return out


def parse_tlsx(records: Iterable[dict]) -> Dict[str, List[dict]]:
    """tlsx -json → {"certs": [tls_cert...], "findings": [finding...]}.
    Findings: expired / self-signed / deprecated-protocol (observed actively)."""
    certs: List[dict] = []
    findings: List[dict] = []
    for r in records:
        if not isinstance(r, dict):
            continue
        host = _s(r.get("host") or r.get("input"))
        port = r.get("port") or ""
        if not host:
            continue
        version = _s(r.get("tls_version") or r.get("version")).lower()
        cert = {
            "host": host, "port": port,
            "subject": _s(r.get("subject_cn") or r.get("subject_dn"))[:256],
            "issuer": _s(r.get("issuer_cn") or r.get("issuer_dn"))[:256],
            "not_after": _s(r.get("not_after")),
            "version": version, "cipher": _s(r.get("cipher"))[:128],
        }
        certs.append(cert)
        ev = f"tlsx host={host}:{port} ver={version} expired={r.get('expired')} " \
             f"self_signed={r.get('self_signed')} not_after={cert['not_after']}"
        if r.get("expired") is True:
            findings.append(_tls_finding("tls_expired", "high", host, port,
                                         "Expired certificate", ev))
        if r.get("self_signed") is True:
            findings.append(_tls_finding("tls_self_signed", "medium", host, port,
                                         "Self-signed certificate", ev))
        if version.replace(".", "").replace("v", "") in \
                {v.replace(".", "").replace("v", "") for v in _DEPRECATED_TLS}:
            findings.append(_tls_finding("tls_deprecated_protocol", "medium", host, port,
                                         f"Deprecated TLS version {version}", ev))
    return {"certs": certs, "findings": findings}


def _tls_finding(ftype, sev, host, port, label, ev) -> dict:
    return {"type": ftype, "severity": sev, "target": host,
            "title": f"{label} ({port}/tcp)" if port else label,
            "detail": "Observed by active TLS inspection (tlsx).",
            "evidence": ev[:1024],
            "tags": ["tls", "certificate", "pd", "active"]
                    + ([f"port:{port}"] if port else [])}


def parse_nuclei(records: Iterable[dict]) -> List[dict]:
    """nuclei -jsonl → finding records. Carries CVE id(s) from the template
    classification; a CVE-tagged result is marked as a vuln."""
    out: List[dict] = []
    for r in records:
        if not isinstance(r, dict):
            continue
        info = r.get("info") or {}
        tid = _s(r.get("template-id") or r.get("templateID") or r.get("template"))
        sev = _NUCLEI_SEV.get(_s(info.get("severity")).lower(), "info")
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]
        classification = info.get("classification") or {}
        cves = classification.get("cve-id") or classification.get("cve_id") or []
        if isinstance(cves, str):
            cves = [cves]
        cves = [str(c).upper() for c in cves if c]
        host = _s(r.get("host") or r.get("ip") or r.get("matched-at"))
        matched = _s(r.get("matched-at") or r.get("matched_at") or r.get("url"))
        port = _port_from(matched) or _port_from(host)
        out.append({
            "template_id": tid, "name": _s(info.get("name") or tid),
            "severity": sev, "tags": [str(t) for t in tags], "cves": cves,
            "host": _host_only(host), "port": port, "matched_at": matched[:256],
            "type": _s(r.get("type")),
        })
    return out


def _host_only(h: str) -> str:
    h = _s(h)
    if "://" in h:
        h = h.split("://", 1)[1]
    h = h.split("/", 1)[0]
    if h.count(":") == 1:                      # host:port (not IPv6)
        h = h.split(":", 1)[0]
    return h


def _port_from(s: str) -> str:
    s = _s(s)
    if "://" in s:
        scheme, rest = s.split("://", 1)
        hostpart = rest.split("/", 1)[0]
        if hostpart.count(":") == 1:
            return hostpart.split(":", 1)[1]
        return "443" if scheme == "https" else "80" if scheme == "http" else ""
    if s.count(":") == 1:
        tail = s.split(":", 1)[1]
        return tail if tail.isdigit() else ""
    return ""


# --------------------------------------------------------------------------- #
# nuclei template cache (sentinel pd-update) — ONLINE, out-of-band
# --------------------------------------------------------------------------- #
def templates_dir(config) -> Path:
    d = Path(getattr(config, "pd_templates_dir", "data/state/nuclei-templates"))
    if not d.is_absolute():
        d = Path(getattr(config, "root", ".")) / d
    return d


def templates_present(config) -> bool:
    d = templates_dir(config)
    try:
        return d.is_dir() and any(d.rglob("*.yaml"))
    except OSError:
        return False
