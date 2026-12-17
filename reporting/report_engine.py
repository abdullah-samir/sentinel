# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Report engine: turn a run JSON into an offline HTML report (+ Markdown, +
optional PDF).

Design rules:
  * Generic over the run schema — nothing recon-specific. Hosts are grouped from
    `assets` + finding `target`s; everything else is severity/score driven.
  * HTML is a single self-contained offline file, fully readable with NO
    JavaScript (Pass 1). All CSS/SVG inlined; the logo is a base64 data URI.
  * The severity donut and per-host heat strip are computed here in Python so
    they survive PDF rendering (no client-side charting).
  * Security: the HTML Jinja environment has autoescape ON; every scan-derived
    string embedded into a hand-built SVG is escaped here with markupsafe.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import logging
import math
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from jinja2 import Environment, FileSystemLoader
from markupsafe import escape

from core.schema import SEVERITY_RANK, utcnow_iso
from core.vuln.match import EPSS_ATTRIBUTION, parse_vuln_finding
from reporting import history, risk
from reporting.provenance import build_discovery
from reporting.topology import build_network_map
from reporting.remediation import remediation_for

log = logging.getLogger("sentinel.reporting")

_TEMPLATES = Path(__file__).parent / "templates"

# Severity -> swatch (critical/high fixed by the brief; the rest fit the theme).
SEVERITY_COLOR: Dict[str, str] = {
    "critical": "#FF4D5E",
    "high": "#FF9B3D",
    "medium": "#F2C94C",
    "low": "#2DD4BF",
    "info": "#7E8CA3",
}
# Grade -> swatch (A teal/good ... F red/bad).
GRADE_COLOR: Dict[str, str] = {
    "A": "#2DD4BF", "B": "#8FD16B", "C": "#F2C94C", "D": "#FF9B3D", "F": "#FF4D5E",
}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]

# Friendly section labels for findings not tied to a specific host (wireless,
# capture, passive/IDS monitoring, sensors, orchestration notices). Falls back to
# a prettified module id, so a new module needs no edit here to render sensibly.
_MODULE_LABEL = {
    "red.wifi_scan": "Wireless scan",
    "red.nse_enum": "NSE service enumeration",
    "red.detect": "Detection templates",
    "red.pd_scan": "ProjectDiscovery scan",
    "red.vhost_enum": "Virtual-host enumeration",
    "blue.capture_tshark": "Traffic capture",
    "blue.passive_intel": "Passive intelligence (Zeek)",
    "blue.ids_monitor": "IDS alerts (Suricata)",
    "blue.kismet_monitor": "Kismet wireless monitor",
    "blue.esp_sensor": "ESP32 RF sensor",
    "blue.dns_monitor": "DNS monitor",
    "core.baseline": "Baseline change detection",
    "core.correlate": "Cross-module correlation",
}


def _module_label(mod: str) -> str:
    if mod in _MODULE_LABEL:
        return _MODULE_LABEL[mod]
    base = mod.split(".", 1)[-1] if "." in mod else mod
    pretty = base.replace("_", " ").strip().capitalize()
    return pretty or (mod or "Other findings")


_LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48">'
    '<path d="M24 3l17 6v11c0 11-7 19-17 22C14 39 7 31 7 20V9l17-6z" '
    'fill="#151D2C" stroke="#2DD4BF" stroke-width="2.5"/>'
    '<text x="24" y="31" text-anchor="middle" font-size="22" font-weight="700" '
    'font-family="ui-sans-serif, system-ui" fill="#2DD4BF">S</text></svg>'
)


# --- small helpers --------------------------------------------------------
def _version() -> str:
    try:
        from importlib.metadata import version
        return version("sentinel")
    except Exception:  # noqa: BLE001
        return "0.1.0"


def _logo_data_uri() -> str:
    b64 = base64.b64encode(_LOGO_SVG.encode("utf-8")).decode("ascii")
    return f"data:image/svg+xml;base64,{b64}"


def _parse_iso(s) -> Optional[datetime]:
    if not s:
        return None
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except Exception:  # noqa: BLE001
        return None


def _duration(start, finish) -> str:
    a, b = _parse_iso(start), _parse_iso(finish)
    if not a or not b:
        return "—"
    secs = int((b - a).total_seconds())
    if secs < 0:
        return "—"
    if secs < 60:
        return f"{secs}s"
    mins, s = divmod(secs, 60)
    if mins < 60:
        return f"{mins}m {s}s"
    hrs, mins = divmod(mins, 60)
    return f"{hrs}h {mins}m"


def _sev_rank(sev) -> int:
    return SEVERITY_RANK.get(str(sev).lower(), 0)


def _safe_json(obj) -> str:
    """JSON encoded for safe inlining inside a <script> block: no literal
    `<`, `>`, `&`, or JS line separators survive, so a `</script>` in scan data
    cannot break out. The result is still valid JSON (JSON.parse decodes it)."""
    s = json.dumps(obj, ensure_ascii=False, default=str)
    for a, b in (("&", "\\u0026"), ("<", "\\u003c"), (">", "\\u003e"),
                 (" ", "\\u2028"), (" ", "\\u2029")):
        s = s.replace(a, b)
    return s


# --- Python-computed inline SVGs (survive PDF; no JS) ---------------------
def _donut_svg(by_sev: Dict[str, int]) -> str:
    total = sum(by_sev.get(s, 0) for s in SEV_ORDER)
    size, cx, r, sw = 180, 90, 66, 26
    circ = 2 * math.pi * r
    out = [f'<svg viewBox="0 0 {size} {size}" width="{size}" height="{size}" '
           f'role="img" aria-label="Findings by severity">',
           f'<circle cx="{cx}" cy="{cx}" r="{r}" fill="none" stroke="#24324A" '
           f'stroke-width="{sw}"/>']
    if total > 0:
        out.append(f'<g transform="rotate(-90 {cx} {cx})">')
        start = 0.0
        for s in SEV_ORDER:
            c = by_sev.get(s, 0)
            if not c:
                continue
            frac = c / total
            seg = frac * circ
            out.append(
                f'<circle cx="{cx}" cy="{cx}" r="{r}" fill="none" '
                f'stroke="{SEVERITY_COLOR[s]}" stroke-width="{sw}" '
                f'stroke-dasharray="{seg:.3f} {circ:.3f}" '
                f'stroke-dashoffset="{-start * circ:.3f}">'
                f'<title>{escape(s)}: {c}</title></circle>'
            )
            start += frac
        out.append('</g>')
    out.append(f'<text x="{cx}" y="{cx - 2}" text-anchor="middle" font-size="34" '
               f'font-weight="700" fill="#EAF0F8" '
               f'font-family="ui-sans-serif, system-ui">{total}</text>')
    out.append(f'<text x="{cx}" y="{cx + 20}" text-anchor="middle" font-size="13" '
               f'fill="#8B98AB" font-family="ui-sans-serif, system-ui">findings</text>')
    out.append('</svg>')
    return "".join(out)


def _heat_svg(cells: List[dict]) -> str:
    W, H = 600, 40
    if not cells:
        return (f'<svg viewBox="0 0 {W} {H}" width="100%" height="{H}" role="img" '
                f'aria-label="Per-host risk">'
                f'<rect x="0" y="0" width="{W}" height="{H}" fill="#151D2C" '
                f'stroke="#24324A"/><text x="{W//2}" y="25" text-anchor="middle" '
                f'font-size="13" fill="#8B98AB" font-family="ui-sans-serif, system-ui">'
                f'No hosts to chart</text></svg>')
    n, gap = len(cells), 2
    cw = max((W - (n - 1) * gap) / n, 1.0)
    show_text = n <= 24 and cw >= 18
    out = [f'<svg viewBox="0 0 {W} {H}" width="100%" height="{H}" role="img" '
           f'aria-label="Per-host risk heat strip">']
    x = 0.0
    for cell in cells:
        color = GRADE_COLOR.get(cell["grade"], "#8B98AB")
        title = escape(f'{cell["target"]} — grade {cell["grade"]} (score {cell["score"]})')
        out.append(f'<g><rect x="{x:.2f}" y="0" width="{cw:.2f}" height="{H}" '
                   f'fill="{color}" rx="2"><title>{title}</title></rect>')
        if show_text:
            out.append(f'<text x="{x + cw / 2:.2f}" y="25" text-anchor="middle" '
                       f'font-size="13" font-weight="700" fill="#0E1420" '
                       f'font-family="ui-sans-serif, system-ui">'
                       f'{escape(cell["grade"])}</text>')
        out.append('</g>')
        x += cw + gap
    out.append('</svg>')
    return "".join(out)


# --- context assembly -----------------------------------------------------
def _decorate(f: dict) -> dict:
    sev = str(f.get("severity", "info")).lower()
    d = dict(f)
    d["severity"] = sev
    d["rank"] = _sev_rank(sev)
    d["color"] = SEVERITY_COLOR.get(sev, "#8B98AB")
    d["remediation"] = remediation_for(f)
    return d


def build_context(run: dict, diff: Optional[dict] = None, *,
                  risk_escalation: bool = True) -> dict:
    findings = list(run.get("findings") or [])
    assets = list(run.get("assets") or [])
    stats = run.get("stats") or {}

    by_sev = stats.get("findings_by_severity") or {}
    by_sev = {s: int(by_sev.get(s, 0)) for s in SEV_ORDER}
    # An interrupted run may never have finalized its stats block; if the severity
    # tally is empty but findings exist, count them directly so the badges, donut
    # and KPIs reflect what was actually collected instead of showing all-zero.
    if sum(by_sev.values()) == 0 and findings:
        for f in findings:
            s = str(f.get("severity", "info") or "info").lower()
            if s in by_sev:
                by_sev[s] += 1

    # P5: chain findings are EXCLUDED from the base score; their grade effect
    # comes only through the documented overlay. factors accumulates what the
    # overlay actually changed (for the footer); it stays empty on a run with no
    # KEV-backed and no chain findings -> that run grades byte-identically.
    overlay_factors: List[str] = []

    def _grade(fs: List[dict]) -> str:
        g, fac = risk.overlay_grade_for_findings(fs, enabled=risk_escalation)
        for f in fac:
            if f not in overlay_factors:
                overlay_factors.append(f)
        return g

    overall_score = risk.score(risk.base_findings(findings))
    overall_grade = _grade(findings)

    # Only true IP HOSTS get per-host cards / inventory rows / a heat cell.
    # Non-host assets — Wi-Fi APs & clients (keyed by BSSID/MAC) and the ESP sensor
    # (keyed by esp:<dev>) — are intentionally not hosts; rendering them as hosts
    # produced bogus "grade A, 0 ports" cards and pulled their findings onto a fake
    # host. They fall through to the module-grouped scan_groups instead.
    host_assets = [a for a in assets if str(a.get("kind", "host") or "host") == "host"]
    assets_by_ip = {a.get("ip"): a for a in host_assets if a.get("ip")}

    def sort_findings(fs: List[dict]) -> List[dict]:
        return sorted(fs, key=lambda f: _sev_rank(f.get("severity", "info")), reverse=True)

    orch = {"skipped", "refused", "module_status", "module_error", "scan_timeout"}

    def _is_host_target(t: str) -> bool:
        """A target that earns a per-host card: a real asset, or something that
        parses as an IP address. Everything else (wireless BSSIDs, capture:wlan0,
        esp:* sensors, a CIDR, bare module notices) is grouped by module into
        scan_groups rather than spawning an anonymous 'scan-level' card."""
        if t in assets_by_ip:
            return True
        try:
            ipaddress.ip_address(t)
            return True
        except ValueError:
            return False

    # ordered unique HOST targets: assets first, then any IP-like finding target.
    order: List[str] = []
    seen = set()
    for a in host_assets:
        ip = a.get("ip")
        if ip and ip not in seen:
            seen.add(ip)
            order.append(ip)
    for f in findings:
        t = f.get("target") or ""
        if t and t not in seen and _is_host_target(t):
            seen.add(t)
            order.append(t)

    hosts = []
    for t in order:
        fs = [f for f in findings if (f.get("target") or "") == t]
        a = assets_by_ip.get(t)
        sc = risk.score(risk.base_findings(fs))
        hgrade = _grade(fs)
        hosts.append({
            "target": t,
            "has_asset": a is not None,
            "grade": hgrade,
            "grade_color": GRADE_COLOR.get(hgrade, "#8B98AB"),
            "score": sc,
            "alive": bool(a.get("alive")) if a else False,
            "open_ports": (a.get("open_ports") or []) if a else [],
            "port_count": len(a.get("open_ports") or []) if a else 0,
            "os_guess": a.get("os_guess", "") if a else "",
            "mac": a.get("mac", "") if a else "",
            "vendor": a.get("vendor", "") if a else "",
            "hostname": a.get("hostname", "") if a else "",
            # enriched recon detail (all default-safe for old/other runs)
            "os_accuracy": a.get("os_accuracy") if a else None,
            "kind": a.get("kind", "host") if a else "host",   # L3 filter for the map
            "device_type": a.get("device_type", "") if a else "",
            "device_confidence": a.get("device_confidence", "") if a else "",
            "device_reasoning": a.get("device_reasoning", "") if a else "",
            "ports": (a.get("ports") or []) if a else [],
            "scripts": (a.get("scripts") or {}) if a else {},
            "tls": (a.get("tls") or {}) if a else {},
            "http": (a.get("http") or {}) if a else {},
            "findings": [_decorate(f) for f in sort_findings(fs)],
        })
    # worst score first; among ties, real hosts (with assets) before scan-level
    hosts.sort(key=lambda h: (-h["score"], not h["has_asset"], h["target"]))

    # Findings not tied to a host (wireless, capture, passive/IDS, sensors, CIDR
    # notices, module skip/status/error) grouped BY MODULE into clearly labelled
    # sections — so the wifi / capture / NSE / IDS results are easy to find
    # instead of buried as anonymous per-pseudo-target "scan-level" cards.
    _grouped: Dict[str, List[dict]] = {}
    _gorder: List[str] = []
    for f in sort_findings(findings):
        t = f.get("target") or ""
        if t and _is_host_target(t):
            continue                       # already under its host card
        mod = str(f.get("module", "") or "") or "(unknown)"
        if mod not in _grouped:
            _grouped[mod] = []
            _gorder.append(mod)
        _grouped[mod].append(f)
    scan_groups = []
    for mod in _gorder:
        gfs = _grouped[mod]
        gsev = {s: 0 for s in SEV_ORDER}
        for f in gfs:
            s = str(f.get("severity", "info") or "info").lower()
            if s in gsev:
                gsev[s] += 1
        worst = next((s for s in SEV_ORDER if gsev[s]), "info")
        scan_groups.append({
            "module": mod,
            "label": _module_label(mod),
            "count": len(gfs),
            "worst": worst,
            "worst_color": SEVERITY_COLOR.get(worst, "#8B98AB"),
            "notices_only": all(str(f.get("type", "")) in orch for f in gfs),
            "findings": [_decorate(f) for f in sort_findings(gfs)],
        })
    # real-signal groups first (by worst severity); pure skip/status notices last.
    scan_groups.sort(key=lambda g: (g["notices_only"], -_sev_rank(g["worst"]), g["label"]))

    all_findings = [dict(_decorate(f), host=(f.get("target") or "(unspecified)"))
                    for f in sort_findings(findings)]

    inventory = []
    for a in host_assets:
        ip = a.get("ip")
        fs = [f for f in findings if (f.get("target") or "") == ip]
        sc = risk.score(risk.base_findings(fs))
        igrade = _grade(fs)
        inventory.append({
            "ip": ip, "alive": bool(a.get("alive")),
            "open_ports": a.get("open_ports") or [], "os_guess": a.get("os_guess", ""),
            "grade": igrade,
            "grade_color": GRADE_COLOR.get(igrade, "#8B98AB"),
            "score": sc,
        })

    # "Hosts up" counts ALIVE host-kind assets, reconciling the hero KPI with the
    # Asset-inventory table and Network map (both host-kind). The stored stats.hosts_up
    # counts every asset kind (wifi_ap/wifi_client/esp), which overcounts here; only
    # fall back to it when there are no host-kind assets at all (e.g. a wifi-only run).
    hosts_up = (sum(1 for a in host_assets if a.get("alive")) if host_assets
                else int(stats.get("hosts_up", 0)))
    assets_total = int(stats.get("assets_total", len(assets)))
    findings_total = int(stats.get("findings_total", len(findings)))

    all_skipped = (not assets) and bool(findings) and all(
        str(f.get("type", "")) in orch for f in findings)

    # Prioritized exposures (P4): decode vuln findings (additive, tag-encoded).
    # Renders only when present, so a run with none is byte-identical to before.
    prioritized: List[dict] = []
    for f in findings:
        row = parse_vuln_finding(f)
        if row:
            prioritized.append(row)
    prioritized.sort(key=lambda r: (0 if r["kev"] else 1,
                                    -(r["epss"] if r["epss"] is not None else -1.0),
                                    -(r["cvss"] if r["cvss"] is not None else -1.0),
                                    r["cve"]))
    for i, r in enumerate(prioritized, start=1):
        r["prio"] = i
        r["cvss_label"] = ("unknown" if r["cvss"] is None
                           else f"{r['cvss']:.1f}" + (f" ({r['cvss_version']})"
                                                      if r["cvss_version"] else ""))
        r["epss_pct"] = ("—" if r["epss"] is None else f"{r['epss'] * 100:.1f}%")
        r["percentile_pct"] = ("" if r["epss_percentile"] is None
                               else f"{r['epss_percentile'] * 100:.0f}")
    vuln_dates = next((r["dates"] for r in prioritized if r.get("dates")), {})
    vuln_asof = ", ".join(f"{k.upper()} {vuln_dates.get(k) or 'unknown'}"
                          for k in ("nvd", "epss", "kev")) if prioritized else ""

    # Attack chains (P5): additive, renders ONLY when chain findings exist.
    # Ordered severity -> KEV-backed -> entity (the engine already emits in this
    # order; sort defensively so the report is self-contained).
    chains: List[dict] = []
    for f in findings:
        if "chain" not in (f.get("tags") or []):
            continue
        ev_lines = [ln[2:] for ln in str(f.get("evidence", "")).splitlines()
                    if ln.startswith("- ")]
        chains.append({
            "rule": f.get("type", ""),
            "title": f.get("title", ""),
            "severity": str(f.get("severity", "") or "info"),
            "target": f.get("target", ""),
            "narrative": f.get("detail", ""),
            "evidence": ev_lines,
            "kev": "kev-backed" in (f.get("tags") or []),
        })
    chains.sort(key=lambda c: (-_sev_rank(c["severity"]), not c["kev"], c["target"]))

    # Executive summary (S7): an always-render top block assembled from the data
    # already computed above — pure render, offline, no new inputs. Existing
    # sections are unchanged; this only adds a new context key + a top block.
    kev_count = sum(1 for r in prioritized if r.get("kev"))
    _top: List[dict] = []
    for r in prioritized:
        _top.append({"kind": "cve", "label": r.get("cve", ""),
                     "severity": str(r.get("severity", "info") or "info"),
                     "kev": bool(r.get("kev")), "target": r.get("host", ""),
                     "epss": r.get("epss"), "cvss": r.get("cvss")})
    for c in chains:
        _top.append({"kind": "chain", "label": c.get("title", "") or c.get("rule", ""),
                     "severity": str(c.get("severity", "info") or "info"),
                     "kev": bool(c.get("kev")), "target": c.get("target", ""),
                     "epss": None, "cvss": None})
    # Fallback: with no CVEs and no attack chains, surface the most severe raw
    # findings (medium+) so the executive summary reflects what the scan actually
    # found — open services, weak wifi auth, IDS alerts — instead of implying
    # "nothing to report" when a run has real non-CVE risks.
    if not _top:
        for f in sort_findings(findings):
            sev = str(f.get("severity", "info") or "info")
            if _sev_rank(sev) < _sev_rank("medium"):
                break                         # sorted desc: nothing medium+ remains
            if str(f.get("type", "")) in orch:
                continue                       # skip orchestration/status notices
            _top.append({"kind": "finding",
                         "label": f.get("title", "") or f.get("type", "") or "finding",
                         "severity": sev, "kev": False,
                         "target": f.get("target", ""), "epss": None, "cvss": None})
    _top.sort(key=lambda t: (0 if t["kev"] else 1, -_sev_rank(t["severity"]),
                             -(t["epss"] if t["epss"] is not None else -1.0),
                             -(t["cvss"] if t["cvss"] is not None else -1.0),
                             str(t["label"])))

    _change_map = [
        ("change_new_host", "new host"), ("change_new_service", "new service"),
        ("change_service_version", "version change"), ("change_new_vuln", "new vuln"),
        ("change_new_kev", "new KEV"), ("change_new_chain", "new chain"),
        ("change_resolved_vuln", "resolved"),
    ]
    _change_counts: Dict[str, int] = {}
    for f in findings:
        t = str(f.get("type", ""))
        _change_counts[t] = _change_counts.get(t, 0) + 1
    change_text = ", ".join(f"{_change_counts[k]} {lbl}"
                            for k, lbl in _change_map if _change_counts.get(k))
    exec_summary = {
        "grade": overall_grade, "score": overall_score,
        "kev_count": kev_count, "chain_count": len(chains),
        "findings_total": findings_total,
        "top_risks": _top[:5],
        "change_text": change_text, "has_changes": bool(change_text),
        "data_as_of": vuln_asof,
    }

    # Compact data handed to the client JS, embedded as script-safe JSON.
    data_json = _safe_json({
        "run_id": run.get("run_id", ""),
        "findings": [{
            "id": f.get("finding_id", ""), "sev": f["severity"], "rank": f.get("rank", 0),
            "type": f.get("type", ""), "host": f.get("host", ""),
            "module": f.get("module", ""), "title": f.get("title", ""),
            "detail": f.get("detail", ""), "evidence": f.get("evidence", ""),
        } for f in all_findings],
    })

    discovery = build_discovery(findings, assets)     # E8: provenance + relationships
    # Mark the Sentinel appliance itself as the 'core'/scanner node on the map.
    try:
        from core.scope import local_ips
        scanner_ips = frozenset(local_ips())
    except Exception:  # noqa: BLE001 — a probe hiccup must not break the report
        scanner_ips = frozenset()
    # Link-layer-only devices (Wi-Fi APs/clients, ESP sensors) are non-host-kind and
    # never enter `hosts`, so pass their count through for the map's "+N link-layer
    # devices (no IP)" caption (which otherwise always reads zero).
    non_host = max(0, len(assets) - len(host_assets))
    topology = build_network_map(
        hosts, run.get("target", ""),
        relationships=(discovery.get("relationships") or None),
        scope=(stats.get("scope") if isinstance(stats.get("scope"), list) else None),
        scanner_ips=scanner_ips, maconly_extra=non_host)

    start, finish = run.get("started_at", ""), run.get("finished_at", "")
    # A run is "interrupted" when a module reported partial results (recon salvage)
    # or it never recorded a finish time — surfaced as a banner so a partial report
    # is never mistaken for a clean, complete assessment.
    interrupted = (bool(start) and not finish) or any(
        "partial" in (f.get("tags") or []) for f in findings)
    return {
        "run": {
            "run_id": run.get("run_id", ""),
            "workflow": run.get("workflow", ""),
            "target": run.get("target", ""),
            "started_at": start, "finished_at": finish,
            "duration": _duration(start, finish),
            "schema_version": run.get("schema_version", ""),
            "interrupted": interrupted,
        },
        "stats": {"hosts_up": hosts_up, "assets_total": assets_total,
                  "findings_total": findings_total, "by_severity": by_sev,
                  "enrichment": stats.get("enrichment") or {},
                  "scope": stats.get("scope") or {}},
        "overall": {"score": overall_score, "grade": overall_grade,
                    "color": GRADE_COLOR.get(overall_grade, "#8B98AB")},
        "badges": [{"sev": s, "count": by_sev[s], "color": SEVERITY_COLOR[s]}
                   for s in SEV_ORDER],
        "donut_svg": _donut_svg(by_sev),
        "heat_svg": _heat_svg([{"target": h["target"], "grade": h["grade"],
                                "score": h["score"]} for h in hosts]),
        "hosts": hosts,
        "scan_groups": scan_groups,
        "all_findings": all_findings,
        "inventory": inventory,
        "interrupted": interrupted,
        "exec_summary": exec_summary,
        "prioritized": prioritized,
        "vuln_asof": vuln_asof,
        "vuln_attribution": EPSS_ATTRIBUTION,
        "chains": chains,
        "discovery": discovery,                           # E8: provenance + relationships
        "topology": topology,                             # network map (may be None)
        "overlay_factors": overlay_factors,
        "overlay_text": risk.OVERLAY_TEXT,
        "empty": {"no_findings": findings_total == 0, "no_hosts_up": hosts_up == 0,
                  "all_skipped": all_skipped},
        "diff": diff,
        "data_json": data_json,
        "formula": risk.FORMULA_TEXT,
        "version": _version(),
        "generated_at": utcnow_iso(),
        "logo": _logo_data_uri(),
    }


# --- Jinja environments ---------------------------------------------------
_html_env = Environment(loader=FileSystemLoader(str(_TEMPLATES)),
                        autoescape=True, trim_blocks=True, lstrip_blocks=True)


def _md_sanitize(value) -> str:
    if value is None:
        return ""
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


_md_env = Environment(loader=FileSystemLoader(str(_TEMPLATES)),
                      autoescape=False, trim_blocks=True, lstrip_blocks=True)
_md_env.filters["mdsan"] = _md_sanitize


def render_html(context: dict) -> str:
    return _html_env.get_template("report.html.j2").render(**context)


def render_markdown(context: dict) -> str:
    return _md_env.get_template("report.md.j2").render(**context)


def render_pdf(html: str, path: Path) -> bool:
    """Write a PDF from rendered HTML. Returns False (and only logs) when
    WeasyPrint or its system libraries are unavailable — never raises."""
    try:
        from weasyprint import HTML
    except Exception as e:  # noqa: BLE001 — missing dep/libs must not fail the report
        log.warning("WeasyPrint unavailable; skipping PDF: %s", e)
        return False
    try:
        HTML(string=html).write_pdf(str(path))
        return True
    except Exception as e:  # noqa: BLE001
        log.warning("PDF generation failed; HTML still written: %s", e)
        return False


# --- top-level entry points ----------------------------------------------
def load_run(ref: str, config) -> dict:
    """Load a run JSON by run_id, or the newest run when ref == 'latest'."""
    results = config.results_dir
    if ref == "latest":
        files = [p for p in results.glob("*.json") if not p.name.startswith(".")]
        if not files:
            raise FileNotFoundError(f"no runs found in {results}")
        path = max(files, key=lambda p: p.stat().st_mtime)
    else:
        path = results / f"{ref}.json"
        if not path.exists():
            raise FileNotFoundError(f"run not found: {path}")
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def render_index(context: dict) -> str:
    return _html_env.get_template("index.html.j2").render(**context)


_OPTION_LABELS = {
    "nmap_scan_type": "Scan technique(s)", "nmap_preset": "Nmap scan scope",
    "nmap_top_ports": "Top ports", "nmap_port_spec": "Port spec",
    "nmap_all_ports": "All 65535 ports", "nmap_timing": "Timing (-T)",
    "nmap_version": "Version detection (-sV)", "nmap_version_intensity": "Version intensity",
    "nmap_os": "OS detection (-O)", "nmap_privileged": "Privileged (-sS/-O)",
    "nmap_pn": "Skip host discovery (-Pn)", "nmap_ping_only": "Host discovery only (-sn)",
    "nmap_min_rate": "Min packet rate", "nmap_max_retries": "Max retries",
    "nmap_traceroute": "Traceroute", "nmap_reason": "Port-state reason",
    "nmap_timeout": "Host timeout (s)", "nmap_broad_timeout_floor": "Wide-sweep timeout floor (s)",
    "passive_intel_interface": "Passive capture interface",
    "passive_intel_pcap": "Passive pcap source", "passive_intel_scope": "Passive in-scope CIDRs",
    "ids_interface": "IDS monitor interface", "ids_pcap": "IDS pcap source",
    "ids_scope": "IDS HOME_NET", "profile": "Enrichment profile",
    "goal": "Scan goal",
    # The launcher's parse_options PERSISTS enrichment options under these
    # normalized keys (not the en_* form-field names), so the report must label
    # the normalized keys or they fall through to an ugly lowercased fallback.
    "enabled_categories": "Enrichment categories", "nse_categories": "NSE categories",
    "max_depth": "Max depth", "max_total_tasks": "Max tasks",
    "wall_clock_seconds": "Wall-clock budget (s)",
    # legacy/defensive: raw form-field names, in case an older sidecar used them.
    "en_categories": "Enrichment categories", "en_nse_categories": "NSE categories",
    "en_max_depth": "Max depth", "en_max_total_tasks": "Max tasks",
    "en_wall_clock_seconds": "Wall-clock budget (s)", "capture_seconds": "Capture seconds",
    "capture_iface": "Capture interface", "capture_filter": "Capture filter (BPF)",
    "capture_max_packets": "Capture max packets", "scope": "Authorized scope",
    "wifi_scan_seconds": "Wi-Fi scan seconds", "wifi_iface": "Wi-Fi interface",
}


def _run_extras(run_id: str, config) -> dict:
    """Load the per-run launcher options (<run_id>.launch.json), the persisted live
    console (<run_id>.console.txt), and whether a capture pcap exists — all written
    by the dashboard. Each is optional; the report sections render only when present."""
    extras: dict = {"console_lines": [], "launch_options": [], "pcap": None,
                    "resource_graph": None}
    try:
        lp = Path(config.reports_dir) / f"{run_id}.launch.json"
        if lp.is_file():
            data = json.loads(lp.read_text(encoding="utf-8"))
            opts = data.get("options") or {}
            rows = []
            for k, v in opts.items():
                if v in (None, "", [], {}):
                    continue
                if isinstance(v, (list, tuple)):
                    v = ", ".join(str(x) for x in v)
                if isinstance(v, bool):
                    v = "yes" if v else "no"
                rows.append({"label": _OPTION_LABELS.get(k, k.replace("_", " ")), "value": str(v)})
            extras["launch_options"] = sorted(rows, key=lambda r: r["label"])
    except Exception:  # noqa: BLE001
        pass
    try:
        cp = Path(config.reports_dir) / f"{run_id}.console.txt"
        if cp.is_file():
            extras["console_lines"] = cp.read_text(encoding="utf-8",
                                                   errors="replace").splitlines()
    except Exception:  # noqa: BLE001
        pass
    try:
        pp = Path(config.captures_dir) / f"{run_id}.pcap"
        if pp.is_file():
            extras["pcap"] = {"run_id": run_id, "size_kb": pp.stat().st_size // 1024}
    except Exception:  # noqa: BLE001
        pass
    try:
        rp = Path(config.reports_dir) / f"{run_id}.resources.json"
        if rp.is_file():
            from reporting.resource_graph import render_resource_svgs
            extras["resource_graph"] = render_resource_svgs(
                json.loads(rp.read_text(encoding="utf-8")))
    except Exception:  # noqa: BLE001
        pass
    return extras


def generate_report(ref: str, config, want_pdf: bool = False, want_md: bool = False,
                    runs: Optional[List[dict]] = None) -> Tuple[Dict[str, Path], dict]:
    """Render a run to data/reports/<run_id>.{html,md,pdf}. HTML is always
    written; MD and PDF are opt-in. Returns ({kind: path}, context). A diff
    against the previous same-workflow+target run is shown at the top."""
    run = load_run(ref, config)
    diff = history.diff_runs(run, history.previous_run(run, config, runs=runs))
    context = build_context(run, diff=diff,
                            risk_escalation=bool(getattr(config, "correlate_risk_escalation", True)))
    run_id = run.get("run_id") or ref
    context.update(_run_extras(run_id, config))
    reports = config.reports_dir
    reports.mkdir(parents=True, exist_ok=True)

    out: Dict[str, Path] = {}
    html = render_html(context)
    html_path = reports / f"{run_id}.html"
    html_path.write_text(html, encoding="utf-8")
    out["html"] = html_path

    if want_md:
        md_path = reports / f"{run_id}.md"
        md_path.write_text(render_markdown(context), encoding="utf-8")
        out["md"] = md_path

    if want_pdf:
        pdf_path = reports / f"{run_id}.pdf"
        if render_pdf(html, pdf_path):
            out["pdf"] = pdf_path

    return out, context


def generate_index(config, limit: Optional[int] = None, regenerate: bool = True,
                   want_md: bool = False) -> Tuple[Path, List[dict]]:
    """Build data/reports/index.html listing recent runs (newest first), each
    with its grade, severity counts, link, and diff vs the previous comparable
    run. When `regenerate`, (re)render each listed run's HTML so links resolve
    and every report carries its diff banner. Returns (index_path, rows)."""
    runs = history.load_all_runs(config)           # newest first
    listed = runs[:limit] if limit else runs
    reports = config.reports_dir
    reports.mkdir(parents=True, exist_ok=True)

    rows = []
    for run in listed:
        diff = history.diff_runs(run, history.previous_run(run, config, runs=runs))
        by_sev = (run.get("stats") or {}).get("findings_by_severity") or {}
        by_sev = {s: int(by_sev.get(s, 0)) for s in SEV_ORDER}
        esc = bool(getattr(config, "correlate_risk_escalation", True))
        grade, _ = risk.overlay_grade_for_findings(run.get("findings") or [], enabled=esc)
        run_id = run.get("run_id", "")
        rows.append({
            "run_id": run_id, "workflow": run.get("workflow", ""),
            "target": run.get("target", ""), "started_at": run.get("started_at", ""),
            "grade": grade, "grade_color": GRADE_COLOR.get(grade, "#8B98AB"),
            "by_severity": by_sev, "diff": diff, "href": f"{run_id}.html",
        })
        if regenerate:
            ctx = build_context(run, diff=diff, risk_escalation=esc)
            # Carry the per-run extras (pcap link, run console, resource timeline,
            # scan options) so the static <run_id>.html linked from the index is the
            # SAME full report the dashboard serves — not a stripped-down copy.
            ctx.update(_run_extras(run_id, config))
            (reports / f"{run_id}.html").write_text(render_html(ctx), encoding="utf-8")
            if want_md:
                (reports / f"{run_id}.md").write_text(render_markdown(ctx), encoding="utf-8")

    index_ctx = {
        "rows": rows, "count": len(rows), "total": len(runs),
        "generated_at": utcnow_iso(), "version": _version(), "logo": _logo_data_uri(),
        "badges_order": SEV_ORDER, "severity_color": SEVERITY_COLOR,
    }
    index_path = reports / "index.html"
    index_path.write_text(render_index(index_ctx), encoding="utf-8")
    return index_path, rows
