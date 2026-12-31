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
import contextlib
import io
import json
import logging
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Collection, Dict, List, Optional, Tuple

from jinja2 import Environment, FileSystemLoader, pass_eval_context
from jinja2.filters import do_join
from markupsafe import escape

from core import device_names, ears_words, vantage
from core.baseline import present_hosts
from core.device_kinds import ROUTERS, is_specific, judge, kind_of, radio_owner, wording
from core.device_match import addresses_by_mac, device_count, same_mac
from core.radio.places import places as device_places
from core.radio.record import heard as radio_heard, of as radio_records
from core.schema import (SEVERITY_RANK, host_counts, id_moment, is_recheck, run_end, run_order,
                         utcnow_iso, workflow_title)
from core.vuln.match import EPSS_ATTRIBUTION, parse_vuln_finding
from reporting import history, risk
from reporting.repairs.report import part as repairs_part
from reporting.provenance import (build_coverage, build_discovery, duration_text,
                                  method_label, reason_text)
from reporting.radio import sections as radio_sections, together as radio_together
from reporting.radio.find import day as written_down
from reporting.receipt import view as receipt_view
from reporting.tripwire import view as tripwire_view
from reporting.remediation import remediation_for, split_remediation
from reporting.topology import GUESSES, build_network_map, find_router, known_facts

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
    "red.recon_nmap": "Network scan (nmap)",
    "red.wifi_scan": "Wireless scan",
    "blue.jam_check": "Jamming check",
    "red.nse_enum": "NSE service enumeration",
    "red.detect": "Detection templates",
    "red.pd_scan": "ProjectDiscovery scan",
    "red.vhost_enum": "Virtual-host enumeration",
    "red.cve_verify": "CVE verification",
    "red.name_discovery": "Name discovery",
    "blue.vuln_match": "CVE matching",
    "blue.device_enrich": "Device enrichment",
    "blue.capture_tshark": "Traffic capture",
    "blue.passive_intel": "Passive intelligence (Zeek)",
    "blue.ids_monitor": "IDS alerts (Suricata)",
    "blue.kismet_monitor": "Kismet wireless monitor",
    "blue.esp_sensor": "ESP32 RF sensor",
    "blue.dns_monitor": "DNS monitor",
    "core.baseline": "Baseline change detection",
    "core.correlate": "Cross-module correlation",
    "orchestrator": "Scan engine",
}


def module_label(mod: str) -> str:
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


def _when(value) -> str:
    """"2026-01-02T21:33:10Z" -> "2 Jan 2026, 23:33 EET": the time zone of this appliance."""
    t = _parse_iso(value)
    if t is None:
        return str(value or "")
    local = (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).astimezone()
    return f"{local.day} {local:%b %Y, %H:%M} {local.tzname()}"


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
    # its own dark centre: the light number stays readable on white and in print
    out.append(f'<circle cx="{cx}" cy="{cx}" r="{r - sw / 2 + 1:g}" fill="#111826"/>')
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
        title = escape(f'{cell["target"]} — ' + (
            cell.get("label", "not assessed") if cell["grade"] == risk.NOT_GRADED
            else f'grade {cell["grade"]} (score {cell["score"]})'))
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
    # A template's "Remediation: …" paragraph moves into the fix box; what is left is
    # the description. Script output and other long text keeps its layout (mono).
    d["desc"] = split_remediation(f.get("detail"))[0]
    d["preformatted"] = d["desc"].strip().count("\n") >= 2
    d["module_label"] = module_label(str(f.get("module", "") or ""))
    d["where"] = _unsaid(f.get("target"), f.get("title"))
    return d


def _unsaid(target, text) -> str:
    """The address, or "" when `text` already names it. Only as a whole: 10.0.0.2 is not
    named by 10.0.0.21."""
    target = str(target or "")
    named = target and re.search(rf"(?<![\w.:-]){re.escape(target)}(?![\w:-]|\.\w)",
                                 str(text or ""), re.IGNORECASE)
    return "" if named else target


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _list(v) -> list:
    return list(v) if isinstance(v, (list, tuple)) else []


def _flat(v, limit: int = 300) -> str:
    """A scan-supplied value of any shape as one short line of text."""
    if isinstance(v, dict):
        s = ", ".join(f"{k}: {_flat(x)}" for k, x in v.items() if x not in (None, "", [], {}))
    elif isinstance(v, (list, tuple, set)):
        s = ", ".join(_flat(x) for x in v)
    elif isinstance(v, bool):
        s = "yes" if v else "no"
    elif isinstance(v, float):
        s = f"{v:g}"
    else:
        s = "" if v is None else str(v)
    return s if len(s) <= limit else s[:limit - 1] + "…"


def _pretty_key(k) -> str:
    s = str(k).replace("_", " ").strip()
    return s[:1].upper() + s[1:]


_NAME_SOURCE = {"mdns": "mDNS", "netbios": "NetBIOS", "smb": "SMB", "rdp": "RDP",
                "dns": "DNS", "snmp": "SNMP", "upnp": "UPnP", "tls": "TLS certificate",
                "http": "web server",
                # heard in the network's traffic (core.zeek)
                "dhcp": "DHCP", "ntlm": "Windows login", "ptr": "DNS",
                "http-host": "name its visitors use", "sni": "name its visitors use"}
_SEEN_BY = {"passive_intel": "Network traffic (Zeek)", "kismet": "Kismet",
            "ids_monitor": "Network traffic (Suricata)",
            "capture": "Network traffic (capture)"}
_FACT_LABEL = {"mdns_services": "Announced services (mDNS)", "smb_os": "OS (from SMB)",
               "windows_build": "Windows build", "upnp_server": "UPnP server",
               "upnp_model": "UPnP model", "tls_subjects": "Certificate names",
               "http_titles": "Web page titles", "esphome": "ESPHome",
               "home_assistant": "Home Assistant"}


def _certainty(p: dict, passive: bool) -> str:
    """How sure is the service name? In words, so it never depends on colour."""
    method, src = str(p.get("method") or ""), str(p.get("service_source") or "")
    if str(p.get("service") or "") == "tcpwrapped":
        return "open, but it hung up without answering"
    if method == "probed":
        conf = p.get("conf")
        return "identified" + (f" ({conf}/10)" if isinstance(conf, int) and conf < 10 else "")
    if src and src != "port-table":
        return f"announced ({_NAME_SOURCE.get(src, src)})"
    if method == "table":
        return "guessed from port number" if p.get("service") else ""
    if passive:
        return "seen in traffic"
    return "identified" if (p.get("product") or p.get("version")) else ""


def _port_rows(asset: dict) -> List[dict]:
    passive = str(_dict(asset.get("extra")).get("observed_by", "")) in _SEEN_BY
    rows = []
    for p in _list(asset.get("ports")):
        if not isinstance(p, dict):
            continue
        version = f"{p.get('product') or ''} {p.get('version') or ''}".strip()
        extra = str(p.get("extrainfo") or "")
        banner = str(p.get("banner") or "")
        # the banner field is usually product + version + extrainfo again
        if " ".join(banner.split()) in (version, f"{version} {extra}".strip(), extra):
            banner = ""
        cpes = [str(c) for c in _list(p.get("cpes"))] or \
            ([str(p["cpe"])] if p.get("cpe") else [])
        raw = str(p.get("service_nmap") or "")
        rows.append({
            "port": p.get("port", ""), "proto": p.get("proto") or "tcp",
            "state": p.get("state") or "", "service": p.get("service") or "",
            "service_raw": raw if raw and raw != p.get("service") else "",
            "version": version, "extrainfo": extra, "banner": banner,
            "certainty": _certainty(p, passive and "banner" not in p),
            "tls": str(p.get("tunnel") or "") == "ssl", "cpes": cpes,
            "hint": p.get("hint") or "", "reason": p.get("reason") or "",
        })

    def order(r):
        try:
            return (int(r["port"]), str(r["proto"]))
        except (TypeError, ValueError):
            return (1 << 20, str(r["proto"]))
    return sorted(rows, key=order)


def _outside_view(names: List[str], assets: List[dict]) -> List[dict]:
    """Addresses beyond the scanned network, with the services seen in their traffic.
    They get no host card: nothing about them was assessed."""
    by_ip = {str(a.get("ip")): a for a in assets}
    out = []
    for ip in names:
        a = by_ip.get(ip, {})
        seen = [" ".join(str(x) for x in (f"{r['port']}/{r['proto']}", r["service"],
                                          r["version"]) if x) for r in _port_rows(a)]
        out.append({"ip": ip, "name": str(a.get("hostname") or ""),
                    "services": seen or [str(p) for p in _list(a.get("open_ports"))]})
    return out


def _device_view(a: dict, *, is_self: bool = False, router: str = "") -> dict:
    """What the host is, in the same words as on the dashboard's pages. The scan's own
    conclusion comes with its reason and how sure it was; without one, its maker, an open
    port or its address may still tell (``core.device_kinds``). `is_self`: it is the
    appliance; `router`: how it is known to be the router (``pick_gateway``), "" if it is not."""
    said, reason = a.get("device_type") or "", a.get("device_reasoning") or ""
    kind, why = judge(said, a.get("vendor"), a.get("open_ports"), mac=a.get("mac"),
                      reasoning=reason, confidence=a.get("device_confidence"),
                      os_guess=a.get("os_guess"), is_self=is_self, is_gateway=bool(router))
    text = wording(kind, said)
    if router in GUESSES and kind in ROUTERS:
        if router == "dot1":
            reason = "It has the first address of the network, the one that routers usually take."
            if is_specific(said):
                reason += f" The scan itself described it as \u201c{str(said).strip()}\u201d."
        return {"text": "Probably the router", "why": reason,
                "confidence": "" if router == "dot1" else a.get("device_confidence") or ""}
    if text and text == str(said).strip():
        return {"text": text, "why": reason, "confidence": a.get("device_confidence") or ""}
    return {"text": text, "why": why if text else "", "confidence": ""}


_WIFI_LISTENER = {"kismet": "Kismet"}


def _wifi_text(wifi: dict) -> str:
    """A host's own radio in one line: "client of LabNet (02:00:...), channel 6, -61 dBm,
    heard by airodump-ng"."""
    role, ssid, ap = (_flat(wifi.get(k)) for k in ("role", "ssid", "ap"))
    signal, by = _signal(wifi.get("signal")), _flat(wifi.get("seen_by"))
    text = "client" if role == "client" else "access point" if role in ("ap", "wifi_ap") else role
    if ssid or ap:
        text = (f"{text} of " if text else "") + (f"{ssid} ({ap})" if ssid and ap else ssid or ap)
    return ", ".join(x for x in (
        text, f"channel {_flat(wifi['channel'])}" if wifi.get("channel") else "",
        f"{signal} dBm" if signal is not None else "",
        f"heard by {_WIFI_LISTENER.get(by, by)}" if by else "") if x)


def _host_view(target: str, info: dict, given: str = "", **role) -> dict:
    """One host card. `info` is its entry from ``risk.grade_run``, `given` what the owner
    calls the device (``core.device_names``): that name comes first. `role`: see
    :func:`_device_view`."""
    a = info["asset"] or {}
    has = info["asset"] is not None
    extra = _dict(a.get("extra"))
    disc, ident = _dict(extra.get("discovery")), _dict(extra.get("identity"))
    nmap, wifi = _dict(extra.get("nmap")), _dict(extra.get("wifi"))
    names, seen = [], set()
    if given:
        seen.add(given.lower())
        names.append({"name": given, "source": "named by you", "given": True})
    said = [n for n in _list(ident.get("names")) + _list(_dict(extra.get("passive")).get("names"))
            if isinstance(n, dict) and n.get("name")]
    host = str(a.get("hostname") or "")
    if host:                                    # first, as on Topology and Assets
        said.insert(0, {"name": host, "source": next(
            (n.get("source") for n in said if str(n["name"]).lower() == host.lower()), "")})
    for n in said:
        if str(n["name"]).lower() not in seen:
            seen.add(str(n["name"]).lower())
            src = str(n.get("source") or "")
            names.append({"name": str(n["name"]), "source": _NAME_SOURCE.get(src, src)})
    methods = _list(a.get("discovered_by")) or _list(disc.get("methods"))
    found_by = [method_label(m) for m in dict.fromkeys(str(m) for m in methods)]
    if not found_by and a.get("ports") and any(
            isinstance(p, dict) and "banner" in p for p in _list(a.get("ports"))):
        found_by.append("nmap scan")            # a run from before methods were recorded
    if extra.get("observed_by"):
        label = _SEEN_BY.get(str(extra["observed_by"]), str(extra["observed_by"]))
        if label not in found_by:
            found_by.append(label)
    facts = [{"k": _FACT_LABEL.get(k, _pretty_key(k)), "v": _flat(v)}
             for k, v in _dict(ident.get("facts")).items() if v not in (None, "", [], {})]
    if _wifi_text(wifi):
        facts.append({"k": "Wi-Fi", "v": _wifi_text(wifi)})
    if _list(nmap.get("os_cpes")):
        facts.append({"k": "OS CPE", "v": _flat(_list(nmap["os_cpes"])[:3])})
    if isinstance(nmap.get("uptime_s"), (int, float)) and nmap["uptime_s"] >= 60:
        facts.append({"k": "Uptime (estimate)", "v": duration_text(nmap["uptime_s"])})
    if isinstance(nmap.get("distance"), int) and nmap["distance"] > 1:
        facts.append({"k": "Distance", "v": f"{nmap['distance']} hops"})
    ports = _port_rows(a)
    fs = [_decorate(f) for f in sorted(
        info["findings"], key=lambda f: _sev_rank(f.get("severity", "info")), reverse=True)]
    # An informational "ssh (22/tcp) open" repeats a row of the ports table.
    listed = {f"{r['port']}/{r['proto']}" for r in ports}
    for f in fs:
        f["in_ports_table"] = (
            f["severity"] == "info" and f.get("type") == "open_service"
            and any(f"({p})" in str(f.get("title", "")) for p in listed))
    grade = info["grade"]
    return {
        "target": target, "has_asset": has, "grade": grade,
        "graded": grade != risk.NOT_GRADED,
        "grade_color": GRADE_COLOR.get(grade, "#8B98AB"), "score": info["score"],
        "assessed": info["assessed"],
        "alive": bool(a.get("alive")), "private_mac": bool(extra.get("private_mac")),
        "open_ports": _list(a.get("open_ports")),
        # `open_ports` holds a number once, though it may be open on TCP and on UDP; reports
        # from before the ports had records of their own have nothing else.
        "port_count": len(ports) or len(_list(a.get("open_ports"))),
        "os_guess": a.get("os_guess") or "", "os_accuracy": a.get("os_accuracy"),
        "mac": a.get("mac") or "", "vendor": a.get("vendor") or "",
        "hostname": a.get("hostname") or "", "names": names,
        "kind": a.get("kind") or "host",
        "device_type": a.get("device_type") or "",
        "device_confidence": a.get("device_confidence") or "",
        "device_reasoning": a.get("device_reasoning") or "",
        "device": _device_view(a, **role) if has else {"text": "", "why": "", "confidence": ""},
        "found_by": found_by, "late": bool(disc.get("late")),
        "facts": facts, "ports": _list(a.get("ports")), "port_rows": ports,
        "scripts": _dict(a.get("scripts")), "tls": _dict(a.get("tls")),
        "http": _dict(a.get("http")),
        "findings": fs,
        "main_findings": [f for f in fs if f["severity"] != "info"],
        "info_findings": [f for f in fs if f["severity"] == "info"
                          and not f["in_ports_table"]],
        "listed_count": sum(1 for f in fs if f["in_ports_table"]),
    }


def _group_findings(findings: List[dict]) -> List[dict]:
    """Findings that belong to no host card, grouped by module and by what kind of
    record they are, worst group first and pure notices last."""
    grouped: Dict[tuple, List[dict]] = {}
    for f in findings:
        cls = risk.finding_class(f)
        bucket = "notice" if cls in ("notice", "change") else cls
        grouped.setdefault((str(f.get("module", "") or "") or "(unknown)", bucket), []).append(f)
    out = []
    for (mod, bucket), fs in grouped.items():
        fs = sorted(fs, key=lambda f: _sev_rank(f.get("severity", "info")), reverse=True)
        worst = next((s for s in SEV_ORDER if any(
            str(f.get("severity", "info") or "info").lower() == s for f in fs)), "info")
        out.append({"module": mod, "label": module_label(mod), "count": len(fs),
                    "worst": worst, "worst_color": SEVERITY_COLOR.get(worst, "#8B98AB"),
                    "notices_only": bucket == "notice", "wireless": bucket == "wireless",
                    "findings": [_decorate(f) for f in fs]})
    out.sort(key=lambda g: (g["notices_only"], -_sev_rank(g["worst"]), g["label"]))
    return out


# What the CVE matching and the CVE checks say about a match, by the tag they leave on it.
_CVE_REMARKS = (("tested-negative", "tested, not confirmed"),
                ("conditional", "only on specific platforms or configurations"),
                ("client-only", "affects a client program or local tool, not this service"))


def _cve_status(r: dict) -> str:
    """The status of one row. A remark that holds for some of its ports only names them."""
    if r["verified"]:
        return "verified" + (f" on port {', '.join(r['verified_ports'])}"
                             if r["verified_ports"] and r["verified_ports"] != r["ports"] else "")
    parts = ["reported by nuclei" if r["nuclei"] else "to verify"]
    for tag, text in _CVE_REMARKS:
        ports = r["remarks"][tag]
        if tag == "tested-negative" and r["refuted"]:
            parts = [text]
        elif ports:
            some = [] if set(r["ports"]) <= set(ports) else [p for p in ports if p]
            parts.append(text + (f" (port {', '.join(some)})" if some else ""))
    if r["backport_possible"]:
        parts.append("the distribution may have fixed it already")
    return "; ".join(parts)


def _cve_rows(findings: List[dict]) -> List[dict]:
    """One row per (CVE, host). The version match, the live verification and the
    exploit lookup are separate findings about the same vulnerability: the match
    supplies the scores, the others become badges."""
    rows: Dict[tuple, dict] = {}
    for f in findings:
        row = parse_vuln_finding(f)
        if not row or risk.finding_class(f) != "security":
            continue
        tags = [str(t) for t in (f.get("tags") or [])]
        row["cve"] = row["cve"].upper()
        # Only cve_verify's CVE-specific check counts. A CVE that a generic nuclei sweep
        # reports may rest on the version number alone.
        row["verified"] = bool({"cve-verified", "confirmed"} & set(tags)
                               or f.get("type") == "vuln_confirmed")
        row["nuclei"] = "nuclei" in tags
        row["verified_ports"] = [row["port"]] if row["verified"] and row["port"] else []
        row["backport_possible"] = bool(row.get("backport_possible"))
        row["exploit"] = "exploit-available" in tags
        row["edb"] = next((t[4:] for t in tags if t.startswith("edb:")), "")
        row["ports"] = [t[5:] for t in tags if t.startswith("port:")]
        row["remarks"] = {tag: [row["port"]] if tag in tags else [] for tag, _ in _CVE_REMARKS}
        cur = rows.setdefault((row["cve"], row["host"]), row)
        if cur is row:
            continue
        if cur["cvss"] is None and cur["epss"] is None and (
                row["cvss"] is not None or row["epss"] is not None):
            base, more = row, cur            # the row that carries the scores leads
        else:
            base, more = cur, row
        for k in ("verified", "exploit", "kev", "ransomware", "nuclei", "backport_possible"):
            base[k] = base[k] or more[k]
        for k in ("edb", "confidence", "dates", "cpe", "port"):
            base[k] = base[k] or more[k]
        if _sev_rank(more["severity"]) > _sev_rank(base["severity"]):
            base["severity"] = more["severity"]
        for k in ("ports", "verified_ports"):
            base[k] = list(dict.fromkeys(base[k] + more[k]))
        base["remarks"] = {tag: list(dict.fromkeys(ports + more["remarks"][tag]))
                           for tag, ports in base["remarks"].items()}
        rows[(row["cve"], row["host"])] = base
    for r in rows.values():
        tested = r["remarks"]["tested-negative"]         # (nuclei found it: one says yes, one no)
        r["refuted"] = bool(tested) and not (r["verified"] or r["nuclei"]) \
            and set(r["ports"]) <= set(tested)
    out = sorted(rows.values(), key=lambda r: (
        0 if r["kev"] else 1, 0 if r["verified"] else 1, r["refuted"],
        -(r["epss"] if r["epss"] is not None else -1.0),
        -(r["cvss"] if r["cvss"] is not None else -1.0),
        r["cve"], risk.ip_sort_key(r["host"])))
    for i, r in enumerate(out, start=1):
        r["prio"] = i
        r["status"] = _cve_status(r)
        r["cvss_label"] = ("unknown" if r["cvss"] is None
                           else f"{r['cvss']:.1f}" + (f" ({r['cvss_version']})"
                                                      if r["cvss_version"] else ""))
        r["epss_pct"] = ("—" if r["epss"] is None else f"{r['epss'] * 100:.1f}%")
        r["percentile_pct"] = ("" if r["epss_percentile"] is None
                               else f"{r['epss_percentile'] * 100:.0f}")
    return out


_PORT_IN_TITLE = re.compile(r"\((\d{1,5}/(?:tcp|udp|sctp))\)")


def _doubt(remarks: Dict[str, str]) -> str:
    """The remark under a CVE that is one line for all its hosts: one that holds for some of
    them only names them, or it would seem to clear the others too."""
    if len(set(remarks.values())) == 1:
        text = next(iter(remarks.values()))
        return text[:1].upper() + text[1:]
    some = [f"{host}: {text}" for host, text in remarks.items() if text]
    return ". ".join(some[:4]) + (f". And {len(some) - 4} more" if len(some) > 4 else "")


def _top_risks(cves: List[dict], chains: List[dict], findings: List[dict],
               hosts: Dict[str, dict]) -> List[dict]:
    """The risks worth reading first: CVEs, attack chains and every other finding of
    medium severity or worse, together. The same risk on several hosts (or two ports of
    the same service) is ONE line; notices never appear; how a nearby network is
    configured comes after everything that concerns the scanned one."""
    groups: Dict[tuple, dict] = {}

    def add(key, kind, label, sev, target, *, last=False, note="", port="", **kw):
        g = groups.setdefault(key, {
            "kind": kind, "type": key[0], "label": label, "severity": sev, "kev": False,
            "epss": None,
            "cvss": None, "verified": False, "exploit": False, "targets": [], "notes": [],
            "labels": [], "ports": [], "last": last, "refuted": True})
        if _sev_rank(sev) > _sev_rank(g["severity"]):
            g["severity"] = sev
        for k in ("kev", "verified", "exploit"):
            g[k] = g[k] or bool(kw.get(k))
        g["refuted"] = g["refuted"] and bool(kw.get("refuted"))    # on every host it is on
        for k in ("epss", "cvss"):
            if kw.get(k) is not None:
                g[k] = max(g[k] if g[k] is not None else -1.0, kw[k])
        for name, v in (("targets", target), ("notes", note), ("labels", label),
                        ("ports", port)):
            if v and v not in g[name]:
                g[name].append(v)

    doubts: Dict[str, Dict[str, str]] = {}               # CVE -> host -> its remark or ""
    for r in cves:
        doubts.setdefault(r["cve"], {})[r["host"]] = (
            r["status"] if any(r["remarks"].values()) and not r["verified"] else "")
    for r in cves:
        add(("cve", r["cve"]), "cve", r["cve"], r["severity"], r["host"], kev=r["kev"],
            epss=r["epss"], cvss=r["cvss"], verified=r["verified"], exploit=r["exploit"],
            refuted=r["refuted"], note=_doubt(doubts[r["cve"]]))
    for c in chains:
        add(("chain", c["title"] or c["rule"]), "chain", c["title"] or c["rule"],
            c["severity"], c["target"], kev=c["kev"])
    for f in findings:
        cls = risk.finding_class(f)
        sev = str(f.get("severity", "info") or "info").lower()
        if (cls not in ("security", "wireless") or risk.is_chain_finding(f)
                or _sev_rank(sev) < _sev_rank("medium") or parse_vuln_finding(f)):
            continue
        ftype, target = str(f.get("type", "")), str(f.get("target", "") or "")
        title = str(f.get("title", "") or ftype or "finding")
        detail = split_remediation(f.get("detail"))[0]
        note = detail if len(detail) <= 120 and "\n" not in detail else ""
        nearby = cls == "wireless" and ftype in risk.NEARBY_WIFI_TYPES
        port = ""
        if ftype == "open_service":
            m = _PORT_IN_TITLE.search(title)
            port = m.group(1) if m else ""
            key = (ftype, note or title)     # 139/tcp and 445/tcp are one SMB exposure
        elif nearby:
            key = (ftype,)
        else:
            key = (ftype, title.replace(target, "") if target else title)
        add(key, "finding", title, sev, target, last=nearby, note=note, port=port)

    out = []
    for g in groups.values():
        n = len(g["targets"])
        note = g["notes"][0] if g["notes"] else ""
        if g["last"] and n > 1:
            g["label"] = g["labels"][0].split(":")[0]     # "Open Wi-Fi network: <name>" × n
        elif note and (len(g["labels"]) > 1 or (g["ports"] and len(note.split()) > 2)):
            g["label"] = note                # name the risk, not "ms-wbt-server … open"
        g["show_ports"] = g["ports"] if g["label"] == note else []
        g["note"] = g["notes"][0] if g["notes"] and g["notes"][0] != g["label"] else ""
        g["targets"].sort(key=risk.ip_sort_key)
        g["target"] = (g["targets"][0] if n == 1 else
                       f"{n} {'nearby networks' if g['last'] else 'targets'}: "
                       + ", ".join(g["targets"][:4]) + (" …" if n > 4 else "") if n else "")
        g["where"] = _unsaid(g["target"], g["label"])
        g["count"] = n
        g["host_score"] = max((hosts[t]["score"] for t in g["targets"] if t in hosts),
                              default=-1)
        out.append(g)
    out.sort(key=lambda t: (
        t["last"], 0 if t["kev"] else 1, -_sev_rank(t["severity"]),
        0 if t["verified"] else 1, t["refuted"], 0 if t["host_score"] >= 0 else 1,
        -(t["epss"] if t["epss"] is not None else -1.0),
        -(t["cvss"] if t["cvss"] is not None else -1.0),
        -t["host_score"], -t["count"], str(t["label"])))
    return out


def _signal(v) -> Optional[int]:
    try:
        n = int(float(str(v).split()[0]))
    except (ValueError, IndexError, OverflowError):
        return None
    return n if -120 <= n < -1 else None         # airodump writes -1 for "unknown"


def _wireless_view(assets: List[dict], groups: List[dict], hosts: Dict[str, dict]) -> dict:
    """Wi-Fi networks and clients in range. Listed, never graded: most belong to
    somebody else."""
    known = {ip: h["asset"] for ip, h in hosts.items() if (h["asset"] or {}).get("mac")}
    host_by_mac = {mac: ips[0] for mac, ips in addresses_by_mac(known).items()}
    routers = [ip for ip, a in known.items()
               if kind_of(a.get("device_type"), a.get("vendor"), a.get("open_ports")) in ROUTERS]

    def owner(mac: str, ap: bool) -> str:
        return host_by_mac.get(mac.lower(), "") or (
            radio_owner(mac, [(ip, m) for m, ip in host_by_mac.items()], routers) if ap else "")

    def row(a):
        extra = _dict(a.get("extra"))
        sig = _signal(a.get("signal"))
        mac = str(a.get("mac") or a.get("ip") or "")
        return {"mac": mac, "ssid": str(a.get("ssid") or ""), "vendor": str(a.get("vendor") or ""),
                "channel": str(a.get("channel") or ""),
                "encryption": str(a.get("encryption") or ""), "signal": sig,
                "source": str(extra.get("observed_by") or ""),
                "ap": _flat(extra.get("ap") or extra.get("bssid") or _dict(extra.get("wifi")).get("ap")),
                "host": owner(mac, a.get("kind") == "wifi_ap"),
                "known": bool(extra.get("known_as")),       # in the address book, gave no answer
                # Whose it is by its address or by a host of ours; a network that only has our
                # name is not ours. An older run does not say how it knew.
                "own": extra.get("network") == "own" and extra.get("own_by") != "name"
                and not extra.get("hotspot_of"),
                "own_by": str(extra.get("own_by") or ""),
                "hotspot_of": str(extra.get("hotspot_of") or "")}

    aps = [row(a) for a in assets if a.get("kind") == "wifi_ap"]
    clients = [row(a) for a in assets if a.get("kind") == "wifi_client"]
    for rows in (aps, clients):
        rows.sort(key=lambda r: (not (r["host"] or r["own"]), -(r["signal"] if r["signal"] is not None else -999),
                                 r["ssid"], r["mac"]))
    # A report is passed on as a file. So it names only devices that are known to be of this
    # network. Whose the others are nobody knows (this scan may have asked no host), so they are
    # a number, and nothing is said about whose.
    ours = {a["mac"].lower() for a in aps if a["own"] or a["host"] and not a["hotspot_of"]
            and a["own_by"] != "name"}
    yours = [c for c in clients if c["host"] or c["own"] or c["known"] or c["ap"].lower() in ours]
    return {"present": bool(aps or clients or groups), "aps": aps, "clients": clients,
            "clients_yours": yours, "clients_other": len(clients) - len(yours),
            "groups": groups, "hidden": sum(1 for a in aps if not a["ssid"]),
            "open": sum(1 for a in aps if a["encryption"].upper() in ("OPEN", "OPN", "NONE"))}


_RF_MODULE = "blue.esp_sensor"
_RF_LABEL = {"frames_seen": "Frames seen", "dropped": "Frames dropped", "uptime_ms": "Sensor uptime",
             "detections_total": "Detections (sensor total)", "findings_emitted": "Findings in this run",
             "alive": "Sensor answering", "busy": "Serial port busy", "source": "Port",
             "malformed_lines": "Unreadable lines", "wifi_connected": "Sensor on Wi-Fi",
             "transport": "Read through", "wifi_frames_seen": "Wi-Fi frames heard",
             "sweep_passes": "Sweep passes", "sensor_restarts": "Sensor restarts",
             "sweeps_ignored": "Sweeps ignored", "busiest_channels": "Busiest channels",
             "detections": "Attack patterns heard", "other_devices": "Other devices heard",
             "stations": "Strongest Wi-Fi stations",
             "radios": "Radios", "mhz": "MHz", "busy_pct": "Busy %", "rssi": "Signal (dBm)",
             "ssid": "Network", "mac": "MAC", "ok": "Working", "id": "ID"}
# Column names that mean something else than the field of the same name above.
_RF_COLUMN = {"source": "Address", "relation": "Whose network"}
_RF_VALUE = {"ambient": "not tied to yours", "lab_correlated": "linked to yours"}
# Fields of stats["rf"] that _rf_summary puts into words.
_RF_TOLD = frozenset({
    "band", "band_busy_pct", "active_channels", "swept_channels", "window_start", "window_end",
    "window_seconds", "heard_seconds", "wifi_channels_heard", "wifi_channel_hopping", "sweep",
    "sweep_reason", "lab_wifi", "wifi_channels", "notes"})


def _rf_label(k) -> str:
    return _RF_LABEL.get(k, _pretty_key(k))


def _rf_summary(rf: dict) -> List[dict]:
    """The sensor's run record (plugins/blue/esp_sensor.py) as a few plain sentences."""
    rows = []

    def add(k, v):
        if v:
            rows.append({"k": k, "v": v})

    band = _flat(rf.get("band"))
    if band == "quiet":                    # weak senders do not count, so it is not silence
        band = "little strong energy"
    if band and rf.get("band_busy_pct") is not None:
        band += (f" (energy in {_flat(rf['band_busy_pct'])}% of the passes on average; "
                 f"{_flat(rf.get('active_channels'))} of {_flat(rf.get('swept_channels'))} "
                 "channels active)")
    add("2.4 GHz band", band)
    lab = _dict(rf.get("lab_wifi"))
    if lab:
        add("Your Wi-Fi", f"{_flat(lab.get('network'))}, channel {_flat(lab.get('channel'))}, "
                          f"busy in {_flat(lab.get('busy_pct'))}% of the passes")
    heard, window = duration_text(rf.get("heard_seconds")), duration_text(rf.get("window_seconds"))
    add("Listened for", f"{heard} of {window}" if heard and window else heard or window)
    channels = _flat(rf.get("wifi_channels_heard"))
    add("Wi-Fi channels watched",
        channels + (" (hopping)" if channels and rf.get("wifi_channel_hopping") else ""))
    reason = _flat(rf.get("sweep_reason"))
    add("Channel sweep", _flat(rf.get("sweep")) + (f": {reason}" if reason else ""))
    return rows


def _rf_view(stats: dict, assets: List[dict], groups: List[dict],
             told: Collection[str] = ()) -> dict:
    """The 2.4 GHz sensor: its per-run summary (``stats["rf"]``) when the run has one, what
    it found, and its own status. Any field not put into words here becomes a row, and a
    list of records a table, so a new field the sensor module adds appears without an edit.
    ``told``: which blocks of the section "Radio" say more about it."""
    rf = _dict(stats.get("rf"))
    rows, tables = _rf_summary(rf), []
    bars = [{"label": f"Channel {_flat(w.get('wifi_channel'))}"
                      + (" (your network)" if w.get("lab") is True else ""), "note": "",
             "n": f"{_flat(w['busy_pct'])}%", "pct": max(0, min(100, w["busy_pct"]))}
            for w in _list(rf.get("wifi_channels")) if isinstance(w, dict)
            and isinstance(w.get("busy_pct"), (int, float))]
    for k, v in rf.items():
        if v in (None, "", [], {}, 0, False) or k in _RF_TOLD:
            continue
        items = v
        if isinstance(v, dict) and all(isinstance(x, (dict, int, float)) for x in v.values()):
            items = [dict({"name": n}, **(x if isinstance(x, dict) else {"value": x}))
                     for n, x in v.items()]
        if isinstance(items, list) and items and all(isinstance(x, dict) for x in items):
            cols = list(dict.fromkeys(c for x in items[:200] for c in x))[:8]
            tables.append({"key": k, "n": len(items), "title": _rf_label(k),
                           "cols": [_RF_COLUMN.get(c) or _rf_label(c) for c in cols],
                           "rows": [[_RF_VALUE.get(str(x.get(c))) or _flat(x.get(c), 120)
                                     for c in cols] for x in items[:60]],
                           "more": max(0, len(items) - 60)})
        else:
            rows.append({"k": _rf_label(k), "v": _flat(v)})
    if "proof" in told:                    # the section "Radio" has explained these alarms
        for t in tables:
            t["raw"] = t["key"] == "detections"
    notes = [_flat(n) for n in _list(rf.get("notes"))]
    if "air" in told:
        notes.append("What probably sent there is in the section Radio.")
    sensors = []
    for a in assets:
        if a.get("kind") != "esp_sensor":
            continue
        ex = _dict(a.get("extra"))
        sensors.append({"name": str(a.get("hostname") or a.get("ip") or "sensor"), "rows": [
            {"k": _rf_label(k),
             "v": duration_text((ex[k] or 0) / 1000) if k == "uptime_ms"
             and isinstance(ex[k], (int, float)) else _flat(ex[k])}
            for k in ex if ex[k] not in (None, "", [], {}) and k != "rf"]})
    return {"present": bool(rows or tables or sensors or groups), "rows": rows, "bars": bars,
            "tables": tables, "notes": notes,
            "sensors": sensors, "groups": groups}


_ROW_HOSTS = 40


def _finding_rows(findings: List[dict]) -> List[dict]:
    """The findings table: one row per DISTINCT finding, naming every host it applies to.
    Thirteen smart switches with the same open port are one fact, not thirteen rows.
    Keeps the order (worst first) of `findings`."""
    rows: Dict[tuple, dict] = {}
    for f in findings:
        key = tuple(str(f.get(k) or "") for k in ("severity", "title", "module", "evidence"))
        row = rows.setdefault(key, {**f, "ids": [], "hosts": []})
        row["ids"].append(str(f.get("finding_id") or ""))
        if f["host"] not in row["hosts"]:
            row["hosts"].append(f["host"])
    for row in rows.values():
        row["hosts"].sort(key=risk.ip_sort_key)
        row["host_count"] = len(row["hosts"])
        row["more_hosts"] = max(0, len(row["hosts"]) - _ROW_HOSTS)
        row["hosts"] = row["hosts"][:_ROW_HOSTS]
    return list(rows.values())


# Notes that the section "Radio" explains better, and the title of its block.
_TOLD_BY_RADIO = {"radio_missing_in_scan": "rollcall", "radio_hearing": "ears"}


def _with_radio(f: dict, blocks: Dict[str, dict], called: bool) -> dict:
    """A note of the engine, when the section "Radio" (its ``blocks``) knows more about it.
    ``called``: the roll call has listened. Recon wrote its notes before anybody had."""
    block = blocks.get(_TOLD_BY_RADIO.get(str(f.get("type")), ""))
    if block:
        return {**f, "detail": f"See Radio, {block['title']}."}
    if called and f.get("type") in ("known_host_silent", "host_unconfirmed"):
        return {**f, "detail": f"{f.get('detail') or ''} The roll call (section Radio) says "
                               "which of them were heard.".strip()}
    return f


def _notes_view(findings: List[dict]) -> List[dict]:
    """The engine's own notes, in two groups, with repeats folded into one row. A notice is
    a repeat when it says the same: two reasons for one gap are two rows."""
    groups = [{"key": "notice", "title": "Coverage and module notes", "rows": {}},
              {"key": "change", "title": "Changes since the previous run", "rows": {}}]
    for f in findings:
        cls = risk.finding_class(f)
        g = next((g for g in groups if g["key"] == cls), None)
        if g is None:
            continue
        title, target = str(f.get("title", "") or f.get("type", "")), str(f.get("target", "") or "")
        says = str(f.get("detail") or "") if cls == "notice" else ""
        r = g["rows"].setdefault((str(f.get("module")), str(f.get("type")), title, says), dict(
            _decorate(f), title=title, targets=[], count=0))
        r["count"] += 1
        if target and target not in r["targets"]:
            r["targets"].append(target)
    out = []
    for g in groups:
        rows = sorted(g["rows"].values(), key=lambda r: -r["rank"])
        for r in rows:
            r["targets"].sort(key=risk.ip_sort_key)
        if rows:
            out.append({"key": g["key"], "title": g["title"], "rows": rows,
                        "count": sum(r["count"] for r in rows)})
    return out


_CHANGE_LABELS = (                       # a count of the change pass, one of them, several
    ("new_hosts", "new host", "new hosts"),
    ("returned_hosts", "host is back", "hosts are back"),
    ("missing_hosts", "host did not respond", "hosts did not respond"),
    ("moved_hosts", "host with a new address", "hosts with a new address"),
    ("added_addresses", "second address of a known device", "second addresses of known devices"),
    ("replaced_hosts", "address now used by another device",
     "addresses now used by other devices"),
    ("new_services", "new open port", "new open ports"),
    ("closed_services", "port no longer open", "ports no longer open"),
    ("changed_versions", "changed version", "changed versions"),
    ("new_vulns", "new vulnerability", "new vulnerabilities"),
    ("new_kev", "new CVE with known attacks (KEV)", "new CVEs with known attacks (KEV)"),
    ("new_chains", "new attack chain", "new attack chains"),
    ("resolved_vulns", "resolved vulnerability", "resolved vulnerabilities"),
)


def _change_text(stats: dict) -> str:
    """"2 new hosts, 1 port no longer open", by the counts saved with the run. The change
    findings are no source: a long list of them is cut. A run without counts gets no line."""
    counts = _dict(_dict(stats.get("changes")).get("counts"))
    found = [(counts.get(k), one, many) for k, one, many in _CHANGE_LABELS]
    return ", ".join(f"{n} {one if n == 1 else many}" for n, one, many in found
                     if isinstance(n, int) and n > 0)


_FAILED_SWEEP_NOTE = "failed_sweep_calls="       # recon's evidence: one batch failed
# Coverage notices that "What was not covered" already lists, host by host.
_LISTED_NOTES = ("not_port_scanned=", "sweep_timed_out=", "full_range_from_memory=",
                 "no_port_answer=", "services_failed=", "udp_incomplete=",
                 "long_sweep_no_answer=", "long_sweep_unfinished=")


def _is_partial(f: dict) -> bool:
    return "partial" in (f.get("tags") or [])


def _interrupted(run: dict, stats: dict, findings: List[dict]) -> bool:
    """Did the RUN end early? Its own status decides. An older run has none: there a
    missing finish time or a "partial" scan says so."""
    status = str(stats.get("status") or "").lower()
    if status:
        return status != "complete"
    return bool(run.get("started_at")) and not run.get("finished_at") or any(
        _is_partial(f) and not str(f.get("evidence", "")).startswith(_FAILED_SWEEP_NOTE)
        for f in findings)


def _banners(run: dict, stats: dict, findings: List[dict], coverage: dict,
             interrupted: bool, all_skipped: bool, hosts_up: int) -> List[dict]:
    """What a reader must know BEFORE the grade: the run stopped, failed or looked at
    too little. Worst first; empty for a clean, complete run."""
    out: List[dict] = []

    def add(title, text, warn=True):
        if not any(b["title"] == title for b in out):
            out.append({"title": title, "text": text, "warn": warn})

    for g in coverage["gaps"]:
        if g["key"] == "side_effect":               # what the scan did comes before anything
            add(g["title"] + ".", f"{', '.join(g['items'])}. {g['text']}")
    status, why = run_end(run)
    why = reason_text(why or stats.get("reason")).rstrip(".")
    why = why[:1].upper() + why[1:]
    if status == "error":
        add("This run ended with an error.",
            (f"{why}. " if why else "") + "Results up to that point were kept; anything "
            "after it is missing.")
    elif status == "stopped":
        add("This run was stopped before it finished.",
            (f"{why}. " if why else "")
            + "Results up to that point were kept; the remaining checks did not run.")
    elif interrupted and any(s["status"] == "still running" for s in coverage["steps"]):
        # The same file is left by a run in progress and by one that lost power.
        now = next(s["label"] for s in coverage["steps"] if s["status"] == "still running")
        add("This run has not finished.",
            f"These results were saved while this step was running: {now}. The run is still "
            "in progress, or it was cut off there. Everything after that point is missing.")
    elif interrupted:
        add("This run was interrupted before it finished.",
            "Results may be partial. A scan that timed out or was stopped keeps the hosts "
            "it had already discovered, but coverage of the target is incomplete.")
    if not interrupted:                    # the run went on, but its port scan has a hole
        for f in findings:
            if _is_partial(f) and not str(f.get("evidence", "")).startswith(_FAILED_SWEEP_NOTE):
                add("The port scan was interrupted.", str(f.get("detail") or f.get("title") or ""))
    for g in coverage["gaps"]:
        if g["key"] == "failed_sweep":
            add("Part of the port scan did not finish.", f"{g['title']}. {g['text']}")
        elif g["key"] == "radio_disturbed" and "red.recon_nmap" in g["hit"]:
            add(f"{g['title']}.", "Devices may be missing. See “What was not covered”.")
    if all_skipped:
        add("All modules were skipped — nothing was assessed in this run.", "")
    if stats.get("empty_reason"):
        add("This run found nothing to report.", str(stats["empty_reason"]))
    for s in coverage["steps"]:
        if s["status"] == "failed":
            add(f"{s['label']} failed.", (f"{s['reason']}. " if s["reason"] else "")
                + "Its results are missing or incomplete.")
    if not coverage["steps"]:
        for f in findings:
            if f.get("type") == "module_error":
                add(f"{module_label(str(f.get('module', '')))} reported an error.",
                    str(f.get("detail") or f.get("title") or "")[:300])
    if coverage["level"] == "poor":
        add("Coverage is poor.", coverage["headline"]
            + " Do not read the missing hosts as clean.")
    for f in findings:
        if "coverage" in (f.get("tags") or []) and f.get("module") == "red.recon_nmap" \
                and risk.finding_class(f) == "notice" and _sev_rank(f.get("severity")) > 0 \
                and not str(f.get("evidence", "")).startswith(_LISTED_NOTES):
            add(str(f.get("title") or "Coverage is incomplete"), "See the scan notes below.")
    for g in coverage["gaps"]:
        if g["key"] == "budget":
            add(g["title"] + ".", g["text"])
    other_kinds = any(isinstance(a, dict) and str(a.get("kind", "host") or "host") != "host"
                      for a in _list(run.get("assets")))
    if not hosts_up and not all_skipped and not other_kinds \
            and not coverage["only_listened"]:                 # not a Wi-Fi-only survey
        add("No hosts reported up for the scanned target.", "", warn=False)
    return out


def _records(run: dict, key: str, field: str) -> List[dict]:
    """The findings or assets of a run. A `field` that must be a list and is none counts as
    empty here, because many places go over it."""
    return [r if isinstance(r.get(field) or [], (list, tuple)) else {**r, field: []}
            for r in _list(run.get(key)) if isinstance(r, dict)]


def build_context(run: dict, diff: Optional[dict] = None, *, risk_escalation: bool = True,
                  own_names: Optional[Dict[str, str]] = None,
                  places: Optional[Dict[str, dict]] = None) -> dict:
    findings = _records(run, "findings", "tags")
    assets = _records(run, "assets", "open_ports")
    run = {**run, "findings": findings, "assets": assets}
    stats = _dict(run.get("stats"))

    # Hosts, their grades and the overall grade come from ONE place, so the report, the
    # index and the change banner can never disagree about a run.
    graded = risk.grade_run(run, enabled=risk_escalation)
    host_info = graded["hosts"]
    # Who is who, once for the cards and the map, and as on the Topology page.
    gateway_ip, scanner_ips = known_facts(stats)
    if not scanner_ips:                                # an older run did not record itself
        try:
            from core.scope import local_ips
            now = local_ips()
        except Exception:  # noqa: BLE001 — a probe hiccup must not break the report
            now = set()
        scanner_ips, _said = vantage.own_addresses(run, now)
    router_ip, router_how = find_router(run, gateway_ip)
    shared = device_names.shared_in(present_hosts(run))
    twins = {ip: [x for x in ips if x != ip] for ips in same_mac(
        {ip: i["asset"] or {} for ip, i in host_info.items()})[0] for ip in ips}
    hosts = []
    for ip, info in host_info.items():                                        # numeric order
        own = ip in scanner_ips
        key = device_names.key_of(ip, info["asset"] or {}, own, shared)
        card = _host_view(ip, info, (own_names or {}).get(key, ""), is_self=own,
                          router=router_how if ip == router_ip else "")
        card["key"] = key
        if ip in twins:
            card["facts"].insert(0, {"k": "Same device as", "v": ", ".join(twins[ip])
                                     + " (probably: it has the same hardware address)"})
        place = (places or {}).get(key)
        card["place"] = place["place"] if place else ""
        if place:
            on = written_down(place["at"])
            card["facts"].insert(0, {"k": "Place", "v": place["place"] + (
                f" (written down {on})" if on else "")})
        hosts.append(card)
    overlay_factors = graded["factors"]

    def by_rank(fs):
        return sorted(fs, key=lambda f: _sev_rank(f.get("severity", "info")), reverse=True)

    # The engine's own notes are not findings about the network: they are neither
    # counted nor listed with them (they have a section of their own).
    security = by_rank(f for f in findings if risk.finding_class(f) == "security")
    wireless = [f for f in findings if risk.finding_class(f) == "wireless"]
    by_sev = risk.severity_counts(findings)

    # Everything shown on a host card stays off the scan-level lists. (An access point
    # that IS a scanned host brings its Wi-Fi findings along as marked copies, hence the
    # finding id.)
    on_hosts = [f for info in host_info.values() for f in info["findings"]]
    carded = {id(f) for f in on_hosts}
    in_grade = {id(f) for info in host_info.values()
                if info["assessed"]["status"] != "not_scanned" for f in info["findings"]}
    own_wifi = {f.get("finding_id") for f in on_hosts if f.get("_own_wifi")}
    scan_groups = _group_findings([
        f for f in findings if id(f) not in carded and not (
            risk.finding_class(f) == "wireless" and f.get("finding_id") in own_wifi)])
    records = radio_records(run)
    radio = radio_sections(run, {"places": places or {}, "names": own_names or {},
                                 "hosts": hosts})
    radio_blocks = {b["key"]: b for b in radio}
    called = "rollcall" in radio_blocks and isinstance(records["rollcall"].get("heard"), int)
    notes = _notes_view([_with_radio(f, radio_blocks, called) for f in findings])
    all_findings = [dict(_decorate(f), host=(f.get("target") or "(unspecified)"))
                    for f in by_rank(security + wireless)]

    finding_rows = _finding_rows(all_findings)

    host_assets = [i["asset"] for i in host_info.values() if i["asset"] is not None]
    inventory = [{
        "ip": h["target"], "alive": h["alive"], "open_ports": h["open_ports"],
        "name": h["names"][0]["name"] if h["names"] else "", "device": h["device"]["text"],
        "os_guess": h["os_guess"], "grade": h["grade"], "graded": h["graded"],
        "grade_color": h["grade_color"], "score": h["score"], "assessed": h["assessed"],
    } for h in hosts if h["has_asset"]]

    hosts_up = host_counts(run)["hosts_up"]
    all_skipped = (not assets) and bool(findings) and all(
        risk.finding_class(f) in ("notice", "change") for f in findings) \
        and not radio_heard(run)           # to listen is to assess, whatever was heard

    coverage = build_coverage(run, host_info, module_label)
    coverage["outside"] = _outside_view(graded["outside"], assets)
    coverage["ignored"] = graded["ignored"]

    prioritized = _cve_rows(findings)
    vuln_dates = next((r["dates"] for r in prioritized if r.get("dates")), {})
    vuln_asof = ", ".join(f"{k.upper()} {vuln_dates.get(k) or 'unknown'}"
                          for k in ("nvd", "epss", "kev")) if prioritized else ""

    # Attack chains (P5): additive, renders ONLY when chain findings exist.
    # Ordered severity -> KEV-backed -> entity (the engine already emits in this
    # order; sort defensively so the report is self-contained).
    chains: List[dict] = []
    for f in findings:
        if not risk.is_chain_finding(f):
            continue
        ev_lines = [ln[2:] for ln in str(f.get("evidence", "")).splitlines()
                    if ln.startswith("- ")]
        sev = str(f.get("severity", "") or "info").lower()
        chains.append({
            "rule": f.get("type", ""), "title": f.get("title", ""), "severity": sev,
            "color": SEVERITY_COLOR.get(sev, "#8B98AB"),
            "target": f.get("target", ""), "narrative": f.get("detail", ""),
            "evidence": ev_lines, "kev": "kev-backed" in (f.get("tags") or []),
        })
    chains.sort(key=lambda c: (-_sev_rank(c["severity"]), not c["kev"], str(c["target"])))

    top = _top_risks(prioritized, chains, findings, host_info)
    change_text = _change_text(stats)
    risks_total = sum(n for s, n in by_sev.items() if s != "info")
    radio_told = radio_together.arrange(radio, records)
    exec_summary = {
        "radio": radio_together.for_managers(radio_told, records, run, top[:5]),
        "grade": graded["grade"], "score": graded["score"], "why": graded["reason"],
        "kev_count": len({r["cve"] for r in prioritized if r["kev"]}),
        "verified_count": sum(1 for r in prioritized if r["verified"]),
        "chain_count": len(chains), "findings_total": risks_total,
        "top_risks": top[:5], "more_risks": max(0, len(top) - 5),
        "change_text": change_text, "has_changes": bool(change_text),
        "data_as_of": vuln_asof,
        # Real findings the grade does not include: captured traffic, other networks and
        # hosts nobody scanned.
        "ungraded": sum(1 for f in security if id(f) not in in_grade
                        and _sev_rank(f.get("severity")) >= _sev_rank("medium")),
    }

    # Compact data handed to the client JS (search), embedded as script-safe JSON. Cut
    # to what a search needs: the full text is in the page already.
    data_json = _safe_json({
        "run_id": run.get("run_id", ""),
        "findings": [{
            "id": f.get("finding_id", ""), "sev": f["severity"], "host": f.get("host", ""),
            "module": f.get("module", ""), "title": f.get("title", ""),
            "detail": str(f.get("detail") or "")[:300],
            "evidence": str(f.get("evidence") or "")[:300],
        } for f in all_findings],
    })

    discovery = build_discovery(security, host_assets)     # E8: provenance + relationships
    # Link-layer-only devices (Wi-Fi APs/clients, ESP sensors) are non-host-kind and
    # never enter `hosts`, so pass their count through for the map's "+N link-layer
    # devices (no IP)" caption (which otherwise always reads zero).
    non_host = sum(1 for a in assets if str(a.get("kind", "host") or "host") != "host")
    topology = build_network_map(
        hosts + [{"target": ip} for ip in graded["outside"]], run.get("target", ""),
        relationships=(discovery.get("relationships") or None),
        scope=(stats.get("scope") if isinstance(stats.get("scope"), list) else None),
        scanner_ips=scanner_ips, maconly_extra=non_host, gateway_ip=router_ip or gateway_ip,
        gateway_how=router_how or "known")

    start, finish = run.get("started_at", ""), run.get("finished_at", "")
    interrupted = _interrupted(run, stats, findings)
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
        "stats": {"hosts_up": hosts_up, "devices_up": device_count(run),
                  "hosts_total": len(hosts),
                  "hosts_scanned": coverage["scanned"],
                  "assets_total": len(assets),
                  "findings_total": len(security) + len(wireless), "risks_total": risks_total,
                  "wireless_total": len(wireless),
                  "notes_total": sum(g["count"] for g in notes),
                  "by_severity": by_sev,
                  "enrichment": _dict(stats.get("enrichment")),
                  "scope": stats.get("scope") if isinstance(stats.get("scope"), list) else []},
        "overall": {"score": graded["score"], "grade": graded["grade"],
                    "reason": graded["reason"], "host": graded["host"],
                    "color": GRADE_COLOR.get(graded["grade"], "#8B98AB")},
        "badges": [{"sev": s, "count": by_sev[s], "color": SEVERITY_COLOR[s]}
                   for s in SEV_ORDER],
        "donut_svg": _donut_svg({s: n for s, n in by_sev.items() if s != "info"}),
        "heat_svg": _heat_svg([{"target": h["target"], "grade": h["grade"], "score": h["score"],
                                "label": h["assessed"]["label"]} for h in hosts]),
        "coverage": coverage,
        "banners": _banners(run, stats, findings, coverage, interrupted, all_skipped,
                            hosts_up),
        "hosts": hosts,
        "scan_groups": scan_groups,
        "wireless": {**_wireless_view(assets, [g for g in scan_groups if g["wireless"]
                                               and g["module"] != _RF_MODULE], host_info),
                     "heard": ears_words.told(stats.get("wifi"))},
        "radio": radio, "radio_told": radio_told, "tripwire": tripwire_view(run),
        "receipt": receipt_view(run, module_label, {
            h["target"]: h["names"][0]["name"] for h in hosts if h["names"]}),
        "rf": _rf_view(stats, assets, [g for g in scan_groups if g["wireless"]
                                       and g["module"] == _RF_MODULE],
                       [k for k in radio_blocks if k != "air" or records["air"].get("labels")]),
        "notes": notes,
        "all_findings": all_findings, "finding_rows": finding_rows,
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
        "empty": {"no_findings": not all_findings, "no_hosts_up": hosts_up == 0,
                  "all_skipped": all_skipped},
        "diff": diff,
        "data_json": data_json,
        "formula": risk.FORMULA_TEXT,
        "version": _version(),
        "generated_at": utcnow_iso(),
        "logo": _logo_data_uri(),
    }


# --- Jinja environments ---------------------------------------------------
@pass_eval_context
def _join(ctx, value, d="", attribute=None):
    """Jinja's own, also for what should have been a list (a damaged run file)."""
    return do_join(ctx, value if hasattr(value, "__iter__") else [value], d, attribute)


_html_env = Environment(loader=FileSystemLoader(str(_TEMPLATES)),
                        autoescape=True, trim_blocks=True, lstrip_blocks=True)
_html_env.filters["workflow_title"] = workflow_title
_html_env.filters["when"] = _when
_html_env.filters["join"] = _join


_MD_SPECIAL = re.compile(r"([\\`*_\[\]|~#])")
_MD_LINE_START = re.compile(r"^(?:[-+=]|\d{1,9}[.)](?=\s|$))")


def _md_sanitize(value) -> str:
    """Scan-derived text as ONE line of inert Markdown. SSIDs, banners and hostnames
    are chosen by whoever is on the network; without this an SSID such as
    ``<img src=x>`` or ``[click](http://…)`` becomes live markup once the file is
    converted or opened in a viewer that allows raw HTML."""
    if value is None:
        return ""
    s = " ".join(str(value).split())
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    s = _MD_SPECIAL.sub(r"\\\1", s)
    # a leading "-", "+", "=" or "1." would start a list / heading
    return _MD_LINE_START.sub(lambda m: m.group(0)[:-1] + "\\" + m.group(0)[-1], s)


def _md_code(value) -> str:
    """Scan-derived text as a code span. The fence is longer than any run of backticks
    inside, so the text cannot close it; a pipe is escaped for use in a table cell."""
    s = " ".join(str(value if value is not None else "").split())
    if not s:
        return "—"
    run = max((len(m) for m in re.findall(r"`+", s)), default=0)
    fence = "`" * (run + 1)
    pad = " " if run or s[0] == " " else ""
    return f"{fence}{pad}{s}{pad}{fence}".replace("|", "\\|")


_LINE_BREAK = re.compile(r"\r\n?|[\n\v\f\x1c-\x1e\x85\u2028\u2029]")
_CONTROL = re.compile(r"[\x00-\x08\x0e-\x1b\x1f\x7f]")


def _md_block(value, indent: int = 0) -> str:
    """Multi-line scan output as a fenced block, keeping its line breaks. EVERY character
    a reader may treat as a line end becomes a real, indented line: a bare carriage return
    ends a Markdown line, and an unindented line would end the list item and its fence
    with it. The fence is longer than any run of backticks in the text."""
    lines = [_CONTROL.sub("", ln) for ln in _LINE_BREAK.split(str(value or ""))]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    run = max((len(m) for ln in lines for m in re.findall(r"`+", ln)), default=0)
    fence, pad = "`" * max(3, run + 1), " " * indent
    return "\n".join(pad + ln for ln in [fence, *lines, fence])


_md_env = Environment(loader=FileSystemLoader(str(_TEMPLATES)),
                      autoescape=False, trim_blocks=True, lstrip_blocks=True)
_md_env.filters.update(mdsan=_md_sanitize, mdcode=_md_code, mdblock=_md_block, join=_join,
                       when=lambda v: _md_sanitize(_when(v)), workflow_title=workflow_title)


def render_html(context: dict) -> str:
    return _html_env.get_template("report.html.j2").render(**context)


def render_markdown(context: dict) -> str:
    return _md_env.get_template("report.md.j2").render(**context)


_PDF_HELP = ("PDF not written: WeasyPrint cannot load its system libraries. Install them "
             "with: sudo apt install -y libpango-1.0-0 libpangoft2-1.0-0 "
             "libharfbuzz-subset0. The HTML report is complete; a browser can print it "
             "to PDF.")


def write_pdf(html: str, path: Path) -> str:
    """Write a PDF from rendered HTML. Returns "" on success, else a message saying why
    there is no PDF and what to do about it. Never raises: PDF is optional."""
    try:
        # WeasyPrint prints a banner of its own when a library is missing; the message
        # returned here replaces it.
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            from weasyprint import HTML
    except ModuleNotFoundError:
        return ("PDF not written: WeasyPrint is not installed (pip install weasyprint). "
                "The HTML report is complete; a browser can print it to PDF.")
    except Exception as e:  # noqa: BLE001 — missing libs must not fail the report
        log.debug("WeasyPrint import failed: %s", e)
        return _PDF_HELP
    try:
        HTML(string=html).write_pdf(str(path))
        return ""
    except Exception as e:  # noqa: BLE001
        return f"PDF not written: {e}. The HTML report is complete."


def render_pdf(html: str, path: Path) -> bool:
    """:func:`write_pdf` as a yes/no, logging the reason when there is no PDF."""
    problem = write_pdf(html, path)
    if problem:
        log.warning("%s", problem)
    return not problem


# --- top-level entry points ----------------------------------------------
class UnreadableRun(ValueError):
    """The result file is there, but damaged or closed to this user."""

    def __init__(self, run_id: str, why: object) -> None:
        self.run_id = run_id
        super().__init__(f"the result {run_id} cannot be read: {why}")


def read_run(path: Path) -> dict:
    """The run in a result file. Raises FileNotFoundError when it is gone, and UnreadableRun."""
    try:
        run = history.parse_result(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise FileNotFoundError(f"run not found: {path}") from None
    except (OSError, ValueError, RecursionError) as e:
        raise UnreadableRun(path.stem, e) from e
    if not isinstance(run, dict) or not run.get("run_id") or not all(
            isinstance(run.get(key) or [], list) for key in ("findings", "assets")):
        raise UnreadableRun(path.stem, "it does not hold a scan")
    return run


def load_run(ref: str, config) -> dict:
    """The run with this id, or the one that started last when ref == 'latest'. Raises
    FileNotFoundError when there is none, and UnreadableRun."""
    if ref == "latest":
        return _newest_run(config)
    return read_run(config.results_dir / f"{ref}.json")


def _newest_run(config) -> dict:
    """The scan that started last of those that can be read. A newer one that cannot is named
    in the log."""
    scans, others = history.by_start(config)
    damaged: List[str] = []
    for path in scans:
        try:
            run = read_run(path)
        except FileNotFoundError:                  # deleted meanwhile
            continue
        except UnreadableRun:
            damaged.append(path.stem)
            continue
        if is_recheck(run):                        # "the latest" means a scan, not this
            continue
        start = run_order(run)[0]
        for name in damaged + [p.stem for p in others if id_moment(p.stem) > start]:
            log.warning("%s is newer, but its result cannot be read", name)
        return run
    damaged += [p.stem for p in others]
    raise FileNotFoundError(
        f"none of the results in {config.results_dir} can be read: {', '.join(damaged)}"
        if damaged else f"no runs found in {config.results_dir}")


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
    "max_depth": "Max depth", "max_total_tasks": "Max checks on the network",
    "wall_clock_seconds": "Wall-clock budget (s)",
    # legacy/defensive: raw form-field names, in case an older sidecar used them.
    "en_categories": "Enrichment categories", "en_nse_categories": "NSE categories",
    "en_max_depth": "Max depth", "en_max_total_tasks": "Max checks on the network",
    "en_wall_clock_seconds": "Wall-clock budget (s)", "capture_seconds": "Capture seconds",
    "capture_iface": "Capture interface", "capture_filter": "Capture filter (BPF)",
    "capture_max_packets": "Capture max packets", "scope": "Authorized scope",
    "wifi_scan_seconds": "Wi-Fi scan seconds", "wifi_iface": "Wi-Fi interface",
    "wifi_bands": "Wi-Fi bands (GHz)", "kismet_duration_seconds": "Kismet seconds",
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
                elif v == 0 and k in ("wifi_scan_seconds", "kismet_duration_seconds"):
                    v = "automatic"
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
            size = pp.stat().st_size
            extras["pcap"] = {
                "run_id": run_id, "size_kb": size // 1024,
                "size": (f"{size} bytes" if size < 1024 else f"{size / 1024:.0f} KB"
                         if size < 1024 * 1024 else f"{size / 1024 / 1024:.1f} MB")}
    except Exception:  # noqa: BLE001
        pass
    try:
        rp = Path(config.reports_dir) / f"{run_id}.resources.json"
        if rp.is_file():
            from reporting.resource_graph import render_resource_svgs
            graph = render_resource_svgs(json.loads(rp.read_text(encoding="utf-8")))
            for row in (graph or {}).get("legend", []):
                row["time"] = duration_text(row.get("seconds"))
            extras["resource_graph"] = graph
    except Exception:  # noqa: BLE001
        pass
    return extras


def _diff(run: dict, previous: Optional[dict], escalation: bool = True) -> dict:
    """The change summary against `previous`, with both grades taken from the same rule
    the report's own headline uses."""
    diff = dict(history.diff_runs(run, previous))
    diff["grade_to"] = risk.grade_run(run, enabled=escalation)["grade"]
    diff["grade_from"] = (risk.grade_run(previous, enabled=escalation)["grade"]
                          if previous is not None else None)
    diff["grade_changed"] = (previous is not None
                             and diff["grade_from"] != diff["grade_to"])
    return diff


def _captured(context: dict) -> None:
    """What the capture recorded about itself (interface, packets, filter), beside the
    download: an empty capture of ONE host must not read as a quiet network."""
    if context.get("pcap"):
        context["pcap"]["summary"] = next(
            (f["desc"] for f in context["all_findings"]
             if f.get("type") == "capture_summary"), "")


def report_context(ref: str, config, runs: Optional[List[dict]] = None) -> dict:
    """What the report of a run shows, with a diff against the previous run of the same
    workflow and target. Writes nothing: a report can be looked at on a full disk."""
    run = load_run(ref, config)
    esc = bool(getattr(config, "correlate_risk_escalation", True))
    diff = _diff(run, history.previous_run(run, config, runs=runs), esc)
    context = build_context(run, diff=diff, risk_escalation=esc,
                            own_names=device_names.load(config),
                            places=device_places(config))
    context.update(_run_extras(run["run_id"], config))
    context["repairs"] = repairs_part(run, config)
    _captured(context)
    return context


def generate_report(ref: str, config, want_pdf: bool = False, want_md: bool = False,
                    runs: Optional[List[dict]] = None) -> Tuple[Dict[str, Path], dict]:
    """Render a run to data/reports/<run_id>.{html,md,pdf}. HTML is always
    written; MD and PDF are opt-in. Returns ({kind: path}, context)."""
    context = report_context(ref, config, runs)
    run_id = context["run"]["run_id"]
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
        context["pdf_error"] = write_pdf(html, pdf_path)
        if context["pdf_error"]:
            log.warning("%s", context["pdf_error"])
        else:
            out["pdf"] = pdf_path

    return out, context


def _ended(run: dict) -> str:
    """How a run ended, for the index: "" when it completed normally."""
    return {"stopped": "stopped early", "error": "ended with an error",
            "unfinished": "not finished"}.get(run_end(run)[0], "")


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
    own_names, places = device_names.load(config), device_places(config)

    rows = []
    for run in listed:
        esc = bool(getattr(config, "correlate_risk_escalation", True))
        diff = _diff(run, history.previous_run(run, config, runs=runs), esc)
        grade = diff["grade_to"]
        run_id = run.get("run_id", "")
        rows.append({
            "run_id": run_id, "workflow": run.get("workflow", ""),
            "target": run.get("target", ""), "started_at": run.get("started_at", ""),
            "grade": grade, "grade_color": GRADE_COLOR.get(grade, "#8B98AB"),
            "ended": _ended(run), "by_severity": risk.severity_counts(run.get("findings")),
            "diff": diff, "href": f"{run_id}.html",
        })
        if regenerate:
            ctx = build_context(run, diff=diff, risk_escalation=esc, own_names=own_names,
                                places=places)
            # Carry the per-run extras (pcap link, run console, resource timeline,
            # scan options) so the static <run_id>.html linked from the index is the
            # SAME full report the dashboard serves — not a stripped-down copy.
            ctx.update(_run_extras(run_id, config))
            ctx["repairs"] = repairs_part(run, config)
            _captured(ctx)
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
