# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Offline network-map visuals for the HTML/Markdown report.

Pure, deterministic, dependency-free (mirrors reporting/provenance.py and
reporting/resource_graph.py): given the report's ``hosts`` list and the run
target, emit inline-SVG strings + a text fallback. No JS, no CSS classes, no
external refs — WeasyPrint-safe, like the donut/heat/resource SVGs.

The ONLY relationship a Sentinel run honestly knows is layer-3: each host's /24
membership and a single first-hop gateway (recorded by the run when it knows it,
else guessed from recon ``device_type`` / the .1 address, and marked as a guess). So
the figure is a gateway-centred hub-and-spoke whose lines mean only "shares this /24,
routed through this gateway" — never a measured switch/L2 link and never a host-to-host
edge. Large subnets flip to a grade-coloured address-space grid so a full /24 is never a
hairball. What a device IS comes from ``core.device_kinds``, as on the dashboard's pages:
its shape and colour in the composition figure stand for the same groups there.

``report_engine`` imports this module, so this module must NOT import
``report_engine`` (cycle) — the few palette constants are re-declared here.
"""
from __future__ import annotations

import ipaddress
import math
from typing import Dict, List, Optional, Tuple

from markupsafe import escape

from core.device_kinds import (GROUPS, called, describe, group_of, judge, maker, short_name,
                               wording)
from core.schema import host_assets
# as the dashboard's map does
from core.topology_roles import host_rows, pick_gateway, primary_network

# --- palette (re-declared locally; identical to report_engine) ------------- #
BG = "#0E1420"
INK = "#EAF0F8"
MUTED = "#8B98AB"
GRID = "#24324A"
CYAN = "#22D3EE"       # live-edge accent, shared with the dashboard topology
VIOLET = "#A78BFA"     # gateway/first-hop accent, shared with the dashboard
GRADE_COLOR: Dict[str, str] = {
    "A": "#2DD4BF", "B": "#8FD16B", "C": "#F2C94C", "D": "#FF9B3D", "F": "#FF4D5E",
}
SEVERITY_COLOR: Dict[str, str] = {
    "critical": "#FF4D5E", "high": "#FF9B3D", "medium": "#F2C94C",
    "low": "#2DD4BF", "info": "#7E8CA3",
}
# Device families = the groups of the dashboard. Their colours (composition figure only)
# are disjoint from the GRADE/SEVERITY hues, so they never read as a risk colour.
FAMILY_ORDER = sorted(GROUPS, key=lambda k: GROUPS[k].order)
FAMILY_COLOR: Dict[str, str] = {k: g.color for k, g in GROUPS.items()}
FAMILY_NAME: Dict[str, str] = {k: g.label for k, g in GROUPS.items()}
FAMILY_SHAPE = {"network": "diamond", "computers": "square", "smart_home": "triangle",
                "personal": "handheld", "media": "hexagon", "unknown": "circle"}
EXPOSURE_FILL = "#5EB1EF"          # not a status hue; confined to the exposure bar
FONT = "ui-sans-serif, system-ui"
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_RANK_SEV = {v: k for k, v in _SEV_RANK.items()}
_RADIAL_MAX = 48                   # spokes; above this -> grid
_GRID_CAP = 256                    # tiles drawn; the rest live in the host table
_GRID_COLS = 27
GUESSES = ("weak-type", "dot1")    # what ``pick_gateway`` only assumes; the report says so


# --- tiny helpers ---------------------------------------------------------- #
def _esc(s) -> str:
    """HTML-safe and pure ASCII: a name may be written in any script."""
    text = str(escape(str(s if s is not None else "")))
    return text.encode("ascii", "xmlcharrefreplace").decode("ascii")


def _fmt(n: float) -> str:
    """Byte-stable coordinate: round to 2dp, drop a trailing .0 / zeros."""
    v = round(float(n), 2)
    if v == int(v):
        return str(int(v))
    return f"{v:.2f}".rstrip("0").rstrip(".")


def _ipv4(s) -> Optional[ipaddress.IPv4Address]:
    try:
        a = ipaddress.ip_address(str(s).strip())
    except (ValueError, TypeError):
        return None
    return a if a.version == 4 else None


def _network(s) -> Optional[ipaddress.IPv4Network]:
    try:
        n = ipaddress.ip_network(str(s).strip(), strict=False)
    except (ValueError, TypeError):
        return None
    return n if n.version == 4 else None


def _slash24(addr) -> ipaddress.IPv4Network:
    return ipaddress.ip_network(f"{ipaddress.IPv4Address(int(addr))}/24", strict=False)


def _shape_points(shape: str, x: float, y: float, r: float) -> str:
    """Polygon point list for a family glyph centred at (x,y) with radius r."""
    if shape == "diamond":
        pts = [(x, y - r), (x + r, y), (x, y + r), (x - r, y)]
    elif shape == "hexagon":
        pts = [(x + r * math.cos(math.radians(a)), y + r * math.sin(math.radians(a)))
               for a in (-90, -30, 30, 90, 150, 210)]
    elif shape == "square":
        s = r * 0.82
        pts = [(x - s, y - s), (x + s, y - s), (x + s, y + s), (x - s, y + s)]
    elif shape == "triangle":
        pts = [(x, y - r), (x + r * 0.87, y + r * 0.5), (x - r * 0.87, y + r * 0.5)]
    elif shape == "handheld":             # upright, with cut corners, like a phone
        w, h, c = r * 0.68, r * 0.98, r * 0.24
        pts = [(x - w + c, y - h), (x + w - c, y - h), (x + w, y - h + c), (x + w, y + h - c),
               (x + w - c, y + h), (x - w + c, y + h), (x - w, y + h - c), (x - w, y - h + c)]
    else:
        return ""        # circle handled by caller
    return " ".join(f"{_fmt(px)},{_fmt(py)}" for px, py in pts)


def _node_svg(shape: str, x: float, y: float, r: float, *, fill: str,
              stroke: str, sw: float, title: str) -> str:
    """A single family-shaped node (or tile glyph) with a hover <title>."""
    t = f"<title>{title}</title>" if title else ""
    common = f'fill="{fill}" stroke="{stroke}" stroke-width="{_fmt(sw)}"'
    if shape == "circle":
        return (f'<circle cx="{_fmt(x)}" cy="{_fmt(y)}" r="{_fmt(r)}" {common}>'
                f'{t}</circle>')
    return f'<polygon points="{_shape_points(shape, x, y, r)}" {common}>{t}</polygon>'


def _glyph(shape: str, *, fill: str, stroke: str, size: int = 14) -> str:
    """A small legend glyph (its own <svg>), family shape only."""
    c = size / 2.0
    r = size * 0.42
    inner = _node_svg(shape, c, c, r, fill=fill, stroke=stroke, sw=1.4, title="")
    return (f'<svg viewBox="0 0 {size} {size}" width="{size}" height="{size}" '
            f'style="vertical-align:middle" aria-hidden="true">{inner}</svg>')


# --- host scoping ----------------------------------------------------------- #
def _own_name(h: dict) -> str:
    """The name a device has, "" when it has none."""
    names = h.get("names") or []
    first = names[0] if names and isinstance(names[0], dict) else {}
    if first.get("given"):
        return str(first.get("name") or "")            # the owner's words, as they are
    return short_name(first.get("name") or h.get("hostname") or "")


def _stand_in(what: str, vendor) -> str:
    """Under a node without a name: the maker (the shape says what it is), else the kind."""
    if what == "hub":
        return called(what)
    return maker(vendor) or ("" if what == "unknown" else describe(what).label)


def _l3_hosts(hosts: List[dict], scanner_ips=frozenset(),
              gateway_ip: str = "") -> Tuple[List[dict], int]:
    """Split the report hosts into L3 IPv4 nodes and a count of the rest
    (Wi-Fi APs/clients keyed by MAC, the ESP sensor keyed by esp:<dev>, IPv6)."""
    l3: List[dict] = []
    other = 0
    for h in hosts:
        kind = str(h.get("kind", "host") or "host")
        ip = _ipv4(h.get("target"))
        if kind in ("host", "") and ip is not None:
            g = str(h.get("grade", "") or "")
            g = g if g in GRADE_COLOR else ""        # "" = no grade; `no_grade` says why
            dt = str(h.get("device_type", "") or "")
            what, _why = judge(dt, h.get("vendor"), h.get("open_ports"), mac=h.get("mac"),
                               reasoning=h.get("device_reasoning"),
                               confidence=h.get("device_confidence"),
                               os_guess=h.get("os_guess"), is_self=str(ip) in scanner_ips,
                               is_gateway=str(ip) == gateway_ip)
            fam = group_of(what).key
            own = _own_name(h)
            l3.append({
                "ip": str(ip), "ipint": int(ip), "grade": g,
                "key": str(h.get("key") or ip),          # one device can have two addresses
                "no_grade": str((h.get("assessed") or {}).get("label") or "not assessed"),
                "grade_color": GRADE_COLOR.get(g, MUTED),
                "score": int(h.get("score", 0) or 0),
                "alive": bool(h.get("alive")), "has_asset": bool(h.get("has_asset")),
                "port_count": int(h.get("port_count", 0) or 0),
                "open_ports": list(h.get("open_ports") or []),
                "ports": list(h.get("ports") or []),
                "device_type": dt, "name": own, "label": own or _stand_in(what, h.get("vendor")),
                # the card's own words, when there is a card
                "device": (h.get("device") or {}).get("text") or wording(what, dt)
                or "Not identified",
                "device_confidence": str(h.get("device_confidence", "") or "").lower(),
                "vendor": str(h.get("vendor", "") or ""),
                "hostname": str(h.get("hostname", "") or ""),
                "family": fam, "shape": FAMILY_SHAPE[fam],
                "findings": list(h.get("findings") or []),
            })
        else:
            other += 1
    return l3, other


def _dominant_24(l3: List[dict],
                 scope_nets: List[ipaddress.IPv4Network]) -> Optional[ipaddress.IPv4Network]:
    counts: Dict[str, List] = {}
    for h in l3:
        s = _slash24(h["ipint"])
        row = counts.setdefault(str(s), [s, 0])
        row[1] += 1
    if not counts:
        return None

    def _key(row):
        s, c = row
        in_scope = 0 if any(s == x for x in scope_nets) else 1
        return (-c, in_scope, 0 if s.network_address.is_private else 1,
                int(s.network_address))

    return sorted(counts.values(), key=_key)[0][0]


def known_facts(stats: Optional[dict]) -> Tuple[str, frozenset]:
    """(gateway ip, appliance ips) a run recorded about its own network position, or
    ("", empty set). Any run-level record may carry them."""
    gateway, own = "", set()
    for key in ("network", "discovery", "recon"):
        rec = (stats or {}).get(key)
        if not isinstance(rec, dict):
            continue
        for k in ("gateway", "gateway_ip", "default_gateway"):
            v = rec.get(k)
            v = v.get("ip") if isinstance(v, dict) else v
            if not gateway and _ipv4(v) is not None:
                gateway = str(_ipv4(v))
        for k in ("scanner_ips", "appliance_ips", "own_ips", "scanner_ip"):
            v = rec.get(k)
            for ip in (v if isinstance(v, (list, tuple)) else [v]):
                if _ipv4(ip) is not None:
                    own.add(str(_ipv4(ip)))
    return gateway, frozenset(own)


def find_router(run: dict, gateway_ip: str = "") -> Tuple[str, str]:
    """``(address, how)`` of the router of a run, as the dashboard's map finds it
    (``pick_gateway``); ("", "") when no host is known to be it. `gateway_ip`: the way out
    the run recorded."""
    stats = run.get("stats") if isinstance(run.get("stats"), dict) else {}
    scope = stats.get("scope") if isinstance(stats.get("scope"), list) else []
    rows = host_rows(host_assets(run))
    net = primary_network([r["ip"] for r in rows], str(run.get("target") or ""), map(str, scope))
    row, how = pick_gateway(rows, net, gateway_ip)
    return (row["ip"], how) if row is not None else ("", "")


def build_network_map(hosts: List[dict], run_target: str, *,
                      relationships: Optional[dict] = None,
                      scope: Optional[list] = None,
                      scanner_ips: frozenset = frozenset(),
                      maconly_extra: int = 0, gateway_ip: str = "",
                      gateway_how: str = "known") -> Optional[dict]:
    """Return a dict of inline-SVG network visuals + text fallback, or None when
    there is no L3 IPv4 host to draw (section omitted, like provenance).

    `maconly_extra` counts link-layer-only devices the caller holds that never
    reach this host list (Wi-Fi APs/clients, ESP sensors — no IP), so the caption's
    '+N link-layer devices (no IP)' reflects them instead of always reading zero.
    `gateway_ip` is the router and `gateway_how` how it is known (:func:`find_router`): a
    guess is drawn as one. Without an address the router is looked for among `hosts`."""
    l3, maconly = _l3_hosts(hosts or [], scanner_ips, gateway_ip)
    if not l3:
        return None
    maconly += max(0, int(maconly_extra or 0))

    scope_nets = [n for n in (_network(c) for c in (scope or [])) if n is not None]
    primary = None
    nt = _network(run_target)
    if nt is not None:
        # A bare host / tiny prefix -> its containing /24; an explicit wider network
        # (/24, /23, ...) is honoured as-is so a /23 scan does not get silently
        # cropped to one /24 (and the grid can overflow + summarise the remainder).
        primary = _slash24(nt.network_address) if nt.prefixlen >= 31 else nt
    else:
        primary = _dominant_24(l3, scope_nets)
    if primary is None:
        return None

    scoped = sorted((h for h in l3
                     if ipaddress.IPv4Address(h["ipint"]) in primary),
                    key=lambda h: h["ipint"])
    external_peers = len(l3) - len(scoped)
    if not scoped:
        return None

    gw, gw_how = pick_gateway(scoped, primary, gateway_ip)
    if gw_how == "known":
        gw_how = gateway_how
    gw_assumed = gw_how in GUESSES

    S = len(scoped)
    spokes = [h for h in scoped if h is not gw] if gw is not None else list(scoped)
    T = len(spokes)
    subnet = str(primary)

    # grid cap / offscreen (grid mode only)
    offscreen = 0
    appliance_ip = next((h["ip"] for h in scoped if h["ip"] in scanner_ips), None)

    present_families = [k for k in FAMILY_ORDER if any(h["family"] == k for h in scoped)]
    present_grades = [g for g in ("A", "B", "C", "D", "F")
                      if any(h["grade"] == g for h in scoped)]

    if S == 1:
        mode = "single"
        topo_svg, aria = _single_svg(scoped[0], subnet, scanner_ips)
    elif T <= _RADIAL_MAX:
        mode = "radial"
        topo_svg, aria = _radial_svg(scoped, spokes, gw, gw_assumed, primary,
                                     scanner_ips)
    else:
        mode = "grid"
        topo_svg, aria, offscreen = _grid_svg(scoped, gw, primary, scanner_ips)

    unseen = gateway_ip if gw is None else ""      # known, but not among these hosts
    caption = _caption(mode, subnet, gw, gw_how, S, maconly, external_peers,
                       offscreen, unseen)
    composition_svg, comp_legend = _composition_svg(scoped, present_families)
    exposure_svg, exposure_more, exposure_rows = _exposure_svg(scoped)

    worst_grade = next((g for g in ("F", "D", "C", "B", "A") if g in present_grades), "")
    aria = aria + (
        "; no host was assessed" if not worst_grade
        else "; no elevated-risk hosts" if worst_grade == "A"
        else f"; worst host grade {worst_grade}")

    legend = {
        "shapes": [{"name": FAMILY_NAME[k],
                    "glyph": _glyph(FAMILY_SHAPE[k], fill="none", stroke=MUTED)}
                   for k in present_families],
        "grades": [{"grade": g, "color": GRADE_COLOR[g]} for g in present_grades]
                  + ([{"grade": "no grade", "color": MUTED}]
                     if any(not h["grade"] for h in scoped) else []),
    }
    fallback_rows = [{
        "ip": h["ip"], "name": h["name"], "device": h["device"],
        "vendor": h["vendor"], "grade": h["grade"] or h["no_grade"],
        "ports": _ports_str(h),
    } for h in sorted(scoped, key=lambda h: h["ipint"])]

    return {
        "present": True, "mode": mode, "subnet": subnet,
        "gateway_ip": gw["ip"] if gw is not None else unseen or None,
        "gateway_assumed": gw_assumed, "appliance_ip": appliance_ip,
        "host_count": S, "external_peers": external_peers,
        "maconly_count": maconly, "offscreen": offscreen,
        "topology_svg": topo_svg, "composition_svg": composition_svg,
        "exposure_svg": exposure_svg, "exposure_more": exposure_more,
        "exposure_rows": exposure_rows,
        "legend": legend, "composition_legend": comp_legend,
        "caption": caption, "aria": aria, "fallback_rows": fallback_rows,
    }


def _n(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def _ports_str(h: dict) -> str:
    ports = sorted({int(p) for p in (h.get("open_ports") or []) if _is_int(p)})
    if not ports:
        return ""
    head = ", ".join(str(p) for p in ports[:12])
    return head + (" ..." if len(ports) > 12 else "")


def _is_int(v) -> bool:
    try:
        int(v)
        return True
    except (ValueError, TypeError):
        return False


# --- node styling (shared radial/single) ------------------------------------ #
def _node_fill_stroke(h: dict) -> Tuple[str, str, float]:
    """(fill, stroke, stroke_width). A down host (has_asset, not alive) is hollow
    with a dashed muted outline; a live host is grade-filled on a dark seat."""
    if h["has_asset"] and not h["alive"]:
        return ("none", MUTED, 1.5)
    return (h["grade_color"], BG, 1.0)


def _node_title(h: dict) -> str:
    who = _esc(" - ".join(x for x in (h["ip"], h["name"], h["device"]) if x))
    if not h["grade"]:
        return f'{who} - {_esc(h["no_grade"])}'
    return (f'{who} - grade {_esc(h["grade"])} '
            f'(score {h["score"]}) - {_n(h["port_count"], "port")}')


def _node_name(h: dict, x: float, y: float, r: float, room: float) -> str:
    """Its name on a dark chip below the node, cut to the room there is; dimmed when it is
    only what the device was taken for."""
    size, name = 9.0, h["label"]
    most = int((room - 6) / (size * 0.58))
    if not name or most < 4:
        return ""
    if len(name) > most:
        name = name[:most - 1].rstrip(" .-_") + "\u2026"
    w, top = len(name) * size * 0.58 + 6, y + r + 3
    return (f'<rect x="{_fmt(x - w / 2)}" y="{_fmt(top)}" width="{_fmt(w)}" height="12" '
            f'rx="3" fill="{BG}" fill-opacity="0.78"/>'
            f'<text x="{_fmt(x)}" y="{_fmt(top + 9)}" text-anchor="middle" '
            f'font-size="{_fmt(size)}" fill="{INK if h["name"] else MUTED}" '
            f'font-family="{FONT}">{_esc(name)}</text>')


def _risk_letter(h: dict, x: float, y: float, r: float) -> str:
    """A bold grade letter near a non-A node, on a dark chip, so risk reads in
    greyscale and on the common all-teal fleet."""
    g = h["grade"]
    if g not in ("B", "C", "D", "F"):
        return ""
    lx, ly = x + r * 0.7, y - r * 0.7
    return (f'<rect x="{_fmt(lx - 5)}" y="{_fmt(ly - 7)}" width="10" height="10" '
            f'rx="2" fill="{BG}" fill-opacity="0.85"/>'
            f'<text x="{_fmt(lx)}" y="{_fmt(ly + 1.5)}" text-anchor="middle" '
            f'font-size="10" font-weight="700" fill="{h["grade_color"]}" '
            f'font-family="{FONT}">{g}</text>')


def _scanner_ring(h: dict, x: float, y: float, r: float, scanner_ips) -> str:
    if h["ip"] not in scanner_ips:
        return ""
    return (f'<circle cx="{_fmt(x)}" cy="{_fmt(y)}" r="{_fmt(r + 4)}" fill="none" '
            f'stroke="{INK}" stroke-width="2"/>'
            f'<text x="{_fmt(x)}" y="{_fmt(y + r + 15)}" text-anchor="middle" '
            f'font-size="9" fill="{INK}" font-family="{FONT}">scanner</text>')


# --- depth helpers (flat-fill only: no gradients/filters -> WeasyPrint-safe) - #
def _lighten(hexc: str, amt: float) -> str:
    """Blend #RRGGBB toward white by amt (0..1). Deterministic, ASCII-safe."""
    try:
        r, g, b = int(hexc[1:3], 16), int(hexc[3:5], 16), int(hexc[5:7], 16)
    except (ValueError, IndexError):
        return hexc

    def _c(c):
        return max(0, min(255, int(round(c + (255 - c) * amt))))
    return f"#{_c(r):02X}{_c(g):02X}{_c(b):02X}"


def _sheen(shape: str, x: float, y: float, r: float, fill: str) -> str:
    """Turn a flat disc into a lit orb: an off-centre white highlight blob plus a
    bright rim-light drawn as an explicit top polyline (no arc sweep ambiguity).
    Decorative (never a node, carries no <title>) and contained within r, so
    node-radius checks are unaffected. Discs only: on any other shape the rim would float
    beside it. Skipped for hollow nodes / tiny glyphs."""
    if shape != "circle" or fill == "none" or r < 7:
        return ""
    hx, hy, hr = x - r * 0.30, y - r * 0.34, max(r * 0.30, 2.6)
    rr = r - 1.3
    pts = " ".join(
        f"{_fmt(x + rr * math.cos(math.radians(a)))},"
        f"{_fmt(y + rr * math.sin(math.radians(a)))}"
        for a in (212, 240, 270, 300, 328))
    return (f'<polyline points="{pts}" fill="none" stroke="{_lighten(fill, 0.6)}" '
            f'stroke-width="1.4" stroke-opacity="0.6" stroke-linecap="round" '
            f'stroke-linejoin="round"/>'
            f'<circle cx="{_fmt(hx)}" cy="{_fmt(hy)}" r="{_fmt(hr)}" '
            f'fill="#FFFFFF" fill-opacity="0.22"/>')


def _risk_glow(x: float, y: float, r: float, h: dict) -> str:
    """A soft coloured halo behind an elevated-risk (D/F) node, so the eye lands
    on it first. Translucent fill, no filter."""
    if h["grade"] not in ("D", "F"):
        return ""
    return (f'<circle cx="{_fmt(x)}" cy="{_fmt(y)}" r="{_fmt(r + 6)}" '
            f'fill="{h["grade_color"]}" fill-opacity="0.10"/>'
            f'<circle cx="{_fmt(x)}" cy="{_fmt(y)}" r="{_fmt(r + 2.5)}" '
            f'fill="{h["grade_color"]}" fill-opacity="0.16"/>')


# --- radial render ---------------------------------------------------------- #
# tier params keyed by spoke count: (ring radii, cy, H, base_r, step, gap)
def _tier(T: int):
    if T <= 12:
        return ([160], 230, 460, 18, 1.6, 18)
    if T <= 30:
        return ([130, 220], 270, 540, 14, 1.2, 16)
    return ([115, 195, 275], 320, 660, 10, 0.8, 12)


def _radial_svg(scoped, spokes, gw, gw_assumed, primary, scanner_ips):
    W, cx = 760, 380.0
    rings, cy, H, base_r, step, gap = _tier(len(spokes))
    cy = float(cy)
    T = len(spokes)
    caps = [max(1, math.floor(2 * math.pi * r / (2 * base_r + gap))) for r in rings]
    tot = sum(caps)
    # allotment across rings (outer ring absorbs rounding drift)
    m = []
    for k in range(len(rings) - 1):
        m.append(int(round(T * caps[k] / tot)))
    m.append(T - sum(m))
    # guard: a ring that rounds to 0 is skipped; its share rolls to the outer ring
    for k in range(len(rings) - 1):
        if m[k] == 0:
            m[-1] += 0      # already counted; nothing drawn on an empty ring

    gw_ip = gw["ip"] if gw is not None else None
    aria = (f'Network topology: {_n(len(scoped), "host")} on {_esc(str(primary))} '
            + (f'around gateway {_esc(gw_ip)}'
               + (f' ({_esc(gw["vendor"])})' if gw is not None and gw["vendor"] else '')
               if gw is not None else 'with no known gateway among them'))

    # faint orbit rings behind the spokes give the figure structure (a "radar"
    # read) without implying a measured link.
    orbits = [f'<circle cx="{_fmt(cx)}" cy="{_fmt(cy)}" r="{_fmt(r)}" fill="none" '
              f'stroke="{GRID}" stroke-width="1" stroke-opacity="0.4"/>'
              for k, r in enumerate(rings) if m[k] > 0]

    edges: List[str] = []
    nodes: List[str] = []
    labels: List[str] = []
    idx = 0
    for k, r in enumerate(rings):
        mk = m[k]
        if mk <= 0:
            continue
        ang_step = 360.0 / mk
        offset = ang_step / 2 if (k % 2) else 0.0
        cap_k = caps[k]
        labels_ok = (mk / cap_k) <= 0.7 and mk <= 18
        for i in range(mk):
            if idx >= T:
                break
            h = spokes[idx]
            idx += 1
            theta = math.radians(-90 + offset + i * ang_step)
            x = cx + r * math.cos(theta)
            y = cy + r * math.sin(theta)
            slot_half = (2 * base_r + gap) / 2 - 2
            r_eff = min(base_r + min(h["port_count"], 8) * step, slot_half)
            r_eff = max(r_eff, base_r)
            fill, stroke, sw = _node_fill_stroke(h)
            live = fill != "none"
            # spoke: a soft teal haze under a crisp slate line (a down host gets
            # only a dim dashed line). Both share the hub->node endpoints, so the
            # ring geometry the tests read is unchanged.
            if live:
                edges.append(f'<line x1="{_fmt(cx)}" y1="{_fmt(cy)}" x2="{_fmt(x)}" '
                             f'y2="{_fmt(y)}" stroke="{GRADE_COLOR["A"]}" '
                             f'stroke-width="4" stroke-opacity="0.06"/>')
                edges.append(f'<line x1="{_fmt(cx)}" y1="{_fmt(cy)}" x2="{_fmt(x)}" '
                             f'y2="{_fmt(y)}" stroke="#35527D" stroke-width="1.2" '
                             f'stroke-opacity="0.85"/>')
            else:
                edges.append(f'<line x1="{_fmt(cx)}" y1="{_fmt(cy)}" x2="{_fmt(x)}" '
                             f'y2="{_fmt(y)}" stroke="{GRID}" stroke-width="1.2" '
                             f'stroke-dasharray="3 4"/>')
            nodes.append(_risk_glow(x, y, r_eff, h))
            nodes.append(_node_svg(h["shape"], x, y, r_eff, fill=fill, stroke=stroke,
                                   sw=sw, title=_node_title(h)))
            nodes.append(_sheen(h["shape"], x, y, r_eff, fill))
            nodes.append(_scanner_ring(h, x, y, r_eff, scanner_ips))
            nodes.append(_risk_letter(h, x, y, r_eff))
            if labels_ok and r_eff >= 13:
                octet = h["ip"].rsplit(".", 1)[-1]
                tcol = MUTED if not live else BG
                # three digits are wider than a slim shape
                small = len(octet) > 2 and h["shape"] in ("handheld", "triangle")
                labels.append(f'<text x="{_fmt(x)}" y="{_fmt(y + 3.5)}" '
                              f'text-anchor="middle" font-size="{8 if small else 10}" '
                              f'font-weight="600" fill="{tcol}" '
                              f'font-family="{FONT}">{_esc(octet)}</text>')
            # the way to the neighbour on the ring; one node alone has the room of its ring
            labels.append(_node_name(h, x, y, r_eff + (12 if h["ip"] in scanner_ips else 0),
                                     min(120.0, 2 * r * math.sin(math.pi / max(mk, 2)) - 2)))

    hub = _hub_svg(gw, gw_assumed, primary, cx, cy, scanner_ips)
    stage = (f'<rect x="1" y="1" width="{W - 2}" height="{_fmt(H - 2)}" rx="18" '
             f'fill="#0E1526" stroke="{GRID}" stroke-width="1" stroke-opacity="0.9"/>')
    svg = [f'<svg viewBox="0 0 {W} {_fmt(H)}" width="100%" '
           f'style="max-width:760px;height:auto;display:block;margin:0 auto" '
           f'preserveAspectRatio="xMidYMid meet" role="img" aria-label="{aria}">',
           stage]
    svg.extend(orbits)
    svg.extend(edges)
    svg.append(hub)
    svg.extend(n for n in nodes if n)
    svg.extend(x for x in labels if x)
    svg.append('</svg>')
    return "".join(svg), aria


def _hub_label(cx, cy, top, tag, ip):
    """A dark chip under the hub carrying the GW tag + IP, readable over glow."""
    w = max(70, 7 + len(ip) * 6.6)
    cy0 = cy + top
    return (f'<rect x="{_fmt(cx - w / 2)}" y="{_fmt(cy0)}" width="{_fmt(w)}" '
            f'height="30" rx="8" fill="{BG}" fill-opacity="0.72" stroke="{GRID}" '
            f'stroke-width="1"/>'
            f'<text x="{_fmt(cx)}" y="{_fmt(cy0 + 13)}" text-anchor="middle" '
            f'font-size="11" font-weight="700" fill="{INK}" '
            f'font-family="{FONT}">{tag}</text>'
            f'<text x="{_fmt(cx)}" y="{_fmt(cy0 + 25)}" text-anchor="middle" '
            f'font-size="10" fill="{MUTED}" font-family="{FONT}">{_esc(ip)}</text>')


def _hub_svg(gw, gw_assumed, primary, cx, cy, scanner_ips):
    if gw is None:
        w, h = 86, 34
        glow = (f'<circle cx="{_fmt(cx)}" cy="{_fmt(cy)}" r="48" fill="{MUTED}" '
                f'fill-opacity="0.05"/>')
        out = (glow +
               f'<rect x="{_fmt(cx - w / 2)}" y="{_fmt(cy - h / 2)}" width="{w}" '
               f'height="{h}" rx="9" fill="{BG}" fill-opacity="0.5" stroke="{MUTED}" '
               f'stroke-width="1.5" stroke-dasharray="5 4"/>'
               f'<text x="{_fmt(cx)}" y="{_fmt(cy - 1)}" text-anchor="middle" '
               f'font-size="11" font-weight="700" fill="{INK}" '
               f'font-family="{FONT}">subnet</text>'
               f'<text x="{_fmt(cx)}" y="{_fmt(cy + 12)}" text-anchor="middle" '
               f'font-size="10" fill="{MUTED}" font-family="{FONT}">'
               f'{_esc(str(primary))}</text>')
        return out
    hd = 30
    col = gw["grade_color"]
    pts = f'{_fmt(cx)},{_fmt(cy - hd)} {_fmt(cx + hd)},{_fmt(cy)} ' \
          f'{_fmt(cx)},{_fmt(cy + hd)} {_fmt(cx - hd)},{_fmt(cy)}'
    tag = "GW?" if gw_assumed else "GW"
    # layered translucent discs = a soft glow with no SVG filter
    glow = "".join(
        f'<circle cx="{_fmt(cx)}" cy="{_fmt(cy)}" r="{rr}" fill="{col}" '
        f'fill-opacity="{op}"/>' for rr, op in ((66, "0.05"), (52, "0.08"),
                                                (43, "0.13")))
    # grade ring + an outer VIOLET first-hop accent that mirrors the dashboard's
    # violet gateways (identity cue, independent of the grade-coloured fill).
    ring = (f'<circle cx="{_fmt(cx)}" cy="{_fmt(cy)}" r="46" fill="none" '
            f'stroke="{VIOLET}" stroke-width="1.2" stroke-opacity="0.5"/>'
            f'<circle cx="{_fmt(cx)}" cy="{_fmt(cy)}" r="38" fill="none" '
            f'stroke="{_lighten(col, 0.35)}" stroke-width="1.5" '
            f'stroke-opacity="0.55"/>')
    sheen = (f'<circle cx="{_fmt(cx - 9)}" cy="{_fmt(cy - 11)}" r="8" '
             f'fill="#FFFFFF" fill-opacity="0.24"/>')
    out = (glow + ring +
           f'<polygon points="{pts}" fill="{col}" stroke="{_lighten(col, 0.4)}" '
           f'stroke-width="2"><title>{_node_title(gw)}</title></polygon>'
           + sheen
           + _scanner_ring(gw, cx, cy, hd, scanner_ips)
           + _hub_label(cx, cy, 40, tag, gw["ip"]))
    return out


# --- single-node render ----------------------------------------------------- #
def _single_svg(h, subnet, scanner_ips):
    W, cx, cy, r = 760, 380.0, 74.0, 18.0
    aria = f'Network topology: single host {_esc(h["ip"])} on {_esc(subnet)}'
    fill, stroke, sw = _node_fill_stroke(h)
    stage = (f'<rect x="1" y="1" width="{W - 2}" height="158" rx="18" '
             f'fill="#0E1526" stroke="{GRID}" stroke-width="1" stroke-opacity="0.9"/>')
    parts = [f'<svg viewBox="0 0 {W} 160" width="100%" '
             f'style="max-width:760px;height:auto;display:block;margin:0 auto" '
             f'preserveAspectRatio="xMidYMid meet" role="img" aria-label="{aria}">',
             stage,
             _risk_glow(cx, cy, r, h),
             _node_svg(h["shape"], cx, cy, r, fill=fill, stroke=stroke, sw=sw,
                       title=_node_title(h)),
             _sheen(h["shape"], cx, cy, r, fill),
             _scanner_ring(h, cx, cy, r, scanner_ips),
             _risk_letter(h, cx, cy, r),
             f'<text x="{_fmt(cx)}" y="{_fmt(cy + r + 22)}" text-anchor="middle" '
             f'font-size="13" font-weight="700" fill="{INK}" '
             f'font-family="{FONT}">{_esc(h["ip"])}</text>',
             f'<text x="{_fmt(cx)}" y="{_fmt(cy + r + 40)}" text-anchor="middle" '
             f'font-size="11" fill="{MUTED}" font-family="{FONT}">'
             f'{_esc(" - ".join(x for x in (h["name"], h["device"]) if x))}</text>',
             '</svg>']
    return "".join(parts), aria


# --- grid render (T > 48) --------------------------------------------------- #
def _grid_svg(scoped, gw, primary, scanner_ips):
    ordered = sorted(scoped, key=lambda h: h["ipint"])
    offscreen = 0
    if len(ordered) > _GRID_CAP:
        keep = sorted(scoped, key=lambda h: (-h["score"], h["ipint"]))[:_GRID_CAP]
        keepset = {h["ipint"] for h in keep}
        ordered = [h for h in sorted(scoped, key=lambda h: h["ipint"])
                   if h["ipint"] in keepset]
        offscreen = len(scoped) - len(ordered)
    n = len(ordered)
    tile, pitch, pad = 22, 28, 6
    rows = math.ceil(n / _GRID_COLS)
    H = pad + rows * pitch + pad
    gw_int = gw["ipint"] if gw is not None else None
    aria = (f'Network topology: {_n(len(scoped), "host")} on {_esc(str(primary))} '
            f'drawn as an address-space grade grid')
    out = [f'<svg viewBox="0 0 760 {H}" width="100%" '
           f'style="max-width:760px;height:auto;display:block;margin:0 auto" '
           f'preserveAspectRatio="xMidYMid meet" role="img" aria-label="{aria}">']
    for i, h in enumerate(ordered):
        col, row = i % _GRID_COLS, i // _GRID_COLS
        x, y = pad + col * pitch, pad + row * pitch
        stroke, sw = (INK, 2) if h["ipint"] == gw_int else (BG, 1)
        out.append(f'<rect x="{x}" y="{y}" width="{tile}" height="{tile}" rx="3" '
                   f'fill="{h["grade_color"]}" stroke="{stroke}" '
                   f'stroke-width="{sw}"><title>{_node_title(h)}</title></rect>')
        out.append(f'<text x="{_fmt(x + tile / 2)}" y="{_fmt(y + tile / 2 + 3)}" '
                   f'text-anchor="middle" font-size="9" fill="{BG}" '
                   f'font-family="{FONT}">{_esc(h["ip"].rsplit(".", 1)[-1])}</text>')
    out.append('</svg>')
    return "".join(out), aria, offscreen


# --- composition bar -------------------------------------------------------- #
def _composition_svg(scoped, present_families):
    counts = {k: len({h["key"] for h in scoped if h["family"] == k}) for k in FAMILY_ORDER}
    total = sum(counts.values())
    W = 760
    aria = "Device composition: " + ", ".join(
        f"{counts[k]} {FAMILY_NAME[k]}" for k in present_families)
    out = [f'<svg viewBox="0 0 {W} 44" width="100%" '
           f'style="max-width:760px;height:auto;display:block" role="img" '
           f'aria-label="{_esc(aria)}">']
    x = 0.0
    nonzero = [k for k in FAMILY_ORDER if counts[k] > 0]
    for j, k in enumerate(nonzero):
        w = W * counts[k] / total
        seg_w = w - (2 if j < len(nonzero) - 1 else 0)     # 2px surface gap
        seg_w = max(seg_w, 1.0)
        out.append(f'<rect x="{_fmt(x)}" y="8" width="{_fmt(seg_w)}" height="24" '
                   f'fill="{FAMILY_COLOR[k]}"><title>{FAMILY_NAME[k]}: '
                   f'{_n(counts[k], "device")}</title></rect>')
        if seg_w >= 34:
            out.append(f'<text x="{_fmt(x + seg_w / 2)}" y="25" text-anchor="middle" '
                       f'font-size="12" font-weight="700" fill="{BG}" '
                       f'font-family="{FONT}">{counts[k]}</text>')
        x += w
    out.append('</svg>')
    legend = [{"name": FAMILY_NAME[k], "count": counts[k],
               "glyph": _glyph(FAMILY_SHAPE[k], fill=FAMILY_COLOR[k], stroke=BG,
                               size=12)}
              for k in present_families]
    return "".join(out), legend


# --- service-exposure bar --------------------------------------------------- #
_PORT_RE = None


def _port_sev_map(h: dict) -> Dict[int, int]:
    """port -> worst severity rank, from this host's findings (type/title/evidence
    text + any 'port:<n>' tag)."""
    import re
    global _PORT_RE
    if _PORT_RE is None:
        _PORT_RE = re.compile(r"\b(\d{1,5})/(?:tcp|udp|sctp)\b", re.IGNORECASE)
    out: Dict[int, int] = {}
    for f in h["findings"]:
        rank = _SEV_RANK.get(str(f.get("severity", "info")).lower(), 0)
        blob = f'{f.get("type", "")} {f.get("title", "")} {f.get("evidence", "")}'
        ports = {int(m) for m in _PORT_RE.findall(blob) if 0 < int(m) < 65536}
        for t in (f.get("tags") or []):
            t = str(t)
            if t.startswith("port:") and t[5:].isdigit():
                ports.add(int(t[5:]))
        for p in ports:
            out[p] = max(out.get(p, 0), rank)
    return out


def _exposure_svg(scoped):
    # aggregate: service key -> {host ips}, and worst severity rank per key
    svc_hosts: Dict[str, set] = {}
    svc_rank: Dict[str, int] = {}
    svc_order: List[str] = []

    def _bump(key: str, ip: str, rank: Optional[int]):
        if key not in svc_hosts:
            svc_hosts[key] = set()
            svc_order.append(key)
        svc_hosts[key].add(ip)
        if rank is not None:
            svc_rank[key] = max(svc_rank.get(key, 0), rank)

    for h in scoped:
        psev = _port_sev_map(h)
        rich = h.get("ports") or []
        if rich:
            for p in rich:
                if not isinstance(p, dict):
                    continue
                try:
                    port = int(p.get("port"))
                except (ValueError, TypeError):
                    continue
                proto = str(p.get("proto", "tcp") or "tcp").lower()
                svc = str(p.get("service", "") or "").lower()
                if not svc and port >= 32768:
                    key = "ephemeral/other"
                else:
                    key = svc or f"{port}/{proto}"
                _bump(key, h["ip"], psev.get(port))
        else:
            for p in (h.get("open_ports") or []):
                if not _is_int(p):
                    continue
                port = int(p)
                key = "ephemeral/other" if port >= 32768 else f"{port}/tcp"
                _bump(key, h["ip"], psev.get(port))

    if not svc_hosts:
        return None, 0, []
    rows = sorted(((k, len(svc_hosts[k])) for k in svc_order),
                  key=lambda kv: (-kv[1], kv[0]))
    more = max(0, len(rows) - 10)
    rows = rows[:10]
    maxc = max(c for _, c in rows) or 1
    data_rows = [{"service": k, "hosts": c,
                  "risk": (_RANK_SEV[svc_rank[k]] if svc_rank.get(k) else "")}
                 for k, c in rows]

    W = 760
    H = 14 + len(rows) * 26 + 10
    aria = "Service exposure: " + ", ".join(f"{_n(c, 'host')} {k}" for k, c in rows)
    out = [f'<svg viewBox="0 0 {W} {H}" width="100%" '
           f'style="max-width:760px;height:auto;display:block" role="img" '
           f'aria-label="{_esc(aria)}">',
           # its own dark stage, so the light labels stay readable on white / in print
           f'<rect x="0" y="0" width="{W}" height="{H}" rx="10" fill="#0E1526"/>']
    for i, (key, count) in enumerate(rows):
        y = 14 + i * 26
        barw = 470 * count / maxc
        label = key if len(key) <= 22 else key[:21] + "..."
        rank = svc_rank.get(key)
        if rank:
            sev = _RANK_SEV[rank]
            out.append(f'<circle cx="14" cy="{_fmt(y + 8)}" r="4" '
                       f'fill="{SEVERITY_COLOR[sev]}"/>')
        out.append(f'<text x="170" y="{_fmt(y + 12)}" text-anchor="end" '
                   f'font-size="12" fill="{INK}" font-family="{FONT}">'
                   f'{_esc(label)}</text>')
        risk_t = (f' - risk {_RANK_SEV[rank]}' if rank else '')
        out.append(f'<rect x="180" y="{_fmt(y)}" width="{_fmt(barw)}" height="16" '
                   f'rx="2" fill="{EXPOSURE_FILL}"><title>{_esc(key)}: '
                   f'{_n(count, "host")}{_esc(risk_t)}</title></rect>')
        out.append(f'<text x="{_fmt(184 + barw)}" y="{_fmt(y + 12)}" '
                   f'font-size="11" fill="{INK}" font-family="{FONT}">{count}'
                   + (f' - {sev}' if rank else '') + '</text>')
    out.append('</svg>')
    return "".join(out), more, data_rows


# --- caption ---------------------------------------------------------------- #
def _caption(mode, subnet, gw, gw_how, S, maconly, external, offscreen, unseen=""):
    if gw is None:
        why = (f"the router {unseen} is not among the hosts of this scan" if unseen else
               "no gateway/router identified")
        base = f"Lines show shared {subnet} segment - {why}; the hub represents the subnet."
    else:
        base = (f"Lines show shared {subnet} membership - logical layer-3 "
                f"reachability through the gateway, not a measured physical or "
                f"switch topology.")
        if gw_how == "dot1":
            base += " (gateway inferred from the .1 address)"
        elif gw_how == "weak-type":
            base += " (gateway inferred from its open services)"
    if mode == "grid":
        base = (f"Address-space grade map of {subnet}: each tile is one host, "
                f"coloured by its risk grade (position is the host address, not a "
                f"measured link).")
    gw_txt = gw["ip"] if gw is not None else unseen or "none"
    counts = f"Gateway {gw_txt} - {_n(S, 'host')} on {subnet}"
    if maconly:
        counts += f" - +{_n(maconly, 'link-layer device')} (no IP)"
    if external:
        counts += f" - +{_n(external, 'host')} in other subnets"
    if offscreen:
        counts += f" - +{offscreen} more (see host list)"
    return base + " " + counts
