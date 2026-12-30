# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""dashboard/overview.py — what the first page says above the list of scans.

Its devices are the ones of the Assets page, so the two pages never disagree. A finding
counts once, as it stands now: adding up every saved scan would count the same open port
once per scan, and make a network look worse the more often somebody looks at it.
"""
from __future__ import annotations

import math
from typing import Dict, List

from core.schema import SEVERITY_RANK, is_recheck

GRADED = ("critical", "high", "medium", "low")   # an "info" line needs nothing done
LOOK_ROWS = 5                                    # devices named on the page
CHART_SCANS = 30

_RADIUS = 52.0                                   # of the ring, in its own units
_GAP = 3.0                                       # between two parts of the ring
_SHORTEST = 6.0                                  # one critical finding stays visible


def _count(findings) -> Dict[str, int]:
    out = {s: 0 for s in (*GRADED, "info")}
    for f in findings or ():
        severity = str(f.get("severity") or "info")
        out[severity if severity in out else "info"] += 1
    return out


def _ring(counts: Dict[str, int]) -> List[dict]:
    """The parts of the ring: length and start of each severity that is there."""
    present = [(s, counts[s]) for s in GRADED if counts[s]]
    around, total = 2 * math.pi * _RADIUS, sum(n for _, n in present)
    if len(present) == 1:
        return [{"severity": present[0][0], "length": round(around, 2), "start": 0.0}]
    lengths = [max(n / total * around, _SHORTEST) for _, n in present]
    scale, start, out = around / sum(lengths) if lengths else 0.0, 0.0, []
    for (severity, _), length in zip(present, lengths):
        out.append({"severity": severity, "length": round(max(length * scale - _GAP, 1.0), 2),
                    "start": round(start, 2)})
        start += length * scale
    return out


def _look(devices: List[dict], findings: Dict[str, list]) -> List[dict]:
    """The devices that need a look, worst first, each with the two worst things on it. The
    same thing on two ports (file sharing answers on 139 and 445) is one."""
    out = []
    for d in devices:
        if not d["attention"]:
            continue
        serious = sorted((f for f in findings.get(d["key"], ())
                          if SEVERITY_RANK.get(f.get("severity"), 0) >= SEVERITY_RANK["medium"]),
                         key=lambda f: -SEVERITY_RANK.get(f.get("severity"), 0))
        wrong = list(dict.fromkeys(f["words"] for f in serious if f.get("words")))
        out.append({"title": d["title"], "ip": d["ip"], "href": d["href"], "icon": d["icon"],
                    "key": d["key"], "place": d.get("place", ""),
                    "group": d["group"], "worst": d["worst"], "count": len(wrong),
                    "wrong": wrong[:2], "more": max(0, len(wrong) - 2)})
    return sorted(out, key=lambda d: (-SEVERITY_RANK.get(d["worst"], 0), -d["count"]))


def _top(peak: int) -> int:
    """A round number at or above ``peak`` for the top line of the chart."""
    for step in (4, 10, 20, 40, 60, 100, 200, 400, 600, 1000):
        if peak <= step:
            return step
    return math.ceil(peak / 1000) * 1000


def _chart(runs: List[dict]) -> dict:
    """The newest scans, oldest first: what each found, worst at the bottom, where the
    columns can be compared with each other."""
    shown = list(reversed(runs[:CHART_SCANS]))
    sums = [sum(r["by_severity"].get(s, 0) for s in GRADED) for r in shown]
    top = _top(max(sums, default=0))
    return {"top": top, "scans": [
        {"run_id": r["run_id"], "workflow": r["workflow"], "target": r["target"],
         "started_at": r["started_at"], "status": r["status"], "name": r.get("name") or "",
         "hosts": r["devices_up"], "total": n, "height": round(100 * n / top, 2),
         "parts": [(s, r["by_severity"][s]) for s in GRADED if r["by_severity"].get(s)]}
        for r, n in zip(shown, sums)]}


def page(assets: dict, hosts: List[dict], runs: List[dict]) -> dict:
    """``assets``: what :func:`dashboard.asset_view.page` made of the rows ``hosts``;
    ``runs``: one line per saved scan, newest first."""
    devices = [d for g in assets["groups"] for d in g["devices"]]
    findings = {h["key"]: h.get("findings") or [] for h in hosts}
    counts = _count(f for d in devices for f in findings.get(d["key"], ()))
    look = _look(devices, findings)
    scans = [r for r in runs if not is_recheck(r)]
    return {
        "devices": assets["counts"],
        # The hosts of a scan are the others: say so, or the two numbers seem to disagree.
        "with_us": any(d["kind"] == "appliance" and d["state"] == "here" for d in devices),
        "open": counts,
        "open_total": sum(counts[s] for s in GRADED), "ring": _ring(counts),
        "look": look[:LOOK_ROWS], "look_more": max(0, len(look) - LOOK_ROWS),
        "last": scans[0] if scans else None,
        "first_scan": scans[-1]["started_at"] if scans else "",
        "scans": len(scans), "chart": _chart(scans),
    }
