# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Baseline + change detection (Scan Engine v3, Phase S5).

A TERMINAL, OFFLINE pass that runs after the P5 correlation pass has drained. It
finds the most recent PRIOR run of the same target+workflow (reusing
``reporting.history``) and diffs current-vs-prior into *change* findings:

  new host · new open service/port · changed service version · new / resolved
  vuln · new KEV exposure · new chain.

The first run of a target+workflow has no prior, so it establishes a baseline and
emits no change findings. Change findings are emitted at **info** severity so
they are grade-neutral (no double-counting against the risk base sum — the
underlying vuln/chain findings already count). A structured summary is also left
in the store scratch space under ``baseline`` for the S6 alerting pass.

Failure-isolated by its caller; never re-triggers anything.
"""
from __future__ import annotations

import dataclasses
import logging
from typing import Dict, List, Optional, Tuple

from core.schema import Severity

log = logging.getLogger("sentinel.baseline")

_VULN_TYPES = {"vuln"}


def _run_dict(run) -> dict:
    try:
        return dataclasses.asdict(run)
    except Exception:  # noqa: BLE001
        return {}


def _assets_by_ip(run: dict) -> Dict[str, dict]:
    return {str(a.get("ip")): a for a in (run.get("assets") or []) if a.get("ip")}


def _open_ports(asset: dict) -> List[str]:
    out = [str(p) for p in (asset.get("open_ports") or [])]
    for p in (asset.get("ports") or []):
        if isinstance(p, dict) and p.get("port") not in (None, ""):
            out.append(str(p.get("port")))
    return out


def _versions(asset: dict) -> Dict[str, str]:
    """Map port -> 'product version' from the asset's detailed ports, best-effort."""
    vers: Dict[str, str] = {}
    ports = asset.get("ports")
    items = ports if isinstance(ports, list) else []
    for p in items:
        if not isinstance(p, dict):
            continue
        port = str(p.get("port", "") or "")
        ver = str(p.get("version", "") or "")
        prod = str(p.get("product", "") or "")
        if port and (ver or prod):
            vers[port] = f"{prod} {ver}".strip()
    return vers


def _is_vuln(f: dict) -> bool:
    return str(f.get("type", "")) in _VULN_TYPES or "vuln" in (f.get("tags") or [])


def _is_kev(f: dict) -> bool:
    return "kev" in (f.get("tags") or [])


def _is_chain(f: dict) -> bool:
    return "chain" in (f.get("tags") or [])


def _findings(run: dict) -> List[dict]:
    return list(run.get("findings") or [])


def compute_changes(current: dict, previous: Optional[dict]) -> dict:
    """Pure diff → a structured change summary. ``previous`` None => first run."""
    summary = {
        "has_previous": previous is not None,
        "previous_run_id": (previous or {}).get("run_id"),
        "new_hosts": [], "new_services": [], "changed_versions": [],
        "new_vulns": [], "resolved_vulns": [], "new_kev": [], "new_chains": [],
    }
    if previous is None:
        return summary

    from reporting.history import finding_key

    cur_assets, prev_assets = _assets_by_ip(current), _assets_by_ip(previous)
    # new hosts
    summary["new_hosts"] = sorted(set(cur_assets) - set(prev_assets))
    # new open services/ports + changed versions
    for ip in sorted(cur_assets):
        prev_a = prev_assets.get(ip)
        cur_ports = set(_open_ports(cur_assets[ip]))
        prev_ports = set(_open_ports(prev_a)) if prev_a else set()
        for port in sorted(cur_ports - prev_ports, key=lambda x: (len(x), x)):
            summary["new_services"].append({"host": ip, "port": port})
        if prev_a:
            cv, pv = _versions(cur_assets[ip]), _versions(prev_a)
            for port in sorted(set(cv) & set(pv), key=lambda x: (len(x), x)):
                if cv[port] != pv[port]:
                    summary["changed_versions"].append(
                        {"host": ip, "port": port, "from": pv[port], "to": cv[port]})

    # finding-level diffs (by stable key)
    cur_f = {finding_key(f): f for f in _findings(current)}
    prev_f = {finding_key(f): f for f in _findings(previous)}
    new_keys = set(cur_f) - set(prev_f)
    resolved_keys = set(prev_f) - set(cur_f)

    for k in sorted(new_keys):
        f = cur_f[k]
        if _is_vuln(f):
            rec = {"key": k, "target": f.get("target", ""), "title": f.get("title", ""),
                   "severity": str(f.get("severity", "info")),
                   "kev": _is_kev(f), "tags": list(f.get("tags") or [])}
            summary["new_vulns"].append(rec)
            if _is_kev(f):
                summary["new_kev"].append(rec)
        if _is_chain(f):
            summary["new_chains"].append(
                {"key": k, "target": f.get("target", ""), "title": f.get("title", ""),
                 "severity": str(f.get("severity", "info"))})
    for k in sorted(resolved_keys):
        f = prev_f[k]
        if _is_vuln(f):
            summary["resolved_vulns"].append(
                {"key": k, "target": f.get("target", ""), "title": f.get("title", "")})
    return summary


def run_baseline(ctx) -> None:
    """Terminal pass entry point. Gated by ``baseline_enabled``; never raises
    anything the caller cannot absorb (the caller is failure-isolated too)."""
    cfg = ctx.config
    if not bool(getattr(cfg, "baseline_enabled", True)):
        return
    run = getattr(ctx.store, "run", None)
    if run is None:
        return
    current = _run_dict(run)

    from reporting.history import previous_run
    try:
        previous = previous_run(current, cfg)
    except Exception as e:  # noqa: BLE001
        log.error("baseline: previous_run failed: %s", e)
        previous = None

    summary = compute_changes(current, previous)
    try:
        ctx.store.set("baseline", summary)
    except Exception:  # noqa: BLE001
        pass

    if not summary["has_previous"]:
        ctx.log.info("baseline: first run for this target+workflow — baseline established")
        return

    self_mod = "core.baseline"
    n = 0
    for ip in summary["new_hosts"]:
        ctx.store.add_finding(module=self_mod, type="change_new_host", severity=Severity.INFO,
                              target=ip, title=f"New host since last run: {ip}",
                              detail="This host was not present in the previous comparable run.",
                              tags=["baseline", "change", "new-host"])
        n += 1
    for s in summary["new_services"]:
        ctx.store.add_finding(module=self_mod, type="change_new_service", severity=Severity.INFO,
                              target=s["host"],
                              title=f"New open port {s['port']} on {s['host']}",
                              detail="This open port was not seen in the previous run.",
                              tags=["baseline", "change", "new-service", f"port:{s['port']}"])
        n += 1
    for c in summary["changed_versions"]:
        ctx.store.add_finding(module=self_mod, type="change_service_version", severity=Severity.INFO,
                              target=c["host"],
                              title=f"Service version changed on {c['host']}:{c['port']}",
                              detail=f"{c['from']} -> {c['to']}",
                              tags=["baseline", "change", "version", f"port:{c['port']}"])
        n += 1
    for v in summary["new_vulns"]:
        tags = ["baseline", "change", "new-vuln", f"sev:{v['severity']}"] + \
               [t for t in v["tags"] if t.startswith("cve:") or t == "kev"]
        ctx.store.add_finding(module=self_mod, type="change_new_vuln", severity=Severity.INFO,
                              target=v["target"],
                              title=f"New vulnerability since last run: {v['title']}",
                              detail=f"Newly matched this run (severity {v['severity']}"
                                     + (", KEV-listed" if v["kev"] else "") + ").",
                              tags=tags)
        n += 1
    for v in summary["new_kev"]:
        ctx.store.add_finding(module=self_mod, type="change_new_kev", severity=Severity.INFO,
                              target=v["target"],
                              title=f"New KEV-listed exposure since last run: {v['title']}",
                              detail="A known-exploited (CISA KEV) vulnerability appeared "
                                     "that was not present in the previous run.",
                              tags=["baseline", "change", "new-kev", "kev", f"sev:{v['severity']}"])
        n += 1
    for c in summary["new_chains"]:
        ctx.store.add_finding(module=self_mod, type="change_new_chain", severity=Severity.INFO,
                              target=c["target"],
                              title=f"New attack chain since last run: {c['title']}",
                              detail=f"A correlation chain (severity {c['severity']}) appeared "
                                     "that was not present in the previous run.",
                              tags=["baseline", "change", "new-chain", f"sev:{c['severity']}"])
        n += 1
    for v in summary["resolved_vulns"]:
        ctx.store.add_finding(module=self_mod, type="change_resolved_vuln", severity=Severity.INFO,
                              target=v["target"],
                              title=f"Resolved since last run: {v['title']}",
                              detail="This finding was present in the previous run and is now gone.",
                              tags=["baseline", "change", "resolved"])
        n += 1
    ctx.log.info("baseline: %d change finding(s) vs run %s",
                 n, summary["previous_run_id"])
