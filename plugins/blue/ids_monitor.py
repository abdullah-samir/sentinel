# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.ids_monitor — Suricata IDS, passive (Scan Engine v3, S2).

PASSIVE IDS only: Suricata runs in af-packet IDS mode (or offline ``-r`` on a
pcap) — NEVER inline/IPS/NFQUEUE, so it only observes and never drops a packet.
``eve.json`` alerts are parsed by :mod:`core.suricata` into findings +
host/service/observation facts. HOME_NET is set from the authorized scope. Only
hosts inside the run's boundary are recorded; every fact is marked ``in_scope``
(from ``ids_scope``) and active follow-ups stay gated by the P1 scope-lock.

``ids_duration_seconds`` is time spent INSPECTING traffic: the clock starts when the
engine reports it is running, not while it is still loading rules. Every run ends with
a coverage note (time, packets, rules). An engine that failed, had no rules, saw no
packets or does not say what it did is reported as such: "0 alerts" from it means nothing.

Needs a cached ruleset (built out-of-band by ``sentinel ids-update``); without
one, or without the suricata binary, it skips with a reason. The subprocess
layer (`_run_suricata`) is module-level so tests inject a fixture eve.json
without running Suricata. Logs live on the ROOT fs and are cleaned up on success
AND error.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path
from shutil import which
from typing import List, Optional, Tuple

from core.caps import has_cap_net_raw, no_new_privs
from core.hostdisc import PASSIVE
from core.module import Module, Manifest
from core.schema import Severity
from core.registry import register
from core.scope import sensor_filter
from core.sensor import EngineRun, record_coverage, run_engine
from core.suricata import EveLog, parse_eve, read_eve, ruleset_dir, ruleset_present


def _suricata_path(config) -> str:
    return (getattr(config, "suricata_path", "") or "suricata").strip() or "suricata"


def _capture_permitted(binary: str) -> Tuple[bool, str]:
    """Whether live IDS capture is permitted: root, or cap_net_raw on the
    suricata binary with NoNewPrivileges not in force. (pcap mode is handled
    earlier and needs no capture permission.)"""
    if os.geteuid() == 0:
        return (True, "")
    if has_cap_net_raw(binary):
        if no_new_privs():
            return (False, "cap_net_raw set but NoNewPrivileges blocks it — remove "
                           "NoNewPrivileges from the service unit, or run with a pcap or as root")
        return (True, "")
    return (False, "needs root or cap_net_raw on the suricata binary "
                   "(use a pcap, or `setcap cap_net_raw,cap_net_admin+eip` the binary)")


def _default_iface(config) -> Optional[str]:
    pin = (getattr(config, "ids_interface", "") or "").strip()
    if pin:
        return pin
    try:
        out = subprocess.run(["ip", "route"], capture_output=True, text=True,
                             timeout=5, check=False).stdout
    except Exception:  # noqa: BLE001
        return None
    for line in out.splitlines():
        if line.startswith("default"):
            parts = line.split()
            if "dev" in parts:
                return parts[parts.index("dev") + 1]
    return None


def _pcap_path(ctx) -> str:
    cfg = ctx.config
    explicit = (getattr(cfg, "ids_pcap", "") or "").strip()
    if explicit:
        return explicit
    for key in ("ids.pcap", "capture.pcap"):
        v = ctx.store.get(key)
        if v:
            return str(v)
    return ""


def _rules_arg(config) -> Optional[str]:
    d = ruleset_dir(config)
    pref = d / "suricata.rules"
    if pref.exists():
        return str(pref)
    rules = sorted(d.glob("*.rules"))
    return str(rules[0]) if rules else None


def _run_suricata(args: List[str], logdir: Path, *, timeout: int, live: bool,
                  should_stop=None) -> Optional[EngineRun]:
    """Run Suricata writing eve.json into ``logdir``. Live: inspect for ``timeout``
    seconds counted from "Engine started" (loading 50,000 rules takes a Pi half a
    minute), then SIGINT (Suricata flushes on it). Offline ``-r``: a bounded run to
    completion. Module-level so tests monkeypatch it (returning None = nothing known
    about the run). Never raises."""
    return run_engine(args, logdir, seconds=timeout, live=live, ready=r"engine started",
                      ready_limit=180, ready_logs=("suricata.log",),
                      should_stop=should_stop)


@register
class IdsMonitor(Module):
    manifest = Manifest(
        name="blue.ids_monitor",
        category="blue",
        title="IDS monitor (Suricata)",
        description="Passive Suricata IDS from a live capture or pcap (never inline)",
        requires_tools=["suricata"],
        provides=["ids"],
        produces=["host", "service", "observation"],
        offensive=False,
        phase="S2",
        display="IDS monitor (Suricata)",
    )

    def is_available(self, ctx) -> Tuple[bool, str]:
        binary = _suricata_path(ctx.config)
        if which(binary) is None:
            return (False, "suricata not installed")
        if not ruleset_present(ctx.config):
            return (False, "IDS ruleset missing — run `sentinel ids-update` (out-of-band)")
        if _pcap_path(ctx):
            return (True, "")
        if _default_iface(ctx.config) is None:
            return (False, "no capture interface")
        return _capture_permitted(binary)

    def _scope(self, ctx) -> List[str]:
        raw = getattr(ctx.config, "ids_scope", "") or ""
        if isinstance(raw, (list, tuple)):
            return [str(x).strip() for x in raw if str(x).strip()]
        return [p.strip() for p in str(raw).replace(",", " ").split() if p.strip()]

    def _home_net(self, ctx) -> str:
        scope = self._scope(ctx)
        return "[" + ",".join(scope) + "]" if scope else "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"

    def run(self, ctx) -> None:
        cfg = ctx.config
        suricata = _suricata_path(cfg)
        rules = _rules_arg(cfg)
        if not rules:
            self._skip(ctx, "no IDS ruleset cached (run `sentinel ids-update`)")
            return
        duration = max(1, int(getattr(cfg, "ids_duration_seconds", 60) or 60))
        max_records = int(getattr(cfg, "ids_max_records", 5000) or 5000)
        logdir = self._make_logdir(cfg)
        pcap = _pcap_path(ctx)
        live = not pcap

        common = ["-l", str(logdir), "-S", rules,
                  "--set", f"vars.address-groups.HOME_NET={self._home_net(ctx)}"]
        if live:
            iface = _default_iface(cfg)
            if not iface:
                self._skip(ctx, "no capture interface")
                self._cleanup(logdir)
                return
            # af-packet IDS mode only — never -q/NFQUEUE/inline.
            args = [suricata, "--af-packet", "-i", iface] + common
            ctx.log.info("ids_monitor: live suricata (IDS) on %s for <=%ds", iface, duration)
        else:
            p = Path(pcap)
            if not p.exists():
                self._skip(ctx, f"pcap not found: {pcap}")
                self._cleanup(logdir)
                return
            args = [suricata, "-r", str(p)] + common
            ctx.log.info("ids_monitor: reading pcap %s", pcap)

        try:
            engine = _run_suricata(args, logdir, timeout=duration, live=live,
                                   should_stop=getattr(ctx, "should_stop", None))
            eve = read_eve(logdir / "eve.json", max_alerts=max_records)
            result = parse_eve(eve.alerts, scope=self._scope(ctx), max_records=max_records,
                               hosts=sensor_filter(ctx, ",".join(self._scope(ctx))))
            self._emit(ctx, result)
            self._report_coverage(ctx, engine, eve, result, live)
        except Exception as e:  # noqa: BLE001
            ctx.log.error("ids_monitor failed: %s", e)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_error", severity=Severity.LOW,
                target="(ids_monitor)", title="IDS monitor failed",
                detail=str(e), tags=["ids", "suricata", "error"])
        finally:
            self._cleanup(logdir)

    def _emit(self, ctx, result) -> None:
        kb = getattr(ctx, "kb", None)
        mod = self.manifest.name
        known = {a.ip for a in ctx.store.assets()}
        for h in result.hosts:
            fields: dict = {"alive": True,
                            "extra": {"in_scope": h.get("in_scope", False)}}
            if h["ip"] not in known:
                fields["discovered_by"] = [PASSIVE]
                fields["extra"]["observed_by"] = "ids_monitor"
            ctx.store.add_asset(ip=h["ip"], **fields)
            if kb is not None:
                self._fact(kb, "host", {"ip": h["ip"], "in_scope": bool(h.get("in_scope")),
                                        "observed": "ids"}, mod, 0.6)
        for s in result.services:
            if kb is not None:
                self._fact(kb, "service", {"host": s["host"], "port": s["port"],
                                           "proto": s.get("proto", "tcp"),
                                           "name": s.get("name", ""),
                                           "in_scope": bool(s.get("in_scope")),
                                           "observed": "ids"}, mod, 0.5)
        for f in result.findings:
            ctx.store.add_finding(
                module=mod, type=f["type"], severity=f.get("severity", "info"),
                target=f.get("target", ""), title=f.get("title", ""),
                detail=f.get("detail", ""), evidence=f.get("evidence", ""),
                tags=list(f.get("tags") or []))
            if kb is not None:
                self._fact(kb, "observation", {
                    "type": f["type"], "hash": f.get("evidence", ""),
                    "severity": f.get("severity", "info"), "target": f.get("target", ""),
                    "observed": "ids"}, mod, 0.5)

    def _report_coverage(self, ctx, engine: Optional[EngineRun], eve: EveLog, result,
                         live: bool) -> None:
        """Say how much traffic the engine really looked at. ``engine`` None = nothing is
        known about how Suricata ran."""
        mod = self.manifest.name
        failure = engine.describe() if engine is not None else ""
        if not failure and not eve.present and not (engine and engine.stopped):
            failure = "it wrote no event log"
        if not failure and eve.rules == 0:
            failure = "it had no rules to alert on (run `sentinel ids-update`)"
        # An alert proves that the engine worked. Without one only its own counters tell
        # a quiet network from an engine that looked at nothing.
        title, doubt = f"IDS coverage: {eve.total} alert(s)", ""
        if not failure and not eve.total:
            if eve.packets is None:
                title, doubt = "IDS coverage unknown", "the engine did not say what it inspected"
            elif eve.packets == 0:
                title, doubt = "IDS saw no traffic", "no packet reached the engine"
        seconds = round(engine.seconds) if engine is not None else None
        ctx.log.info("ids_monitor: %d alert(s) from %d host(s)%s%s", result.alerts,
                     len(result.hosts),
                     f", {eve.packets} packet(s) inspected" if eve.packets is not None else "",
                     f" in {seconds} s" if seconds is not None else "")
        record_coverage(
            ctx.store, "suricata", ok=not (failure or doubt), failure=failure, seconds=seconds,
            startup_seconds=round(engine.startup_seconds) if engine is not None else None,
            packets=eve.packets, packets_lost=eve.packets_lost, rules=eve.rules,
            alerts=eve.total, alerts_reported=result.alerts - result.own,
            own_alerts=result.own, alerts_dropped=eve.dropped)
        if failure:
            ctx.log.error("ids_monitor: suricata failed: %s", failure)
            ctx.store.add_finding(
                module=mod, type="module_error", severity=Severity.LOW,
                target="(ids_monitor)", title="IDS incomplete: Suricata failed",
                detail=f"Suricata did not do its work: {failure}. The absence of alerts "
                       "in this run does not mean there was nothing to alert on.",
                tags=["ids", "suricata", "error"])
            return
        parts = []
        if seconds is not None:
            parts.append(f"traffic inspected for {seconds} s" if live
                         else f"a saved capture inspected in {seconds} s")
        for text, n in (("{n} packet(s)", eve.packets), ("{n} rule(s) loaded", eve.rules),
                        ("{n} packet(s) lost before inspection", eve.packets_lost or None)):
            if n is not None:
                parts.append(text.format(n=n))
        parts.append(f"{eve.total} alert(s)")
        if result.own:
            parts.append(f"{result.own} of them set off by this appliance's own traffic "
                         "and not listed")
        if eve.dropped:
            parts.append(f"only the first {len(eve.alerts)} alerts were read (ids_max_records)")
        if doubt:
            parts.append(f"{doubt}, so this says nothing about the network")
        ctx.store.add_finding(
            module=mod, type="module_status", severity=Severity.INFO,
            target="(ids_monitor)", title=title,
            detail="Suricata: " + "; ".join(parts) + ".",
            tags=["ids", "suricata", "summary"])

    @staticmethod
    def _fact(kb, kind, attrs, mod, conf) -> None:
        try:
            kb.add_fact(kind, {k: v for k, v in attrs.items() if v not in (None, "")},
                        source_module=mod, confidence=conf)
        except Exception:  # noqa: BLE001
            pass

    def _skip(self, ctx, reason: str) -> None:
        ctx.log.info("ids_monitor: skipped — %s", reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target="(ids_monitor)", title="IDS monitor skipped",
            detail=f"skipped: {reason}", tags=["ids", "suricata", "skipped"])

    def _make_logdir(self, config) -> Path:
        base = Path(getattr(config, "root", ".")) / "data" / "state" / "suricata-run"
        try:
            base.mkdir(parents=True, exist_ok=True)
        except Exception:  # noqa: BLE001
            base = Path(getattr(config, "captures_dir", "."))
            base.mkdir(parents=True, exist_ok=True)
        d = base / f"run-{int(time.time()*1000)}-{os.getpid()}"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _cleanup(self, logdir: Path) -> None:
        try:
            shutil.rmtree(logdir, ignore_errors=True)
        except Exception:  # noqa: BLE001
            pass
