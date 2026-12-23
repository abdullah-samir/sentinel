# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.passive_intel — Zeek passive network intelligence (Scan Engine v3, S1).

PASSIVE / observe-only: runs Zeek either against a pcap (``zeek -r``) or bounded
live on the DEFAULT interface read-only (``zeek -i`` with ``LogAscii::use_json=T``,
SIGINT-stopped after a capped duration). It NEVER transmits, probes, or
reconfigures the interface, and never claims monitor mode. The JSON logs are
parsed by :mod:`core.zeek` into host/service/web_app/tls_cert facts +
findings/observations that feed the existing KB → correlation → report pipeline.

Scope: only hosts inside the run's boundary are recorded (``passive_intel_scope``,
else the run's scope or target; with neither, private addresses only). What was seen
outside it is counted, not listed. Every host/service fact also carries ``in_scope``
(from ``passive_intel_scope`` alone; empty = nothing is marked), and active follow-ups
remain gated by the P1 scope-lock. Offline vuln_match may still match a
software-version service fact (no probing).

A host this module saw first gets ``discovered_by=["passive"]``; what an active scan
already established about a host or port is never overwritten. Every run ends with a
coverage note (how long Zeek listened, what it saw, what was ignored), and an engine
that failed is reported as failed, never as a quiet network.

The subprocess layer (`_run_zeek`) is a module-level function so tests inject
fixture logs without executing Zeek. Spool/logs live on the ROOT filesystem (not
/tmp) and are cleaned up on success AND error.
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
from core.registry import register
from core.schema import Severity
from core.scope import connected_networks, sensor_filter
from core.sensor import EngineRun, record_coverage, run_engine
from core.zeek import load_zeek_logs, parse_zeek_logs, zeek_scripts


def _zeek_path(config) -> str:
    return (getattr(config, "zeek_path", "") or "zeek").strip() or "zeek"


def _capture_permitted(binary: str) -> Tuple[bool, str]:
    """Whether live capture is permitted: root, or cap_net_raw on the zeek
    binary with NoNewPrivileges not in force. (pcap-analyze mode needs no
    capture permission and is handled earlier.) Returns the most specific
    reason on failure. Module-level + binary-arg so tests can monkeypatch the
    capability inputs without depending on the test host."""
    if os.geteuid() == 0:
        return (True, "")
    if has_cap_net_raw(binary):
        if no_new_privs():
            return (False, "cap_net_raw set but NoNewPrivileges blocks it — remove "
                           "NoNewPrivileges from the service unit, or run with a pcap or as root")
        return (True, "")
    return (False, "needs root or cap_net_raw on the zeek binary "
                   "(use a pcap, or `setcap cap_net_raw,cap_net_admin+eip` the binary)")


def _default_iface(config) -> Optional[str]:
    pin = (getattr(config, "passive_intel_interface", "") or "").strip()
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
    """A pcap to read instead of live capture: explicit config, else a prior
    capture step's handoff (store scratch)."""
    cfg = ctx.config
    explicit = (getattr(cfg, "passive_intel_pcap", "") or "").strip()
    if explicit:
        return explicit
    for key in ("zeek.pcap", "capture.pcap"):
        v = ctx.store.get(key)
        if v:
            return str(v)
    return ""


def _run_zeek(args: List[str], cwd: Path, *, timeout: int, live: bool,
              should_stop=None) -> Optional[EngineRun]:
    """Execute zeek in ``cwd`` so its logs land there. Live: listen for ``timeout``
    seconds counted from the moment Zeek has the interface open, then SIGINT (Zeek
    flushes its logs on it). ``-r``: a bounded run to completion. Module-level so tests
    can monkeypatch it to drop fixture logs into ``cwd`` without running Zeek (returning
    None = nothing known about the run). Never raises; partial logs are still parsed."""
    return run_engine(args, cwd, seconds=timeout, live=live, ready=r"listening on \S",
                      ready_limit=60, should_stop=should_stop)


@register
class PassiveIntel(Module):
    manifest = Manifest(
        name="blue.passive_intel",
        category="blue",
        title="Passive intel (Zeek)",
        description="Passive Zeek network intelligence from a live capture or pcap",
        requires_tools=["zeek"],
        provides=["passive_intel"],
        produces=["host", "service", "web_app", "tls_cert", "observation"],
        offensive=False,
        phase="S1",
        display="Passive intel (Zeek)",
    )

    def is_available(self, ctx) -> Tuple[bool, str]:
        binary = _zeek_path(ctx.config)
        if which(binary) is None:
            return (False, "zeek not installed")
        if _pcap_path(ctx):
            return (True, "")                # reading a pcap needs no capture privilege
        if _default_iface(ctx.config) is None:
            return (False, "no capture interface")
        return _capture_permitted(binary)

    # --- scope ------------------------------------------------------------
    def _scope(self, ctx) -> List[str]:
        raw = getattr(ctx.config, "passive_intel_scope", "") or ""
        if isinstance(raw, (list, tuple)):
            return [str(x).strip() for x in raw if str(x).strip()]
        return [p.strip() for p in str(raw).replace(",", " ").split() if p.strip()]

    # --- run --------------------------------------------------------------
    def run(self, ctx) -> None:
        cfg = ctx.config
        zeek = _zeek_path(cfg)
        pcap = _pcap_path(ctx)
        duration = max(1, int(getattr(cfg, "passive_intel_duration_seconds", 60) or 60))
        max_records = int(getattr(cfg, "passive_intel_max_records_per_log", 5000) or 5000)

        logdir = self._make_logdir(cfg)
        live = not pcap
        if live:
            iface = _default_iface(cfg)
            if not iface:
                self._skip(ctx, "no capture interface")
                self._cleanup(logdir)
                return
            source = f"Zeek listened on {iface}"
            args = [zeek, "-C", "-i", iface, "LogAscii::use_json=T"]
            ctx.log.info("passive_intel: live zeek on %s for <=%ds", iface, duration)
        else:
            p = Path(pcap)
            if not p.exists():
                self._skip(ctx, f"pcap not found: {pcap}")
                self._cleanup(logdir)
                return
            source = "Zeek read a saved capture"
            args = [zeek, "-C", "-r", str(p), "LogAscii::use_json=T"]
            ctx.log.info("passive_intel: reading pcap %s", pcap)

        args += zeek_scripts(zeek)

        try:
            engine = _run_zeek(args, logdir, timeout=duration, live=live,
                               should_stop=getattr(ctx, "should_stop", None))
            logs = load_zeek_logs(logdir, max_records=max_records)
            result = parse_zeek_logs(
                logs, scope=self._scope(ctx), max_records=max_records,
                hosts=sensor_filter(ctx, ",".join(self._scope(ctx))),
                networks=connected_networks())
            self._emit(ctx, result)
            # No log at all is normal for a silent network or an empty pcap, but only
            # if Zeek is known to have been listening or to have read the file.
            worked = bool(logs) or (engine is not None and
                                    (engine.ready or engine.stopped or not live))
            self._report_coverage(ctx, engine, result, source, worked)
        except Exception as e:  # noqa: BLE001 — a passive pass must never crash a run
            ctx.log.error("passive_intel failed: %s", e)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_error", severity=Severity.LOW,
                target="(passive_intel)", title="Passive intel failed",
                detail=str(e), tags=["passive", "zeek", "error"])
        finally:
            self._cleanup(logdir)            # guaranteed on success AND error

    # --- emit facts + findings -------------------------------------------
    def _emit(self, ctx, result) -> None:
        kb = getattr(ctx, "kb", None)
        mod = self.manifest.name
        known = {a.ip: a for a in ctx.store.assets()}

        for h in result.hosts:
            self._record_host(ctx, h, known.get(h["ip"]), result)
            if kb is not None:
                attrs = {"ip": h["ip"], "in_scope": bool(h.get("in_scope")),
                         "observed": "passive"}
                for key in ("mac", "hostname"):
                    if h.get(key):
                        attrs[key] = h[key]
                self._fact(kb, "host", attrs, mod, 0.7)

        for s in result.services:
            if kb is not None:
                attrs = {k: v for k, v in {
                    "host": s["host"], "port": s["port"], "proto": s.get("proto", "tcp"),
                    "name": s.get("name", ""), "product": s.get("product", ""),
                    "version": s.get("version", ""),
                    "in_scope": bool(s.get("in_scope")), "observed": "passive",
                }.items() if v not in (None, "")}
                conf = 0.6 if s.get("product") else 0.5
                self._fact(kb, "service", attrs, mod, conf)

        for w in result.web_apps:
            if kb is not None:
                self._fact(kb, "web_app", {
                    "host": w["host"], "port": w["port"], "path": w.get("path", "/"),
                    "server": w.get("server", ""), "status": w.get("status", ""),
                    "observed": "passive"}, mod, 0.6)

        for t in result.tls_certs:
            # Whoever reads this fact takes the port for a TCP one and connects to it.
            if kb is not None and t.get("proto") != "udp":
                self._fact(kb, "tls_cert", {
                    "host": t["host"], "port": t["port"], "version": t.get("version", ""),
                    "subject": t.get("subject", ""), "issuer": t.get("issuer", ""),
                    "server_name": t.get("server_name", ""),
                    "validation_status": t.get("validation_status", ""),
                    "san": t.get("san", []), "not_after": t.get("not_after", ""),
                    "observed": "passive"}, mod, 0.6)

        for f in result.findings:
            ctx.store.add_finding(
                module=mod, type=f["type"], severity=f.get("severity", "info"),
                target=f.get("target", ""), title=f.get("title", ""),
                detail=f.get("detail", ""), evidence=f.get("evidence", ""),
                tags=list(f.get("tags") or []))
            if kb is not None:
                self._fact(kb, "observation", {
                    "type": f["type"], "hash": f"{f.get('target', '')}:{f.get('title', '')}",
                    "severity": f.get("severity", "info"), "target": f.get("target", ""),
                    "observed": "passive"}, mod, 0.5)

        for o in result.observations:
            ctx.store.add_finding(
                module=mod, type=o["type"], severity=Severity.INFO,
                target=o.get("target", ""), title=o.get("title", ""),
                detail=o.get("detail", ""), evidence=o.get("evidence", ""),
                tags=list(o.get("tags") or []))

    def _record_host(self, ctx, h: dict, known, result) -> None:
        """Add one heard host to the inventory. Traffic fills gaps; it never replaces
        what is already recorded about the host (``known``)."""
        ip = h["ip"]
        passive = {"names": h.get("names") or [], "mac": h.get("mac", ""),
                   "dhcp_vendor_class": h.get("dhcp_vendor_class", "")}
        fields: dict = {
            "alive": True,
            "extra": {"in_scope": h.get("in_scope", False),
                      "passive": {k: v for k, v in passive.items() if v}},
        }
        if known is None:
            fields["discovered_by"] = [PASSIVE]
        for key in ("mac", "hostname"):
            if h.get(key) and not getattr(known, key, ""):
                fields[key] = h[key]

        had = {(str(p.get("port")), p.get("proto") or "tcp"): p
               for p in getattr(known, "ports", None) or [] if isinstance(p, dict)}
        ports = []
        for s in result.services:
            if s["host"] != ip:
                continue
            before = had.get((str(s["port"]), s["proto"]), {})
            port = {"port": s["port"], "proto": s["proto"], "state": "open",
                    "service": s.get("name", ""), "product": s.get("product", ""),
                    "version": s.get("version", "")}
            if before.get("product"):          # a version belongs to its own product
                port["version"] = ""
            ports.append({k: v for k, v in port.items()
                          if k in ("port", "proto") or (v and not before.get(k))})
        if known is None or any((str(p["port"]), p["proto"]) not in had for p in ports):
            fields["extra"]["observed_by"] = "passive_intel"
        if ports:
            fields["ports"] = ports
            fields["open_ports"] = [p["port"] for p in ports]

        if not getattr(known, "http", None):
            server = next((w["server"] for w in result.web_apps
                           if w["host"] == ip and w.get("server")), "")
            if server:
                fields["http"] = {"server": server}
        if not getattr(known, "tls", None):
            cert = next((t for t in result.tls_certs
                         if t["host"] == ip and t.get("subject")), None)
            if cert:
                fields["tls"] = {k: v for k, v in {
                    "subject": cert["subject"], "issuer": cert.get("issuer", ""),
                    "not_valid_after": cert.get("not_after", "")}.items() if v}
        ctx.store.add_asset(ip=ip, **fields)

    _IGNORED_TEXT = {
        "own-address": "{n} address(es) of this appliance",
        "not-a-host": "{n} broadcast/multicast address(es)",
        "out-of-scope": "{n} address(es) outside the scope",
        "not-open": "{n} contacted port(s) that were not open",
        "client-port": "{n} client-side port(s)",
        "findings": "{n} notice(s) about traffic outside the scope or our own",
    }

    def _report_coverage(self, ctx, engine: Optional[EngineRun], result, source: str,
                         worked: bool) -> None:
        """Say what this pass could and could not see. ``engine`` None = nothing is
        known about how Zeek ran."""
        mod = self.manifest.name
        failure = engine.describe() if engine is not None else ""
        if not failure and not worked:
            failure = "it wrote no logs"
        seconds = round(engine.seconds) if engine is not None else None
        ctx.log.info("passive_intel: %d host(s), %d service(s), %d finding(s) from %d "
                     "connection(s)%s", len(result.hosts), len(result.services),
                     len(result.findings), result.connections,
                     f" in {seconds} s" if seconds is not None else "")
        heard = bool(result.connections or result.hosts)
        record_coverage(
            ctx.store, "zeek", ok=heard and not failure, failure=failure, seconds=seconds,
            connections=result.connections, hosts=len(result.hosts),
            services=len(result.services), ignored=dict(result.ignored),
            capped=list(result.capped))
        if failure:
            ctx.log.error("passive_intel: zeek failed: %s", failure)
            ctx.store.add_finding(
                module=mod, type="module_error", severity=Severity.LOW,
                target="(passive_intel)", title="Passive intel incomplete: Zeek failed",
                detail=f"Zeek did not finish normally: {failure}. The passive results of "
                       "this run are partial at best; an empty list does not mean the "
                       "network was quiet.",
                tags=["passive", "zeek", "error"])
            return
        if result.capped:
            ctx.log.warning("passive_intel: record cap reached in %s; the rest was not read",
                            ", ".join(result.capped))
        parts = [source + (f" ({seconds} s)" if seconds is not None else ""),
                 f"{result.connections} connection(s), {len(result.hosts)} host(s) heard, "
                 f"{len(result.services)} answered service(s)"]
        ignored = [text.format(n=result.ignored[k])
                   for k, text in self._IGNORED_TEXT.items() if result.ignored.get(k)]
        if ignored:
            parts.append("not listed: " + ", ".join(ignored))
        if result.capped:
            parts.append("only the first records were read of: " + ", ".join(result.capped))
        title = (f"Passive intel: {len(result.hosts)} host(s) heard" if heard
                 else "Passive intel: no traffic heard")
        ctx.store.add_finding(
            module=mod, type="module_status", severity=Severity.INFO,
            target="(passive_intel)", title=title, detail="; ".join(parts) + ".",
            tags=["passive", "zeek", "summary"])

    @staticmethod
    def _fact(kb, kind, attrs, mod, conf) -> None:
        try:
            kb.add_fact(kind, attrs, source_module=mod, confidence=conf)
        except Exception:  # noqa: BLE001 — a KB hiccup can't break the pass
            pass

    # --- helpers ----------------------------------------------------------
    def _skip(self, ctx, reason: str) -> None:
        ctx.log.info("passive_intel: skipped — %s", reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target="(passive_intel)", title="Passive intel skipped",
            detail=f"skipped: {reason}", tags=["passive", "zeek", "skipped"])

    def _make_logdir(self, config) -> Path:
        base = Path(getattr(config, "root", ".")) / "data" / "state" / "zeek"
        rid = "run"
        try:
            base.mkdir(parents=True, exist_ok=True)
        except Exception:  # noqa: BLE001
            base = Path(getattr(config, "captures_dir", "."))
            base.mkdir(parents=True, exist_ok=True)
        d = base / f"{rid}-{int(time.time()*1000)}-{os.getpid()}"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _cleanup(self, logdir: Path) -> None:
        try:
            shutil.rmtree(logdir, ignore_errors=True)
        except Exception:  # noqa: BLE001
            pass

