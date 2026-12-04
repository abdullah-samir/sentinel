# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.passive_intel — Zeek passive network intelligence (Scan Engine v3, S1).

PASSIVE / observe-only: runs Zeek either against a pcap (``zeek -r``) or bounded
live on the DEFAULT interface read-only (``zeek -i`` with ``LogAscii::use_json=T``,
SIGINT-stopped after a capped duration). It NEVER transmits, probes, or
reconfigures the interface, and never claims monitor mode. The JSON logs are
parsed by :mod:`core.zeek` into host/service/web_app/tls_cert facts +
findings/observations that feed the existing KB → correlation → report pipeline.

Scope: every emitted host/service fact carries ``in_scope`` (from
``passive_intel_scope``; empty = nothing in scope). Active follow-ups remain
gated by the P1 scope-lock on the run's launch target, so a passively-observed
out-of-scope host is never actively probed. Offline vuln_match may still match a
software-version service fact (no probing).

The subprocess layer (`_run_zeek`) is a module-level function so tests inject
fixture logs without executing Zeek. Spool/logs live on the ROOT filesystem (not
/tmp) and are cleaned up on success AND error.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path
from shutil import which
from typing import List, Optional, Tuple

from core.caps import has_cap_net_raw, no_new_privs
from core.module import Module, Manifest
from core.registry import register
from core.schema import Severity
from core.zeek import load_zeek_logs, parse_zeek_logs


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


def _run_zeek(args: List[str], cwd: Path, *, timeout: int,
              live: bool) -> None:
    """Execute zeek in ``cwd`` so its logs land there. For live capture, stop
    with SIGINT after ``timeout`` (Zeek flushes logs on SIGINT); for ``-r`` use a
    bounded blocking run. Module-level so tests can monkeypatch it to drop
    fixture logs into ``cwd`` without running Zeek. Never raises for a non-zero
    exit — partial logs are still parsed."""
    if not live:
        subprocess.run(args, cwd=str(cwd), capture_output=True, text=True,
                       timeout=timeout + 15, check=False)
        return
    proc = subprocess.Popen(args, cwd=str(cwd), stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.send_signal(signal.SIGINT)      # clean stop; Zeek writes final logs
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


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
            args = [zeek, "-C", "-i", iface, "LogAscii::use_json=T"]
            ctx.log.info("passive_intel: live zeek on %s for <=%ds", iface, duration)
        else:
            p = Path(pcap)
            if not p.exists():
                self._skip(ctx, f"pcap not found: {pcap}")
                self._cleanup(logdir)
                return
            args = [zeek, "-C", "-r", str(p), "LogAscii::use_json=T"]
            ctx.log.info("passive_intel: reading pcap %s", pcap)

        try:
            _run_zeek(args, logdir, timeout=duration, live=live)
            logs = load_zeek_logs(logdir, max_records=max_records)
            result = parse_zeek_logs(logs, scope=self._scope(ctx),
                                     max_records=max_records)
            self._emit(ctx, result)
            ctx.log.info("passive_intel: %d host(s), %d service(s), %d finding(s)",
                         len(result.hosts), len(result.services), len(result.findings))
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

        for h in result.hosts:
            ctx.store.add_asset(ip=h["ip"], alive=True,
                                hostname=h.get("hostname", ""),
                                extra={"in_scope": h.get("in_scope", False),
                                       "observed_by": "passive_intel"})
            if kb is not None:
                attrs = {"ip": h["ip"], "in_scope": bool(h.get("in_scope")),
                         "observed": "passive"}
                if h.get("hostname"):
                    attrs["hostname"] = h["hostname"]
                self._fact(kb, "host", attrs, mod, 0.7)

        # Enrich assets with per-port detail so vuln_match/detect can read ports.
        ports_by_host: dict = {}
        for s in result.services:
            pd = {"port": s["port"], "proto": s.get("proto", "tcp"),
                  "state": "open", "service": s.get("name", "")}
            if s.get("product"):
                pd["product"] = s["product"]
            if s.get("version"):
                pd["version"] = s["version"]
            ports_by_host.setdefault(s["host"], []).append(pd)
            if kb is not None:
                attrs = {k: v for k, v in {
                    "host": s["host"], "port": s["port"], "proto": s.get("proto", "tcp"),
                    "name": s.get("name", ""), "product": s.get("product", ""),
                    "version": s.get("version", ""),
                    "in_scope": bool(s.get("in_scope")), "observed": "passive",
                }.items() if v not in (None, "")}
                conf = 0.6 if s.get("product") else 0.5
                self._fact(kb, "service", attrs, mod, conf)
        for ip, pds in ports_by_host.items():
            ctx.store.add_asset(ip=ip, alive=True,
                                open_ports=[int(_num(p["port"])) for p in pds
                                            if _num(p["port"])],
                                ports=pds)

        for w in result.web_apps:
            if kb is not None:
                self._fact(kb, "web_app", {
                    "host": w["host"], "port": w["port"], "path": w.get("path", "/"),
                    "server": w.get("server", ""), "status": w.get("status", ""),
                    "observed": "passive"}, mod, 0.6)

        for t in result.tls_certs:
            if kb is not None:
                self._fact(kb, "tls_cert", {
                    "host": t["host"], "port": t["port"], "version": t.get("version", ""),
                    "subject": t.get("subject", ""), "issuer": t.get("issuer", ""),
                    "server_name": t.get("server_name", ""),
                    "validation_status": t.get("validation_status", ""),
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


def _num(p):
    try:
        return int(p)
    except (TypeError, ValueError):
        return 0
