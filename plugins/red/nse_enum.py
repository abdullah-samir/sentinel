# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""red.nse_enum — service-type NSE deep enumeration (Scan Engine v4, Phase E3).

For each IN-SCOPE service fact, maps the service type to a curated set of Nmap
Scripting Engine scripts (safe/default/discovery/vuln categories only) and runs
them against that host:port, turning the script output into observation facts +
findings. The run's ``nse_categories`` selects which categories are offered;
any intrusive script (e.g. http-enum, smb-vuln-*) is withheld unless the EXISTING
offensive gate is open (authorized_lab AND SENTINEL_AUTHORIZED=1).

Triggered by ``service`` facts under the ``nse`` enrichment category (deep/
paranoid profiles, or an explicit launcher toggle), scope-locked fail-closed,
bounded (nse_max_targets / nse_max_scripts / nse_timeout_seconds), and
failure-isolated — a script/nmap error never crashes the run. Does NOT rewrite
recon: it is a separate, additive module. is_available() gates on the nmap
binary. The subprocess layer (``_exec``) is module-level so tests inject canned
nmap XML with zero network.
"""
from __future__ import annotations

import logging
import os
import subprocess
from shutil import which
from typing import List, Optional, Tuple

from core.gating import offensive_gate_ok
from core.module import Manifest, Module
from core.nse import (extra_categories, parse_nmap_xml, script_is_vuln,
                      select_scripts)
from core.registry import register
from core.schema import Severity

log = logging.getLogger("sentinel.red.nse_enum")

_DEFAULT_CATEGORIES = frozenset({"safe", "default"})


def _gate_ok(ctx) -> bool:
    """The shared offensive gate (see core.gating): governs intrusive NSE scripts
    only. Open under the max/full_spectrum profile in scope — without this,
    full_spectrum logged 'gate closed' and withheld all intrusive NSE."""
    return offensive_gate_ok(ctx)


def _exec(args: List[str], *, timeout: int) -> Tuple[int, str]:
    """Run nmap, return (rc, stdout XML). Module-level so tests monkeypatch it to
    serve canned XML. Never raises (timeout/error -> rc 1, empty output)."""
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                           check=False)
        return p.returncode, p.stdout or ""
    except Exception:  # noqa: BLE001
        return 1, ""


def _bin(config) -> str:
    return (getattr(config, "nmap_path", "") or "nmap").strip() or "nmap"


def run_nse(host: str, port: Optional[int], scripts: List[str], config) -> str:
    """Invoke nmap with the selected scripts against host:port; return XML stdout.
    Explicit arg list, never shell=True. -Pn (host already known live)."""
    timeout = int(getattr(config, "nse_timeout_seconds", 120) or 120)
    args = [_bin(config), "-Pn", "-oX", "-", "--script", ",".join(scripts)]
    if port not in (None, ""):
        args += ["-p", str(int(port))]
    args.append(host)
    rc, out = _exec(args, timeout=timeout + 20)
    return out


@register
class NseEnum(Module):
    manifest = Manifest(
        name="red.nse_enum", category="red",
        title="NSE deep enumeration",
        description="Service-type -> curated Nmap NSE scripts (safe/default/"
                    "discovery/vuln); intrusive gated; scope-locked fail-closed.",
        requires_tools=["nmap"],
        consumes=["service"], provides=["nse_enum"],
        produces=["observation"],
        offensive=False, phase="E3", display="NSE deep enumeration")

    def is_available(self, ctx) -> Tuple[bool, str]:
        return (which(_bin(ctx.config)) is not None, "nmap not installed")

    # --- categories for this run -----------------------------------------
    def _categories(self, ctx) -> frozenset:
        enr = getattr(ctx, "enrichment", None)
        cats = getattr(enr, "nse_categories", None)
        return frozenset(cats) if cats else _DEFAULT_CATEGORIES

    # --- target resolution (scope-locked) --------------------------------
    def _targets(self, ctx) -> List[Tuple[str, Optional[int], str]]:
        trig = getattr(ctx, "trigger", None)
        if trig:
            # scope-lock already gated this task against the launch target.
            port = trig.get("port")
            opts = trig.get("options") or {}
            name = str(opts.get("service", "") or "") if isinstance(opts, dict) else ""
            host = (ctx.target or "").strip()
            if not host:
                return []
            if not name:                      # resolve the service name from the KB
                kb = getattr(ctx, "kb", None)
                if kb is not None and port not in (None, ""):
                    for f in kb.get_facts("service", host=host, port=port):
                        name = str(f.attributes.get("name", "") or "")
                        break
            return [] if self._drop_target(host, port, name) else [(host, port, name)]

        kb = getattr(ctx, "kb", None)
        out: List[Tuple[str, Optional[int], str]] = []
        seen = set()
        if kb is not None:
            for f in kb.get_facts("service"):
                a = f.attributes
                host = str(a.get("host", "") or "")
                port = a.get("port")
                if not host:
                    continue
                if not self._host_allowed(ctx, host, a):
                    continue
                name = str(a.get("name", "") or "")
                if self._drop_target(host, port, name):
                    continue
                k = (host, str(port))
                if k in seen:
                    continue
                seen.add(k)
                out.append((host, port, name))
        return out

    _EPHEMERAL_FLOOR = 32768          # Linux default ip_local_port_range floor

    def _drop_target(self, host: str, port, name: str) -> bool:
        """True if (host, port, name) must NOT be NSE-enumerated:
        - host is the appliance itself (never enumerate our own sockets), or
        - an UNNAMED ephemeral port (>= 32768): a transient client socket with no
          service name maps to no curated scripts, so only noisy host-level category
          scripts (dns-brute/dns-blacklist) would run. A NAMED high port (e.g. Plex
          32400) still carries a name and is kept, so no real service is dropped."""
        try:
            from core.scope import local_ips
            if host in local_ips():
                return True
        except Exception:  # noqa: BLE001
            pass
        if not (name or "").strip():
            try:
                if port is not None and int(port) >= self._EPHEMERAL_FLOOR:
                    return True
            except (TypeError, ValueError):
                pass
        return False

    def _host_allowed(self, ctx, host: str, attrs: dict) -> bool:
        from core.triggers import scope_lock_ok
        ok, _ = scope_lock_ok(host, (ctx.target or "").strip())
        return ok or bool(attrs.get("in_scope"))

    # --- run --------------------------------------------------------------
    def run(self, ctx) -> None:
        cfg = ctx.config
        triggered = bool(getattr(ctx, "trigger", None))
        if not bool(getattr(cfg, "nse_enum_enabled", True)):
            if not triggered:
                self._skip(ctx, "nse_enum disabled (nse_enum_enabled=false)")
            return
        if which(_bin(cfg)) is None:
            if not triggered:
                self._skip(ctx, "nmap not installed")
            return

        cats = self._categories(ctx)
        gate = _gate_ok(ctx)
        targets = self._targets(ctx)
        if not targets:
            if not triggered:
                self._skip(ctx, "no in-scope service to enumerate")
            return
        max_targets = int(getattr(cfg, "nse_max_targets", 200) or 200)
        if len(targets) > max_targets:
            ctx.log.info("nse_enum: capping %d targets to nse_max_targets=%d",
                         len(targets), max_targets)
            targets = targets[:max_targets]
        max_scripts = int(getattr(cfg, "nse_max_scripts", 20) or 20)

        # The extra (non-curated) categories the run enabled — exploit/dos/brute/
        # fuzzer/auth/… — run as raw `nmap --script <category>` tokens, gated. They
        # are the same for every target this run, so compute them once.
        extra = extra_categories(cats, gate_ok=gate)

        n_findings = 0
        for host, port, name in targets:
            scripts = select_scripts(name, port, cats, gate_ok=gate)   # curated, vetted
            if len(scripts) > max_scripts:
                scripts = scripts[:max_scripts]
            spec = scripts + extra                     # mixed script-ids + categories
            if not spec:
                continue
            try:
                xml = run_nse(host, port, spec, cfg)
                n_findings += self._emit(ctx, host, port, spec, xml)
            except Exception as e:  # noqa: BLE001 — never crash the run
                ctx.log.error("nse_enum: %s:%s failed: %s", host, port, e)
                ctx.store.add_finding(
                    module=self.manifest.name, type="module_error",
                    severity=Severity.LOW, target=host,
                    title="NSE enumeration failed",
                    detail=str(e), tags=["nse", "error"])
        if not gate:
            ctx.log.info("nse_enum: intrusive scripts excluded (gate closed)")
        ctx.log.info("nse_enum: %d target(s) -> %d finding(s)", len(targets), n_findings)

    def _emit(self, ctx, host, port, scripts, xml) -> int:
        n = 0
        for r in parse_nmap_xml(xml):
            if not r.script_id or not r.output:
                continue
            vuln = script_is_vuln(r.script_id)
            sev = Severity.LOW if vuln else Severity.INFO
            rport = r.port if r.port is not None else port
            self._fact(ctx, {
                "host": host, "port": rport, "type": "nse_script",
                "script": r.script_id, "hash": f"{host}:{rport}:{r.script_id}"}, 0.6)
            if self._dup(ctx, host, rport, r.script_id):
                continue
            ctx.store.add_finding(
                module=self.manifest.name,
                type="nse_vuln" if vuln else "nse_info",
                severity=sev, target=host,
                title=f"NSE {r.script_id} on {host}"
                      + (f":{rport}" if rport not in (None, "") else ""),
                detail=(r.output or "")[:1500],
                evidence=f"nmap --script {r.script_id}",
                tags=["nse", r.script_id] + (["vuln"] if vuln else [])
                     + ([f"port:{rport}"] if rport not in (None, "") else []))
            n += 1
        return n

    # --- helpers ----------------------------------------------------------
    def _fact(self, ctx, attrs, conf) -> None:
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return
        try:
            kb.add_fact("observation", {k: v for k, v in attrs.items() if v not in (None, "")},
                        source_module=self.manifest.name, confidence=conf)
        except Exception:  # noqa: BLE001
            pass

    def _dup(self, ctx, host, port, script_id) -> bool:
        for f in ctx.store.findings():
            if (f.target == host and script_id in (f.tags or [])
                    and (port in (None, "") or f"port:{port}" in (f.tags or []))):
                return True
        return False

    def _skip(self, ctx, reason: str) -> None:
        ctx.log.info("nse_enum: skipped — %s", reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target=(ctx.target or "(none)"), title="NSE enumeration skipped",
            detail=f"skipped: {reason}", tags=["nse", "skipped"])
