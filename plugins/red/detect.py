# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""red.detect — run read-only detection templates against discovered services.

Fired by the P1 trigger engine from `service` facts (host + port + tags), or run
standalone, where it reads `service` facts for the run target from ``ctx.kb`` and
probes those. It never port-scans — finding ports is recon's job — so with no
port option and no services in the KB it skips-with-reason.

DEFENSIVE / READ-ONLY: detection is fingerprint / misconfiguration / exposure
only (see ``detections/``). It uses the normal network stack over the default
route (like capture), so it claims NO interface. Templates marked intrusive:true
are refused unless the EXISTING offensive gate passes; the curated set is all
non-intrusive, so normal runs need no gate. Sequential, bounded, failure-isolated.
"""
from __future__ import annotations

import logging
import os
from typing import List, Optional, Tuple

from core.gating import offensive_gate_ok
from core.detect.loader import load_from_config
from core.detect.runner import DetectRunner
from core.detect.transport import RealTransport
from core.module import Manifest, Module
from core.registry import register
from core.schema import Severity

log = logging.getLogger("sentinel.red.detect")


def build_transport(config):
    """Construct the live transport. Module-level so tests can monkeypatch it to
    inject a FakeTransport (zero real network)."""
    return RealTransport()


def _gate_ok(ctx) -> bool:
    """The shared offensive gate for intrusive templates (see core.gating): lab
    authorized AND (explicit per-run flag OR in-scope auto-authorization under the
    max/full_spectrum profile)."""
    return offensive_gate_ok(ctx)


@register
class Detect(Module):
    manifest = Manifest(
        name="red.detect", category="red", title="Template detection",
        description="Run read-only detection templates (TLS/HTTP/TCP fingerprint, "
                    "misconfiguration, exposure) against discovered services.",
        consumes=["service"], produces=["web_app", "tls_cert", "observation"],
        offensive=False, phase="2", display="Detection engine")

    def is_available(self, ctx) -> Tuple[bool, str]:
        try:
            import httpx  # noqa: F401
        except Exception:  # noqa: BLE001
            return (False, "httpx not installed (pip install httpx)")
        return (True, "")

    # --- target resolution ------------------------------------------------
    def _targets(self, ctx) -> List[Tuple[str, Optional[int], str]]:
        """(host, port, service) tuples to probe.

        Triggered: the trigger supplies host (ctx.target) + port (+ optional
        service hint in options). Standalone: read `service` facts for this run
        from ctx.kb."""
        trig = getattr(ctx, "trigger", None)
        if trig:
            port = trig.get("port")
            service = ""
            opts = trig.get("options") or {}
            if isinstance(opts, dict):
                service = str(opts.get("service", "") or "")
            if port is None:
                return []
            return [((ctx.target or "").strip(), port, service)]
        # standalone: services discovered by recon, from the KB
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return []
        out: List[Tuple[str, Optional[int], str]] = []
        for f in kb.get_facts("service"):
            a = f.attributes
            host = str(a.get("host", "") or "")
            if not host:
                continue
            if not self._host_allowed(ctx, host, a):
                continue        # never ACTIVELY probe an out-of-scope host (e.g. one
                                # a passive sensor merely observed outside the subnet)
            out.append((host, a.get("port"), str(a.get("name", "") or "")))
        return out

    def _host_allowed(self, ctx, host: str, attrs: dict) -> bool:
        """Probe only in-scope hosts. A host inside the launch target passes; a
        passively-observed host passes only if a sensor marked it in_scope."""
        from core.triggers import scope_lock_ok
        ok, _ = scope_lock_ok(host, (ctx.target or "").strip())
        if ok:
            return True
        return bool(attrs.get("in_scope"))

    # --- run --------------------------------------------------------------
    def run(self, ctx) -> None:
        templates = load_from_config(ctx.config)
        if not templates:
            ctx.store.add_finding(
                module=self.manifest.name, type="skipped", severity=Severity.INFO,
                target=ctx.target or "(none)", title="Detection skipped (no templates)",
                detail="skipped: no detection templates found under "
                       f"{getattr(ctx.config, 'detect_templates_dir', 'detections')!r}",
                tags=["detect", "skipped"])
            return

        targets = self._targets(ctx)
        if not targets:
            ctx.store.add_finding(
                module=self.manifest.name, type="skipped", severity=Severity.INFO,
                target=ctx.target or "(none)",
                title="Detection skipped (no service/port)",
                detail="skipped: no port was supplied and no `service` facts were in "
                       "the knowledge base — detection probes discovered services, it "
                       "does not port-scan (that is recon's job).",
                tags=["detect", "skipped"])
            return

        transport = build_transport(ctx.config)
        runner = DetectRunner(templates, transport, ctx.config,
                              gate_ok=_gate_ok(ctx),
                              module_name=self.manifest.name)
        for host, port, service in targets:
            runner.probe_service(host, port, service, store=ctx.store,
                                  kb=getattr(ctx, "kb", None), log=ctx.log)
        st = runner.stats
        ctx.log.info("detect: %d request(s) -> %d finding(s), %d skipped%s",
                     st.requests, st.findings, st.skipped,
                     " (budget hit)" if st.budget_hit else "")
        if st.gate_refused:
            ctx.store.add_finding(
                module=self.manifest.name, type="refused", severity=Severity.INFO,
                target=ctx.target or "(none)", title="Intrusive templates refused",
                detail="refused (not authorized): intrusive templates require "
                       "authorized_lab=True AND per-run authorization "
                       "(--i-am-authorized / SENTINEL_AUTHORIZED=1): "
                       + ", ".join(sorted(st.gate_refused)),
                tags=["detect", "refused"])
