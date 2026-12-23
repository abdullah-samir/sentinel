# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""red.detect — run read-only detection templates against discovered services.

Fired by the P1 trigger engine from `service` facts (host + port + tags), or run
standalone, where it reads `service` facts for the run target from ``ctx.kb`` and
probes those. It never port-scans — finding ports is recon's job — so with no
port option and no services in the KB it skips-with-reason.

Every port recon identified as HTTP(S) or TLS is checked, whatever its number (see
core.detect.targets), up to ``detect_max_ports_per_host`` per host; what a limit or the
operator's stop cut off is named in a finding. Only hosts inside the run's boundary are
probed, never the appliance itself or a broadcast address.

DEFENSIVE / READ-ONLY: detection is fingerprint / misconfiguration / exposure
only (see ``detections/``). It uses the normal network stack over the default
route (like capture), so it claims NO interface. Templates marked intrusive:true
are refused unless the EXISTING offensive gate passes; the curated set is all
non-intrusive, so normal runs need no gate. Sequential, bounded, failure-isolated.
"""
from __future__ import annotations

import logging
from typing import List, Tuple

from core.gating import offensive_gate_ok
from core.detect.loader import load_from_config
from core.detect.runner import DetectRunner
from core.detect.targets import (Service, TargetGate, known_services, name_left_out,
                                 triggered_service, within_limit)
from core.detect.transport import RealTransport
from core.module import Manifest, Module
from core.registry import register
from core.schema import Severity

log = logging.getLogger("sentinel.red.detect")

_PROBED_KEY = "detect.probed"          # {(host, port)}: the web and TLS ports probed so far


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
    def _targets(self, ctx) -> Tuple[List[Service], int]:
        """``(services to probe, how many were refused)``.

        Triggered: the one the trigger names (ctx.target + port), with what recon knows
        about it. Standalone: every service discovered in this run."""
        gate = TargetGate(ctx)
        trig = getattr(ctx, "trigger", None)
        if trig:
            one = triggered_service(ctx, trig)
            services = [one] if one else []
        else:
            services = known_services(ctx)
        out = []
        for s in services:
            why = gate.problem(s.host, s.marked)
            if why:
                ctx.log.debug("detect: %s:%s not probed (%s)", s.host, s.port, why)
            else:
                out.append(s)
        return out, len(services) - len(out)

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

        services, refused = self._targets(ctx)
        if not services and refused:
            if not getattr(ctx, "trigger", None):
                ctx.store.add_finding(
                    module=self.manifest.name, type="skipped", severity=Severity.INFO,
                    target=ctx.target or "(none)", title="Detection had nothing to check",
                    detail=f"skipped: none of the {refused} discovered service(s) may be "
                           "probed: they belong to the appliance itself or lie outside "
                           "this run's scope.",
                    tags=["detect", "skipped"])
            return
        if not services:
            ctx.store.add_finding(
                module=self.manifest.name, type="skipped", severity=Severity.INFO,
                target=ctx.target or "(none)",
                title="Detection skipped (no service/port)",
                detail="skipped: no port was supplied and no `service` facts were in "
                       "the knowledge base — detection probes discovered services, it "
                       "does not port-scan (that is recon's job).",
                tags=["detect", "skipped"])
            return

        # A follow-up is about one port. What the ones before it probed counts as well.
        probed = ctx.store.get(_PROBED_KEY) or set()
        ctx.store.set(_PROBED_KEY, probed)
        targets, beyond = within_limit(
            [s for s in services if (s.host, s.port) not in probed],
            int(getattr(ctx.config, "detect_max_ports_per_host", 20) or 20), probed)
        stop = getattr(ctx, "should_stop", None) or (lambda: False)
        runner = DetectRunner(templates, build_transport(ctx.config), ctx.config,
                              gate_ok=_gate_ok(ctx),
                              module_name=self.manifest.name, should_stop=stop)
        st = runner.stats
        done = 0
        for s in targets:
            if stop():
                break
            if s.web or s.tls:
                probed.add((s.host, s.port))
            runner.probe_service(s.host, s.port, s.name, store=ctx.store,
                                 kb=getattr(ctx, "kb", None), log=ctx.log,
                                 scheme=s.scheme, tls=s.tls, sure=s.sure)
            if st.budget_hit or st.stopped:
                break                       # in the middle of it: not done
            done += 1
        ctx.log.info("detect: %d request(s) -> %d finding(s), %d skipped%s",
                     st.requests, st.findings, st.skipped,
                     " (budget hit)" if st.budget_hit else "")
        if not getattr(ctx, "trigger", None) and not any(s.scheme or s.tls for s in services) \
                and not st.requests:
            ctx.store.add_finding(
                module=self.manifest.name, type="skipped", severity=Severity.INFO,
                target=ctx.target or "(none)",
                title="Detection had nothing to check",
                detail=f"skipped: none of the {len(services)} discovered service(s) speaks "
                       "HTTP or TLS, which is what the detection templates examine.",
                tags=["detect", "skipped"])
        self._incomplete(ctx, beyond, "the per-host port limit was reached")
        self._incomplete(ctx, [s for s in targets[done:] if s.web or s.tls],
                         f"the limit of {runner.max_requests} requests per run was reached"
                         if st.budget_hit else "the run was stopped")
        if st.gate_refused:
            ctx.store.add_finding(
                module=self.manifest.name, type="refused", severity=Severity.INFO,
                target=ctx.target or "(none)", title="Intrusive templates refused",
                detail="refused (not authorized): intrusive templates require "
                       "authorized_lab=True AND per-run authorization "
                       "(--i-am-authorized / SENTINEL_AUTHORIZED=1): "
                       + ", ".join(sorted(st.gate_refused)),
                tags=["detect", "refused"])

    def _incomplete(self, ctx, services: List[Service], why: str) -> None:
        name_left_out(ctx, self.manifest.name,
                      "Detection incomplete: {} web/TLS service(s) not (fully) checked",
                      services, why, ["detect", "skipped", "coverage"])
