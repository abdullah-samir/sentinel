# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""red.vhost_enum — cert-SAN / DNS -> in-scope virtual-host targets (Scan Engine
v4, Phase E4).

Reads tls_cert facts (subject CN + SAN) and DNS-named host facts, derives the
hostnames bound to IN-SCOPE IPs (core.discovery, fail-closed), de-duplicates
against vhosts already known, and REGISTERS each as a new web_app target
(host=IP, port, vhost) so detect / pd_scan / vuln_match can act on it. When an
httpx binary is present it also performs a bounded, vhost-aware HTTP probe
(Host: <vhost>) and records what the virtual host serves.

Scope-locked fail-closed (an out-of-scope observed name is NEVER added/probed),
bounded (vhost_max_targets / vhost_timeout_seconds), failure-isolated. The probe
layer (``_probe``) is module-level so tests inject results with zero network.
"""
from __future__ import annotations

import logging
import subprocess
from shutil import which
from typing import List, Optional, Tuple

from core.discovery import VhostCandidate, vhost_candidates
from core.module import Manifest, Module
from core.registry import register
from core.schema import Severity

log = logging.getLogger("sentinel.red.vhost_enum")


def _probe(ip: str, port, vhost: str, scheme: str, config) -> Optional[dict]:
    """Vhost-aware HTTP probe via httpx (Host: vhost). Returns a dict of what the
    virtual host served, or None (no httpx / error / no response). Module-level so
    tests monkeypatch it. Never raises."""
    httpx = (getattr(config, "httpx_path", "") or "httpx").strip() or "httpx"
    if which(httpx) is None:
        return None
    url = f"{scheme}://{ip}:{port}" if port not in (None, "") else f"{scheme}://{ip}"
    timeout = int(getattr(config, "vhost_timeout_seconds", 10) or 10)
    args = [httpx, "-json", "-silent", "-no-color", "-timeout", str(timeout),
            "-H", f"Host: {vhost}", "-u", url]
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout + 15,
                           check=False)
        import json
        for line in (p.stdout or "").splitlines():
            line = line.strip()
            if line:
                return json.loads(line)
    except Exception:  # noqa: BLE001
        return None
    return None


@register
class VhostEnum(Module):
    manifest = Manifest(
        name="red.vhost_enum", category="red",
        title="Virtual-host discovery",
        description="cert SAN/CN + DNS names -> in-scope vhost web_app targets; "
                    "vhost-aware HTTP probe; scope-locked fail-closed.",
        requires_tools=[],
        consumes=["tls_cert", "host"], provides=["vhost_enum"],
        produces=["web_app", "observation"],
        offensive=False, phase="E4", display="Virtual-host discovery")

    def is_available(self, ctx) -> Tuple[bool, str]:
        # Registration/probing needs no tool (fact registration is offline; the
        # httpx probe is best-effort). Mirrors pd_scan: report issues from run().
        return (True, "")

    def _known_vhosts(self, kb) -> set:
        known = set()
        if kb is None:
            return known
        for f in kb.get_facts("web_app"):
            a = f.attributes
            vh = a.get("vhost")
            if vh:
                known.add(f"{a.get('host','')}|{a.get('port')}|{vh}")
        return known

    def _scope(self, cfg):
        raw = (getattr(cfg, "passive_intel_scope", "") or "").strip()
        return [s.strip() for s in raw.split(",") if s.strip()] or None

    def run(self, ctx) -> None:
        cfg = ctx.config
        triggered = bool(getattr(ctx, "trigger", None))
        if not bool(getattr(cfg, "vhost_enum_enabled", True)):
            if not triggered:
                self._skip(ctx, "vhost_enum disabled (vhost_enum_enabled=false)")
            return
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return
        tls = kb.get_facts("tls_cert")
        hosts = kb.get_facts("host")
        cands = vhost_candidates(tls, hosts, launch_target=(ctx.target or "").strip(),
                                 scope=self._scope(cfg), known=self._known_vhosts(kb))
        if not cands:
            if not triggered:
                self._skip(ctx, "no in-scope cert/DNS hostname to add")
            return
        budget = int(getattr(cfg, "vhost_max_targets", 100) or 100)
        if len(cands) > budget:
            ctx.log.info("vhost_enum: capping %d candidates to vhost_max_targets=%d",
                         len(cands), budget)
            cands = cands[:budget]

        n_new = n_probed = 0
        for c in cands:
            try:
                n_new += self._register(ctx, c)
                n_probed += self._probe_vhost(ctx, c)
            except Exception as e:  # noqa: BLE001 — never crash the run
                ctx.log.error("vhost_enum: %s failed: %s", c.key(), e)
        ctx.log.info("vhost_enum: %d candidate(s) -> %d new target(s), %d probed",
                     len(cands), n_new, n_probed)

    def _register(self, ctx, c: VhostCandidate) -> int:
        self._fact(ctx, "web_app", {
            "host": c.ip, "port": c.port, "path": "/", "scheme": c.scheme,
            "vhost": c.vhost, "discovered_by": c.source}, 0.6, key=self._key(c))
        ctx.store.add_finding(
            module=self.manifest.name, type="vhost_discovered", severity=Severity.INFO,
            target=c.ip,
            title=f"Virtual host {c.vhost} on {c.ip}"
                  + (f":{c.port}" if c.port not in (None, "") else ""),
            detail=f"Discovered via {c.source}; added as an in-scope {c.scheme} target.",
            evidence=f"{c.source}: {c.vhost} -> {c.ip}",
            tags=["vhost", c.source, f"vhost:{c.vhost}"]
                 + ([f"port:{c.port}"] if c.port not in (None, "") else []))
        return 1

    def _probe_vhost(self, ctx, c: VhostCandidate) -> int:
        res = _probe(c.ip, c.port, c.vhost, c.scheme, ctx.config)
        if not res:
            return 0
        server = res.get("server", "") or res.get("webserver", "")
        title = res.get("title", "")
        status = res.get("status_code", res.get("status", ""))
        self._fact(ctx, "web_app", {
            "host": c.ip, "port": c.port, "path": "/", "scheme": c.scheme,
            "vhost": c.vhost, "server": server, "title": title, "status": status}, 0.7,
            key=self._key(c))
        ctx.store.add_finding(
            module=self.manifest.name, type="vhost_fingerprint", severity=Severity.INFO,
            target=c.ip,
            title=f"{c.vhost} ({c.scheme}://{c.ip}) — {server or 'HTTP response'}",
            detail=f"title={title} status={status}",
            evidence=f"httpx Host:{c.vhost} status={status} server={server}",
            tags=["vhost", "httpx", f"vhost:{c.vhost}"])
        return 1

    # --- helpers ----------------------------------------------------------
    @staticmethod
    def _key(c: VhostCandidate) -> str:
        # vhost-inclusive web_app key so distinct vhosts on one IP:port do not
        # collide on the base host|port|path identity.
        return f"{c.ip}|{c.port}|/|{c.vhost}"

    def _fact(self, ctx, kind, attrs, conf, *, key=None) -> None:
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return
        try:
            kb.add_fact(kind, {k: v for k, v in attrs.items() if v not in (None, "")},
                        source_module=self.manifest.name, confidence=conf, key=key)
        except Exception:  # noqa: BLE001
            pass

    def _skip(self, ctx, reason: str) -> None:
        ctx.log.info("vhost_enum: skipped — %s", reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target=(ctx.target or "(none)"), title="Virtual-host discovery skipped",
            detail=f"skipped: {reason}", tags=["vhost", "skipped"])
