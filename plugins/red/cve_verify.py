# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""red.cve_verify — CVE verification + public-exploit availability (Scan Engine
v4, Phase E5).

Takes the version-based CVE candidates blue.vuln_match emits (confidence
"potential (version)") and either:

  * VERIFY (category cve_verify): runs a CVE-specific nuclei template against the
    host:port; a match upgrades the match to "confirmed (verified)" — a vuln fact
    with verified=true and a higher KB confidence, plus a finding.
  * EXPLOIT (category exploit_lookup): an OFFLINE Exploit-DB (searchsploit) lookup
    adds a "public-exploit-available" signal beside EPSS/KEV.

Triggered by vuln facts, scope-locked fail-closed, bounded (cve_verify_max),
failure-isolated. Intrusive nuclei templates stay behind the existing offensive
gate. is_available is always True (like pd_scan/vuln_match): the missing-tool
cases are reported by run() and stay silent when triggered. Tool layers are
injectable so tests run with zero network.
"""
from __future__ import annotations

import logging
import os
import subprocess
from shutil import which
from typing import Dict, List, Optional, Tuple

from core.exploits import search_cve
from core.gating import offensive_gate_ok
from core.module import Manifest, Module
from core.projectdiscovery import load_jsonl, parse_nuclei, templates_dir, templates_present
from core.registry import register
from core.schema import Severity

log = logging.getLogger("sentinel.red.cve_verify")

_HTTPS_PORTS = {443, 8443, 9443, 4443, 993, 995, 465, 636, 990, 989}
_EXCLUDE_TAGS = ["intrusive", "dos", "fuzz", "fuzzing"]


def _gate_ok(ctx) -> bool:
    """The shared offensive gate (see core.gating): authorized lab AND (explicit
    per-run flag OR in-scope auto-authorization under max/full_spectrum)."""
    return offensive_gate_ok(ctx)


def _exec(args: List[str], *, timeout: int) -> Tuple[int, str]:
    """Run nuclei for a single-CVE verification; return (rc, stdout). Module-level
    so tests inject fixture JSONL. Never raises."""
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                           check=False)
        return p.returncode, p.stdout or ""
    except Exception:  # noqa: BLE001
        return 1, ""


def _nuclei(config) -> str:
    return (getattr(config, "nuclei_path", "") or "nuclei").strip() or "nuclei"


def _scheme(port) -> str:
    try:
        return "https" if int(port) in _HTTPS_PORTS else "http"
    except (TypeError, ValueError):
        return "https"


def run_verify(cve: str, url: str, config, *, gate_ok: bool) -> List[dict]:
    """Run the CVE-specific nuclei template against url; return parsed matches."""
    to = int(getattr(config, "pd_timeout_seconds", 10) or 10)
    args = [_nuclei(config), "-jsonl", "-silent", "-disable-update-check",
            "-t", str(templates_dir(config)), "-id", cve,
            "-timeout", str(to),
            "-rate-limit", str(int(getattr(config, "pd_rate_limit", 150) or 150)),
            "-u", url]
    if not gate_ok:
        args += ["-exclude-tags", ",".join(_EXCLUDE_TAGS)]
    rc, out = _exec(args, timeout=to + 40)
    return parse_nuclei(load_jsonl(out))


@register
class CveVerify(Module):
    manifest = Manifest(
        name="red.cve_verify", category="red",
        title="CVE verification + exploit lookup",
        description="Verify version-based CVE candidates with nuclei and flag "
                    "public exploits (offline searchsploit); scope-locked.",
        requires_tools=[],
        consumes=["vuln"], provides=["cve_verify"],
        produces=["vuln", "observation"],
        offensive=False, phase="E5", display="CVE verify + exploit lookup")

    def is_available(self, ctx) -> Tuple[bool, str]:
        return (True, "")

    # --- which actions this invocation performs --------------------------
    def _modes(self, ctx) -> Tuple[bool, bool]:
        """(do_verify, do_exploit). A triggered task names one mode via options;
        a standalone run does both, each still gated by its config switch."""
        cfg = ctx.config
        trig = getattr(ctx, "trigger", None)
        verify_on = bool(getattr(cfg, "cve_verify_enabled", True))
        exploit_on = bool(getattr(cfg, "exploit_lookup_enabled", True))
        if trig:
            mode = ""
            opts = trig.get("options") or {}
            if isinstance(opts, dict):
                mode = str(opts.get("mode", "") or "")
            if mode == "verify":
                return (verify_on, False)
            if mode == "exploit":
                return (False, exploit_on)
        return (verify_on, exploit_on)

    # --- vuln candidates (scope-locked) ----------------------------------
    def _vulns(self, ctx) -> List[Dict]:
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return []
        trig = getattr(ctx, "trigger", None)
        out, seen = [], set()
        host_filter = (ctx.target or "").strip() if trig else None
        port_filter = trig.get("port") if trig else None
        for f in kb.get_facts("vuln"):
            a = f.attributes
            host = str(a.get("host", "") or "")
            cve = str(a.get("cve", "") or "")
            port = a.get("port")
            if not host or not cve:
                continue
            if host_filter is not None and host != host_filter:
                continue
            if port_filter not in (None, "") and str(port) != str(port_filter):
                continue
            if not self._host_allowed(ctx, host, a):
                continue
            k = (host, str(port), cve)
            if k in seen:
                continue
            seen.add(k)
            out.append({"host": host, "port": port, "cve": cve,
                        "verified": bool(a.get("verified")),
                        "exploit_available": bool(a.get("exploit_available"))})
        return out

    def _host_allowed(self, ctx, host: str, attrs: dict) -> bool:
        from core.triggers import scope_lock_ok
        ok, _ = scope_lock_ok(host, (ctx.target or "").strip())
        return ok or bool(attrs.get("in_scope"))

    # --- run --------------------------------------------------------------
    def run(self, ctx) -> None:
        cfg = ctx.config
        triggered = bool(getattr(ctx, "trigger", None))
        do_verify, do_exploit = self._modes(ctx)
        if not (do_verify or do_exploit):
            if not triggered:
                self._skip(ctx, "cve_verify and exploit_lookup both disabled")
            return
        vulns = self._vulns(ctx)
        if not vulns:
            if not triggered:
                self._skip(ctx, "no in-scope CVE candidate to verify")
            return
        budget = int(getattr(cfg, "cve_verify_max", 50) or 50)
        if len(vulns) > budget:
            vulns = vulns[:budget]

        verify_ready = do_verify and which(_nuclei(cfg)) is not None and templates_present(cfg)
        gate = _gate_ok(ctx)
        n_conf = n_expl = 0
        for v in vulns:
            try:
                if verify_ready and not v["verified"]:
                    n_conf += self._verify_one(ctx, v, gate)
                if do_exploit and not v["exploit_available"]:
                    n_expl += self._exploit_one(ctx, v)
            except Exception as e:  # noqa: BLE001 — never crash the run
                ctx.log.error("cve_verify: %s on %s failed: %s", v["cve"], v["host"], e)
        if do_verify and not verify_ready:
            ctx.log.info("cve_verify: nuclei/templates absent — verification skipped")
        ctx.log.info("cve_verify: %d candidate(s) -> %d confirmed, %d with public exploit",
                     len(vulns), n_conf, n_expl)

    def _verify_one(self, ctx, v, gate) -> int:
        url = f"{_scheme(v['port'])}://{v['host']}:{v['port']}" if v["port"] not in (None, "") \
            else f"{_scheme(v['port'])}://{v['host']}"
        matches = run_verify(v["cve"], url, ctx.config, gate_ok=gate)
        if not matches:
            return 0
        self._fact(ctx, {"host": v["host"], "port": v["port"], "cve": v["cve"],
                         "verified": True, "state": "confirmed"}, 0.95)
        ctx.store.add_finding(
            module=self.manifest.name, type="vuln_confirmed", severity=Severity.HIGH,
            target=v["host"],
            title=f"{v['cve']} CONFIRMED (verified) on {v['host']}"
                  + (f":{v['port']}" if v["port"] not in (None, "") else ""),
            detail=f"nuclei verification template matched — confidence upgraded "
                   f"potential(version) -> confirmed(verified).",
            evidence=f"nuclei -id {v['cve']} matched {url}",
            tags=["vuln", "cve-verified", "confirmed", f"cve:{v['cve']}"]
                 + ([f"port:{v['port']}"] if v["port"] not in (None, "") else []))
        return 1

    def _exploit_one(self, ctx, v) -> int:
        hits = search_cve(v["cve"], ctx.config)
        if not hits:
            return 0
        top = hits[0]
        self._fact(ctx, {"host": v["host"], "port": v["port"], "cve": v["cve"],
                         "exploit_available": True, "exploit_count": len(hits)}, 0.7)
        ctx.store.add_finding(
            module=self.manifest.name, type="exploit_available", severity=Severity.HIGH,
            target=v["host"],
            title=f"Public exploit available for {v['cve']} on {v['host']}",
            detail=f"{len(hits)} Exploit-DB entr{'y' if len(hits) == 1 else 'ies'} "
                   f"(e.g. {top.get('title','')}, EDB-ID {top.get('edb_id','')}).",
            evidence=f"searchsploit --cve {v['cve']} -> {len(hits)} result(s)",
            tags=["vuln", "exploit-available", f"cve:{v['cve']}"]
                 + ([f"edb:{top.get('edb_id')}"] if top.get("edb_id") else []))
        return 1

    # --- helpers ----------------------------------------------------------
    def _fact(self, ctx, attrs, conf) -> None:
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return
        try:
            kb.add_fact("vuln", {k: v for k, v in attrs.items() if v not in (None, "")},
                        source_module=self.manifest.name, confidence=conf)
        except Exception:  # noqa: BLE001
            pass

    def _skip(self, ctx, reason: str) -> None:
        ctx.log.info("cve_verify: skipped — %s", reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target=(ctx.target or "(none)"), title="CVE verification skipped",
            detail=f"skipped: {reason}", tags=["cve-verify", "skipped"])
