# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""red.pd_scan — ProjectDiscovery active web recon (Scan Engine v3, Phase S4).

For each IN-SCOPE http/s service, runs httpx (fingerprint/title/status/tech),
tlsx (certificate), and nuclei (CURATED, non-intrusive tags only: cves, exposures,
misconfiguration, tech, ssl; from the cached template set) and turns their JSONL
into web_app / tls_cert / vuln facts + findings — CVEs carried through from nuclei
classifications. Results merge with native red.detect / blue.vuln_match via the KB
keys (web_app host|port|path, tls_cert host|port, vuln host|port|cve).

ACTIVE but scope-locked fail-closed: it probes a host only when that host is
inside the run's authorized scope (or a passive sensor explicitly marked the
service in_scope) — a passively-observed out-of-scope host is NEVER probed. The
curated template set is non-intrusive, so the module is non-offensive; any
intrusive/dos/fuzz template is excluded unless the EXISTING offensive gate passes
(authorized_lab AND SENTINEL_AUTHORIZED=1 — same mechanism as red.detect).

Everything is bounded: pd_max_requests caps probed targets, pd_rate_limit /
pd_timeout_seconds bound each tool. The subprocess layer (`_exec`) is module-level
so tests inject fixture JSONL with zero network.
"""
from __future__ import annotations

import logging
import os
import subprocess
from shutil import which
from typing import Dict, List, Optional, Tuple

from core.gating import offensive_gate_ok
from core.module import Manifest, Module
from core.registry import register
from core.schema import Severity
from core.projectdiscovery import (load_jsonl, parse_httpx, parse_nuclei,
                                    parse_tlsx, templates_dir, templates_present)

log = logging.getLogger("sentinel.red.pd_scan")

_HTTPS_PORTS = {443, 8443, 9443, 4443, 993, 995, 465, 636, 990, 989}
_HTTP_PORTS = {80, 8080, 8000, 8008, 8888, 8081, 3000, 5000, 8181, 8008}
_HTTPS_NAMES = {"https", "https-alt", "ssl", "ssl/http", "imaps", "pop3s", "smtps",
                "ldaps", "ftps"}
_HTTP_NAMES = {"http", "http-proxy", "http-alt", "http-mgmt", "webcache"}
_CURATED_TAGS = ["cves", "exposures", "misconfiguration", "tech", "ssl"]
_EXCLUDE_TAGS = ["intrusive", "dos", "fuzz", "fuzzing"]


def _gate_ok(ctx) -> bool:
    """The shared offensive gate (see core.gating): authorized lab AND (explicit
    per-run flag OR in-scope auto-authorization under max/full_spectrum). Governs
    intrusive/dos/fuzz templates only."""
    return offensive_gate_ok(ctx)


def _exec(args: List[str], *, timeout: int) -> Tuple[int, str]:
    """Run a ProjectDiscovery binary, return (rc, stdout). Module-level so tests
    monkeypatch it to serve fixture JSONL. Never raises (timeouts/errors -> rc 1)."""
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                           check=False)
        return p.returncode, p.stdout or ""
    except Exception as e:  # noqa: BLE001
        return 1, ""


def _bin(config, attr: str, default: str) -> str:
    return (getattr(config, attr, "") or default).strip() or default


def _scheme_for(port: Optional[int], name: str) -> str:
    name = (name or "").lower()
    try:
        p = int(port) if port not in (None, "") else None
    except (TypeError, ValueError):
        p = None
    if "https" in name or name in _HTTPS_NAMES or (p in _HTTPS_PORTS):
        return "https"
    if "http" in name or name in _HTTP_NAMES or (p in _HTTP_PORTS):
        return "http"
    return ""


def run_httpx(url: str, config, vhost: Optional[str] = None) -> List[dict]:
    args = [_bin(config, "httpx_path", "httpx"), "-json", "-silent", "-no-color",
            "-timeout", str(int(getattr(config, "pd_timeout_seconds", 10) or 10)),
            "-rate-limit", str(int(getattr(config, "pd_rate_limit", 150) or 150))]
    if vhost:                                 # E4: vhost-aware probe (Host header)
        args += ["-H", f"Host: {vhost}"]
    args += ["-u", url]
    rc, out = _exec(args, timeout=int(getattr(config, "pd_timeout_seconds", 10) or 10) + 20)
    return parse_httpx(load_jsonl(out))


def run_tlsx(hostport: str, config) -> Dict[str, List[dict]]:
    args = [_bin(config, "tlsx_path", "tlsx"), "-json", "-silent",
            "-timeout", str(int(getattr(config, "pd_timeout_seconds", 10) or 10)),
            "-u", hostport]
    rc, out = _exec(args, timeout=int(getattr(config, "pd_timeout_seconds", 10) or 10) + 20)
    return parse_tlsx(load_jsonl(out))


def run_nuclei(url: str, config, *, gate_ok: bool, vhost: Optional[str] = None) -> List[dict]:
    args = [_bin(config, "nuclei_path", "nuclei"), "-jsonl", "-silent",
            "-disable-update-check",
            "-t", str(templates_dir(config)),
            "-tags", ",".join(_CURATED_TAGS),
            "-timeout", str(int(getattr(config, "pd_timeout_seconds", 10) or 10)),
            "-rate-limit", str(int(getattr(config, "pd_rate_limit", 150) or 150)),
            "-u", url]
    if vhost:                             # E4: vhost-aware probe (Host header)
        args += ["-H", f"Host: {vhost}"]
    if not gate_ok:                       # non-intrusive only unless gated
        args += ["-exclude-tags", ",".join(_EXCLUDE_TAGS)]
    rc, out = _exec(args, timeout=int(getattr(config, "pd_timeout_seconds", 10) or 10) + 40)
    return parse_nuclei(load_jsonl(out))


def run_naabu(host: str, config) -> List[int]:
    """Optional fast port backend (OFF by default). Rate-bounded."""
    args = [_bin(config, "naabu_path", "naabu"), "-json", "-silent",
            "-rate", str(int(getattr(config, "pd_rate_limit", 150) or 150)),
            "-host", host]
    rc, out = _exec(args, timeout=int(getattr(config, "pd_timeout_seconds", 10) or 10) + 30)
    ports: List[int] = []
    for rec in load_jsonl(out):
        try:
            ports.append(int(rec.get("port")))
        except (TypeError, ValueError):
            continue
    return ports


@register
class PdScan(Module):
    manifest = Manifest(
        name="red.pd_scan", category="red",
        title="Active web recon (ProjectDiscovery)",
        description="httpx/tlsx/nuclei against in-scope web services; curated, "
                    "non-intrusive templates; scope-locked fail-closed.",
        requires_tools=["httpx", "nuclei"],
        consumes=["service"], provides=["pd_scan"],
        produces=["web_app", "tls_cert", "vuln"],
        offensive=False, phase="S4", display="Active web recon")

    def is_available(self, ctx) -> Tuple[bool, str]:
        # Always "operational" (like blue.vuln_match): the disabled / missing-
        # binary / missing-template cases are reported by run() as ONE info
        # finding in standalone mode, and stay SILENT when triggered. This is
        # deliberate — the orchestrator emits a per-task skip finding whenever
        # is_available is False, so returning False here would add a skip finding
        # to EVERY existing recon run once the pd-scan trigger rule is shipped,
        # breaking the byte-identical regression fence. Reporting from run()
        # instead keeps triggered runs byte-identical while still giving the
        # asset_discovery workflow a clear skip-with-reason.
        return (True, "")

    def _tools_ready(self, cfg) -> Tuple[bool, str]:
        if not bool(getattr(cfg, "pd_enabled", True)):
            return (False, "pd_scan disabled (pd_enabled=false)")
        for attr, name in (("httpx_path", "httpx"), ("nuclei_path", "nuclei")):
            if which(_bin(cfg, attr, name)) is None:
                return (False, f"{name} not installed")
        if not templates_present(cfg):
            return (False, "no nuclei templates cached (run `sentinel pd-update` out-of-band)")
        return (True, "")

    # --- target resolution (scope-locked) --------------------------------
    def _targets(self, ctx) -> List[Tuple[str, int, str]]:
        trig = getattr(ctx, "trigger", None)
        if trig:
            # scope-lock already gated this task against the launch target
            port = trig.get("port")
            if port is None:
                return []
            name = ""
            opts = trig.get("options") or {}
            if isinstance(opts, dict):
                name = str(opts.get("service", "") or "")
            scheme = _scheme_for(port, name) or "http"
            host = (ctx.target or "").strip()
            return [(host, int(port), scheme)] if host else []

        kb = getattr(ctx, "kb", None)
        out: List[Tuple[str, int, str]] = []
        seen = set()
        if kb is not None:
            for f in kb.get_facts("service"):
                a = f.attributes
                host = str(a.get("host", "") or "")
                port = a.get("port")
                if not host or port in (None, ""):
                    continue
                scheme = _scheme_for(port, str(a.get("name", "") or ""))
                if not scheme:
                    continue
                if not self._host_allowed(ctx, host, a):
                    continue
                k = (host, int(port))
                if k in seen:
                    continue
                seen.add(k)
                out.append((host, int(port), scheme))
        # optional naabu fast-port backend (default OFF)
        if bool(getattr(ctx.config, "pd_use_naabu", False)):
            out.extend(self._naabu_targets(ctx, seen))
        return out

    def _naabu_targets(self, ctx, seen) -> List[Tuple[str, int, str]]:
        extra: List[Tuple[str, int, str]] = []
        hosts = {h for h, _ in seen}
        for host in sorted(hosts):
            for port in run_naabu(host, ctx.config):
                scheme = _scheme_for(port, "")
                if scheme and (host, port) not in seen:
                    seen.add((host, port))
                    extra.append((host, port, scheme))
        return extra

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
        cfg = ctx.config
        triggered = bool(getattr(ctx, "trigger", None))
        ready, why = self._tools_ready(cfg)
        if not ready:
            # Standalone: one clear info finding. Triggered: stay silent so every
            # existing recon run stays byte-identical (see is_available note).
            if not triggered:
                self._skip(ctx, why)
            else:
                ctx.log.info("pd_scan: triggered but unavailable (%s) — silent", why)
            return
        gate = _gate_ok(ctx)
        max_requests = int(getattr(cfg, "pd_max_requests", 1000) or 1000)
        targets = self._targets(ctx)
        if not targets:
            if not triggered:
                self._skip(ctx, "no in-scope web service to probe")
            return
        if len(targets) > max_requests:
            ctx.log.info("pd_scan: capping %d targets to pd_max_requests=%d",
                         len(targets), max_requests)
            targets = targets[:max_requests]

        have_tlsx = which(_bin(cfg, "tlsx_path", "tlsx")) is not None
        n_web = n_tls = n_vuln = 0
        for host, port, scheme in targets:
            url = f"{scheme}://{host}:{port}"
            try:
                n_web += self._probe_httpx(ctx, host, port, scheme, url)
                if scheme == "https" and have_tlsx:
                    n_tls += self._probe_tlsx(ctx, host, port)
                n_vuln += self._probe_nuclei(ctx, host, port, url, gate)
            except Exception as e:  # noqa: BLE001 — never crash the run
                ctx.log.error("pd_scan: %s failed: %s", url, e)
                ctx.store.add_finding(
                    module=self.manifest.name, type="module_error", severity=Severity.LOW,
                    target=host, title="pd_scan probe failed", detail=str(e),
                    tags=["pd", "error"])
        n_vhost = self._probe_vhosts(ctx, gate)       # E4: vhost-aware pass
        if not gate:
            ctx.log.info("pd_scan: intrusive/dos/fuzz templates excluded (gate closed)")
        ctx.log.info("pd_scan: %d target(s) -> %d web, %d tls, %d vuln, %d vhost finding(s)",
                     len(targets), n_web, n_tls, n_vuln, n_vhost)

    def _probe_vhosts(self, ctx, gate) -> int:
        """E4: for any IN-SCOPE vhost web_app fact (from red.vhost_enum), probe the
        IP with a Host: <vhost> header so virtual hosts are assessed too. A no-op
        when no vhost facts exist (legacy/standard), keeping those runs unchanged."""
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return 0
        seen = set()
        n = 0
        for f in kb.get_facts("web_app"):
            a = f.attributes
            vhost = a.get("vhost")
            host = str(a.get("host", "") or "")
            port = a.get("port")
            if not vhost or not host or port in (None, ""):
                continue
            if not self._host_allowed(ctx, host, a):
                continue
            key = (host, str(port), vhost)
            if key in seen:
                continue
            seen.add(key)
            scheme = a.get("scheme") or _scheme_for(port, "") or "https"
            url = f"{scheme}://{host}:{port}"
            try:
                for w in run_httpx(url, ctx.config, vhost=vhost):
                    # Distinct vhosts differ in title/evidence, so the Store's exact
                    # duplicate suppression keeps each one — the old type+target-only
                    # guard collapsed every vhost after the first on a shared IP.
                    ctx.store.add_finding(
                        module=self.manifest.name, type="vhost_probe",
                        severity=Severity.INFO, target=host,
                        title=f"vhost {vhost} on {scheme}://{host}:{port}"
                              + (f" — {w.get('server')}" if w.get("server") else ""),
                        detail=f"title={w.get('title','')} status={w.get('status','')}",
                        evidence=f"httpx Host:{vhost} status={w.get('status','')}",
                        tags=["pd", "httpx", "vhost", f"vhost:{vhost}", f"port:{port}"])
                    n += 1
            except Exception as e:  # noqa: BLE001
                ctx.log.error("pd_scan: vhost %s on %s failed: %s", vhost, host, e)
        return n

    def _probe_httpx(self, ctx, host, port, scheme, url) -> int:
        n = 0
        for w in run_httpx(url, ctx.config):
            self._fact(ctx, "web_app", {
                "host": host, "port": port, "path": "/", "scheme": scheme,
                "server": w.get("server", ""), "title": w.get("title", ""),
                "status": w.get("status", ""),
                "tech": ",".join(w.get("tech", []))}, 0.7)
            ctx.store.add_asset(ip=host, extra={"pd_scanned": True})
            if w.get("server") or w.get("title"):
                ctx.store.add_finding(
                    module=self.manifest.name, type="web_fingerprint",
                    severity=Severity.INFO, target=host,
                    title=f"HTTP service {scheme}://{host}:{port}"
                          + (f" — {w.get('server')}" if w.get("server") else ""),
                    detail=f"title={w.get('title','')} tech={','.join(w.get('tech', []))}",
                    evidence=f"httpx status={w.get('status','')} server={w.get('server','')}",
                    tags=["pd", "httpx", "web", f"port:{port}"])
                n += 1
        return n

    def _probe_tlsx(self, ctx, host, port) -> int:
        res = run_tlsx(f"{host}:{port}", ctx.config)
        for c in res.get("certs", []):
            self._fact(ctx, "tls_cert", {
                "host": host, "port": port, "subject": c.get("subject", ""),
                "issuer": c.get("issuer", ""), "not_after": c.get("not_after", ""),
                "version": c.get("version", "")}, 0.7)
        n = 0
        for f in res.get("findings", []):
            # Per-port titles differ (e.g. "(443/tcp)" vs "(8443/tcp)"), so the
            # Store's exact-dup suppression keeps each — the old type+target-only
            # guard dropped the same cert defect found on a second port.
            ctx.store.add_finding(
                module=self.manifest.name, type=f["type"], severity=f["severity"],
                target=host, title=f["title"], detail=f.get("detail", ""),
                evidence=f.get("evidence", ""), tags=f.get("tags", []))
            n += 1
        return n

    def _probe_nuclei(self, ctx, host, port, url, gate) -> int:
        n = 0
        for r in run_nuclei(url, ctx.config, gate_ok=gate):
            cves = r.get("cves", [])
            rport = r.get("port") or port
            if cves:
                for cve in cves:
                    self._fact(ctx, "vuln", {
                        "host": host, "port": rport, "cve": cve, "source": "nuclei",
                        "severity": r["severity"], "template": r["template_id"]}, 0.8)
                    if self._dup_vuln(ctx, host, cve):
                        continue
                    ctx.store.add_finding(
                        module=self.manifest.name, type="vuln", severity=r["severity"],
                        target=host, title=f"{cve} — {r['name']}",
                        detail=f"nuclei template {r['template_id']} matched "
                               f"{r.get('matched_at', url)}",
                        evidence=f"nuclei id={r['template_id']} cve={cve} "
                                 f"sev={r['severity']}",
                        tags=["pd", "nuclei", "vuln", f"cve:{cve}", f"port:{rport}"])
                    n += 1
            else:
                ctx.store.add_finding(
                    module=self.manifest.name, type="pd_finding", severity=r["severity"],
                    target=host, title=r["name"],
                    detail=f"nuclei template {r['template_id']} matched "
                           f"{r.get('matched_at', url)}",
                    evidence=f"nuclei id={r['template_id']} tags={','.join(r.get('tags', []))}",
                    tags=["pd", "nuclei", f"port:{rport}"] + [f"tag:{t}" for t in r.get("tags", [])[:5]])
                n += 1
        return n

    # --- helpers ----------------------------------------------------------
    def _fact(self, ctx, kind, attrs, conf) -> None:
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return
        try:
            kb.add_fact(kind, {k: v for k, v in attrs.items() if v not in (None, "")},
                        source_module=self.manifest.name, confidence=conf)
        except Exception:  # noqa: BLE001
            pass

    def _dup_vuln(self, ctx, host, cve) -> bool:
        tag = f"cve:{cve}"
        for f in ctx.store.findings():
            if f.type == "vuln" and f.target == host and tag in (f.tags or []):
                return True
        return False

    def _skip(self, ctx, reason: str) -> None:
        ctx.log.info("pd_scan: skipped — %s", reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target=(ctx.target or "(none)"), title="Active web recon skipped",
            detail=f"skipped: {reason}", tags=["pd", "skipped"])
