# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Detection runner (Scan Engine v2, Phase P2).

Given templates, an injectable transport, and a (host, port, service) target, the
runner selects the fitting templates, groups them so one request serves many
checks, executes SEQUENTIALLY (one request at a time per host) under a per-host
rate cap and a per-run request budget, evaluates matchers, emits Findings
(type = template id), and writes web_app / tls_cert / observation facts to the KB.

Failure-isolated: a template/transport error or timeout is skipped-with-reason
and never aborts the module. Intrusive templates are refused unless the existing
offensive gate passes. Evidence is capped and secret-redacted.
"""
from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from core.detect.match import Response, evaluate_matchers, extract, select_templates
from core.detect.schema import Template
from core.detect.transport import Limits, Transport
from core.schema import Severity

log = logging.getLogger("sentinel.detect.runner")

_PROTOCOLS = ("tls", "http", "tcp")

# Redact obvious secret-bearing lines from captured evidence.
_SECRET_RE = re.compile(
    r"(?im)^(.*?\b(authorization|proxy-authorization|set-cookie|cookie|"
    r"api[-_]?key|x-api-key|token|secret|password|passwd|bearer)\b\s*[:=]\s*)(\S.*)$")


def _redact(text: str) -> str:
    return _SECRET_RE.sub(lambda m: m.group(1) + "[REDACTED]", text or "")


@dataclass
class RunnerStats:
    requests: int = 0
    findings: int = 0
    skipped: int = 0
    budget_hit: bool = False
    gate_refused: List[str] = field(default_factory=list)


def _request_key(template: Template) -> Tuple:
    """Canonical key so templates needing the same request share one probe."""
    req = template.request or {}
    if template.protocol == "http":
        return ("http", str(req.get("method", "GET")).upper(), req.get("path", "/") or "/")
    if template.protocol == "tls":
        return ("tls", tuple(str(v) for v in (req.get("probe_versions") or [])))
    return ("tcp", str(req.get("send", "")), int(req.get("read_bytes", 256) or 256))


class DetectRunner:
    def __init__(self, templates: List[Template], transport: Transport, config, *,
                 gate_ok: bool, module_name: str = "red.detect",
                 sleep=time.sleep, monotonic=time.monotonic) -> None:
        self.templates = list(templates)
        self.transport = transport
        self.gate_ok = bool(gate_ok)
        self.module_name = module_name
        self.limits = Limits(
            timeout=float(getattr(config, "detect_timeout_seconds", 7.0)),
            max_redirects=int(getattr(config, "detect_max_redirects", 2)),
            max_body=int(getattr(config, "detect_max_body_bytes", 65536)))
        self.per_host_interval = float(getattr(config, "detect_per_host_interval_seconds", 0.5))
        self.max_requests = int(getattr(config, "detect_max_requests", 300))
        self.evidence_bytes = int(getattr(config, "detect_evidence_bytes", 2048))
        self._sleep = sleep
        self._now = monotonic
        self._last_host: Dict[str, float] = {}
        self.stats = RunnerStats()

    # --- the public entry -------------------------------------------------
    def probe_service(self, host: str, port: Optional[int], service: str = "", *,
                      store, kb=None, log=None) -> RunnerStats:
        """Probe one service, emitting findings/facts. Returns cumulative stats.
        Never raises."""
        host = (host or "").strip()
        if not host:
            return self.stats
        port_i = None
        try:
            port_i = int(port) if port is not None else None
        except (TypeError, ValueError):
            port_i = None

        # In-run idempotency: if red.detect already probed this (host, port) this
        # run (e.g. a triggered task before the planned web_audit step), skip —
        # keeps findings single when triggers chain AND the workflow lists detect.
        if self._already_probed(kb, host, port_i):
            return self.stats

        # Gather applicable templates across protocols, honoring the intrusive gate.
        selected: List[Template] = []
        for proto in _PROTOCOLS:
            for t in select_templates(self.templates, protocol=proto, port=port_i,
                                      service=service):
                if t.intrusive and not self.gate_ok:
                    if t.id not in self.stats.gate_refused:
                        self.stats.gate_refused.append(t.id)
                    continue
                selected.append(t)
        if not selected:
            return self.stats

        # Group by shared request so one probe serves many templates.
        groups: Dict[Tuple, List[Template]] = {}
        for t in selected:
            groups.setdefault(_request_key(t), []).append(t)

        for key, group in groups.items():
            if self.stats.budget_hit:
                break
            proto = group[0].protocol
            request = dict(group[0].request or {})
            resp = self._do_probe(proto, host, port_i or 0, request, store, log)
            if resp is None:
                break                       # budget hit mid-loop
            if not resp.ok:
                self._skip(store, host, port_i, f"{proto} probe failed: {resp.error}")
                continue
            self._facts(kb, host, port_i, proto, request, resp, group)
            for t in group:
                try:
                    if evaluate_matchers(resp, t):
                        self._emit(store, host, port_i, t, resp, request)
                except Exception as e:  # noqa: BLE001 — one template can't abort the run
                    if log:
                        log.debug("detect: template %s eval error: %s", t.id, e)
        return self.stats

    # --- transport with budget + per-host rate cap ------------------------
    def _do_probe(self, proto, host, port, request, store, log) -> Optional[Response]:
        if self.stats.requests >= self.max_requests:
            self.stats.budget_hit = True
            self._skip(store, host, port, f"request budget {self.max_requests} reached")
            return None
        # per-host minimum interval
        last = self._last_host.get(host)
        now = self._now()
        if last is not None and self.per_host_interval > 0:
            wait = self.per_host_interval - (now - last)
            if wait > 0:
                self._sleep(wait)
                now = self._now()
        self._last_host[host] = now
        self.stats.requests += 1
        if log:
            log.debug("detect: probe %s %s:%s %s", proto, host, port, request.get("path", ""))
        try:
            return self.transport.probe(proto, host, port, request, self.limits)
        except Exception as e:  # noqa: BLE001 — transport must never abort the module
            return Response(protocol=proto, ok=False, error=f"transport error: {e}")

    # --- emit finding -----------------------------------------------------
    def _emit(self, store, host, port, t: Template, resp: Response, request: Dict) -> None:
        detail = t.description or t.name
        if t.remediation:
            detail = f"{detail}\n\nRemediation: {t.remediation}"
        evidence = self._evidence(port, t, resp, request)
        tags = list(t.tags) + ["detect"]
        store.add_finding(module=self.module_name, type=t.id, severity=t.severity,
                          target=host, title=t.name, detail=detail,
                          evidence=evidence, tags=tags)
        self.stats.findings += 1

    def _evidence(self, port, t: Template, resp: Response, request: Dict) -> str:
        port_tag = f"{port}/tcp " if port else ""
        if resp.protocol == "http":
            lines = [f"HTTP {resp.status} {resp.final_url or request.get('path', '/')}"]
            for h in ("server", "x-powered-by", "content-type", "location",
                      "strict-transport-security", "content-security-policy",
                      "x-frame-options", "x-content-type-options"):
                if h in resp.headers:
                    lines.append(f"{h}: {resp.headers[h]}")
            ex = extract(resp, t)
            if ex:
                lines.append("extracted: " + ", ".join(f"{k}={v}" for k, v in ex.items()))
            if resp.body and any(m.type in ("word", "regex") for m in t.matchers):
                lines.append("body[:200]: " + resp.body[:200].replace("\n", " "))
            snippet = "\n".join(lines)
        elif resp.protocol == "tls":
            c = resp.cert or {}
            snippet = (f"TLS {resp.tls_protocol} {resp.tls_cipher}; "
                       f"cert CN={c.get('subject_cn', '')} issuer={c.get('issuer', '')} "
                       f"notAfter={c.get('not_after', '')} "
                       f"days_to_expiry={c.get('days_to_expiry')} "
                       f"self_signed={c.get('self_signed')}")
            if resp.tls_versions:
                snippet += "; versions=" + ",".join(f"{k}:{v}" for k, v
                                                     in resp.tls_versions.items())
        else:
            snippet = f"banner: {resp.banner[:400]}"
        return (port_tag + _redact(snippet))[:self.evidence_bytes]

    # --- facts to KB ------------------------------------------------------
    def _facts(self, kb, host, port, proto, request, resp: Response,
               group: List[Template]) -> None:
        if kb is None:
            return
        try:
            if proto == "http":
                attrs = {"host": host, "port": port, "path": request.get("path", "/"),
                         "status": resp.status}
                server = resp.headers.get("server")
                if server:
                    attrs["server"] = server
                powered = resp.headers.get("x-powered-by")
                if powered:
                    attrs["powered_by"] = powered
                kb.add_fact("web_app", attrs, source_module=self.module_name,
                            confidence=0.7)
            elif proto == "tls":
                c = resp.cert or {}
                attrs = {"host": host, "port": port, "protocol": resp.tls_protocol,
                         "cipher": resp.tls_cipher}
                for k in ("subject_cn", "issuer", "not_after", "days_to_expiry",
                          "self_signed"):
                    if c.get(k) not in (None, ""):
                        attrs[k] = c.get(k)
                san = c.get("subject_alt_names") or []      # E4: persist SAN for vhost discovery
                if san:
                    attrs["san"] = ",".join(str(s) for s in san if s)
                kb.add_fact("tls_cert", attrs, source_module=self.module_name,
                            confidence=0.7)
            # one observation per matched template (never a `service` fact, so this
            # can't re-fire the service->detect rule; P1 dedup/depth is the backstop)
            for t in group:
                if evaluate_matchers(resp, t):
                    kb.add_fact("observation",
                                {"type": t.id, "hash": f"{host}:{port}",
                                 "host": host, "port": port, "severity": t.severity},
                                source_module=self.module_name, confidence=0.6)
        except Exception as e:  # noqa: BLE001 — KB hiccup can't abort the module
            log.debug("detect: fact write failed: %s", e)

    def _already_probed(self, kb, host: str, port) -> bool:
        """True if THIS module already recorded a web_app/tls_cert fact for
        (host, port) in this run — so a later invocation doesn't re-probe it."""
        if kb is None or port is None:
            return False
        try:
            for kind in ("web_app", "tls_cert"):
                for f in kb.get_facts(kind, host=host, port=port):
                    if f.source_module == self.module_name:
                        return True
        except Exception:  # noqa: BLE001 — a KB read hiccup never blocks probing
            return False
        return False

    def _skip(self, store, host, port, reason: str) -> None:
        self.stats.skipped += 1
        store.add_finding(module=self.module_name, type="skipped",
                          severity=Severity.INFO, target=host,
                          title="Detection probe skipped",
                          detail=f"skipped: {reason}",
                          evidence=f"{port}/tcp" if port else "",
                          tags=["detect", "skipped"])
