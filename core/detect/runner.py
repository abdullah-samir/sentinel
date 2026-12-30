# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Detection runner (Scan Engine v2, Phase P2).

Given templates, an injectable transport, and a (host, port, service) target, the
runner selects the fitting templates, groups them so one request serves many
checks, executes SEQUENTIALLY (one request at a time per host) under a per-host
rate cap and a per-run request budget, evaluates matchers, emits Findings
(type = template id), and writes web_app / tls_cert / observation facts to the KB.

How to talk to a port (http, https, TLS only) comes from what recon learned about it
(core.detect.targets). When that is only a guess, one GET settles it, a second one over
https when the first answer looks like that of a TLS port. What the port turned out to be
goes onto its record; one that does not speak HTTP is left alone.

Failure-isolated: a template/transport error or timeout is skipped-with-reason
and never aborts the module. Intrusive templates are refused unless the existing
offensive gate passes. Evidence is capped and secret-redacted. A stop by the operator
takes effect before the next request (``stats.stopped``).
"""
from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from core.detect.match import Response, evaluate_matchers, extract, select_templates
from core.detect.schema import Template
from core.detect.targets import classify, url_host
from core.detect.transport import Limits, Transport
from core.schema import Severity

log = logging.getLogger("sentinel.detect.runner")

_PROTOCOLS = ("tls", "http", "tcp")
_ROOT_GET = ("http", "GET", "/")
# What web servers say when somebody speaks plain HTTP to their TLS port: nginx, Go,
# Apache, Tomcat.
_WRONG_SCHEME_RE = re.compile(r"(?i)plain http request was sent to https port|"
                              r"http request to an https server|"
                              r"speaking plain http to an ssl-enabled server port|"
                              r"combination of host and port requires tls")
# Statuses such an answer may come with: 400 mostly, 426 "upgrade required", nginx's 497.
_WRONG_SCHEME_STATUS = frozenset({400, 426, 497})
# Web servers that state their own product and version (never a language runtime such as
# "Python/3.13": that is not the product listening on the port), and what nmap calls them.
# That is the name CVE matching goes by: it finds nothing for "Microsoft-IIS".
_SERVERS = {"apache": "Apache httpd", "nginx": "nginx", "openresty": "openresty",
            "lighttpd": "lighttpd", "microsoft-iis": "Microsoft IIS httpd", "jetty": "Jetty",
            "mini_httpd": "mini_httpd", "thttpd": "thttpd", "boa": "Boa httpd",
            "goahead-webs": "GoAhead WebServer"}
# "nginx/1.18.0 (Ubuntu)", "Jetty(9.4.43.v20210629)": name, version, comment.
_SERVER_RE = re.compile(rf"(?i)({'|'.join(map(re.escape, _SERVERS))})[/(](\d[\w.]*)"
                        r"(?:\s+\(([^()]*)\))?")
_TITLE_RE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")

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
    stopped: bool = False               # the operator's stop cut the last service short
    gate_refused: List[str] = field(default_factory=list)


def _request_key(template: Template) -> Tuple:
    """Canonical key so templates needing the same request share one probe."""
    req = template.request or {}
    if template.protocol == "http":
        return ("http", str(req.get("method", "GET")).upper(), req.get("path", "/") or "/")
    if template.protocol == "tls":
        return ("tls",)                     # one handshake serves them all (_tls_request)
    return ("tcp", str(req.get("send", "")), int(req.get("read_bytes", 256) or 256))


def _tls_request(group: List[Template]) -> Dict:
    """Everything a port's TLS templates want to know, asked in one probe."""
    versions, ciphers = [], ""
    for t in group:
        req = t.request or {}
        versions += [str(v) for v in (req.get("probe_versions") or []) if str(v) not in versions]
        ciphers = ciphers or str(req.get("probe_ciphers") or "")
    return {k: v for k, v in (("probe_versions", versions), ("probe_ciphers", ciphers)) if v}


def _line(text, limit: int = 120) -> str:
    """One printable line of text a server sent."""
    clean = "".join(c if c.isprintable() else " " for c in str(text or ""))
    return " ".join(clean.split())[:limit]


def _maybe_tls(resp: Response, port: int) -> bool:
    """Could this answer to a plain HTTP request come from a TLS port? The server says so,
    it could not make sense of the request, or it sends the browser to https right here."""
    if resp.status in _WRONG_SCHEME_STATUS or _WRONG_SCHEME_RE.search(resp.body or ""):
        return True
    if not 300 <= resp.status < 400:
        return False
    try:
        to = urlsplit(resp.headers.get("location", ""))
        return to.scheme.lower() == "https" and (to.port or 443) == port
    except ValueError:
        return False


def _failure(proto: str, host: str, port: Optional[int], error: str) -> str:
    """Why a probe got no answer, naming the service: the list of modules shows this alone."""
    where = f"{url_host(host)}:{port}" if port else host
    if "Connection refused" in error or "Errno 111" in error:
        return f"{where} refused the connection"
    return f"{proto} probe of {where} failed: {error.removeprefix(f'{proto} error: ')}"


class DetectRunner:
    def __init__(self, templates: List[Template], transport: Transport, config, *,
                 gate_ok: bool, module_name: str = "red.detect",
                 should_stop: Optional[Callable[[], bool]] = None,
                 sleep=time.sleep, monotonic=time.monotonic) -> None:
        self.templates = list(templates)
        self.transport = transport
        self.gate_ok = bool(gate_ok)
        self.module_name = module_name
        self._stop = should_stop or (lambda: False)
        self.limits = Limits(
            timeout=float(getattr(config, "detect_timeout_seconds", 7.0)),
            max_redirects=int(getattr(config, "detect_max_redirects", 2)),
            max_body=int(getattr(config, "detect_max_body_bytes", 65536)),
            should_stop=self._stop)
        self.per_host_interval = float(getattr(config, "detect_per_host_interval_seconds", 0.5))
        self.max_requests = int(getattr(config, "detect_max_requests", 300))
        self.evidence_bytes = int(getattr(config, "detect_evidence_bytes", 2048))
        self._sleep = sleep
        self._now = monotonic
        self._last_host: Dict[str, float] = {}
        self.stats = RunnerStats()

    # --- the public entry -------------------------------------------------
    def probe_service(self, host: str, port: Optional[int], service: str = "", *,
                      store, kb=None, log=None, scheme: Optional[str] = None,
                      tls: bool = False, sure: bool = True) -> RunnerStats:
        """Probe one service, emitting findings/facts. Returns cumulative stats.
        ``scheme`` / ``tls`` / ``sure`` are core.detect.targets.classify's verdict for
        the port; left out, it is derived from the service name. Never raises."""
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

        if scheme is None:
            scheme, tls, sure = classify(port_i, service)
        # A template that names this very port is reason enough to ask it.
        named = {t.protocol for t in self.templates if port_i in t.port_hints}
        if not scheme and "http" in named:
            scheme, _tls, _sure = classify(port_i)
            scheme, sure = scheme or "http", False
        tls = tls or "tls" in named

        root = None
        if scheme and not sure and any(t.protocol == "http" for t in self.templates):
            scheme, root = self._settle(host, port_i or 0, scheme, store, log)
            if self.stats.budget_hit or self.stats.stopped:
                return self.stats
            tls = tls and scheme != "http"      # it answered in clear text: no TLS here
            if scheme:
                self._confirm_web(store, host, port_i, scheme)
        tls = tls or scheme == "https"

        # Gather applicable templates across protocols, honoring the intrusive gate.
        also = [scheme] + (["tls"] if tls else [])
        selected: List[Template] = []
        for proto in _PROTOCOLS:
            if (proto == "http" and not scheme) or (proto == "tls" and not tls):
                continue
            for t in select_templates(self.templates, protocol=proto, port=port_i,
                                      service=service, also=also):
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

        silent = ""                         # a protocol this port stopped answering
        unsure: Dict[int, List[str]] = {}   # an error of the server -> the templates it met
        for key, group in groups.items():
            if self.stats.budget_hit:
                break
            proto = group[0].protocol
            if proto == silent:
                continue
            request = _tls_request(group) if proto == "tls" else dict(group[0].request or {})
            if proto == "http":
                request.setdefault("scheme", scheme)
            if key == _ROOT_GET and root is not None:
                resp = root                 # already fetched to learn the scheme
            else:
                resp = self._do_probe(proto, host, port_i or 0, request, store, log)
            if resp is None:
                break                       # budget spent, or the operator's stop
            if not resp.ok:
                self._skip(store, host, port_i, _failure(proto, host, port_i, resp.error))
                silent = proto              # it will not answer the next path either
                continue
            if resp.tls_inconclusive and self._stop():
                self.stats.stopped = True   # not the server's doing
            elif resp.tls_inconclusive:
                self._skip(store, host, port_i,
                           "the server gave no usable answer to some old-protocol or "
                           "weak-cipher offers, so those checks prove nothing here")
            self._facts(kb, host, port_i, proto, request, resp, group)
            self._learn_server(store, host, port_i, resp)
            for t in group:
                try:
                    if evaluate_matchers(resp, t):
                        self._emit(store, host, port_i, t, resp, request)
                    elif proto == "http" and (resp.status >= 500 or resp.status == 429):
                        unsure.setdefault(resp.status, []).append(t.id)
                except Exception as e:  # noqa: BLE001 — one template can't abort the run
                    if log:
                        log.debug("detect: template %s eval error: %s", t.id, e)
        if unsure:
            self._skip(store, host, port_i, "the server answered with an error ("
                       + ", ".join(f"HTTP {status}" for status in sorted(unsure))
                       + "), as one does that is starting or overloaded, so some checks prove "
                       "nothing here", names=sorted(i for ids in unsure.values() for i in ids))
        return self.stats

    def _settle(self, host, port, scheme, store, log) -> Tuple[str, Optional[Response]]:
        """Ask a port that is only GUESSED to be a web server for its front page.
        Returns the scheme that works and the page, or ("", None) when it does not
        speak HTTP (which is not a failure: nobody said it did). An answer to the plain
        request that may come from a TLS port counts only if https gets none; a port that
        says it wants TLS is https even so, without a page."""
        plain = None
        for candidate in (scheme, "https" if scheme == "http" else "http"):
            resp = self._do_probe("http", host, port,
                                  {"method": "GET", "path": "/", "scheme": candidate},
                                  store, log)
            if resp is None:
                return "", None
            if resp.ok and (candidate == "https" or not _maybe_tls(resp, port)):
                return candidate, resp
            if resp.ok:
                plain = resp
        if plain is not None:
            says_tls = _WRONG_SCHEME_RE.search(plain.body or "")
            return ("https", None) if says_tls else ("http", plain)
        if log:
            log.debug("detect: %s:%s does not answer HTTP", host, port)
        return "", None

    # --- transport with budget + per-host rate cap ------------------------
    def _do_probe(self, proto, host, port, request, store, log) -> Optional[Response]:
        """One request; None when no more may be made (budget spent, or stopped)."""
        if self._stop():
            self.stats.stopped = True
            return None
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
        tags = list(t.tags) + ["detect"] + ([f"port:{port}"] if port else [])
        # The port belongs in the title: the same weakness on two ports is two findings,
        # and the store drops exact repeats.
        store.add_finding(module=self.module_name, type=t.id, severity=t.severity,
                          target=host, title=t.name + (f" ({port}/tcp)" if port else ""),
                          detail=detail, evidence=evidence, tags=tags)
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
            if resp.tls_weak_ciphers:
                snippet += "; accepts=" + ",".join(resp.tls_weak_ciphers)
        else:
            snippet = f"banner: {resp.banner[:400]}"
        return (port_tag + _redact(snippet))[:self.evidence_bytes]

    # --- what a probe teaches about the port ------------------------------
    @staticmethod
    def _port_records(store, host, port) -> List[dict]:
        """The asset's record(s) of this TCP port (none for a bare store)."""
        assets = store.assets() if hasattr(store, "assets") else []
        return [p for a in assets if a.ip == host for p in a.ports
                if isinstance(p, dict) and p.get("port") == port
                and p.get("proto", "tcp") in ("", "tcp")]

    def _confirm_web(self, store, host, port, scheme: str) -> None:
        """A web server answered on a port nmap could not tell more about than its table's
        name ("3000/tcp ppp", "8080/tcp http-proxy"): put on record that it did, and whether
        inside TLS, the way a version scan would have (conf 10 = it answered)."""
        for p in self._port_records(store, host, port):
            name = p.get("service") or ""
            if classify(port, name, tunnel=p.get("tunnel"), method=p.get("method"))[2]:
                continue                    # nmap did hear from it
            # The hint ("Home Assistant") is a guess from the port number as well: it stands
            # if the name beside it was right.
            hint = p.get("hint", "") if classify(None, name)[0] else ""
            store.add_asset(ip=host, ports=[{
                "port": p["port"], "proto": p.get("proto", "tcp"), "service": "http",
                "tunnel": "ssl" if scheme == "https" else "", "method": "probed", "conf": 10,
                "service_nmap": "" if name == "http" else name, "hint": hint}])

    def _learn_server(self, store, host, port, resp: Response) -> None:
        """Copy a version the web server states about itself onto the port record when
        recon has none (its version scan ran out of time), so CVE matching sees it."""
        m = _SERVER_RE.match(resp.headers.get("server", "")) if resp.protocol == "http" else None
        for p in self._port_records(store, host, port) if m else ():
            if not p.get("product") and not p.get("version"):
                store.add_asset(ip=host, ports=[{
                    "port": p["port"], "proto": p.get("proto", "tcp"),
                    "product": _SERVERS[m.group(1).lower()], "version": m.group(2),
                    "extrainfo": _line(m.group(3), 80), "product_source": "http-header"}])

    # --- facts to KB ------------------------------------------------------
    def _facts(self, kb, host, port, proto, request, resp: Response,
               group: List[Template]) -> None:
        if kb is None:
            return
        try:
            if proto == "http":
                attrs = {"host": host, "port": port, "path": request.get("path", "/"),
                         "status": resp.status, "scheme": request.get("scheme", "")}
                title = _TITLE_RE.search(resp.body or "")
                if title and _line(title.group(1)):
                    attrs["title"] = _line(title.group(1))
                if resp.headers.get("location") and 300 <= resp.status < 400:
                    attrs["location"] = _line(resp.headers["location"], 300)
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

    def _skip(self, store, host, port, reason: str, names: Sequence[str] = ()) -> None:
        """Note what was not checked. ``names``: only these templates, not all of them."""
        self.stats.skipped += 1
        store.add_finding(module=self.module_name, type="skipped",
                          severity=Severity.INFO, target=host,
                          title="Detection probe skipped"
                                + (f" ({port}/tcp)" if port else ""),
                          detail=f"skipped: {reason}",
                          evidence=" ".join(p for p in (
                              f"{port}/tcp" if port else "",
                              f"not checked: {', '.join(names)}" if names else "") if p),
                          tags=["detect", "skipped"])
