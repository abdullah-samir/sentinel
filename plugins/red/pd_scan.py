# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""red.pd_scan — ProjectDiscovery active web recon (Scan Engine v3, Phase S4).

For each IN-SCOPE http/s service, runs httpx (fingerprint/title/status/tech),
tlsx (certificate), and nuclei (CURATED tags only: CVEs, exposures, misconfiguration,
technology, TLS; from the cached template set) and turns their JSONL
into web_app / tls_cert / vuln facts + findings — CVEs carried through from nuclei
classifications. Results merge with native red.detect / blue.vuln_match via the KB
keys (web_app host|port|path, tls_cert host|port, vuln host|port|cve).

What counts as a web service is decided by what recon learned about the port, not by its
number (core.detect.targets). A task is about a HOST: nuclei takes long to load its
templates, so all web services of one host share one nuclei run. Templates for WordPress and
other products that show themselves on their front page run only where it shows them: they are
a quarter of all requests.

ACTIVE but scope-locked fail-closed: it probes a host only when that host is
inside the run's authorized scope — a passively-observed out-of-scope host is NEVER
probed, nor is the appliance itself or a broadcast address. Denial-of-service and fuzz
templates never run; intrusive and default-login ones are excluded unless the EXISTING
offensive gate passes (same mechanism as red.detect). Nothing outside the lab is
contacted: no update checks, no out-of-band callback server, no DNS/whois templates, and
no redirect is followed (a device may send its visitors to its maker's cloud).

Everything is bounded: detect_max_ports_per_host and pd_max_requests cap the probed
services, pd_rate_limit / pd_timeout_seconds bound each tool, pd_nuclei_timeout_seconds
bounds nuclei per web server and pd_nuclei_budget_seconds over the run, of which every one
gets its share. A nuclei run that is cut off, or gives up on a server that stopped answering,
keeps what it found and says so; services a limit or the operator's stop left out are named in
a finding. The subprocess layer (`_exec`) is module-level so tests inject fixture JSONL with
zero network.
"""
from __future__ import annotations

import logging
import os
import re
import time
from collections import Counter
from typing import Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from core.detect.targets import (Service, TargetGate, classify, known_services,
                                 make_service, name_left_out, service_url,
                                 triggered_service, url_host, within_limit)
from core.enrichment import part_wanted
from core.gating import offensive_gate_ok
from core.module import Manifest, Module
from core.registry import register
from core.schema import Severity
from core.projectdiscovery import (STOPPED, TIMED_OUT, ToolRun, find_tool, load_jsonl,
                                    parse_httpx, parse_nuclei, parse_tlsx, request_rate, run_tool,
                                    templates_dir, templates_present)
from core.tripwire.view import own_doors

log = logging.getLogger("sentinel.red.pd_scan")

# nuclei's own tag names (they are singular: "cves" or "misconfiguration" select nothing).
_CURATED_TAGS = ["cve", "exposure", "misconfig", "tech", "ssl"]
# What a microcontroller gets, slowly: thousands of requests for server software it cannot
# be running would only knock it off the network.
_GENTLE_TAGS = ["iot", "ssl"]
_GENTLE_RATE = 10
_NEVER_TAGS = ["dos", "fuzz", "fuzzing"]
_GATED_TAGS = ["intrusive", "default-login"]
# Products that show themselves on their front page, and whose templates look at the root of a
# site only. Where the front page does not show one, its templates cannot find anything.
_SHOWS_ITSELF = {"wordpress": ["wordpress", "wp", "wp-plugin", "wp-theme", "wpscan"],
                 "joomla": ["joomla"], "drupal": ["drupal"], "magento": ["magento"]}
# After 30 failed requests nuclei leaves a server alone, says only this and ends with 0.
_GAVE_UP = re.compile(r"Skipped (\S+) from target list as found unresponsive")
# Less than this is not worth starting nuclei for: it needs it to load the templates.
_MIN_NUCLEI_SECONDS = 30
_MAX_NAMES = 20                      # what one finding lists of the things a template matched
_RUN_NUCLEI_SECONDS = 1800           # over a whole run, unless configured

# The same defect as red.detect reports it: pd_scan finding type -> template id.
_SAME_IN_DETECT = {"tls_expired": "tls-cert-expired", "tls_self_signed": "tls-self-signed",
                   "tls_deprecated_protocol": "tls-deprecated-protocol"}

# (args, *, timeout, should_stop) -> (rc, stdout); tests replace it to serve fixture JSONL.
_exec = run_tool


def _gate_ok(ctx) -> bool:
    """The shared offensive gate (see core.gating): authorized lab AND (explicit
    per-run flag OR in-scope auto-authorization under max/full_spectrum). Governs
    intrusive templates only."""
    return offensive_gate_ok(ctx)


def _scheme_for(port: Optional[int], name: str, tunnel: str = "") -> str:
    """"http", "https" or "" (not a web service) for a port: see core.detect.targets."""
    return classify(port, name, tunnel=tunnel)[0]


def _seconds(config, attr: str, default: int) -> int:
    return int(getattr(config, attr, default) or default)


def _tool(config, name: str) -> str:
    """The program to start ('' = there is none, and nothing is started in its place)."""
    return find_tool(config, name)[0]


def run_httpx(url: str, config, vhost: Optional[str] = None,
              should_stop: Optional[Callable[[], bool]] = None) -> List[dict]:
    """Fingerprint one web service. ``url`` without a scheme ("host:port") lets httpx find
    out which one it speaks."""
    timeout = _seconds(config, "pd_timeout_seconds", 10)
    args = [_tool(config, "httpx"), "-json", "-silent", "-no-color",
            "-disable-update-check", "-status-code", "-title", "-web-server", "-tech-detect",
            "-location", "-timeout", str(timeout)]
    if "://" in url:
        args.append("-no-fallback-scheme")
    if vhost:                                 # E4: vhost-aware probe (Host header)
        args += ["-H", f"Host: {vhost}"]
    args += ["-u", url]
    _rc, out = _exec(args, timeout=timeout * 2 + 20, should_stop=should_stop)
    return parse_httpx(load_jsonl(out))


def run_tlsx(hostport: str, config,
             should_stop: Optional[Callable[[], bool]] = None) -> Dict[str, List[dict]]:
    timeout = _seconds(config, "pd_timeout_seconds", 10)
    args = [_tool(config, "tlsx"), "-json", "-silent", "-disable-update-check",
            "-timeout", str(timeout), "-u", hostport]
    _rc, out = _exec(args, timeout=timeout + 20, should_stop=should_stop)
    return parse_tlsx(load_jsonl(out))


def _merged(matches: List[dict]) -> List[dict]:
    """nuclei reports a template once per thing it matched, e.g. per missing header. Those of
    one template at one address become one match, with what each was about in ``names``. A CVE
    is left as it is: it has its own finding."""
    out: List[dict] = []
    first: Dict[tuple, dict] = {}
    for r in matches:
        if r.get("cves"):
            out.append(r)
            continue
        key = (r["template_id"], r.get("matched_at"))
        if key not in first:
            first[key] = {**r, "names": []}
            out.append(first[key])
        name = ": ".join(t for t in (r.get("matcher"), ", ".join(r.get("extracted") or [])) if t)
        if name and name not in first[key]["names"]:
            first[key]["names"].append(name)
    for r in first.values():
        r["names"].sort()                    # nuclei answers in any order
        if len(r["names"]) > _MAX_NAMES:
            r["names"][_MAX_NAMES:] = [f"and {len(r['names']) - _MAX_NAMES} more"]
    return out


def _not_there(fronts: List[Optional[List[str]]]) -> List[str]:
    """The products of _SHOWS_ITSELF that none of these front pages shows, given what httpx
    recognised on each. None stands for a front page that nobody has seen."""
    if not fronts or None in fronts:
        return []
    seen = " ".join(name for front in fronts for name in front or []).lower()
    return [product for product in _SHOWS_ITSELF if product not in seen]


def run_nuclei(urls, config, *, gate_ok: bool, vhost: Optional[str] = None,
               seconds: Optional[int] = None, gentle: bool = False,
               absent: Iterable[str] = (),
               should_stop: Optional[Callable[[], bool]] = None) -> Tuple[List[dict], ToolRun]:
    """Run the curated templates against the web services of one host, but not those for the
    products in ``absent`` (see _not_there). Returns ``(matches, run)``; the matches are kept
    whatever ended the run (see run_tool)."""
    urls = [urls] if isinstance(urls, str) else list(urls)
    rate = request_rate(config, urlsplit(urls[0]).hostname or "")
    never = _NEVER_TAGS + ([] if gate_ok else _GATED_TAGS) \
        + [tag for product in absent for tag in _SHOWS_ITSELF[product]]
    # -disable-redirects: a few hundred templates would follow a redirect to ANY host. What
    # they would have found behind one within the device is the price.
    args = [_tool(config, "nuclei"), "-jsonl", "-no-color", "-omit-raw",
            "-omit-template", "-disable-update-check", "-no-interactsh", "-disable-redirects",
            "-t", os.path.realpath(templates_dir(config)),   # nuclei follows no link
            "-tags", ",".join(_GENTLE_TAGS if gentle else _CURATED_TAGS),
            "-exclude-type", "dns,whois",
            "-exclude-tags", ",".join(never),
            "-timeout", str(_seconds(config, "pd_timeout_seconds", 10)),
            "-rate-limit", str(min(rate, _GENTLE_RATE) if gentle else rate),
            # templates at a time; the web server of a router or camera takes few connections
            "-concurrency", "2" if gentle else "10"]
    if gentle:
        args += ["-bulk-size", "1"]
    if vhost:                             # E4: vhost-aware probe (Host header)
        args += ["-H", f"Host: {vhost}"]
    for url in urls:
        args += ["-u", url]
    run = _exec(args, timeout=seconds or _seconds(config, "pd_nuclei_timeout_seconds", 420),
                should_stop=should_stop)
    run = run if isinstance(run, ToolRun) else ToolRun.of(*run)
    return parse_nuclei(load_jsonl(run[1])), run


def run_naabu(host: str, config,
              should_stop: Optional[Callable[[], bool]] = None) -> List[int]:
    """Optional fast port backend (OFF by default). Rate-bounded."""
    args = [_tool(config, "naabu"), "-json", "-silent",
            "-rate", str(request_rate(config, host)),
            "-host", host]
    _rc, out = _exec(args, timeout=_seconds(config, "pd_timeout_seconds", 10) + 30,
                     should_stop=should_stop)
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
        description="httpx/tlsx/nuclei against in-scope web services; curated "
                    "templates, intrusive ones gated; scope-locked fail-closed.",
        requires_tools=["httpx", "nuclei"],
        consumes=["service"], provides=["pd_scan"],
        produces=["web_app", "tls_cert", "vuln"],
        offensive=False, phase="S4", display="Active web recon")

    def is_available(self, ctx) -> Tuple[bool, str]:
        # Said here, not only in run(): a follow-up that returns without having looked
        # counts as a host that was checked. The orchestrator notes it once per run.
        return self._tools_ready(getattr(ctx, "config", None))

    def _tools_ready(self, cfg) -> Tuple[bool, str]:
        if not bool(getattr(cfg, "pd_enabled", True)):
            return (False, "pd_scan disabled (pd_enabled=false)")
        why = find_tool(cfg, "httpx")[1] or find_tool(cfg, "nuclei")[1]
        if not why and not templates_present(cfg):
            why = "no nuclei templates cached (run `sentinel pd-update` out-of-band)"
        return (not why, why)

    # --- target resolution (scope-locked) --------------------------------
    def _targets(self, ctx, guard: TargetGate, stop) -> List[Service]:
        """Web and TLS services not probed yet. Triggered: those of the triggered host
        (the service that fired the trigger first); standalone: those of every host."""
        trig = getattr(ctx, "trigger", None)
        if trig:
            first = triggered_service(ctx, trig)
            if first is None:
                return []
            if not (first.web or first.tls or first.sure):   # nobody knows: ask httpx
                first = make_service(first.host, first.port, "http", method="table",
                                     fragile=first.fragile)
            services = [first] + [s for s in known_services(ctx, first.host)
                                  if s.port != first.port]
        else:
            services = known_services(ctx)
        done = self._done(ctx)
        allowed: List[Service] = []
        for s in services:
            if not (s.web or s.tls) or (s.host, s.port) in done:
                continue
            why = guard.problem(s.host, s.marked)
            if why:
                ctx.log.debug("pd_scan: %s:%s not probed (%s)", s.host, s.port, why)
            else:
                allowed.append(s)
        # optional naabu fast-port backend (default OFF)
        if bool(getattr(ctx.config, "pd_use_naabu", False)):
            allowed.extend(self._naabu_targets(ctx, allowed, stop))
        limit = _seconds(ctx.config, "detect_max_ports_per_host", 20)
        out, left_out = within_limit(allowed, limit, done)
        most = _seconds(ctx.config, "pd_max_requests", 1000)
        self._incomplete(ctx, left_out, f"no more than {limit} web/TLS ports are probed per "
                                        "host (detect_max_ports_per_host)")
        self._incomplete(ctx, out[most:], f"no more than {most} services are probed at a "
                                          "time (pd_max_requests)")
        return out[:most]

    @staticmethod
    def _done(ctx) -> set:
        """The (host, port) pairs this run has dealt with, in whatever task."""
        return {tuple(x) for x in ctx.store.get("pd_scan.done", []) or []}

    def _incomplete(self, ctx, services: List[Service], why: str) -> None:
        name_left_out(ctx, self.manifest.name,
                      "Active web recon incomplete: {} web/TLS service(s) not (fully) probed",
                      services, why, ["pd", "skipped", "coverage"])

    def _naabu_targets(self, ctx, found: List[Service], stop) -> List[Service]:
        extra: List[Service] = []
        own, doors = own_doors(ctx.config)      # the Tripwire's: no services of this box
        seen = {(s.host, s.port) for s in found} | {(own, port) for port in doors}
        for host in sorted({s.host for s in found}):
            if stop():
                break
            for port in run_naabu(host, ctx.config, should_stop=stop):
                s = make_service(host, port)
                if s.web and (host, port) not in seen:
                    seen.add((host, port))
                    extra.append(s)
        return extra

    # --- run --------------------------------------------------------------
    def run(self, ctx) -> None:
        cfg = ctx.config
        triggered = bool(getattr(ctx, "trigger", None))
        ready, why = self._tools_ready(cfg)
        if not ready:
            if not triggered:                 # called without is_available's answer
                self._skip(ctx, why)
            return
        stop = getattr(ctx, "should_stop", None) or (lambda: False)
        gate, guard = _gate_ok(ctx), TargetGate(ctx)
        targets = self._targets(ctx, guard, stop)
        if not targets:
            if not triggered:
                self._skip(ctx, "no in-scope web service to probe")
            return

        by_host: Dict[str, List[Service]] = {}
        for s in targets:
            by_host.setdefault(s.host, []).append(s)
        counts: Counter = Counter()
        hosts = list(by_host)
        for i, host in enumerate(hosts):
            ctx.store.set("pd_scan.done", sorted(
                self._done(ctx) | {(s.host, s.port) for s in by_host[host]}))
            try:
                queue = self._nuclei_queue(ctx, guard, by_host, hosts[i + 1:])
                if not self._probe_host(ctx, host, by_host[host], gate, stop, counts, queue):
                    self._incomplete(ctx, [s for h in hosts[i:] for s in by_host[h]],
                                     "the run was stopped")
                    break
            except Exception as e:  # noqa: BLE001 — never crash the run
                ctx.log.error("pd_scan: %s failed: %s", host, e)
                ctx.store.add_finding(
                    module=self.manifest.name, type="module_error", severity=Severity.LOW,
                    target=host, title="pd_scan probe failed", detail=str(e),
                    tags=["pd", "error"])
        n_vhost = self._probe_vhosts(ctx, gate) if part_wanted(ctx, "vhost") else 0
        if not gate:
            ctx.log.info("pd_scan: intrusive templates excluded (gate closed)")
        ctx.log.info("pd_scan: %d target(s) -> %d web, %d tls, %d nuclei, %d vhost "
                     "finding(s)", len(targets), counts["web"], counts["tls"], counts["nuclei"],
                     n_vhost)

    def _probe_host(self, ctx, host, services: List[Service], gate, stop, counts: Counter,
                    queue: int) -> bool:
        """Everything about one host. False when the operator's stop came before nuclei had
        its turn, i.e. when none of its services counts as fully probed."""
        have_tlsx = bool(_tool(ctx.config, "tlsx"))
        urls, fronts = [], []
        for s in services:
            if stop():
                return False
            web, url, front = self._probe_httpx(ctx, s, stop) if s.web else (0, "", None)
            counts["web"] += web
            if url:
                urls.append(url)
                fronts.append(front)
            if have_tlsx and (s.tls or url.startswith("https")) and not stop():
                counts["tls"] += self._probe_tlsx(ctx, host, s.port, stop)
        if stop():
            return False
        if urls:
            counts["nuclei"] += self._probe_nuclei(
                ctx, host, urls, gate, gentle=any(s.fragile for s in services), queue=queue,
                absent=_not_there(fronts))
        return True

    def _probe_vhosts(self, ctx, gate) -> int:
        """E4: for any IN-SCOPE vhost web_app fact (from red.vhost_enum), probe the
        IP with a Host: <vhost> header so virtual hosts are assessed too. A no-op
        when no vhost facts exist (legacy/standard), keeping those runs unchanged."""
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return 0
        stop = getattr(ctx, "should_stop", None) or (lambda: False)
        guard = TargetGate(ctx)
        seen = {tuple(k) for k in ctx.store.get("pd_scan.vhosts", []) or []}
        n = 0
        for f in kb.get_facts("web_app"):
            a = f.attributes
            vhost = a.get("vhost")
            host = str(a.get("host", "") or "")
            port = a.get("port")
            if not vhost or not host or port in (None, ""):
                continue
            if not guard.allows(host, bool(a.get("in_scope"))):
                continue
            key = (host, str(port), vhost)
            if key in seen:
                continue
            if stop():
                break
            seen.add(key)
            ctx.store.set("pd_scan.vhosts", sorted(seen))      # once per run
            scheme = a.get("scheme") or _scheme_for(port, "") or "https"
            url = service_url(scheme, host, port)
            try:
                for w in run_httpx(url, ctx.config, vhost=vhost, should_stop=stop):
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

    def _probe_httpx(self, ctx, s: Service, stop) -> Tuple[int, str, Optional[List[str]]]:
        """Fingerprint one service. Returns ``(findings, url for nuclei, front)``; no url means
        the port was only guessed to be a web server and does not answer as one. ``front``:
        what was recognised on its front page, None when that was not seen."""
        found = run_httpx(s.url if s.sure else f"{url_host(s.host)}:{s.port}", ctx.config,
                          should_stop=stop)
        if not found:
            ctx.log.info("pd_scan: httpx got no answer from %s:%s", s.host, s.port)
            return 0, s.url if s.sure else "", None
        n = 0
        scheme, front = s.scheme, []
        for w in found:
            # a redirect, a sign-in or an error does not show what is behind it
            if front is not None and re.fullmatch(r"2..|404", str(w.get("status") or "")):
                front += w.get("tech") or []
            else:
                front = None
            if w.get("scheme") in ("http", "https"):
                scheme = w["scheme"]
            self._fact(ctx, "web_app", {
                "host": s.host, "port": s.port, "path": "/", "scheme": scheme,
                "server": w.get("server", ""), "title": w.get("title", ""),
                "status": w.get("status", ""), "location": w.get("location", ""),
                "tech": ",".join(w.get("tech", []))}, 0.7)
            ctx.store.add_asset(ip=s.host, extra={"pd_scanned": True})
            known = [f"{label}: {value}" for label, value in (
                ("title", w.get("title", "")), ("technology", ", ".join(w.get("tech") or [])))
                if value]
            if w.get("server") or known:
                ctx.store.add_finding(
                    module=self.manifest.name, type="web_fingerprint",
                    severity=Severity.INFO, target=s.host,
                    title=f"HTTP service {service_url(scheme, s.host, s.port)}"
                          + (f" — {w.get('server')}" if w.get("server") else ""),
                    detail="; ".join(known),
                    evidence=f"httpx status={w.get('status','')} server={w.get('server','')}",
                    tags=["pd", "httpx", "web", f"port:{s.port}"])
                n += 1
        return n, service_url(scheme, s.host, s.port), front

    def _probe_tlsx(self, ctx, host, port, stop) -> int:
        res = run_tlsx(f"{url_host(host)}:{port}", ctx.config, should_stop=stop)
        for c in res.get("certs", []):
            self._fact(ctx, "tls_cert", {
                "host": host, "port": port, "subject": c.get("subject", ""),
                "issuer": c.get("issuer", ""), "not_after": c.get("not_after", ""),
                "san": ",".join(c.get("san") or []), "version": c.get("version", "")}, 0.7)
        # red.detect reads the same certificate: one defect is reported once.
        known = {(f.type, t) for f in ctx.store.findings()
                 if f.module == "red.detect" and f.target == host for t in f.tags or []}
        n = 0
        for f in res.get("findings", []):
            if (_SAME_IN_DETECT.get(f["type"]), f"port:{port}") in known:
                continue
            # Per-port titles differ (e.g. "(443/tcp)" vs "(8443/tcp)"), so the
            # Store's exact-dup suppression keeps each — the old type+target-only
            # guard dropped the same cert defect found on a second port.
            ctx.store.add_finding(
                module=self.manifest.name, type=f["type"], severity=f["severity"],
                target=host, title=f["title"], detail=f.get("detail", ""),
                evidence=f.get("evidence", ""), tags=f.get("tags", []))
            n += 1
        return n

    # --- nuclei -----------------------------------------------------------
    def _nuclei_queue(self, ctx, guard, by_host: Dict[str, List[Service]], waiting) -> int:
        """How many more web servers nuclei is expected to be asked about: those of the hosts
        after this one, and in a follow-up chain, where every task is one host, all the ones
        of the run that nobody has probed yet."""
        if getattr(ctx, "trigger", None):
            done = self._done(ctx)
            return len({(s.host, s.port) for s in known_services(ctx)
                        if s.web and s.host not in by_host and (s.host, s.port) not in done
                        and guard.allows(s.host, s.marked)})
        return sum(s.web for host in waiting for s in by_host[host])

    def _nuclei_seconds(self, ctx, queue: int = 0, servers: int = 1) -> int:
        """How long nuclei may work on the next host with its ``servers`` web servers: their
        share of what is left for the run when ``queue`` more come after them, within the
        limit for each. What they do not use goes to the ones after them. 0 = nothing left."""
        cfg = ctx.config
        most = servers * max(_MIN_NUCLEI_SECONDS, _seconds(cfg, "pd_nuclei_timeout_seconds", 420))
        budget = self._nuclei_budget(ctx)
        if not budget:
            return most
        left = budget - float(ctx.store.get("pd_scan.nuclei_seconds", 0) or 0)
        if left < _MIN_NUCLEI_SECONDS:
            return 0
        return int(min(most, max(_MIN_NUCLEI_SECONDS, left * servers / (servers + queue))))

    @staticmethod
    def _nuclei_budget(ctx) -> int:
        """Seconds nuclei may use over the whole run (0 = only the limit per web server). A
        follow-up chain with a time budget gives nuclei at most half of it, so the other
        follow-ups still get their turn; an uncapped profile ("max") is not cut here."""
        cfg = ctx.config
        options = getattr(ctx, "enrichment", None)
        chain = int((getattr(options, "wall_clock_seconds", 0) if options is not None
                     else getattr(cfg, "chain_wall_clock_seconds", 0)) or 0)
        budget = max(0, int(getattr(cfg, "pd_nuclei_budget_seconds", 0) or 0))
        if not budget and not (options is not None and chain == 0):
            budget = _RUN_NUCLEI_SECONDS
        if getattr(ctx, "trigger", None) and chain:
            budget = min(budget, chain // 2)
        return budget

    def _probe_nuclei(self, ctx, host, urls: List[str], gate, gentle: bool = False,
                      queue: int = 0, absent: Iterable[str] = ()) -> int:
        seconds = self._nuclei_seconds(ctx, queue, len(urls))
        if not seconds:
            self._nuclei_note(ctx, host, "skipped", "Nuclei did not run",
                              "the time nuclei may use in this run was already spent on "
                              "other hosts", urls)
            return 0
        started = time.monotonic()
        matches, run = run_nuclei(
            urls, ctx.config, gate_ok=gate, seconds=seconds, gentle=gentle, absent=absent,
            should_stop=getattr(ctx, "should_stop", None))
        # its templates also try other ports of the host: silence there means nothing
        rc, silent = run[0], sorted(set(_GAVE_UP.findall(run.said))
                                    & {u.split("://", 1)[-1] for u in urls})
        ctx.store.set("pd_scan.nuclei_seconds",
                      float(ctx.store.get("pd_scan.nuclei_seconds", 0) or 0)
                      + time.monotonic() - started)
        n = 0
        # nuclei answers in any order, and the first match gives a finding its port and title
        for r in sorted(_merged(matches), key=lambda r: (str(r.get("port") or "").zfill(5),
                                                         r["template_id"])):
            n += self._record_match(ctx, host, urls, r)
        kept = f"The {len(matches)} match(es) it had by then are kept. " if matches else ""
        why = [f"it was still working after {seconds} s"] if rc == TIMED_OUT else \
            ["the run was stopped"] if rc == STOPPED else []
        if silent:
            why.append(f"it gave up on {', '.join(silent)}, which stopped answering")
        if why:
            self._nuclei_note(ctx, host, "scan_timeout", "Nuclei was cut short",
                              f"{'; '.join(why)}. {kept}Checks it had not reached prove nothing",
                              urls)
        elif rc != 0 and not matches:
            self._nuclei_note(ctx, host, "module_status", "Nuclei failed",
                              f"it ended with exit code {rc} and no result"
                              + (f": {run.error}" if run.error else ""), urls)
        return n

    def _nuclei_note(self, ctx, host, ftype, title, why, urls) -> None:
        ctx.log.info("pd_scan: %s: %s (%s)", host, title.lower(), why)
        ctx.store.add_finding(
            module=self.manifest.name, type=ftype, severity=Severity.INFO, target=host,
            title=f"{title} on {host}", detail=f"{why[0].upper()}{why[1:]}.",
            evidence="nuclei " + " ".join(urls), tags=["pd", "nuclei", "coverage"])

    def _record_match(self, ctx, host, urls: List[str], r: dict) -> int:
        """One nuclei match as findings (+ vuln facts for its CVEs)."""
        rport = r.get("port") or urls[0].rsplit(":", 1)[-1]
        where = r.get("matched_at") or urls[0]
        n = 0
        for cve in r.get("cves", []):
            self._fact(ctx, "vuln", {
                "host": host, "port": rport, "cve": cve, "source": "nuclei",
                "severity": r["severity"], "template": r["template_id"]}, 0.8)
            proof = f"nuclei id={r['template_id']} cve={cve} sev={r['severity']}"
            known = self._known_vuln(ctx, host, cve, rport)
            if known is not None:
                self._add_proof(known, r["template_id"], where, rport, proof)
                continue
            ctx.store.add_finding(
                module=self.manifest.name, type="vuln", severity=r["severity"],
                target=host, title=f"{cve} — {r['name']}",
                detail=f"nuclei template {r['template_id']} matched {where}",
                evidence=proof,
                tags=["pd", "nuclei", "vuln", f"cve:{cve}", f"port:{rport}"])
            n += 1
        if not r.get("cves"):
            ctx.store.add_finding(
                module=self.manifest.name, type="pd_finding", severity=r["severity"],
                target=host, title=r["name"],
                detail=f"nuclei template {r['template_id']} matched {where}"
                       + (f" ({', '.join(r['names'])})" if r.get("names") else ""),
                evidence=f"nuclei id={r['template_id']} tags={','.join(r.get('tags', []))}",
                tags=["pd", "nuclei", f"port:{rport}"]
                     + [f"tag:{t}" for t in r.get("tags", [])[:5]])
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

    @staticmethod
    def _known_vuln(ctx, host, cve, port):
        """The finding that lists this CVE for the host already, best the one about `port`."""
        known = [f for f in ctx.store.findings()
                 if f.type == "vuln" and f.target == host and f"cve:{cve}" in (f.tags or [])]
        return next((f for f in known if f"port:{port}" in f.tags), known[0] if known else None)

    @staticmethod
    def _add_proof(known, template: str, where: str, port: str, proof: str) -> None:
        """A CVE stays one finding per host, whoever listed it first and from what. It gets
        what nuclei found and where; the port it was listed for stays the first."""
        if not re.search(rf"matched {re.escape(where)}\.?(\s|$)", known.detail):
            known.detail = (f"{known.detail.rstrip('. ')}. " if known.detail else "") \
                + f"nuclei template {template} also matched {where}"
        if proof not in known.evidence:
            known.evidence = "; ".join(t for t in (known.evidence, proof) if t)
        known.tags += [t for t in ("nuclei", f"port:{port}") if t not in known.tags]

    def _skip(self, ctx, reason: str) -> None:
        ctx.log.info("pd_scan: skipped — %s", reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target=(ctx.target or "(none)"), title="Active web recon skipped",
            detail=f"skipped: {reason}", tags=["pd", "skipped"])
