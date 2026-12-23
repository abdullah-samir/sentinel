# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""red.vhost_enum — cert-SAN / DNS -> in-scope virtual-host targets (Scan Engine
v4, Phase E4).

Reads tls_cert facts (subject CN + SAN), DNS-named host facts, the names devices gave
recon, and the names their web servers redirect to; de-duplicates against vhosts already
known, and REGISTERS each as a new web_app target (host=IP, port, vhost) on the ports
where that host really runs a web server, so detect / pd_scan / vuln_match can act on it.
Then asks the server for that site with ProjectDiscovery's httpx (Host: <vhost>) and
records what it serves. A name is never resolved: it is asked for at the host's address.

Scope-locked fail-closed (a name seen on a host outside the scope is NEVER added/probed;
a follow-up task keeps to its own host), bounded (vhost_max_targets /
vhost_timeout_seconds; what that or the operator's stop leaves out is named in a finding),
failure-isolated. The probe layer (``_probe``) is module-level so tests inject results
with zero network.
"""
from __future__ import annotations

import logging
from typing import Callable, Dict, List, Optional, Tuple

from core.detect.names import dns_name, known_names, redirect_name
from core.detect.targets import (Service, TargetGate, known_services, port_number, service_url,
                                 task_host)
from core.discovery import VhostCandidate, cert_hostnames
from core.enrichment import part_wanted
from core.module import Manifest, Module
from core.projectdiscovery import find_tool, load_jsonl, run_tool
from core.registry import register
from core.schema import Severity

log = logging.getLogger("sentinel.red.vhost_enum")

_SOURCE_TEXT = {"cert": "its TLS certificate", "dns": "DNS",
                "name": "the name the device goes by",
                "redirect": "a redirect sent by its web server"}


def _probe(ip: str, port, vhost: str, scheme: str, config,
           should_stop: Optional[Callable[[], bool]] = None) -> Optional[dict]:
    """Vhost-aware HTTP probe via httpx (Host: vhost). Returns a dict of what the
    virtual host served, or None (no httpx / error / no response). Module-level so
    tests monkeypatch it. Never raises."""
    timeout = int(getattr(config, "vhost_timeout_seconds", 10) or 10)
    args = [find_tool(config, "httpx")[0], "-json", "-silent", "-no-color",
            "-disable-update-check", "-no-fallback-scheme", "-title", "-web-server",
            "-timeout", str(timeout), "-H", f"Host: {vhost}",
            "-u", service_url(scheme, ip, port)]
    _rc, out = run_tool(args, timeout=timeout + 15, should_stop=should_stop)
    return next(iter(load_jsonl(out)), None)


@register
class VhostEnum(Module):
    manifest = Manifest(
        name="red.vhost_enum", category="red",
        title="Virtual-host discovery",
        description="cert SAN/CN + DNS names -> in-scope vhost web_app targets; "
                    "vhost-aware HTTP probe; scope-locked fail-closed.",
        requires_tools=["httpx"],
        consumes=["tls_cert", "host"], provides=["vhost_enum"],
        produces=["web_app", "observation"],
        offensive=False, phase="E4", display="Virtual-host discovery")

    def is_available(self, ctx) -> Tuple[bool, str]:
        cfg = getattr(ctx, "config", None)
        if not bool(getattr(cfg, "vhost_enum_enabled", True)):
            return (False, "vhost_enum disabled (vhost_enum_enabled=false)")
        why = find_tool(cfg, "httpx")[1]     # without it no site can be asked for
        return (not why, why)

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
        cands = self._candidates(ctx, kb)
        if not cands:
            if not triggered:
                self._skip(ctx, "no name to try on an in-scope web server")
            return
        budget = max(1, int(getattr(cfg, "vhost_max_targets", 100) or 100))
        self._incomplete(ctx, cands[budget:], f"no more than {budget} names are tried at a "
                                              "time (vhost_max_targets)")
        cands = cands[:budget]

        done = n_probed = 0
        ask = part_wanted(ctx, "vhost")          # else the names are listed, not tried
        stop = getattr(ctx, "should_stop", None) or (lambda: False)
        for c in cands:
            if stop():
                break
            probed = 0
            try:
                self._register(ctx, c)
                probed = self._probe_vhost(ctx, c, stop) if ask else 0
            except Exception as e:  # noqa: BLE001 — never crash the run
                ctx.log.error("vhost_enum: %s failed: %s", c.key(), e)
            if not probed and stop():
                break                       # it was cut short
            done, n_probed = done + 1, n_probed + probed
        self._incomplete(ctx, cands[done:], "the run was stopped")
        ctx.log.info("vhost_enum: %d candidate(s) -> %d %s, %d answered",
                     len(cands), done, "tried" if ask else "listed", n_probed)

    def _candidates(self, ctx, kb) -> List[VhostCandidate]:
        """Every (host, web port, name) worth asking for that is not known yet.

        A certificate belongs to the port that showed it. Any other name belongs to the
        host: it is tried on each port where the host runs a web server, and nowhere when
        it runs none (there is no server to ask). A port that only looks like one, by its
        number or by nmap's table, counts once it has answered a request."""
        gate, only = TargetGate(ctx), task_host(ctx)
        spoken = {(str(f.attributes.get("host", "")), port_number(f.attributes.get("port"))):
                  f.attributes.get("scheme", "") for f in kb.get_facts("web_app")
                  if not f.attributes.get("vhost")}
        web: Dict[str, List[Service]] = {}
        others = set()                      # open ports that are no web server, as far as known
        for s in known_services(ctx, only):
            if not (s.web and (s.sure or (s.host, s.port) in spoken)):
                others.add((s.host, s.port))
            elif gate.allows(s.host, s.marked):
                web.setdefault(s.host, []).append(s)

        out: List[VhostCandidate] = []
        for f in kb.get_facts("tls_cert") if part_wanted(ctx, "cert_discovery") else ():
            a = f.attributes
            ip, port = str(a.get("host", "")), port_number(a.get("port"))
            if only in ("", ip) and (ip, port) not in others \
                    and gate.allows(ip, bool(a.get("in_scope"))):
                out += [VhostCandidate(ip=ip, port=port, vhost=name, scheme="https", source="cert")
                        for name in map(dns_name, cert_hostnames(a)) if name]
        for ip, services in web.items():
            names = {dns_name(f.attributes.get("hostname")): "dns"
                     for f in kb.get_facts("host", ip=ip)}
            for n in known_names(ctx, ip):
                if n["source"] != "tls":              # that one is tied to its port, see above
                    names.setdefault(dns_name(n["name"]), "name")
            for f in kb.get_facts("web_app", host=ip):
                names.setdefault(redirect_name(f.attributes.get("location")), "redirect")
            out += [VhostCandidate(ip=ip, port=s.port, vhost=name, source=source,
                                   scheme=spoken.get((ip, s.port)) or s.scheme)
                    for name, source in names.items() if name for s in services]
        known, unique = self._known_vhosts(kb), {}
        for c in out:
            if c.key() not in known:
                unique.setdefault(c.key(), c)
        return sorted(unique.values(), key=lambda c: (c.ip, c.port or 0, c.vhost))

    def _register(self, ctx, c: VhostCandidate) -> None:
        self._fact(ctx, "web_app", {
            "host": c.ip, "port": c.port, "path": "/", "scheme": c.scheme,
            "vhost": c.vhost, "discovered_by": c.source}, 0.6, key=self._key(c))
        ctx.store.add_finding(
            module=self.manifest.name, type="vhost_discovered", severity=Severity.INFO,
            target=c.ip,
            title=f"Virtual host {c.vhost} on {c.ip}"
                  + (f":{c.port}" if c.port not in (None, "") else ""),
            detail=f"Discovered via {_SOURCE_TEXT.get(c.source, c.source)}; added as an "
                   f"in-scope {c.scheme} target.",
            evidence=f"{c.source}: {c.vhost} -> {c.ip}",
            tags=["vhost", c.source, f"vhost:{c.vhost}"]
                 + ([f"port:{c.port}"] if c.port not in (None, "") else []))

    def _probe_vhost(self, ctx, c: VhostCandidate, stop) -> int:
        res = _probe(c.ip, c.port, c.vhost, c.scheme, ctx.config, should_stop=stop)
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
            title=f"{c.vhost} ({service_url(c.scheme, c.ip, c.port)}) — "
                  f"{server or 'HTTP response'}",
            detail=f"title={title} status={status}",
            evidence=f"httpx Host:{c.vhost} status={status} server={server}",
            tags=["vhost", "httpx", f"vhost:{c.vhost}"]
                 + ([f"port:{c.port}"] if c.port not in (None, "") else []))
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

    def _incomplete(self, ctx, left_out: List[VhostCandidate], why: str) -> None:
        """Name what was not tried: a report that merely lacks it reads as if there were no
        such site."""
        if not left_out:
            return
        ctx.log.info("vhost_enum: %d name(s) left out: %s", len(left_out), why)
        names = [f"{c.vhost} on {service_url(c.scheme, c.ip, c.port)}" for c in left_out]
        named = ", ".join(names[:40]) + (", ..." if len(names) > 40 else "")
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target=(ctx.target or "(none)"),
            title=f"Virtual-host discovery incomplete: {len(names)} name(s) not tried",
            detail=f"skipped: {why}. These sites may exist without being in this report: {named}",
            evidence=named,
            tags=["vhost", "skipped", "coverage"])

    def _skip(self, ctx, reason: str) -> None:
        ctx.log.info("vhost_enum: skipped — %s", reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target=(ctx.target or "(none)"), title="Virtual-host discovery skipped",
            detail=f"skipped: {reason}", tags=["vhost", "skipped"])
