# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""red.name_discovery — give every in-scope host the name it goes by, and FEED
cert_discovery / dns_discovery / red.vhost_enum (Scan Engine v4, Phase E4b).

  * NAMES, cheapest source first. By now the run usually knows a name: the device told
    recon (mDNS, NetBIOS, SMB, RDP…), its certificate carries one, or its web server
    redirects to one (core.detect.names). A host without a full DNS name is looked up in
    reverse DNS (PTR), through the system's own resolver as ever: "SRV1" is a name, but only
    "srv1.corp.example" can be asked for on its web server. Nameless hosts go first, and a
    resolver that lets several lookups in a row time out is not asked again in this run. A
    name goes onto the host fact (key=ip; NO ``in_scope`` marker, so it can't re-trigger
    ``recon-discovered-host``, which needs in_scope:true) and onto the asset.
  * CERTIFICATES. An IN-SCOPE TLS service, on whatever port, that still has no tls_cert
    fact gets its cert grabbed with tlsx (best-effort) -> a tls_cert fact (CN + SAN). A
    FALLBACK that dedups on host|port, so it never duplicates a cert detect already
    produced (red.detect sorts before this module at the same trigger depth, so its certs
    land first). Done before the naming, which reads them.

Scope-locked fail-closed (every IP passes the run's boundary, the appliance's own are
skipped, and a follow-up task keeps to its own host), bounded
(``name_discovery_max_targets``; lookups that this or the operator's stop leaves out are
named in a finding), failure-isolated, and zero-network in tests (the module-level
``_reverse_dns`` / ``_grab_cert`` are monkeypatched). Produces only ``host`` (hostname) +
``tls_cert`` facts — never ``service`` — so it cannot self-loop; per-run scratch records
attempted IPs/endpoints so repeated trigger firings don't re-probe the same target.
"""
from __future__ import annotations

import logging
import socket
import time
from typing import Callable, Dict, List, Optional, Tuple

from core.detect.names import dns_name, known_names
from core.detect.targets import TargetGate, known_services, task_host, url_host
from core.discovery import clean_hostname
from core.enrichment import part_wanted
from core.module import Manifest, Module
from core.projectdiscovery import find_tool, load_jsonl, run_tool
from core.registry import register
from core.schema import Severity

log = logging.getLogger("sentinel.red.name_discovery")

# Reverse lookups that may time out in a row before the resolver counts as not answering.
_MAX_SLOW_LOOKUPS = 3


def _reverse_dns(ip: str, timeout: float = 6.0,
                 should_stop: Optional[Callable[[], bool]] = None) -> str:
    """PTR lookup for one IP -> cleaned FQDN, or "" (no record / error / not an FQDN).
    Module-level so tests monkeypatch it (zero network). Runs in a worker thread with a
    hard timeout so a hung resolver can't stall the run, nor hold up the operator's stop
    (the thread is abandoned)."""
    from concurrent.futures import ThreadPoolExecutor, wait

    def _lookup() -> str:
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:  # noqa: BLE001 — NXDOMAIN / timeout / malformed
            return ""

    ex = ThreadPoolExecutor(max_workers=1)
    try:
        answer, deadline = ex.submit(_lookup), time.monotonic() + timeout
        while not wait([answer], timeout=min(0.5, deadline - time.monotonic())).done:
            if time.monotonic() >= deadline or (should_stop is not None and should_stop()):
                return ""
        return clean_hostname(answer.result())
    except Exception:  # noqa: BLE001 — timeout etc.
        return ""
    finally:
        ex.shutdown(wait=False)   # abandon a hung lookup; never block the run


def _grab_cert(ip: str, port, config,
               should_stop: Optional[Callable[[], bool]] = None) -> Optional[dict]:
    """Grab a TLS cert via tlsx -> the first JSON record (dict), or None (no tlsx / error /
    no response). Module-level so tests monkeypatch it (zero network)."""
    timeout = int(getattr(config, "name_discovery_timeout_seconds", 6) or 6)
    args = [find_tool(config, "tlsx")[0], "-json", "-silent", "-disable-update-check", "-san",
            "-cn", "-timeout", str(timeout), "-u", f"{url_host(str(ip))}:{port}"]
    _rc, out = run_tool(args, timeout=timeout + 15, should_stop=should_stop)
    return next(iter(load_jsonl(out)), None)


class _Lookups:
    """The lookups of one run() call: may another one be made, and which were not."""

    def __init__(self, limit: int, should_stop: Optional[Callable[[], bool]]) -> None:
        self._limit = self._left = limit
        self.stop = should_stop or (lambda: False)
        self.not_made: Dict[str, List[str]] = {}           # why -> what

    def allow(self, what: str) -> bool:
        if self.stopped(what):
            return False
        if not self._left:
            self.not_made.setdefault(
                f"no more than {self._limit} lookups are made at a time "
                "(name_discovery_max_targets)", []).append(what)
            return False
        self._left -= 1
        return True

    def stopped(self, what: str) -> bool:
        """Was the run stopped, so that ``what`` was not (fully) looked up?"""
        if self.stop():
            self.not_made.setdefault("the run was stopped", []).append(what)
            return True
        return False


@register
class NameDiscovery(Module):
    manifest = Manifest(
        name="red.name_discovery", category="red",
        title="Name & cert discovery",
        description="Reverse-DNS in-scope hosts + grab TLS certs on in-scope HTTPS "
                    "services -> host(hostname)/tls_cert facts that feed vhost/cert/dns "
                    "discovery. Scope-locked fail-closed.",
        requires_tools=[],
        consumes=["service", "host"], provides=["name_discovery"],
        produces=["tls_cert", "host"],
        offensive=False, phase="E4", display="Name & cert discovery")

    def is_available(self, ctx) -> Tuple[bool, str]:
        # Reverse DNS needs no external tool: without tlsx only the cert grab is missing.
        if not bool(getattr(getattr(ctx, "config", None), "name_discovery_enabled", True)):
            return (False, "name_discovery disabled (name_discovery_enabled=false)")
        return (True, "")

    def run(self, ctx) -> None:
        cfg = ctx.config
        triggered = bool(getattr(ctx, "trigger", None))
        ready, why = self.is_available(ctx)
        if not ready:
            if not triggered:
                self._skip(ctx, why)
            return
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return
        limit = max(1, int(getattr(cfg, "name_discovery_max_targets", 256) or 256))
        lookups = _Lookups(limit, getattr(ctx, "should_stop", None))
        gate, only = TargetGate(ctx), task_host(ctx)

        def allowed(ip: str, marked) -> bool:
            return only in ("", ip) and gate.allows(ip, bool(marked))

        n_cert = self._fetch_certificates(ctx, kb, allowed, lookups) \
            if part_wanted(ctx, "cert_discovery") else 0
        n_named = self._name_hosts(ctx, kb, allowed, lookups)
        ctx.log.info("name_discovery: %d host(s) named, %d cert(s) grabbed",
                     n_named, n_cert)
        if n_named or n_cert:
            ctx.store.add_finding(
                module=self.manifest.name, type="name_discovery", severity=Severity.INFO,
                target=((ctx.target or "").strip() or "(scan)"),
                title=f"Name/cert discovery: {n_named} hostname(s), {n_cert} cert(s)",
                detail=f"Named {n_named} in-scope host(s) from what they say about "
                       f"themselves or reverse DNS, and grabbed {n_cert} TLS cert(s), to "
                       "feed cert/dns vhost discovery.",
                evidence=f"names={n_named} tlsx-certs={n_cert} budget={limit}",
                tags=["name", "dns", "cert"])
        elif not triggered and not lookups.not_made:
            self._skip(ctx, "no name or TLS certificate left to look up")
        for why, what in lookups.not_made.items():
            named = ", ".join(what[:40]) + (", ..." if len(what) > 40 else "")
            ctx.store.add_finding(
                module=self.manifest.name, type="skipped", severity=Severity.INFO,
                target=(ctx.target or "(none)"),
                title=f"Name & cert discovery incomplete: {len(what)} lookup(s) not made",
                detail=f"skipped: {why}. There may well be a name or a certificate for: {named}",
                evidence=named,
                tags=["name", "skipped", "coverage"])

    # Both steps keep per-run scratch of what they asked: a failed lookup leaves no fact, so
    # without it a 50-fanout host trigger would repeat it for every unresolved host.

    def _fetch_certificates(self, ctx, kb, allowed, lookups: "_Lookups") -> int:
        """The certificate of each in-scope TLS service that has no tls_cert fact yet."""
        asked = set(ctx.store.get("name_discovery.tried_eps", []) or [])
        done = asked | {f"{f.attributes.get('host', '')}|{f.attributes.get('port', '')}"
                        for f in kb.get_facts("tls_cert")}
        n = 0
        for s in known_services(ctx):
            key, shown = f"{s.host}|{s.port}", f"certificate of {url_host(s.host)}:{s.port}"
            if not s.tls or key in done or not allowed(s.host, s.marked) \
                    or not lookups.allow(shown):
                continue
            asked.add(key)
            try:
                found = _grab_cert(s.host, s.port, ctx.config, should_stop=lookups.stop)
            except Exception as e:  # noqa: BLE001 — never crash the run
                ctx.log.error("name_discovery: cert grab %s:%s failed: %s", s.host, s.port, e)
                continue
            if found:
                n += self._add_cert(ctx, s.host, s.port, found)
            else:
                lookups.stopped(shown)
        ctx.store.set("name_discovery.tried_eps", sorted(asked))
        return n

    def _name_hosts(self, ctx, kb, allowed, lookups: "_Lookups") -> int:
        """A full DNS name for each in-scope host without one: from what the run knows, else
        from reverse DNS, where hosts that have no name at all go first."""
        ask_dns = part_wanted(ctx, "dns_discovery")
        asked = set(ctx.store.get("name_discovery.tried_ips", []) or [])
        facts = kb.get_facts("host")
        named = {str(f.attributes.get("ip", "")) for f in facts
                 if clean_hostname(str(f.attributes.get("hostname", "") or ""))}
        named |= set(ctx.store.get("name_discovery.named", []) or [])
        n = 0
        to_ask: List[Tuple[bool, str]] = []
        for f in facts:
            ip = str(f.attributes.get("ip", "") or "")
            if ip in named or not allowed(ip, f.attributes.get("in_scope")):
                continue
            names = known_names(ctx, ip)
            own = next((x for x in names if dns_name(x["name"])), None)
            if own:
                n += self._add_host_name(ctx, ip, dns_name(own["name"]), own["source"])
                named.add(ip)
            elif ask_dns and ip not in asked:
                to_ask.append((bool(names), ip))

        timeout = float(getattr(ctx.config, "name_discovery_timeout_seconds", 6) or 6)
        slow = int(ctx.store.get("name_discovery.slow_lookups", 0) or 0)
        for _has_some_name, ip in sorted(to_ask, key=lambda x: x[0]):
            shown = f"name of {ip}"
            if slow >= _MAX_SLOW_LOOKUPS:
                break                       # nobody answers: asking on is pointless
            if not lookups.allow(shown):
                continue
            asked.add(ip)
            started = time.monotonic()
            try:
                name = _reverse_dns(ip, timeout, should_stop=lookups.stop)
            except Exception as e:  # noqa: BLE001 — never crash the run
                ctx.log.error("name_discovery: reverse-dns %s failed: %s", ip, e)
                continue
            if name:
                n += self._add_host_name(ctx, ip, name)
                named.add(ip)
            else:
                lookups.stopped(shown)
            slow = slow + 1 if not name and time.monotonic() - started >= timeout * 0.9 else 0
            if slow == _MAX_SLOW_LOOKUPS:
                ctx.log.warning("name_discovery: %d reverse lookups in a row timed out; the "
                                "DNS server does not answer, no more are made in this run", slow)
        ctx.store.set("name_discovery.slow_lookups", slow)
        ctx.store.set("name_discovery.named", sorted(named))
        ctx.store.set("name_discovery.tried_ips", sorted(asked))
        return n

    # --- helpers ----------------------------------------------------------
    _SOURCE = {"tls": "its TLS certificate", "http": "its web server's redirect",
               "dns": "reverse DNS (PTR)", "mdns": "mDNS", "netbios": "NetBIOS",
               "smb": "SMB", "rdp": "Remote Desktop"}

    def _add_host_name(self, ctx, ip: str, name: str, source: str = "dns") -> int:
        # Merge onto the host fact (key=ip). NO in_scope marker -> can't trigger
        # recon-discovered-host (needs in_scope:true); the hostname fires vhost-from-dns.
        # A fact that has a short name keeps it: the full one is on the asset.
        if not any(f.attributes.get("hostname") for f in ctx.kb.get_facts("host", ip=ip)):
            self._fact(ctx, "host", {"ip": ip, "hostname": name, "hostname_source": source}, 0.6)
        self._name_asset(ctx, ip, name, source)
        where = self._SOURCE.get(source, source)
        ctx.store.add_finding(
            module=self.manifest.name, type="hostname_discovered", severity=Severity.INFO,
            target=ip, title=f"{ip} is known as {name}",
            detail=f"Name taken from {where}; added as an in-scope vhost candidate.",
            evidence=f"{source}: {ip} -> {name}",
            tags=["name", source, f"host:{name}"])
        return 1

    @staticmethod
    def _name_asset(ctx, ip: str, name: str, source: str) -> None:
        """Put the name on the asset too, unless recon has given it one."""
        asset = next((a for a in ctx.store.assets() if a.ip == ip), None)
        if asset is None:
            return
        identity = asset.extra.get("identity")
        identity = dict(identity) if isinstance(identity, dict) else {}
        names = [n for n in identity.get("names") or [] if isinstance(n, dict)]
        if name.lower() not in {str(n.get("name", "")).lower() for n in names}:
            identity["names"] = [*names, {"name": name, "source": source}]
            ctx.store.add_asset(ip=ip, extra={"identity": identity})
        if not asset.hostname:
            ctx.store.add_asset(ip=ip, hostname=name)

    def _add_cert(self, ctx, ip: str, port, res: dict) -> int:
        cn = str(res.get("subject_cn") or res.get("cn") or "").strip()
        dn = str(res.get("subject_dn") or res.get("subject") or "").strip()
        san = res.get("subject_an") or res.get("san") or res.get("subject_alt_names") or []
        if isinstance(san, str):
            san = [s.strip() for s in san.split(",") if s.strip()]
        self._fact(ctx, "tls_cert", {
            "host": ip, "port": port, "subject_cn": cn, "subject": dn, "san": list(san),
            "issuer": str(res.get("issuer_cn") or res.get("issuer_dn")
                          or res.get("issuer") or ""),
            "not_after": str(res.get("not_after") or ""),
        }, 0.6)
        label = cn or (san[0] if san else "cert")
        ctx.store.add_finding(
            module=self.manifest.name, type="cert_grabbed", severity=Severity.INFO,
            target=ip, title=f"TLS cert on {ip}:{port} — {label}",
            detail="Grabbed via tlsx; CN/SAN added as in-scope vhost candidates.",
            evidence=f"tlsx {ip}:{port} cn={cn} san={','.join(san)[:160]}",
            tags=["name", "cert", f"cert:{label}"])
        return 1

    def _fact(self, ctx, kind, attrs, conf) -> None:
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return
        try:
            kb.add_fact(kind, {k: v for k, v in attrs.items() if v not in (None, "", [])},
                        source_module=self.manifest.name, confidence=conf)
        except Exception:  # noqa: BLE001
            pass

    def _skip(self, ctx, reason: str) -> None:
        ctx.log.info("name_discovery: skipped — %s", reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target=(ctx.target or "(none)"), title="Name & cert discovery skipped",
            detail=f"skipped: {reason}", tags=["name", "skipped"])
