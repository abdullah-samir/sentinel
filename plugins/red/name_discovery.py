# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""red.name_discovery — reverse-DNS + fallback TLS-cert grab that FEED cert_discovery /
dns_discovery / red.vhost_enum (Scan Engine v4, Phase E4b).

Two feeding gaps this closes:
  * Nothing resolved active-recon host IPs to names, so `host` facts never carried a
    ``hostname`` and the ``vhost-from-dns`` rule (dns_discovery) had no input. This does
    reverse-DNS (PTR) on every IN-SCOPE host that still lacks a name and merges the FQDN
    onto the host fact (key=ip; NO ``in_scope`` marker, so it can't re-trigger
    ``recon-discovered-host``, which needs in_scope:true).
  * ``tls_cert`` facts only appeared when red.detect / red.pd_scan / blue.passive_intel
    ran. For an IN-SCOPE HTTPS service that still has no tls_cert fact, this grabs the
    cert with tlsx (best-effort) and writes a tls_cert fact (CN + SAN) — a FALLBACK that
    dedups on host|port, so it never duplicates a cert detect already produced (red.detect
    sorts before this module at the same trigger depth, so its certs land first).

Scope-locked fail-closed (every IP gated through :func:`core.discovery.ip_in_scope`; the
appliance's own IPs are skipped), bounded (``name_discovery_max_targets``), failure-isolated,
and zero-network in tests (the module-level ``_reverse_dns`` / ``_grab_cert`` are
monkeypatched). Produces only ``host`` (hostname) + ``tls_cert`` facts — never ``service`` —
so it cannot self-loop; per-run scratch records attempted IPs/endpoints so repeated trigger
firings don't re-probe the same target.
"""
from __future__ import annotations

import json
import logging
import socket
import subprocess
from shutil import which
from typing import Optional, Tuple

from core.discovery import clean_hostname, ip_in_scope
from core.module import Manifest, Module
from core.registry import register
from core.schema import Severity
from core.scope import local_ips

log = logging.getLogger("sentinel.red.name_discovery")

# HTTPS-ish service names + ports (mirrors core.discovery._HTTPS_PORTS + detect's TLS rule).
_TLS_SERVICE_NAMES = {"https", "https-alt", "ssl", "ssl/http", "imaps", "pop3s",
                      "smtps", "ldaps", "ftps", "tls"}
_TLS_PORTS = {443, 8443, 9443, 4443, 993, 995, 465, 636, 990, 989}


def _reverse_dns(ip: str, timeout: float = 6.0) -> str:
    """PTR lookup for one IP -> cleaned FQDN, or "" (no record / error / not an FQDN).
    Module-level so tests monkeypatch it (zero network). Runs in a worker thread with a
    hard timeout so a hung resolver can't stall the run (the thread is abandoned)."""
    from concurrent.futures import ThreadPoolExecutor

    def _lookup() -> str:
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:  # noqa: BLE001 — NXDOMAIN / timeout / malformed
            return ""

    ex = ThreadPoolExecutor(max_workers=1)
    try:
        return clean_hostname(ex.submit(_lookup).result(timeout=timeout))
    except Exception:  # noqa: BLE001 — timeout etc.
        return ""
    finally:
        ex.shutdown(wait=False)   # abandon a hung lookup; never block the run


def _grab_cert(ip: str, port, config) -> Optional[dict]:
    """Grab a TLS cert via tlsx -> the first JSON record (dict), or None (no tlsx / error /
    no response). Module-level so tests monkeypatch it (zero network)."""
    tlsx = (getattr(config, "tlsx_path", "") or "tlsx").strip() or "tlsx"
    if which(tlsx) is None:
        return None
    timeout = int(getattr(config, "name_discovery_timeout_seconds", 6) or 6)
    hostport = f"{ip}:{port}" if port not in (None, "") else str(ip)
    args = [tlsx, "-json", "-silent", "-san", "-cn", "-timeout", str(timeout), "-u", hostport]
    try:
        p = subprocess.run(args, capture_output=True, text=True,
                           timeout=timeout + 15, check=False)
    except Exception:  # noqa: BLE001
        return None
    for line in (p.stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except Exception:  # noqa: BLE001
            continue
        if isinstance(r, dict):
            return r
    return None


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
        # Reverse-DNS needs no external tool (the cert grab degrades if tlsx is absent),
        # so always available; report specifics from run() like vhost_enum / pd_scan.
        return (True, "")

    def _scope(self, cfg):
        raw = (getattr(cfg, "passive_intel_scope", "") or "").strip()
        return [s.strip() for s in raw.split(",") if s.strip()] or None

    def run(self, ctx) -> None:
        cfg = ctx.config
        triggered = bool(getattr(ctx, "trigger", None))
        if not bool(getattr(cfg, "name_discovery_enabled", True)):
            if not triggered:
                self._skip(ctx, "name_discovery disabled (name_discovery_enabled=false)")
            return
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return
        scope = self._scope(cfg)
        target = (ctx.target or "").strip()
        mine = local_ips()
        budget = int(getattr(cfg, "name_discovery_max_targets", 256) or 256)
        timeout = float(getattr(cfg, "name_discovery_timeout_seconds", 6) or 6)

        # Per-run scratch: IPs/endpoints already attempted (a failed PTR leaves no fact,
        # so without this a 50-fanout host trigger would re-probe every unresolved host).
        tried_ips = set(ctx.store.get("name_discovery.tried_ips", []) or [])
        tried_eps = set(ctx.store.get("name_discovery.tried_eps", []) or [])
        used = 0

        def allowed(ip: str) -> bool:
            return bool(ip) and ip not in mine and ip_in_scope(ip, target, scope)

        # --- reverse-DNS: in-scope hosts that still have no hostname --------
        host_facts = kb.get_facts("host")
        named = {str(f.attributes.get("ip", "")) for f in host_facts
                 if clean_hostname(str(f.attributes.get("hostname", "") or ""))}
        n_named = 0
        for f in host_facts:
            ip = str(f.attributes.get("ip", "") or "")
            if ip in named or ip in tried_ips or not allowed(ip):
                continue
            if used >= budget:
                break
            used += 1
            tried_ips.add(ip)
            try:
                name = _reverse_dns(ip, timeout)
            except Exception as e:  # noqa: BLE001 — never crash the run
                ctx.log.error("name_discovery: reverse-dns %s failed: %s", ip, e)
                continue
            if name:
                n_named += self._add_host_name(ctx, ip, name)

        # --- cert grab (fallback): in-scope HTTPS services with no tls_cert --
        have_cert = {f"{f.attributes.get('host', '')}|{f.attributes.get('port', '')}"
                     for f in kb.get_facts("tls_cert")}
        n_cert = 0
        for f in kb.get_facts("service"):
            a = f.attributes
            ip = str(a.get("host", "") or "")
            port = a.get("port")
            if not self._is_tls(a):
                continue
            epk = f"{ip}|{port}"
            if epk in have_cert or epk in tried_eps or not allowed(ip):
                continue
            if used >= budget:
                break
            used += 1
            tried_eps.add(epk)
            try:
                res = _grab_cert(ip, port, cfg)
            except Exception as e:  # noqa: BLE001 — never crash the run
                ctx.log.error("name_discovery: cert grab %s:%s failed: %s", ip, port, e)
                continue
            if res:
                n_cert += self._add_cert(ctx, ip, port, res)

        ctx.store.set("name_discovery.tried_ips", sorted(tried_ips))
        ctx.store.set("name_discovery.tried_eps", sorted(tried_eps))
        ctx.log.info("name_discovery: %d hostname(s) resolved, %d cert(s) grabbed",
                     n_named, n_cert)
        if n_named or n_cert:
            ctx.store.add_finding(
                module=self.manifest.name, type="name_discovery", severity=Severity.INFO,
                target=(target or "(scan)"),
                title=f"Name/cert discovery: {n_named} hostname(s), {n_cert} cert(s)",
                detail=f"Resolved {n_named} in-scope host name(s) via reverse-DNS and "
                       f"grabbed {n_cert} TLS cert(s) to feed cert/dns vhost discovery.",
                evidence=f"reverse-dns={n_named} tlsx-certs={n_cert} budget={budget}",
                tags=["name", "dns", "cert"])
        elif not triggered:
            self._skip(ctx, "no in-scope host to reverse-DNS or HTTPS service to grab")

    # --- helpers ----------------------------------------------------------
    def _is_tls(self, a) -> bool:
        name = str(a.get("name", "") or "").lower()
        try:
            port = int(a.get("port"))
        except (TypeError, ValueError):
            port = None
        return name in _TLS_SERVICE_NAMES or (port in _TLS_PORTS)

    def _add_host_name(self, ctx, ip: str, name: str) -> int:
        # Merge onto the host fact (key=ip). NO in_scope marker -> can't trigger
        # recon-discovered-host (needs in_scope:true); the hostname fires vhost-from-dns.
        self._fact(ctx, "host", {"ip": ip, "hostname": name}, 0.6)
        ctx.store.add_finding(
            module=self.manifest.name, type="hostname_discovered", severity=Severity.INFO,
            target=ip, title=f"{ip} resolves to {name}",
            detail="Reverse-DNS (PTR) name; added as an in-scope vhost candidate.",
            evidence=f"reverse-dns: {ip} -> {name}",
            tags=["name", "dns", f"host:{name}"])
        return 1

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
