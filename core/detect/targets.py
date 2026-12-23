# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which discovered services can be asked for a web page or a certificate, and may be.

Shared by the follow-up modules (red.detect, red.pd_scan, red.name_discovery,
red.vhost_enum), so they agree on what "a web service" is. It is decided from what
recon learned about the port (service name, ``tunnel``, how the name was obtained),
never from a short list of port numbers: a port number alone only ever yields a GUESS,
marked ``sure=False``, which the caller settles by asking once.

:class:`TargetGate` is the matching "may this address be probed": inside the run's
boundary, and never the appliance itself or a broadcast address.
"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set, Tuple

from core.oui import is_small_device
from core.schema import Severity
from core.scope import HostFilter, in_scope

# nmap's names for services that speak HTTP without saying so. A name that does say
# "http" ("http-proxy", "vnc-http", "tungsten-https") needs no entry here.
_HTTP_NAMES = frozenset({"webcache", "www", "ipp", "caldav", "carddav", "webdav", "soap",
                         "oem-agent"})
# RPC endpoint mappers: "http" in the name, no web pages behind it.
_NOT_WEB = frozenset({"http-rpc-epmap", "ncacn_http"})
# TLS services that are not web servers.
_TLS_NAMES = frozenset({"imaps", "pop3s", "smtps", "ldaps", "ftps", "ftps-data", "ircs",
                        "telnets", "sip-tls", "secure-mqtt", "domain-s", "submissions"})
# "Something behind TLS, unnamed".
_BARE_TLS = frozenset({"", "ssl", "tls", "unknown", "ssl/unknown", "tls/unknown"})

_WEB_PORTS = frozenset({80, 3000, 5000, 8000, 8008, 8080, 8081, 8181, 8888})
_HTTPS_PORTS = frozenset({443, 4443, 8443, 9443})
_TLS_PORTS = frozenset({465, 636, 853, 989, 990, 993, 995, 5061, 8883})


def _text(value) -> str:
    return "" if value is None else str(value).strip()


def port_number(value) -> Optional[int]:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    return n if 0 < n < 65536 else None


def classify(port, name: str = "", *, tunnel: str = "",
             method: str = "") -> Tuple[str, bool, bool]:
    """``(scheme, tls, sure)`` for one TCP service.

    ``scheme`` is "http", "https" or "" (not a web service); ``tls`` says whether a TLS
    handshake makes sense; ``sure`` is False when only the port number or a table lookup
    says so (``method="table"``: nmap named the port without hearing from it)."""
    n = port_number(port)
    name = _text(name).lower()
    tunnel = _text(tunnel).lower()
    tokens = set(re.split(r"[/,\s]+", name))
    table = _text(method).lower() == "table" and not tunnel
    names_tls = "https" in name or bool(tokens & {"ssl", "tls"}) or name in _TLS_NAMES
    tls = tunnel in ("ssl", "tls") or names_tls
    web = name not in _NOT_WEB and ("http" in name or bool(tokens & _HTTP_NAMES))

    if web:
        # "http" on 443 without word of a tunnel: only a real probe settles that.
        if not tls and n in _HTTPS_PORTS and _text(method).lower() != "probed":
            return "https", True, False
        return ("https" if tls else "http"), tls, not table
    if tls and name in _BARE_TLS:
        return "https", True, False              # TLS, contents unnamed: ask once
    if tls:
        return "", True, not table
    if table or name in ("", "unknown"):         # nobody identified it: the port may hint
        if n in _HTTPS_PORTS:
            return "https", True, False
        if n in _TLS_PORTS:
            return "", True, False
        if n in _WEB_PORTS:
            return "http", False, False
    return "", False, not table and name not in ("", "unknown")


@dataclass(frozen=True)
class Service:
    """One open TCP service and how to talk to it (see :func:`classify`)."""

    host: str
    port: int
    name: str = ""
    scheme: str = ""
    tls: bool = False
    sure: bool = True
    product: str = ""
    version: str = ""
    marked: bool = False         # a passive sensor vouched for the host (in_scope)
    fragile: bool = False        # a microcontroller: few connections, slowly

    @property
    def web(self) -> bool:
        return bool(self.scheme)

    @property
    def url(self) -> str:
        return service_url(self.scheme or "http", self.host, self.port)


def url_host(host: str) -> str:
    """The host part of a URL: an IPv6 address needs brackets."""
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def service_url(scheme: str, host: str, port) -> str:
    base = f"{scheme}://{url_host(host)}"
    return f"{base}:{port}" if port not in (None, "") else base


def is_fragile(asset, ports=()) -> bool:
    """:func:`core.oui.is_small_device` for an asset, or for None when a host has no asset
    (``ports``: open ones known from elsewhere)."""
    extra = getattr(asset, "extra", None)
    identity = extra.get("identity") if isinstance(extra, dict) else None
    return is_small_device(
        getattr(asset, "vendor", ""), getattr(asset, "device_type", ""),
        [*ports, *(getattr(asset, "open_ports", None) or ())],
        identity.get("facts") if isinstance(identity, dict) else None)


def _tcp(proto) -> bool:
    return _text(proto).lower() in ("", "tcp")


def known_services(ctx, host: str = "") -> List[Service]:
    """Every open TCP service of the run (or of one ``host``), from the knowledge base
    and the richer port records on the assets, ordered by host then port."""
    records, small = _inventory(ctx, host)
    out = [make_service(h, port, fragile=h in small, **rec)
           for (h, port), rec in records.items()]
    return sorted(out, key=lambda s: (_ip_order(s.host), s.port))


def _inventory(ctx, host: str) -> Tuple[Dict[Tuple[str, int], dict], Set[str]]:
    """``({(host, port): what is known of the service}, the hosts that are small devices)``."""
    records: Dict[Tuple[str, int], dict] = {}
    kb = getattr(ctx, "kb", None)
    for f in (kb.get_facts("service") if kb is not None else ()):
        a = f.attributes
        h, port = _text(a.get("host")), port_number(a.get("port"))
        if not h or port is None or (host and h != host) or not _tcp(a.get("proto")):
            continue
        if _text(a.get("state")) not in ("", "open"):
            continue
        rec = records.setdefault((h, port), {})
        for key in ("name", "tunnel", "method", "product", "version"):
            if _text(a.get(key)):
                rec[key] = _text(a.get(key))
        rec["marked"] = rec.get("marked", False) or bool(a.get("in_scope"))

    assets = {}
    for asset in _assets(ctx):
        h = _text(getattr(asset, "ip", ""))
        if (host and h != host) or (getattr(asset, "kind", "") or "host") != "host":
            continue
        assets[h] = asset
        for p in getattr(asset, "ports", None) or []:
            port = port_number(p.get("port")) if isinstance(p, dict) else None
            if port is None or not _tcp(p.get("proto")) \
                    or _text(p.get("state")) not in ("", "open"):
                continue
            rec = records.setdefault((h, port), {})
            for key, field in (("name", "service"), ("tunnel", "tunnel"),
                               ("method", "method"), ("product", "product"),
                               ("version", "version")):
                if _text(p.get(field)):
                    rec[key] = _text(p.get(field))

    open_ports: Dict[str, List[int]] = {}
    for h, port in records:
        open_ports.setdefault(h, []).append(port)
    small = {h for h in {*assets, *open_ports}
             if is_fragile(assets.get(h), open_ports.get(h, ()))}
    for f in (kb.get_facts("host") if kb is not None else ()):
        if is_small_device(f.attributes.get("vendor"), f.attributes.get("device_type")):
            small.add(_text(f.attributes.get("ip")))
    return records, small


def make_service(host: str, port: int, name: str = "", *, tunnel: str = "", method: str = "",
                 product: str = "", version: str = "", marked: bool = False,
                 fragile: bool = False) -> Service:
    scheme, tls, sure = classify(port, name, tunnel=tunnel, method=method)
    return Service(host=host, port=port, name=name, scheme=scheme, tls=tls, sure=sure,
                   product=product, version=version, marked=marked, fragile=fragile)


def triggered_service(ctx, trigger) -> Optional[Service]:
    """The one service a triggered task is about: the task names host and port, the
    knowledge base and the asset say what runs there."""
    host = _text(getattr(ctx, "target", ""))
    port = port_number(trigger.get("port")) if isinstance(trigger, dict) else None
    if not host or port is None:
        return None
    options = trigger.get("options")
    records, small = _inventory(ctx, host)
    record = dict(records.get((host, port)) or {})
    if not record.get("name") and isinstance(options, dict):
        record["name"] = _text(options.get("service"))
    return make_service(host, port, **record,
                        fragile=host in small or is_small_device(open_ports=[port]))


def task_host(ctx) -> str:
    """The one address a triggered task is about; "" for a step that covers the run."""
    if not getattr(ctx, "trigger", None):
        return ""
    try:
        return str(ipaddress.ip_address(_text(getattr(ctx, "target", ""))))
    except ValueError:
        return ""


def within_limit(services: List[Service], limit: int,
                 done: Iterable[Tuple[str, int]] = ()) -> Tuple[List[Service], List[Service]]:
    """``(probe, left out)``: at most ``limit`` web/TLS ports per host, the ones recon is
    sure about first. ``done`` are the (host, port) pairs an earlier task of this run took
    care of; they use up the limit too. Other services cost nothing and are not counted."""
    used = Counter(host for host, _port in done)
    over = set()
    for s in sorted(services, key=lambda s: not s.sure):
        if s.web or s.tls:
            used[s.host] += 1
            if used[s.host] > max(1, limit):
                over.add(s)
    return [s for s in services if s not in over], [s for s in services if s in over]


def listed(services: Iterable[Service], limit: Optional[int] = None) -> str:
    """"host:port, host:port, ..." for the text of a finding, at most ``limit`` of them."""
    names = [f"{url_host(s.host)}:{s.port}" for s in services]
    return ", ".join(names[:limit]) + (", ..." if len(names[:limit]) < len(names) else "")


def name_left_out(ctx, module: str, title: str, services: Iterable[Service], why: str,
                  tags: List[str]) -> None:
    """Name what a limit or the operator's stop left out: a report that merely lacks it
    reads as if all were well there. One note per reason for the whole run, because a
    follow-up only sees its own port or host; ``{}`` in the title is their number."""
    key = f"{module}.left_out"
    notes = ctx.store.get(key) or {}                 # why -> (the note, {(host, port): service})
    known = {pair for _note, named in notes.values() for pair in named}
    new = {(s.host, s.port): s for s in services if (s.host, s.port) not in known}
    if not new:
        return
    note, named = notes.get(why) or (None, {})
    named = {**named, **new}
    # The evidence names every one: the comparison with other runs reads which ports they are.
    text = {"title": title.format(len(named)), "evidence": listed(named.values()),
            "detail": f"skipped: {why}. Findings on these services may be missing: "
                      + listed(named.values(), 40)}
    if note is None:
        note = ctx.store.add_finding(module=module, type="skipped", severity=Severity.INFO,
                                     target=ctx.store.run.target or "(none)", tags=tags, **text)
    for name, value in text.items():
        setattr(note, name, value)
    ctx.store.set(key, {**notes, why: (note, named)})


def _assets(ctx) -> list:
    store = getattr(ctx, "store", None)
    return store.assets() if store is not None and hasattr(store, "assets") else []


def _ip_order(host: str):
    try:
        ip = ipaddress.ip_address(host)
        return (0, ip.version, int(ip), "")
    except ValueError:
        return (1, 0, 0, host)


class TargetGate:
    """May this address be probed in this run? Fail-closed.

    The boundary is the run's effective scope (``ctx.scope``). Without one (a bare
    context) it is the launch target, and a passive sensor's own ``in_scope`` mark also
    counts; it never widens a boundary the run declares. The appliance's own addresses
    and network/broadcast/multicast addresses are refused in every case. Reads the
    interfaces once: build one per run() call."""

    def __init__(self, ctx) -> None:
        declared = [str(s) for s in (getattr(ctx, "scope", None) or []) if s]
        self._declared = bool(declared)
        self._boundary = declared or [_text(getattr(ctx, "target", ""))]
        self._addresses = HostFilter(None)

    def problem(self, host: str, marked: bool = False) -> str:
        """'' when it may be probed, else ``own-address`` / ``not-a-host`` /
        ``not-an-address`` / ``out-of-scope``."""
        reason = self._addresses.problem(host)
        if reason:
            return reason
        if in_scope(host, self._boundary) or (marked and not self._declared):
            return ""
        return "out-of-scope"

    def allows(self, host: str, marked: bool = False) -> bool:
        return not self.problem(host, marked)
