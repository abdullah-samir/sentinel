# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The names this run already knows for a host, so nobody has to look them up again.

A host names itself in several places a scan has read by then: what recon heard from the
device (mDNS, NetBIOS, SMB, RDP…, kept under ``asset.extra["identity"]["names"]``), its
TLS certificate, and the address its web server redirects to. Shared by
red.name_discovery (to give the host a name) and red.vhost_enum (to ask its web server
for the site of that name). Pure reads of the store and the knowledge base; no lookups.
"""
from __future__ import annotations

import re
from typing import Dict, List
from urllib.parse import urlsplit

from core.discovery import cert_hostnames, clean_hostname

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?"
_DNS_NAME_RE = re.compile(rf"(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})+")
# Endings that only exist inside a private network. A redirect to such a name is this
# device's own; a redirect to a public name may well be somebody else's sign-in page.
_PRIVATE_ENDINGS = (".local", ".lan", ".home", ".internal", ".intranet", ".private", ".corp",
                    ".localdomain", ".home.arpa", ".test", ".lab")


def dns_name(value) -> str:
    """``value`` as a full DNS name that is safe in a Host header, or ''. (A certificate
    or a redirect is text the other side chose.)"""
    name = clean_hostname(str(value or ""))
    return name if name and _DNS_NAME_RE.fullmatch(name) else ""


def redirect_name(location) -> str:
    """The DNS name a ``Location`` header points to, or '' (relative, or an address)."""
    try:
        return dns_name(urlsplit(str(location or "").strip()).hostname)
    except ValueError:
        return ""


def _names_of(raw) -> List[str]:
    return raw.split(",") if isinstance(raw, str) else [str(x) for x in raw or []]


def known_names(ctx, ip: str) -> List[Dict[str, str]]:
    """``[{"name", "source"}]`` for one address, best first: what the device calls itself
    (``mdns``, ``netbios``, ``dns``…), then its certificate (``tls``; a wildcard names a
    domain, not this host, and is left out), then its redirects (``http``)."""
    out: List[Dict[str, str]] = []

    def add(name, source: str) -> None:
        name = str(name or "").strip()
        if name and name.lower() not in {n["name"].lower() for n in out}:
            out.append({"name": name, "source": source})

    store, kb = getattr(ctx, "store", None), getattr(ctx, "kb", None)
    for asset in store.assets() if store is not None else ():
        if asset.ip != ip:
            continue
        identity = asset.extra.get("identity") if isinstance(asset.extra, dict) else None
        for n in (identity.get("names") if isinstance(identity, dict) else None) or []:
            if isinstance(n, dict):
                add(n.get("name"), str(n.get("source") or ""))
        add(asset.hostname, "dns")
    if kb is None:
        return out
    for f in kb.get_facts("host", ip=ip):
        add(f.attributes.get("hostname"), "dns")
    for f in kb.get_facts("tls_cert", host=ip):
        a = f.attributes
        wildcards = {clean_hostname(x) for k in ("server_name", "subject_cn", "common_name",
                                                 "subject", "san")
                     for x in _names_of(a.get(k)) if str(x).strip().startswith("*.")}
        for name in cert_hostnames(a):
            if dns_name(name) and name not in wildcards:
                add(name, "tls")
    for f in kb.get_facts("web_app", host=ip):
        name = redirect_name(f.attributes.get("location"))
        if name.endswith(_PRIVATE_ENDINGS):
            add(name, "http")
    return out
