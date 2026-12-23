# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pure matcher evaluation + template selection (Scan Engine v2, Phase P2).

``evaluate_matchers`` is a PURE function over a captured :class:`Response` — no
I/O — so every matcher type is unit-testable without a network. ``select_templates``
picks the templates whose ``match{}`` fits a (protocol, port, service) context.

A template's ``service_hints`` match nmap's service name and also three names the runner
derives for the port: ``http``, ``https`` and ``tls`` (anything behind TLS). Prefer those
to ``port_hints``: a web server is a web server on every port.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional

from core.detect.schema import Matcher, Template


@dataclass
class Response:
    """A captured probe result. The transport fills the fields relevant to its
    protocol; matchers read them. Never performs I/O."""

    protocol: str
    ok: bool = True
    error: str = ""
    # http
    status: int = 0
    headers: Dict[str, str] = field(default_factory=dict)   # lowercased keys
    body: str = ""
    final_url: str = ""
    redirects: int = 0
    # tls
    tls_protocol: str = ""                                   # negotiated version
    tls_cipher: str = ""                                     # negotiated cipher
    cert: Dict[str, Any] = field(default_factory=dict)
    tls_versions: Dict[str, str] = field(default_factory=dict)  # ver -> enabled|disabled|not_testable
    tls_weak_ciphers: List[str] = field(default_factory=list)   # weak suites it ACCEPTS
    tls_inconclusive: bool = False                           # a version/cipher offer got no answer
    # tcp
    banner: str = ""


def _header(resp: Response, name: str) -> Optional[str]:
    return resp.headers.get((name or "").strip().lower())


def _part_text(resp: Response, part: str) -> str:
    """Resolve a matcher 'part' to text for word/regex matchers."""
    p = (part or "").strip().lower()
    if not p or p == "body":
        return resp.body or ""
    if p == "banner":
        return resp.banner or ""
    if p in ("url", "final_url"):
        return resp.final_url or ""
    if p.startswith("header:"):
        return _header(resp, p.split(":", 1)[1]) or ""
    if p == "headers":
        return "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    # fall back: a bare header name
    return _header(resp, p) or (resp.body or "")


def _num(value) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _compare(left, comparison: str, right) -> bool:
    a, b = _num(left), _num(right)
    if a is None or b is None:
        return False
    return {
        "lt": a < b, "le": a <= b, "gt": a > b, "ge": a >= b,
        "eq": a == b, "ne": a != b,
    }.get(comparison, False)


def _match_one(resp: Response, m: Matcher) -> bool:
    """Evaluate ONE matcher (before applying ``negative``)."""
    t = m.type
    if t == "status":
        return any(str(resp.status) == str(v) for v in m.values)
    if t == "header":
        val = _header(resp, m.part)
        if m.regex is not None:
            return val is not None and m.regex.search(val) is not None
        if m.values:
            return val is not None and any(str(val).lower() == str(v).lower()
                                           or str(v).lower() in str(val).lower()
                                           for v in m.values)
        return val is not None                      # presence check
    if t in ("word", "banner"):
        text = resp.banner if t == "banner" else _part_text(resp, m.part)
        text_l = (text or "").lower()
        hits = [str(v).lower() in text_l for v in m.values]
        if not hits:
            return bool(m.regex and m.regex.search(text or ""))
        return all(hits) if m.condition == "and" else any(hits)
    if t == "regex":
        return m.regex is not None and m.regex.search(_part_text(resp, m.part)) is not None
    if t == "tls_protocol":
        # part == "enabled": any listed version negotiable (deprecated-proto check);
        # otherwise: the negotiated protocol is one of the listed versions.
        if (m.part or "").lower() == "enabled":
            return any(resp.tls_versions.get(str(v)) == "enabled" for v in m.values)
        return any(str(resp.tls_protocol) == str(v) for v in m.values)
    if t == "tls_cipher":
        # part == "accepted": the weak suites the server takes when offered nothing else;
        # otherwise the one cipher negotiated with a client that offers everything.
        ciphers = resp.tls_weak_ciphers if (m.part or "").lower() == "accepted" \
            else [resp.tls_cipher or ""]
        if m.regex is not None:
            return any(m.regex.search(c) for c in ciphers)
        return any(str(v).lower() in c.lower() for v in m.values for c in ciphers)
    if t == "cert_field":
        field_val = resp.cert.get((m.part or "").strip())
        if m.comparison:                            # numeric compare (e.g. days_to_expiry le 0)
            target = m.values[0] if m.values else None
            return _compare(field_val, m.comparison, target)
        if m.regex is not None:
            return field_val is not None and m.regex.search(str(field_val)) is not None
        if m.values:
            return any(str(field_val).lower() == str(v).lower() for v in m.values)
        return field_val not in (None, "", False)
    return False


def evaluate_matchers(resp: Response, template: Template) -> bool:
    """True if ``template`` matches ``resp`` (applies each matcher's ``negative``
    flag, then combines with ``matchers_condition``). A failed capture
    (``resp.ok is False``) never matches."""
    if not resp.ok:
        return False
    results = []
    for m in template.matchers:
        hit = _match_one(resp, m)
        if m.negative:
            hit = not hit
        results.append(hit)
    if not results:
        return False
    return all(results) if template.matchers_condition == "and" else any(results)


def extract(resp: Response, template: Template) -> Dict[str, str]:
    """Run a template's extractors, returning {name: value} for present ones."""
    out: Dict[str, str] = {}
    for ex in template.extractors:
        part = (ex.part or "").strip().lower()
        if part.startswith("cert:"):
            raw = resp.cert.get(part.split(":", 1)[1])
            text = "" if raw is None else str(raw)
        else:
            text = _part_text(resp, ex.part)
        if ex.regex is not None:
            mo = ex.regex.search(text or "")
            if mo:
                out[ex.name] = mo.group(mo.lastindex or 0)
        elif text:
            out[ex.name] = text
    return out


# --------------------------------------------------------------------------- #
# selection
# --------------------------------------------------------------------------- #
def select_templates(templates: List[Template], *, protocol: str, port: Optional[int],
                     service: str = "", product: str = "",
                     also: Iterable[str] = ()) -> List[Template]:
    """Return templates whose match{} fits the (protocol, port, service) context,
    in the templates' existing (sorted-by-load) order for determinism.

    A template is selected when its protocol matches AND (it declares no port/
    service hints, or one of them fits). ``also``: further names the service goes by
    (http / https / tls). Product/version constraints, when set, further narrow by
    regex on the fingerprinted product."""
    names = {n for n in (str(x or "").strip().lower() for x in (service, *also)) if n}
    out: List[Template] = []
    for t in templates:
        if t.protocol != protocol:
            continue
        hinted = bool(t.port_hints or t.service_hints)
        fits = not hinted
        if t.port_hints and port is not None and int(port) in t.port_hints:
            fits = True
        if names.intersection(t.service_hints):
            fits = True
        if not fits:
            continue
        if t.product_re is not None and not t.product_re.search(product or ""):
            continue
        out.append(t)
    return out
