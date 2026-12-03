# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Detection-template schema + parsing/validation (Scan Engine v2, Phase P2).

A template is a YAML file describing ONE read-only check: what service it fits,
what request to make, and how to decide a match. ``parse_template`` turns a raw
dict into a validated :class:`Template`, compiling every regex up front so a bad
pattern fails at LOAD time, never mid-run.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.schema import SEVERITY_RANK

PROTOCOLS = ("http", "tls", "tcp")
MATCHER_TYPES = (
    "status", "header", "word", "regex",
    "tls_protocol", "tls_cipher", "cert_field", "banner",
)
_CONDITIONS = ("and", "or")
_COMPARISONS = ("lt", "le", "gt", "ge", "eq", "ne")


class TemplateError(ValueError):
    """Raised at load time for a malformed template (unknown protocol/matcher,
    missing matchers, duplicate id, bad regex). Fails loud by design."""


@dataclass
class Matcher:
    type: str
    part: str = ""
    values: List[Any] = field(default_factory=list)
    pattern: str = ""
    negative: bool = False                 # absence / inversion check
    condition: str = "or"                  # combine multiple values (word/status)
    comparison: str = ""                   # numeric compare for cert_field
    regex: Optional[Any] = None            # compiled pattern (loader fills)


@dataclass
class Extractor:
    name: str                              # fact attribute / evidence key
    part: str = ""                         # header:<name> | body | banner | cert:<field>
    pattern: str = ""                      # optional capture regex (group 1)
    regex: Optional[Any] = None


@dataclass
class Template:
    id: str
    name: str
    severity: str
    description: str = ""
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    protocol: str = "http"
    port_hints: List[int] = field(default_factory=list)
    service_hints: List[str] = field(default_factory=list)
    product: str = ""
    version: str = ""
    request: Dict[str, Any] = field(default_factory=dict)
    matchers: List[Matcher] = field(default_factory=list)
    matchers_condition: str = "or"
    extractors: List[Extractor] = field(default_factory=list)
    intrusive: bool = False
    product_re: Optional[Any] = None
    source: str = ""                       # file it came from (diagnostics)


# --------------------------------------------------------------------------- #
# parsing + validation
# --------------------------------------------------------------------------- #
def _compile(pattern: str, where: str) -> Any:
    try:
        return re.compile(pattern)
    except re.error as e:
        raise TemplateError(f"{where}: bad regex {pattern!r}: {e}")


def _as_list(v) -> list:
    if v is None:
        return []
    return list(v) if isinstance(v, (list, tuple)) else [v]


def _parse_matcher(raw: Any, tid: str, i: int) -> Matcher:
    where = f"template {tid!r} matcher #{i}"
    if not isinstance(raw, dict):
        raise TemplateError(f"{where}: must be a mapping")
    mtype = raw.get("type")
    if mtype not in MATCHER_TYPES:
        raise TemplateError(f"{where}: unknown matcher type {mtype!r} "
                            f"(valid: {MATCHER_TYPES})")
    cond = raw.get("condition", "or")
    if cond not in _CONDITIONS:
        raise TemplateError(f"{where}: condition must be and|or")
    comparison = raw.get("comparison", "")
    if comparison and comparison not in _COMPARISONS:
        raise TemplateError(f"{where}: comparison must be one of {_COMPARISONS}")
    pattern = raw.get("pattern", "") or ""
    values = _as_list(raw.get("values", raw.get("value")))
    # A matcher needs *something* to test: a pattern, values, or (for header/
    # cert_field/tls_*) a presence/part check.
    if mtype in ("regex",) and not pattern:
        raise TemplateError(f"{where}: regex matcher needs a pattern")
    if mtype in ("status", "word", "tls_protocol", "tls_cipher") and not values \
            and not pattern:
        raise TemplateError(f"{where}: {mtype} matcher needs values or a pattern")
    compiled = _compile(pattern, where) if pattern else None
    return Matcher(type=mtype, part=str(raw.get("part", "") or ""), values=values,
                   pattern=pattern, negative=bool(raw.get("negative", False)),
                   condition=cond, comparison=comparison, regex=compiled)


def _parse_extractor(raw: Any, tid: str, i: int) -> Extractor:
    where = f"template {tid!r} extractor #{i}"
    if not isinstance(raw, dict):
        raise TemplateError(f"{where}: must be a mapping")
    name = raw.get("name")
    if not name or not isinstance(name, str):
        raise TemplateError(f"{where}: needs a string 'name'")
    pattern = raw.get("pattern", "") or ""
    compiled = _compile(pattern, where) if pattern else None
    return Extractor(name=name, part=str(raw.get("part", "") or ""),
                     pattern=pattern, regex=compiled)


def parse_template(raw: Any, source: str = "") -> Template:
    """Validate + compile a raw template dict into a :class:`Template`."""
    if not isinstance(raw, dict):
        raise TemplateError(f"{source or 'template'}: must be a mapping")
    tid = raw.get("id")
    if not tid or not isinstance(tid, str):
        raise TemplateError(f"{source or 'template'}: needs a string 'id'")
    info = raw.get("info", {}) or {}
    if not isinstance(info, dict):
        raise TemplateError(f"template {tid!r}: 'info' must be a mapping")
    severity = str(info.get("severity", "") or "").strip().lower()
    if severity not in SEVERITY_RANK:
        raise TemplateError(f"template {tid!r}: severity must be one of "
                            f"{tuple(SEVERITY_RANK)} (got {severity!r})")
    match = raw.get("match", {}) or {}
    if not isinstance(match, dict):
        raise TemplateError(f"template {tid!r}: 'match' must be a mapping")
    protocol = str(match.get("protocol", "http") or "http").strip().lower()
    if protocol not in PROTOCOLS:
        raise TemplateError(f"template {tid!r}: unknown protocol {protocol!r} "
                            f"(valid: {PROTOCOLS})")

    raw_matchers = raw.get("matchers", []) or []
    if not isinstance(raw_matchers, list) or not raw_matchers:
        raise TemplateError(f"template {tid!r}: needs a non-empty 'matchers' list")
    matchers = [_parse_matcher(m, tid, i) for i, m in enumerate(raw_matchers)]
    mcond = str(raw.get("matchers_condition", "or") or "or").strip().lower()
    if mcond not in _CONDITIONS:
        raise TemplateError(f"template {tid!r}: matchers_condition must be and|or")

    extractors = [_parse_extractor(e, tid, i)
                  for i, e in enumerate(raw.get("extractors", []) or [])]

    port_hints = []
    for p in _as_list(match.get("port_hints")):
        try:
            port_hints.append(int(p))
        except (TypeError, ValueError):
            raise TemplateError(f"template {tid!r}: port_hints must be integers")

    product = str(match.get("product", "") or "")
    product_re = _compile(product, f"template {tid!r} match.product") if product else None

    return Template(
        id=tid, name=str(info.get("name", tid)), severity=severity,
        description=str(info.get("description", "")),
        remediation=str(info.get("remediation", "")),
        references=[str(r) for r in _as_list(info.get("references"))],
        tags=[str(t) for t in _as_list(info.get("tags"))],
        protocol=protocol, port_hints=port_hints,
        service_hints=[str(s).lower() for s in _as_list(match.get("service_hints"))],
        product=product, version=str(match.get("version", "") or ""),
        request=raw.get("request", {}) or {}, matchers=matchers,
        matchers_condition=mcond, extractors=extractors,
        intrusive=bool(raw.get("intrusive", False)), product_re=product_re,
        source=source,
    )
