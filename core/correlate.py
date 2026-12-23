# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Correlation engine (Scan Engine v2, Phase P5) — chain findings.

A TERMINAL pass the orchestrator runs ONCE, after every workflow step AND the
entire trigger queue have drained, so it sees every fact and finding (including
those from triggered tasks). It applies declarative rules
(``workflows/correlations.yaml``) that conjunctively JOIN evidence across modules
on a shared key (e.g. ``host``, ``host|port``, ``bssid``) into higher-order
"chain" findings, each linking its constituent evidence and carrying a narrative.

Pure local analysis: no network, no new dependency, no privilege. Correlation
NEVER feeds the trigger engine — chains are emitted and the run finalizes; the
orchestrator does not re-evaluate triggers afterwards. Chain metadata is additive
(rides in finding tags/evidence), so a run with no chains is byte-identical to
today.

Rules are loaded + validated the same loud way ``triggers.yaml`` is: an unknown
kind/field/join or a bad regex fails at LOAD time.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import yaml

from core.kb import FACT_KINDS, Fact, StepOutput, facts_from_step
from core.schema import SEVERITY_RANK, Severity

log = logging.getLogger("sentinel.correlate")

_SEV_ORDER = ["info", "low", "medium", "high", "critical"]
_PORT_RE = re.compile(r"(?<!\d)(\d{1,5})/(?:tcp|udp|sctp)")
_FINDING_FIELDS = ("target", "type", "module", "severity", "title", "evidence")


class CorrelationConfigError(ValueError):
    """Raised at LOAD time for a malformed rule (unknown kind/field/join source or
    a bad regex). Ships empty, so this never fires until rules are added."""


# --------------------------------------------------------------------------- #
# rule shapes
# --------------------------------------------------------------------------- #
@dataclass
class Clause:
    select: str                                   # "fact" | "finding"
    kind: str = ""                                # fact kind (select=fact)
    type: List[str] = field(default_factory=list)
    module: List[str] = field(default_factory=list)
    severity: List[str] = field(default_factory=list)
    tags_all: List[str] = field(default_factory=list)
    tags_any: List[str] = field(default_factory=list)
    tags_none: List[str] = field(default_factory=list)     # a finding with one of these is out
    where: Dict[str, Any] = field(default_factory=dict)
    key: Dict[str, str] = field(default_factory=dict)      # join-part -> source
    bind: Dict[str, str] = field(default_factory=dict)     # var -> source
    reason: str = ""


@dataclass
class Rule:
    id: str
    name: str
    clauses: List[Clause]
    join: List[str]                               # join-part names
    severity: str                                 # a Severity value or "escalate"
    target_from: str
    narrative: str = ""


# --------------------------------------------------------------------------- #
# value extraction + predicates
# --------------------------------------------------------------------------- #
def _finding_port(f: Dict) -> str:
    for src in (f.get("title", ""), f.get("evidence", "")):
        m = _PORT_RE.search(str(src))
        if m:
            return m.group(1)
    return ""


def _finding_field(f: Dict, source: str) -> str:
    """Resolve a finding `source`: a bare field, ``tag:<k>``, ``regex:<field>:...``,
    or ``port`` (parsed). Returns '' when absent."""
    if source == "port":
        # a port: tag first, else parsed from title/evidence
        for t in (f.get("tags") or []):
            if t.startswith("port:"):
                return t.split(":", 1)[1]
        return _finding_port(f)
    if source.startswith("tag:"):
        prefix = source[4:]
        for t in (f.get("tags") or []):
            if t == prefix:
                return t
            if t.startswith(prefix + ":"):
                return t.split(":", 1)[1]
        return ""
    if source.startswith("regex:"):
        _, _, rest = source.partition(":")
        fld, _, pat = rest.partition(":")
        m = re.search(pat, str(f.get(fld, "") or ""))
        return m.group(1) if (m and m.groups()) else (m.group(0) if m else "")
    return str(f.get(source, "") or "")


def _pred_match(value, pred) -> bool:
    if isinstance(pred, dict):
        if "in" in pred:
            return str(value) in [str(x) for x in (pred["in"] or [])]
        if "eq" in pred:
            return str(value) == str(pred["eq"])
        if "present" in pred:
            return (value not in (None, "")) == bool(pred["present"])
        if "regex" in pred:
            return re.search(pred["regex"], str(value or "")) is not None
        return False
    if isinstance(pred, (list, tuple, set)):
        return str(value) in [str(x) for x in pred]
    return str(value) == str(pred)


# --------------------------------------------------------------------------- #
# matching one clause -> [(binding, item)]
# --------------------------------------------------------------------------- #
@dataclass
class _Item:
    """A matched finding or fact with its extracted bindings + evidence ref."""
    kind: str                     # "finding" or a fact kind
    binding: Dict[str, str]       # join-part + bind vars -> value
    ref: str                      # evidence identity
    severity: str                 # "" for facts
    kev: bool = False


def _fact_identity(fact) -> str:
    fid = getattr(fact, "id", None)
    return f"fact:{fact.kind}:{fact.key}" + (f"#{fid}" if fid else "")


def finding_identity(f: Dict) -> str:
    port = _finding_port(f)
    base = f"{f.get('module', '')}|{f.get('type', '')}|{f.get('target', '')}"
    return base + (f"|{port}/tcp" if port else "")


def _match_finding_clause(clause: Clause, findings: List[Dict]) -> List[_Item]:
    out: List[_Item] = []
    for f in findings:
        tags = f.get("tags") or []
        if "chain" in tags:
            continue                                # never correlate chains of chains
        if clause.type and str(f.get("type", "")) not in clause.type:
            continue
        if clause.module and str(f.get("module", "")) not in clause.module:
            continue
        if clause.severity and str(f.get("severity", "")) not in clause.severity:
            continue
        if clause.tags_all and not all(t in tags for t in clause.tags_all):
            continue
        if clause.tags_any and not any(t in tags for t in clause.tags_any):
            continue
        if any(t in tags for t in clause.tags_none):
            continue
        if clause.where and not all(
                _pred_match(_finding_field(f, k), p) for k, p in clause.where.items()):
            continue
        binding = {}
        ok = True
        for part, src in clause.key.items():
            v = _finding_field(f, src)
            if v in ("", None):
                ok = False
                break
            binding[part] = v
        if not ok:
            continue
        for var, src in clause.bind.items():
            binding[var] = _finding_field(f, src)
        out.append(_Item(kind="finding", binding=binding, ref=finding_identity(f),
                         severity=str(f.get("severity", "") or ""),
                         kev=("kev" in tags)))
    return out


def _match_fact_clause(clause: Clause, facts: List[Fact]) -> List[_Item]:
    out: List[_Item] = []
    for fact in facts:
        if fact.kind != clause.kind:
            continue
        attrs = fact.attributes or {}
        if clause.where and not all(
                _pred_match(attrs.get(k), p) for k, p in clause.where.items()):
            continue
        binding = {}
        ok = True
        for part, src in clause.key.items():
            v = attrs.get(src)
            if v in ("", None):
                ok = False
                break
            binding[part] = str(v)
        if not ok:
            continue
        for var, src in clause.bind.items():
            val = attrs.get(src)
            binding[var] = "" if val is None else str(val)
        out.append(_Item(kind=fact.kind, binding=binding, ref=_fact_identity(fact),
                         severity=""))
    return out


# --------------------------------------------------------------------------- #
# fact collection (robust to triggers on/off): KB facts + projected store facts
# --------------------------------------------------------------------------- #
def collect_facts(store, kb=None) -> List[Fact]:
    """The fact pool correlation evaluates against: every KB fact (web_app /
    tls_cert / vuln written by modules, plus projected host/service/...) merged
    with facts projected from the store's Assets/Findings (so correlation works
    even when the trigger-driven KB projection was off). Deduped by (kind, key)."""
    pool: Dict[Tuple[str, str], Fact] = {}
    if kb is not None:
        try:
            for fact in kb.get_facts():
                pool[(fact.kind, fact.key)] = fact
        except Exception:  # noqa: BLE001
            pass
    try:
        projected = facts_from_step(StepOutput(
            module="", assets=list(store.assets()),
            findings=[_finding_to_dict(f) for f in store.findings()]))
        for fact in projected:
            pool.setdefault((fact.kind, fact.key), fact)
    except Exception:  # noqa: BLE001
        pass
    return list(pool.values())


def _finding_to_dict(f) -> Dict:
    if isinstance(f, dict):
        return f
    return {"finding_id": getattr(f, "finding_id", ""), "module": getattr(f, "module", ""),
            "type": getattr(f, "type", ""), "severity": getattr(f, "severity", ""),
            "target": getattr(f, "target", ""), "title": getattr(f, "title", ""),
            "detail": getattr(f, "detail", ""), "evidence": getattr(f, "evidence", ""),
            "tags": list(getattr(f, "tags", []) or [])}


# --------------------------------------------------------------------------- #
# the engine
# --------------------------------------------------------------------------- #
@dataclass
class Chain:
    rule_id: str
    name: str
    target: str
    severity: str
    narrative: str
    evidence_lines: List[str]
    kev: bool
    binding: Dict[str, str]


def _escalate(max_sev: str) -> str:
    idx = _SEV_ORDER.index(max_sev) if max_sev in _SEV_ORDER else 0
    return _SEV_ORDER[min(idx + 1, len(_SEV_ORDER) - 1)]


def _listed(values: Iterable[str], most: int = 3) -> str:
    """The different values as text: "a", "a, b", "a, b, c and 4 more"."""
    named = list(dict.fromkeys(v for v in values if v))
    rest = len(named) - most
    return ", ".join(named[:most]) + (f" and {rest} more" if rest > 0 else "")


def _render(narrative: str, binding: Dict[str, str]) -> str:
    """Safe {var} substitution: a missing variable degrades to '?' (never raises)."""
    if not narrative:
        return ""

    class _Safe(dict):
        def __missing__(self, k):  # noqa: D401
            return "?"
    try:
        return narrative.format_map(_Safe(binding))
    except Exception:  # noqa: BLE001 — a bad template can never crash a run
        return narrative


def evaluate(rules: List[Rule], findings: List[Dict], facts: List[Fact],
             max_chains: int = 100) -> List[Chain]:
    """Return chain results (deterministic order), capped at ``max_chains``."""
    chains: List[Chain] = []
    for rule in rules:
        per_rule = 0
        # Each clause -> its matched items indexed by the join tuple.
        clause_index: List[Dict[Tuple, List[_Item]]] = []
        for clause in rule.clauses:
            items = (_match_finding_clause(clause, findings) if clause.select == "finding"
                     else _match_fact_clause(clause, facts))
            idx: Dict[Tuple, List[_Item]] = {}
            for it in items:
                try:
                    jk = tuple(it.binding[p] for p in rule.join)
                except KeyError:
                    continue
                idx.setdefault(jk, []).append(it)
            clause_index.append(idx)
        # Bindings where EVERY clause matched.
        common = set(clause_index[0])
        for idx in clause_index[1:]:
            common &= set(idx)
        for jk in sorted(common):
            # The strongest piece of evidence speaks for its clause; the text names them all.
            matched = [sorted(idx[jk], key=lambda i: (-SEVERITY_RANK.get(i.severity, 0),
                                                      not i.kev, i.ref)) for idx in clause_index]
            reps = [items[0] for items in matched]
            binding = {var: _listed(i.binding.get(var, "") for i in items)
                       for items in matched for var in items[0].binding}
            sevs = [i.severity for i in reps if i.severity]
            max_sev = max(sevs, key=lambda s: SEVERITY_RANK.get(s, 0)) if sevs else "info"
            sev = _escalate(max_sev) if rule.severity == "escalate" else rule.severity
            kev = any(i.kev for i in reps)
            lines = []
            for clause, it, items in zip(rule.clauses, reps, matched):
                reason = clause.reason or (f"{it.kind} evidence"
                                           if it.kind != "finding" else "finding")
                more = len(items) - 1
                lines.append(f"{it.ref} — {reason}" + (f" (and {more} more)" if more else ""))
            chains.append(Chain(
                rule_id=rule.id, name=rule.name,
                target=binding.get(rule.target_from, jk[0] if jk else ""),
                severity=sev, narrative=_render(rule.narrative, binding),
                evidence_lines=lines, kev=kev, binding=binding))
            per_rule += 1
            if per_rule >= max_chains:
                break
    # Deterministic output: severity desc, KEV-backed first, then entity, then rule.
    chains.sort(key=lambda c: (-SEVERITY_RANK.get(c.severity, 0), not c.kev,
                               c.target, c.rule_id))
    return chains[:max_chains]


# --------------------------------------------------------------------------- #
# loading + validation
# --------------------------------------------------------------------------- #
def correlations_path(config) -> Path:
    return config.root / "workflows" / "correlations.yaml"


def _as_list(v) -> List[str]:
    if v in (None, ""):
        return []
    return [str(x) for x in v] if isinstance(v, (list, tuple)) else [str(v)]


def _validate_clause(raw: Any, rid: str, join_parts: List[str]) -> Clause:
    if not isinstance(raw, dict):
        raise CorrelationConfigError(f"rule {rid!r}: each clause must be a mapping")
    select = raw.get("select")
    if select not in ("fact", "finding"):
        raise CorrelationConfigError(
            f"rule {rid!r}: clause 'select' must be 'fact' or 'finding'")
    key = raw.get("key", {}) or {}
    if not isinstance(key, dict) or not key:
        raise CorrelationConfigError(f"rule {rid!r}: clause 'key' must be a non-empty mapping")
    for part in join_parts:
        if part not in key:
            raise CorrelationConfigError(
                f"rule {rid!r}: clause 'key' must provide join part {part!r}")
    for extra in key:
        if extra not in join_parts:
            raise CorrelationConfigError(
                f"rule {rid!r}: clause 'key' has unknown join part {extra!r} "
                f"(join is {join_parts})")
    where = raw.get("where", {}) or {}
    if not isinstance(where, dict):
        raise CorrelationConfigError(f"rule {rid!r}: clause 'where' must be a mapping")
    bind = raw.get("bind", {}) or {}
    if not isinstance(bind, dict):
        raise CorrelationConfigError(f"rule {rid!r}: clause 'bind' must be a mapping")

    clause = Clause(
        select=select, kind=str(raw.get("kind", "") or ""),
        type=_as_list(raw.get("type")), module=_as_list(raw.get("module")),
        severity=_as_list(raw.get("severity")), tags_all=_as_list(raw.get("tags_all")),
        tags_any=_as_list(raw.get("tags_any")), tags_none=_as_list(raw.get("tags_none")),
        where={str(k): v for k, v in where.items()},
        key={str(k): str(v) for k, v in key.items()},
        bind={str(k): str(v) for k, v in bind.items()}, reason=str(raw.get("reason", "")))

    if select == "fact":
        if clause.kind not in FACT_KINDS:
            raise CorrelationConfigError(
                f"rule {rid!r}: clause kind {clause.kind!r} not a fact kind {FACT_KINDS}")
        for extra in (clause.type, clause.module, clause.severity, clause.tags_all,
                      clause.tags_any, clause.tags_none):
            if extra:
                raise CorrelationConfigError(
                    f"rule {rid!r}: finding-only field used on a fact clause")
    else:
        for part, src in clause.key.items():
            _validate_finding_source(src, rid)
        for var, src in clause.bind.items():
            _validate_finding_source(src, rid)
    # Compile any regex now (bad pattern -> loud load error).
    _compile_regexes(clause, rid)
    return clause


_VALID_FINDING_SOURCES = set(_FINDING_FIELDS) | {"port"}


def _validate_finding_source(src: str, rid: str) -> None:
    if src in _VALID_FINDING_SOURCES or src.startswith("tag:"):
        return
    if src.startswith("regex:"):
        _, _, rest = src.partition(":")
        fld, _, pat = rest.partition(":")
        if fld not in _FINDING_FIELDS:
            raise CorrelationConfigError(
                f"rule {rid!r}: regex source field {fld!r} unknown (valid: {_FINDING_FIELDS})")
        try:
            re.compile(pat)
        except re.error as e:
            raise CorrelationConfigError(f"rule {rid!r}: bad regex in source: {e}")
        return
    raise CorrelationConfigError(
        f"rule {rid!r}: unknown finding source {src!r} "
        f"(valid: fields {sorted(_FINDING_FIELDS)}, 'port', 'tag:<k>', 'regex:<field>:<pat>')")


def _compile_regexes(clause: Clause, rid: str) -> None:
    for p in clause.where.values():
        if isinstance(p, dict) and "regex" in p:
            try:
                re.compile(p["regex"])
            except re.error as e:
                raise CorrelationConfigError(f"rule {rid!r}: bad regex in where: {e}")


def _validate_rule(raw: Any) -> Rule:
    if not isinstance(raw, dict):
        raise CorrelationConfigError(f"rule must be a mapping, got {type(raw).__name__}")
    rid = raw.get("id")
    if not rid or not isinstance(rid, str):
        raise CorrelationConfigError(f"rule missing a string 'id': {raw!r}")
    name = str(raw.get("name", rid))
    join_raw = raw.get("join")
    if not join_raw or not isinstance(join_raw, str):
        raise CorrelationConfigError(f"rule {rid!r}: 'join' must be a non-empty string")
    join_parts = [p.strip() for p in join_raw.split("|") if p.strip()]
    if not join_parts:
        raise CorrelationConfigError(f"rule {rid!r}: 'join' has no parts")
    clauses_raw = raw.get("clauses")
    if not isinstance(clauses_raw, list) or len(clauses_raw) < 2:
        raise CorrelationConfigError(
            f"rule {rid!r}: 'clauses' must be a list of at least two clauses")
    clauses = [_validate_clause(c, rid, join_parts) for c in clauses_raw]
    sev = raw.get("severity", "escalate")
    if sev != "escalate" and sev not in [s.value for s in Severity]:
        raise CorrelationConfigError(
            f"rule {rid!r}: 'severity' must be a Severity value or 'escalate'")
    target_from = raw.get("target_from")
    if target_from not in join_parts:
        raise CorrelationConfigError(
            f"rule {rid!r}: 'target_from' {target_from!r} must be a join part {join_parts}")
    return Rule(id=rid, name=name, clauses=clauses, join=join_parts,
                severity=str(sev), target_from=str(target_from),
                narrative=str(raw.get("narrative", "")))


def load_rules(config, path: Optional[Path] = None) -> List[Rule]:
    """Load + validate correlation rules. Missing/empty -> [] (no crash); a
    malformed rule raises :class:`CorrelationConfigError` (fail loud at load)."""
    p = path or correlations_path(config)
    if not p.exists():
        return []
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        raise CorrelationConfigError(f"failed to parse {p}: {e}")
    if data in (None, "", {}, []):
        return []
    if not isinstance(data, dict):
        raise CorrelationConfigError("correlations.yaml must be a mapping with a 'rules' list")
    rules_raw = data.get("rules", [])
    if rules_raw in (None, ""):
        return []
    if not isinstance(rules_raw, list):
        raise CorrelationConfigError("'rules' must be a list")
    rules = [_validate_rule(r) for r in rules_raw]
    ids = [r.id for r in rules]
    if len(set(ids)) != len(ids):
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        raise CorrelationConfigError(f"duplicate correlation rule ids: {dupes}")
    return rules


# --------------------------------------------------------------------------- #
# the terminal pass (called by the orchestrator)
# --------------------------------------------------------------------------- #
def run_correlation(ctx, *, path: Optional[Path] = None) -> int:
    """Load rules, evaluate against this run's findings + facts, and emit chain
    findings (+ an optional chain observation fact). Returns the chain count.
    Never raises, never triggers anything."""
    cfg = ctx.config
    if not bool(getattr(cfg, "correlate_enabled", True)):
        return 0
    try:
        rules = load_rules(cfg, path)
    except CorrelationConfigError:
        raise                                       # fail loud on a bad ruleset
    if not rules:
        return 0
    max_chains = int(getattr(cfg, "correlate_max_chains", 100))
    findings = [_finding_to_dict(f) for f in ctx.store.findings()]
    facts = collect_facts(ctx.store, getattr(ctx, "kb", None))
    chains = evaluate(rules, findings, facts, max_chains=max_chains)
    for c in chains:
        evidence = (f"Chain: {c.name}\n"
                    + "\n".join(f"- {ln}" for ln in c.evidence_lines))
        tags = ["chain", f"rule:{c.rule_id}", f"chain-sev:{c.severity}"]
        if c.kev:
            tags.append("kev-backed")
        ctx.store.add_finding(
            module="correlate", type=c.rule_id, severity=c.severity, target=c.target,
            title=f"{c.name} — {c.target}", detail=c.narrative, evidence=evidence,
            tags=tags)
        kb = getattr(ctx, "kb", None)
        if kb is not None:
            try:
                kb.add_fact("observation",
                            {"type": c.rule_id, "hash": c.target, "severity": c.severity,
                             "target": c.target}, source_module="correlate", confidence=0.6)
            except Exception:  # noqa: BLE001
                pass
    if chains:
        ctx.log.info("correlate: %d chain finding(s) from %d rule(s)",
                     len(chains), len(rules))
    return len(chains)
