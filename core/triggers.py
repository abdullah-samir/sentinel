# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Deterministic, guard-railed trigger engine (Scan Engine v2, Phase P1).

When facts appear in the per-run knowledge base, rules in
``workflows/triggers.yaml`` may PROPOSE bounded follow-up scans. This module
loads + validates those rules, matches them against facts, and builds candidate
tasks; it also provides the guardrail primitives (scope-lock, budget, dedup) the
orchestrator enforces before any task runs. The engine never runs anything and
never reaches outside the launch scope.

Phase P1 ships the mechanism fully wired and tested but with **no active rules**
(the TLS/web/SMB modules they will target arrive in P2). With an empty ruleset
every run is a no-op: nothing is proposed, nothing is triggered.

Safety posture (all enforced by the orchestrator via the primitives here):
  * scope-lock is fail-closed — a task whose target can't be proven inside the
    run's ORIGINAL launch scope is REJECTED;
  * the offensive gate is re-checked per task using the existing mechanism;
  * budgets cap task count, depth, and overall wall-clock;
  * dedup prevents re-running a (module, target, port) and re-firing a
    (rule, fact) pair.
No new privileged or command-execution path is introduced.
"""
from __future__ import annotations

import ipaddress
import logging
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from core.enrichment import ALL_CATEGORIES
from core.kb import FACT_KINDS, Fact

log = logging.getLogger("sentinel.triggers")


class TriggerConfigError(ValueError):
    """Raised at LOAD time for a malformed rule, an unknown when.kind, or a run
    module that is not registered. P1 ships no rules precisely so this never
    fires in production until P2's modules exist."""


# Which attribute a task's target/port is read from, by fact kind, when the rule
# does not say explicitly.
_DEFAULT_TARGET_FROM = {
    "host": "ip",
    "service": "host",
    "web_app": "host",
    "tls_cert": "host",
    "wifi_ap": "bssid",
    "ble_device": "mac",
    "observation": "target",
}
_DEFAULT_PORT_FROM = {"service": "port", "web_app": "port", "tls_cert": "port"}


# --------------------------------------------------------------------------- #
# rule + task shapes
# --------------------------------------------------------------------------- #
@dataclass
class Rule:
    id: str
    when_kind: str
    run: str                                   # target module name
    match: Dict[str, Any] = field(default_factory=dict)      # ANDed conditions
    any_of: List[Dict[str, Any]] = field(default_factory=list)  # ORed match blocks
    target_from: str = ""
    port_from: str = ""
    options: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    max_fanout: int = 0                        # 0 = unlimited (still under global budget)
    category: str = ""                         # v4 enrichment category; "" = always fires


@dataclass
class TriggerTask:
    """A proposed follow-up scan. The engine only proposes; the orchestrator
    applies guardrails and runs survivors through the normal module path."""

    rule_id: str
    module: str
    target: str
    port: Optional[Any]
    options: Dict[str, Any]
    depth: int
    tags: List[str] = field(default_factory=list)
    fact_key: str = ""                          # provenance: fact that triggered it
    fact_kind: str = ""

    def identity(self) -> Tuple[str, str, str]:
        """Dedup identity for 'already run/queued this run'."""
        return (self.module, str(self.target), "" if self.port is None else str(self.port))

    def provenance(self) -> Dict[str, Any]:
        """Additive, old-reader-safe metadata recording what triggered this."""
        return {"rule": self.rule_id, "fact_kind": self.fact_kind,
                "fact_key": self.fact_key, "depth": self.depth}


# --------------------------------------------------------------------------- #
# condition matching
# --------------------------------------------------------------------------- #
def _cond_matches(value, cond) -> bool:
    """One attribute condition. Supports {in:[...]}, {eq:v}, {present:bool}, a
    bare list (membership) or a bare scalar (equality). String-compared so an
    int port matches "80"."""
    if isinstance(cond, dict):
        if "in" in cond:
            return str(value) in [str(x) for x in (cond["in"] or [])]
        if "eq" in cond:
            return str(value) == str(cond["eq"])
        if "present" in cond:
            present = value not in (None, "")
            return present == bool(cond["present"])
        return False
    if isinstance(cond, (list, tuple, set)):
        return str(value) in [str(x) for x in cond]
    return str(value) == str(cond)


def _match_block(attrs: Dict, block: Dict) -> bool:
    return all(_cond_matches(attrs.get(attr), cond) for attr, cond in block.items())


def rule_matches(rule: Rule, fact: Fact) -> bool:
    """True if ``fact`` satisfies ``rule.when`` (kind + match + any_of)."""
    if rule.when_kind != fact.kind:
        return False
    if rule.match and not _match_block(fact.attributes, rule.match):
        return False
    if rule.any_of and not any(_match_block(fact.attributes, b) for b in rule.any_of):
        return False
    return True


def build_task(rule: Rule, fact: Fact, depth: int) -> TriggerTask:
    """Construct the follow-up task a matched rule+fact describes."""
    tgt_attr = rule.target_from or _DEFAULT_TARGET_FROM.get(rule.when_kind, "target")
    target = fact.attributes.get(tgt_attr, "")
    target = "" if target is None else str(target)
    port_attr = rule.port_from or _DEFAULT_PORT_FROM.get(rule.when_kind, "")
    port = fact.attributes.get(port_attr) if port_attr else None
    return TriggerTask(
        rule_id=rule.id, module=rule.run, target=target, port=port,
        options=dict(rule.options), depth=depth, tags=list(rule.tags),
        fact_key=fact.key, fact_kind=fact.kind,
    )


def _task_sort_key(t: TriggerTask):
    # deterministic stable order: depth, module, target, port
    return (t.depth, t.module, str(t.target), t.port is not None, str(t.port))


# --------------------------------------------------------------------------- #
# loading + validation
# --------------------------------------------------------------------------- #
def triggers_path(config) -> Path:
    return config.root / "workflows" / "triggers.yaml"


def _validate_rule(raw: Any, registered) -> Rule:
    if not isinstance(raw, dict):
        raise TriggerConfigError(f"rule must be a mapping, got {type(raw).__name__}")
    rid = raw.get("id")
    if not rid or not isinstance(rid, str):
        raise TriggerConfigError(f"rule missing a string 'id': {raw!r}")
    when = raw.get("when")
    if not isinstance(when, dict):
        raise TriggerConfigError(f"rule {rid!r}: 'when' must be a mapping")
    kind = when.get("kind")
    if kind not in FACT_KINDS:
        raise TriggerConfigError(
            f"rule {rid!r}: unknown when.kind {kind!r} (valid: {FACT_KINDS})")
    run = raw.get("run")
    if not run or not isinstance(run, str):
        raise TriggerConfigError(f"rule {rid!r}: 'run' must be a module name")
    if run not in registered:
        raise TriggerConfigError(
            f"rule {rid!r}: run module {run!r} is not registered "
            "(ship no rule that targets a module which does not exist yet)")

    match = when.get("match", {}) or {}
    if not isinstance(match, dict):
        raise TriggerConfigError(f"rule {rid!r}: when.match must be a mapping")
    any_of = when.get("any_of", []) or []
    if not isinstance(any_of, list) or not all(isinstance(b, dict) for b in any_of):
        raise TriggerConfigError(f"rule {rid!r}: when.any_of must be a list of mappings")
    options = raw.get("options", {}) or {}
    if not isinstance(options, dict):
        raise TriggerConfigError(f"rule {rid!r}: 'options' must be a mapping")
    tags = raw.get("tags", []) or []
    if not isinstance(tags, list):
        raise TriggerConfigError(f"rule {rid!r}: 'tags' must be a list")
    max_fanout = raw.get("max_fanout", 0) or 0
    if not isinstance(max_fanout, int) or isinstance(max_fanout, bool) or max_fanout < 0:
        raise TriggerConfigError(f"rule {rid!r}: 'max_fanout' must be a non-negative int")
    for key in ("target_from", "port_from"):
        if key in raw and not isinstance(raw[key], str):
            raise TriggerConfigError(f"rule {rid!r}: {key!r} must be a string")
    category = raw.get("category", "") or ""
    if not isinstance(category, str):
        raise TriggerConfigError(f"rule {rid!r}: 'category' must be a string")
    if category and category not in ALL_CATEGORIES:
        raise TriggerConfigError(
            f"rule {rid!r}: unknown category {category!r} "
            f"(valid: {', '.join(sorted(ALL_CATEGORIES))})")

    return Rule(
        id=rid, when_kind=kind, run=run, match=match, any_of=any_of,
        target_from=raw.get("target_from", ""), port_from=raw.get("port_from", ""),
        options=options, tags=[str(t) for t in tags], max_fanout=max_fanout,
        category=category,
    )


def load_rules(config, registered, path: Optional[Path] = None) -> List[Rule]:
    """Load + validate rules from ``workflows/triggers.yaml``.

    Missing or empty file -> empty ruleset (no crash). ``registered`` is the set
    of registered module names (e.g. ``registry.all_modules()``); a rule naming
    an unregistered module, an unknown kind, or malformed shape raises
    :class:`TriggerConfigError` (fail loud at load time)."""
    p = path or triggers_path(config)
    if not p.exists():
        return []
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001 — surface a clean error, not a traceback
        raise TriggerConfigError(f"failed to parse {p}: {e}")
    if data in (None, "", {}, []):
        return []
    if not isinstance(data, dict):
        raise TriggerConfigError("triggers.yaml must be a mapping with a 'rules' list")
    rules_raw = data.get("rules", [])
    if rules_raw in (None, ""):
        return []
    if not isinstance(rules_raw, list):
        raise TriggerConfigError("'rules' must be a list")
    reg_names = set(registered)
    rules = [_validate_rule(r, reg_names) for r in rules_raw]
    ids = [r.id for r in rules]
    if len(set(ids)) != len(ids):
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        raise TriggerConfigError(f"duplicate rule ids: {dupes}")
    return rules


# --------------------------------------------------------------------------- #
# the engine (pure proposal)
# --------------------------------------------------------------------------- #
class TriggerEngine:
    """Holds validated rules and PROPOSES candidate tasks for a batch of facts.
    Stateless with respect to what has run — the orchestrator's guardrails own
    that. Empty ruleset => proposes nothing (the P1 no-op)."""

    def __init__(self, rules: Optional[List[Rule]] = None) -> None:
        self._rules = list(rules or [])

    @classmethod
    def load(cls, config, registered, path: Optional[Path] = None) -> "TriggerEngine":
        return cls(load_rules(config, registered, path))

    @property
    def rules(self) -> List[Rule]:
        return list(self._rules)

    def propose(self, facts: List[Fact], depth: int) -> List[TriggerTask]:
        """Return candidate tasks (at ``depth``) for every rule a fact matches,
        in deterministic (depth, module, target, port) order. Proposes only; the
        orchestrator applies guardrails before anything runs."""
        if not self._rules:
            return []
        out: List[TriggerTask] = []
        for fact in facts:
            for rule in self._rules:
                if rule_matches(rule, fact):
                    out.append(build_task(rule, fact, depth))
        out.sort(key=_task_sort_key)
        return out


# --------------------------------------------------------------------------- #
# guardrails (enforced by the orchestrator; primitives unit-tested here)
# --------------------------------------------------------------------------- #
def scope_lock_ok(task_target: str, launch_target: str) -> Tuple[bool, str]:
    """Fail-closed scope-lock. Allow ONLY when the task target can be proven to
    lie within the run's ORIGINAL launch scope:

      * launch target is an IP/CIDR and the task target is an IP inside it;
      * launch target and task target are the exact same host string.

    Everything else — empty launch scope, hostname-launch vs IP-task (or the
    reverse), an unparseable value, any ambiguity — is REJECTED. Chaining can
    never reach outside the launch scope.
    """
    lt = (launch_target or "").strip()
    tt = (task_target or "").strip()
    if not lt or not tt:
        return (False, "scope-lock: no launch scope / empty task target (fail-closed)")

    # Parse each side as IP/CIDR if possible.
    launch_net = _as_network(lt)
    task_ip = _as_ip(tt)

    if launch_net is not None and task_ip is not None:
        try:
            if task_ip in launch_net:
                return (True, "")
            return (False, f"scope-lock: {tt} outside launch scope {lt}")
        except TypeError:
            return (False, "scope-lock: IPv4/IPv6 family mismatch (fail-closed)")

    # Exact same host string (covers hostname==hostname and IP==IP typed identically).
    if lt.lower() == tt.lower():
        return (True, "")

    # IP-vs-hostname (either direction) or any other case: cannot decide -> reject.
    return (False, f"scope-lock: cannot prove {tt!r} within {lt!r} (fail-closed)")


def _as_network(value: str):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _as_ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


class TriggerGuardrails:
    """Per-run guardrail state + decision. The orchestrator creates one per run,
    asks ``check(task)`` for each proposed task (most-severe reason first), and
    calls ``record(task)`` when it actually launches one. Budget exceedance sets
    a sticky stop so no further tasks launch this run (in-flight modules finish).

    ``is_offensive(module_name)`` and ``authorized_run`` reproduce the existing
    orchestrator offensive gate exactly (no new flag/wording)."""

    def __init__(self, *, launch_target: str, max_tasks: int, max_depth: int,
                 wall_clock_seconds: int, authorized_run: bool, authorized_lab: bool,
                 is_offensive, started_monotonic: Optional[float] = None,
                 now_fn=time.monotonic, scope: Optional[List[str]] = None) -> None:
        self.launch_target = launch_target
        # L4: an explicit authorized scope (list of hosts/CIDRs). When non-empty
        # it REPLACES the single-launch-target scope-lock with an any-entry
        # fail-closed membership check, so active follow-ups are bounded to the
        # declared lab even for hosts discovered deep in the loop. Empty (the
        # default) -> fall back to launch_target exactly as before.
        self.scope = [s for s in (scope or []) if s]
        self.max_tasks = max_tasks
        self.max_depth = max_depth
        self.wall_clock_seconds = wall_clock_seconds
        self.authorized_run = authorized_run
        self.authorized_lab = authorized_lab
        self._is_offensive = is_offensive
        self._now = now_fn
        self._started = started_monotonic if started_monotonic is not None else now_fn()
        self.tasks_run = 0
        self._enqueued: set = set()                 # (module, target, port)
        self._evaluated: set = set()                # (rule_id, fact_key)
        self._fanout: Dict[str, int] = defaultdict(int)
        self.stopped_reason = ""                    # sticky budget stop

    # --- evaluation bookkeeping ------------------------------------------
    def already_evaluated(self, task: TriggerTask) -> bool:
        return (task.rule_id, task.fact_key) in self._evaluated

    def mark_evaluated(self, task: TriggerTask) -> None:
        self._evaluated.add((task.rule_id, task.fact_key))

    def record(self, task: TriggerTask) -> None:
        """Account for a task the orchestrator is about to launch."""
        self.tasks_run += 1
        self._enqueued.add(task.identity())
        self._fanout[task.rule_id] += 1

    # --- the decision -----------------------------------------------------
    def check(self, task: TriggerTask, max_fanout: int = 0) -> Tuple[bool, str]:
        """Return (allow, reason). Reason is '' when allowed. Order matters:
        global budget stops first (so the reason reflects the run-level cap),
        then per-task scope/offensive/depth/dedup/fanout."""
        if self.stopped_reason:
            return (False, self.stopped_reason)

        # Global budgets (sticky): count, then wall-clock. A ceiling of <= 0
        # means UNCAPPED (L6 "max"): the loop then terminates purely by
        # convergence + dedup on the finite scope.
        if self.max_tasks > 0 and self.tasks_run >= self.max_tasks:
            self.stopped_reason = (
                f"budget: max_triggered_tasks={self.max_tasks} reached")
            return (False, self.stopped_reason)
        if self.wall_clock_seconds > 0 and \
                (self._now() - self._started) >= self.wall_clock_seconds:
            self.stopped_reason = (
                f"budget: chain_wall_clock_seconds={self.wall_clock_seconds} exceeded")
            return (False, self.stopped_reason)

        # Per-task depth budget (<= 0 == uncapped).
        if self.max_depth > 0 and task.depth > self.max_depth:
            return (False, f"budget: max_trigger_depth={self.max_depth} exceeded "
                           f"(task depth {task.depth})")

        # Scope-lock (fail-closed). With an explicit L4 scope, bound to ANY of
        # its entries; otherwise to the single launch target (pre-L4 behavior).
        if self.scope:
            from core.scope import scope_lock_ok_multi
            ok, reason = scope_lock_ok_multi(task.target, self.scope)
        else:
            ok, reason = scope_lock_ok(task.target, self.launch_target)
        if not ok:
            return (False, reason)

        # Offensive gate — identical to the orchestrator's inline check.
        if self._is_offensive(task.module) and \
                not (self.authorized_lab and self.authorized_run):
            return (False, "offensive module refused: requires authorized_lab=True AND "
                           "per-run authorization (--i-am-authorized / "
                           "SENTINEL_AUTHORIZED=1)")

        # Dedup: already run or queued this run.
        if task.identity() in self._enqueued:
            return (False, f"dedup: {task.module} {task.target}:"
                           f"{'' if task.port is None else task.port} already queued")

        # Per-rule fanout cap.
        if max_fanout and self._fanout[task.rule_id] >= max_fanout:
            return (False, f"fanout: rule {task.rule_id} hit max_fanout={max_fanout}")

        return (True, "")
