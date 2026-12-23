# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Deterministic, guard-railed trigger engine (Scan Engine v2, Phase P1).

When facts appear in the per-run knowledge base, rules in
``workflows/triggers.yaml`` may PROPOSE bounded follow-up scans. This module
loads + validates those rules, matches them against facts, and builds candidate
tasks; it also provides the guardrail primitives (scope-lock, budget, dedup) the
orchestrator enforces before any task runs. The engine never runs anything and
never reaches outside the launch scope.

With an empty ruleset every run is a no-op: nothing is proposed or triggered.

Safety posture (all enforced by the orchestrator via the primitives here):
  * scope-lock is fail-closed — a task whose target can't be proven inside the
    run's ORIGINAL launch scope is REJECTED;
  * the appliance's own addresses and addresses that are not a host (network,
    broadcast, multicast, unspecified) are never a target;
  * the offensive gate is re-checked per task using the existing mechanism;
  * budgets cap the checks sent to the network, their depth, and the time spent
    INSIDE the chain (a workflow's own steps never consume it);
  * dedup prevents re-running a (module, target, port, options) and re-firing a
    (rule, fact) pair.
No new privileged or command-execution path is introduced.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import time
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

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
    batch: int = 0                             # >0: coalesce up to N hosts into ONE task
    skip_covered: bool = False                 # never a host recon already covered this run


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
    # A batched task covers several hosts in one module call: `target` is then the
    # space-separated list (what nmap takes) and `targets` the individual hosts,
    # each of which passed the guardrails on its own.
    targets: List[str] = field(default_factory=list)

    def hosts(self) -> List[str]:
        return list(self.targets) if self.targets else [str(self.target)]

    def identities(self) -> List[Tuple[str, str, str, str]]:
        """Dedup identities for 'already run/queued this run', one per host. The
        rule's options are part of it: two rules may run the same module on the
        same host:port in different modes (verify a CVE / look up its exploit).
        Options are static rule data, so the set of identities stays finite."""
        port = "" if self.port is None else str(self.port)
        opts = json.dumps(self.options, sort_keys=True, default=str) if self.options else ""
        return [(self.module, h, port, opts) for h in self.hosts()]

    def identity(self) -> Tuple[str, str, str, str]:
        return self.identities()[0]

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


def target_sort_key(target: str):
    """Numeric for an IP (10.0.0.2 before 10.0.0.10), else lexical, after the IPs."""
    ip = _as_ip(str(target))
    return (0, ip.version, int(ip), "") if ip is not None else (1, 0, 0, str(target))


def _task_sort_key(t: TriggerTask):
    # deterministic stable order: depth, module, target, port
    port = str(t.port)
    return (t.depth, t.module, target_sort_key(t.target), t.port is not None,
            int(port) if port.isdigit() else 0, port)


def coalesce(tasks: List[TriggerTask]) -> TriggerTask:
    """One task covering every host in ``tasks`` (same rule). A single host stays a
    plain single-host task."""
    first = tasks[0]
    by_host = {str(t.target): t for t in tasks}
    hosts = sorted(by_host, key=target_sort_key)
    if len(hosts) == 1:
        return first
    return TriggerTask(
        rule_id=first.rule_id, module=first.module, target=" ".join(hosts),
        port=None, options=dict(first.options), depth=min(t.depth for t in tasks),
        tags=list(first.tags), fact_kind=first.fact_kind,
        fact_key=",".join(by_host[h].fact_key for h in hosts), targets=hosts)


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
    batch = raw.get("batch", 0) or 0
    if not isinstance(batch, int) or isinstance(batch, bool) or batch < 0:
        raise TriggerConfigError(f"rule {rid!r}: 'batch' must be a non-negative int")
    skip_covered = raw.get("skip_covered", False)
    if not isinstance(skip_covered, bool):
        raise TriggerConfigError(f"rule {rid!r}: 'skip_covered' must be true or false")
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
        category=category, batch=batch, skip_covered=skip_covered,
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


# Why a proposed task did not run: category -> plain wording. The categories are the
# keys of the run's stats["chain"]["skipped"].
SKIP_LABELS: Dict[str, str] = {
    "already-scanned": "host already scanned in this run",
    "dedup": "same check already run",
    "own-address": "the appliance's own address",
    "not-a-host": "network, broadcast or multicast address",
    "out-of-scope": "outside the authorized scope",
    "not-authorized": "offensive module, not authorized",
    "module-unavailable": "module not available",
    "depth-limit": "chain depth limit",
    "adaptive-depth": "low-signal host, kept shallow",
    "fanout-limit": "per-rule limit",
    "task-budget": "task budget used up",
    "time-budget": "time budget used up",
    "stopped": "stopped by the operator",
    "low-resources": "device low on disk or memory",
    "run-ended": "the run ended first",
    "other": "other",
}
# The ones that mean work was LEFT OUT that would otherwise have run.
CUT_CATEGORIES = frozenset({"task-budget", "time-budget", "fanout-limit", "stopped",
                            "low-resources", "run-ended"})
OPERATOR_STOP = "stopped by operator"

# These only look things up on the appliance. The task budget says how many checks the
# network gets, so they do not use it up; the time budget and the limits per rule hold.
OFFLINE_MODULES = frozenset({"blue.vuln_match", "blue.device_enrich"})


def is_lookup(task: TriggerTask) -> bool:
    """Does this task stay on the appliance? red.cve_verify has one mode that does (the
    search for public exploits); its tests with nuclei go out."""
    return task.module in OFFLINE_MODULES or (
        task.module == "red.cve_verify" and task.options.get("mode") == "exploit")

# Dedup ends every chain that works over a finite set of facts. This ends one that does
# not (a module inventing a new fact on every hop) on a run with no depth limit; the
# longest real chain (host, service, CVE, verified, exploit) is far shorter.
RUNAWAY_DEPTH = 16

_REASON_PREFIXES = (
    ("budget: max_triggered_tasks", "task-budget"),
    ("budget: chain_wall_clock_seconds", "time-budget"),
    ("budget: max_trigger_depth", "depth-limit"),
    ("scope-lock", "out-of-scope"),
    ("own-address", "own-address"),
    ("not-a-host", "not-a-host"),
    ("offensive module refused", "not-authorized"),
    ("dedup", "dedup"),
    ("fanout", "fanout-limit"),
    ("adaptive-depth", "adaptive-depth"),
    ("already-scanned", "already-scanned"),
    ("module-unavailable", "module-unavailable"),
    (OPERATOR_STOP, "stopped"),
    ("device self-preservation", "low-resources"),
    ("run ended", "run-ended"),
)


def skip_category(reason: str) -> str:
    """The SKIP_LABELS category of a guardrail reason string."""
    for prefix, category in _REASON_PREFIXES:
        if (reason or "").startswith(prefix):
            return category
    return "other"


def _own_addresses() -> Iterable[str]:
    from core import scope
    return scope.local_ips()


def _connected_networks() -> Iterable[str]:
    from core import scope
    return [cidr for _iface, cidr in scope._iface_networks()]


def _networks(entries: Iterable[str]) -> List:
    """The entries that are an IP or a CIDR, parsed."""
    return [n for n in map(_as_network, entries) if n is not None]


def _ends(networks: Iterable) -> set:
    """The network and (IPv4) broadcast address of each network; a /31 or /32 has none."""
    out: set = set()
    for net in networks:
        if net.num_addresses > 2:
            out.add(net.network_address)
            if net.version == 4:
                out.add(net.broadcast_address)
    return out


def scope_edges(scope: Iterable[str], connected: Iterable[str] = ()) -> set:
    """The network and broadcast addresses in a scope: the ones that cannot be a host.

    They belong to a real network, not to the way a scope is written down. The networks
    the appliance is connected to are known, so inside one of them only its own ends
    count: a /26 cut out of a /24 LAN begins and ends with ordinary hosts. Anywhere else
    a CIDR is taken for a subnet, joined with the ones it adjoins or contains, and an
    address the scope lists by itself (a /31 or /32) is a host."""
    nets, lans = _networks(scope), _networks(connected)
    listed = [n for n in nets if n.num_addresses <= 2]
    subnets: List = []
    for version in (4, 6):
        subnets += ipaddress.collapse_addresses(
            n for n in nets if n.version == version and n.num_addresses > 2)
    guessed = {a for a in _ends(subnets) if not any(a in n for n in [*lans, *listed])}
    return _ends(lans) | guessed


def edge_hosts(scope: Iterable[str], connected: Iterable[str] = ()) -> List[str]:
    """The ordinary hosts among the first and last addresses of a scope's CIDRs, as
    entries to add to it. Whoever tests an address entry by entry (core.scope.in_scope)
    takes those for network and broadcast addresses, unless they are listed."""
    scope = list(scope)
    hosts = _ends(_networks(scope)) - scope_edges(scope, connected)
    entries = [str(ipaddress.ip_network(a))
               for a in sorted(hosts, key=lambda a: (a.version, int(a)))]
    return [e for e in entries if e not in scope]


class AddressFilter:
    """Addresses that are inside the scope yet must never be a follow-up target: the
    appliance itself, and addresses that are not a host (network, broadcast,
    multicast, unspecified). ``networks`` is the run's scope; which of its addresses are
    a network's own is :func:`scope_edges`' business."""

    def __init__(self, networks: Iterable[str] = (), *,
                 own_addresses: Optional[Callable[[], Iterable[str]]] = None,
                 connected_networks: Optional[Callable[[], Iterable[str]]] = None) -> None:
        self._networks = [n for n in networks if n]
        self._own_fn = own_addresses or _own_addresses
        self._nets_fn = connected_networks or _connected_networks
        self._own: Optional[set] = None
        self._edges: Optional[set] = None

    def refresh(self) -> None:
        """Read the interfaces again on next use (DHCP may have moved us)."""
        self._own = self._edges = None

    def _load(self) -> None:
        # Fail-open: a detection miss must never drop real hosts.
        try:
            self._own = {a for a in map(_as_ip, self._own_fn()) if a is not None}
        except Exception:  # noqa: BLE001
            self._own = set()
        try:
            connected = list(self._nets_fn())
        except Exception:  # noqa: BLE001
            connected = []
        self._edges = scope_edges(self._networks, connected)

    def problem(self, target: str) -> str:
        """Why ``target`` is not a usable host ('' when it is fine, or a name)."""
        ip = _as_ip(str(target or "").strip())
        if ip is None:
            return ""
        if self._own is None or self._edges is None:
            self._load()
        if ip in self._own or ip.is_loopback:
            return f"own-address: {target} is this appliance"
        if ip.is_multicast or ip.is_unspecified or ip in self._edges \
                or str(ip) == "255.255.255.255":
            return f"not-a-host: {target} is a network, broadcast or multicast address"
        return ""


class TriggerGuardrails:
    """Per-run guardrail state + decision. The orchestrator creates one per run,
    asks ``check(task)`` for each proposed task (most-severe reason first), and
    calls ``record(task)`` when it actually launches one. Budget exceedance sets
    a sticky stop so no further tasks launch this run (in-flight modules finish).

    The wall-clock budget counts ONLY time spent inside ``running()`` — the chain
    itself. A workflow step (an hour-long recon) never consumes it.

    ``is_offensive(module_name)`` and ``authorized_run`` reproduce the existing
    orchestrator offensive gate exactly (no new flag/wording)."""

    def __init__(self, *, launch_target: str, max_tasks: int, max_depth: int,
                 wall_clock_seconds: int, authorized_run: bool, authorized_lab: bool,
                 is_offensive, started_monotonic: Optional[float] = None,
                 now_fn=time.monotonic, scope: Optional[List[str]] = None,
                 addresses: Optional[AddressFilter] = None) -> None:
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
        self._spent = 0.0                           # finished chain passes
        self._since = started_monotonic             # start of the pass in progress
        self.addresses = addresses or AddressFilter(self.scope or [launch_target])
        self.tasks_run = 0                          # those the task budget counts
        self._enqueued: set = set()                 # TriggerTask.identities()
        self._evaluated: set = set()                # (rule_id, fact_key)
        self._fanout: Dict[str, int] = defaultdict(int)
        self.stopped_reason = ""                    # sticky: nothing runs any more
        self.tasks_spent = ""                       # sticky: no further check on the network

    # --- the chain clock --------------------------------------------------
    @contextmanager
    def running(self):
        """The chain is working: time inside this block is charged to the budget."""
        self._since = self._now()
        self.addresses.refresh()
        try:
            yield self
        finally:
            self._spent += max(0.0, self._now() - self._since)
            self._since = None

    @property
    def chain_seconds(self) -> float:
        live = max(0.0, self._now() - self._since) if self._since is not None else 0.0
        return self._spent + live

    # --- the boundary -----------------------------------------------------
    def in_scope(self, host: str) -> Tuple[bool, str]:
        """(inside, why not). Fail-closed. With an explicit L4 scope, bound to ANY of its
        entries; otherwise to the single launch target (pre-L4 behavior)."""
        if self.scope:
            from core.scope import scope_lock_ok_multi
            return scope_lock_ok_multi(host, self.scope)
        return scope_lock_ok(host, self.launch_target)

    # --- evaluation bookkeeping ------------------------------------------
    def already_evaluated(self, task: TriggerTask) -> bool:
        return (task.rule_id, task.fact_key) in self._evaluated

    def mark_evaluated(self, task: TriggerTask) -> None:
        self._evaluated.add((task.rule_id, task.fact_key))

    def forget(self, task: TriggerTask) -> None:
        """Allow this (rule, fact) pair to be evaluated once more."""
        self._evaluated.discard((task.rule_id, task.fact_key))

    def record(self, task: TriggerTask) -> None:
        """Account for a task the orchestrator is about to launch."""
        if not is_lookup(task):
            self.tasks_run += 1
        self._fanout[task.rule_id] += 1
        self.cover(task)

    def cover(self, task: TriggerTask) -> None:
        """This work is done (by the task itself, or by a workflow step that handled
        the same host/port): an identical task is a duplicate from here on."""
        self._enqueued.update(task.identities())

    # --- the decision -----------------------------------------------------
    def check_budget(self, task: Optional[TriggerTask] = None) -> str:
        """Why ``task`` (or any) may not start any more ('' while within budget). The time
        budget ends the chain, the task budget only what goes out to the network. A ceiling
        of <= 0 means UNCAPPED (L6 "max"): the loop then terminates purely by convergence +
        dedup on the finite scope."""
        if not self.stopped_reason and 0 < self.wall_clock_seconds <= self.chain_seconds:
            self.stopped_reason = (
                f"budget: chain_wall_clock_seconds={self.wall_clock_seconds} exceeded")
        if self.stopped_reason or (task is not None and is_lookup(task)):
            return self.stopped_reason
        if 0 < self.max_tasks <= self.tasks_run:
            self.tasks_spent = f"budget: max_triggered_tasks={self.max_tasks} reached"
        return self.tasks_spent

    @property
    def cut_reasons(self) -> List[str]:
        """What kept the chain as a whole from doing all its work, as raw reasons."""
        return [r for r in (self.tasks_spent, self.stopped_reason) if r]

    def check_task(self, task: TriggerTask) -> str:
        """Why this one task may not run, whatever budget is left ('' = it may):
        depth, scope-lock, target sanity, offensive gate, dedup."""
        # Per-task depth budget (<= 0 == uncapped, up to the runaway ceiling).
        max_depth = self.max_depth if self.max_depth > 0 else RUNAWAY_DEPTH
        if task.depth > max_depth:
            return (f"budget: max_trigger_depth={max_depth} exceeded "
                    f"(task depth {task.depth})")

        for host in task.hosts():
            ok, reason = self.in_scope(host)          # scope-lock (fail-closed)
            if not ok:
                return reason
            reason = self.addresses.problem(host)
            if reason:
                return reason

        # Offensive gate — identical to the orchestrator's inline check.
        if self._is_offensive(task.module) and \
                not (self.authorized_lab and self.authorized_run):
            return ("offensive module refused: requires authorized_lab=True AND "
                    "per-run authorization (--i-am-authorized / "
                    "SENTINEL_AUTHORIZED=1)")

        # Dedup: already run or queued this run.
        if any(i in self._enqueued for i in task.identities()):
            return (f"dedup: {task.module} {task.target}:"
                    f"{'' if task.port is None else task.port} already queued")
        return ""

    def check(self, task: TriggerTask, max_fanout: int = 0,
              strict_fanout: bool = False) -> Tuple[bool, str]:
        """Return (allow, reason). Reason is '' when allowed. Order matters:
        global budget stops first (so the reason reflects the run-level cap),
        then per-task scope/address/offensive/depth/dedup, then fanout.

        A run with no task budget (0 = uncapped) is not cut by the per-rule fanout
        either, unless ``strict_fanout`` (a rule whose every task is a long scan)."""
        reason = self.check_budget(task) or self.check_task(task)
        if reason:
            return (False, reason)
        if max_fanout and (self.max_tasks > 0 or strict_fanout) \
                and self._fanout[task.rule_id] >= max_fanout:
            return (False, f"fanout: rule {task.rule_id} hit max_fanout={max_fanout}")
        return (True, "")
