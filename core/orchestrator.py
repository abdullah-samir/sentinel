# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The orchestrator: turn a workflow name + target into a saved RunResult.

Sequence (see CLAUDE.md "Orchestrator"):
  1. discover plugins
  2. load the workflow's ordered steps
  3. validate each step is registered and its depends_on is satisfied earlier
  4. validate the target (IP/CIDR or hostname); empty is allowed
  5. build RunResult + Store + RunContext (+ per-run knowledge base)
  6. per step: availability check -> offensive gate -> run -> checkpoint save,
     then project emitted Assets/Findings into KB facts and evaluate triggers
  7. finalize stats + finished_at + save, then send the alert — on EVERY exit: a run
     that is stopped or crashes is finalized too (stats["status"]), then the error is
     re-raised. The last save waits a while for room on a full disk

Enrichment chain (``_Chain``): after each step the orchestrator projects that
step's emitted Assets/Findings into typed facts (``core.kb``) and asks the trigger
engine (``core.triggers``) for bounded follow-up tasks, running survivors
SEQUENTIALLY through the same module path and appending their results to the SAME
RunResult. A follow-up whose module is a later step of the same workflow is left to
that step (which handles every host in one go), so nothing is enriched twice. The
events fact_added / trigger_queued / trigger_done / trigger_skipped ride the same
EventBus.

What happened is saved with the run (all additive):
  stats["status"] / ["status_reason"]   complete | stopped | error, and why
  stats["steps"]                        one row per workflow step
  stats["chain"]                        what the enrichment chain ran and skipped
  stats["receipt"]                      what the run sent, counted by an independent witness in
                                        the kernel (core/receipt)
"""
from __future__ import annotations

import errno
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import sqlite3
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass, field, fields, replace
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from core import readiness as _readiness
from core import receipt as _receipt
from core import registry
from core.config import Config
from core.context import RunContext
from core.baseline import run_baseline
from core.correlate import CorrelationConfigError, run_correlation
from core.correlate import load_rules as load_correlation_rules
from core.notify import run_alerts
from core.radio import record
from core.events import EventBus
from core.gating import target_scope_error
from core.hardware import build_hardware
from core.hostdisc import AddressHold
from core.kb import KnowledgeBase, RunKB, StepOutput, facts_from_step
from core.findings import finding_class, severity_counts
from core.schema import (RunResult, Severity, make_run_id, moment, utcnow_iso,
                         valid_run_id)
from core.scope import connected_networks, in_scope, mistyped_address, unread_limit
from core.store import NotSaved, Store
from core.enrichment import (SWITCHED_OFF, EnrichmentOptions, legacy_options, option_notes,
                             parts_left_out, resolve_options, step_switched_off)
from core.triggers import (CUT_CATEGORIES, OPERATOR_STOP, SKIP_LABELS, AddressFilter,
                           TriggerEngine, TriggerGuardrails, TriggerTask, coalesce,
                           edge_hosts, skip_category, target_sort_key)
from core.workflows import profile_for, steps_for

log = logging.getLogger("sentinel.orchestrator")

# Hostname per RFC 1123: 1–63 char labels of letters/digits/hyphen (not at the
# ends), dot-separated, 253 chars max overall.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)
# A last-octet range as nmap takes it, 10.0.0.1-50, or written out, 10.0.0.1-10.0.0.50.
_RANGE_RE = re.compile(r"^((?:\d{1,3}\.){3})(\d{1,3})-((?:\d{1,3}\.){3})?(\d{1,3})$")


class ScopeError(ValueError):
    """The run's target is outside the declared scope; nothing was scanned."""


def _range_networks(target: str) -> Optional[List]:
    """The addresses of a last-octet range as networks; None when ``target`` is not a
    range. Raises ValueError on an impossible one (10.0.0.9-3, 10.0.0.1-300).

    The first and last address of a CIDR read as its network and broadcast address, while
    every address of a range is a host. So those are listed by themselves as well."""
    m = _RANGE_RE.match(target or "")
    if m is None:
        return None
    if m.group(3) not in (None, m.group(1)):
        raise ValueError("a range must stay within the last octet")
    pieces = list(ipaddress.summarize_address_range(
        ipaddress.IPv4Address(m.group(1) + m.group(2)),
        ipaddress.IPv4Address(m.group(1) + m.group(4))))
    return pieces + [ipaddress.ip_network(end) for net in pieces if net.num_addresses > 2
                     for end in (net.network_address, net.broadcast_address)]


def validate_target(target: Optional[str]) -> str:
    """Normalize and validate a run target.

    * Empty/None -> "" (allowed; wireless modules use config.wifi_iface).
    * A valid IP or CIDR -> canonical string form.
    * A last-octet range (10.0.0.1-50 or 10.0.0.1-10.0.0.50) -> the short form, the
      one nmap understands.
    * A string that *looks* like an IP/CIDR but doesn't parse -> ValueError.
    * Otherwise, a valid hostname -> returned as-is; else ValueError.
    """
    if target is None:
        return ""
    t = target.strip()
    if not t:
        return ""

    # Try IP / CIDR first (ip_network accepts a bare IP as a /32 or /128).
    try:
        net = ipaddress.ip_network(t, strict=False)
        return str(net)
    except ValueError:
        pass

    try:
        if _range_networks(t) is not None:
            return _RANGE_RE.sub(r"\1\2-\4", t)
    except ValueError:
        raise ValueError(f"malformed address range: {target!r} (write it as 10.0.0.1-50, "
                         "within one last octet)") from None

    # A slip in an address must not become a host name: the resolver would read some of
    # them ("10.1", "0x7f000001") as somebody else's address.
    if mistyped_address(t):
        raise ValueError(f"malformed IP/CIDR target: {target!r}")

    # Fall back to hostname validation.
    if _HOSTNAME_RE.match(t):
        return t
    raise ValueError(f"invalid target (not an IP/CIDR or hostname): {target!r}")


def _resolve_host(name: str) -> List[str]:
    """The IPs a hostname resolves to (IPv4 first: that is what nmap scans), or [].
    Module-level so tests replace it; never raises."""
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            infos = socket.getaddrinfo(name, None, family, socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            continue
        ips = list(dict.fromkeys(i[4][0].split("%")[0] for i in infos))
        if ips:
            return ips
    return []


def _is_network(entry: str) -> bool:
    try:
        ipaddress.ip_network(entry, strict=False)
        return True
    except ValueError:
        return False


@dataclass(frozen=True)
class LaunchScope:
    """Where a run may work, worked out once at launch."""
    effective: List[str]        # declared scope, else the target; names and ranges
                                # also as the addresses they stand for
    target_ips: List[str]       # what a HOSTNAME target resolved to ([] otherwise)
    error: str                  # why the target is refused ('' = allowed)
    expand: Callable[[str], List[str]] = field(repr=False, default=lambda e: [e])


def launch_scope(target: str, scope: Optional[List[str]] = None) -> LaunchScope:
    """Resolve a (validated) target + declared scope into the run's boundary. A launch
    form can call this to show ``error`` before starting anything."""
    cache: Dict[str, List] = {}

    def networks(entry: str) -> List:
        if entry not in cache:
            if _is_network(entry):
                cache[entry] = [ipaddress.ip_network(entry, strict=False)]
            else:
                try:
                    found = _range_networks(entry)
                except ValueError:
                    found = []
                cache[entry] = found if found is not None else [
                    ipaddress.ip_network(ip) for ip in _resolve_host(entry)]
        return cache[entry]

    def expand(entry: str) -> List[str]:
        """An entry as IP/CIDR strings only (itself when it already is one)."""
        return [entry] if _is_network(entry) else [str(n) for n in networks(entry)]

    declared = [str(s).strip() for s in (scope or []) if str(s).strip()]
    effective = list(dict.fromkeys(
        e for entry in declared or ([target] if target else []) for e in (entry, *expand(entry))))
    nets = networks(target) if target else []
    is_name = bool(target) and not _is_network(target) and not _RANGE_RE.match(target)
    return LaunchScope(
        effective=effective,
        target_ips=[str(n.network_address) for n in nets] if is_name else [],
        error=target_scope_error(target, nets, effective, shown=declared) if declared else "",
        expand=expand)


BLANK_TARGET_MAX_ADDRESSES = 1024         # a network nobody typed is never larger than this


def network_here(config: Config, uplink: str, scope: Optional[List[str]] = None) -> str:
    """What a target left blank stands for: the network the appliance is on, within the
    declared scope ([] = no limits). ``uplink``: :func:`core.scope.uplink_network`.
    ValueError, with the reason, when there is no single answer."""
    from core.scope import this_network
    scope = [str(entry).strip() for entry in scope or [] if str(entry).strip()]
    places = [entry for entry in scope if _is_network(entry) or _RANGE_RE.match(entry)]

    def suits(net: str) -> bool:
        size = ipaddress.ip_network(net, strict=False).num_addresses
        # A host name stands for single addresses: looked up only when `net` is one.
        inside = scope if size == 1 else places
        return size <= BLANK_TARGET_MAX_ADDRESSES \
            and not (scope and (not inside or launch_scope(net, inside).error))

    # A pinned lab network says to use that one instead of the way out to the internet.
    if uplink and not config.lab_subnet.strip() and suits(uplink):
        return uplink
    # E.g. a lab on its own interface, or a switch with no way out to the internet.
    found = this_network(config)
    nets = [net for net in found if suits(net)]
    if len(nets) == 1:
        return nets[0]
    if nets:
        raise ValueError(f"the appliance is on several networks ({', '.join(nets)})")
    if not scope:
        raise ValueError(f"the network {found[0]} is too large to be scanned without being "
                         "asked for" if found else
                         "the appliance is not connected to a local network")
    # The scope is smaller than the network, or somewhere else altogether.
    if len(scope) > 1:
        shown = ", ".join(scope[:4]) + (", ..." if len(scope) > 4 else "")
        raise ValueError(f"the scope names several places ({shown})")
    try:
        size = ipaddress.ip_network(scope[0], strict=False).num_addresses
    except ValueError:                          # a host name or an address range
        return scope[0]
    if size > BLANK_TARGET_MAX_ADDRESSES:
        raise ValueError(f"the scope {scope[0]} is too large to be scanned as a whole "
                         "without being asked for")
    return scope[0]


def _config_for_scope(config: Config, launch: LaunchScope, declared: List[str],
                      scope: List[str], connected: List[str]) -> Config:
    """The config modules see. Unchanged unless a scope names a host or a range, or cuts a
    network in pieces: the sensors compare IP addresses, so such entries become the
    addresses they stand for. Always a COPY — the caller's config is never mutated."""
    changes: Dict[str, Any] = {}
    if declared and scope != declared:
        changes["scope"] = list(scope)
    for attr in ("passive_intel_scope", "ids_scope"):
        entries = [e for e in re.split(r"[,\s]+", str(getattr(config, attr, "") or "")) if e]
        expanded = list(dict.fromkeys(x for e in entries for x in (launch.expand(e) or [e])))
        expanded += edge_hosts(expanded, connected)
        if expanded != entries:
            changes[attr] = ",".join(expanded)
    return replace(config, **changes) if changes else config


def _plan_steps(config: Config, step_names: List[str],
                dropped: Optional[List[Tuple[str, str]]] = None,
                options: Optional[EnrichmentOptions] = None) -> List[str]:
    """Filter to registered steps whose depends_on capabilities are provided by
    an earlier step. Unregistered or unsatisfiable steps are warned + dropped (and
    appended to ``dropped`` as (name, why)), and so are those whose categories the
    operator took away from this run.
    """
    dropped = dropped if dropped is not None else []
    reg = registry.all_modules()
    provided: set = set()
    planned: List[str] = []
    for name in step_names:
        cls = reg.get(name)
        if cls is None:
            log.warning("workflow step %r is not a registered module; skipping", name)
            dropped.append((name, "not a registered module"))
            continue
        if step_switched_off(options, name):
            log.info("step %s is %s", name, SWITCHED_OFF)
            dropped.append((name, SWITCHED_OFF))
            continue
        missing = [d for d in cls.manifest.depends_on if d not in provided]
        if missing:
            log.warning(
                "step %r needs capabilities %s not provided by any earlier step; "
                "skipping",
                name,
                missing,
            )
            dropped.append((name, "needs " + ", ".join(missing)
                            + ", which no earlier step provides"))
            continue
        planned.append(name)
        provided.update(cls.manifest.provides)
    return planned


def _sev_counts(store) -> dict:
    """Findings by severity so far, counted as the report will count them (for the live
    page)."""
    return severity_counts([vars(f) for f in store.findings()])


def _asset_sig(asset) -> str:
    """A cheap, comparable signature of an asset so the post-step projection can
    tell which assets this step created or changed (add_asset merges in place)."""
    try:
        return json.dumps(asdict(asset), sort_keys=True, default=str)
    except Exception:  # noqa: BLE001 — signature must never raise
        return repr(asset)


def _asset_sigs(store) -> Dict[str, str]:
    return {a.ip: _asset_sig(a) for a in store.assets()}


def _resource_stop(config) -> str:
    """L6 device self-preservation guard. Returns a reason when free disk or
    memory has crossed its floor (so an uncapped 'max' run stops gracefully),
    else ''. Read-only; uses the readiness primitives (monkeypatchable)."""
    try:
        floor_disk = int(getattr(config, "min_free_disk_bytes", 0) or 0)
        floor_mem = int(getattr(config, "min_free_mem_bytes", 0) or 0)
        if floor_disk > 0:
            free = _readiness._free_disk_bytes(config.root)
            if free is not None and free < floor_disk:
                return (f"device self-preservation: free disk {free} B below floor "
                        f"{floor_disk} B — stopped gracefully")
        if floor_mem > 0:
            free = _readiness._free_mem_bytes()
            if free is not None and free < floor_mem:
                return (f"device self-preservation: free memory {free} B below floor "
                        f"{floor_mem} B — stopped gracefully")
    except Exception:  # noqa: BLE001 — the guard must never crash a run
        return ""
    return ""


def _empty_run_reason(run, scope) -> str:
    """When a run produced no assets and only info-level findings (skips/notes),
    explain why so the report can state it plainly. '' when the run found
    something substantive. A run that asked nobody and only listened did its work when a radio
    really heard for some time, also when there was nothing to report."""
    stats = getattr(run, "stats", None) or {}
    steps = {s.get("module") for s in stats.get("steps") or () if isinstance(s, dict)}
    if "red.recon_nmap" not in steps and record.heard({"stats": stats}):
        return ""
    assets = getattr(run, "assets", None) or []
    findings = getattr(run, "findings", None) or []
    substantive = [f for f in findings
                   if str(getattr(f, "severity", "") or "").lower() not in ("", "info")]
    if assets or substantive:
        return ""
    if not scope:
        return ("nothing assessed: no scope was declared, so active modules had "
                "nothing in bounds")
    # Scope was declared but nothing came back — tools absent or no live/in-scope hosts.
    skips = [f for f in findings if "skip" in str(getattr(f, "type", "")).lower()
             or "skipped" in str(getattr(f, "title", "")).lower()]
    if skips:
        return ("nothing assessed: every module skipped (required tools/adapters "
                "absent) — install them and re-run")
    return ("nothing assessed: no live, in-scope hosts responded within the "
            f"declared scope {scope}")


def _note_disturbance(store: Store, config, rows: List[dict]) -> None:
    """Keep what the jamming alarm noticed during this run, when no step has done so. Reads two
    small files; without a disturbance the run stays as it is."""
    if getattr(config, "radio_enabled", True) is False \
            or "jam" in record.of({"stats": store.run.stats}):
        return
    from core.radio import jam_run
    began, now = moment(store.run.started_at), time.time()
    if 0 < began <= now and jam_run.spells(config, began, now):
        record.put(store, "jam", {**jam_run.during(config, began, now, rows), "noted": True})


# --------------------------------------------------------------------------- #
# saving: a checkpoint must never cost the run its results
# --------------------------------------------------------------------------- #
def _json_safe(value):
    """``value`` with every dict key a string (a tuple key makes json.dumps raise)."""
    if isinstance(value, dict):
        return {k if isinstance(k, str) else str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    return value


def _save(store: Store) -> None:
    """Save the run. A record JSON cannot express (one module's odd dict key) is
    repaired rather than allowed to block every later save."""
    try:
        store.save()
    except TypeError as e:
        log.warning("run %s: repairing a record that is not JSON-friendly (%s)",
                    store.run.run_id, e)
        for asset in store.assets():
            for f in fields(asset):
                setattr(asset, f.name, _json_safe(getattr(asset, f.name)))
        store.run.stats = _json_safe(store.run.stats)
        store.save()


def _checkpoint(store: Store) -> None:
    """A mid-run save. A failure is logged, not raised: the scan goes on and the
    final save (which does raise) gets another chance."""
    try:
        _save(store)
    except Exception as e:  # noqa: BLE001
        log.error("run %s: checkpoint failed: %s", store.run.run_id, e)


_KB_ROOM = 1 << 20                  # opening it takes less


def _open_kb(path: Path, events: EventBus) -> KnowledgeBase:
    """The knowledge base; NotSaved when the disk is too full for it. SQLite calls that an
    "I/O error", as if the card were broken."""
    try:
        return KnowledgeBase(path, events=events)
    except (OSError, sqlite3.Error) as e:
        if shutil.disk_usage(path.parent).free >= _KB_ROOM:
            raise
        raise NotSaved(OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))) from e


_ROOM_WAIT_S = 120.0                # how long the last save waits for room on a full disk
_ROOM_LOOK_S = 3.0


def _save_last(store: Store, stop: "_StopSignal") -> None:
    """The save that ends a run, or NotSaved. On a full disk it waits a while for room: the
    results are nowhere else, but the next scan has to wait, too. It gives up earlier when a
    stop is insisted on or Ctrl-C is pressed, and at once when there is nothing to lose."""
    run_id, until, failed = store.run.run_id, time.monotonic() + _ROOM_WAIT_S, None
    try:
        while True:
            try:
                _save(store)
                if failed is not None:
                    log.warning("run %s: there is room again, its results are saved", run_id)
                return
            except OSError as e:
                first, failed = failed is None, NotSaved(e)
            if (not failed.disk_full or time.monotonic() >= until or stop.insisted()
                    or not (store.findings() or store.assets())):
                raise failed
            if first:
                log.error("run %s: the disk is full. The results are kept in memory and "
                          "saved as soon as there is room, for %.0f s", run_id, _ROOM_WAIT_S)
            look = time.monotonic() + _ROOM_LOOK_S
            while time.monotonic() < look and not stop.insisted():
                time.sleep(0.2)
    except KeyboardInterrupt:
        if failed is None:
            raise                              # not while waiting: the caller saves again
        raise failed from None


_LOOK_EVERY_S = 1.0                 # for a stop asked for in another process


def _asked_here_or_outside(config: Config, own: Optional[Callable[[], Any]]):
    """How often a stop was asked for: of the caller's own predicate, or from another process
    (the front panel, the dashboard, the command line: readiness.ask_to_stop). That is a
    file, so it is looked at once a second however often a module asks. The larger number
    counts, because the dashboard tells its own run about a request from outside.

    A predicate may answer with a text instead: what is ending the scan and its process."""
    looked, outside = float("-inf"), 0

    def asked():
        nonlocal looked, outside
        now = time.monotonic()
        if now - looked >= _LOOK_EVERY_S:
            looked, outside = now, _readiness.stop_requests(config)
        try:
            here = own() if own is not None else 0
        except Exception as e:  # noqa: BLE001 — a broken predicate is not a stop
            log.debug("stop predicate failed: %s", e)
            here = 0
        if here and isinstance(here, str):
            return here
        return max(here if isinstance(here, int) else int(bool(here)), outside)
    return asked


class _StopSignal:
    """A request to stop as one predicate, handed to modules as ``ctx.should_stop``. Sticky,
    and ``seen`` tells whether anyone acted on it. ``cause`` is what ended the scan when it
    was not the operator; the three texts are how the run's record puts it."""

    def __init__(self, asked: Callable[[], Any]) -> None:
        self._asked = asked
        self.seen, self.cause = False, ""

    def __call__(self) -> bool:
        if not self.seen:
            asked = self._asked()
            self.seen, self.cause = bool(asked), asked if isinstance(asked, str) else ""
        return self.seen

    def insisted(self) -> bool:
        """Was it asked for twice, or is the process to end?"""
        asked = self._asked()
        return bool(asked) and (isinstance(asked, str) or asked >= 2)

    @property
    def why(self) -> str:
        return self.cause or "stopped by the operator"

    @property
    def title(self) -> str:
        return f"Run stopped: {self.cause}" if self.cause else "Run stopped by operator"

    @property
    def chain_reason(self) -> str:
        return f"run ended: {self.cause}" if self.cause else OPERATOR_STOP


# --------------------------------------------------------------------------- #
# the enrichment chain
# --------------------------------------------------------------------------- #
# Findings that mark a host as worth deeper adaptive chaining.
_HIGH_SIGNAL_TAGS = ("kev", "cve-verified", "confirmed", "exploit-available")
_MAX_TASK_ROWS = 200                # stored task rows; the counters stay exact
_MAX_NOT_RUN_ROWS = 100
_MAX_NAMED = 12                     # targets named per module in the "cut short" finding


class _Chain:
    """The trigger-driven enrichment chain of one run, and its ledger.

    ``project`` turns a step's output into facts, ``drive`` runs the follow-ups those
    facts call for, ``step_*`` coordinate it with the workflow's own steps. With no
    engine (triggers off) everything here is a no-op."""

    def __init__(self, *, ctx: RunContext, kb: KnowledgeBase, reg: Dict[str, type],
                 options: EnrichmentOptions, engine: Optional[TriggerEngine],
                 guard: Optional[TriggerGuardrails], stop: _StopSignal,
                 steps: List[str]) -> None:
        self.ctx, self.store, self.config, self.events = ctx, ctx.store, ctx.config, ctx.events
        self.run_id = ctx.store.run.run_id
        self.kb, self.reg, self.options = kb, reg, options
        self.engine, self.guard, self.stop = engine, guard, stop
        self.rules = {r.id: r for r in engine.rules} if engine is not None else {}
        # E7: fixpoint loop + adaptive depth, both profile-gated. With fixpoint_loop
        # OFF the chain does a single hop. Adaptive depth REALLOCATES a finite budget
        # toward high-signal hosts, so it has nothing to do on an uncapped run.
        self.fixpoint = bool(options.category_on("fixpoint_loop"))
        self.adaptive = bool(options.category_on("adaptive_depth")) and (
            int(options.max_total_tasks) > 0 or int(options.wall_clock_seconds) > 0)
        self.shallow = int(getattr(self.config, "adaptive_shallow_depth", 2) or 2)
        self._pending = Counter(steps)              # workflow steps still to come
        # Work in hand. Every proposed task is in one of these until it is in the ledger,
        # so an interrupted run can still say what it left undone.
        self._queue: deque = deque()                # to be decided on, in order
        self._waiting: Dict[str, List[TriggerTask]] = {}    # rule -> hosts for its batches
        self._running: List[TriggerTask] = []       # the one under way (a batch: its hosts)
        self._deferred: Dict[str, List[TriggerTask]] = {}   # module -> left to its step
        self._released: List[TriggerTask] = []      # back from a step that did not do them
        self._watermark = 0                         # highest fact seq already evaluated
        self._known: List[TriggerTask] = []         # what the step under way was given to do
        self._unavailable: Dict[str, str] = {}      # module -> why it cannot run here
        self._stop_logged = False
        # ledger
        self.ran = 0
        self.left_to_steps = 0
        self.skipped: Counter = Counter()
        self.by_rule: Dict[str, Dict[str, Any]] = {}
        self.tasks: List[Dict[str, Any]] = []
        self.left_out: List[Tuple[TriggerTask, str]] = []
        self.notes: List[str] = option_notes(options, steps) if self.rules else []
        self._tallied: set = set()
        self._missed: set = set()                   # identities of checks that were due

    @property
    def seconds(self) -> float:
        return self.guard.chain_seconds if self.guard is not None else 0.0

    # --- facts --------------------------------------------------------------
    def project(self, module_name: str, new_findings: List, changed: List) -> None:
        """A module's emitted Assets/Findings -> KB facts."""
        if self.engine is None:
            return
        for fact in facts_from_step(StepOutput(module=module_name, assets=changed,
                                               findings=new_findings)):
            try:
                self.ctx.kb.add_fact(fact.kind, fact.attributes, key=fact.key,
                                     source_module=fact.source_module,
                                     confidence=fact.confidence)
            except Exception as e:  # noqa: BLE001 — a KB hiccup can't break a run
                log.debug("kb projection add failed (%s): %s", fact.kind, e)

    def _new_facts(self) -> List:
        facts = self.kb.facts_since(self.run_id, self._watermark)
        self._watermark = self.kb.max_seq(self.run_id)
        return facts

    # --- coordination with the workflow's own steps ---------------------------
    def step_starting(self, name: str) -> None:
        if self._pending[name] > 0:
            self._pending[name] -= 1
        # Asked now, before the step touches anything: what it adds or changes is new work.
        self._known = self._known_work(name)

    def step_finished(self, name: str, outcome: str, reason: str = "",
                      findings: Iterable = ()) -> None:
        """Settle the follow-ups that were left to step ``name``. ``outcome``: ran |
        skipped | error (what the step itself reported, in its ``findings``), unavailable |
        refused (it was not started)."""
        if outcome == "unavailable":
            self._unavailable[name] = reason
        # A step that broke off because of a stop did the hosts it says something about;
        # for the others nothing shows that it got there.
        reached = {f.target for f in findings} if self.stop.seen else None
        idle = 0
        for task in self._deferred.pop(name, []):
            if outcome == "refused":
                self._skip(task, "offensive module refused: authorization is disabled")
            elif outcome == "unavailable":
                self._skip(task, f"module-unavailable: {reason}")
            elif (outcome == "error" or self.rules[task.rule_id].skip_covered
                  or (reached is not None and task.target not in reached)):
                # Not done by the step (or only for the hosts it found): evaluate again.
                self.guard.forget(task)
                self._released.append(task)
            elif outcome == "skipped":
                idle += 1
            else:
                self.guard.cover(task)
                self.left_to_steps += 1
                self._rule_row(task)["left_to_step"] += 1
        if outcome in ("ran", "skipped"):          # it looked at all of this
            for task in self._known:
                if reached is None or task.target in reached:
                    self.guard.cover(task)
        if idle:
            # The module looked at these very facts and declined, so asking it again host
            # by host is pointless. Its reason decides whether that is a gap ("no CVE
            # database") or not ("no name to try"), hence a note and no category.
            self.notes.append(f"{idle} follow-up check(s) were left to {name}, which had "
                              f"nothing it could do: {reason}")

    def _step_does(self, task: TriggerTask) -> bool:
        """Would a workflow step of this module do the task? A step works through
        everything the run knows inside its scope (``RunKB`` tells it what that is), in
        both of a two-mode module's modes; a rule carrying any other option is not
        equivalent to it. Recon only scans the launch target: its rule is ``skip_covered``,
        so a host it did not find is evaluated again after the step."""
        return set(task.options) <= {"mode"} and self.guard.in_scope(task.target)[0]

    def _known_work(self, name: str) -> List[TriggerTask]:
        """What the rules ask of module ``name`` about the facts its step starts with. Not
        all of it was left to the step: a single-pass chain never brings up what its own
        follow-ups found, until the same fact is seen again."""
        rules = [r for r in self.rules.values() if r.run == name and not r.skip_covered]
        if not rules:
            return []
        return [t for t in TriggerEngine(rules).propose(self.kb.get_facts(self.run_id), 1)
                if self._step_does(t)]

    # --- per-task decisions -----------------------------------------------------
    def _covered_hosts(self) -> set:
        """Hosts red.recon_nmap already worked on in this run."""
        hosts = {str(h) for h in (self.store.get("recon.hosts") or [])}
        for a in self.store.assets():
            if (a.extra or {}).get("discovery") or _SCAN_METHODS & set(a.discovered_by or []):
                hosts.add(a.ip)
        return hosts

    def _high_signal(self, target: str) -> bool:
        """A host earns deeper adaptive chaining when it already shows a CVE candidate,
        a confirmed vuln, a public exploit or a critical finding."""
        if not target:
            return False
        for f in self.store.findings():
            if f.target != target:
                continue
            if str(getattr(f, "severity", "")) == "critical":
                return True
            if any(h in str(t).lower() for t in (f.tags or []) for h in _HIGH_SIGNAL_TAGS):
                return True
        return bool(self.ctx.kb.get_facts("vuln", host=target))

    def _refusal(self, task: TriggerTask) -> str:
        """Why this task must not run, budgets aside ('' = it may)."""
        if self.rules[task.rule_id].skip_covered and task.target in self._covered_hosts():
            return f"already-scanned: {task.target} was scanned earlier in this run"
        reason = self.guard.check_task(task)
        if not reason and task.module in self._unavailable:
            reason = f"module-unavailable: {self._unavailable[task.module]}"
        return reason

    def _admit(self, task: TriggerTask) -> bool:
        """Decide on one proposed task: True = run it now. Otherwise it was a repeat,
        was left to a workflow step, joined a batch, or was skipped (and tallied)."""
        rule = self.rules[task.rule_id]
        if self.guard.already_evaluated(task):
            return False                          # a (rule, fact) pair never re-fires
        if self._pending[task.module] > 0 and self._step_does(task):
            self.guard.mark_evaluated(task)       # a later step of the workflow does it
            self._deferred.setdefault(task.module, []).append(task)
            return False
        # Adaptive, risk-driven depth: keep low-signal hosts shallow so the budget is
        # spent on hosts that look dangerous. NOT marked evaluated: the same fact may
        # come up again once the host has earned it.
        if self.adaptive and task.depth > self.shallow and not self._high_signal(task.target):
            self._skip(task, f"adaptive-depth: low-signal host capped at depth {self.shallow}")
            return False
        self.guard.mark_evaluated(task)
        # The task's own reasons first: once a budget is gone, only work that really
        # was due may count as left out.
        reason = self._refusal(task) or self.guard.check_budget(task)
        if rule.batch and not reason:
            queued = self._waiting.setdefault(rule.id, [])
            if all(t.target != task.target for t in queued):
                queued.append(task)
                return False
            reason = f"dedup: {task.module} {task.target} already queued"
        if not reason:
            _ok, reason = self.guard.check(task, rule.max_fanout)
        if reason:
            self._skip(task, reason)
        return not reason

    def _next_batch(self) -> Optional[TriggerTask]:
        """The next batch of waiting hosts as one task (None: nothing in it may run).
        Every host is checked again: an earlier batch may have covered it."""
        rule = self.rules[next(iter(self._waiting))]
        queued = sorted(self._waiting[rule.id], key=lambda t: target_sort_key(t.target))
        chunk: List[TriggerTask] = []
        while queued and len(chunk) < rule.batch:
            task = queued.pop(0)
            reason = self._refusal(task)
            if reason:
                self._skip(task, reason)
            else:
                chunk.append(task)
        batch = coalesce(chunk) if chunk else None
        if batch is not None:
            ok, reason = self.guard.check(batch, rule.max_fanout, strict_fanout=True)
            if ok:
                self._running = chunk
            else:
                for task in chunk:
                    self._skip(task, reason)
                batch = None
        if queued:
            self._waiting[rule.id] = queued
        else:
            del self._waiting[rule.id]
        return batch

    # --- the loop -----------------------------------------------------------------
    def drive(self, spawn_depth: int) -> int:
        """Run every follow-up the facts added since the last call ask for. Returns
        how many tasks ran."""
        if self.engine is None:
            return 0
        facts = self._new_facts()                 # always advance the watermark
        released, self._released = self._released, []
        self._queue.extend([*released, *self.engine.propose(facts, spawn_depth)])
        before = self.ran
        if self._queue:
            with self.guard.running():
                self._work()
        return self.ran - before

    def _work(self) -> None:
        """Take a decision on everything in hand, one task at a time, and run what may
        run. Batched rules go last: the cheap, targeted follow-ups are done before a
        rescan can use up the budget. Once the chain has been stopped nothing runs any
        more, and each task is entered in the ledger with its reason."""
        while self._queue or self._waiting:
            self._check_stop()
            if self._queue:
                task = self._queue[0]
                run = self._admit(task)
                if run:
                    self._running = [task]
                self._queue.popleft()             # only now: see `_queue`
                if not run:
                    continue
            else:
                task = self._next_batch()
                if task is None:
                    continue
            self._run(task)
            # Facts this task added may spawn deeper tasks (bounded by budgets).
            deeper = self._new_facts()
            if self.fixpoint:
                self._queue.extend(self.engine.propose(deeper, task.depth + 1))

    def _check_stop(self) -> None:
        """Operator stop and device self-preservation end the chain at once (sticky),
        whatever budget is left."""
        guard = self.guard
        if not guard.stopped_reason:
            guard.stopped_reason = (self.stop.chain_reason if self.stop()
                                    else _resource_stop(self.config))
        if guard.stopped_reason and not self._stop_logged:
            self._stop_logged = True
            log.warning("run %s: enrichment chain stopped — %s", self.run_id,
                        guard.stopped_reason)

    def _run(self, task: TriggerTask) -> None:
        """One follow-up through the normal module path, into the same RunResult."""
        store = self.store
        info = {"rule": task.rule_id, "module": task.module, "target": task.target,
                "port": task.port, "depth": task.depth}
        self.events.publish("trigger_queued", {**info, "fact_key": task.fact_key})
        fi_before = len(store.findings())
        asset_before = _asset_sigs(store)
        t_ctx = replace(self.ctx, target=task.target, trigger={
            "rule": task.rule_id, "port": task.port, "options": task.options,
            "depth": task.depth, "fact_key": task.fact_key, "fact_kind": task.fact_kind,
            "targets": task.hosts()})
        known = self.kb.max_seq(self.run_id)
        status, started = "ran", time.monotonic()
        try:
            module = self.reg[task.module]()
            ok, reason = module.is_available(t_ctx)
            if ok:
                self.guard.record(task)      # only work that is done uses up a budget
                module.run(t_ctx)
            else:
                status = "skipped"
                self._unavailable[task.module] = reason      # asked, and said, once
                store.add_finding(
                    module=task.module, type="skipped", severity=Severity.INFO,
                    target=task.target, title=f"{task.module} skipped (triggered)",
                    detail=f"skipped: {reason}",
                    tags=["trigger", "skipped", f"rule:{task.rule_id}"])
        except Exception as e:  # noqa: BLE001 — a triggered module can't kill the run
            status = "error"
            log.error("triggered %s raised: %s", task.module, e)
            store.add_finding(
                module=task.module, type="module_error", severity=Severity.LOW,
                target=task.target, title=f"{task.module} errored (triggered)",
                detail=str(e), tags=["trigger", "error", f"rule:{task.rule_id}"])
        seconds = round(time.monotonic() - started, 1)
        # Provenance: stamp this task's findings with additive tags old readers
        # ignore (rule + depth); never alters existing module code or output shape.
        new, changed = store.findings()[fi_before:], _changed_assets(store, asset_before)
        learned = self.kb.max_seq(self.run_id) > known
        if status == "ran" and _step_outcome(task.module, new, changed, learned)[0] == "error":
            status = "error"                 # it caught its own error and said so
        for f in new:
            for tg in ("triggered", f"rule:{task.rule_id}", f"depth:{task.depth}"):
                if tg not in f.tags:
                    f.tags.append(tg)
        if status == "skipped":
            self._skip(task, f"module-unavailable: {reason}")
        else:
            self.ran += 1
            row = self._rule_row(task)
            row["ran"] += 1
            row["findings"] += len(new)
            row["seconds"] = round(row["seconds"] + seconds, 1)
            if len(self.tasks) < _MAX_TASK_ROWS:
                self.tasks.append({**info, "status": status, "seconds": seconds,
                                   "findings": len(new)})
        self._running = []                   # in the ledger from here on
        self.events.publish("trigger_done", {**info, "status": status, "seconds": seconds,
                                             "findings": len(new)})
        store.run.stats["chain"] = self.stats()      # visible in the checkpoint
        _checkpoint(store)
        self.project(task.module, new, changed)

    # --- the ledger ---------------------------------------------------------------
    def _rule_row(self, task: TriggerTask) -> Dict[str, Any]:
        return self.by_rule.setdefault(task.rule_id, {
            "module": task.module, "ran": 0, "skipped": 0, "left_to_step": 0,
            "findings": 0, "seconds": 0.0})

    def _skip(self, task: TriggerTask, reason: str) -> None:
        self.events.publish("trigger_skipped", {
            "rule": task.rule_id, "module": task.module, "target": task.target,
            "port": task.port, "depth": task.depth, "reason": reason})
        category = skip_category(reason)
        if category in CUT_CATEGORIES or category == "module-unavailable":
            if self._missed.issuperset(task.identities()):
                category = "dedup"                # another rule asked for the same check
            self._missed.update(task.identities())
        key = (task.rule_id, task.fact_key, category)
        if key in self._tallied:
            return
        self._tallied.add(key)
        self.skipped[category] += 1
        self._rule_row(task)["skipped"] += 1
        if category in CUT_CATEGORIES:
            self.left_out.append((task, category))

    def finish(self, stop_reason: str = "") -> None:
        """No step and no follow-up runs after this: settle everything still in hand. Each
        task is judged on its own first, so only work that was due counts as left out."""
        if self.engine is None:
            return
        self._pending.clear()                     # no step is left to leave work to
        running, self._running = self._running, []
        reopened = [t for tasks in self._deferred.values() for t in tasks]
        for task in [*reopened, *list(self._queue)[:1]]:      # [0] may be half decided on
            self.guard.forget(task)
        self._queue.extend([*reopened, *self._released])
        self._deferred, self._released = {}, []
        if running or self._queue or self._waiting:
            self.guard.stopped_reason = (self.guard.stopped_reason or stop_reason
                                         or "run ended")
            for task in running:
                self._skip(task, self.guard.stopped_reason)
            self._work()

    def _stopped_text(self) -> str:
        """Why the chain ended before it was done, in plain words ('' = it did not)."""
        def words(raw: str) -> str:
            category = skip_category(raw)
            if category == "time-budget":
                return f"time budget used up ({self.guard.wall_clock_seconds} s)"
            if category == "task-budget":
                n = self.guard.max_tasks
                return f"task budget used up ({n} check{'s' * (n != 1)} on the network)"
            if category in ("stopped", "low-resources", "run-ended"):
                return SKIP_LABELS[category]
            return raw

        return " and ".join(map(words, self.guard.cut_reasons)) if self.guard else ""

    def stats(self) -> Dict[str, Any]:
        """stats["chain"] — see the module docstring; counters are exact, the two row
        lists are capped."""
        out: Dict[str, Any] = {
            "enabled": self.engine is not None,
            "ran": self.ran,
            "skipped": dict(self.skipped.most_common()),
            "stopped_reason": self._stopped_text(),
            "by_rule": {k: v["ran"] for k, v in sorted(self.by_rule.items()) if v["ran"]},
            "seconds": round(self.seconds, 1),
            "left_to_steps": self.left_to_steps,
            "rules": {k: dict(v) for k, v in sorted(self.by_rule.items())},
            "not_run_total": len(self.left_out),
            "not_run": [{"rule": t.rule_id, "module": t.module, "target": t.target,
                         "port": t.port, "reason": c}
                        for t, c in self.left_out[:_MAX_NOT_RUN_ROWS]],
            "tasks": list(self.tasks),
        }
        if self.notes:
            out["notes"] = list(self.notes)
        return out

    def report_cut(self) -> None:
        """ONE info finding when a budget or a stop left work out, naming that work."""
        if not self.left_out:
            return
        n = len(self.left_out)
        why = self._stopped_text() or SKIP_LABELS["fanout-limit"]
        by_module: Dict[str, List[str]] = {}
        for t, _category in self.left_out:
            name = t.target if t.port in (None, "") else f"{t.target}:{t.port}"
            names = by_module.setdefault(t.module, [])
            if name not in names:
                names.append(name)
        parts = []
        for module, names in sorted(by_module.items()):
            more = f" (+{len(names) - _MAX_NAMED} more)" if len(names) > _MAX_NAMED else ""
            parts.append(f"{module} on " + ", ".join(names[:_MAX_NAMED]) + more)
        budgets = [{"time-budget": "time", "task-budget": "task"}.get(skip_category(r), "")
                   for r in self.guard.cut_reasons]
        advice = (f" Raise the enrichment {' and '.join(budgets)} budget to run them."
                  if budgets and all(budgets) else "")
        self.store.add_finding(
            module="orchestrator", type="module_status", severity=Severity.INFO,
            target=self.store.run.target,
            title=f"Enrichment cut short: {why} — {n} follow-up task(s) not run",
            detail=("These follow-up checks were due but did not run, so an absence of "
                    "results for them does not mean there is nothing to find: "
                    + "; ".join(parts) + "." + advice),
            evidence=(f"ran={self.ran}; not_run={n}; seconds={self.seconds:.0f}; reason="
                      + ("; ".join(self.guard.cut_reasons) or "fanout")),
            tags=["orchestrator", "enrichment", "incomplete"])


# Discovery evidence only recon's own campaign produces (core.hostdisc).
_SCAN_METHODS = frozenset({"arp-unicast", "arp-sweep", "nmap-ping"})


def _changed_assets(store: Store, before: Dict[str, str]) -> List:
    return [a for a in store.assets() if before.get(a.ip) != _asset_sig(a)]


# The finding types by which a module says that it failed.
_ERROR_TYPES = frozenset({"module_error", "capture_error"})


def _step_outcome(name: str, new_findings: List, changed: List,
                  learned: bool = False) -> Tuple[str, str]:
    """What a module that returned normally really did: (ran | skipped | error, why).
    Modules catch their own errors and explain their own skips, so "it returned" alone
    does not mean it did anything. One that left something behind (a result, a
    ``changed`` asset, or a fact it ``learned``) did run, even if nmap failed on one host
    of many or a limit cut it short; the reason then says so."""

    def text(f) -> str:
        return str(f.detail or f.title).removeprefix("skipped: ")

    own = [f for f in new_findings if f.module == name]
    errors = [f for f in own if f.type in _ERROR_TYPES]
    skips = [f for f in own if f.type == "skipped" or "skipped" in f.tags]
    delivered = bool(changed) or learned or any(
        finding_class(asdict(f)) != "notice" for f in own)
    if errors:
        why = text(errors[0])
        return ("ran", f"{len(errors)} error{'s' if len(errors) != 1 else ''}: {why}") \
            if delivered else ("error", why)
    if skips:                                      # what ended the work is said last
        return ("ran", f"partly skipped: {text(skips[-1])}") if delivered \
            else ("skipped", text(skips[0]))
    return "ran", ""


# --------------------------------------------------------------------------- #
# the run
# --------------------------------------------------------------------------- #
def run_workflow(
    workflow: str,
    target: Optional[str],
    config: Optional[Config] = None,
    authorized: bool = False,
    events: Optional[EventBus] = None,
    run_id: Optional[str] = None,
    should_stop=None,
    options: Optional[EnrichmentOptions] = None,
) -> Store:
    """Execute `workflow` against `target` and return the saved Store.

    `authorized` is the per-invocation confirmation (the `--i-am-authorized`
    flag). It is OR'd with SENTINEL_AUTHORIZED=1 and then AND'd with
    `config.authorized_lab` to gate offensive modules.

    `events` lets a caller (e.g. the dashboard) pass in a shared EventBus to
    observe progress; `run_id` lets it pre-assign the id so it can scope that
    observation. Both are optional and change no control flow — when omitted the
    orchestrator behaves exactly as before. Event payloads carry live detail
    (step index/total, findings-by-severity + asset count) for a live view.

    `should_stop` is an optional zero-arg predicate checked before each step and
    before each follow-up task, and handed to modules as `ctx.should_stop`; when it
    returns True the run stops cleanly, records a note, and finalizes normally
    (stats["status"] == "stopped"). A stop asked for from another process with
    readiness.ask_to_stop() works the same way, with or without it. When not the operator
    but the end of its process stops the scan, the predicate returns a text that says so
    ("the session was closed"): the record then gives that as the reason.

    Raises ValueError before anything is scanned or written for a bad workflow or
    target, a target outside the declared scope or a scope that cannot be read
    (ScopeError), and for a malformed ruleset; readiness.RunBusy when another scan is
    running, in whatever process. An error after that is re-raised once the run has been
    finalized with stats["status"] == "error". store.NotSaved when the end of the run could
    not be saved: on a full disk after waiting for room for two minutes, or until a stop is
    asked for a second time; at once when the disk is full before the first step.
    """
    config = config or Config.from_env()
    config.ensure_dirs()
    with _readiness.run_lock(config, workflow, str(target or "")):
        return _run_workflow(workflow, target, config, authorized, events, run_id,
                             should_stop, options)


def _run_workflow(workflow: str, target: Optional[str], config: Config, authorized: bool,
                  events: Optional[EventBus], run_id: Optional[str], should_stop,
                  options: Optional[EnrichmentOptions]) -> Store:
    """:func:`run_workflow`, once it is the only scan."""

    # 1. discover
    registry.discover()

    # 2. load steps
    step_names = steps_for(config, workflow)
    if not step_names:
        raise ValueError(
            f"unknown or empty workflow {workflow!r} "
            f"(see workflows/workflows.yaml)"
        )

    # Scan Engine v4: resolve per-run enrichment options (NEVER mutate config).
    # Precedence: explicit `options` > workflow's declared profile > default.
    # A workflow with no profile falls back to legacy behavior (every rule
    # fires, budgets from config) so pre-v4 / synthetic flows stay unchanged.
    if options is None:
        wf_profile = profile_for(config, workflow)
        options = (resolve_options(workflow_profile=wf_profile, config=config)
                   if wf_profile else legacy_options(config))

    # 3. validate + order
    dropped: List[Tuple[str, str]] = []
    planned = _plan_steps(config, step_names, dropped, options)

    # 4. validate target (raises ValueError on malformed input) and hold it against
    # the declared scope: the scope bounds the run itself, not only its follow-ups.
    norm_target = validate_target(target)
    declared_scope = list(getattr(config, "scope", []) or [])
    launch = launch_scope(norm_target, declared_scope)
    refused = launch.error or unread_limit(declared_scope)
    if refused:
        raise ScopeError(refused)
    # The boundary everything below works with. Modules and the store judge an address
    # entry by entry, so the hosts at the ends of a cut-up network are listed as well.
    connected = connected_networks()
    scope = [*launch.effective, *edge_hosts(launch.effective, connected)]
    config = _config_for_scope(config, launch, declared_scope, scope, connected)

    reg = registry.all_modules()
    authorized_run = authorized or os.environ.get("SENTINEL_AUTHORIZED") == "1"

    # Authorized-by-default: this appliance is only ever used in an isolated,
    # authorized lab, so an authorized lab (config.authorized_lab, default True)
    # green-lights offensive/intrusive/exploit/credentialed work WITHOUT a per-run
    # flag. The explicit --i-am-authorized / SENTINEL_AUTHORIZED=1 and the profile's
    # auto_authorize_in_scope remain supported but are no longer required. Opt out
    # for a cautious run with authorized_lab=False (SENTINEL_AUTHORIZED_LAB=0).
    # Scope-lock still confines every active task to the declared scope.
    auto_auth = bool(getattr(options, "auto_authorize_in_scope", False))
    effective_authorized_run = (
        authorized_run or auto_auth or bool(getattr(config, "authorized_lab", True)))

    # Both rulesets are validated BEFORE the first step, so a typo fails loud now
    # rather than after an hour of scanning.
    triggers_on = bool(getattr(config, "triggers_enabled", True))
    addresses = AddressFilter(scope)
    engine: Optional[TriggerEngine] = None
    guard: Optional[TriggerGuardrails] = None
    if triggers_on:
        # v4 category gating: keep only rules active for this run's profile.
        # Untagged rules (category "") always fire; the legacy path enables all.
        engine = TriggerEngine([r for r in TriggerEngine.load(config, reg).rules
                                if options.rule_allowed(r.category)])
        guard = TriggerGuardrails(
            launch_target=norm_target,
            max_tasks=int(options.max_total_tasks),
            max_depth=int(options.max_depth),
            wall_clock_seconds=int(options.wall_clock_seconds),
            authorized_run=effective_authorized_run,
            authorized_lab=bool(config.authorized_lab),
            is_offensive=lambda name: bool(
                reg.get(name) and reg[name].manifest.offensive),
            scope=scope,                          # L4 authorized scope, else the target
            addresses=addresses,
        )
    if bool(getattr(config, "correlate_enabled", True)):
        load_correlation_rules(config)

    # 5. build run state
    # A caller-supplied run_id becomes a results-file path below, so it must be
    # filesystem-safe. Defense-in-depth: reject a traversal/separator id and fall
    # back to a freshly generated one rather than letting it escape results_dir.
    if run_id and not valid_run_id(run_id):
        log.warning("ignoring unsafe run_id %r; generating a safe one", run_id)
        run_id = None
    run = RunResult(
        run_id=run_id or make_run_id(workflow, norm_target),
        workflow=workflow,
        target=norm_target,
        started_at=utcnow_iso(),
    )
    store = Store(run, config.results_dir / f"{run.run_id}.json")
    _readiness.name_run(config, run.run_id)      # before there is a file of that name
    # Effective asset-scope boundary: the declared L4 scope, else the run target.
    # The store drops out-of-scope assets so passively-observed external hosts
    # (public IPs, other subnets, IPv6/multicast, raw MACs) don't pollute the
    # per-host report or baseline change-detection. Assets are keyed by IP, so only
    # IP/CIDR entries can bound them; a hostname counts as the IPs it resolves to.
    # Nothing to compare with (wireless/passive run, unresolvable name) -> no filter.
    store.set_scope([e for e in scope if _is_network(e)])
    events = events or EventBus()
    stop = _StopSignal(_asked_here_or_outside(config, should_stop))

    # Per-run knowledge base. Facts are isolated by run_id in a shared SQLite file;
    # the one-active-run lock keeps this a single writer.
    # A run aimed at exactly one address keeps the facts about it, whatever it is.
    kb = _open_kb(config.root / "data" / "state" / "kb.sqlite", events)

    def _not_a_target(address: str) -> bool:
        return bool(addresses.problem(address)) and norm_target not in (
            address, f"{address}/32", f"{address}/128")

    hold = AddressHold()
    try:
        ctx = RunContext(
            target=norm_target,
            workflow=workflow,
            config=config,
            store=store,
            log=logging.getLogger("sentinel.run"),
            hw=build_hardware(config),
            events=events,
            kb=RunKB(kb, run.run_id, ignore=_not_a_target,
                     in_scope=(lambda a: in_scope(a, scope)) if scope else None),
            enrichment=options,
            should_stop=stop,
            scope=list(scope),
            hold=hold,
        )
        chain = _Chain(ctx=ctx, kb=kb, reg=reg, options=options, engine=engine,
                       guard=guard, stop=stop, steps=planned)
    except BaseException:
        kb.close()
        raise

    witnessed: Optional[_receipt.Receipt] = None        # the scan receipt, once it has begun

    # --- the per-step record (stats["steps"]), one row per workflow step --------
    rows: List[Dict[str, Any]] = []
    run.stats["steps"] = rows

    def _row(module: str, status: str, reason: str = "") -> Dict[str, Any]:
        row = {"module": module, "status": status, "reason": str(reason)[:300],
               "seconds": 0.0, "findings": 0, "assets": 0, "triggered": 0,
               "chain_seconds": 0.0}
        rows.append(row)
        return row

    def _rest_not_run(reason: str) -> None:
        """A row for every step that was never started."""
        for missed in planned[max(0, len(rows) - len(dropped)):]:
            _row(missed, "not_run", reason)

    def _finalize(status: str, reason: str = "") -> None:
        """Write the end of the run into its record, whatever ended it."""
        for row in rows:
            if row["status"] == "running":        # the step the run died in
                row.update(status="error", reason=reason[:300])
        if witnessed is not None:                 # before the alert, which is not the scan's
            run.stats["receipt"] = witnessed.finish()
        # These two decide which addresses belong to the network, so before counting hosts.
        if launch.target_ips:
            run.stats["target_ips"] = list(launch.target_ips)
        if declared_scope:
            run.stats["scope"] = declared_scope
        run.compute_stats()
        run.stats["status"] = status
        run.stats["status_reason"] = reason
        run.stats["steps"] = rows
        run.stats["chain"] = chain.stats()
        # v4: record the resolved profile + options in stats, but ONLY when a
        # profile is actually in effect (not the legacy path).
        if triggers_on and not options.all_categories:
            run.stats["enrichment"] = options.as_dict()
        # L4: when nothing substantive was produced, an honest reason — ONLY when a scope
        # was explicitly declared.
        if declared_scope:
            empty = _empty_run_reason(run, declared_scope)
            if empty:
                run.stats["empty_reason"] = empty
        # Last, because it says that the rest is there. The first one stays: what is done
        # with the finished run (an alert, waiting for room) does not make the scan longer.
        run.finished_at = run.finished_at or utcnow_iso()

    def _done(status: str, reason: str) -> None:
        events.publish("run.done", {"run_id": run.run_id, "status": status,
                                    "status_reason": reason,
                                    "findings_by_severity": _sev_counts(store),
                                    "assets": run.stats.get("assets_total", 0),
                                    "findings_total": run.stats.get("findings_total", 0)})

    def _end(status: str, reason: str) -> None:
        """Finalize the run and save it. NotSaved, and told to whoever watches, when the
        results could not be kept."""
        _finalize(status, reason)
        try:
            _save_last(store, stop)
        except NotSaved as e:
            log.error("run %s has ended (%s), but was %s", run.run_id, status, e)
            _done("error", str(e))
            raise

    status, status_reason = "complete", ""
    try:
        log.info("run %s: workflow=%s target=%r steps=%s",
                 run.run_id, workflow, norm_target or "(none)", planned)
        for name, why in dropped:
            _row(name, "skipped", why)
        for note in chain.notes:
            log.warning("run %s: %s", run.run_id, note)
        total = len(planned)
        # From here on a witness in the kernel counts what this thread sends, and all that it
        # starts. It never raises, and waits for about a second at most.
        witnessed = _receipt.begin(config, run.run_id, scope, events, connected=connected,
                                   external="external" in (options.nse_categories or ()))
        events.publish("run.start", {"run_id": run.run_id, "workflow": workflow,
                                     "target": norm_target, "steps_total": total})
        _save(store)  # write an initial file immediately

        # 6. execute each step
        for index, name in enumerate(planned, 1):
            left = total - index + 1
            # Cooperative stop, then the L6 device self-preservation guard (free
            # disk/memory below its floor): remaining steps do not run.
            if stop():
                status = "stopped"
                status_reason = f"{stop.why} before {name}; {left} step(s) not run"
                log.warning("run %s: stop requested — skipping remaining %d step(s)",
                            run.run_id, left)
                store.add_finding(
                    module="orchestrator", type="module_status", severity=Severity.INFO,
                    target=norm_target, title=stop.title,
                    detail=f"Stopped before step {name}; {left} step(s) "
                           "not run.", tags=["orchestrator", "stopped"])
            else:
                res_stop = _resource_stop(config)
                if res_stop:
                    status, status_reason = "stopped", res_stop
                    log.warning("run %s: %s — skipping remaining %d step(s)",
                                run.run_id, res_stop, left)
                    store.add_finding(
                        module="orchestrator", type="module_status", severity=Severity.INFO,
                        target=norm_target, title="Run stopped (device self-preservation)",
                        detail=res_stop, tags=["orchestrator", "stopped", "self-preservation"])
            if status == "stopped":
                _rest_not_run(status_reason)
                _checkpoint(store)
                break

            cls = reg[name]
            chain.step_starting(name)
            row = _row(name, "running")
            _checkpoint(store)                   # if the power goes, the file says where
            try:
                module = cls()
            except Exception as e:  # noqa: BLE001 — a bad ctor can't kill the run
                log.error("step %s failed to instantiate: %s", name, e)
                store.add_finding(
                    module=name, type="module_error", severity=Severity.INFO,
                    target=norm_target, title=f"{name} failed to instantiate",
                    detail=str(e), tags=["orchestrator"],
                )
                row.update(status="error", reason=str(e)[:300], findings=1)
                chain.step_finished(name, "unavailable", str(e))
                _checkpoint(store)
                events.publish("step.skip", {"name": name, "index": index, "total": total,
                                             "status": "error"})
                continue

            events.publish("step.start", {"name": name, "index": index, "total": total})

            # availability
            try:
                ok, reason = module.is_available(ctx)
            except Exception as e:  # noqa: BLE001 — is_available must never raise
                ok, reason = False, f"is_available raised: {e}"
            if not ok:
                log.info("step %s skipped: %s", name, reason)
                store.add_finding(
                    module=name, type="skipped", severity=Severity.INFO,
                    target=norm_target, title=f"{name} skipped",
                    detail=f"skipped: {reason}", tags=["orchestrator", "skipped"],
                )
                row.update(status="skipped", reason=str(reason)[:300], findings=1)
                chain.step_finished(name, "unavailable", reason)
                _checkpoint(store)
                events.publish("step.skip", {"name": name, "index": index, "total": total,
                                             "status": "skipped", "reason": reason})
                continue

            # Offensive gate: open by default (authorized lab). Closed only on an
            # explicit opt-out (authorized_lab=False / SENTINEL_AUTHORIZED_LAB=0).
            if cls.manifest.offensive and not (config.authorized_lab and effective_authorized_run):
                msg = ("offensive module refused: authorization is disabled "
                       "(authorized_lab=False / SENTINEL_AUTHORIZED_LAB=0)")
                log.warning("step %s refused: %s", name, msg)
                store.add_finding(
                    module=name, type="refused", severity=Severity.INFO,
                    target=norm_target, title=f"{name} refused (not authorized)",
                    detail=msg, tags=["orchestrator", "refused", "offensive"],
                )
                row.update(status="refused", reason=msg, findings=1)
                chain.step_finished(name, "refused")
                _checkpoint(store)
                events.publish("step.refuse", {"name": name, "index": index, "total": total,
                                               "status": "refused"})
                continue

            # run
            log.info("step %s: running", name)
            fi_before = len(store.findings())
            asset_before = _asset_sigs(store)
            known = kb.max_seq(run.run_id)
            crashed = ""
            started = time.monotonic()
            try:
                module.run(ctx)
            except Exception as e:  # noqa: BLE001 — a module error can't kill the run
                crashed = str(e) or type(e).__name__
                log.error("step %s raised during run: %s", name, e)
                store.add_finding(
                    module=name, type="module_error", severity=Severity.LOW,
                    target=norm_target, title=f"{name} errored",
                    detail=str(e), tags=["orchestrator", "error"],
                )
            finally:                             # Ctrl-C included: it got this far
                new = store.findings()[fi_before:]
                changed = _changed_assets(store, asset_before)
                row.update(seconds=round(time.monotonic() - started, 1),
                           findings=len(new), assets=len(changed))
            outcome, why = (("error", crashed) if crashed else _step_outcome(
                name, new, changed, learned=kb.max_seq(run.run_id) > known))
            said = [text for text in (parts_left_out(options, name), str(why)) if text]
            row.update(status=outcome, reason="; ".join(said)[:300])
            _checkpoint(store)  # after each step
            events.publish("step.done", {"name": name, "index": index, "total": total,
                                         "status": "done" if outcome == "ran" else outcome,
                                         "reason": row["reason"], "seconds": row["seconds"],
                                         "findings_by_severity": _sev_counts(store),
                                         "assets": len(store.assets())})

            # Project this step's output into facts, then evaluate and drive any
            # follow-up triggers (depth 1 relative to this depth-0 step).
            chain.project(name, new, changed)
            chain.step_finished(name, outcome, why, findings=new)
            ran, spent = chain.ran, chain.seconds
            try:
                chain.drive(spawn_depth=1)
            finally:                             # Ctrl-C included: they did run
                row["triggered"] = chain.ran - ran
                row["chain_seconds"] = round(chain.seconds - spent, 1)

        # The chain (or a module polling ctx.should_stop) may have been cut inside the
        # LAST step, where no further step is left to notice. And a signal that ends this
        # process has often ended the tool of that step as well.
        if status == "complete" and (stop.seen or (planned and stop() and stop.cause)):
            status = "stopped"
            status_reason = f"{stop.why} during {planned[-1]}"
            store.add_finding(
                module="orchestrator", type="module_status", severity=Severity.INFO,
                target=norm_target, title=stop.title,
                detail=f"Stopped during {planned[-1]}, the last step; its results and "
                       "follow-ups may be incomplete.", tags=["orchestrator", "stopped"])
        elif status == "complete" and guard is not None \
                and skip_category(guard.stopped_reason) == "low-resources":
            status, status_reason = "stopped", guard.stopped_reason
        chain.finish("" if status == "complete" else
                     stop.chain_reason if stop.seen else status_reason)
        chain.report_cut()
        # Known from here on, so the terminal passes can tell a partial run.
        run.stats["status"], run.stats["status_reason"] = status, status_reason
        run.stats["steps"], run.stats["chain"] = rows, chain.stats()

        # 6a1. how old the downloaded data was that this run relied on (CVE lists,
        # sensor rules, templates), and one low note when some of it is out of date.
        try:
            _readiness.report_old_feeds(store, config)
        except Exception as e:  # noqa: BLE001 — a note about the data can't kill a run
            log.error("the age of the downloaded data was not recorded: %s", e)

        # 6a2. was the radio disturbed meanwhile? Said in every run, also in one without the
        # step for it: then a device that is missing may only have been cut off.
        try:
            _note_disturbance(store, config, rows)
        except Exception as e:  # noqa: BLE001 — a note about the radio can't kill a run
            log.error("whether the radio was disturbed was not recorded: %s", e)

        # 6a3. L6 credentialed checks: the max profile asks for them, and no module has any.
        if getattr(options, "credentialed", False):
            store.add_finding(
                module="orchestrator", type="module_status", severity=Severity.INFO,
                target=norm_target, title="Credentialed checks skipped",
                detail="No check logs in to a device yet, so nothing was tested with a "
                       "user name and password. Credentials set in the environment "
                       "(SENTINEL_SCAN_CREDENTIALS) are not used.",
                tags=["orchestrator", "skipped", "credentialed"])
        _checkpoint(store)

        # 6b. correlation — a TERMINAL pass after every step AND the entire
        # trigger queue have drained, so it sees every fact/finding. It emits
        # chain findings and NEVER feeds the trigger engine (no drive after).
        # A no-op when disabled or no rules match.
        try:
            run_correlation(ctx)
        except CorrelationConfigError:
            raise                               # a malformed ruleset fails loud
        except Exception as e:  # noqa: BLE001 — correlation can't kill a run
            log.error("correlation pass failed: %s", e)
        _checkpoint(store)

        # 6c. baseline + change detection (S3 v3) — a TERMINAL, OFFLINE pass
        # after correlation. Diffs this run against the most recent prior run of
        # the same target+workflow into info-level change findings. Failure-
        # isolated; never re-triggers. No-op when disabled or on a first run.
        # Must run before finalize so changes are in the saved run.
        try:
            run_baseline(ctx)
        except Exception as e:  # noqa: BLE001 — baseline can't kill a run
            log.error("baseline pass failed: %s", e)

        # 7. finalize. Before the alert, which may take its time: a run that is cut off
        # while it is being sent is a finished one.
        _finalize(status, status_reason)
        _checkpoint(store)

        # 6d. alerting (S6 v3) — a TERMINAL pass after baseline. DEFAULT OFF:
        # with no channel configured it is a strict no-op (sends nothing). Secrets
        # are env-only and never logged/written. Failure-isolated; never re-
        # triggers.
        try:
            run_alerts(ctx)
        except Exception as e:  # noqa: BLE001 — alerting can't kill a run
            log.error("alert pass failed: %s", e)

        _end(status, status_reason)               # with what the alert added
        _done(status, status_reason)
        log.info("run %s %s: %s", run.run_id, status,
                 {k: run.stats[k] for k in ("hosts_up", "assets_total", "findings_total",
                                            "findings_by_severity")})
        return store
    except NotSaved:
        raise                                     # it had ended, and _end told everybody
    except BaseException as e:  # noqa: BLE001 — finalized, then re-raised as it was
        # Ctrl-C is the operator stopping the run; anything else is a failure.
        ended = "stopped" if isinstance(e, KeyboardInterrupt) else "error"
        why = ("interrupted by the operator" if ended == "stopped"
               else f"{type(e).__name__}: {e}"[:500])
        # An impatient second Ctrl-C lands in here. It must not cost the run its record, so
        # nothing below lets go of an exception; the first one is raised again at the end.
        try:
            if run.finished_at:                   # only the alert or its save was broken off
                ended, why = status, status_reason
            else:
                if ended == "stopped" and stop() and stop.cause:
                    why = stop.cause
                log.error("run %s ended early (%s): %s", run.run_id, ended, why)
                _rest_not_run(why)
                chain.finish(stop.chain_reason if ended == "stopped"
                             else f"run ended early: {why}")
                chain.report_cut()
        except BaseException as ce:  # noqa: BLE001 — the run is finalized all the same
            log.error("run %s: what was left undone could not be recorded: %r",
                      run.run_id, ce)
        for _attempt in range(2):
            try:
                _end(ended, why)
                break
            except NotSaved:
                raise
            except BaseException as fe:  # noqa: BLE001
                log.error("run %s could not be finalized: %r", run.run_id, fe)
        raise
    finally:
        if witnessed is not None:
            witnessed.finish()                    # if it never got as far as the record
        hold.close()
        kb.close()
