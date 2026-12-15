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
  7. finalize stats + finished_at + save

Scan Engine v2 (Phase P1): after each ORIGINAL step completes successfully, the
orchestrator projects that step's emitted Assets/Findings into typed facts
(``core.kb``) and asks the trigger engine (``core.triggers``) for bounded
follow-up tasks, running survivors SEQUENTIALLY through the same module path and
appending their results to the SAME RunResult. With ``workflows/triggers.yaml``
shipped empty, nothing is proposed and a run behaves exactly as before. New
events (fact_added / trigger_queued / trigger_skipped) ride the same EventBus but
are NOT in the dashboard's topic allowlist, so the live view is unchanged.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
from collections import deque
from dataclasses import asdict, replace
from typing import Dict, List, Optional, Tuple

from core import readiness as _readiness
from core import registry
from core.config import Config
from core.context import RunContext
from core.baseline import run_baseline
from core.correlate import CorrelationConfigError, run_correlation
from core.notify import run_alerts
from core.events import EventBus
from core.hardware import build_hardware
from core.kb import KnowledgeBase, RunKB, StepOutput, facts_from_step
from core.schema import (RunResult, SEVERITY_RANK, Severity, make_run_id,
                         utcnow_iso, valid_run_id)
from core.store import Store
from core.enrichment import EnrichmentOptions, legacy_options, resolve_options
from core.triggers import TriggerEngine, TriggerGuardrails
from core.workflows import profile_for, steps_for

log = logging.getLogger("sentinel.orchestrator")

# Hostname per RFC 1123: 1–63 char labels of letters/digits/hyphen (not at the
# ends), dot-separated, 253 chars max overall.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)
# "Looks like someone meant an IP/CIDR" — only digits, dots, colons, slash.
_IPISH_RE = re.compile(r"^[0-9a-fA-F:.\/]+$")


def validate_target(target: Optional[str]) -> str:
    """Normalize and validate a run target.

    * Empty/None -> "" (allowed; wireless modules use config.wifi_iface).
    * A valid IP or CIDR -> canonical string form.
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

    # It parsed as neither IP nor CIDR. If it only contains IP-ish characters,
    # the user clearly intended an address and fat-fingered it -> reject.
    if _IPISH_RE.match(t):
        raise ValueError(f"malformed IP/CIDR target: {target!r}")

    # Fall back to hostname validation.
    if _HOSTNAME_RE.match(t):
        return t
    raise ValueError(f"invalid target (not an IP/CIDR or hostname): {target!r}")


def _plan_steps(config: Config, step_names: List[str]) -> List[str]:
    """Filter to registered steps whose depends_on capabilities are provided by
    an earlier step. Unregistered or unsatisfiable steps are warned + dropped.
    """
    reg = registry.all_modules()
    provided: set = set()
    planned: List[str] = []
    for name in step_names:
        cls = reg.get(name)
        if cls is None:
            log.warning("workflow step %r is not a registered module; skipping", name)
            continue
        missing = [d for d in cls.manifest.depends_on if d not in provided]
        if missing:
            log.warning(
                "step %r needs capabilities %s not provided by any earlier step; "
                "skipping",
                name,
                missing,
            )
            continue
        planned.append(name)
        provided.update(cls.manifest.provides)
    return planned


def _sev_counts(store) -> dict:
    """Current findings-by-severity from the store (for live event payloads)."""
    counts = {k: 0 for k in SEVERITY_RANK}
    for f in store.findings():
        s = str(getattr(f, "severity", "info"))
        if s in counts:
            counts[s] += 1
    return counts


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
    something substantive."""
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

    `should_stop` is an optional zero-arg predicate checked BEFORE each step; when
    it returns True the chain stops cleanly (the current step having finished),
    records a note, and finalizes normally. Omitted -> never stops (unchanged).
    """
    config = config or Config.from_env()
    config.ensure_dirs()

    # 1. discover
    registry.discover()

    # 2. load steps
    step_names = steps_for(config, workflow)
    if not step_names:
        raise ValueError(
            f"unknown or empty workflow {workflow!r} "
            f"(see workflows/workflows.yaml)"
        )

    # 3. validate + order
    planned = _plan_steps(config, step_names)

    # 4. validate target (raises ValueError on malformed input)
    norm_target = validate_target(target)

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
    # Effective asset-scope boundary: the declared L4 scope, else the run target.
    # The store drops out-of-scope assets so passively-observed external hosts
    # (public IPs, other subnets, IPv6/multicast, raw MACs) don't pollute the
    # per-host report or baseline change-detection. Empty target (wireless/passive
    # run) -> no boundary -> no filtering.
    _eff_scope = list(getattr(config, "scope", []) or [])
    if not _eff_scope and norm_target:
        # Only an IP/CIDR target is a valid asset-scope boundary. recon keys assets
        # by the RESOLVED IP, so a hostname target would make every asset fail an
        # [hostname] scope check and be silently dropped (empty host table). For a
        # non-IP target, leave the boundary empty (no asset filtering) instead.
        try:
            ipaddress.ip_network(norm_target, strict=False)
            _eff_scope = [norm_target]
        except ValueError:
            _eff_scope = []
    store.set_scope(_eff_scope)
    events = events or EventBus()

    reg = registry.all_modules()
    authorized_run = authorized or os.environ.get("SENTINEL_AUTHORIZED") == "1"

    # --- Scan Engine v2: per-run knowledge base (+ trigger engine) --------
    # Facts are isolated by run_id in a shared SQLite file; the one-active-run
    # lock keeps this a single writer. The KB is exposed on ctx for future module
    # use (P1 writes no facts from modules). Load/validate the ruleset up front so
    # a malformed triggers.yaml fails loud (it ships empty, so this is a no-op).
    triggers_on = bool(getattr(config, "triggers_enabled", True))
    # Scan Engine v4: resolve per-run enrichment options (NEVER mutate config).
    # Precedence: explicit `options` > workflow's declared profile > default.
    # A workflow with no profile falls back to legacy behavior (every rule
    # fires, budgets from config) so pre-v4 / synthetic flows stay byte-identical.
    if options is None:
        wf_profile = profile_for(config, workflow)
        options = (resolve_options(workflow_profile=wf_profile, config=config)
                   if wf_profile else legacy_options(config))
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
    kb = KnowledgeBase(config.root / "data" / "state" / "kb.sqlite", events=events)
    run_kb = RunKB(kb, run.run_id)
    watermark = [0]                      # highest KB seq evaluated against triggers

    ctx = RunContext(
        target=norm_target,
        workflow=workflow,
        config=config,
        store=store,
        log=logging.getLogger("sentinel.run"),
        hw=build_hardware(config),
        events=events,
        kb=run_kb,
        enrichment=options,
    )

    engine: Optional[TriggerEngine] = None
    guard: Optional[TriggerGuardrails] = None
    if triggers_on:
        engine = TriggerEngine.load(config, reg)        # raises on a bad ruleset
        # v4 category gating: keep only rules active for this run's profile.
        # Untagged rules (category "") always fire; the legacy path enables all.
        engine = TriggerEngine(
            [r for r in engine.rules if options.rule_allowed(r.category)])
        guard = TriggerGuardrails(
            launch_target=norm_target,
            max_tasks=int(options.max_total_tasks),
            max_depth=int(options.max_depth),
            wall_clock_seconds=int(options.wall_clock_seconds),
            authorized_run=effective_authorized_run,
            authorized_lab=bool(config.authorized_lab),
            is_offensive=lambda name: bool(
                reg.get(name) and reg[name].manifest.offensive),
            scope=list(getattr(config, "scope", []) or []),   # L4 authorized scope
        )

    # --- projection: a step's emitted Assets/Findings -> KB facts ---------
    def _project(module_name: str, fi_before: int, asset_before: Dict[str, str]) -> None:
        if not triggers_on:
            return
        new_findings = store.findings()[fi_before:]
        changed = [a for a in store.assets()
                   if asset_before.get(a.ip) != _asset_sig(a)]
        for fact in facts_from_step(StepOutput(module=module_name, assets=changed,
                                               findings=new_findings)):
            try:
                run_kb.add_fact(fact.kind, fact.attributes, key=fact.key,
                                source_module=fact.source_module,
                                confidence=fact.confidence)
            except Exception as e:  # noqa: BLE001 — a KB hiccup can't break a run
                log.debug("kb projection add failed (%s): %s", fact.kind, e)

    # --- run one triggered follow-up task (same module path, same RunResult) #
    def _run_triggered(task) -> None:
        cls = reg.get(task.module)
        if cls is None:
            return
        fi_before = len(store.findings())
        asset_before = _asset_sigs(store)
        t_ctx = replace(ctx, target=task.target, trigger={
            "rule": task.rule_id, "port": task.port, "options": task.options,
            "depth": task.depth, "fact_key": task.fact_key, "fact_kind": task.fact_kind})
        try:
            module = cls()
            ok, reason = module.is_available(t_ctx)
            if not ok:
                store.add_finding(
                    module=task.module, type="skipped", severity=Severity.INFO,
                    target=task.target, title=f"{task.module} skipped (triggered)",
                    detail=f"skipped: {reason}",
                    tags=["trigger", "skipped", f"rule:{task.rule_id}"])
            else:
                module.run(t_ctx)
        except Exception as e:  # noqa: BLE001 — a triggered module can't kill the run
            log.error("triggered %s raised: %s", task.module, e)
            store.add_finding(
                module=task.module, type="module_error", severity=Severity.LOW,
                target=task.target, title=f"{task.module} errored (triggered)",
                detail=str(e), tags=["trigger", "error", f"rule:{task.rule_id}"])
        # Provenance: stamp this task's findings with additive tags old readers
        # ignore (rule + depth); never alters existing module code or output shape.
        for f in store.findings()[fi_before:]:
            for tg in ("triggered", f"rule:{task.rule_id}", f"depth:{task.depth}"):
                if tg not in f.tags:
                    f.tags.append(tg)
        store.save()
        _project(task.module, fi_before, asset_before)

    # --- drive the trigger chain from facts added since the last check -----
    # E7: fixpoint loop + adaptive depth, both profile-gated. With fixpoint_loop
    # OFF the driver does a single hop (today's behavior — the deeper re-proposal
    # below is skipped). With adaptive_depth ON, a low-signal host's chains are
    # capped at adaptive_shallow_depth so budget is reallocated toward high-signal
    # hosts (a KEV / confirmed-vuln / critical finding), never past max_depth.
    fixpoint_on = bool(options.category_on("fixpoint_loop"))
    adaptive_on = bool(options.category_on("adaptive_depth"))
    adaptive_shallow = int(getattr(config, "adaptive_shallow_depth", 2) or 2)
    _HIGH_SIGNAL_TAGS = ("kev", "cve-verified", "confirmed", "exploit-available")

    def _high_signal(target: str) -> bool:
        """A host earns deeper adaptive chaining when it already shows a KEV /
        confirmed-vuln / public-exploit / critical finding."""
        if not target:
            return False
        for f in store.findings():
            if f.target != target:
                continue
            if str(getattr(f, "severity", "")) == "critical":
                return True
            for t in (f.tags or []):
                tl = str(t).lower()
                if any(h in tl for h in _HIGH_SIGNAL_TAGS):
                    return True
        return False

    def _drive(spawn_depth: int) -> None:
        if not (triggers_on and engine):
            return
        # Always advance the watermark past facts projected so far.
        new_facts = kb.facts_since(run.run_id, watermark[0])
        watermark[0] = kb.max_seq(run.run_id)
        if not engine.rules:
            return                        # P1 no-op: nothing to propose
        fanout_by_rule = {r.id: r.max_fanout for r in engine.rules}
        queue = deque(engine.propose(new_facts, spawn_depth))
        while queue:
            task = queue.popleft()
            # L6 self-preservation: a low-disk/low-memory signal stops the chain
            # gracefully (sticky), regardless of the uncapped budgets.
            if not guard.stopped_reason:
                res = _resource_stop(config)
                if res:
                    guard.stopped_reason = res
                    log.warning("run %s: %s", run.run_id, res)
            if guard.stopped_reason:
                events.publish("trigger_skipped", {
                    "rule": task.rule_id, "module": task.module, "target": task.target,
                    "port": task.port, "depth": task.depth,
                    "reason": guard.stopped_reason})
                continue
            if guard.already_evaluated(task):
                continue                  # a (rule, fact) pair never re-fires
            guard.mark_evaluated(task)
            allow, reason = guard.check(task, fanout_by_rule.get(task.rule_id, 0))
            if not allow:
                events.publish("trigger_skipped", {
                    "rule": task.rule_id, "module": task.module, "target": task.target,
                    "port": task.port, "depth": task.depth, "reason": reason})
                continue
            guard.record(task)
            events.publish("trigger_queued", {
                "rule": task.rule_id, "module": task.module, "target": task.target,
                "port": task.port, "depth": task.depth, "fact_key": task.fact_key})
            _run_triggered(task)
            # Facts this task added may spawn deeper tasks (bounded by budgets).
            # Advance the watermark either way (today's behavior); only RE-PROPOSE
            # deeper when the fixpoint loop is enabled for this run's profile.
            deeper = kb.facts_since(run.run_id, watermark[0])
            watermark[0] = kb.max_seq(run.run_id)
            if not fixpoint_on:
                continue                  # single hop (legacy/standard) == today
            for t2 in engine.propose(deeper, task.depth + 1):
                # Adaptive, risk-driven depth: keep low-signal hosts shallow so the
                # fixed global budget is spent on hosts that look dangerous.
                if adaptive_on and t2.depth > adaptive_shallow and not _high_signal(t2.target):
                    events.publish("trigger_skipped", {
                        "rule": t2.rule_id, "module": t2.module, "target": t2.target,
                        "port": t2.port, "depth": t2.depth,
                        "reason": f"adaptive-depth: low-signal host capped at "
                                  f"depth {adaptive_shallow}"})
                    continue
                queue.append(t2)

    try:
        log.info("run %s: workflow=%s target=%r steps=%s",
                 run.run_id, workflow, norm_target or "(none)", planned)
        total = len(planned)
        events.publish("run.start", {"run_id": run.run_id, "workflow": workflow,
                                     "target": norm_target, "steps_total": total})
        store.save()  # write an initial file immediately

        # 6. execute each step
        for index, name in enumerate(planned, 1):
            # Cooperative stop: between steps, honor an operator abort. The current
            # step (if any) has already finished; remaining steps do not run.
            if should_stop is not None and should_stop():
                log.warning("run %s: stop requested — skipping remaining %d step(s)",
                            run.run_id, total - index + 1)
                store.add_finding(
                    module="orchestrator", type="module_status", severity=Severity.INFO,
                    target=norm_target, title="Run stopped by operator",
                    detail=f"Stopped before step {name}; {total - index + 1} step(s) "
                           "not run.", tags=["orchestrator", "stopped"])
                store.save()
                break
            # L6 device self-preservation guard: stop gracefully (not a cap) if
            # free disk/memory has crossed its floor mid-run.
            res_stop = _resource_stop(config)
            if res_stop:
                log.warning("run %s: %s — skipping remaining %d step(s)",
                            run.run_id, res_stop, total - index + 1)
                store.add_finding(
                    module="orchestrator", type="module_status", severity=Severity.INFO,
                    target=norm_target, title="Run stopped (device self-preservation)",
                    detail=res_stop, tags=["orchestrator", "stopped", "self-preservation"])
                store.save()
                break
            cls = reg[name]
            try:
                module = cls()
            except Exception as e:  # noqa: BLE001 — a bad ctor can't kill the run
                log.error("step %s failed to instantiate: %s", name, e)
                store.add_finding(
                    module=name, type="module_error", severity=Severity.INFO,
                    target=norm_target, title=f"{name} failed to instantiate",
                    detail=str(e), tags=["orchestrator"],
                )
                store.save()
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
                store.save()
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
                store.save()
                events.publish("step.refuse", {"name": name, "index": index, "total": total,
                                               "status": "refused"})
                continue

            # run
            log.info("step %s: running", name)
            fi_before = len(store.findings())
            asset_before = _asset_sigs(store)
            try:
                module.run(ctx)
            except Exception as e:  # noqa: BLE001 — a module error can't kill the run
                log.error("step %s raised during run: %s", name, e)
                store.add_finding(
                    module=name, type="module_error", severity=Severity.LOW,
                    target=norm_target, title=f"{name} errored",
                    detail=str(e), tags=["orchestrator", "error"],
                )
            store.save()  # checkpoint after each step
            events.publish("step.done", {"name": name, "index": index, "total": total,
                                         "status": "done",
                                         "findings_by_severity": _sev_counts(store),
                                         "assets": len(store.assets())})

            # Scan Engine v2: project this step's output into facts, then evaluate
            # and drive any follow-up triggers (depth 1 relative to this depth-0
            # step). A no-op while triggers.yaml ships empty.
            _project(name, fi_before, asset_before)
            _drive(spawn_depth=1)

        # 6a2. L6 credentialed checks: when the run requested them (max profile)
        # but no credentials are configured/captured, record ONE honest skip —
        # only when requested, so other profiles stay byte-identical.
        if getattr(options, "credentialed", False):
            from core.credentials import has_credentials
            if not has_credentials(config, store):
                store.add_finding(
                    module="orchestrator", type="module_status", severity=Severity.INFO,
                    target=norm_target, title="Credentialed checks skipped",
                    detail="no credentials configured or captured — credentialed "
                           "enumeration was skipped (set SENTINEL_SCAN_CREDENTIALS)",
                    tags=["orchestrator", "skipped", "credentialed"])
                store.save()

        # 6b. correlation — a TERMINAL pass after every step AND the entire
        # trigger queue have drained, so it sees every fact/finding. It emits
        # chain findings and NEVER feeds the trigger engine (no _drive after).
        # A no-op (byte-identical run) when disabled or no rules match.
        try:
            run_correlation(ctx)
        except CorrelationConfigError:
            raise                               # a malformed ruleset fails loud
        except Exception as e:  # noqa: BLE001 — correlation can't kill a run
            log.error("correlation pass failed: %s", e)
        store.save()

        # 6c. baseline + change detection (S3 v3) — a TERMINAL, OFFLINE pass
        # after correlation. Diffs this run against the most recent prior run of
        # the same target+workflow into info-level change findings. Failure-
        # isolated; never re-triggers. No-op (byte-identical) when disabled or on
        # a first run. Must run before finalize so changes are in the saved run.
        try:
            run_baseline(ctx)
        except Exception as e:  # noqa: BLE001 — baseline can't kill a run
            log.error("baseline pass failed: %s", e)
        store.save()

        # 6d. alerting (S6 v3) — a TERMINAL pass after baseline. DEFAULT OFF:
        # with no channel configured it is a strict no-op (sends nothing). Secrets
        # are env-only and never logged/written. Failure-isolated; never re-
        # triggers. A run with alerting off is byte-identical to before.
        try:
            run_alerts(ctx)
        except Exception as e:  # noqa: BLE001 — alerting can't kill a run
            log.error("alert pass failed: %s", e)
        store.save()

        # 7. finalize
        run.finished_at = utcnow_iso()
        run.compute_stats()
        # v4: record the resolved profile + options in stats, but ONLY when a
        # profile is actually in effect (not the legacy path) so pre-v4 /
        # triggers-off runs keep a byte-identical result JSON.
        if triggers_on and not options.all_categories:
            run.stats["enrichment"] = options.as_dict()
        # L4: record the authorized scope and, when nothing substantive was
        # produced, an honest reason — ONLY when a scope was explicitly declared
        # (the new launcher path), so existing/CLI runs stay byte-identical.
        run_scope = list(getattr(config, "scope", []) or [])
        if run_scope:
            run.stats["scope"] = run_scope
            reason = _empty_run_reason(run, run_scope)
            if reason:
                run.stats["empty_reason"] = reason
        store.save()
        events.publish("run.done", {"run_id": run.run_id,
                                    "findings_by_severity": run.stats.get("findings_by_severity", {}),
                                    "assets": run.stats.get("assets_total", 0),
                                    "findings_total": run.stats.get("findings_total", 0)})
        log.info("run %s complete: %s", run.run_id, run.stats)
        return store
    finally:
        kb.close()
