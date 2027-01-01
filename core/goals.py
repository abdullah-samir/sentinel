# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Goal model + honest plan resolver (Scan Engine L1).

A *goal* is the human-facing intent the launcher offers ("assess", "watch",
"wireless", "quick look", "everything"). Each goal resolves to ONE workflow
(which may itself be composite) plus a default enrichment profile (the depth
control's pre-fill). Nothing underneath is removed — goals are an additive layer
over the existing workflows + EnrichmentOptions.

``resolve_plan`` is pure: given a goal, an optional depth (profile) override, a
target and a scope, it returns the resolved module chain, each step's readiness
(via an injected probe — a stub in L1, the real probes land in L2), the scope
boundary, and an HONEST estimate: the limits the follow-up checks really have, or,
without limits, that they go on until nothing new turns up. It never invents a duration.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from core.enrichment import (SWITCHED_OFF, EnrichmentOptions, resolve_options,
                             step_switched_off)
from core.workflows import depth_for, steps_for

# A readiness probe answers "can this module actually run right now?".
# L1 ships a stub that reports everything available; L2 injects real probes.
ReadinessProbe = Callable[[str], Tuple[bool, str]]


@dataclass(frozen=True)
class Goal:
    """A launcher goal. ``profile`` is the DEFAULT depth (overridable per run)."""
    key: str
    title: str
    description: str
    icon: str
    workflow: str
    profile: str
    without_radio: str = ""      # its description with SENTINEL_RADIO=0


def describe(goal: Goal, config=None) -> str:
    """The text for its card. Without the radio features it must not promise what they do."""
    off = getattr(config, "radio_enabled", True) is False
    return goal.without_radio if off and goal.without_radio else goal.description


# Ordered: this is the order goal cards are offered in the launcher.
GOALS: Dict[str, Goal] = {
    "assess": Goal(
        key="assess", title="Assess for vulnerabilities",
        description="Discover hosts and services, then match known CVEs with "
                    "exploit/exposure context — the standard security audit. "
                    "Names devices that were heard but did not answer.",
        icon="shield-search", workflow="vuln_audit", profile="standard",
        without_radio="Discover hosts and services, then match known CVEs with "
                      "exploit/exposure context — the standard security audit."),
    "watch": Goal(
        key="watch", title="Watch the network",
        description="Listens only: traffic, DNS, certificates, attack alerts, and "
                    "what the radio guard heard since the last scan. "
                    "Nothing is probed, unless you give a scope: then the hosts "
                    "heard in it are scanned too.",
        icon="eye", workflow="watch", profile="standard",
        without_radio="Listens only: traffic, DNS, certificates and attack alerts. "
                      "Nothing is probed, unless you give a scope: then the hosts "
                      "heard in it are scanned too."),
    "wireless": Goal(
        key="wireless", title="Survey wireless",
        description="Observe Wi-Fi access points, clients and nearby radios "
                    "(Kismet + adapter scan + ESP sensor), observe-only. Says how "
                    "well each of them heard, and which of your own devices "
                    "opened a hotspot.",
        icon="wifi", workflow="wireless_survey", profile="standard",
        without_radio="Observe Wi-Fi access points, clients and nearby radios "
                      "(Kismet + adapter scan + ESP sensor), observe-only."),
    "quick": Goal(
        key="quick", title="Quick look",
        description="Fast recon of the target — live hosts and the most common open ports, "
                    "with versions on a single device or a small range. No follow-up checks.",
        icon="zap", workflow="quick_recon", profile="quick"),
    "everything": Goal(
        key="everything", title="Everything (maximum strength)",
        description="Run every available module at full strength across your "
                    "scope and keep enriching until nothing new is found. The "
                    "heaviest and longest scan.",
        icon="radar", workflow="full_spectrum", profile="max"),
}


@dataclass
class PlanStep:
    module: str
    available: bool = True
    reason: str = ""


@dataclass
class Plan:
    """A resolved, readiness-aware preview of what a goal will actually run."""
    goal: str
    title: str
    description: str
    workflow: str
    profile: str
    scope: List[str]
    target: str
    steps: List[PlanStep] = field(default_factory=list)
    estimate: str = ""
    convergence: bool = False
    notes: List[str] = field(default_factory=list)

    @property
    def runnable_steps(self) -> List[PlanStep]:
        return [s for s in self.steps if s.available]

    def as_dict(self) -> dict:
        return {
            "goal": self.goal, "title": self.title, "description": self.description,
            "workflow": self.workflow, "profile": self.profile,
            "scope": list(self.scope), "target": self.target,
            "steps": [{"module": s.module, "available": s.available,
                       "reason": s.reason} for s in self.steps],
            "estimate": self.estimate, "convergence": self.convergence,
            "notes": list(self.notes),
        }


def goals_public(config=None) -> List[dict]:
    """JSON-friendly goal catalogue for the launcher UI (ordered)."""
    return [{"key": g.key, "title": g.title, "description": describe(g, config),
             "icon": g.icon, "workflow": g.workflow, "profile": g.profile}
            for g in GOALS.values()]


def _always_available(_module: str) -> Tuple[bool, str]:
    return (True, "")


def _is_convergence(opts: EnrichmentOptions) -> bool:
    """Does nothing but the lack of news end the follow-up checks? Only when they are
    repeated, without any limit on their time, number and depth."""
    return opts.category_on("fixpoint_loop") and not (
        opts.max_depth or opts.max_total_tasks or opts.wall_clock_seconds)


def _estimate(opts: EnrichmentOptions, n_steps: int) -> str:
    if n_steps == 0:
        return "nothing to run"
    if not opts.enabled_categories:
        return "the steps below, no follow-up checks"
    if _is_convergence(opts):
        return ("the steps below, then follow-up checks until nothing new turns up; how long "
                "depends on the scope and on the services found")
    tasks, seconds = opts.max_total_tasks, opts.wall_clock_seconds
    chained = opts.category_on("fixpoint_loop")
    return ("the steps below, then "      # lookups on the appliance itself are not limited
            + (f"at most {tasks} follow-up checks on the network" if tasks
               else "follow-up checks")
            + (f" within {seconds} s" if 0 < seconds < 120 else
               f" within {seconds / 60:.3g} min" if seconds else "")
            + (", one step per host: what they find is not followed up" if not chained else
               f", up to {opts.max_depth} in a row for one host" if opts.max_depth else ""))


def _build_plan(
    config, *, goal_key: str, title: str, description: str, workflow: str,
    chosen_profile: str, target: str, scope: Optional[List[str]],
    readiness: Optional[ReadinessProbe], missing_note: str, overrides: Optional[dict],
) -> Plan:
    """Shared plan builder for both a goal and a raw workflow. Pure: reads only
    workflows.yaml + the injected probe. `overrides` holds the limits and categories set
    for this run, as core.enrichment.resolve_options takes them."""
    probe = readiness or _always_available
    notes: List[str] = []

    steps_names = steps_for(config, workflow)
    if not steps_names:
        notes.append(missing_note)

    opts = resolve_options(profile=chosen_profile, overrides=overrides, config=config)
    off = {name for name in steps_names if step_switched_off(opts, name)}
    steps: List[PlanStep] = []
    for name in steps_names:
        if name in off:
            steps.append(PlanStep(module=name, available=False, reason=SWITCHED_OFF))
            continue
        try:
            ok, reason = probe(name)
        except Exception:  # noqa: BLE001 — a probe must never break the preview
            ok, reason = True, ""
        steps.append(PlanStep(module=name, available=bool(ok),
                              reason="" if ok else (reason or "unavailable")))

    unavailable = [s for s in steps if not s.available and s.module not in off]
    if unavailable:
        notes.append(
            f"{len(unavailable)} of {len(steps)} modules will skip "
            "(tool/adapter/sensor absent) — the scan still completes")
    if not scope:
        notes.append("no scope declared — active modules have nothing in bounds")

    return Plan(
        goal=goal_key, title=title, description=description,
        workflow=workflow, profile=chosen_profile,
        scope=list(scope or []), target=target,
        steps=steps, estimate=_estimate(opts, len(steps) - len(off)),
        convergence=_is_convergence(opts), notes=notes)


def resolve_plan(
    config,
    goal: str,
    *,
    profile: Optional[str] = None,
    target: str = "",
    scope: Optional[List[str]] = None,
    readiness: Optional[ReadinessProbe] = None,
    overrides: Optional[dict] = None,
) -> Plan:
    """Resolve a goal into an honest, readiness-aware plan.

    Precedence for the depth/profile: explicit ``profile`` arg (the launcher's
    depth control) > the goal's default profile. Pure: no I/O beyond reading
    workflows.yaml + the probe.
    """
    g = GOALS.get(goal)
    if g is None:
        raise ValueError(f"unknown goal: {goal!r}")
    return _build_plan(
        config, goal_key=g.key, title=g.title, description=describe(g, config),
        workflow=g.workflow, chosen_profile=profile or g.profile,
        target=target, scope=scope, readiness=readiness, overrides=overrides,
        missing_note=f"workflow {g.workflow!r} is not available yet — no steps resolved")


def workflow_plan(
    config,
    workflow: str,
    *,
    profile: Optional[str] = None,
    target: str = "",
    scope: Optional[List[str]] = None,
    readiness: Optional[ReadinessProbe] = None,
    overrides: Optional[dict] = None,
) -> Plan:
    """Build a readiness-aware plan for a RAW workflow (the launcher's Advanced
    manual selection, with no goal). ``goal`` is "" on the returned plan."""
    return _build_plan(
        config, goal_key="", title=workflow, description="", workflow=workflow,
        chosen_profile=depth_for(config, workflow, profile), target=target, scope=scope,
        readiness=readiness, overrides=overrides,
        missing_note=f"workflow {workflow!r} has no steps")


def goal_for_workflow(workflow: str) -> Optional[str]:
    """Reverse-map a workflow to the goal that owns it, if any (so the launcher
    can highlight the right goal card when a workflow is selected manually)."""
    for g in GOALS.values():
        if g.workflow == workflow:
            return g.key
    return None
