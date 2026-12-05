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
boundary, and an HONEST estimate. For an uncapped convergence run it says so
plainly ("runs to convergence; scales with scope size and services found") and
never invents a single fake duration.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from core.enrichment import options_for_profile
from core.workflows import profile_for, steps_for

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


# Ordered: this is the order goal cards are offered in the launcher.
GOALS: Dict[str, Goal] = {
    "assess": Goal(
        key="assess", title="Assess for vulnerabilities",
        description="Discover hosts and services, then match known CVEs with "
                    "exploit/exposure context — the standard security audit.",
        icon="shield-search", workflow="vuln_audit", profile="standard"),
    "watch": Goal(
        key="watch", title="Watch the network",
        description="Passive monitoring only: observe traffic, DNS, certs and "
                    "IDS alerts without sending a single probe.",
        icon="eye", workflow="watch", profile="standard"),
    "wireless": Goal(
        key="wireless", title="Survey wireless",
        description="Observe Wi-Fi access points, clients and nearby radios "
                    "(Kismet + adapter scan + ESP sensor), observe-only.",
        icon="wifi", workflow="wireless_survey", profile="standard"),
    "quick": Goal(
        key="quick", title="Quick look",
        description="Fast recon of the target — live hosts, open ports, basic "
                    "service detection. Minimal chaining.",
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


def goals_public() -> List[dict]:
    """JSON-friendly goal catalogue for the launcher UI (ordered)."""
    return [{"key": g.key, "title": g.title, "description": g.description,
             "icon": g.icon, "workflow": g.workflow, "profile": g.profile}
            for g in GOALS.values()]


def _always_available(_module: str) -> Tuple[bool, str]:
    return (True, "")


def _is_convergence(profile: str) -> bool:
    """A run converges (uncapped) when it is the 'max' profile or its resolved
    options enable the fixpoint loop. 'max' is honoured by name so the estimate
    reads honestly even before the preset is registered (L6)."""
    if profile == "max":
        return True
    opts = options_for_profile(profile)
    return "fixpoint_loop" in opts.enabled_categories


def _estimate(profile: str, convergence: bool, n_steps: int) -> str:
    if convergence:
        return ("runs to convergence; scales with scope size and the services "
                "found — no fixed duration")
    opts = options_for_profile(profile)
    if n_steps == 0:
        return "nothing to run"
    if "fixpoint_loop" in opts.enabled_categories:   # defensive (handled above)
        return "runs to convergence; scales with scope size and services found"
    return (f"bounded: up to {opts.max_total_tasks} enrichment tasks, "
            f"depth {opts.max_depth}, ~{opts.wall_clock_seconds // 60} min budget")


def _build_plan(
    config, *, goal_key: str, title: str, description: str, workflow: str,
    chosen_profile: str, target: str, scope: Optional[List[str]],
    readiness: Optional[ReadinessProbe], missing_note: str,
) -> Plan:
    """Shared plan builder for both a goal and a raw workflow. Pure: reads only
    workflows.yaml + the injected probe."""
    probe = readiness or _always_available
    notes: List[str] = []

    steps_names = steps_for(config, workflow)
    if not steps_names:
        notes.append(missing_note)

    steps: List[PlanStep] = []
    for name in steps_names:
        try:
            ok, reason = probe(name)
        except Exception:  # noqa: BLE001 — a probe must never break the preview
            ok, reason = True, ""
        steps.append(PlanStep(module=name, available=bool(ok),
                              reason="" if ok else (reason or "unavailable")))

    convergence = _is_convergence(chosen_profile)
    estimate = _estimate(chosen_profile, convergence, len(steps))

    unavailable = [s for s in steps if not s.available]
    if unavailable and steps:
        notes.append(
            f"{len(unavailable)} of {len(steps)} modules will skip "
            "(tool/adapter/sensor absent) — the scan still completes")
    if not scope:
        notes.append("no scope declared — active modules have nothing in bounds")

    return Plan(
        goal=goal_key, title=title, description=description,
        workflow=workflow, profile=chosen_profile,
        scope=list(scope or []), target=target,
        steps=steps, estimate=estimate, convergence=convergence, notes=notes)


def resolve_plan(
    config,
    goal: str,
    *,
    profile: Optional[str] = None,
    target: str = "",
    scope: Optional[List[str]] = None,
    readiness: Optional[ReadinessProbe] = None,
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
        config, goal_key=g.key, title=g.title, description=g.description,
        workflow=g.workflow, chosen_profile=profile or g.profile,
        target=target, scope=scope, readiness=readiness,
        missing_note=f"workflow {g.workflow!r} is not available yet — no steps resolved")


def workflow_plan(
    config,
    workflow: str,
    *,
    profile: Optional[str] = None,
    target: str = "",
    scope: Optional[List[str]] = None,
    readiness: Optional[ReadinessProbe] = None,
) -> Plan:
    """Build a readiness-aware plan for a RAW workflow (the launcher's Advanced
    manual selection, with no goal). ``goal`` is "" on the returned plan."""
    from core.workflows import profile_for
    chosen = profile or profile_for(config, workflow) or getattr(
        config, "default_profile", "") or "standard"
    return _build_plan(
        config, goal_key="", title=workflow, description="",
        workflow=workflow, chosen_profile=chosen, target=target, scope=scope,
        readiness=readiness,
        missing_note=f"workflow {workflow!r} has no steps")


def goal_for_workflow(workflow: str) -> Optional[str]:
    """Reverse-map a workflow to the goal that owns it, if any (so the launcher
    can highlight the right goal card when a workflow is selected manually)."""
    for g in GOALS.values():
        if g.workflow == workflow:
            return g.key
    return None
