# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Topological ordering of modules by data flow (Scan Engine v2, Phase P1).

``resolve_order`` sequences modules so that every module runs *after* the ones
producing the capabilities it consumes (Manifest ``produces`` -> ``consumes``).
It is used to order trigger-spawned follow-up tasks; the shipped named workflows
keep their own explicit order + ``provides``/``depends_on`` and are never
auto-reordered by this.

Pure and deterministic: a stable name tiebreak means the same input always gives
the same order, and a dependency cycle RAISES (``CycleError``) rather than
silently dropping a module.
"""
from __future__ import annotations

from typing import Any, Iterable, List, Tuple


class CycleError(ValueError):
    """Raised by resolve_order when produces->consumes form a cycle."""


def _spec(module) -> Tuple[str, List[str], List[str]]:
    """Normalize a module/class/manifest into (name, produces, consumes).

    Accepts a Module subclass or instance (``.manifest``), a Manifest directly,
    or a plain object/namespace exposing name/produces/consumes — so this helper
    is testable with lightweight stand-ins."""
    manifest = getattr(module, "manifest", module)
    name = getattr(manifest, "name", None) or getattr(module, "name", "")
    produces = list(getattr(manifest, "produces", []) or [])
    consumes = list(getattr(manifest, "consumes", []) or [])
    return str(name), produces, consumes


def resolve_order(modules: Iterable[Any]) -> List[Any]:
    """Return ``modules`` topologically ordered by produces->consumes.

    Edge A->B exists when A produces a capability B consumes, forcing A before B.
    Ties (no ordering constraint between two modules) break by module name, so
    the result is deterministic. A capability nothing produces imposes no
    constraint (it may be satisfied externally, e.g. by the launch target).

    Raises :class:`CycleError` if the dependency graph has a cycle.
    """
    items = list(modules)
    specs = [_spec(m) for m in items]
    names = [s[0] for s in specs]

    # Guard: duplicate names would make the ordering ambiguous.
    if len(set(names)) != len(names):
        dupes = sorted({n for n in names if names.count(n) > 1})
        raise ValueError(f"resolve_order: duplicate module names {dupes}")

    index_by_name = {name: i for i, name in enumerate(names)}

    # producers[cap] = set of node indices producing that capability
    producers: dict = {}
    for i, (_name, produces, _consumes) in enumerate(specs):
        for cap in produces:
            producers.setdefault(cap, set()).add(i)

    # Build edges producer -> consumer; track in-degree per node.
    adj: dict = {i: set() for i in range(len(items))}
    indegree = [0] * len(items)
    for j, (_name, _produces, consumes) in enumerate(specs):
        for cap in consumes:
            for i in producers.get(cap, ()):  # every producer of a consumed cap
                if i == j:
                    continue                  # a module consuming its own output: ignore
                if j not in adj[i]:
                    adj[i].add(j)
                    indegree[j] += 1

    # Kahn's algorithm, always draining the lowest-name ready node for stability.
    ready = sorted((i for i in range(len(items)) if indegree[i] == 0),
                   key=lambda i: names[i])
    order: List[int] = []
    while ready:
        i = ready.pop(0)
        order.append(i)
        newly = []
        for k in sorted(adj[i], key=lambda k: names[k]):
            indegree[k] -= 1
            if indegree[k] == 0:
                newly.append(k)
        # merge newly-ready, keeping `ready` sorted by name for determinism
        if newly:
            ready = sorted(ready + newly, key=lambda i: names[i])

    if len(order) != len(items):
        remaining = sorted(names[i] for i in range(len(items)) if i not in set(order))
        raise CycleError(f"dependency cycle among modules: {remaining}")

    return [items[i] for i in order]
