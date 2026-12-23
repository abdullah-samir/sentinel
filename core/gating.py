# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Run-level gates: the shared offensive gate for intrusive modules (red.detect,
red.nse_enum, red.pd_scan, red.cve_verify), and the launch-scope gate that refuses a
run whose target lies outside the declared scope.

The offensive gate governs intrusive/active scripts and templates only. This appliance is
used ONLY in an isolated, authorized lab, so the gate is OPEN BY DEFAULT: intrusive
work runs without a per-invocation flag. It closes only on an explicit opt-out —
``authorized_lab=False`` (``SENTINEL_AUTHORIZED_LAB=0``) for the whole offensive
surface, or ``SENTINEL_AUTHORIZED=0`` for just this intrusive-script gate.

Scope-lock still confines every active task to the declared scope, so an open gate
only green-lights work already proven in bounds. The crash/compromise tier
(dos/exploit/brute/fuzzer) is controlled separately by the selected categories, not
by this gate; so are third-party/internet scripts (``external``), which need both.
"""
from __future__ import annotations

import ipaddress
import os
from typing import Iterable, List


def offensive_gate_ok(ctx) -> bool:
    """Return True when intrusive/active work is authorized for this run.

    Authorized-by-default: open unless explicitly opted out. Accepts a RunContext
    (preferred) or a bare Config. ``SENTINEL_AUTHORIZED=0`` or ``authorized_lab``
    False closes it; the legacy ``=1`` / profile auto-auth paths remain supported."""
    cfg = getattr(ctx, "config", ctx)
    if os.environ.get("SENTINEL_AUTHORIZED") == "0":
        return False                         # explicit per-run opt-out wins
    if not bool(getattr(cfg, "authorized_lab", True)):
        return False                         # whole offensive surface disabled
    return True


def target_scope_error(target: str, networks: Iterable, scope: Iterable[str],
                       shown: Iterable[str] = ()) -> str:
    """Why a run on ``target`` must be refused under the declared ``scope``, or ''.

    ``networks`` are the addresses the target stands for (a CIDR's network, a
    hostname's resolved IPs as /32s). Fail-closed: EVERY one of them must lie inside
    the scope, and a name that resolves to nothing is only accepted when the scope
    names that very host. No declared scope, or no target (a wireless/passive run),
    leaves nothing to check. ``shown``: the scope as the operator wrote it, for the
    message (``scope`` also lists the addresses its names and ranges stand for)."""
    entries = [str(s).strip() for s in (scope or []) if str(s).strip()]
    t = (target or "").strip()
    if not entries or not t or t.lower() in {e.lower() for e in entries}:
        return ""
    names = list(shown) or entries
    where = ", ".join(names[:8]) + (", ..." if len(names) > 8 else "")
    fix = "Add it to the scope, or choose a target inside it."
    nets = list(networks or [])
    if not nets:
        return (f"target {t} refused: the name does not resolve, so it cannot be shown "
                f"to be inside the declared scope ({where}). {fix}")
    allowed: List = []
    for version in (4, 6):
        parsed = []
        for entry in entries:
            try:
                net = ipaddress.ip_network(entry, strict=False)
            except ValueError:
                continue
            if net.version == version:
                parsed.append(net)
        allowed += list(ipaddress.collapse_addresses(parsed))
    for net in nets:
        if not any(net.version == a.version and net.subnet_of(a) for a in allowed):
            what = t if str(net) == t else f"{t} ({net})"
            return f"target {what} refused: it is outside the declared scope ({where}). {fix}"
    return ""
