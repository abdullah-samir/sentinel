# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The shared offensive gate for intrusive modules (red.detect, red.nse_enum,
red.pd_scan, red.cve_verify).

The gate governs intrusive/active scripts and templates only. This appliance is
used ONLY in an isolated, authorized lab, so the gate is OPEN BY DEFAULT: intrusive
work runs without a per-invocation flag. It closes only on an explicit opt-out —
``authorized_lab=False`` (``SENTINEL_AUTHORIZED_LAB=0``) for the whole offensive
surface, or ``SENTINEL_AUTHORIZED=0`` for just this intrusive-script gate.

Scope-lock still confines every active task to the declared scope, so an open gate
only green-lights work already proven in bounds. The crash/compromise tier
(dos/exploit/brute/fuzzer) is controlled separately by the selected categories, not
by this gate; third-party/internet scripts (``external``) are excluded entirely.
"""
from __future__ import annotations

import os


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
