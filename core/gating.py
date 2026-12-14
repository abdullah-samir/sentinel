# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The shared offensive gate for intrusive modules (red.detect, red.nse_enum,
red.pd_scan, red.cve_verify).

The gate governs intrusive/active scripts and templates only. It is OPEN when the
lab is authorized AND one of:
  * the explicit per-run flag is set (``SENTINEL_AUTHORIZED=1`` / ``--i-am-authorized``), or
  * the run's profile auto-authorizes in scope (the ``max``/``full_spectrum`` profile,
    via ``EnrichmentOptions.auto_authorize_in_scope``).

Scope-lock still confines every active task to the declared scope, so in-scope
auto-authorization only green-lights work already proven in bounds. Before this was
shared, the modules checked ``SENTINEL_AUTHORIZED`` directly — so ``full_spectrum``
(which removes that per-run flag by design) logged "gate closed" and withheld all
intrusive work. The crash/compromise tier (dos/exploit/brute/fuzzer) is controlled
separately by the selected categories, not by this gate.
"""
from __future__ import annotations

import os


def offensive_gate_ok(ctx) -> bool:
    """Return True when intrusive/active work is authorized for this run.

    Accepts a RunContext (preferred — carries ``config`` + ``enrichment``) or a
    bare Config (no enrichment -> auto-authorization path is simply unavailable, so
    behaviour is identical to the pre-shared explicit-flag gate)."""
    cfg = getattr(ctx, "config", ctx)
    if not bool(getattr(cfg, "authorized_lab", False)):
        return False
    if os.environ.get("SENTINEL_AUTHORIZED") == "1":
        return True
    enr = getattr(ctx, "enrichment", None)
    return bool(getattr(enr, "auto_authorize_in_scope", False))
