# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""RunContext: the single object passed to every module's is_available/run.

A module reads `ctx.target`, `ctx.config`, prior results via `ctx.store`, logs
through `ctx.log`, touches hardware only via `ctx.hw`, and emits progress on
`ctx.events`. It never reaches outside this object.
"""
from __future__ import annotations

from dataclasses import dataclass
from logging import Logger
from typing import TYPE_CHECKING, Any, Callable, List, Optional

if TYPE_CHECKING:  # avoid import cycles at runtime; these are just type hints
    from core.config import Config
    from core.store import Store
    from core.events import EventBus
    from core.hardware.base import Hardware
    from core.hostdisc import AddressHold
    from core.kb import RunKB


def _never() -> bool:
    return False


@dataclass
class RunContext:
    target: str
    workflow: str
    config: "Config"
    store: "Store"
    log: "Logger"
    hw: "Hardware"          # hw.display / hw.radio / hw.buttons (mock now)
    events: "EventBus"
    # --- Scan Engine v2 (additive; default None so every existing construction
    # and every existing module are unaffected) ---
    kb: "Optional[RunKB]" = None       # per-run fact store (mirrors `store`)
    trigger: Optional[Any] = None      # set only for a triggered follow-up task:
                                       # carries {rule, port, options, depth, fact_*}
                                       # a normal step leaves this None
    # --- Scan Engine v4 (additive; default None) ---
    enrichment: Optional[Any] = None   # the run's resolved EnrichmentOptions
                                       # (profile, budgets, enabled_categories,
                                       # nse_categories, tool_flags). None on a
                                       # bare construction -> modules use defaults.
    # --- Scan Engine v5 (additive; safe defaults) ---
    should_stop: Callable[[], bool] = _never
                                       # the operator's stop button: a module with a
                                       # long loop polls ctx.should_stop() between
                                       # units of work, keeps what it has and returns.
                                       # Never raises; stays True once it was True.
    hold: "Optional[AddressHold]" = None
                                       # keeps the hosts found on the connected network
                                       # reachable until the run ends (core.hostdisc);
                                       # recon fills it. None on a bare construction.
    scope: Optional[List[str]] = None  # the run's EFFECTIVE boundary (declared scope,
                                       # else the launch target; hostnames and ranges
                                       # also as the addresses they stand for). Test an
                                       # address with core.scope.in_scope(ip, ctx.scope).
                                       # None on a bare construction, [] = no boundary.
