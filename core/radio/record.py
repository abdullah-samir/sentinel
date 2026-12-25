# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What a scan keeps of the radio features, for the report: ``stats["radio"][<feature>]``.

A module of a feature writes its own record with :func:`put`; ``reporting/radio`` reads them.
A record carries the fields of every view (state, why, headline, level) and ``since`` and
``until``: the time it speaks about.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from core.radio import KEYS
from core.radio.parts import complete
from core.this_device import router


def put(store, key: str, data: Dict[str, Any], now: float = 0.0) -> None:
    """Store what this run has to say about one feature. Later calls replace it."""
    if key not in KEYS:
        raise ValueError(f"no such radio feature: {key}")
    radio = store.annotation("radio")
    store.annotate("radio", {**(radio if isinstance(radio, dict) else {}),
                             key: complete(data, now or data.get("until") or 0.0)})


def tags(store, key: str, *more: str) -> List[str]:
    """The tags for a finding of a radio feature that counts for this network: it belongs to
    the router's address. (With ``own_network`` instead, one noisy evening would pull the
    router's grade from A to D; with neither, nobody would count it.)"""
    network = store.annotation("network")
    ip = str(network.get("gateway") or "") if isinstance(network, dict) else ""
    ip = ip or router()[0]
    return ["radio", key, "wireless", *([f"asset:{ip}"] if ip else []), *more]


def of(run: Any) -> Dict[str, dict]:
    """The records of a run (a loaded result file), in the order of the features."""
    stats = run.get("stats") if isinstance(run, dict) else None
    radio = stats.get("radio") if isinstance(stats, dict) else None
    return {k: radio[k] for k in KEYS if isinstance(radio.get(k), dict)} \
        if isinstance(radio, dict) else {}


def newest(config, key: str) -> Optional[Tuple[str, float, dict]]:
    """(run id, when it ended, record) of the newest finished run with a record of this
    feature, whatever kind of run it was."""
    from core.radio import known               # which reads the records through this module
    for run in known.runs(config):
        if run.end and isinstance(run.radio.get(key), dict):
            return run.id, run.end, run.radio[key]
    return None
