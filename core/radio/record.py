# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What a scan keeps of the radio features, for the report: ``stats["radio"][<feature>]``.

A module of a feature writes its own record with :func:`put`; ``reporting/radio`` reads them.
A record carries the fields of every view (state, why, headline, level) and ``since`` and
``until``: the time it speaks about.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from core.radio import KEYS
from core.radio.files import number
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


def heard(run: Any) -> bool:
    """Did a radio of the box really listen in this run? Reach, ears and roll call are "ok" on
    every box with Wi-Fi, also when nobody listened, so a good state alone says nothing. A
    record that no module wrote (``noted``) is no listening either."""
    return any(r.get("state") == "ok" and not r.get("noted") and _an_ear(key, r)
               for key, r in of(run).items())


def _an_ear(key: str, r: dict) -> bool:
    if key in ("guard", "proof"):
        return number(r.get("heard_s"), 0) > 0
    if key == "jam":
        times = r.get("listened_s")
        return isinstance(times, list) and bool(times) and number(times[0], 0) > 0
    if key == "ears":                          # "link" is the Pi's own connection
        rows = r.get("ears")
        return any(isinstance(e, dict) and e.get("key") not in (None, "link")
                   for e in (rows if isinstance(rows, list) else ()))
    if key == "rollcall":
        said = r.get("listened")
        return isinstance(said, dict) and bool(said.get("by"))
    return key in ("doors", "air")


def newest(config, key: str, noted: bool = True) -> Optional[Tuple[str, float, dict]]:
    """(run id, when it ended, record) of the newest finished run with a record of this
    feature, whatever kind of run it was. ``noted=False`` passes over those that the
    orchestrator wrote because the run had no step for the feature."""
    from core.radio import known               # which reads the records through this module
    for run in known.runs(config):
        found = run.radio.get(key)
        if run.end and isinstance(found, dict) and (noted or not found.get("noted")):
            return run.id, run.end, found
    return None
