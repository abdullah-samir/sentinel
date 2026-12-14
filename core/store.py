# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The Store: the single surface modules use to emit results.

A Store wraps one `RunResult` and owns its JSON file. Modules call
`add_finding` / `add_asset`, stash cross-module handoff values with `set`/`get`,
and the orchestrator calls `save()` after each step as an atomic checkpoint.

`save()` is crash-safe: it writes a temp file in the *same directory* as the
target and `os.replace()`s it into place, so a reader never sees a half-written
file even mid-run.
"""
from __future__ import annotations

import dataclasses
import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.schema import (
    Asset,
    Finding,
    RunResult,
    coerce_severity,
    utcnow_iso,
)

log = logging.getLogger("sentinel.store")


def _apply_asset_fields(asset: Asset, fields: Dict[str, Any]) -> None:
    """Merge `fields` into `asset`: scalars overwrite on a non-empty value, list
    fields union existing + new preserving order. Unknown fields are ignored."""
    for key, value in fields.items():
        if not hasattr(asset, key):
            log.warning("asset has no field %r; ignoring", key)
            continue
        if value in (None, "", [], {}):
            continue
        current = getattr(asset, key)
        if isinstance(current, list):
            merged = list(current)
            for item in (value if isinstance(value, (list, tuple, set)) else [value]):
                if item not in merged:
                    merged.append(item)
            setattr(asset, key, merged)
        else:
            setattr(asset, key, value)


class Store:
    def __init__(self, run: RunResult, path: Path) -> None:
        self._run = run
        self._path = Path(path)
        self._scratch: Dict[str, Any] = {}
        self._finding_seq = 0
        # Scope-aware asset inventory + duplicate-finding suppression.
        # `_scope` is the effective run boundary (config.scope, else the run
        # target). When set, assets whose ip is not provably inside it are NOT
        # recorded as first-class assets, so passively-observed external hosts
        # (public IPs, other subnets, IPv6/multicast, raw MACs) stop polluting
        # the per-host report and baseline change-detection. Empty -> no filter
        # (e.g. a wireless/passive run with no IP target).
        self._scope: List[str] = []
        # Exact-duplicate guard: a module re-run under the fixpoint loop (or two
        # triggers firing on the same fact) must not emit the same finding twice.
        self._finding_keys: Dict[tuple, Finding] = {}

    def set_scope(self, scope: Optional[List[str]]) -> None:
        """Declare the effective run boundary for the asset inventory. Called once
        by the orchestrator. Entries are CIDRs/IPs; empty disables filtering."""
        self._scope = [s for s in (scope or []) if s]

    def _in_scope_ip(self, ip: str) -> bool:
        """True when `ip` is provably inside the declared scope. Fail-closed via
        core.scope.in_scope (a MAC/hostname/out-of-range IP -> False)."""
        if not self._scope:
            return True
        try:
            from core.scope import in_scope
            return in_scope(str(ip), self._scope)
        except Exception:  # noqa: BLE001 — never let scoping crash a run
            return True

    # --- run access -------------------------------------------------------
    @property
    def run(self) -> RunResult:
        return self._run

    @property
    def path(self) -> Path:
        return self._path

    # --- findings ---------------------------------------------------------
    def add_finding(
        self,
        module: str,
        type: str,
        severity,
        target: str,
        title: str,
        detail: str = "",
        evidence: str = "",
        tags: Optional[List[str]] = None,
    ) -> Finding:
        """Append a Finding, auto-assigning id + timestamp. `severity` may be a
        Severity enum or a string; it is normalized to canonical lowercase.

        Exact duplicates are suppressed: a second call with the same (module,
        type, target, title, detail) returns the already-recorded finding instead
        of appending a copy, so a module re-run by the fixpoint loop or fired by
        two triggers can't double-report the same fact."""
        key = (module, type, target, title, detail)
        dup = self._finding_keys.get(key)
        if dup is not None:
            return dup
        self._finding_seq += 1
        finding = Finding(
            finding_id=f"f-{self._finding_seq:04d}",
            module=module,
            type=type,
            severity=coerce_severity(severity),
            target=target,
            title=title,
            detail=detail,
            evidence=evidence,
            timestamp=utcnow_iso(),
            tags=list(tags) if tags else [],
        )
        self._run.findings.append(finding)
        self._finding_keys[key] = finding
        return finding

    # --- assets -----------------------------------------------------------
    def add_asset(self, ip: str, **fields) -> Asset:
        """Create or merge an Asset keyed by `ip`.

        Scalar fields overwrite when a non-empty value is supplied; list fields
        (e.g. open_ports) union existing + new, preserving order.
        """
        existing = next((a for a in self._run.assets if a.ip == ip), None)
        if existing is None:
            # Scope gate: when a run boundary is declared, an out-of-scope IP host
            # (public, other subnet, IPv6/multicast, or a bogus MAC-as-ip) is NOT
            # added to the inventory. It returns an ephemeral Asset so callers that
            # chain on the result keep working, but nothing out-of-scope is stored.
            #
            # Non-host assets are EXEMPT: Wi-Fi APs/clients (keyed by BSSID/MAC) and
            # the ESP sensor (keyed by esp:<dev>) are intentionally not IP hosts, so
            # the IP scope gate — which exists only to drop foreign IP *hosts* — must
            # not silently delete them (that lost every wireless/ESP asset in
            # full_audit). They are always recorded; the report routes them to their
            # own non-host sections rather than the per-host inventory.
            kind = str(fields.get("kind", "") or "host")
            if kind == "host" and not self._in_scope_ip(ip):
                ephemeral = Asset(ip=ip)
                _apply_asset_fields(ephemeral, fields)
                return ephemeral
            existing = Asset(ip=ip)
            self._run.assets.append(existing)

        _apply_asset_fields(existing, fields)
        return existing

    def findings(self) -> List[Finding]:
        return list(self._run.findings)

    def assets(self) -> List[Asset]:
        return list(self._run.assets)

    # --- scratch space (cross-module handoff; not serialized) -------------
    def set(self, key: str, value: Any) -> None:
        self._scratch[key] = value

    def get(self, key: str, default: Any = None) -> Any:
        return self._scratch.get(key, default)

    # --- persistence ------------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self._run)

    def save(self) -> Path:
        """Atomically write the run JSON. Returns the path written."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_dict(), indent=2, default=str)
        # Temp file in the SAME directory guarantees os.replace is atomic
        # (a cross-filesystem rename would not be).
        fd, tmp = tempfile.mkstemp(
            dir=str(self._path.parent), prefix=".tmp-", suffix=".json"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._path)
        except Exception:
            # Clean up the temp file on any failure, then re-raise.
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return self._path
