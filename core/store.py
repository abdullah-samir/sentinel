# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The Store: the single surface modules use to emit results.

A Store wraps one `RunResult` and owns its JSON file. Modules call
`add_finding` / `add_asset`, stash cross-module handoff values with `set`/`get`,
and the orchestrator calls `save()` after each step as an atomic checkpoint.

`save()` is crash-safe: it writes a temp file in the *same directory* as the
target and `os.replace()`s it into place, so a reader never sees a half-written
file even mid-run. Once a run has been saved for the first time, results that arrive
during a long step are saved along the way (`AUTOSAVE_SECONDS`): a power cut then costs a
minute of work, not the step.
"""
from __future__ import annotations

import dataclasses
import errno
import json
import logging
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.schema import (
    Asset,
    Finding,
    RunResult,
    coerce_severity,
    utcnow_iso,
)
from core.state import make_folder, to_folder_owner

log = logging.getLogger("sentinel.store")

AUTOSAVE_SECONDS = 60

_NO_ROOM = (errno.ENOSPC, errno.EDQUOT)


def why_not_saved(error: OSError) -> str:
    """What kept a file from being written, for people."""
    return "the disk is full" if error.errno in _NO_ROOM else error.strerror or str(error)


class NotSaved(OSError):
    """The results of a run could not be written, and are lost with the process that holds
    them. As a text it is the reason, for people: "not saved: the disk is full"."""

    def __init__(self, cause: OSError) -> None:
        self.disk_full = cause.errno in _NO_ROOM
        super().__init__(cause.errno, f"not saved: {why_not_saved(cause)}")

    def __str__(self) -> str:
        return self.strerror


# In JSON text: an escaped backslash, a character written as two halves, or half a character
# (group 1).
_HALVES = re.compile(r"\\\\|\\ud[89ab][0-9a-f]{2}\\ud[c-f][0-9a-f]{2}|(\\ud[89a-f][0-9a-f]{2})")


def whole_characters(payload: str) -> str:
    """JSON text without half characters: a tool's broken output holds such halves, and no
    page could show them."""
    if "\\ud" not in payload:
        return payload
    return _HALVES.sub(lambda m: "\\ufffd" if m[1] else m[0], payload)


# List-of-dict asset fields whose items are RECORDS identified by a key: a second
# observation of the same record updates it instead of appending a near-duplicate
# (a re-scan that adds a version to 22/tcp must not yield two rows for 22/tcp).
_KEYED_LIST_FIELDS = {"ports": ("port", "proto")}
_EMPTY = (None, "", [], {})
_GUESS_KEYS = ("hint", "service_source", "service_nmap")


def _merge_keyed(current: list, incoming, key_fields) -> list:
    merged = list(current)
    index = {}
    for pos, item in enumerate(merged):
        if isinstance(item, dict):
            index.setdefault(tuple(item.get(f) for f in key_fields), pos)
    for item in incoming:
        if not isinstance(item, dict):
            if item not in merged:
                merged.append(item)
            continue
        key = tuple(item.get(f) for f in key_fields)
        pos = index.get(key)
        if pos is None:
            index[key] = len(merged)
            merged.append(item)
            continue
        # same record seen again: newer non-empty values win, nothing is erased
        updated = dict(merged[pos])
        if item.get("method") == "probed":
            # The service answered: whatever was only guessed from the port number
            # before must not survive beside what it turned out to be.
            for k in _GUESS_KEYS:
                updated.pop(k, None)
        updated.update({k: v for k, v in item.items() if v not in _EMPTY})
        merged[pos] = updated
    return merged


def _apply_asset_fields(asset: Asset, fields: Dict[str, Any]) -> None:
    """Merge `fields` into `asset`. Nothing a module already recorded is erased by
    another module (or a later pass of the same one) saying less:

      * scalars overwrite on a non-empty value;
      * list fields union existing + new, preserving order (``ports`` is keyed by
        port+proto, so a re-observed port is updated in place);
      * dict fields (``extra``, ``scripts``, ``tls``, ``http``) merge key-wise, the
        newer value winning per key unless it is empty and the key has one already.

    Unknown fields are ignored."""
    for key, value in fields.items():
        if not hasattr(asset, key):
            log.warning("asset has no field %r; ignoring", key)
            continue
        if value in _EMPTY:
            continue
        current = getattr(asset, key)
        if isinstance(current, list):
            incoming = value if isinstance(value, (list, tuple, set)) else [value]
            if key in _KEYED_LIST_FIELDS:
                setattr(asset, key, _merge_keyed(current, incoming, _KEYED_LIST_FIELDS[key]))
                continue
            merged = list(current)
            for item in incoming:
                if item not in merged:
                    merged.append(item)
            setattr(asset, key, merged)
        elif isinstance(current, dict) and isinstance(value, dict):
            said = {k: v for k, v in value.items() if k not in current or v not in _EMPTY}
            setattr(asset, key, {**current, **said})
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
        self._saved_at: Optional[float] = None         # None: nobody asked for a file yet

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
        self._autosave()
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
        self._autosave()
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

    # --- run-level records (serialized) -----------------------------------
    def annotate(self, key: str, value: Any) -> None:
        """Attach a run-level structured record that is SAVED with the run, under
        ``stats[key]`` — for facts about the run itself that are neither a finding
        nor an asset (e.g. recon's discovery coverage: which methods ran, how many
        hosts each found, which known hosts stayed silent). Must be JSON-friendly.
        Unlike the scratch space, reports and the dashboard can read it back."""
        self._run.stats[str(key)] = value

    def annotation(self, key: str, default: Any = None) -> Any:
        return self._run.stats.get(str(key), default)

    # --- persistence ------------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self._run)

    def _autosave(self) -> None:
        if self._saved_at is None or time.monotonic() - self._saved_at < AUTOSAVE_SECONDS:
            return
        self._saved_at = time.monotonic()              # also when it fails: no retry per result
        try:
            self.save()
        except Exception as e:  # noqa: BLE001 - the next checkpoint reports a full disk
            log.debug("autosave failed: %s", e)

    def save(self) -> Path:
        """Atomically write the run JSON. Returns the path written."""
        self._saved_at = time.monotonic()
        make_folder(self._path.parent)
        payload = whole_characters(json.dumps(self.to_dict(), indent=2, default=str))
        # Temp file in the SAME directory guarantees os.replace is atomic
        # (a cross-filesystem rename would not be).
        fd, tmp = tempfile.mkstemp(
            dir=str(self._path.parent), prefix=".tmp-", suffix=".json"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                to_folder_owner(fh.fileno(), self._path.parent)
                os.fsync(fh.fileno())
            os.replace(tmp, self._path)
        except BaseException:
            # Clean up the temp file whatever ended this (Ctrl-C too), then re-raise.
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return self._path
