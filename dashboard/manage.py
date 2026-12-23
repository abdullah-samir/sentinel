# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Run management for the dashboard: strict run-id validation, path-safe file
resolution, delete/bulk-delete, and per-run name/tag sidecars.

Every filesystem operation validates the run_id against a strict allowlist AND
resolves the final path, confirming it stays inside the expected directory —
raw user input is never concatenated into a path (rejects '..' and absolutes).

Also home to ``RunSummaries``: the run list costs a parse of every result file, so
each file is summarised once and re-read only when it changes on disk.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from core.schema import run_order

log = logging.getLogger("sentinel.dashboard.manage")

# Must start alphanumeric; only [A-Za-z0-9._-] after. Excludes '/', '\', spaces.
# (\Z, not $: "$" also matches in front of a trailing newline.)
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\Z")

# Names that share the run-id namespace on disk or in URLs but are not runs:
# reports/index.html is the list of ALL reports, "latest" means the newest run.
RESERVED_RUN_IDS = frozenset({"index", "latest"})


def valid_run_id(run_id: str) -> bool:
    return (isinstance(run_id, str) and bool(run_id) and len(run_id) <= 200
            and ".." not in run_id and "/" not in run_id and "\\" not in run_id
            and run_id.lower() not in RESERVED_RUN_IDS
            and bool(RUN_ID_RE.match(run_id)))


def safe_path(base: Path, filename: str) -> Optional[Path]:
    """Resolve base/filename and confirm it stays strictly within base.
    Returns None if it would escape (defense in depth over valid_run_id)."""
    try:
        base_r = base.resolve()
        p = (base_r / filename).resolve()
        p.relative_to(base_r)          # raises ValueError if p is outside base_r
    except (ValueError, OSError):
        return None
    return None if p == base_r else p


def run_files(config, run_id: str) -> List[Path]:
    """All files owned by a run: the result JSON, its report renderings, the
    sidecars the dashboard writes, and the packets captured during it."""
    if not valid_run_id(run_id):
        return []
    files: List[Path] = []
    rp = safe_path(config.results_dir, f"{run_id}.json")
    if rp:
        files.append(rp)
    for suffix in (".html", ".md", ".pdf", ".launch.json", ".meta.json",
                   ".console.txt", ".resources.json"):
        p = safe_path(config.reports_dir, f"{run_id}{suffix}")
        if p:
            files.append(p)
    # blue.capture_tshark writes exactly this name. It can hold credentials in clear
    # text, so "deleted" has to include it.
    cp = safe_path(Path(config.captures_dir), f"{run_id}.pcap")
    if cp:
        files.append(cp)
    return files


def delete_run(config, run_id: str) -> bool:
    """Delete a run's result + report + sidecar + capture files. Returns True if
    anything was removed. Raises ValueError for an invalid/traversing run_id.

    A capture is only taken along with a run: an id that names nothing but a .pcap
    is some other file someone put in captures/, not a run to delete."""
    if not valid_run_id(run_id):
        raise ValueError(f"invalid run id: {run_id!r}")
    files = [p for p in run_files(config, run_id) if p.is_file()]
    captures = Path(config.captures_dir).resolve()
    if all(p.parent == captures for p in files):
        return False
    removed = False
    for p in files:
        try:
            p.unlink()
            removed = True
        except OSError as e:  # noqa: PERF203
            log.warning("delete failed for %s: %s", p, e)
    return removed


def bulk_delete(config, run_ids: List[str],
                protect: Iterable[str] = ()) -> Tuple[int, int, List[str]]:
    """Delete many runs, continuing past errors. Returns (deleted, failed, msgs).
    `protect` lists runs that must not go: the one still being written."""
    deleted = failed = 0
    errors: List[str] = []
    keep = {r for r in protect if r}
    for rid in run_ids:
        try:
            if rid in keep:
                failed += 1
                errors.append(f"{rid}: still running")
            elif delete_run(config, rid):
                deleted += 1
            else:
                failed += 1
                errors.append(f"{rid}: nothing to delete")
        except Exception as e:  # noqa: BLE001 — one bad id must not abort the batch
            failed += 1
            errors.append(f"{rid}: {e}")
    return deleted, failed, errors


# --- the run list, without re-reading every result -------------------------
def _stat_key(path: Path) -> Optional[tuple]:
    try:
        st = path.stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


class RunSummaries:
    """One small summary per result file, recomputed only when that file changes.

    A run is hundreds of KB of JSON and the overview only needs a line of it.
    `summarise(run_dict)` builds the line; the name/tag sidecar is merged in here
    because it changes independently of the result."""

    def __init__(self, summarise: Callable[[dict], dict]) -> None:
        self._summarise = summarise
        self._lock = threading.Lock()
        self._runs: Dict[str, tuple] = {}      # file name -> (stat key, summary | None)
        self._meta: Dict[str, tuple] = {}      # run id -> (stat key, meta dict)
        self.damaged: List[str] = []           # run ids whose files rows() could not read

    def _meta_for(self, config, run_id: str) -> dict:
        path = _meta_path(config, run_id)
        key = _stat_key(path) if path else None
        if key is None:
            self._meta.pop(run_id, None)
            return {}
        hit = self._meta.get(run_id)
        if hit is None or hit[0] != key:
            hit = (key, load_meta(config, run_id))
            self._meta[run_id] = hit
        return hit[1]

    def rows(self, config) -> List[dict]:
        """Newest first. A malformed file is skipped (and not retried until it
        changes) and named in ``damaged``; each row is a fresh dict the caller may modify."""
        from reporting.report_engine import read_run    # heavy, and the command line needs none
        with self._lock:
            seen = set()
            out = []
            for p in Path(config.results_dir).glob("*.json"):
                if p.name.startswith("."):          # the store's own temp files
                    continue
                key = _stat_key(p)
                if key is None:
                    continue
                seen.add(p.name)
                hit = self._runs.get(p.name)
                if hit is None or hit[0] != key:
                    try:
                        summary = self._summarise(read_run(p))
                    except FileNotFoundError:        # deleted meanwhile
                        continue
                    except Exception as e:  # noqa: BLE001 — a corrupt file is skipped
                        log.debug("run summary: skipping %s (%s)", p.name, e)
                        summary = None
                        if isinstance(e.__cause__, OSError):     # not allowed to read it:
                            key = None                           # new rights leave the key
                    hit = (key, summary)
                    self._runs[p.name] = hit
                if hit[1] is not None:
                    row = dict(hit[1])
                    meta = self._meta_for(config, row.get("run_id", ""))
                    row["name"] = meta.get("name", "")
                    row["tags"] = meta.get("tags", "")
                    out.append(row)
            for gone in set(self._runs) - seen:
                self._runs.pop(gone, None)
            self.damaged = sorted(name[:-len(".json")] for name, hit in self._runs.items()
                                  if hit[1] is None and valid_run_id(name[:-len(".json")]))
        out.sort(key=run_order, reverse=True)
        return out


def results_signature(config, skip: str = "") -> str:
    """Changes when a run is added, finished or deleted. `skip` leaves out the run
    being written right now, whose checkpoints are not news to a list of runs."""
    parts = []
    try:
        for p in Path(config.results_dir).glob("*.json"):
            if p.name.startswith(".") or (skip and p.name == f"{skip}.json"):
                continue
            key = _stat_key(p)
            if key:
                parts.append(f"{p.name}:{key[0]}:{key[1]}")
    except OSError:
        return ""
    return hashlib.sha256("\n".join(sorted(parts)).encode()).hexdigest()[:16]


# --- per-run name/tag sidecar --------------------------------------------
def _meta_path(config, run_id: str) -> Optional[Path]:
    return safe_path(config.reports_dir, f"{run_id}.meta.json") if valid_run_id(run_id) else None


def load_meta(config, run_id: str) -> dict:
    p = _meta_path(config, run_id)
    if p and p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8")) or {}
        except Exception:  # noqa: BLE001
            return {}
    return {}


def save_meta(config, run_id: str, name: Optional[str] = None,
              tags: Optional[str] = None) -> None:
    if not valid_run_id(run_id):
        raise ValueError(f"invalid run id: {run_id!r}")
    p = _meta_path(config, run_id)
    if p is None:
        raise ValueError("unsafe path")
    config.reports_dir.mkdir(parents=True, exist_ok=True)
    data = load_meta(config, run_id)
    if name is not None:
        data["name"] = name.strip()[:120]
    if tags is not None:
        data["tags"] = tags.strip()[:200]
    p.write_text(json.dumps(data), encoding="utf-8")
