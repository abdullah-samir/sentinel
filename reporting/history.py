# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Run history and diffing for reports.

What counts as a difference is decided in one place, ``core.baseline``: this module
turns the same comparison into the report's "n new, n resolved" line, so the banner of
a report and its change findings always agree.

``resolved`` means the thing was looked at again and is gone. A finding whose host did
not respond, whose port was not scanned or whose module did not run is
``not_rechecked``. ``new`` asks the same proof of the earlier run; without it a finding is
``first_checked``. Notices (skipped/refused/module_status/...), the baseline's own change
findings and other people's Wi-Fi are not exposures of this network and are never counted.
"""
from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from core.baseline import (Comparison, comparable, finding_key, pick_previous,
                           select_previous)
from core.schema import run_order
from core.store import whole_characters
from reporting import risk

__all__ = ["diff_runs", "earlier_runs", "finding_key", "load_all_runs", "previous_run"]

# name in the diff -> name in the comparison
_GROUPS = {"new": "new", "first_checked": "first_checked", "resolved": "resolved",
           "not_rechecked": "not_checked"}


def _changes(current: dict, previous: dict) -> Tuple[List[str], Dict[str, Tuple[int, List[str]]]]:
    """``(notes, {group: (count, keys)})``. A run that went through change detection has
    the answer on record. That one is used, because it was found with more to go by: the
    older runs, for what the previous one did not get to."""
    stats = current.get("stats")
    saved = stats.get("changes") if isinstance(stats, dict) else None
    if isinstance(saved, dict) and saved.get("previous_run_id") == previous.get("run_id"):
        try:
            return list(saved.get("notes") or []), {
                name: (int(saved["findings"][group]["count"]),
                       list(saved["findings"][group]["keys"])) for name, group in _GROUPS.items()}
        except (KeyError, TypeError, ValueError):
            pass                                   # not the shape of this version
    comparison = Comparison(current, previous)
    changes = comparison.finding_changes()
    return comparison.notes(), {name: (len(changes[group]), [k for k, _f in changes[group]])
                                for name, group in _GROUPS.items()}


def diff_runs(current: dict, previous: Optional[dict]) -> dict:
    """Diff the current run against the previous comparable run (or None).

    With no previous run this is a baseline: new/resolved are 0 (there is
    nothing to compare against), not "every finding is new"."""
    # Grade via the SAME path the report headline uses (base score over non-chain
    # findings + the KEV/chain overlay). The old raw risk.score() double-counted
    # chain findings into the base and skipped the overlay, so the trend grade could
    # disagree with the report's own grade for the very same run.
    cur_grade = risk.overlay_grade_for_findings(current.get("findings") or [])[0]
    if previous is None:
        groups: Dict[str, Tuple[int, List[str]]] = {name: (0, []) for name in _GROUPS}
        notes, prev_grade = [], None
    else:
        notes, groups = _changes(current, previous)
        prev_grade = risk.overlay_grade_for_findings(previous.get("findings") or [])[0]
    return {
        "has_previous": previous is not None,
        "previous_run_id": previous.get("run_id") if previous is not None else None,
        "previous_started_at": str((previous or {}).get("started_at") or ""),
        "notes": notes,
        **{name: count for name, (count, _keys) in groups.items()},
        **{f"{name}_keys": keys for name, (_count, keys) in groups.items()},
        "grade_from": prev_grade, "grade_to": cur_grade,
        "grade_changed": previous is not None and prev_grade != cur_grade,
    }


# --------------------------------------------------------------------------- #
# the result files
# --------------------------------------------------------------------------- #
# Parsing is what makes a long history slow, so a parsed run is kept until its file
# changes. In memory it takes about two and a half times the room of the file; the newest
# files are kept, up to this many bytes of them.
KEEP_BYTES = 64 * 1024 * 1024
_kept: Dict[Path, Tuple[tuple, Optional[dict]]] = {}     # file -> (its stamp, the run)
_loading = threading.Lock()

# A result file is a dataclass written in field order: these four come first. They tell
# which runs matter without reading the rest.
_TEXT = r'("(?:[^"\\]|\\.)*"|null)'
_HEAD_RE = re.compile(r'\s*\{\s*"run_id"\s*:\s*' + _TEXT + r'\s*,\s*"workflow"\s*:\s*' + _TEXT
                      + r'\s*,\s*"target"\s*:\s*' + _TEXT + r'\s*,\s*"started_at"\s*:\s*' + _TEXT
                      + r'\s*,')
_HEAD_BYTES = 4096


def _files(config) -> List[Tuple[Path, tuple]]:
    """Every result file with a stamp that changes when the file does, newest name first
    (a run id begins with the date). The store's temporary files begin with a dot."""
    out = []
    for path in config.results_dir.glob("*.json"):
        if path.name.startswith("."):
            continue
        try:
            st = path.stat()
        except OSError:                            # deleted meanwhile
            continue
        out.append((path, (st.st_mtime_ns, st.st_size, st.st_ino)))
    return sorted(out, reverse=True)


def parse_result(text: str) -> Any:
    """What a result file holds, without what no page could show: half characters are
    replaced, and NaN and Infinity (Python writes them, JSON has none) count as unknown."""
    return json.loads(whole_characters(text), parse_constant=lambda _name: None)


def _read(path: Path) -> Optional[dict]:
    """The run in a result file, or None: a corrupt file is skipped, never fatal."""
    try:
        run = parse_result(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    return run if isinstance(run, dict) else None


def _read_head(path: Path) -> Optional[dict]:
    """run_id, workflow, target and started_at of a result file."""
    try:
        with open(path, "rb") as fh:
            m = _HEAD_RE.match(fh.read(_HEAD_BYTES).decode("utf-8", "replace"))
        if m:
            return dict(zip(("run_id", "workflow", "target", "started_at"),
                            map(json.loads, m.groups())))
    except (OSError, ValueError):
        pass
    return _read(path)                             # laid out in another way


def by_start(config) -> Tuple[List[Path], List[Path]]:
    """The result files, the scan that started last first (the time of a file is no guide:
    marking an old run as cut off writes it again), and the files that show no scan. Only
    the head of each is read, so one that is damaged further on is among the first."""
    heads = {path: _read_head(path) or {} for path, _stamp in _files(config)}
    scans = [path for path, head in heads.items() if head.get("run_id")]
    return (sorted(scans, key=lambda path: run_order(heads[path]), reverse=True),
            [path for path, head in heads.items() if not head.get("run_id")])


def _known_or(read: Callable[[Path], Optional[dict]], path: Path, stamp: tuple) -> Optional[dict]:
    known = _kept.get(path)
    return known[1] if known and known[0] == stamp else read(path)


def load_all_runs(config) -> List[dict]:
    """Every run in the results dir, newest first (``core.schema.run_order``: a run whose
    start is missing or is no date is the oldest). Corrupt files are skipped, never fatal.

    The runs are shared by all callers: read them, never change them."""
    global _kept
    with _loading:
        kept, room, runs = {}, KEEP_BYTES, []
        for path, stamp in _files(config):
            run = _known_or(_read, path, stamp)
            if stamp[1] <= room:
                room -= stamp[1]
                kept[path] = (stamp, run)
            if run is not None:
                runs.append(run)
        _kept = kept
    return sorted(runs, key=run_order, reverse=True)


def earlier_runs(current: dict, config) -> Iterator[dict]:
    """The runs `current` may be compared with, newest first: same workflow and target,
    started before it. Only the files of those are read, each when it is its turn."""
    rows = [(_known_or(_read_head, path, stamp), path, stamp) for path, stamp in _files(config)]
    for _head, path, stamp in sorted(
            (r for r in rows if r[0] is not None and comparable(current, r[0])),
            key=lambda r: run_order(r[0]), reverse=True):
        run = _known_or(_read, path, stamp)
        if run is not None:
            yield run


def previous_run(current: dict, config, runs: Optional[List[dict]] = None) -> Optional[dict]:
    """The run to compare `current` with: the newest one of the SAME workflow AND target
    that started before it and finished (see ``core.baseline.select_previous``)."""
    return (pick_previous(current, earlier_runs(current, config)) if runs is None
            else select_previous(current, runs))[0]
