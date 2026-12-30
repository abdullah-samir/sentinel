# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What people decided about the things to do, in ``data/state/repairs.json``.

* *accepted*: it stays as it is, with a reason, until a day or until this is taken back. It
  still counts in the grade. When it gets worse (real attackers use it now, or a more serious
  fault came with it), it is back on the list, because that is not what was accepted.
* *done*: somebody says it is done, for the few things that no check can prove.
* *checks*: the last check of a thing to do, so that its verdict is found among the runs.

Kept by the device's lasting key and the deed, apart from the scan results: deleting a scan
loses no decision. Written whole and synced; reading never raises.
"""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, NamedTuple, Optional

from core.radio.files import read_json, write_json
from core.schema import SEVERITY_RANK, moment
from reporting.repairs.cases import Case

log = logging.getLogger("sentinel.repairs")

DAYS = (30, 90)                            # what the page offers, besides "until I change it"
REASON_LENGTH = 200
_MAX = 2000
_KINDS = ("accepted", "done", "checks")
_lock = threading.Lock()


class Accepted(NamedTuple):
    state: str                             # "on" | "over" (its day has come) | "worse"
    reason: str
    since: str
    until: str                             # "" = until it is taken back


def path(config) -> Path:
    return Path(config.root) / "data" / "state" / "repairs.json"


def load(config) -> Dict[str, Dict[str, dict]]:
    """{"accepted": {case id: record}, "done": ..., "checks": ...}"""
    data = read_json(path(config), {})
    data = data if isinstance(data, dict) else {}
    return {kind: {str(k): v for k, v in (data.get(kind) if isinstance(
        data.get(kind), dict) else {}).items() if isinstance(v, dict)} for kind in _KINDS}


def _change(config, kind: str, case: Case, record: Optional[dict]) -> None:
    """Set or (None) remove one record. ``OSError`` when it could not be stored."""
    with _lock:
        data = load(config)
        for known in (case.id, *case.old_ids):
            data[kind].pop(known, None)
        if record is not None:
            if len(data[kind]) >= _MAX:              # the oldest makes room
                data[kind].pop(min(data[kind], key=lambda k: str(data[kind][k].get("since"))))
            data[kind][case.id] = {"device": case.device, "action": case.action.id,
                                   "subject": case.subject, **record}
        write_json(path(config), {"version": 1, **data}, durable=True)


def _iso(when: datetime) -> str:
    return when.astimezone(timezone.utc).isoformat(timespec="seconds")


def clean(reason: Any) -> str:
    """One line of printable text."""
    text = "".join(c if c.isprintable() else " " for c in str(reason or ""))
    return " ".join(text.split())[:REASON_LENGTH].rstrip()


def accept(config, case: Case, days: Optional[int], reason: Any,
           now: Optional[datetime] = None) -> None:
    """Leave it as it is. `days`: None = until it is taken back. ``ValueError`` without a
    reason: in half a year nobody knows any more why."""
    now, reason = now or datetime.now(timezone.utc), clean(reason)
    if not reason:
        raise ValueError("a reason is needed")
    if days is not None and days not in DAYS:
        raise ValueError(f"{days} days cannot be chosen")
    _change(config, "accepted", case, {
        "reason": reason, "since": _iso(now),
        "until": _iso(now + timedelta(days=days)) if days else "",
        "kev": case.kev, "worst": case.worst})


def take_back(config, case: Case) -> None:
    _change(config, "accepted", case, None)


def say_done(config, case: Case, done: bool = True, now: Optional[datetime] = None) -> None:
    """Somebody did what no check can prove (or takes that back)."""
    _change(config, "done", case,
            {"since": _iso(now or datetime.now(timezone.utc))} if done else None)


def note_check(config, case: Case, run_id: str, now: Optional[datetime] = None) -> None:
    _change(config, "checks", case,
            {"run_id": str(run_id), "since": _iso(now or datetime.now(timezone.utc))})


def _of(data: dict, kind: str, case: Case) -> Optional[dict]:
    return next((data[kind][k] for k in (case.id, *case.old_ids) if k in data[kind]), None)


def accepted(data: dict, case: Case, now: Optional[float] = None) -> Optional[Accepted]:
    """The decision to leave this as it is, and whether it still holds."""
    record = _of(data, "accepted", case)
    if record is None:
        return None
    now = datetime.now(timezone.utc).timestamp() if now is None else now
    until = str(record.get("until") or "")
    state = "on"
    if until and moment(until) <= now:
        state = "over"
    elif case.kev and not record.get("kev") or SEVERITY_RANK.get(case.worst, 0) \
            > SEVERITY_RANK.get(str(record.get("worst")), 0):
        state = "worse"
    return Accepted(state, clean(record.get("reason")), str(record.get("since") or ""), until)


def said_done(data: dict, case: Case) -> str:
    """When somebody said it is done, "" when nobody did or it was found again since."""
    since = str((_of(data, "done", case) or {}).get("since") or "")
    return since if since and case.last.when < moment(since) else ""


def last_check(data: dict, case: Case) -> Optional[dict]:
    return _of(data, "checks", case)
