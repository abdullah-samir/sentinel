# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Recurring scan scheduler for the dashboard.

A single background timer-loop thread (wakes ~every 30s) fires due schedules.
Design guarantees:
  * ONE shared re-entrant lock (the same object RunState uses) guards both the
    schedules store AND the active-run check-and-set, so the scheduler and a web
    trigger can never both start a run.
  * Scheduler-launched runs go through the SAME launch path as web triggers, so
    they register in RunState/LiveRun (running badge, /run/{id}/live, SSE work).
  * If a run is active when a schedule fires the run is QUEUED (FIFO, capped at
    10, drop-with-log beyond) and launched when free — never silently dropped. A
    schedule waits in the queue at most once: a scan that outlasts several hourly
    fires is followed by one catch-up run, not by one per fire. The queue itself is
    in memory only; `waiting_since` on the schedule is what a restart finds of it.
  * On start: clears any stale "run in progress" flag and advances overdue
    schedules to their next FUTURE time WITHOUT firing them (no stampede). A tick does
    the same with whatever is more than LATE_SECONDS overdue: the clock was corrected,
    or read-only mode was on. What was missed that way, or was still waiting in the
    queue when the service went down, is counted and shown, not just logged.
  * Whatever keeps a schedule from running (missed, skipped, failed to start) is
    recorded on it as `last_problem`, until it next starts normally.
  * Times are the appliance's local time and always carry their UTC offset.
  * Persistence is atomic (temp + os.replace) and tolerant (corrupt file -> empty). A
    disk that takes no more data stops neither the start nor a scan: that is shown as
    `save_problem` and tried again at every tick. Only creating and deleting fail.
  * Offensive workflows are refused at create time; readonly pauses firing.
"""
from __future__ import annotations

import json
import logging
import math
import os
import re
import shutil
import threading
import time
import uuid
from datetime import datetime, timedelta
from typing import Dict, List, Optional

from core import orchestrator, registry
from core.store import why_not_saved
from core.workflows import depth_for, load_workflows

QUEUE_CAP = 10
TICK_SECONDS = 30
LATE_SECONDS = 600                  # a run seen later than this is missed, not started
WAIT_MAX_SECONDS = 2400             # ... and so long at most it waits for `wait_fn`
WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
_HHMM_RE = re.compile(r"^([01]?\d|2[0-3]):[0-5]\d$")


def valid_hhmm(s: str) -> bool:
    return isinstance(s, str) and bool(_HHMM_RE.match(s))


def next_daily(at_hhmm: str, from_ts: float) -> float:
    """Next epoch for HH:MM in the Pi's LOCAL timezone (strictly in the future)."""
    base = datetime.fromtimestamp(from_ts)          # local naive time
    hh, mm = (int(x) for x in at_hhmm.split(":"))
    cand = base.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if cand <= base:
        cand += timedelta(days=1)
    return cand.timestamp()


def next_weekly(at_hhmm: str, dow: int, from_ts: float) -> float:
    """Next epoch for HH:MM on weekday ``dow`` (0=Mon .. 6=Sun), LOCAL tz,
    strictly in the future."""
    base = datetime.fromtimestamp(from_ts)
    hh, mm = (int(x) for x in at_hhmm.split(":"))
    cand = base.replace(hour=hh, minute=mm, second=0, microsecond=0)
    days_ahead = (int(dow) - cand.weekday()) % 7
    if days_ahead:              # adding 0 days would forget that this hour comes the second time
        cand += timedelta(days=days_ahead)
    if cand <= base:
        cand += timedelta(days=7)
    return cand.timestamp()


def describe_when(sched: dict) -> str:
    """'daily at 03:00' / 'Friday at 02:00' / 'every 6 hours', for any schedule,
    including a hand-edited one with parts missing."""
    kind = sched.get("kind")
    at = sched.get("at") or "?"
    if kind == "daily":
        return f"daily at {at}"
    if kind == "weekly":
        try:
            day = WEEKDAYS[int(sched.get("dow"))]
        except (TypeError, ValueError, IndexError):
            day = "?"
        return f"weekly, {day} at {at}"
    hours = sched.get("every_hours")
    if not hours:
        return "invalid (no interval)"
    return "every hour" if str(hours) == "1" else f"every {hours} hours"


def describe_options(opts: dict, depth: str) -> List[str]:
    """How deep a schedule scans and what else makes two schedules of one workflow
    different, as short labels."""
    out = [f"depth {depth}"]
    scope = opts.get("scope")
    if scope:
        items = [str(x) for x in scope] if isinstance(scope, (list, tuple)) else [str(scope)]
        more = f" +{len(items) - 2}" if len(items) > 2 else ""
        out.append("scope " + ", ".join(items[:2]) + more)
    if opts.get("alert_enabled"):
        conds = [str(x) for x in (opts.get("alert_conditions") or [])]
        out.append("alerts" + (f" on {', '.join(conds)}" if conds else ""))
    return out


def _missed_text(n: int) -> str:
    return (f"{n} run{'s' if n != 1 else ''} missed: the appliance was off, the dashboard was "
            "stopped or read-only, or the clock was wrong")


def _late(req: dict) -> str:
    """Why a run left the queue late, "" when it did not wait for anything."""
    why = req.get("waited_for")
    if not why:
        return ""
    return f"waited {WAIT_MAX_SECONDS // 60} minutes for {why}, then started all the same" \
        if req.get("gave_up") else f"waited until {why} was over"


class Scheduler:
    def __init__(self, config, run_state, dash_config, lock, launch_fn,
                 clock=None, logger: Optional[logging.Logger] = None,
                 prepare_fn=None, tend_fn=None, wait_fn=None) -> None:
        self.config = config
        self.run_state = run_state
        self.dash_config = dash_config
        self.lock = lock                 # SHARED with run_state (re-entrant)
        self.launch_fn = launch_fn       # (workflow, target, options) -> run_id|None
        # (workflow, target, options) -> the target to scan; ValueError = cannot run
        self.prepare_fn = prepare_fn or (lambda workflow, target, options: target)
        self.tend_fn = tend_fn or (lambda: None)     # the dashboard's own work at each tick
        # () -> why a scan would be worth little at the moment ("the walk with the box": the
        # own devices are out of reach), "" when nothing speaks against it
        self.wait_fn = wait_fn or (lambda: "")
        self.clock = clock or time.time
        self.log = logger or logging.getLogger("sentinel.dashboard.schedule")
        self.schedules: List[dict] = []
        self.queue: List[dict] = []
        self.save_problem = ""           # why the last write failed; "" once one works
        self._held_since = 0.0           # since when only read-only mode holds the queue
        self._launched: Dict[str, dict] = {}    # schedule id -> its last launch
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._load()

    # --- persistence ------------------------------------------------------
    def _path(self):
        return self.config.root / "data" / "schedules.json"

    def _load(self) -> None:
        p = self._path()
        if not p.exists():
            self.schedules = []
            return
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            rows = [self._usable(row) for row in (data if isinstance(data, list) else [data])]
            why = "an entry in it is no schedule"
        except (OSError, ValueError, RecursionError) as e:
            rows, why = [None], str(e)
        self.schedules = [s for s in rows if s]
        if len(self.schedules) < len(rows):          # the next write would lose the rest
            copy = p.with_name(p.name + ".damaged")
            try:
                shutil.copy2(p, copy)
            except OSError as e:
                self.log.error("%s could not be copied: %s", p, e)
            self.log.error("%s cannot be read in full (%s): %d schedule(s) kept, a copy of the "
                           "file is in %s", p, why, len(self.schedules), copy)

    def _usable(self, row) -> Optional[dict]:
        """An entry of the file as the scheduler needs it, None when it is none. Only an
        edit by hand can make a wrong one, and it must not keep the dashboard from starting."""
        def number(v) -> bool:
            return isinstance(v, (int, float)) and math.isfinite(v)

        if not isinstance(row, dict) or not isinstance(row.get("workflow"), str):
            return None
        sched = {**row, "id": str(row.get("id") or uuid.uuid4().hex[:12]),
                 "target": str(row.get("target") or ""),
                 "options": row["options"] if isinstance(row.get("options"), dict) else {}}
        if not number(sched.get("next_run")):
            sched["next_run"] = self._compute_next(sched, self.clock())
        if not number(sched.get("missed", 0)):
            sched["missed"] = 0
        return sched

    def _save(self) -> None:
        """Atomic write. Caller must hold self.lock."""
        p = self._path()
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.schedules, indent=2), encoding="utf-8")
        os.replace(tmp, p)
        self.save_problem = ""

    def _keep(self) -> None:
        """_save() for the scheduler's own notes, which nobody waits for: a full disk must
        not stop the dashboard from starting. Caller must hold self.lock."""
        try:
            self._save()
        except OSError as e:
            problem = why_not_saved(e)
            if problem != self.save_problem:        # not again at every tick
                self.log.error("schedules not saved (%s); trying again at every tick", e)
            self.save_problem = problem

    # --- validation helpers ----------------------------------------------
    def _known_workflows(self) -> set:
        return set(load_workflows(self.config).keys())

    def is_offensive(self, workflow: str) -> bool:
        try:
            registry.discover()
            wf = load_workflows(self.config).get(workflow)
            steps = wf.get("steps", []) if isinstance(wf, dict) else []
            for step in steps:
                m = registry.get(step)
                if m and m.manifest.offensive:
                    return True
        except Exception:  # noqa: BLE001
            return False
        return False

    def _compute_next(self, sched: dict, now: float) -> float:
        """The occurrence that follows ``now``: always later than it."""
        try:
            if sched.get("kind") == "daily":
                return next_daily(sched["at"], now)
            if sched.get("kind") == "weekly":
                return next_weekly(sched["at"], int(sched.get("dow", 0)), now)
            hours = int(sched["every_hours"])
            if hours < 1:
                raise ValueError(f"every {hours} hours")
            return now + hours * 3600
        except (KeyError, ValueError, TypeError, AttributeError) as e:
            # A corrupt / hand-edited schedule must never crash boot — prime() runs
            # this synchronously in start() before the (try/except-wrapped) loop
            # thread exists. Park the bad entry a year out so it is effectively
            # disabled until repaired, instead of raising out of start().
            self.log.error("schedule %s: bad definition (%s); parking it ~1y ahead",
                           sched.get("id"), e)
            return now + 365 * 24 * 3600

    # --- CRUD -------------------------------------------------------------
    def create(self, workflow: str, target: str, options: dict, kind: str,
               every_hours=None, at=None, dow=None) -> dict:
        with self.lock:
            if workflow not in self._known_workflows():
                raise ValueError(f"unknown workflow: {workflow}")
            if self.is_offensive(workflow):
                raise ValueError("offensive workflows cannot be scheduled from the dashboard")
            target = orchestrator.validate_target(target)        # ValueError on bad input
            dow_val = None
            if kind == "daily":
                if not valid_hhmm(at or ""):
                    raise ValueError("time must be HH:MM (24-hour)")
                every_hours = None
            elif kind == "weekly":
                if not valid_hhmm(at or ""):
                    raise ValueError("time must be HH:MM (24-hour)")
                try:
                    dow_val = int(dow)
                except (TypeError, ValueError):
                    raise ValueError("day of week must be 0 (Mon) .. 6 (Sun)")
                if not (0 <= dow_val <= 6):
                    raise ValueError("day of week must be 0 (Mon) .. 6 (Sun)")
                every_hours = None
            else:
                kind = "interval"
                try:
                    every_hours = int(every_hours)
                except (TypeError, ValueError):
                    raise ValueError("interval hours must be a whole number")
                if not (1 <= every_hours <= 168):
                    raise ValueError("interval hours must be between 1 and 168")
                at = None
            now = self.clock()
            sched = {"id": uuid.uuid4().hex[:12], "workflow": workflow, "target": target,
                     "options": options or {}, "kind": kind, "every_hours": every_hours,
                     "at": at, "dow": dow_val, "last_run_id": "", "created_at": _iso(now)}
            sched["next_run"] = self._compute_next(sched, now)
            self.schedules.append(sched)
            try:
                self._save()
            except OSError:
                self.schedules.pop()     # reported as not saved, so it must not run either
                raise
            return sched

    def delete(self, sched_id: str) -> bool:
        with self.lock:
            before = self.schedules, self.queue
            self.schedules = [s for s in self.schedules if s.get("id") != sched_id]
            changed = len(self.schedules) < len(before[0])
            # A deleted schedule must not still launch from the queue.
            self.queue = [q for q in self.queue if q.get("schedule_id") != sched_id]
            if changed:
                try:
                    self._save()
                except OSError:
                    self.schedules, self.queue = before      # still in the file: still there
                    raise
            return changed

    def list(self) -> List[dict]:
        with self.lock:
            out = []
            waiting = {q.get("schedule_id") for q in self.queue}
            for s in self.schedules:
                d = dict(s)
                nxt = d.get("next_run")
                d["next_run_iso"] = _iso(nxt) if nxt else ""
                d["next_run_text"] = local_text(nxt) if nxt else ""
                d["when"] = describe_when(s)
                opts = s.get("options") if isinstance(s.get("options"), dict) else {}
                d["details"] = describe_options(opts, depth_for(
                    self.config, s.get("workflow", ""), opts.get("profile")))
                d["queued"] = s.get("id") in waiting
                out.append(d)
            return out

    # --- occurrences that did not run ---------------------------------------
    def _step_over(self, sched: dict, until: float) -> int:
        """Move next_run on past every run that was due before ``until``, and return how
        many those were. One without a due time (an edited file) counts as a single run."""
        n = 0
        while sched.get("next_run", 0) < until:
            due = max(sched.get("next_run", 0), 0)
            sched["next_run"] = self._compute_next(sched, due or until)
            n += 1
        return n

    def _missed(self, sched: dict, n: int, text: str, now: float) -> None:
        self.log.warning("schedule %s (%s): %s — not run now, next is %s", sched.get("id"),
                         sched.get("workflow"), text, _iso(sched.get("next_run", 0)))
        sched["missed"] = int(sched.get("missed", 0) or 0) + n
        self._problem(sched, text, now)

    @staticmethod
    def _problem(sched: dict, text: str, now: float) -> None:
        sched["last_problem"] = text[:200]
        sched["last_problem_at"] = _iso(now)

    # --- lifecycle --------------------------------------------------------
    def prime(self) -> None:
        """Startup reset: clear a stale run flag and advance overdue schedules to
        their next FUTURE occurrence WITHOUT firing them (no stampede)."""
        with self.lock:
            self.run_state.reset_stale()
            self.queue = []
            now = self.clock()
            for s in self.schedules:
                # Due earlier, but still waiting for another scan when the service ended.
                n = 1 if s.pop("waiting_since", None) else 0
                text = ("1 run missed: the service restarted while it was waiting for "
                        "another scan")
                late = self._step_over(s, now)
                if late:
                    n += late
                    text = _missed_text(n)
                    if s.get("kind") == "interval" and s["next_run"] > now:
                        s["next_run"] = self._compute_next(s, now)       # begins anew
                if n:
                    self._missed(s, n, text, now)
            self._keep()

    def start(self) -> None:
        with self.lock:
            if self._thread is not None and self._thread.is_alive():
                return                       # single instance only
            self.prime()
            self._stop.clear()
            self._thread = threading.Thread(target=self._loop, name="sentinel-scheduler",
                                            daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        t = self._thread
        if t is not None:
            t.join(timeout=2)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception as e:  # noqa: BLE001 — one bad tick can't kill scheduling
                self.log.error("scheduler tick failed: %s", e)
            self._stop.wait(TICK_SECONDS)

    # --- the tick ---------------------------------------------------------
    def tick(self) -> None:
        self.tend_fn()                           # never raises
        with self.lock:
            now = self.clock()
            paused = self.dash_config.readonly   # readonly pauses scheduled runs too
            changed = self._drop_held(now, paused)
            for s in self.schedules:
                late = self._step_over(s, now - LATE_SECONDS)
                if late:
                    self._missed(s, late, _missed_text(late), now)
                    changed = True
                if s.get("next_run", 0) <= now and not paused:
                    self._enqueue(s)
                    s["next_run"] = self._compute_next(s, now)
                    changed = True
            if changed or self.save_problem:
                self._keep()
        if not paused:
            self._drain()

    def _drop_held(self, now: float, paused: bool) -> bool:
        """Waiting for another scan is not being late. But once nothing except read-only
        mode has held the queue for LATE_SECONDS, its runs are missed like any other:
        they must not start days later, when that mode ends."""
        if not paused or self.run_state.is_active():
            self._held_since = now
        if not self.queue or now - self._held_since <= LATE_SECONDS:
            return False
        held = {q["schedule_id"] for q in self.queue}
        self.queue = []
        for s in self.schedules:
            if s.get("id") in held:
                s.pop("waiting_since", None)
                self._missed(s, 1, _missed_text(1), now)
        return True

    def _enqueue(self, sched: dict) -> None:
        now = self.clock()
        if any(q.get("schedule_id") == sched.get("id") for q in self.queue):
            self.log.info("schedule %s is already waiting for the running scan to finish "
                          "— not queued twice", sched.get("id"))
            self._problem(sched, "came due again while still waiting for another scan", now)
            return
        current = self.run_state.current() or {}
        if current.get("run_id") and current["run_id"] == sched.get("last_run_id"):
            self.log.info("schedule %s: its previous run is still going — this fire is "
                          "skipped", sched.get("id"))
            self._problem(sched, "came due while its previous run was still going", now)
            return
        if len(self.queue) >= QUEUE_CAP:
            self.log.warning("scheduler queue full (%d) — dropping fire of schedule %s",
                             QUEUE_CAP, sched.get("id"))
            self._problem(sched, "not run: too many scans were already waiting", now)
            return
        self.queue.append({"schedule_id": sched["id"], "workflow": sched["workflow"],
                           "target": sched["target"], "options": sched.get("options", {})})
        sched["waiting_since"] = _iso(now)
        self.log.info("scheduled run queued: %s on %s", sched["workflow"], sched["target"])

    def _drain(self) -> None:
        """Launch what is waiting while the run slot is free. Working out the target can
        mean a DNS lookup, so that part runs WITHOUT the lock (every page needs it). The
        active check, the start and its bookkeeping are one step under it, so no web
        trigger can slip in between."""
        while True:
            with self.lock:
                if not self.queue or self.run_state.is_active():
                    return
                req = self.queue[0]
            if self._waits(req):
                return
            target, problem = req["target"], ""
            try:
                target = self.prepare_fn(req["workflow"], target, req["options"])
            except Exception as e:  # noqa: BLE001
                problem = str(e) or type(e).__name__
            with self.lock:
                if not self.queue or self.queue[0] is not req:
                    continue                 # its schedule was deleted meanwhile
                if self.run_state.is_active():
                    return
                run_id = None
                if not problem:
                    try:
                        run_id = self.launch_fn(req["workflow"], target, req["options"])
                    except Exception as e:  # noqa: BLE001
                        problem = str(e) or type(e).__name__
                if not problem and not run_id:
                    return                   # unexpectedly busy: it stays first in line
                self.queue.pop(0)
                self._launch_settled(req["schedule_id"], run_id, problem,
                                     late=_late(req))

    def _waits(self, req: dict) -> bool:
        """Should this run, the first in line, wait a little? The reason is asked for without
        the lock. A walk that never ends does not keep the scans from running."""
        try:
            why = str(self.wait_fn() or "")
        except Exception as e:  # noqa: BLE001 — a reason to wait is an extra
            self.log.error("whether a scan should wait could not be asked: %s", e)
            return False
        if not why:
            return False
        now = self.clock()
        since = req.setdefault("waits_since", now)
        if not 0 <= now - since < WAIT_MAX_SECONDS:
            req["gave_up"] = True
            return False
        if "waited_for" not in req:              # once, not at each tick
            req["waited_for"] = why
            self.log.info("scheduled run %s waits until %s is over", req["workflow"], why)
            with self.lock:
                self._note_wait(req["schedule_id"], why)
                self._keep()
        return True

    def _note_wait(self, sched_id: str, why: str) -> None:
        for s in self.schedules:
            if s.get("id") == sched_id:
                self._problem(s, f"waits until {why} is over", self.clock())

    def _launch_settled(self, sched_id: str, run_id: Optional[str], problem: str,
                        late: str = "") -> None:
        """Record how a queued run left the queue; `late`: what it had waited for. Caller must
        hold self.lock."""
        sched = next((s for s in self.schedules if s.get("id") == sched_id), None)
        if problem:
            # Not "busy": this run cannot start as it is. Keeping it at the head of the
            # queue would block every other schedule behind it forever.
            self.log.error("scheduled launch failed: %s", problem)
        else:
            self.log.info("scheduled run started: %s", run_id)
        if sched is None:
            return
        sched.pop("waiting_since", None)
        if problem:
            self._problem(sched, f"could not start: {problem}", self.clock())
        else:
            self._launched[sched_id] = {"run_id": run_id,
                                        "before": (sched.get("last_run_id", ""),
                                                   sched.get("last_run_at"))}
            sched["last_run_id"] = run_id
            sched["last_run_at"] = _iso(self.clock())
            if late:                             # why this run began so late
                sched["last_problem"] = late[:200]
            else:
                sched.pop("last_problem", None)
                sched.pop("last_problem_at", None)
        self._keep()

    def start_failed(self, run_id: str, problem: str) -> None:
        """A launched run ended before it had a result (it was refused, or could not be
        set up). There is nothing to view, so the schedule keeps pointing at its last
        real run and says why this one did not happen. Any thread, any run id."""
        with self.lock:
            for s in self.schedules:
                launched = self._launched.get(s.get("id"), {})
                if launched.get("run_id") != run_id:
                    continue
                s["last_run_id"], s["last_run_at"] = launched["before"]
                self._problem(s, f"could not start: {problem}", self.clock())
                self._keep()


def _iso(ts: float) -> str:
    """Local wall-clock time WITH its UTC offset, so a browser in another time zone
    (or a run id, which is stamped in UTC) cannot be misread against it."""
    try:
        return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="minutes")
    except Exception:  # noqa: BLE001
        return ""


def local_text(ts: float) -> str:
    """'Fri 2026-12-25 03:00 (UTC+01:00)'."""
    try:
        d = datetime.fromtimestamp(ts).astimezone()
        off = d.strftime("%z")
        return f"{d:%a %Y-%m-%d %H:%M} (UTC{off[:3]}:{off[3:5]})"
    except Exception:  # noqa: BLE001
        return ""
