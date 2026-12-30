# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Live-run state for the dashboard's streaming view.

A LiveRun accumulates progress for the single active scan from the orchestrator's
EventBus (step index/total, findings-by-severity, asset count) plus captured log
lines (per-host recon/capture messages), and fans those out to connected SSE
clients. Thread-safe: the orchestrator publishes from a worker thread while the
SSE generators consume on the event loop, so updates are marshalled onto each
listener's loop with ``call_soon_threadsafe``.

What goes over the wire: the log is sent once (``snapshot``) and then line by line;
the regular ``tick`` is ``progress()``, which carries counters only. A client that
reconnects names the last line it has and gets the rest.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
from dataclasses import asdict
from typing import Callable, Dict, List, Optional, Tuple

from core.schema import run_end
from core.triggers import SKIP_LABELS, skip_category
from reporting import receipt

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
_MAX_LOG = 300            # cap the retained console/event log
_MAX_STEPS = 100
_RECEIPT_FRESH = 5.0      # seconds; the witness reports every second one

# Event topics that become a console line (the rest only move counters).
_LOGGED = ("log", "run.start", "step.start", "step.done", "step.skip",
           "step.refuse", "trigger_queued", "run.stopping", "run.done")

# Recon narrates its stages in its log ("recon: stage 3 - port sweep of ..."). They
# are the only sign of life inside a step that can take most of an hour, so the
# live view follows them. Purely cosmetic: a changed wording just shows no stage.
_STAGE_RE = re.compile(r"^recon: stage (\d+)\s*\W+\s*(.+)$", re.DOTALL)
_STAGE_START_RE = re.compile(r"^recon: two-phase scan of ")
_STAGE_HOSTS_RE = re.compile(r"^(\d+) live host")
STAGE_LABELS = {1: "Host discovery", 2: "Names and identity", 3: "Port sweep",
                4: "Service detail", 5: "UDP sweep"}


def sse(event: str, data, id: Optional[int] = None) -> str:
    """Format one Server-Sent Event frame. `id` lets a browser that reconnects by
    itself say how far it got (Last-Event-ID)."""
    head = f"id: {int(id)}\n" if id is not None else ""
    return f"{head}event: {event}\ndata: {json.dumps(data)}\n\n"


def _chain_task_text(data: dict) -> str:
    """'red.detect on 10.0.0.5:443'; a batched task names its size, not 30 hosts."""
    hosts = str(data.get("target", "") or "").split()
    where = hosts[0] if len(hosts) == 1 else f"{len(hosts)} hosts" if hosts else ""
    if len(hosts) == 1 and data.get("port"):
        where += f":{data['port']}"
    return (str(data.get("module", "") or "") + (f" on {where}" if where else ""))[:200]


# --- how a finished run went ------------------------------------------------
_STAGE_KEYS = (("discovery", "Host discovery"), ("identity", "Names and identity"),
               ("port_sweep", "Port sweep"), ("services", "Service detail"),
               ("udp", "UDP sweep"), ("late_check", "Late-host check"))
# What the lists say of a run that has not simply ended well, by its status.
RUN_MARKS = {"stopped": "stopped early", "error": "failed", "unfinished": "not finished",
             "running": "running"}


def _secs(value) -> Optional[float]:
    ok = isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0
    return float(value) if ok else None


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def dur_text(seconds) -> str:
    n = _secs(seconds)
    if n is None:
        return ""
    if n < 10:
        return f"{n:.1f} s"
    if n < 60:
        return f"{n:.0f} s"
    m, sec = divmod(int(round(n)), 60)
    h, m = divmod(m, 60)
    return f"{h} h {m:02d} min" if h else f"{m} min {sec:02d} s"


def run_facts(run) -> dict:
    """What a saved run says about its own execution: how it ended, where the time
    went, which steps did not run and why the automatic follow-ups held back. Every
    key is optional (runs from before v5 have none) and the file is data from disk,
    so anything unexpected is left out rather than raised."""
    stats = _dict(_dict(run).get("stats"))
    status, why = run_end(_dict(run))
    reason = str(why or stats.get("reason") or "")[:300].strip()
    reason = (reason[:1].upper() + reason[1:]).rstrip(".")      # shown as a sentence

    recon = _dict(stats.get("recon"))
    times = _dict(recon.get("stages"))
    known = [(k, label, _secs(times.get(k))) for k, label in _STAGE_KEYS]
    known += [(k, str(k).replace("_", " ")[:40], _secs(v)) for k, v in times.items()
              if k not in dict(_STAGE_KEYS)]
    known = [(k, label, v) for k, label, v in known if v is not None]
    total = sum(v for _, _, v in known) or 1.0
    stages = [{"key": str(k), "label": label, "seconds": v, "text": dur_text(v),
               "pct": round(100 * v / total)} for k, label, v in known]

    steps = []
    for st in stats.get("steps") if isinstance(stats.get("steps"), list) else []:
        if not isinstance(st, dict):
            continue
        triggered = st.get("triggered")
        state = str(st.get("status", ""))[:30].replace("_", " ")
        steps.append({"module": str(st.get("module", ""))[:80], "status": state,
                      "reason": str(st.get("reason") or "")[:300],
                      # the time of a step is on record once it has ended
                      "text": "" if state in ("running", "not run")
                      else dur_text(st.get("seconds")),
                      "findings": st.get("findings") if isinstance(st.get("findings"), int)
                      else None,
                      "triggered": bool(triggered)})
    steps = steps[:_MAX_STEPS]

    ch = _dict(stats.get("chain"))
    if ch.get("enabled") is False:            # follow-ups switched off: nothing to tell
        ch = {}
    skipped = [(SKIP_LABELS.get(str(k), str(k))[:80], v)
               for k, v in _dict(ch.get("skipped")).items() if isinstance(v, int) and v > 0]
    chain = {"ran": ch.get("ran") if isinstance(ch.get("ran"), int) else 0,
             "skipped": sorted(skipped, key=lambda kv: (-kv[1], kv[0])),
             "stopped_reason": str(ch.get("stopped_reason") or "")[:300],
             "not_run": (ch["not_run_total"] if isinstance(ch.get("not_run_total"), int)
                         else 0),
             "text": dur_text(ch.get("seconds"))} if ch else None
    return {"status": status, "reason": reason, "stages": stages, "steps": steps,
            "chain": chain, "recon_text": dur_text(recon.get("seconds")),
            "any": bool(status or stages or steps or chain)}


class LiveRun:
    def __init__(self, run_id: str, workflow: str, target: str) -> None:
        self.run_id = run_id
        self.workflow = workflow
        self.target = target
        self.started_at = time.time()             # to show; the clock can be set meanwhile
        self._began = time.monotonic()            # to measure with
        self._ended: Optional[float] = None
        self.steps_total = 0
        self.steps_done = 0
        self.current_step = ""
        self.hosts_done = 0          # hosts found so far (no up-front total)
        # Counts the hosts of the run as saved so far. An event only says how many assets
        # there are, and access points, Wi-Fi clients and sensors are assets too.
        self.host_counter: Optional[Callable[[], Optional[int]]] = None
        self.hosts_total = 0         # 0 = unknown (nmap discovers; not known up front)
        self.findings = {s: 0 for s in SEV_ORDER}
        self.done = False
        self.error = ""
        self.saved = True            # False: it failed before there was a result file
        self.disk_full = False       # its last results could not be saved for that
        self.stopping = False        # the operator pressed Stop; not finished yet
        self.status = "running"      # running | complete | stopped | error
        self.reason = ""             # why it stopped, when the orchestrator says
        self.stage = 0               # recon's own stage number, 0 = none announced
        self.stage_text = ""
        self.steps: List[dict] = []  # {module, status, reason, seconds}, in run order
        self._step_t0 = 0.0
        # Automatic follow-ups run AFTER their step was reported done, sometimes for
        # much longer than the step itself.
        self.followups = False       # those of the last finished step are under way
        self.chain_ran = 0           # follow-ups that ran (not the ones that could not)
        self.chain_current = ""      # the one running now, for people
        self._chain_module = ""      # ... and its module
        self.chain_skipped: Dict[str, int] = {}
        self._chain_seen: set = set()    # skips already counted (they are re-proposed)
        self.sent: Optional[receipt.Now] = None    # what the scan has sent so far
        self._sent_at = 0.0
        self.log: List[dict] = []    # recent events for the console / late subscribers
        self._seq = 0
        self._lock = threading.Lock()
        self._listeners: List[Tuple] = []   # (loop, queue)

    # --- what is going on -------------------------------------------------
    def _open_ended(self) -> bool:
        """In a part of the run nobody can put a number on: follow-ups, or the final
        passes after the last step."""
        return not self.done and (self.followups
                                  or 0 < self.steps_total <= self.steps_done)

    def activity(self) -> str:
        """What the run is busy with. After a step's end that is not the step."""
        if self.done:
            return ""
        if self.followups:
            return f"follow-up checks after {self.current_step}"
        return "finishing up" if self._open_ended() else self.current_step

    @property
    def running_module(self) -> str:
        """The module at work right now (for the resource timeline)."""
        return self._chain_module or self.current_step

    # --- progress / ETA ---------------------------------------------------
    def _progress_fraction(self) -> float:
        # Prefer host progress if a total is known (usually not, for nmap), else
        # a coarse per-step fraction. A step whose follow-ups are still running is
        # not over, and neither is a run that is on its final passes.
        if self.hosts_total > 0:
            return min(self.hosts_done / self.hosts_total, 1.0)
        if self.steps_total > 0:
            over = min(self.steps_done, self.steps_total) - bool(self._open_ended())
            return max(0, over) / self.steps_total
        return 0.0

    def elapsed(self) -> float:
        """Seconds since the scan began; once it has ended, how long it took."""
        return (time.monotonic() if self._ended is None else self._ended) - self._began

    def eta(self) -> dict:
        elapsed = self.elapsed()
        frac = self._progress_fraction()
        if self.done:
            return {"state": "done", "elapsed": int(elapsed), "remaining": 0, "fraction": 1.0}
        if frac <= 0.0 or self.steps_done == 0 or self._open_ended():
            return {"state": "estimating", "elapsed": int(elapsed), "remaining": None,
                    "fraction": frac}
        # honest estimate: total ≈ elapsed / fraction_done; remaining = total − elapsed
        remaining = max(0, int(elapsed / frac - elapsed))
        return {"state": "ok", "elapsed": int(elapsed), "remaining": remaining,
                "fraction": frac}

    def _receipt(self) -> Optional[dict]:
        """What the scan has sent so far. `fresh`: the witness still reports, so that its
        "this second" is the present one."""
        if self.sent is None:
            return None
        return {**asdict(self.sent), "fresh": not self.done
                and time.monotonic() - self._sent_at < _RECEIPT_FRESH}

    def progress(self) -> dict:
        """Everything the live page shows except the console: a few hundred bytes,
        cheap enough to send every few seconds."""
        with self._lock:
            return {
                "run_id": self.run_id, "workflow": self.workflow, "target": self.target,
                "steps_total": self.steps_total, "steps_done": self.steps_done,
                "current_step": self.current_step, "activity": self.activity(),
                "hosts_done": self.hosts_done,
                "hosts_total": self.hosts_total,
                "findings": dict(self.findings), "done": self.done, "error": self.error,
                "saved": self.saved, "disk_full": self.disk_full,
                "stopping": self.stopping and not self.done, "status": self.status,
                "reason": self.reason,
                "stage": ({"n": self.stage, "label": STAGE_LABELS.get(self.stage, ""),
                           "text": self.stage_text} if self.stage else None),
                "steps": [dict(x) for x in self.steps],
                "chain": {"ran": self.chain_ran, "current": self.chain_current,
                          "skipped": {SKIP_LABELS.get(k, k): n
                                      for k, n in self.chain_skipped.items()}},
                "receipt": self._receipt(), "eta": self.eta(), "seq": self._seq,
            }

    def snapshot(self, since: int = 0) -> dict:
        """progress() plus the console lines after `since` (0 = all retained)."""
        out = self.progress()
        with self._lock:
            out["log"] = [e for e in self.log if e.get("seq", 0) > since]
        return out

    # --- listeners (SSE connections) --------------------------------------
    def add_listener(self, loop, queue) -> None:
        with self._lock:
            self._listeners.append((loop, queue))

    def remove_listener(self, loop, queue) -> None:
        with self._lock:
            self._listeners = [(l, q) for (l, q) in self._listeners if q is not queue]

    def _emit(self, event: str, data: dict) -> None:
        """Record an event and push it to every listener (thread-safe). Each
        payload carries a monotonic `_seq` so clients can dedup an event that
        appears both in the initial snapshot log and the live stream."""
        with self._lock:
            self._seq += 1
            seq = self._seq
            entry = {"seq": seq, "event": event, **data}
            if event in _LOGGED:
                self.log.append(entry)
                if len(self.log) > _MAX_LOG:
                    self.log = self.log[-_MAX_LOG:]
            listeners = list(self._listeners)
        payload = {**data, "_seq": seq}
        for loop, queue in listeners:
            try:
                loop.call_soon_threadsafe(queue.put_nowait, (event, payload))
            except Exception:  # noqa: BLE001 — a dead listener must not break others
                pass

    def close_streams(self) -> None:
        """Tell every connected client's stream to end (the service is stopping)."""
        with self._lock:
            listeners = list(self._listeners)
        for loop, queue in listeners:
            try:
                loop.call_soon_threadsafe(queue.put_nowait, ("shutdown", {}))
            except Exception:  # noqa: BLE001 — a dead listener must not break others
                pass

    # --- event + log intake (called from the run worker thread) -----------
    def _step_finished(self, topic: str, data: dict) -> None:
        name = str(data.get("name", "") or "")
        status = str(data.get("status") or topic.split(".", 1)[1])
        seconds = data.get("seconds")
        if not isinstance(seconds, (int, float)):
            seconds = (time.monotonic() - self._step_t0) if self._step_t0 else None
        row = {"module": name, "status": status,
               "reason": str(data.get("reason", "") or "")[:300],
               "seconds": round(seconds, 1) if seconds is not None else None}
        if self.steps and self.steps[-1]["module"] == name \
                and self.steps[-1]["status"] == "running":
            self.steps[-1] = row
        elif len(self.steps) < _MAX_STEPS:
            self.steps.append(row)
        self._step_t0 = 0.0

    def _hosts(self, data: dict) -> Optional[int]:
        """The host count that goes with an event, None for "no news"."""
        if data.get("hosts_up") is not None:
            return int(data["hosts_up"])
        if data.get("assets") is None:
            return None
        return self.host_counter() if self.host_counter else int(data["assets"])

    def on_event(self, topic: str, payload) -> None:
        data = payload if isinstance(payload, dict) else {"value": payload}
        if topic == "receipt":             # every second second: no line, no other counter
            sent = receipt.now(data)
            if sent is None:
                return
            with self._lock:
                self.sent, self._sent_at = sent, time.monotonic()
                shown = self._receipt()
            self._emit(topic, shown)
            return
        hosts = self._hosts(data)          # reads a file: not while holding the lock
        if topic == "trigger_skipped":
            # Counted, not narrated: a deep run skips thousands (dedup, budget).
            group = skip_category(str(data.get("reason") or ""))
            key = (group, data.get("rule"), data.get("module"), str(data.get("target")),
                   data.get("port"))
            with self._lock:
                if key not in self._chain_seen and len(self._chain_seen) < 20000:
                    self._chain_seen.add(key)
                    self.chain_skipped[group] = self.chain_skipped.get(group, 0) + 1
            return
        if topic == "trigger_done":
            # Also counted only; its start already made a console line. One whose
            # module was not available did not run (its reason came as trigger_skipped),
            # which is how the saved stats["chain"]["ran"] counts too.
            with self._lock:
                if data.get("status") != "skipped":
                    self.chain_ran += 1
                self.chain_current = self._chain_module = ""
                self.stage, self.stage_text = 0, ""
            return
        if topic == "run.done" and data.get("status") == "error":
            return            # the engine raises next: finalize() knows if there is a result
        with self._lock:
            if topic == "run.start":
                self.steps_total = int(data.get("steps_total", self.steps_total) or 0)
                if data.get("run_id"):
                    self.run_id = data["run_id"]
            elif topic == "step.start":
                self.current_step = data.get("name", "")
                self._nothing_running()
                self._step_t0 = time.monotonic()
                if len(self.steps) < _MAX_STEPS:
                    self.steps.append({"module": str(self.current_step), "status": "running",
                                       "reason": "", "seconds": None})
            elif topic == "trigger_queued":           # published as the task starts
                self._nothing_running()                # e.g. a stage of the one before
                self.followups = True
                self.chain_current = _chain_task_text(data)
                self._chain_module = str(data.get("module", "") or "")
                data = {**data, "message": "follow-up: " + self.chain_current}
            elif topic in ("step.done", "step.skip", "step.refuse"):
                idx = data.get("index")
                self.steps_done = int(idx) if idx is not None else self.steps_done + 1
                self.stage, self.stage_text = 0, ""
                self._step_finished(topic, data)
                bysev = data.get("findings_by_severity")
                if isinstance(bysev, dict):
                    for s in SEV_ORDER:
                        self.findings[s] = int(bysev.get(s, self.findings[s]) or 0)
                if hosts is not None:
                    self.hosts_done = hosts
            elif topic == "run.done":
                bysev = data.get("findings_by_severity")
                if isinstance(bysev, dict):
                    for s in SEV_ORDER:
                        self.findings[s] = int(bysev.get(s, 0) or 0)
                if hosts is not None:
                    self.hosts_done = hosts
                self.reason = str(data.get("status_reason") or "")[:300]
                self._finish_locked(data.get("status"))
        self._emit(topic, {**data, "snapshot_eta": self.eta()})

    def _nothing_running(self) -> None:
        self.stage, self.stage_text = 0, ""
        self.followups, self.chain_current, self._chain_module = False, "", ""

    def _finish_locked(self, status=None) -> None:
        self.done = True
        if self._ended is None:
            self._ended = time.monotonic()
        self._nothing_running()
        if self.error:
            self.status = "error"
        elif status in ("complete", "stopped", "error"):
            self.status = status
        elif self.status == "running":
            self.status = "stopped" if self.stopping else "complete"

    def on_log(self, name: str, message: str) -> None:
        m = _STAGE_RE.match(message)
        if m:
            with self._lock:
                self.stage, self.stage_text = int(m.group(1)), m.group(2).strip()[:200]
                found = _STAGE_HOSTS_RE.match(self.stage_text) if self.stage == 1 else None
                if found:                  # known now, not only when recon returns
                    self.hosts_done = max(self.hosts_done, int(found.group(1)))
        elif _STAGE_START_RE.match(message):
            with self._lock:
                self.stage, self.stage_text = 1, ""
        self._emit("log", {"logger": name, "message": message})

    def mark_stopping(self) -> None:
        """The operator asked for a stop: say so at once on every open live view,
        long before the running tool has actually been ended."""
        with self._lock:
            if self.stopping or self.done:
                return
            self.stopping = True
        self._emit("run.stopping", {"message": "stop requested - ending the current task"})

    def finalize(self, error: str = "", saved: bool = True, disk_full: bool = False) -> None:
        """Mark done (idempotent) and notify listeners so streams can close. `saved`
        False: it failed before there was a result, so there is no report to open.
        `disk_full`: that is why its last results could not be saved."""
        with self._lock:
            self.saved = self.saved and saved
            self.disk_full = disk_full
            if error and not self.error:
                self.error = error
            self._finish_locked()
        self._emit("run.done", {"run_id": self.run_id, "done": True,
                                "error": self.error, "status": self.status,
                                "findings_by_severity": dict(self.findings)})


# --- log capture: forward sentinel run/orchestrator logs into a LiveRun ----
class _LiveLogHandler(logging.Handler):
    def __init__(self, live: LiveRun) -> None:
        super().__init__(level=logging.INFO)
        self._live = live

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self._live.on_log(record.name, record.getMessage())
        except Exception:  # noqa: BLE001
            pass


def attach_log_capture(live: LiveRun):
    """Stream INFO logs from the run + orchestrator loggers into the live view.
    Returns an opaque handle to pass back to detach_log_capture."""
    handler = _LiveLogHandler(live)
    loggers = [logging.getLogger("sentinel.run"), logging.getLogger("sentinel.orchestrator")]
    for lg in loggers:
        lg.addHandler(handler)
    return (handler, loggers)


def detach_log_capture(handle) -> None:
    if not handle:
        return
    handler, loggers = handle
    for lg in loggers:
        lg.removeHandler(handler)
