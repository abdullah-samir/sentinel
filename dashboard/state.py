# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Single-active-run guard + live-run state for dashboard-triggered scans.

Only one scan may run at a time (capture/recon contend for interfaces/sockets).
This object also holds the current LiveRun so both the SSE stream and a plain
page refresh reflect the same progress.
"""
from __future__ import annotations

import threading
from typing import Dict, Optional, Union

from core.schema import NO_TIME, run_order
from dashboard.live import LiveRun


class RunState:
    def __init__(self, lock=None) -> None:
        # A re-entrant lock lets the scheduler hold it while calling try_start
        # (check-and-set). The SAME lock object is shared with the Scheduler so
        # "is a run active? -> start it" is atomic across web + scheduler.
        self._lock = lock or threading.RLock()
        self._active = False
        self._live: Optional[LiveRun] = None     # current or most-recent run
        # Asked to stop: by the operator (True), or the text of what else is ending the run.
        self._stop_requested: Union[bool, str] = False
        # run id -> {why, disk_full}: why its end could not be saved. Its file cannot tell.
        self.not_saved: Dict[str, dict] = {}

    @property
    def lock(self):
        return self._lock

    def try_start(self, workflow: str, target: str,
                  run_id: Optional[str] = None) -> Optional[LiveRun]:
        """Atomically claim the single run slot and start tracking a LiveRun.
        Returns the new LiveRun, or None if a scan is already active."""
        with self._lock:
            if self._active:
                return None
            self._active = True
            self._stop_requested = False          # fresh run clears any stale stop
            self._live = LiveRun(run_id or "pending", workflow, target)
            return self._live

    def finish(self) -> None:
        """Free the run slot. The LiveRun is kept (now done) so a refresh still
        shows the completed state + report link."""
        with self._lock:
            self._active = False
            self._stop_requested = False

    def request_stop(self, cause: str = "") -> bool:
        """Ask the active run to stop (cooperative: the orchestrator checks this
        between steps). ``cause``: what is ending it, when that is not the operator.
        Returns True if a run was active to stop."""
        with self._lock:
            if not self._active:
                return False
            self._stop_requested = cause or self._stop_requested or True
            return True

    def stop_requested(self) -> bool:
        return bool(self.stop_signal())

    def stop_signal(self) -> Union[bool, str]:
        """The same for the engine, which puts a cause into the run's record."""
        with self._lock:
            return self._stop_requested

    def reset_stale(self) -> None:
        """Clear a stale 'run in progress' flag at startup (no run is actually
        running in a freshly-started process)."""
        with self._lock:
            self._active = False
            self._stop_requested = False

    def is_active(self) -> bool:
        with self._lock:
            return self._active

    def current(self) -> Optional[dict]:
        with self._lock:
            if not self._active or self._live is None:
                return None
            return {"workflow": self._live.workflow, "target": self._live.target,
                    "run_id": self._live.run_id, "started_at": self._live.started_at,
                    "elapsed": round(self._live.elapsed(), 1)}

    def live(self) -> Optional[LiveRun]:
        with self._lock:
            return self._live


def is_running(run: dict, active: Optional[dict]) -> bool:
    """Is `run`, a result or its line in a list, the one that the running scan writes?
    `active` describes that scan, whoever started it (None: nothing is running). Every scan
    names its result; without that name it is one without an end that began after the scan."""
    if not active:
        return False
    named = active.get("result_id") or active.get("run_id")
    if named:
        return run.get("run_id") == named
    return not run.get("finished_at") \
        and NO_TIME < float(active.get("started_at") or 0) <= run_order(run)[0]
