"""Record a run's resource usage over time, tagged with the module running at each
moment, so the finished report can draw a module-coloured timeline.

A lightweight daemon thread samples core.resources.read_resources() every few
seconds while the run executes and remembers the module at work at each tick (that of
an automatic follow-up while one runs, else ``live.current_step``).
On stop it writes ``<run_id>.resources.json`` next to the console/launch files.
Everything here is best-effort: a sampling or write failure must never disturb a
run (the report just omits the graph)."""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path

from core.radio import client, protocol
from core.resources import read_resources
from dashboard.manage import safe_path

log = logging.getLogger("sentinel.dashboard.sampler")


class ResourceSampler:
    def __init__(self, live, config, run_id: str, interval: float = 3.0) -> None:
        self.live = live
        self.config = config
        self.run_id = run_id
        self.interval = max(1.0, float(interval))
        self._stop = threading.Event()
        self._thread: "threading.Thread | None" = None
        self._samples: list = []
        self._t0 = time.monotonic()

    # --- lifecycle --------------------------------------------------------
    def start(self) -> None:
        if self._thread is not None:
            return
        self._t0 = time.monotonic()
        self._thread = threading.Thread(target=self._loop, name=f"res-{self.run_id}",
                                        daemon=True)
        self._thread.start()

    def stop_and_save(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=self.interval + 1.0)
        try:
            self._write()
        except Exception as e:  # noqa: BLE001 — never fail a run over telemetry
            log.warning("run %s: resource-sample persist failed: %s", self.run_id, e)

    # --- sampling ---------------------------------------------------------
    def _loop(self) -> None:
        # Sample immediately, then every `interval` until stopped (wait() returns
        # True on stop, so the loop exits promptly at run end).
        while not self._stop.is_set():
            self._sample()
            if self._stop.wait(self.interval):
                break

    def _sample(self) -> None:
        try:
            r = read_resources(cpu_interval=0.1)
        except Exception as e:  # noqa: BLE001
            log.debug("resource sample failed: %s", e)
            return
        step = (getattr(self.live, "running_module", "")
                or getattr(self.live, "current_step", "") or "")
        self._samples.append({
            "t": round(time.monotonic() - self._t0, 1),
            "step": step,
            "cpu": r.get("cpu_percent"),
            "temp": r.get("temp_c"),
            "mem": r.get("mem_percent"),
            "load": r.get("load1"),
            **self._board(),
        })

    def _board(self) -> dict:
        """The temperature of the sensor board's chip. Nothing when it is not known, so that a
        run without it looks as it always did."""
        live = client.live(self.config)
        temp = protocol.degrees(live.board.get("temp")) if live.fresh else None
        return {} if temp is None else {"board": temp}

    # --- persistence ------------------------------------------------------
    def _write(self) -> None:
        if len(self._samples) < 2:
            return  # not worth a graph
        payload = {
            "run_id": self.run_id,
            "interval_s": self.interval,
            "duration_s": self._samples[-1]["t"],
            "cpu_count": os.cpu_count(),
            "samples": self._samples,
        }
        p = safe_path(self.config.reports_dir, f"{self.run_id}.resources.json")
        Path(self.config.reports_dir).mkdir(parents=True, exist_ok=True)
        tmp = Path(str(p) + ".tmp")
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(tmp, p)
