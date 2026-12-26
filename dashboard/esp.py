# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Dashboard data for the ESP wireless-sensor panel.

Reads the most recent `blue.esp_sensor` run from the store (status lives on the
ESP Asset's `extra`; detections are its findings) and shapes it for the template.
Pure read — no serial/HTTP here, so rendering never blocks or contends for the
port. All ESP-derived strings are escaped by the autoescaping template.
"""
from __future__ import annotations

from core import esp_link
from core.radio import record
from dashboard import radio_shown
from plugins.blue.esp_sensor import DETECTION_TYPES
from reporting import history


def _is_esp_run(run: dict) -> bool:
    if run.get("workflow") == "esp_monitor":
        return True
    if any((a or {}).get("kind") == "esp_sensor" for a in run.get("assets") or []):
        return True
    return any((f or {}).get("module") == "blue.esp_sensor"
               for f in run.get("findings") or [])


_RUNNING_STATES = {"scanning", "searching", "running", "active", "busy"}


def _live_survey(bridge) -> dict:
    """The latest sweep(s) of the surroundings the bridge heard, for the 2.4 GHz table; {}
    when none. ``only`` is set when they listened to a few channels, not the whole band."""
    occ = esp_link.occupancy(bridge.idle_sweeps())
    if not occ.sweeps:
        return {}
    return {"passes": occ.passes, "band": "",
            "only": {} if occ.full_band else {"mode": occ.mode, "channels": occ.channels},
            "channels": [{"mhz": m, "busy_pct": occ.busy_pct(m), "nearby": esp_link.nearby(m)}
                         for m in occ.busiest(8)]}


def _recorded_survey(run: dict) -> dict:
    """The same from a finished run's ``stats["rf"]``."""
    stats = run.get("stats")
    rf = stats.get("rf") if isinstance(stats, dict) else None
    if not isinstance(rf, dict) or not rf.get("sweep_passes"):
        return {}
    rows = rf.get("busiest_channels")
    return {"passes": rf["sweep_passes"], "band": rf.get("band", ""),
            "channels": [r for r in rows if isinstance(r, dict)][:8]
                        if isinstance(rows, list) else []}


def _bridge_panel(config, bridge, live, home) -> dict:
    """Live panel view-model from the E2 serial bridge (used only while the bridge
    is alive). Shapes bridge data into the SAME keys the template already reads, so
    esp.html renders unchanged. Heartbeat fields win over status_result on overlap
    (mode/channel reflect the detector), with scanner status merged underneath."""
    hb = bridge.latest_status() or {}
    sr = bridge.latest_result("status_result") or {}
    status = {**sr, **hb}                            # heartbeat overrides on conflict
    frames = [d for d in (bridge.recent_detections() or []) if isinstance(d, dict)]
    detections = [{
        "said": said, "level": level,
        "type": d.get("type", ""),
        "severity": d.get("severity", "info"),
        "target": d.get("mac") or d.get("ssid")
                  or (f"ch{d.get('channel')}" if d.get("channel") not in (None, "") else ""),
        "title": d.get("title") or d.get("type", ""),
        "detail": d.get("detail", ""),
        "evidence": d.get("evidence", ""),
        "timestamp": d.get("timestamp", ""),
    } for d, (said, level) in zip(frames, radio_shown.raw(live, frames, home))]
    busy = str(sr.get("state", "")).lower() in _RUNNING_STATES
    return {
        "found": True,
        "run_id": "", "started_at": "", "finished_at": "",
        "workflow": "live", "source": getattr(config, "esp_serial_port", ""),
        "alive": True, "busy": busy, "live": True,
        "status": status, "survey": _live_survey(bridge),
        "detections": detections,
        "detections_count": len(detections),
        "alarms": radio_shown.esp(live),
    }


def esp_panel(config, bridge=None, live=None, home=None) -> dict:
    """Panel view-model. When the serial bridge is live, source it in real time;
    otherwise fall back to the newest ESP run from the store (unchanged). ``live``, ``home``:
    what the radio features show now, and the own network; ``alarms`` is their judgement
    (``radio_shown.esp``), None where nobody has judged."""
    if bridge is not None and bridge.is_alive():
        return _bridge_panel(config, bridge, live, home)
    for run in history.load_all_runs(config):        # newest-first, skips malformed
        if not _is_esp_run(run):
            continue
        findings = run.get("findings") or []
        esp_asset = next((a for a in (run.get("assets") or [])
                          if (a or {}).get("kind") == "esp_sensor"), None)
        extra = (esp_asset.get("extra") if esp_asset else {}) or {}
        busy = any((f or {}).get("type") == "esp_sensor_busy" for f in findings)
        detections = [{
            "type": f.get("type", ""),
            "severity": f.get("severity", "info"),
            "target": f.get("target", ""),
            "title": f.get("title", ""),
            "detail": f.get("detail", ""),
            "evidence": f.get("evidence", ""),
            "timestamp": f.get("timestamp", ""),
        } for f in findings if f.get("type") in DETECTION_TYPES]
        return {
            "found": True,
            "run_id": run.get("run_id", ""),
            "started_at": run.get("started_at", ""),
            "finished_at": run.get("finished_at", ""),
            "workflow": run.get("workflow", ""),
            "source": (esp_asset.get("ip", "") if esp_asset else "") or extra.get("source", ""),
            "alive": bool(extra.get("alive")),
            "busy": busy or bool(extra.get("busy")),
            "status": extra, "survey": _recorded_survey(run),
            "detections": detections,
            "detections_count": len(detections),
            "alarms": radio_shown.esp(None, record.of(run)),
        }
    return {"found": False, "detections": [], "detections_count": 0,
            "status": {}, "alive": False, "busy": False}
