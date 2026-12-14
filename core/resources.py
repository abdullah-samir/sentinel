# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Appliance resource snapshot (CPU / memory / temperature / load / disk).

Pure stdlib — reads /proc and /sys, so it works on the Pi without psutil. Used by
the dashboard to show live resource pressure WHILE a scan runs (a battery-powered
Pi 4 can throttle or brown out under a heavy full_spectrum run, so this surfaces
CPU load, RAM, and SoC temperature as they climb). Never raises: a field it can't
read comes back as None.
"""
from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Dict, Optional


def _read(path: str) -> Optional[str]:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return None


def _meminfo() -> Dict[str, Optional[int]]:
    txt = _read("/proc/meminfo") or ""
    vals: Dict[str, int] = {}
    for line in txt.splitlines():
        parts = line.split(":")
        if len(parts) == 2:
            kb = parts[1].strip().split()
            if kb and kb[0].isdigit():
                vals[parts[0]] = int(kb[0]) * 1024          # kB -> bytes
    total = vals.get("MemTotal")
    avail = vals.get("MemAvailable")
    used = (total - avail) if (total is not None and avail is not None) else None
    pct = round(used / total * 100, 1) if (used is not None and total) else None
    return {"mem_total": total, "mem_available": avail, "mem_used": used,
            "mem_percent": pct}


def _loadavg() -> Dict[str, Optional[float]]:
    txt = _read("/proc/loadavg") or ""
    parts = txt.split()
    try:
        return {"load1": float(parts[0]), "load5": float(parts[1]),
                "load15": float(parts[2])}
    except (IndexError, ValueError):
        return {"load1": None, "load5": None, "load15": None}


def _cpu_times() -> Optional[tuple]:
    txt = _read("/proc/stat") or ""
    for line in txt.splitlines():
        if line.startswith("cpu "):
            nums = [int(x) for x in line.split()[1:] if x.isdigit()]
            if len(nums) >= 4:
                idle = nums[3] + (nums[4] if len(nums) > 4 else 0)   # idle + iowait
                total = sum(nums)
                return (idle, total)
    return None


def _cpu_percent(interval: float = 0.15) -> Optional[float]:
    a = _cpu_times()
    if a is None:
        return None
    time.sleep(max(0.0, interval))
    b = _cpu_times()
    if b is None:
        return None
    idle_d = b[0] - a[0]
    total_d = b[1] - a[1]
    if total_d <= 0:
        return None
    return round((1.0 - idle_d / total_d) * 100, 1)


def _temp_c() -> Optional[float]:
    # SoC temperature in millidegrees C (no subprocess / vcgencmd needed).
    raw = _read("/sys/class/thermal/thermal_zone0/temp")
    if raw is None:
        return None
    try:
        return round(int(raw.strip()) / 1000.0, 1)
    except ValueError:
        return None


def _disk(path: str) -> Dict[str, Optional[float]]:
    try:
        st = os.statvfs(path)
        total = st.f_blocks * st.f_frsize
        free = st.f_bavail * st.f_frsize
        used = total - free
        pct = round(used / total * 100, 1) if total else None
        return {"disk_total": total, "disk_used": used, "disk_percent": pct}
    except Exception:  # noqa: BLE001
        return {"disk_total": None, "disk_used": None, "disk_percent": None}


def read_resources(*, root: str = "/", cpu_interval: float = 0.15) -> Dict[str, object]:
    """One resource snapshot. `cpu_interval` is the CPU%% sampling window (a short
    blocking sleep); pass 0 to skip the second sample (CPU%% then None)."""
    out: Dict[str, object] = {
        "cpu_percent": _cpu_percent(cpu_interval) if cpu_interval else None,
        "cpu_count": os.cpu_count(),
        "temp_c": _temp_c(),
    }
    out.update(_meminfo())
    out.update(_loadavg())
    out.update(_disk(root))
    return out
