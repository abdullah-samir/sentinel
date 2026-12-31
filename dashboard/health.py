# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the Health page shows, in words: the appliance's meters and its services.

Pure except for ``services``, which asks systemd about the hotspot services through
``provisioning_discovery``. Whatever cannot be read is "unknown"; nothing here raises.
"""
from __future__ import annotations

from typing import Iterable, List, Optional

from core.radio import heat

_THROTTLE_C = 80          # from here the Pi's processor slows itself down
_WARM_C = 70


def _pct(part, whole) -> Optional[float]:
    try:
        return max(0.0, min(100.0, 100.0 * float(part) / float(whole)))
    except (TypeError, ValueError, ZeroDivisionError):
        return None


def _gb(n) -> str:
    return f"{n / 1e9:.1f} GB"


def _meter(pct: Optional[float], value: str, note: str, warn: bool = False,
           bad: bool = False) -> dict:
    return {"pct": round(pct or 0), "value": value, "note": note,
            "level": "bad" if bad else "warn" if warn else "ok"}


def meters(res: dict, warmth: Optional[dict] = None) -> dict:
    """``core.resources.read_resources`` as four meters: how full, and what that means. A fifth,
    ``board``, only while the sensor board tells its temperature (``radio_shown.warmth``)."""
    res = res if isinstance(res, dict) else {}
    unknown = _meter(None, "unknown", "cannot be read")
    out = dict.fromkeys(("cpu", "temp", "mem", "disk"), unknown)

    cpu = _pct(res.get("cpu_percent"), 100)
    if cpu is not None:
        out["cpu"] = _meter(cpu, f"{cpu:.0f}%", "of all "
                            f"{res.get('cpu_count') or ''} cores in use".replace("  ", " "),
                            warn=cpu >= 90)
    temp = res.get("temp_c")
    if isinstance(temp, (int, float)):
        out["temp"] = _meter(_pct(temp, _THROTTLE_C + 5), f"{temp:.0f} °C",
                             "so hot that the Pi slows down" if temp >= _THROTTLE_C else
                             "warm, still fine" if temp >= _WARM_C else "normal",
                             warn=temp >= _WARM_C, bad=temp >= _THROTTLE_C)
    used = _pct(res.get("mem_used"), res.get("mem_total"))
    if used is not None:
        out["mem"] = _meter(used, f"{used:.0f}%",
                            f"{_gb(res['mem_total'] - res['mem_used'])} of "
                            f"{_gb(res['mem_total'])} free", warn=used >= 85, bad=used >= 95)
    used = _pct(res.get("disk_used"), res.get("disk_total"))
    if used is not None:
        free = res["disk_total"] - res["disk_used"]
        out["disk"] = _meter(used, f"{used:.0f}%", f"{_gb(free)} of "
                             f"{_gb(res['disk_total'])} free",
                             warn=used >= 85, bad=free < 1e9)
    if warmth:
        hot = warmth["level"] == "hot"
        out["board"] = _meter(_pct(warmth["c"], heat.HOT + 5), warmth["text"],
                              "too hot: give the box more air" if hot else
                              "warm, still fine" if warmth["level"] == "warm" else "normal",
                              warn=warmth["level"] == "warm", bad=hot)
    return out


PANEL, UPDATES = "sentinel-panel.service", "sentinel-feeds.timer"
WITNESS = "sentinel-witness.socket"
UNITS = (PANEL, UPDATES, WITNESS)


def _extras(units: dict) -> List[dict]:
    """The services an owner may install or leave out. One that is installed but does
    not run is a problem; one that is not installed is a choice."""
    said = {PANEL: ("Front panel", "running",
                    "The screen and the buttons stay off until this service is installed."),
            UPDATES: ("Daily data update", "on",
                      "Old vulnerability data is replaced only when somebody asks for it."),
            WITNESS: ("Scan witness", "ready",
                      "Scans work as usual, but no report says what the scan has sent.")}
    rows = []
    for unit, (name, works, without) in said.items():
        st = units.get(unit) if isinstance(units.get(unit), dict) else None
        label, level, note = "unknown", "", ""
        if st and st.get("active"):
            label, level = works, "ok"
        elif st and st.get("installed"):
            label, level, note = "installed, but not running", "warn", f"See: systemctl status {unit}"
        elif st:
            label, note = "not installed", without
        rows.append({"name": name, "label": label, "level": level, "notes": [note] if note else []})
    return rows


_TUNNEL = {
    True: ("on", "ok", "A tunnel is running: whoever has its address can open the sign-in page "
                       "from the internet."),
    False: ("off", "", "No tunnel is running, so there is no public address."),
    None: ("unknown", "", "A tunnel may be starting, or its state could not be read."),
}


def services(tunnel: Optional[bool], hotspots: dict, units: Optional[dict] = None,
             radio: Iterable[dict] = (), lan: Optional[dict] = None) -> List[dict]:
    """The programs that run beside a scan. `hotspots` is ``provisioning_discovery.
    service_status``, `units` its ``unit_states(UNITS)``, `radio`
    ``radio_shown.services``, `lan` ``lan.Lan.words()``, None when the dashboard is not
    offered in the local network. Something switched off on purpose is no problem, so it
    has no level."""
    hotspots = hotspots if isinstance(hotspots, dict) else {}
    label, level, note = _TUNNEL.get(tunnel, _TUNNEL[None])
    ways = [lan["note"]] if lan else [] if tunnel is not False else [
        "Unless it was started for another address, it answers on the Pi itself only. Other ways "
        "in are a hotspot, an SSH connection, or your network (deploy/README.md)."]
    rows = [{"name": "Dashboard", "label": "running", "level": lan["level"] if lan else "ok",
             "notes": ways},
            {"name": "Public address (tunnel)", "label": label, "level": level, "notes": [note]}]
    for key, name in (("provisioning", "Wi-Fi set-up hotspot"), ("mgmt", "Management hotspot")):
        st = hotspots.get(key) if isinstance(hotspots.get(key), dict) else {}
        level = str(st.get("level") or "")
        label = str(st.get("label") or "unknown").lower()
        rows.append({"name": name,
                     "label": f"{label} on {st['iface']}" if st.get("iface") else label,
                     "level": level if level in ("ok", "warn") else "",
                     "notes": [str(n) for n in st.get("notes") or []]})
    return rows + _extras(units if isinstance(units, dict) else {}) + list(radio)
