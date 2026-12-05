# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Readiness probes + appliance health (Scan Engine L2).

The launcher's plan preview must say, honestly and per module, "can this
actually run right now?" — not the always-True ``is_available`` that the v4
modules return (they gate inside ``run()`` to keep triggered runs byte-identical).
This module runs the REAL runtime check for each module (binary present, cache/
templates/ruleset present, capture capability, a free monitor adapter, a serial
port), reusing the SAME helpers the modules themselves use — never reinventing
the detection.

It also reports appliance health: free disk, free memory, dashboard/tunnel
service state, and the data-dates of the offline caches (vuln, nuclei templates,
Suricata ruleset). Pure read-only — no scan, capture, probe or network call.

Every host-dependent primitive is a module-level function so tests monkeypatch
it deterministically (available / missing / adapter-busy) without touching the
real host.
"""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from shutil import which
from typing import Callable, Dict, Optional, Tuple

from core.caps import has_cap_net_raw, no_new_privs

log = logging.getLogger("sentinel.readiness")


@dataclass
class ProbeResult:
    key: str
    ok: bool
    reason: str = ""          # "" when ok, else the most specific skip reason
    detail: str = ""          # optional extra (path / version / data date)

    def as_dict(self) -> dict:
        return {"key": self.key, "ok": self.ok, "reason": self.reason,
                "detail": self.detail}


# --- host primitives (monkeypatched in tests) -------------------------------
def _euid() -> int:
    return os.geteuid()


def _which(path: str) -> Optional[str]:
    return which(path)


def _is_file(path: str) -> bool:
    try:
        return bool(path) and Path(path).is_file() and Path(path).stat().st_size > 0
    except OSError:
        return False


def _service_active(name: str) -> Optional[bool]:
    """True/False from `systemctl is-active <name>`, or None if systemctl is
    absent / unknown. Best-effort — never raises."""
    if _which("systemctl") is None:
        return None
    try:
        p = subprocess.run(["systemctl", "is-active", name], capture_output=True,
                           text=True, timeout=5, check=False)
        out = (p.stdout or "").strip()
        if out == "active":
            return True
        if out in ("inactive", "failed", "unknown", "activating", "deactivating"):
            return False
        return None
    except Exception:  # noqa: BLE001
        return None


def _free_disk_bytes(root) -> Optional[int]:
    try:
        return shutil.disk_usage(str(root)).free
    except Exception:  # noqa: BLE001
        return None


def _free_mem_bytes() -> Optional[int]:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) * 1024
    except Exception:  # noqa: BLE001
        return None
    return None


# --- path resolution (mirrors the modules' own _bin) ------------------------
def _bin(config, attr: str, default: str) -> str:
    return (getattr(config, attr, "") or default).strip() or default


def _resolve_under_root(config, path: str) -> Path:
    p = Path(path)
    return p if p.is_absolute() else (Path(config.root) / p)


# --- capture-permission helper (same logic the capture modules use) ---------
def _capture_permitted(binary_path: str, tool: str) -> Tuple[bool, str]:
    """Root, or cap_net_raw on the resolved binary with NoNewPrivileges off."""
    if _euid() == 0:
        return (True, "")
    resolved = _which(binary_path) or binary_path
    if has_cap_net_raw(resolved):
        if no_new_privs():
            return (False, f"cap_net_raw set but NoNewPrivileges blocks it — remove "
                           f"NoNewPrivileges from the service unit, or run with a pcap or as root")
        return (True, "")
    return (False, f"needs root or cap_net_raw on the {tool} binary "
                   f"(use a pcap, or `setcap cap_net_raw,cap_net_admin+eip` the binary)")


# --- individual module probes -----------------------------------------------
def _probe_binary(name: str, config, attr: str, default: str,
                  label: str) -> ProbeResult:
    binp = _bin(config, attr, default)
    found = _which(binp)
    if found is None:
        return ProbeResult(name, False, f"{label} not installed")
    return ProbeResult(name, True, "", found)


def _probe_recon(name, config):
    return _probe_binary(name, config, "nmap_path", "nmap", "nmap")


def _probe_nse(name, config):
    return _probe_binary(name, config, "nmap_path", "nmap", "nmap")


def _probe_detect(name, config):
    # Pure read-only analyzer over discovered services — always operational.
    return ProbeResult(name, True, "")


def _probe_vuln_match(name, config):
    from core.vuln import open_db
    db = open_db(_resolve_under_root(config, getattr(config, "vuln_db_path", "")))
    if db is None:
        return ProbeResult(name, False, "no local vulnerability database — run `sentinel vuln-sync`")
    try:
        empty = db.is_empty()
        date = ""
        try:
            date = (db.meta().get("nvd", {}) or {}).get("data_date", "")
        except Exception:  # noqa: BLE001
            date = ""
    finally:
        db.close()
    if empty:
        return ProbeResult(name, False, "vulnerability database is empty — run `sentinel vuln-sync`")
    return ProbeResult(name, True, "", f"NVD {date}" if date else "")


def _probe_vhost(name, config):
    return _probe_binary(name, config, "httpx_path", "httpx", "httpx")


def _probe_cve_verify(name, config):
    from core.projectdiscovery import templates_present
    nb = _bin(config, "nuclei_path", "nuclei")
    if _which(nb) is None:
        return ProbeResult(name, False, "nuclei not installed")
    if not templates_present(config):
        return ProbeResult(name, False,
                           "no nuclei templates cached — run `sentinel pd-update` out-of-band")
    return ProbeResult(name, True, "")


def _probe_pd_scan(name, config):
    from core.projectdiscovery import templates_present
    if not bool(getattr(config, "pd_enabled", True)):
        return ProbeResult(name, False, "pd_scan disabled (pd_enabled=false)")
    for attr, tool in (("httpx_path", "httpx"), ("nuclei_path", "nuclei")):
        if _which(_bin(config, attr, tool)) is None:
            return ProbeResult(name, False, f"{tool} not installed")
    if not templates_present(config):
        return ProbeResult(name, False,
                           "no nuclei templates cached — run `sentinel pd-update` out-of-band")
    return ProbeResult(name, True, "")


def _probe_device_enrich(name, config):
    oui = getattr(config, "oui_db_path", "") or ""
    if not _is_file(oui):
        return ProbeResult(name, False, "no OUI database (set oui_db_path) — vendor lookup unavailable")
    return ProbeResult(name, True, "", oui)


def _probe_passive_intel(name, config):
    binp = _bin(config, "zeek_path", "zeek")
    if _which(binp) is None:
        return ProbeResult(name, False, "zeek not installed")
    ok, reason = _capture_permitted(binp, "zeek")
    return ProbeResult(name, ok, reason)


def _probe_ids_monitor(name, config):
    from core.suricata import ruleset_meta, ruleset_present
    binp = _bin(config, "suricata_path", "suricata")
    if _which(binp) is None:
        return ProbeResult(name, False, "suricata not installed")
    if not ruleset_present(config):
        return ProbeResult(name, False, "ruleset missing — run `sentinel ids-update`")
    ok, reason = _capture_permitted(binp, "suricata")
    date = ""
    try:
        date = (ruleset_meta(config) or {}).get("data_date", "")
    except Exception:  # noqa: BLE001
        date = ""
    return ProbeResult(name, ok, reason, date)


def _probe_kismet(name, config):
    from plugins.blue.kismet_monitor import detect_adapter
    binp = _bin(config, "kismet_path", "kismet")
    if _which(binp) is None:
        return ProbeResult(name, False, "kismet not installed")
    try:
        adapter = detect_adapter(config)
    except Exception:  # noqa: BLE001
        adapter = None
    if not adapter:
        return ProbeResult(name, False, "no free monitor-capable adapter (point-in-time)")
    return ProbeResult(name, True, "", adapter)


def _probe_wifi_scan(name, config):
    from plugins.blue.kismet_monitor import detect_adapter
    try:
        adapter = detect_adapter(config)
    except Exception:  # noqa: BLE001
        adapter = None
    if not adapter:
        return ProbeResult(name, False, "no free monitor-capable adapter (point-in-time)")
    return ProbeResult(name, True, "", adapter)


def _probe_esp(name, config):
    url = (getattr(config, "esp_url", "") or "").strip()
    if url:
        return ProbeResult(name, True, "", url)
    port = (getattr(config, "esp_serial_port", "") or "").strip()
    if port and Path(port).exists():
        return ProbeResult(name, True, "", port)
    return ProbeResult(name, False, "no ESP sensor (serial port absent and esp_url unset)")


def _probe_capture(name, config):
    tb = "tshark"
    if _which(tb) is None:
        return ProbeResult(name, False, "tshark not installed")
    if _euid() == 0:
        return ProbeResult(name, True, "")
    # dumpcap carries the capture capability on a normal install
    dumpcap = _which("dumpcap") or "dumpcap"
    if has_cap_net_raw(dumpcap) and not no_new_privs():
        return ProbeResult(name, True, "")
    if _in_group("wireshark"):
        return ProbeResult(name, True, "")
    return ProbeResult(name, False, "needs root, the wireshark group, or cap_net_raw on dumpcap")


def _in_group(group: str) -> bool:
    try:
        import grp
        gid_members = grp.getgrnam(group)
        if os.getgid() == gid_members.gr_gid:
            return True
        user = os.environ.get("USER") or ""
        return user in gid_members.gr_mem
    except Exception:  # noqa: BLE001
        return False


# module name -> real probe
_PROBES: Dict[str, Callable] = {
    "red.recon_nmap": _probe_recon,
    "red.nse_enum": _probe_nse,
    "red.detect": _probe_detect,
    "blue.vuln_match": _probe_vuln_match,
    "red.vhost_enum": _probe_vhost,
    "red.cve_verify": _probe_cve_verify,
    "red.pd_scan": _probe_pd_scan,
    "blue.device_enrich": _probe_device_enrich,
    "blue.passive_intel": _probe_passive_intel,
    "blue.ids_monitor": _probe_ids_monitor,
    "blue.kismet_monitor": _probe_kismet,
    "red.wifi_scan": _probe_wifi_scan,
    "blue.esp_sensor": _probe_esp,
    "blue.capture_tshark": _probe_capture,
}


def probe_module(config, module: str) -> ProbeResult:
    """Run the REAL runtime readiness check for one module. A module with no
    registered probe is treated as operational (nothing external to miss)."""
    fn = _PROBES.get(module)
    if fn is None:
        return ProbeResult(module, True, "")
    try:
        return fn(module, config)
    except Exception as e:  # noqa: BLE001 — a probe must never break the UI
        log.warning("readiness probe for %s failed: %s", module, e)
        return ProbeResult(module, True, "")   # degrade to "assume runnable"


def all_module_readiness(config) -> Dict[str, ProbeResult]:
    return {m: probe_module(config, m) for m in sorted(_PROBES)}


def readiness_probe(config) -> Callable[[str], Tuple[bool, str]]:
    """Adapter for core.goals.resolve_plan: module name -> (ok, reason)."""
    def _p(module: str) -> Tuple[bool, str]:
        r = probe_module(config, module)
        return (r.ok, r.reason)
    return _p


# --- appliance health -------------------------------------------------------
def _cache_dates(config) -> dict:
    out: dict = {}
    try:
        from core.vuln import open_db
        db = open_db(_resolve_under_root(config, getattr(config, "vuln_db_path", "")))
        if db is not None:
            try:
                meta = db.meta() or {}
                out["vuln"] = {k: (meta.get(k, {}) or {}).get("data_date", "")
                               for k in ("nvd", "epss", "kev")}
            finally:
                db.close()
    except Exception:  # noqa: BLE001
        pass
    try:
        from core.suricata import ruleset_meta
        m = ruleset_meta(config) or {}
        if m:
            out["suricata_ruleset"] = m.get("data_date", "")
    except Exception:  # noqa: BLE001
        pass
    try:
        from core.projectdiscovery import templates_dir
        td = templates_dir(config)
        out["nuclei_templates"] = td.exists()
    except Exception:  # noqa: BLE001
        pass
    return out


def system_health(config, *, tunnel_service: str = "sentinel-tunnel.service") -> dict:
    """Appliance health for the UI health strip. Read-only, never raises."""
    free_disk = _free_disk_bytes(config.root)
    free_mem = _free_mem_bytes()
    return {
        "free_disk_bytes": free_disk,
        "free_mem_bytes": free_mem,
        "dashboard_active": True,                 # we are serving this response
        "tunnel_active": _service_active(tunnel_service),
        "caches": _cache_dates(config),
    }
