# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What kind of record a finding is, and how many findings of each severity a scan has.

One rule for every place that shows such a number: the report, the lists of scans, the
front panel and the live page. It works on findings as they are saved (dicts).
"""
from __future__ import annotations

from typing import Dict, List

from core.schema import SEVERITY_RANK

# The engine's own notes: what it did, skipped or could not do. Information about the
# SCAN, not about the network's security.
NOTICE_TYPES = frozenset({
    "skipped", "refused", "module_status", "module_error", "scan_timeout",
    "capture_error", "capture_issue", "esp_sensor_busy", "alert_sent",
    "host_discovery", "known_host_silent", "known_host_moved", "host_unconfirmed",
    "host_late", "scan_side_effect",
    "esp_radio_fault", "esp_detections_truncated",
    "radio_hearing", "radio_guard_gap", "radio_missing_in_scan", "radio_weak_spot",
})
_WIRELESS_TYPES = frozenset({
    "wireless_alert", "deauth_flood_src", "deauth_flood_aggregate", "beacon_flood",
    "beacon_ssid_spam", "evil_twin", "open_wifi",
})
_WIRELESS_MODULES = frozenset({"red.wifi_scan", "blue.kismet_monitor", "blue.esp_sensor"})
# "radio": the features of core/radio. Like all of these it is about the air, and only counts
# for this network with the tag "own_network" or "asset:<ip>".
_WIRELESS_TAGS = frozenset({"wireless", "wifi", "wifi_ap", "radio"})


def _list(v) -> list:
    return list(v) if isinstance(v, (list, tuple, set)) else []


def finding_tags(f) -> List[str]:
    """Its tags in lower case ([] when the record is damaged)."""
    return [str(t).lower() for t in _list(f.get("tags"))] if isinstance(f, dict) else []


def is_chain_finding(f) -> bool:
    return isinstance(f, dict) and "chain" in _list(f.get("tags"))


def finding_class(f) -> str:
    """``"notice"`` | ``"change"`` | ``"wireless"`` | ``"security"``.

    An unknown type is "security": a new module's findings stay visible and graded
    without an edit here."""
    if not isinstance(f, dict):
        return "security"
    ftype = str(f.get("type", "")).lower()
    if ftype.startswith("change_"):
        return "change"
    if ftype in NOTICE_TYPES:
        return "notice"
    if ftype == "nse_info" and str(f.get("detail", "")).lstrip().startswith("ERROR:"):
        return "notice"                    # a script that failed to run found nothing
    if is_chain_finding(f):
        return "security"
    if (ftype in _WIRELESS_TYPES or ftype.startswith("wifi_")
            or str(f.get("module", "")) in _WIRELESS_MODULES
            or _WIRELESS_TAGS & set(finding_tags(f))):
        return "wireless"
    return "security"


def is_about_this_network(f) -> bool:
    """What the engine notes about the scan itself, what changed since the last one and
    other people's Wi-Fi are saved as findings too, but are none about this network. A
    finding about the radio of a scanned host (tag ``asset:<ip>``) is, and is graded there."""
    kind = finding_class(f)
    return kind == "security" or (kind == "wireless" and any(
        t == "own_network" or t.startswith("asset:") for t in finding_tags(f)))


def severity_counts(findings) -> Dict[str, int]:
    """How many findings about this network of each severity a scan has."""
    out = {s: 0 for s in reversed(SEVERITY_RANK)}
    for f in _list(findings):
        if isinstance(f, dict) and is_about_this_network(f):
            sev = str(f.get("severity") or "info").strip().lower()
            out[sev if sev in out else "info"] += 1
    return out
