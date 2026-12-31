# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Full scan launcher: surface EVERY existing per-run option as a form field,
validate it, and build a per-run Config (never mutating global config/core).

Options map 1:1 to Config fields the orchestrator/modules already read. No new
scan behavior is introduced here — this only exposes what already exists.
"""
from __future__ import annotations

import dataclasses
import json
import logging
import re
from typing import List, Optional, Tuple

from core import bands, listening, registry
from core.enrichment import (ALL_CATEGORIES, NSE_CATEGORY_CHOICES, PROFILES,
                             RETIRED_CATEGORIES, option_notes, profile_wants_fingerprint,
                             profile_wants_thorough_discovery,
                             profile_wants_wide_ports, resolve_options, step_switched_off)
from core.gating import offensive_gate_ok
from core.scope import parse_scope
from core.workflows import depth_for, load_workflows, steps_for
from dashboard.manage import safe_path, valid_run_id

log = logging.getLogger("sentinel.dashboard.launcher")

# A setting that keeps its configured value unless it is chosen here. As a checkbox,
# "unticked" would look the same as "not submitted", so "off" could never be told apart
# from "leave it alone". `_resolve` rewrites the first label when the setting is off.
_DEFAULT_ON_OFF = [("", "Default (on)"), ("on", "On"), ("off", "Off")]

# Both Wi-Fi steps listen on the same bands: one choice, shown once in a workflow with both.
_WIFI_BANDS = {
    "key": "wifi_bands", "label": "Wi-Fi bands", "kind": "choice", "default": "",
    "choices": [("", "2.4 and 5 GHz"), ("2.4", "Only 2.4 GHz"), ("5", "Only 5 GHz")],
    "help": "With an adapter for each band both are heard at the same time. One that hears both "
            "takes turns. A band without an adapter that can listen is only searched for "
            "networks."}

# Per-module option groups. `key` is the form field and the Config attribute.
# kind: bool|int|choice|text. The one scan-scope control is `nmap_preset`; the
# Advanced per-field controls below it (-sV, top-ports, technique) override it.
OPTION_GROUPS = {
    "red.recon_nmap": [
        {"key": "nmap_preset", "label": "Nmap scan scope", "kind": "choice", "default": "",
         "group": "Preset", "impact": "varies",
         "choices": [("", "Auto — sizes to target (fields below override)"),
                     ("quick", "Quick (top-100, no version)"),
                     ("standard", "Standard (top-1000 + versions)"),
                     ("thorough", "Thorough (+ more scripts, higher intensity)"),
                     ("deep", "Deep — all 65535 ports")],
         "help": "The one scan-scope control. Auto picks fast for a /24+ and full "
                 "for a single host; the Advanced fields below override it per field."},
        # --- host discovery (core.hostdisc: how stage 1 decides which hosts exist) ---
        # `tolerant`: a bad value never refuses the launch. It falls back to the configured
        # one; only a number above the maximum is lowered to it.
        {"key": "nmap_discovery_plan", "label": "Discovery plan", "kind": "choice",
         "default": "", "group": "Host discovery", "impact": "more rounds → slower start",
         "tolerant": True,
         "choices": [("", "Auto (follows scan depth)"),
                     ("quick", "Quick — faster sweeps, usually within a minute"),
                     ("standard", "Standard — slower sweeps miss less, usually within 2 minutes"),
                     ("thorough", "Thorough — slowest, three rounds or more, usually within "
                                  "5 minutes"),
                     ("classic", "Classic — the old single nmap ping pass")],
         "help": "How hard the scan looks for hosts before it scans ports. One sweep "
                 "misses hosts on Wi-Fi, so every plan except Classic combines several "
                 "methods and repeats them while new hosts turn up. Auto uses Thorough for "
                 "deep, paranoid and max."},
        {"key": "nmap_discovery_memory", "label": "Remember hosts between scans",
         "kind": "choice", "default": "", "group": "Host discovery", "impact": "faster",
         "tolerant": True, "config_bool": True, "choices": _DEFAULT_ON_OFF,
         "help": "Check the hosts that earlier scans saw on this network, one by one. A "
                 "remembered host is listed only if it answers now. Not used by the "
                 "Classic plan."},
        {"key": "nmap_discovery_passive", "label": "Listen for hosts while scanning",
         "kind": "choice", "default": "", "group": "Host discovery", "impact": "—",
         "tolerant": True, "config_bool": True, "choices": _DEFAULT_ON_OFF,
         "help": "Also count hosts that announce themselves on the network, including ones "
                 "that join during the scan. Not used by the Classic plan."},
        {"key": "nmap_identity",
         "label": "Ask hosts for their names (NetBIOS / mDNS / UPnP / SNMP)",
         "kind": "choice", "default": "", "group": "Host discovery", "root": True,
         "impact": "about 10 s for a /24", "tolerant": True, "config_bool": True,
         "choices": _DEFAULT_ON_OFF,
         "help": "Sends each live host four small UDP queries that return its name and "
                 "model. Needs privileged mode; without it this step is skipped."},
        {"key": "nmap_script_timeout", "label": "Script timeout (s)", "kind": "int",
         "default": 60, "min": 0, "max": 3600, "group": "Host discovery",
         "impact": "higher → slower", "tolerant": True,
         "help": "The longest any one nmap script may run against a host; 0 = no limit. "
                 "Keeps a single stuck script from holding up the scan."},
        {"key": "nmap_ping_only", "label": "Ping sweep only (-sn)", "kind": "bool",
         "default": False, "group": "Host discovery", "impact": "fast",
         "help": "Only find live hosts; skip the port scan entirely."},
        {"key": "nmap_pn", "label": "Skip host discovery (-Pn)", "kind": "bool",
         "default": False, "group": "Host discovery", "impact": "much slower on a subnet",
         "help": "Scan the target without looking for live hosts first — much slower on a "
                 "large CIDR. With privileged mode nmap still leaves out, in a local range, "
                 "every address that does not answer its ARP request."},
        {"key": "nmap_thorough_discovery", "label": "Ping probe types", "kind": "choice",
         "default": "", "group": "Host discovery", "impact": "slightly slower discovery",
         "choices": [("", "Auto — depth decides"), ("on", "All (ICMP + TCP SYN/ACK + UDP)"),
                     ("off", "Default (ARP / ping)")],
         "help": "Which probes the nmap ping pass sends. All of them also find a host that "
                 "drops ordinary pings. Auto turns them on for deep/paranoid/max depths. ARP "
                 "still runs on-link, so a local /24 loses nothing either way."},
        # --- port selection ---
        {"key": "nmap_top_ports", "label": "Top ports", "kind": "int",
         "default": 0, "min": 0, "max": 65535, "group": "Ports",
         "impact": "more ports → slower", "from_settings": True,
         "help": "0 = scan-scope default (100 quick / 1000 standard). Else scan the N most "
                 "common. Pre-filled from Settings → change to override for this run."},
        {"key": "nmap_all_ports", "label": "All 65535 ports (-p-)", "kind": "bool",
         "default": False, "group": "Ports", "impact": "very slow", "slow": True,
         "help": "Scan every TCP port. Very slow — use on one host, not a subnet."},
        {"key": "nmap_port_spec", "label": "Custom ports (-p)", "kind": "text",
         "default": "", "maxlen": 200, "pattern": r"^[0-9,\-TUP:]*$", "group": "Ports",
         "impact": "varies",
         "help": "e.g. 22,80,443,8000-8100 — overrides top-ports when set."},
        {"key": "nmap_full_sweep_small_devices", "label": "Full port sweep on small devices",
         "kind": "choice", "default": "", "group": "Ports", "impact": "minutes per device",
         "tolerant": True, "config_bool": True, "choices": _DEFAULT_ON_OFF,
         "help": "Microcontrollers such as ESP devices can drop off the Wi-Fi during a long "
                 "sweep. While this is off, they get their known ports, the priority list "
                 "and the IoT ports instead of a range of more than 10,000, and of the NSE "
                 "scripts only the light ones."},
        {"key": "nmap_full_resweep_days", "label": "Repeat that sweep after (days)",
         "kind": "int", "default": 7, "min": 0, "max": 365, "group": "Ports",
         "impact": "fewer days → slower",
         "help": "Only used while the option above is on: a small device that had all 65535 "
                 "ports swept is not swept again for this many days. 0 = every time."},
        # --- scan technique (single choice) ---
        {"key": "nmap_scan_type", "label": "Technique(s)", "kind": "multichoice", "default": "",
         "group": "Scan technique", "impact": "UDP is very slow",
         "choices": [("connect", "TCP connect (-sT)"),
                     ("syn", "SYN stealth (-sS) — root"),
                     ("udp", "UDP (-sU) — root, very slow"),
                     ("ack", "ACK / firewall map (-sA) — root")],
         "root_choices": ["syn", "udp", "ack"],
         "help": "One or more; they run together (e.g. SYN + UDP = -sS -sU). "
                 "None = auto (SYN if root, else TCP connect). nmap accepts only "
                 "one TCP scan type, so pick at most one of connect/syn/ack; udp can be "
                 "added alongside. SYN/UDP/ACK need raw sockets (root)."},
        {"key": "nmap_privileged", "label": "Privileged mode (-sS/-O)", "kind": "bool",
         "default": False, "group": "Scan technique", "root": True, "impact": "—",
         "from_settings": True,
         "help": "Enable SYN + OS detection; only effective when the scanner runs as root. "
                 "Pre-filled from Settings → change to override for this run."},
        # --- version detection ---
        {"key": "nmap_version", "label": "Service/version detection (-sV)", "kind": "choice",
         "default": "", "group": "Version detection", "impact": "slower",
         "choices": [("", "Scan-scope default"), ("on", "On (-sV)"), ("off", "Off")],
         "help": "Probe open ports for the exact product/version. Overrides the scan scope."},
        {"key": "nmap_version_intensity", "label": "Version intensity (0–9)", "kind": "choice",
         "default": "", "group": "Version detection", "impact": "higher → slower",
         "requires": "nmap_version=on",
         "choices": [("", "Default")] + [(str(i), str(i)) for i in range(10)],
         "help": "Only applied when -sV is on; higher is more thorough and slower."},
        # --- OS detection ---
        {"key": "nmap_os", "label": "OS detection (-O)", "kind": "choice", "default": "",
         "group": "OS detection", "root": True, "impact": "slower",
         "choices": [("", "Preset default"), ("on", "On (-O) — root"), ("off", "Off")],
         "help": "Fingerprint the operating system. Needs root (raw packets)."},
        # NSE scripts are NOT a recon-inline launcher control: NSE selection lives in
        # ONE place — the "NSE script categories" enrichment option, which drives the
        # service-aware red.nse_enum module. The recon scan still runs its scope/preset
        # default scripts (Thorough/Deep include default,safe,discovery). The
        # nmap_scripts Config field remains for presets + the CLI.
        # --- timing ---
        {"key": "nmap_timing", "label": "Timing", "kind": "choice", "default": "4",
         "group": "Timing", "impact": "T0 slow → T5 fastest", "from_settings": True,
         "choices": [("0", "T0 — paranoid"), ("1", "T1 — sneaky"), ("2", "T2 — polite"),
                     ("3", "T3 — normal"), ("4", "T4 — aggressive"), ("5", "T5 — insane")],
         "help": "nmap's -T template (3 to 5: from its normal pace to its fastest). At T0, T1 "
                 "and T2 the port scan sends at most 10, 30 or 100 packets/sec and checks "
                 "only the most important ports of a very long range. "
                 "Pre-filled from Settings → change to override for this run."},
        {"key": "nmap_timeout", "label": "Per-host timeout (s)", "kind": "int",
         "default": 300, "min": 0, "max": 3600, "group": "Timing", "impact": "—",
         "from_settings": True,
         "help": "nmap --host-timeout; 0 disables (a host can then run unbounded). "
                 "Heads-up: a SMALL value silently TRUNCATES a wide port sweep "
                 "(All-ports / deep) — hosts come back up but with 0 ports. For wide "
                 "sweeps this is auto-raised to the floor below. "
                 "Pre-filled from Settings → change to override for this run."},
        {"key": "nmap_broad_timeout_floor", "label": "Wide-sweep timeout floor (s)",
         "kind": "int", "default": 1800, "min": 0, "max": 86400, "group": "Timing",
         "impact": "protects wide sweeps", "from_settings": True,
         "help": "For a wide port sweep (All-ports -p-, or >1024 ports) the per-host "
                 "timeout is RAISED (never lowered) to at least this many seconds so a "
                 "/24 actually finds services instead of hosts-up-but-0-ports. 0 = off "
                 "(a wide sweep then keeps the raw per-host timeout). Narrow scans "
                 "(top-100/1000) are unaffected."},
        # --- performance / detail ---
        {"key": "nmap_min_rate", "label": "Min packet rate (--min-rate)", "kind": "int",
         "default": 0, "min": 0, "max": 100000, "group": "Performance / detail",
         "impact": "higher → faster, noisier",
         "help": "Force nmap to send at least N packets/sec. 0 = automatic. Raising "
                 "it speeds up a big scan but is louder and can stress slow links. Over Wi-Fi "
                 "a port scan sends at most 800 packets/sec, or N if that is more."},
        {"key": "nmap_max_retries", "label": "Max retries (--max-retries)", "kind": "choice",
         "default": "", "group": "Performance / detail", "impact": "higher → slower, thorougher",
         "choices": [("", "nmap default")] + [(str(i), str(i)) for i in range(0, 11)],
         "help": "How many times nmap re-probes a port before giving up. Lower = faster "
                 "but can miss ports on a lossy network; higher = more thorough, slower."},
        {"key": "nmap_traceroute", "label": "Trace route (--traceroute)", "kind": "bool",
         "default": False, "group": "Performance / detail", "impact": "slightly slower",
         "help": "Trace the network path to each host (adds hop/topology info to the run)."},
        {"key": "nmap_reason", "label": "Show port-state reason (--reason)", "kind": "bool",
         "default": False, "group": "Performance / detail", "impact": "—",
         "help": "Record WHY each port is open/closed/filtered (the packet that decided it) "
                 "as extra evidence."},
    ],
    "red.wifi_scan": [
        _WIFI_BANDS,
        {"key": "wifi_scan_seconds", "label": "Duration (s)", "kind": "int",
         "default": 0, "min": 0, "max": 3600,
         "help": "How long to listen. 0 = automatic: 30 seconds, 60 with a second adapter for "
                 "5 GHz, 90 when one adapter does both bands."},
        {"key": "wifi_scan_channel", "label": "Channel", "kind": "text", "default": "",
         "maxlen": 4, "pattern": "^(%s)$" % "|".join(map(str, listening.wanted(None))),
         "help": "Blank = all channels of the bands, in turn. A single one is heard all the "
                 "time: 1 to 13 are on 2.4 GHz, 36 to 165 on 5 GHz."},
        {"key": "wifi_iface", "label": "Adapter interface", "kind": "text", "default": "",
         "maxlen": 32, "pattern": r"^[A-Za-z0-9._:-]+$",
         "help": "Blank = chosen by what the adapters can do. A chosen one listens on the bands "
                 "that it hears."},
        {"key": "wifi_own_networks", "label": "Your own networks", "kind": "text",
         "default": "", "maxlen": 500, "pattern": r"^[^\x00-\x1f\x7f]*$",
         "help": "Names or BSSIDs of the Wi-Fi networks that belong to your lab, separated by "
                 "commas. Only your own networks are assessed. The one the appliance is "
                 "connected to, and access points among the scanned hosts, always count. A second "
                 "access point of yours that is not named here can look like somebody else's."},
    ],
    "red.detect": [
        {"key": "detect_max_ports_per_host", "label": "Web ports checked per host",
         "kind": "int", "default": 20, "min": 1, "max": 1000, "impact": "more → slower",
         "help": "At most this many web and TLS ports are checked on one host, here and in the "
                 "ProjectDiscovery checks."},
    ],
    "red.pd_scan": [
        {"key": "pd_nuclei_timeout_seconds", "label": "Nuclei: time per web server (s)",
         "kind": "int", "default": 420, "min": 30, "max": 7200, "impact": "higher → slower",
         "help": "Over Wi-Fi one takes about 4 minutes. When the time is up, nuclei stops and "
                 "keeps what it found."},
        {"key": "pd_nuclei_budget_seconds", "label": "Nuclei: time for the whole scan (s)",
         "kind": "int", "default": 0, "min": 0, "max": 86400, "impact": "higher → slower",
         "help": "0 = automatic: 30 minutes, or no limit when the enrichment time limit is 0. "
                 "Under 30 s nuclei is skipped. As a follow-up it takes at most half of the "
                 "enrichment time limit."},
    ],
    "blue.capture_tshark": [
        {"key": "capture_seconds", "label": "Duration (s)", "kind": "int",
         "default": 30, "min": 1, "max": 3600, "help": "Capture stop time."},
        {"key": "capture_iface", "label": "Interface", "kind": "text", "default": "",
         "maxlen": 32, "pattern": r"^[A-Za-z0-9._:-]+$",
         "help": "Blank = auto (default route / first up)."},
        {"key": "capture_filter", "label": "BPF filter", "kind": "text", "default": "",
         "maxlen": 200, "help": "Blank = only traffic of the hosts in the scan's scope. "
                                "Example: not port 22 (leaves out an SSH session)."},
        {"key": "capture_max_packets", "label": "Max packets", "kind": "int",
         "default": 20000, "min": 1, "max": 10_000_000, "help": "Capture stop packet count."},
    ],
    "blue.passive_intel": [
        {"key": "passive_intel_interface", "label": "Capture interface", "kind": "text",
         "default": "", "maxlen": 32, "pattern": r"^[A-Za-z0-9._:-]+$",
         "help": "Interface Zeek reads passively. Blank = default-route iface. Live "
                 "capture needs root or cap_net_raw on zeek — otherwise give a pcap."},
        {"key": "passive_intel_pcap", "label": "Read from pcap (offline)", "kind": "text",
         "default": "", "maxlen": 4096, "pattern": r"^[^\n\r\x00]*$",
         "help": "Absolute path to a .pcap to analyze instead of live capture — the "
                 "reliable way to run passive intel on a non-root appliance. Blank = live."},
        {"key": "passive_intel_scope", "label": "In-scope CIDR(s)", "kind": "text",
         "default": "", "maxlen": 200, "pattern": r"^[0-9A-Fa-f:.,/\s-]*$",
         "help": "Networks whose hosts may be followed up when Zeek hears them. "
                 "Blank = the scan's own scope."},
    ],
    "blue.ids_monitor": [
        {"key": "ids_interface", "label": "Monitor interface", "kind": "text",
         "default": "", "maxlen": 32, "pattern": r"^[A-Za-z0-9._:-]+$",
         "help": "Interface Suricata watches. Blank = default-route iface. Live mode "
                 "needs root or cap_net_raw on suricata — otherwise give a pcap."},
        {"key": "ids_pcap", "label": "Read from pcap (offline)", "kind": "text",
         "default": "", "maxlen": 4096, "pattern": r"^[^\n\r\x00]*$",
         "help": "Absolute path to a .pcap to run the ruleset against offline. Blank = live."},
        {"key": "ids_scope", "label": "HOME_NET CIDR(s)", "kind": "text",
         "default": "", "maxlen": 200, "pattern": r"^[0-9A-Fa-f:.,/\s-]*$",
         "help": "Suricata's HOME_NET, the networks it defends. Blank = the scan's own scope. "
                 "Needs a cached ruleset first (run `sentinel ids-update`)."},
    ],
    "blue.esp_sensor": [
        {"key": "esp_listen_seconds", "label": "Minimum listening time (s)", "kind": "int",
         "default": 30, "min": 0, "max": 3600, "impact": "none in a longer scan",
         "help": "While the dashboard's bridge is on, the sensor covers the scan from its "
                 "start, so this only makes a shorter scan wait. With the bridge off it is "
                 "how long the module itself listens."},
        {"key": "esp_active_sweep", "label": "Sweep the 2.4 GHz band", "kind": "choice",
         "default": "", "config_bool": True, "impact": "about 25 seconds",
         "choices": _DEFAULT_ON_OFF,
         "help": "Ask the sensor's two nRF24 radios which channels are busy. They only "
                 "listen for this. They are also used to say what probably sends there. "
                 "Skipped while the radios were started by hand."},
        {"key": "esp_scan_sweeps", "label": "Scan passes", "kind": "int",
         "default": 50, "min": 0, "max": 200, "impact": "higher → slower, steadier figures",
         "help": "Passes over the band for the sensor's `scan` command; 0 = do not send it. "
                 "Below 20 passes in total the result is listed but not judged."},
        {"key": "esp_search_sweeps", "label": "Search passes", "kind": "int",
         "default": 20, "min": 0, "max": 200, "impact": "higher → slower",
         "help": "The same for the sensor's `search` command; 0 = do not send it."},
        {"key": "esp_lookback_seconds", "label": "Include earlier sensor data (s)",
         "kind": "int", "default": 0, "min": 0, "max": 86400, "impact": "none",
         "help": "Also use what the bridge recorded this long before the scan started. "
                 "0 = only the scan's own time. What was proven before the scan is reported by "
                 "the radio guard anyway."},
    ],
    "blue.kismet_monitor": [
        _WIFI_BANDS,
        {"key": "kismet_duration_seconds", "label": "Duration (s)", "kind": "int",
         "default": 0, "min": 0, "max": 3600, "impact": "higher → slower",
         "help": "How long Kismet listens. 0 = automatic: 90 seconds, twice as long when one "
                 "adapter does both bands. Longer hears more quiet devices, and how well the "
                 "adapter hears is known more exactly."},
    ],
}

# Config attributes copied straight from options (besides the tristate/intensity
# transforms handled in config_from_options).
_CONFIG_KEYS = ("nmap_pn", "nmap_timeout", "nmap_broad_timeout_floor",
                "nmap_top_ports", "nmap_timing",
                "nmap_privileged", "nmap_preset", "nmap_scan_type", "nmap_ping_only",
                "nmap_all_ports", "nmap_port_spec",
                "nmap_min_rate", "nmap_traceroute", "nmap_reason",
                "capture_seconds", "capture_iface",
                "capture_filter", "capture_max_packets",
                "passive_intel_interface", "passive_intel_pcap", "passive_intel_scope",
                "ids_interface", "ids_pcap", "ids_scope",
                "wifi_scan_seconds", "wifi_scan_channel", "wifi_iface", "wifi_own_networks",
                "wifi_bands",
                "esp_listen_seconds", "esp_scan_sweeps", "esp_search_sweeps",
                "esp_lookback_seconds", "kismet_duration_seconds",
                "pd_enabled", "baseline_enabled")    # (both: only for a check after a repair)

# Booleans offered as Default / On / Off (see _DEFAULT_ON_OFF).
_DEFAULT_ON_KEYS = ("nmap_discovery_memory", "nmap_discovery_passive", "nmap_identity",
                    "nmap_full_sweep_small_devices", "esp_active_sweep")

# Whole numbers that config_from_options checks again, because options also come from old
# re-run files and schedules: option -> the module whose group it is in.
_CHECKED_INTS = {"nmap_script_timeout": "red.recon_nmap",
                 "nmap_full_resweep_days": "red.recon_nmap",
                 "detect_max_ports_per_host": "red.detect",
                 "pd_nuclei_timeout_seconds": "red.pd_scan",
                 "pd_nuclei_budget_seconds": "red.pd_scan"}

# The web checks that workflows/triggers.yaml starts on what recon finds, from depth
# "standard" up. Their options matter to every workflow with a recon step.
FOLLOW_UPS = ("red.detect", "red.pd_scan")


def option_spec(module: str, key: str) -> dict:
    return next(s for s in OPTION_GROUPS[module] if s["key"] == key)


def _steps(config, workflow: str) -> List[str]:
    return steps_for(config, workflow)


def follow_ups(config, workflow: str) -> List[str]:
    """The FOLLOW_UPS that `workflow` can start although they are not steps of it."""
    steps = _steps(config, workflow)
    if "red.recon_nmap" not in steps or not getattr(config, "triggers_enabled", True):
        return []
    return [m for m in FOLLOW_UPS if m not in steps]


# The step that works on the service versions recon reads.
_VERSIONS_FOR = "blue.vuln_match"


def steps_to_run(config, workflow: str, options: dict) -> List[str]:
    """The steps of `workflow`, without those whose categories `options` switch off."""
    enrichment = enrichment_from_options(config, workflow, options)
    return [s for s in _steps(config, workflow) if not step_switched_off(enrichment, s)]


def _option_modules(config, workflow: str) -> List[str]:
    """The modules whose options matter to `workflow`: its steps, then the follow-ups."""
    return [m for m in [*_steps(config, workflow), *follow_ups(config, workflow)]
            if m in OPTION_GROUPS]


# --- names and descriptions for the page ----------------------------------
def _module_title(name: str) -> str:
    cls = registry.discover().get(name)
    return (cls.manifest.display or cls.manifest.title) if cls else name


def module_titles(config, workflow: str) -> dict:
    """{module: its name} for the modules whose options `workflow` shows."""
    return {m: _module_title(m) for m in _option_modules(config, workflow)}


def workflow_descriptions(config) -> dict:
    """{workflow: one plain line about it}: its own `description` in workflows.yaml, else
    what it runs."""
    out = {}
    for name, wf in load_workflows(config).items():
        wf = wf if isinstance(wf, dict) else {}
        steps = wf.get("steps") if isinstance(wf.get("steps"), list) else []
        out[name] = str(wf.get("description") or "").strip() or (
            "Runs " + ", ".join(_module_title(str(s)) for s in steps) + "." if steps
            else "Has no steps yet.")
    return out


def plan_view(plan) -> dict:
    """A plan (core.goals.Plan) for the page: each step with the module's title."""
    view = plan.as_dict()
    for step in view["steps"]:
        step["title"] = _module_title(step["module"])
    return view


# Inputs a module needs non-empty for a useful scan — the SAME definition the
# server acts on, so the UI's completeness indicator can't lie. "target" is the
# shared run target (not a module option): red.recon_nmap.run() skips when the
# target is empty, so recon genuinely needs it. Modules not listed here have no
# required input (every option has a default the server fills) -> no indicator.
_MODULE_REQUIRED: dict = {
    "red.recon_nmap": ["target"],
}


def module_required(config, workflow: str) -> dict:
    """{module: [required input keys]} for the modules in `workflow` that have an
    options panel. A module absent from _MODULE_REQUIRED maps to [] (nothing
    required) so the frontend shows a truthful 'ready' / no indicator — never an
    invented one."""
    return {m: list(_MODULE_REQUIRED.get(m, []))
            for m in _option_modules(config, workflow)}


def needs_target(config, workflow: str) -> bool:
    """Does this workflow scan a target? (Left blank, it is the appliance's network.)"""
    return any("target" in keys for keys in module_required(config, workflow).values())


# spec.key -> Config attr whose current value is the field's default (so Settings
# changes to default scan options flow into the launcher).
_DEFAULT_FROM_CONFIG = {
    "nmap_pn": "nmap_pn", "nmap_timeout": "nmap_timeout",
    "nmap_broad_timeout_floor": "nmap_broad_timeout_floor",
    "nmap_top_ports": "nmap_top_ports",
    "nmap_timing": "nmap_timing", "nmap_privileged": "nmap_privileged",
    "nmap_discovery_plan": "nmap_discovery_plan",
    "nmap_script_timeout": "nmap_script_timeout",
    "nmap_full_resweep_days": "nmap_full_resweep_days",
    "detect_max_ports_per_host": "detect_max_ports_per_host",
    "pd_nuclei_timeout_seconds": "pd_nuclei_timeout_seconds",
    "pd_nuclei_budget_seconds": "pd_nuclei_budget_seconds",
    "capture_seconds": "capture_seconds", "capture_iface": "capture_iface",
    "capture_filter": "capture_filter", "capture_max_packets": "capture_max_packets",
    "passive_intel_interface": "passive_intel_interface",
    "passive_intel_pcap": "passive_intel_pcap", "passive_intel_scope": "passive_intel_scope",
    "ids_interface": "ids_interface", "ids_pcap": "ids_pcap", "ids_scope": "ids_scope",
    "wifi_scan_seconds": "wifi_scan_seconds", "wifi_scan_channel": "wifi_scan_channel",
    "wifi_iface": "wifi_iface", "wifi_own_networks": "wifi_own_networks",
    "wifi_bands": "wifi_bands", "kismet_duration_seconds": "kismet_duration_seconds",
    "esp_listen_seconds": "esp_listen_seconds", "esp_scan_sweeps": "esp_scan_sweeps",
    "esp_search_sweeps": "esp_search_sweeps",
    "esp_lookback_seconds": "esp_lookback_seconds",
}


def _resolve(spec: dict, config) -> dict:
    s = dict(spec)
    attr = _DEFAULT_FROM_CONFIG.get(spec["key"])
    if attr and hasattr(config, attr):
        s["default"] = getattr(config, attr)
        if s["kind"] == "int":       # the configured value can always be submitted
            s["min"], s["max"] = min(s["min"], s["default"]), max(s["max"], s["default"])
    if s["key"] == "wifi_iface":     # a name that nobody has chosen is no choice
        s["default"] = listening.pinned(config)
    if s.get("config_bool") and not getattr(config, s["key"], True):
        s["choices"] = [("", "Default (off)")] + list(s["choices"][1:])
    return s


def workflow_option_groups(config, workflow: str) -> List[Tuple[str, list]]:
    """[(module, specs)] for the modules whose options matter to `workflow`, with
    each spec's default resolved from the current config. An option that two of them share
    is shown with the first one."""
    out, seen = [], set()
    for mod in _option_modules(config, workflow):
        out.append((mod, [_resolve(s, config) for s in OPTION_GROUPS[mod]
                          if s["key"] not in seen]))
        seen.update(s["key"] for s in OPTION_GROUPS[mod])
    return out


# The channels that the page offers as buttons; any other one can be typed.
_CHANNEL_CHIPS = (1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161)


def wifi_view(config, workflow: str) -> dict:
    """What a Wi-Fi step of this workflow would do now, for the page: who listens on which band
    or what is missing there, and which channels an adapter can be put on. {} without such a
    step, or when it cannot be told."""
    steps = _steps(config, workflow)
    module = next((m for m in (listening.WIFI_SCAN, listening.KISMET) if m in steps), "")
    if not module:
        return {}
    try:
        channels = listening.wanted(config)
        held = listening.expected(config, channels, module)
        ears = {b: p for p in held.posts for b in p.bands}
        return {
            "bands": [{"band": b, "iface": ears[b].iface if b in ears else "",
                       "why": held.missing.get(b, "")} for b in listening.chosen_bands(config)],
            "chips": [{"channel": c, "why": "" if any(c in p.channels for p in held.posts) else
                       f"nobody can listen on {bands.words(c)} now, it is only searched"}
                      for c in _CHANNEL_CHIPS]}
    except Exception as e:  # noqa: BLE001 - the page works without it
        log.warning("could not tell who would listen to the Wi-Fi: %s", e)
        return {}


def _in_range(spec: dict, value) -> Optional[int]:
    """`value` as a whole number, lowered to the option's maximum. None when it cannot be
    used, which includes one below the minimum: raised to it, -5 would become 0, and for
    a limit that means "no limit"."""
    try:
        n = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return None if n < spec["min"] else min(n, spec["max"])


def _parse_one(spec: dict, form: dict):
    key, kind = spec["key"], spec["kind"]
    raw = form.get(key)
    if kind == "bool":
        return raw in ("1", "true", "on", "yes") if raw is not None else bool(spec["default"])
    if kind == "int":
        if raw is None or raw == "":
            return int(spec["default"])
        if spec.get("tolerant"):
            n = _in_range(spec, raw)
            return int(spec["default"]) if n is None else n
        try:
            n = int(raw)
        except (ValueError, TypeError):
            raise ValueError(f"{spec['label']} must be a whole number")
        if n < spec["min"] or n > spec["max"]:
            raise ValueError(f"{spec['label']} must be between {spec['min']} and {spec['max']}")
        return n
    if kind == "choice":
        choices = [c[0] for c in spec["choices"]]
        if raw is None or (raw == "" and "" not in choices):
            return spec["default"]
        if raw not in choices:
            if spec.get("tolerant"):
                return spec["default"]
            raise ValueError(f"invalid {spec['label']}")
        return raw
    if kind == "multichoice":
        # A CSV/space-separated set (e.g. the technique checklist, synced into one
        # hidden field). Validate each against the choices; return a de-duped CSV.
        valid = {c[0] for c in spec["choices"] if c[0]}
        vals, seen = [], set()
        for v in re.split(r"[,\s]+", str(raw or "").strip()):
            if not v:
                continue
            if v not in valid:
                raise ValueError(f"invalid {spec['label']}")
            if v not in seen:
                seen.add(v)
                vals.append(v)
        return ",".join(vals)
    # text
    v = (raw if raw is not None else spec["default"]) or ""
    v = v.strip()
    if spec.get("maxlen") and len(v) > spec["maxlen"]:
        raise ValueError(f"{spec['label']} is too long")
    if spec.get("pattern") and v and not re.match(spec["pattern"], v):
        raise ValueError(f"invalid {spec['label']}")
    return v


# --- Scan Engine v4 enrichment knobs (per-run; routed through the SAME POST) --
# Budget fields: form key -> (option key, label, max). 0 = no limit; blank = use profile
# default.
_ENRICH_BUDGETS = {
    "en_max_depth": ("max_depth", "Follow-up depth", 50),
    "en_max_total_tasks": ("max_total_tasks", "Follow-up tasks", 100_000),
    "en_wall_clock_seconds": ("wall_clock_seconds", "Time limit", 86_400),
}


def _csv(raw):
    """Parse a comma-separated form field; None when absent/blank (-> profile default).
    "none" is how the page says that nothing is ticked."""
    if raw is None:
        return None
    raw = raw.strip()
    if raw == "":
        return None
    return [p.strip() for p in raw.split(",") if p.strip() not in ("", "none")]


def parse_enrichment(form: dict) -> dict:
    """Validated per-run enrichment overrides from the launcher form (raises
    ValueError on bad input). Keys present only when the user set them, so an
    absent field falls back to the profile default downstream."""
    out: dict = {}
    prof = (form.get("profile") or "").strip()
    if prof:
        if prof not in PROFILES:
            raise ValueError(f"invalid profile {prof!r}")
        out["profile"] = prof
    for field_key, (opt_key, label, hi) in _ENRICH_BUDGETS.items():
        raw = (form.get(field_key) or "").strip()
        if raw == "":
            continue
        try:
            n = int(raw)
        except (ValueError, TypeError):
            raise ValueError(f"{label} must be a whole number")
        if n < 0 or n > hi:
            raise ValueError(f"{label} must be between 0 (no limit) and {hi}")
        out[opt_key] = n
    cats = _csv(form.get("en_categories"))
    if cats is not None:
        bad = [c for c in cats if c not in ALL_CATEGORIES | RETIRED_CATEGORIES]
        if bad:
            raise ValueError(f"unknown enrichment category: {', '.join(bad)}")
        out["enabled_categories"] = [c for c in cats if c in ALL_CATEGORIES]
    nse = _csv(form.get("en_nse_categories"))
    if nse is not None:
        bad = [c for c in nse if c not in NSE_CATEGORY_CHOICES]
        if bad:
            raise ValueError(f"unknown NSE category: {', '.join(bad)}")
        out["nse_categories"] = nse
    return out


def parse_options(config, workflow: str, form: dict) -> dict:
    """Validated option values for `workflow` (raises ValueError on bad input).
    Includes the v4 enrichment knobs (profile + budgets + category selections),
    which ride alongside the module options and are consumed by
    ``enrichment_from_options`` (``config_from_options`` ignores them)."""
    opts = {}
    for _mod, specs in workflow_option_groups(config, workflow):
        for spec in specs:
            opts[spec["key"]] = _parse_one(spec, form)
    opts.update(parse_enrichment(form))
    # L4: authorized scope (list of hosts/CIDRs). Present only when the form
    # carries a `scope` field; validated here so an invalid entry is a 400.
    if "scope" in form:
        opts["scope"] = parse_scope(form.get("scope", ""))
    # L5: alerting preference. The "alert" checkbox enables the existing notifier
    # for this run/schedule; optional condition selection (kev/chain/change).
    if "alert" in form:
        opts["alert_enabled"] = _truthy(form.get("alert"))
        conds = [c.strip().lower() for c in str(form.get("alert_conditions", "")).split(",")
                 if c.strip().lower() in ("kev", "chain", "change")]
        opts["alert_conditions"] = conds
    # L5: carry the goal (metadata) so a scheduled scan stores the resolved goal.
    if form.get("goal"):
        opts["goal"] = str(form.get("goal"))
    return opts


def refusal(error: ValueError, form: Optional[dict] = None) -> dict:
    """Why a scan cannot be launched, as the scan page shows it: a sentence, and the
    `field` it belongs to. That is "target", or with the `form` that parse_options refused
    "scope" or "" (any other option)."""
    text, field = str(error), "target"
    if form is not None:
        field = ""
        try:
            parse_scope(form.get("scope", ""))
        except ValueError as e:
            field = "scope" if str(e) == text else ""
    return {"field": field, "text": text[:1].upper() + text[1:]}


def _truthy(v) -> bool:
    return str(v).strip().lower() in ("1", "true", "on", "yes")


def enrichment_from_options(core_config, workflow: str, options: dict):
    """Build the per-run EnrichmentOptions from parsed launcher options: the depth of the
    run (core.workflows.depth_for), and what the form changed about it."""
    prof = depth_for(core_config, workflow, options.get("profile"))
    overrides = {k: options[k] for k in
                 ("max_depth", "max_total_tasks", "wall_clock_seconds",
                  "enabled_categories", "nse_categories")
                 if options.get(k) is not None}
    return resolve_options(profile=prof, overrides=overrides, config=core_config)


def config_from_options(core_config, options: dict, target: str = "", workflow: str = ""):
    """Return a COPY of core_config with per-run overrides applied (no mutation).
    `target` (optional) lets blank scope fields fall back to the scanned network.
    options["profile"] is how deep recon goes. It is not looked up here: whoever starts a
    run settles it first (core.workflows.depth_for). `workflow`: what will run, for what
    its steps need from recon."""
    overrides = {}
    # tristate choices "" / "on" / "off" -> None / True / False
    _tri = {"": None, "on": True, "off": False}
    for k in ("nmap_version", "nmap_os"):
        if k in options:
            overrides[k] = _tri.get(options[k], None)
    # version intensity "" -> None, else int
    if "nmap_version_intensity" in options:
        v = options["nmap_version_intensity"]
        overrides["nmap_version_intensity"] = int(v) if str(v).strip() != "" else None
    # max-retries "" -> None (nmap default), else int
    if "nmap_max_retries" in options:
        v = options["nmap_max_retries"]
        overrides["nmap_max_retries"] = int(v) if str(v).strip() != "" else None
    for k in _CONFIG_KEYS:
        if k in options:
            overrides[k] = options[k]
    # Enrichment profile -> recon depth (the master link). A deep/paranoid/max run
    # NEEDS service versions (-sV) and OS (-O): without them vuln_match, cve_verify and
    # exploit_lookup are all starved. A workflow that looks up CVEs as one of its steps
    # needs the versions at every depth. Two-phase keeps -sV cheap (stage 4 probes only
    # the open ports). Derive ONLY when the operator left the control unset (None) — an
    # explicit on/off always wins.
    deep = profile_wants_fingerprint(options.get("profile", ""))
    if overrides.get("nmap_version") is None and (deep or (
            workflow and _VERSIONS_FOR in steps_to_run(core_config, workflow, options))):
        overrides["nmap_version"] = True
    if deep:
        priv = overrides.get("nmap_privileged",
                             getattr(core_config, "nmap_privileged", False))
        if overrides.get("nmap_os") is None and priv:
            overrides["nmap_os"] = True
    # Wide port sweep for the deepest profiles: "Everything/max" means every TCP
    # port, not just the top-N (which misses high service ports like ESPHome
    # 6053/8266 and starves the whole enrichment chain). Derive -p- ONLY when the
    # operator left ports at the scan-scope default — an explicit all-ports / custom
    # -p / top-ports value always wins. (Stage 3 now backfills stage-2 ports, so a
    # wide sweep no longer risks losing them to a per-host timeout.)
    if profile_wants_wide_ports(options.get("profile", "")):
        _allp = bool(overrides.get("nmap_all_ports",
                                   getattr(core_config, "nmap_all_ports", False)))
        _ports = str(overrides.get("nmap_port_spec",
                                   getattr(core_config, "nmap_port_spec", "")) or "").strip()
        try:
            _topn = int(overrides.get("nmap_top_ports",
                                      getattr(core_config, "nmap_top_ports", 0)) or 0)
        except (TypeError, ValueError):
            _topn = 0
        if not _allp and not _ports and _topn <= 0:
            overrides["nmap_all_ports"] = True
    # Host-discovery thoroughness (tristate "" auto / on / off). Auto derives from the
    # profile — deep/paranoid/max probe every way (ICMP + TCP SYN/ACK + UDP) so a
    # ping-silent host is still found; an explicit on/off always wins. Collapses to the
    # plain bool the recon stage-1 plan reads.
    _disc = str(options.get("nmap_thorough_discovery", "") or "").strip().lower()
    if _disc in ("on", "true", "1"):
        overrides["nmap_thorough_discovery"] = True
    elif _disc in ("off", "false", "0"):
        overrides["nmap_thorough_discovery"] = False
    elif profile_wants_thorough_discovery(options.get("profile", "")):
        overrides["nmap_thorough_discovery"] = True
    # Discovery engine knobs. Options can come from an old re-run file or schedule, so
    # they are checked again here: anything unusable leaves the configured value alone.
    if "nmap_discovery_plan" in options:
        plan = str(options["nmap_discovery_plan"] or "").strip().lower()
        spec = option_spec("red.recon_nmap", "nmap_discovery_plan")
        if plan in {value for value, _label in spec["choices"]}:
            overrides["nmap_discovery_plan"] = plan
    for k in _DEFAULT_ON_KEYS:                # "" = not chosen -> the configured default
        v = str(options.get(k, "")).strip().lower()
        if v in ("on", "true", "1"):
            overrides[k] = True
        elif v in ("off", "false", "0"):
            overrides[k] = False
    for k, module in _CHECKED_INTS.items():
        n = _in_range(_resolve(option_spec(module, k), core_config), options.get(k))
        if n is not None:
            overrides[k] = n
    # L4 authorized scope. Left blank it stays as configured (SENTINEL_SCOPE): a field
    # nobody filled in must not lift a limit that somebody set. A damaged one in a stored
    # launch raises (ValueError) for the same reason.
    scope = options.get("scope") or []
    scope = parse_scope(scope if isinstance(scope, (list, tuple)) else str(scope))
    if scope:
        overrides["scope"] = scope
    # Blank-input fallbacks (user ask: "default inputs in case it's blank").
    # 1) A blank authorized scope falls back to the scanned target, so active
    #    follow-ups aren't silently fail-closed on a lab run (lab-auth is on by
    #    default). Only fills when BOTH the field and config scope are empty.
    eff_scope = overrides.get("scope", list(getattr(core_config, "scope", []) or []))
    if not eff_scope and target.strip():
        eff_scope = [target.strip()]
        overrides["scope"] = eff_scope
    # 2) Passive/IDS scope default to the authorized scope, so passive sensors mark
    #    the lab in-scope (else passive_feed never fires). An explicit value wins.
    scope_csv = ",".join(str(s) for s in eff_scope)
    if scope_csv:
        for k in ("passive_intel_scope", "ids_scope"):
            cur = str(overrides.get(k, getattr(core_config, k, "")) or "").strip()
            if not cur:
                overrides[k] = scope_csv
    if "alert_enabled" in options:            # L5 alerting preference
        overrides["alert_enabled"] = bool(options["alert_enabled"])
    if "alert_conditions" in options:
        overrides["alert_conditions"] = list(options["alert_conditions"] or [])
    return dataclasses.replace(core_config, **overrides)


# Passive/timed-window and active-web modules that add fixed cost on top of recon.
_HEAVY_CAPTURE_STEPS = frozenset({
    "blue.capture_tshark", "blue.passive_intel", "blue.ids_monitor",
    "blue.kismet_monitor"})
# What these hear inside the scope starts the FOLLOW_UPS as well.
_HEARS_SERVICES = frozenset({"blue.passive_intel", "blue.ids_monitor"})
_ORDER = ("fast", "moderate", "slow", "very-slow")


def global_estimate(core_config, workflow: str, options: dict, target: str = "") -> dict:
    """Whole-scan scope estimate (not recon alone): folds nmap recon together with
    the enrichment profile + chaining, the selected NSE categories, active CVE/web
    verification, and any timed passive-capture modules in the workflow. Returns
    {category, drivers, intrusive} — honest relative scope, never fake minutes.
    Never raises (the estimate must not break the page)."""
    from plugins.red.recon_nmap import estimate_cost
    from core.nse import (CRASH_TIER_NSE_CATEGORIES, NSE_CATEGORY_META,
                          permitted_categories)

    try:
        steps = steps_to_run(core_config, workflow, options)
    except Exception:  # noqa: BLE001
        steps = []
    recon = "red.recon_nmap" in steps
    options = {**options, "profile": depth_for(core_config, workflow, options.get("profile"))}
    cfg, base = None, {"category": "moderate", "drivers": [], "intrusive": False}
    try:
        cfg = config_from_options(core_config, options, workflow=workflow)
        base = estimate_cost(cfg, target or "") if recon else {**base, "category": "fast"}
    except Exception:  # noqa: BLE001 — e.g. a damaged stored launch
        pass
    idx = _ORDER.index(base["category"]) if base.get("category") in _ORDER else 1
    drivers = list(base.get("drivers", []))
    intrusive = bool(base.get("intrusive"))

    def bump(level: str):
        nonlocal idx
        idx = max(idx, _ORDER.index(level))

    try:
        enr = enrichment_from_options(core_config, workflow, options)
    except Exception:  # noqa: BLE001
        enr = None
    if enr is not None:
        prof, cats = enr.profile, enr.enabled_categories

        def does(category: str, module: str) -> bool:
            """Will this run do that, as a follow-up or within a step of the workflow?"""
            return category in cats or (module in steps and category not in enr.switched_off)

        if cats:
            drivers.append(f"{prof} enrichment")
            bump({"deep": "slow", "paranoid": "very-slow", "max": "very-slow"}.get(prof, "fast"))
        if "fixpoint_loop" in cats:
            if not enr.max_total_tasks and not enr.wall_clock_seconds:
                drivers.append("uncapped enrichment (runs to convergence)")
            else:
                drivers.append("iterative enrichment (fixpoint loop)")
            bump("slow")
        nse = permitted_categories(enr.nse_categories, gate_ok=offensive_gate_ok(core_config)) \
            if does("nse", "red.nse_enum") else []
        if nse:
            crash = CRASH_TIER_NSE_CATEGORIES & set(nse)
            drivers.append("NSE: %d categor%s" % (len(nse), "y" if len(nse) == 1 else "ies")
                           + (f" incl. {len(crash)} crash-risk" if crash else ""))
            bump("very-slow" if crash else "slow")
            intrusive = intrusive or any(NSE_CATEGORY_META[c]["danger"] for c in nse)
        if does("cve_verify", "red.cve_verify"):
            drivers.append("active CVE verification (nuclei)")
            bump("slow")
            intrusive = True
        if does("vhost", "red.vhost_enum"):
            drivers.append("virtual-host probing")
        if any(does(c, "red.name_discovery") for c in ("cert_discovery", "dns_discovery")):
            drivers.append("cert/DNS target discovery")

    if _HEAVY_CAPTURE_STEPS & set(steps):
        drivers.append("timed passive capture")
        bump("slow")
    if "red.pd_scan" in steps or (enr is not None and enr.category_on("detect")
                                  and "red.pd_scan" in follow_ups(core_config, workflow)):
        drivers.append("active web probing (httpx/nuclei)")
        bump("slow")
        intrusive = True
    elif enr is not None and enr.category_on("detect") and _HEARS_SERVICES & set(steps) \
            and cfg is not None and cfg.triggers_enabled and (cfg.scope or target):
        drivers.append("active web probing of hosts heard in your scope (httpx/nuclei)")
        bump("slow")
        intrusive = True

    seen: list = []
    for d in drivers:
        if d not in seen:
            seen.append(d)
    out = {"category": _ORDER[idx], "drivers": seen, "intrusive": intrusive,
           "notes": option_notes(enr, steps) if enr is not None else []}
    # Effective recon settings (so the launcher reflects the derived -sV / -O /
    # technique / ports the profile+preset+depth decide). Only when recon runs.
    if recon and cfg is not None:
        try:
            from plugins.red.recon_nmap import effective_recon
            eff = effective_recon(cfg, target or "")
            if eff:
                eff = {**eff, "timing_note": _timing_note(eff), "probes": _probe_types(eff),
                       "rate_note": _rate_note(eff),
                       "version_note": "the CVE lookup needs the versions"
                       if eff["version"] and _VERSIONS_FOR in steps else ""}
                out["effective"] = {**eff, "readout": _readout(eff, cfg.nmap_ping_only)}
                every = "all 65535"
                if ("quick" in (options["profile"], cfg.nmap_preset) and eff["ports"] == every
                        and not cfg.nmap_ping_only
                        and cfg.nmap_top_ports == core_config.nmap_top_ports
                        and effective_recon(dataclasses.replace(cfg, nmap_top_ports=0),
                                            target or "")["ports"] != every):
                    out["notes"].append(
                        "This quick scan checks every port, because \"Default top-ports\" on the "
                        f"Settings page is {cfg.nmap_top_ports}. For a quicker scan enter a "
                        "smaller number under \"Top ports\", or change that default.")
        except Exception as e:  # noqa: BLE001
            log.warning("could not work out the recon settings: %s", e)
    return out


def _timing_note(eff: dict) -> str:
    """Why the timing that will run is not the T5 that was asked for, or how long a gentle
    one takes ("" for the others)."""
    if not eff.get("timing_clamped"):
        return eff["gentle_time"]
    why = ("the target is reached over Wi-Fi" if eff.get("wireless")
           else "the target is large")
    return f"T5 lowered to T{eff.get('timing') or 4} because {why}"


def _probe_types(eff: dict) -> str:
    """Which probes the nmap ping pass will send. "" when there is no such pass: with -Pn,
    and for one host. Only then does the discovery text not start with the plan's name."""
    if not eff["discovery"].startswith(eff["discovery_plan"]):
        return ""
    return "all probe types" if eff["thorough_discovery"] else "default probes"


def _rate_note(eff: dict) -> str:
    """How fast recon will send, where something limits it ("" = nmap decides)."""
    if eff["max_rate"]:                  # it holds for the automatic minimum too
        return f"at most {eff['max_rate']} packets/s {eff['max_rate_why']}"
    if eff["min_rate_derived"]:          # recon asks less of a single host
        return f"automatic minimum rate (about {eff['min_rate']} packets/s)"
    return f"at least {eff['min_rate']} packets/s" if eff["min_rate"] else ""


def _readout(eff: dict, ping_only: bool) -> str:
    """The "what will run" line under the estimate: one text for the first render and for
    every update."""
    def state(on) -> str:
        return "on" if on else "off"

    parts = list(eff["techniques"])
    if not ping_only:
        parts += [f"ports: {eff['ports']}", f"service detection {state(eff['version'])}"
                  + (f" ({eff['version_note']})" if eff["version_note"] else ""),
                  f"OS {state(eff['os'])}"]
        if eff["intensity"] is not None:
            parts.append(f"intensity {eff['intensity']}")
        if eff["scripts"]:
            parts.append("NSE scripts")
        if eff["small_devices"]:
            parts.append(f"small devices: {eff['small_devices']}")
    if eff["timing"]:
        parts.append(f"T{eff['timing']}"
                     + (f" ({eff['timing_note']})" if eff["timing_note"] else ""))
    if eff["rate_note"]:
        parts.append(eff["rate_note"])
    parts += [f"host discovery: {eff['discovery']}", f"names pass {state(eff['identity'])}"]
    return "Recon: " + " · ".join(parts)


# --- launch sidecar (for re-run prefill) ----------------------------------
def save_launch(config, run_id: str, workflow: str, target: str, options: dict) -> None:
    if not valid_run_id(run_id):
        return
    p = safe_path(config.reports_dir, f"{run_id}.launch.json")
    if not p:
        return
    config.reports_dir.mkdir(parents=True, exist_ok=True)
    try:
        p.write_text(json.dumps({"workflow": workflow, "target": target,
                                 "options": options or {}}), encoding="utf-8")
    except OSError:
        pass


def load_launch(config, run_id: str):
    if not valid_run_id(run_id):
        return None
    p = safe_path(config.reports_dir, f"{run_id}.launch.json")
    if p and p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return None
    return None
