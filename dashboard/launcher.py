# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Full scan launcher: surface EVERY existing per-run option as a form field,
validate it, and build a per-run Config (never mutating global config/core).

Options map 1:1 to Config fields the orchestrator/modules already read. No new
scan behavior is introduced here — this only exposes what already exists.
"""
from __future__ import annotations

import dataclasses
import json
import re
from typing import List, Tuple

from core.enrichment import (ALL_CATEGORIES, NSE_CATEGORY_CHOICES, PROFILES,
                             legacy_options, profile_wants_fingerprint,
                             profile_wants_thorough_discovery,
                             profile_wants_wide_ports, resolve_options)
from core.workflows import load_workflows, profile_for
from dashboard.manage import safe_path, valid_run_id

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
        # --- host discovery ---
        {"key": "nmap_ping_only", "label": "Ping sweep only (-sn)", "kind": "bool",
         "default": False, "group": "Host discovery", "impact": "fast",
         "help": "Only find live hosts; skip the port scan entirely."},
        {"key": "nmap_pn", "label": "Skip host discovery (-Pn)", "kind": "bool",
         "default": False, "group": "Host discovery", "impact": "much slower on a subnet",
         "help": "Treat every address as up — much slower on a large CIDR."},
        {"key": "nmap_thorough_discovery", "label": "Thorough host discovery", "kind": "choice",
         "default": "", "group": "Host discovery", "impact": "slightly slower discovery",
         "choices": [("", "Auto — depth decides"), ("on", "Thorough (ICMP + TCP SYN/ACK + UDP)"),
                     ("off", "Default (ARP / ping)")],
         "help": "Stage 1 probes every common way a host answers, so one that drops "
                 "ping or those two default ports is still found. Auto turns it on for "
                 "deep/paranoid/max depths. ARP still runs on-link, so a local /24 loses "
                 "nothing either way."},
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
        # --- scan technique (single choice) ---
        {"key": "nmap_scan_type", "label": "Technique(s)", "kind": "multichoice", "default": "",
         "group": "Scan technique", "impact": "UDP is very slow",
         "choices": [("connect", "TCP connect (-sT)"),
                     ("syn", "SYN stealth (-sS) — root"),
                     ("udp", "UDP (-sU) — root, very slow"),
                     ("ack", "ACK / firewall map (-sA) — root")],
         "root_choices": ["syn", "udp", "ack"],
         "help": "Tick one or more — they run together (e.g. SYN + UDP = -sS -sU). "
                 "None ticked = auto (SYN if root, else TCP connect). nmap accepts only "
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
         "help": "nmap -T template (0 slowest/stealthiest, 5 fastest). "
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
         "help": "Force nmap to send at least N packets/sec. 0 = nmap decides. Raising "
                 "it speeds up a big scan but is louder and can stress slow links."},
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
        {"key": "wifi_scan_seconds", "label": "Duration (s)", "kind": "int",
         "default": 30, "min": 1, "max": 3600, "help": "How long to listen (airodump-ng)."},
        {"key": "wifi_scan_channel", "label": "Channel", "kind": "text", "default": "",
         "maxlen": 4, "pattern": r"^[0-9]+$",
         "help": "Blank = channel-hop; else lock to this 2.4/5 GHz channel number."},
        {"key": "wifi_iface", "label": "Adapter interface", "kind": "text", "default": "",
         "maxlen": 32, "pattern": r"^[A-Za-z0-9._:-]+$",
         "help": "Blank = auto-detect the RTL8188EUS USB adapter by driver/chipset."},
    ],
    "blue.capture_tshark": [
        {"key": "capture_seconds", "label": "Duration (s)", "kind": "int",
         "default": 30, "min": 1, "max": 3600, "help": "Capture stop time."},
        {"key": "capture_iface", "label": "Interface", "kind": "text", "default": "",
         "maxlen": 32, "pattern": r"^[A-Za-z0-9._:-]+$",
         "help": "Blank = auto (default route / first up)."},
        {"key": "capture_filter", "label": "BPF filter", "kind": "text", "default": "",
         "maxlen": 200, "help": "e.g. 'not port 22' to exclude the SSH session."},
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
         "help": "CIDR/IP list marked in-scope among what Zeek passively observes. "
                 "Blank = nothing in scope (observed hosts are never actively probed)."},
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
         "help": "Suricata HOME_NET (the networks it defends). Blank = no active follow-up. "
                 "Needs a cached ruleset first (run `sentinel ids-update`)."},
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
                "wifi_scan_seconds", "wifi_scan_channel", "wifi_iface")

# Form fields that carry a SECRET: they must never be persisted (the launch
# sidecar, the schedule store, the run JSON, the report) or echoed back. Kept
# OFF the options dict by construction — handled only by credentials_from_form /
# apply_credentials, and scrubbed defensively in save_launch.
SECRET_FORM_FIELDS = ("scan_credentials",)


def _steps(config, workflow: str) -> List[str]:
    wf = load_workflows(config).get(workflow)
    return wf.get("steps", []) if isinstance(wf, dict) else []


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
            for m in _steps(config, workflow) if m in OPTION_GROUPS}


# spec.key -> Config attr whose current value is the field's default (so Settings
# changes to default scan options flow into the launcher).
_DEFAULT_FROM_CONFIG = {
    "nmap_pn": "nmap_pn", "nmap_timeout": "nmap_timeout",
    "nmap_broad_timeout_floor": "nmap_broad_timeout_floor",
    "nmap_top_ports": "nmap_top_ports",
    "nmap_timing": "nmap_timing", "nmap_privileged": "nmap_privileged",
    "capture_seconds": "capture_seconds", "capture_iface": "capture_iface",
    "capture_filter": "capture_filter", "capture_max_packets": "capture_max_packets",
    "passive_intel_interface": "passive_intel_interface",
    "passive_intel_pcap": "passive_intel_pcap", "passive_intel_scope": "passive_intel_scope",
    "ids_interface": "ids_interface", "ids_pcap": "ids_pcap", "ids_scope": "ids_scope",
    "wifi_scan_seconds": "wifi_scan_seconds", "wifi_scan_channel": "wifi_scan_channel",
    "wifi_iface": "wifi_iface",
}


def _resolve(spec: dict, config) -> dict:
    s = dict(spec)
    attr = _DEFAULT_FROM_CONFIG.get(spec["key"])
    if attr and hasattr(config, attr):
        s["default"] = getattr(config, attr)
    return s


def workflow_option_groups(config, workflow: str) -> List[Tuple[str, list]]:
    """[(module, specs)] for the modules in `workflow` that have options, with
    each spec's default resolved from the current config."""
    return [(mod, [_resolve(s, config) for s in OPTION_GROUPS[mod]])
            for mod in _steps(config, workflow) if mod in OPTION_GROUPS]


def _parse_one(spec: dict, form: dict):
    key, kind = spec["key"], spec["kind"]
    raw = form.get(key)
    if kind == "bool":
        return raw in ("1", "true", "on", "yes") if raw is not None else bool(spec["default"])
    if kind == "int":
        if raw is None or raw == "":
            return int(spec["default"])
        try:
            n = int(raw)
        except (ValueError, TypeError):
            raise ValueError(f"{spec['label']} must be a whole number")
        if n < spec["min"] or n > spec["max"]:
            raise ValueError(f"{spec['label']} must be between {spec['min']} and {spec['max']}")
        return n
    if kind == "choice":
        choices = [c[0] for c in spec["choices"]]
        if raw is None or raw == "":
            return spec["default"]
        if raw not in choices:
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
# Budget fields: form key -> (option key, min, max). Blank = use profile default.
_ENRICH_BUDGETS = {
    "en_max_depth": ("max_depth", 1, 50),
    "en_max_total_tasks": ("max_total_tasks", 1, 100_000),
    "en_wall_clock_seconds": ("wall_clock_seconds", 1, 86_400),
}


def _csv(raw):
    """Parse a comma-separated form field; None when absent/blank (-> profile default)."""
    if raw is None:
        return None
    raw = raw.strip()
    if raw == "":
        return None
    return [p.strip() for p in raw.split(",") if p.strip()]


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
    for field_key, (opt_key, lo, hi) in _ENRICH_BUDGETS.items():
        raw = (form.get(field_key) or "").strip()
        if raw == "":
            continue
        try:
            n = int(raw)
        except (ValueError, TypeError):
            raise ValueError(f"{opt_key} must be a whole number")
        if n < lo or n > hi:
            raise ValueError(f"{opt_key} must be between {lo} and {hi}")
        out[opt_key] = n
    cats = _csv(form.get("en_categories"))
    if cats is not None:
        bad = [c for c in cats if c not in ALL_CATEGORIES]
        if bad:
            raise ValueError(f"unknown enrichment category: {', '.join(bad)}")
        out["enabled_categories"] = cats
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
        from core.scope import parse_scope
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


def _truthy(v) -> bool:
    return str(v).strip().lower() in ("1", "true", "on", "yes")


def enrichment_from_options(core_config, workflow: str, options: dict):
    """Build the per-run EnrichmentOptions from parsed launcher options.
    Precedence: form profile+overrides > workflow's declared profile > default.
    A workflow with no profile and no form profile -> legacy (every rule fires)."""
    prof = options.get("profile") or profile_for(core_config, workflow)
    if not prof:
        return legacy_options(core_config)
    overrides = {k: options[k] for k in
                 ("max_depth", "max_total_tasks", "wall_clock_seconds",
                  "enabled_categories", "nse_categories")
                 if options.get(k) is not None}
    return resolve_options(profile=prof, overrides=overrides, config=core_config)


def credentials_from_form(form: dict) -> str:
    """The optional per-run credentials secret (user:pass) from the launch form, or
    '' when absent/blank. Validated (length + user:pass shape) so a malformed value
    is a 400, never a silent misconfig. The value NEVER enters the options dict —
    the caller applies it onto the per-run Config via apply_credentials, so it is
    not persisted to the launch sidecar, the schedule store, the run JSON, or the
    report. Only used to flip core.credentials.has_credentials -> True so the
    orchestrator's credentialed checks are not skipped at deep/paranoid/max depth."""
    raw = (form.get("scan_credentials") or "").strip()
    if not raw:
        return ""
    if len(raw) > 256:
        raise ValueError("credentials are too long (max 256 characters)")
    if ":" not in raw or not raw.split(":", 1)[0]:
        raise ValueError("credentials must be in user:pass form")
    return raw


def apply_credentials(run_config, credentials: str):
    """Return run_config with the per-run credentials secret applied (no mutation of
    the passed config). '' leaves it unchanged. The secret lives ONLY on this
    in-memory per-run Config, never on disk."""
    if not credentials:
        return run_config
    return dataclasses.replace(run_config, scan_credentials=credentials)


def config_from_options(core_config, options: dict, target: str = ""):
    """Return a COPY of core_config with per-run overrides applied (no mutation).
    `target` (optional) lets blank scope fields fall back to the scanned network."""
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
    # NEEDS service versions (-sV) and OS (-O): without them vuln_match, cve_verify,
    # exploit_lookup and os_fingerprint are all starved. Two-phase keeps -sV cheap
    # (stage 3 probes only the open ports). Derive ONLY when the operator left the
    # control unset (None) — an explicit on/off always wins. Mirrored for the CLI by
    # recon reading these same flags; this is the dashboard/scheduler path.
    if profile_wants_fingerprint(options.get("profile", "")):
        if overrides.get("nmap_version") is None:
            overrides["nmap_version"] = True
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
        _spec = str(overrides.get("nmap_port_spec",
                                  getattr(core_config, "nmap_port_spec", "")) or "").strip()
        try:
            _topn = int(overrides.get("nmap_top_ports",
                                      getattr(core_config, "nmap_top_ports", 0)) or 0)
        except (TypeError, ValueError):
            _topn = 0
        if not _allp and not _spec and _topn <= 0:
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
    if "scope" in options:                    # L4 authorized scope (list)
        overrides["scope"] = list(options["scope"] or [])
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
_ORDER = ("fast", "moderate", "slow", "very-slow")


def global_estimate(core_config, workflow: str, options: dict, target: str = "") -> dict:
    """Whole-scan scope estimate (not recon alone): folds nmap recon together with
    the enrichment profile + chaining, the selected NSE categories, active CVE/web
    verification, and any timed passive-capture modules in the workflow. Returns
    {category, drivers, intrusive} — honest relative scope, never fake minutes.
    Never raises (the estimate must not break the page)."""
    from plugins.red.recon_nmap import estimate_cost
    from core.nse import NSE_CATEGORY_META, DANGEROUS_NSE_CATEGORIES

    try:
        cfg = config_from_options(core_config, options)
        base = estimate_cost(cfg, target or "")
    except Exception:  # noqa: BLE001
        base = {"category": "moderate", "drivers": [], "intrusive": False}
    idx = _ORDER.index(base["category"]) if base.get("category") in _ORDER else 1
    drivers = list(base.get("drivers", []))
    intrusive = bool(base.get("intrusive"))

    def bump(level: str):
        nonlocal idx
        idx = max(idx, _ORDER.index(level))

    try:
        steps = _steps(core_config, workflow)
    except Exception:  # noqa: BLE001
        steps = []

    # Enrichment contributes only when the workflow actually enriches (a profile is
    # in play). A no-profile/legacy workflow (quick_recon, full_audit) adds nothing.
    enr = None
    try:
        if options.get("profile") or profile_for(core_config, workflow):
            enr = enrichment_from_options(core_config, workflow, options)
    except Exception:  # noqa: BLE001
        enr = None
    if enr is not None and getattr(enr, "profile", ""):
        prof = enr.profile
        cats = set(getattr(enr, "enabled_categories", ()) or ())
        drivers.append(f"{prof} enrichment")
        if prof == "deep":
            bump("slow")
        elif prof in ("paranoid", "max"):
            bump("very-slow")
        if "fixpoint_loop" in cats:
            if (getattr(enr, "max_total_tasks", 1) or 0) == 0 or \
               (getattr(enr, "wall_clock_seconds", 1) or 0) == 0:
                drivers.append("uncapped enrichment (runs to convergence)")
            else:
                drivers.append("iterative enrichment (fixpoint loop)")
            bump("slow")
        if "nse" in cats:
            nse = sorted(getattr(enr, "nse_categories", ()) or ())
            if nse:
                danger = [c for c in nse if c in DANGEROUS_NSE_CATEGORIES]
                caution = [c for c in nse
                           if NSE_CATEGORY_META.get(c, {}).get("danger") == "caution"]
                label = "NSE: %d categor%s" % (len(nse), "y" if len(nse) == 1 else "ies")
                if danger:
                    label += " incl. %d crash-risk" % len(danger)
                drivers.append(label)
                bump("slow")
                if danger:
                    bump("very-slow")
                    intrusive = True
                elif caution:
                    intrusive = True
        if "cve_verify" in cats:
            drivers.append("active CVE verification (nuclei)")
            bump("slow")
            intrusive = True
        if "vhost" in cats:
            drivers.append("virtual-host probing")
        if {"cert_discovery", "dns_discovery"} & cats:
            drivers.append("cert/DNS target discovery")
        if getattr(enr, "credentialed", False):
            drivers.append("credentialed checks")

    if _HEAVY_CAPTURE_STEPS & set(steps):
        drivers.append("timed passive capture")
        bump("slow")
    if "red.pd_scan" in steps:
        drivers.append("active web probing (httpx/nuclei)")
        bump("slow")
        intrusive = True

    seen: list = []
    for d in drivers:
        if d not in seen:
            seen.append(d)
    out = {"category": _ORDER[idx], "drivers": seen, "intrusive": intrusive}
    # Effective recon settings (so the launcher reflects the derived -sV / -O /
    # technique / ports the profile+preset+depth decide). Only when recon runs.
    if "red.recon_nmap" in steps:
        try:
            from plugins.red.recon_nmap import effective_recon
            eff = effective_recon(cfg, target or "")
        except Exception:  # noqa: BLE001
            eff = {}
        if eff:
            out["effective"] = eff
    return out


# --- launch sidecar (for re-run prefill) ----------------------------------
def save_launch(config, run_id: str, workflow: str, target: str, options: dict) -> None:
    if not valid_run_id(run_id):
        return
    p = safe_path(config.reports_dir, f"{run_id}.launch.json")
    if not p:
        return
    config.reports_dir.mkdir(parents=True, exist_ok=True)
    # Defense-in-depth: a secret must never reach the sidecar even if a caller
    # mistakenly folded one into options (credentials ride a separate path).
    safe_opts = {k: v for k, v in (options or {}).items() if k not in SECRET_FORM_FIELDS}
    try:
        p.write_text(json.dumps({"workflow": workflow, "target": target,
                                 "options": safe_opts}), encoding="utf-8")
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
