# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Runtime configuration for a Sentinel run.

A single dataclass carries every knob the core and plugins read. Defaults are
safe for the Pi today: mock hardware, unprivileged nmap, offensive modules off.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


def _default_root() -> Path:
    """Project root = the directory that contains this package.

    Lets `data/results`, `data/models`, etc. resolve no matter the CWD.
    """
    return Path(__file__).resolve().parent.parent


@dataclass
class Config:
    root: Path = field(default_factory=_default_root)
    wifi_iface: str = "wlan1"           # USB adapter; wlan0 is built-in
    authorized_lab: bool = False        # offensive modules refuse unless True
    use_mock_hardware: bool = True      # True until real hardware is wired
    nmap_privileged: bool = False       # True -> -sS/-O (needs root); else -sT

    # --- nmap recon tuning (red.recon_nmap reads these) -------------------
    # Tri-state: None = auto (fast for /24-or-larger targets, full otherwise);
    # True = force fast (top-100, no -sV/-O); False = force full (top-1000 + -sV).
    nmap_fast: Optional[bool] = None
    nmap_top_ports: int = 0             # 0 = auto (100 fast / 1000 full); else override
    nmap_timeout: int = 300             # nmap --host-timeout seconds (0 disables)
    nmap_timing: str = "4"              # nmap -T<timing> (0-5); 4 = aggressive
    nmap_pn: bool = False               # -Pn: skip host discovery (slow on big CIDRs)
    # --- full nmap option set (extends the above; presets map fast/full onto
    # these). All default-inert: empty/None means "use the fast/full default",
    # so an unconfigured recon behaves exactly as before. ---
    nmap_preset: str = ""               # "" | quick | standard | thorough | deep | custom
    nmap_scan_type: str = ""            # "" auto(-sS if root else -sT); syn|connect|udp|ack
    nmap_ping_only: bool = False        # -sn: host discovery only (no port scan)
    nmap_all_ports: bool = False        # -p- : all 65535 ports (very slow)
    nmap_port_spec: str = ""            # custom -p spec, e.g. "22,80,443,8000-8100"
    nmap_version: Optional[bool] = None       # -sV on/off; None = fast/full default
    nmap_version_intensity: Optional[int] = None  # 0-9; only sent when -sV is on
    nmap_os: Optional[bool] = None            # -O on/off (root-gated); None = default
    nmap_scripts: str = ""              # "" none | "default" | comma categories (safe,vuln,…)
    # --- Scan Engine v2 (P3): two-phase recon (speed). Pure nmap, no new tool
    # or privilege. Default on; byte-identical single-pass when disabled. ---
    nmap_two_phase: bool = True         # split cheap port-discovery from -sV (open ports only)
    nmap_host_discovery: bool = True    # stage 1 nmap -sn on ranges (auto-skip: single host / -Pn)
    nmap_fast_backend: str = "nmap"     # stage-2 port engine; "rustscan" seam falls back to nmap

    # --- Wi-Fi scan tuning (red.wifi_scan reads these) --------------------
    # wifi_iface (above) "" / a non-present name -> auto-detect the RTL8188EUS
    # USB adapter by driver/chipset; set it to a present iface to pin one.
    wifi_scan_seconds: int = 30         # bounded airodump-ng capture duration
    wifi_scan_channel: str = ""         # "" -> channel-hop; else lock to this channel

    # --- packet capture tuning (blue.capture_tshark reads these) ----------
    capture_iface: str = ""             # "" -> auto-select (default route / first up)
    capture_seconds: int = 30           # primary stop: -a duration:
    capture_max_packets: int = 20000    # stop: -c
    capture_max_filesize_kb: int = 51200  # stop: -a filesize:
    capture_filter: str = ""            # optional BPF, e.g. "not port 22" (exclude SSH)

    # --- ESP32-S3 wireless sensor (blue.esp_sensor reads these) -----------
    # Serial is PRIMARY (the flashed firmware defaults to MODE_SNIFFER = serial
    # only). esp_url is the alternate HTTP path for a MODE_CONNECTED reflash.
    esp_serial_port: str = "/dev/ttyACM0"  # S3 native-USB / UART bridge port
    esp_baud: int = 115200
    esp_url: str = ""                      # e.g. http://10.10.1.50 (MODE_CONNECTED)
    esp_listen_seconds: int = 30           # bounded read/poll duration
    esp_bridge_enabled: bool = True        # dashboard persistent serial bridge: FIRST-BOOT
                                           # default only. The dashboard toggle persists an
                                           # override (data/state/esp_bridge.json) that wins.
                                           # When on, the bridge owns the port and
                                           # blue.esp_sensor stands down. Two-way env override:
                                           # SENTINEL_ESP_BRIDGE=1/true/on or =0/false/off.

    # --- Scan Engine v2: trigger engine (core/triggers.py) ----------------
    # All default-safe: triggers are ON but INERT while workflows/triggers.yaml
    # ships empty, so a run behaves exactly as before. Budgets bound any future
    # follow-up chain. (env > stored > default, parsed in from_env.)
    triggers_enabled: bool = True          # master switch for the trigger engine
    max_triggered_tasks: int = 50          # cap on follow-up tasks run per run
    max_trigger_depth: int = 3             # hops: original modules = depth 0
    chain_wall_clock_seconds: int = 600    # overall wall-clock cap for the chain

    # --- Scan Engine v2: detection engine (core/detect/, red.detect) ------
    # Read-only template checks against discovered services. Bounded by a
    # per-request timeout, a per-host rate cap, and a per-run request budget.
    detect_templates_dir: str = "detections"   # template root (abs, or under root)
    detect_timeout_seconds: float = 7.0        # per-request connect+read timeout
    detect_max_redirects: int = 2              # same-host HTTP redirects followed
    detect_max_body_bytes: int = 65536         # HTTP body captured (~64KB)
    detect_per_host_interval_seconds: float = 0.5  # min gap between requests to a host
    detect_max_requests: int = 300             # per-run total request budget
    detect_evidence_bytes: int = 2048          # finding evidence cap (~2KB)

    # --- Scan Engine v2 (P4): CVE matching + EPSS/KEV prioritization ------
    # blue.vuln_match reads the local cache built offline by `sentinel vuln-sync`.
    # All scan-time; no network. Thresholds pick which non-KEV CVEs surface
    # individually (KEV always does). (env > stored > default.)
    vuln_db_path: str = "data/state/vuln.sqlite"   # local cache (abs, or under root)
    vuln_min_confidence: str = "medium"            # "high" | "medium" | "low"
    vuln_max_findings_per_service: int = 10        # per-service cap; remainder -> rollup
    vuln_epss_threshold: float = 0.10              # non-KEV EPSS prob to surface individually
    vuln_cvss_threshold: float = 7.0               # non-KEV CVSS base to surface individually

    # P5 correlation: a TERMINAL pass (after steps + the trigger queue drain)
    # that joins facts/findings across modules into higher-order "chain" findings
    # via workflows/correlations.yaml. Pure local analysis; never re-triggers.
    correlate_enabled: bool = True                 # master switch for correlation
    correlate_max_chains: int = 100                # cap on emitted chains per run
    correlate_risk_escalation: bool = True         # KEV/chain grade overlay (documented)

    # --- derived paths (never serialized into run JSON) -------------------
    @property
    def results_dir(self) -> Path:
        return self.root / "data" / "results"

    @property
    def logs_dir(self) -> Path:
        return self.root / "data" / "logs"

    @property
    def models_dir(self) -> Path:
        return self.root / "data" / "models"

    @property
    def captures_dir(self) -> Path:
        return self.root / "captures"

    @property
    def reports_dir(self) -> Path:
        return self.root / "data" / "reports"

    def ensure_dirs(self) -> None:
        """Create the writable directories a run needs. Idempotent."""
        for d in (self.results_dir, self.logs_dir, self.models_dir, self.captures_dir):
            d.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_env(cls) -> "Config":
        """Build a Config, letting environment variables override defaults.

        Offensive modules are double-gated (see the orchestrator):
          * SENTINEL_AUTHORIZED_LAB=1 asserts this appliance lives in an
            isolated, authorized lab -> sets `authorized_lab` here.
          * SENTINEL_AUTHORIZED=1 (or the `--i-am-authorized` run flag) is the
            separate per-invocation confirmation, handled at run time.
        Both must hold before an offensive module executes.
        """
        cfg = cls()
        if os.environ.get("SENTINEL_AUTHORIZED_LAB") == "1":
            cfg.authorized_lab = True
        iface = os.environ.get("SENTINEL_WIFI_IFACE")
        if iface:
            cfg.wifi_iface = iface
        if os.environ.get("SENTINEL_NMAP_PRIVILEGED") == "1":
            cfg.nmap_privileged = True
        if os.environ.get("SENTINEL_REAL_HARDWARE") == "1":
            cfg.use_mock_hardware = False
        # nmap recon tuning (env overrides defaults; CLI flags later override these)
        if os.environ.get("SENTINEL_NMAP_FAST") is not None:
            cfg.nmap_fast = os.environ["SENTINEL_NMAP_FAST"] == "1"
        for env_key, attr in (("SENTINEL_NMAP_TOP_PORTS", "nmap_top_ports"),
                              ("SENTINEL_NMAP_TIMEOUT", "nmap_timeout")):
            raw = os.environ.get(env_key)
            if raw:
                try:
                    setattr(cfg, attr, int(raw))
                except ValueError:
                    pass
        timing = os.environ.get("SENTINEL_NMAP_TIMING")
        if timing:
            cfg.nmap_timing = timing
        if os.environ.get("SENTINEL_NMAP_PN") == "1":
            cfg.nmap_pn = True
        # two-phase recon (P3): two-way bool env overrides, string backend
        for env_key, attr in (("SENTINEL_RECON_TWO_PHASE", "nmap_two_phase"),
                              ("SENTINEL_RECON_HOST_DISCOVERY", "nmap_host_discovery")):
            raw = os.environ.get(env_key)
            if raw is not None:
                v = raw.strip().lower()
                if v in ("1", "true", "yes", "on"):
                    setattr(cfg, attr, True)
                elif v in ("0", "false", "no", "off"):
                    setattr(cfg, attr, False)
        backend = os.environ.get("SENTINEL_RECON_FAST_BACKEND")
        if backend:
            cfg.nmap_fast_backend = backend.strip().lower()
        # Wi-Fi scan tuning
        raw = os.environ.get("SENTINEL_WIFI_SCAN_SECONDS")
        if raw:
            try:
                cfg.wifi_scan_seconds = int(raw)
            except ValueError:
                pass
        chan = os.environ.get("SENTINEL_WIFI_SCAN_CHANNEL")
        if chan is not None:
            cfg.wifi_scan_channel = chan
        # packet capture tuning
        iface = os.environ.get("SENTINEL_CAPTURE_IFACE")
        if iface:
            cfg.capture_iface = iface
        for env_key, attr in (("SENTINEL_CAPTURE_SECONDS", "capture_seconds"),
                              ("SENTINEL_CAPTURE_MAX_PACKETS", "capture_max_packets"),
                              ("SENTINEL_CAPTURE_MAX_FILESIZE_KB", "capture_max_filesize_kb")):
            raw = os.environ.get(env_key)
            if raw:
                try:
                    setattr(cfg, attr, int(raw))
                except ValueError:
                    pass
        cfilter = os.environ.get("SENTINEL_CAPTURE_FILTER")
        if cfilter is not None:
            cfg.capture_filter = cfilter
        # ESP32-S3 wireless sensor
        port = os.environ.get("SENTINEL_ESP_SERIAL_PORT")
        if port:
            cfg.esp_serial_port = port
        esp_url = os.environ.get("SENTINEL_ESP_URL")
        if esp_url is not None:
            cfg.esp_url = esp_url
        for env_key, attr in (("SENTINEL_ESP_BAUD", "esp_baud"),
                              ("SENTINEL_ESP_LISTEN_SECONDS", "esp_listen_seconds")):
            raw = os.environ.get(env_key)
            if raw:
                try:
                    setattr(cfg, attr, int(raw))
                except ValueError:
                    pass
        raw = os.environ.get("SENTINEL_ESP_BRIDGE")
        if raw is not None:
            v = raw.strip().lower()
            if v in ("1", "true", "yes", "on"):
                cfg.esp_bridge_enabled = True
            elif v in ("0", "false", "no", "off"):
                cfg.esp_bridge_enabled = False
            # anything else (unset handled above) leaves the dataclass default
        # Scan Engine v2 trigger config
        raw = os.environ.get("SENTINEL_TRIGGERS_ENABLED")
        if raw is not None:
            v = raw.strip().lower()
            if v in ("1", "true", "yes", "on"):
                cfg.triggers_enabled = True
            elif v in ("0", "false", "no", "off"):
                cfg.triggers_enabled = False
        for env_key, attr in (("SENTINEL_MAX_TRIGGERED_TASKS", "max_triggered_tasks"),
                              ("SENTINEL_MAX_TRIGGER_DEPTH", "max_trigger_depth"),
                              ("SENTINEL_CHAIN_WALL_CLOCK_SECONDS", "chain_wall_clock_seconds")):
            raw = os.environ.get(env_key)
            if raw:
                try:
                    setattr(cfg, attr, int(raw))
                except ValueError:
                    pass
        # Scan Engine v2 detection config
        tdir = os.environ.get("SENTINEL_DETECT_TEMPLATES_DIR")
        if tdir:
            cfg.detect_templates_dir = tdir
        for env_key, attr, cast in (
                ("SENTINEL_DETECT_TIMEOUT", "detect_timeout_seconds", float),
                ("SENTINEL_DETECT_RATE_INTERVAL", "detect_per_host_interval_seconds", float),
                ("SENTINEL_DETECT_MAX_REQUESTS", "detect_max_requests", int),
                ("SENTINEL_DETECT_MAX_BODY_BYTES", "detect_max_body_bytes", int),
                ("SENTINEL_DETECT_EVIDENCE_BYTES", "detect_evidence_bytes", int)):
            raw = os.environ.get(env_key)
            if raw:
                try:
                    setattr(cfg, attr, cast(raw))
                except ValueError:
                    pass
        # Scan Engine v2 (P4) vuln config
        vdb = os.environ.get("SENTINEL_VULN_DB")
        if vdb:
            cfg.vuln_db_path = vdb
        mc = os.environ.get("SENTINEL_VULN_MIN_CONFIDENCE")
        if mc:
            cfg.vuln_min_confidence = mc.strip().lower()
        for env_key, attr, cast in (
                ("SENTINEL_VULN_MAX_PER_SERVICE", "vuln_max_findings_per_service", int),
                ("SENTINEL_VULN_EPSS_THRESHOLD", "vuln_epss_threshold", float),
                ("SENTINEL_VULN_CVSS_THRESHOLD", "vuln_cvss_threshold", float)):
            raw = os.environ.get(env_key)
            if raw:
                try:
                    setattr(cfg, attr, cast(raw))
                except ValueError:
                    pass
        # Scan Engine v2 (P5) correlation config
        for env_key, attr in (("SENTINEL_CORRELATE_ENABLED", "correlate_enabled"),
                              ("SENTINEL_CORRELATE_RISK_ESCALATION", "correlate_risk_escalation")):
            raw = os.environ.get(env_key)
            if raw is not None:
                v = raw.strip().lower()
                if v in ("1", "true", "yes", "on"):
                    setattr(cfg, attr, True)
                elif v in ("0", "false", "no", "off"):
                    setattr(cfg, attr, False)
        raw = os.environ.get("SENTINEL_CORRELATE_MAX_CHAINS")
        if raw:
            try:
                cfg.correlate_max_chains = int(raw)
            except ValueError:
                pass
        return cfg
