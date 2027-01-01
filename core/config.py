# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Runtime configuration for a Sentinel run.

A single dataclass carries every knob the core and plugins read. Defaults are
safe for the Pi today: mock hardware, unprivileged nmap. The lab authorization is on by
default, and the scope lock holds always.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from core.state import make_folder


def _default_root() -> Path:
    """Project root = the directory that contains this package.

    Lets `data/results`, `data/models`, etc. resolve no matter the CWD.
    """
    return Path(__file__).resolve().parent.parent


# --- deploy/sentinel.env, for a process systemd did not start --------------
_ENV_LINE_RE = re.compile(r"\s*(?:export\s+)?(SENTINEL_[A-Z0-9_]+)\s*=(.*)")


def env_file_path(root) -> Path:
    return Path(root) / "deploy" / "sentinel.env"


def read_env_file(path) -> Dict[str, str]:
    """The SENTINEL_* settings in an env file, read as systemd reads it for the services:
    one KEY=VALUE per line, the last one wins, a value may be quoted, and a line that
    starts with # or ; is a comment. {} when the file is missing or unreadable."""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    out: Dict[str, str] = {}
    for line in text.splitlines():
        m = _ENV_LINE_RE.fullmatch(line)
        if m is None:
            continue
        value = m.group(2).strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            quote, value = value[0], value[1:-1]
            if quote == '"':
                value = re.sub(r'\\(["\\$`])', r"\1", value)
        out[m.group(1)] = value
    return out


def load_env_file(root) -> List[str]:
    """Give this process the settings the services run with: every SENTINEL_* line of
    ``deploy/sentinel.env`` the environment does not already have. A variable that is
    set, even to nothing, wins. Returns the names that were added.

    The dashboard's own switches (SENTINEL_DASH_*) are left out: they belong to the
    service systemd starts, and nothing a shell runs should turn them on."""
    added = []
    for key, value in read_env_file(env_file_path(root)).items():
        if key not in os.environ and not key.startswith("SENTINEL_DASH_"):
            os.environ[key] = value
            added.append(key)
    return added


# --- small env-override helpers (used by Config.from_env for the v3 keys) --
def _env_str(cfg, attr: str, env_key: str) -> None:
    raw = os.environ.get(env_key)
    if raw is not None:
        setattr(cfg, attr, raw)


def _env_int(cfg, attr: str, env_key: str) -> None:
    raw = os.environ.get(env_key)
    if raw:
        try:
            setattr(cfg, attr, int(raw))
        except ValueError:
            pass


def _env_bool(cfg, attr: str, env_key: str) -> None:
    raw = os.environ.get(env_key)
    if raw is None:
        return
    v = raw.strip().lower()
    if v in ("1", "true", "yes", "on"):
        setattr(cfg, attr, True)
    elif v in ("0", "false", "no", "off"):
        setattr(cfg, attr, False)


@dataclass
class Config:
    root: Path = field(default_factory=_default_root)
    wifi_iface: str = "wlan1"           # USB adapter; wlan0 is built-in
    authorized_lab: bool = True         # authorized-lab appliance: offensive/intrusive
                                        # work is ON by default. Opt out with
                                        # SENTINEL_AUTHORIZED_LAB=0 (or authorized_lab=False).
    use_mock_hardware: bool = True      # True until real hardware is wired
    nmap_privileged: bool = False       # True -> -sS/-O (needs root); else -sT

    # --- nmap recon tuning (red.recon_nmap reads these) -------------------
    # Tri-state: None = auto (fast for /24-or-larger targets, full otherwise);
    # True = force fast (top-100, no -sV/-O); False = force full (top-1000 + -sV).
    nmap_fast: Optional[bool] = None
    nmap_top_ports: int = 0             # 0 = auto (100 fast / 1000 full); else override
    nmap_timeout: int = 300             # nmap --host-timeout seconds (0 disables)
    # Breadth-aware floor for --host-timeout: a wide port sweep (-p- / >1024 ports)
    # cannot finish in a small fixed per-host budget, so a configured positive
    # host-timeout is RAISED (never lowered) to this floor for broad sweeps. This
    # is why "deep"/all-ports runs no longer find hosts-up-but-0-ports on a /24.
    # 0 disables the floor (expert: a broad sweep then keeps the raw host-timeout).
    nmap_broad_timeout_floor: int = 1800
    # nmap -T<timing>; 4 = aggressive. 0, 1 and 2 stand for at most 10, 30 and 100 packets/s
    # here, and more than 10000 ports are then cut to the most common of them.
    nmap_timing: str = "4"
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
    nmap_traceroute: bool = False       # --traceroute: trace the path to each host
    nmap_reason: bool = False           # --reason: show why each port is in its state
    nmap_min_rate: int = 0              # --min-rate N packets/sec (0 = unset); above 800 it also
    #   raises the ceiling over Wi-Fi
    nmap_max_retries: Optional[int] = None  # --max-retries N (None = nmap default); thoroughness
    nmap_udp_top_ports: int = 80         # cap UDP to the top-N common UDP ports when a UDP
    #   technique meets all-ports (-p-): UDP across all 65535 ports never finishes under a
    #   per-host timeout, so -sU is bounded to this many ports; TCP keeps full coverage.
    # --- Scan Engine v2 (P3): two-phase recon (speed). Pure nmap, no new tool
    # or privilege. Default on. Off = one nmap call for everything, except where more than
    # 10000 TCP ports are asked for: that is always done in stages. ---
    nmap_two_phase: bool = True         # split cheap port-discovery from -sV (open ports only)
    nmap_host_discovery: bool = True    # stage 1 nmap -sn on ranges (auto-skip: single host / -Pn)
    nmap_thorough_discovery: bool = False  # stage 1 multi-probe (ICMP+TCP SYN/ACK+UDP) vs plain -sn
    nmap_fast_backend: str = "nmap"     # stage-2 port engine; "rustscan" seam falls back to nmap
    # --- Scan Engine v5: the host-discovery campaign (core/hostdisc.py). One nmap -sn
    # pass is not a census — on Wi-Fi a broadcast ARP sweep misses a different third of
    # the hosts each time — so stage 1 unions independent liveness methods in rounds.
    nmap_discovery_plan: str = ""        # "" auto (depth decides) | quick | standard | thorough | classic
    nmap_discovery_memory: bool = True   # re-probe hosts seen before (unicast ARP, per-LAN cache)
    nmap_discovery_passive: bool = True  # listen for hosts that announce themselves while scanning
    # Identity pass: ask every live host the four UDP services that NAME a device
    # (NetBIOS 137, SNMP 161, SSDP 1900, mDNS 5353). ~10 s for a whole /24; needs root.
    nmap_identity: bool = True
    # Microcontroller-class devices (ESPHome, Tuya, Shelly…) get their known ports, the
    # priority list and the IoT ports, but NOT a sweep of all 65535: that is minutes of
    # packets each, and it knocked devices — also ones that were not being scanned — off a
    # home Wi-Fi. True = include them anyway, at the rate they can answer. The same switch
    # decides whether red.nse_enum runs page searches and intrusive scripts on them.
    nmap_full_sweep_small_devices: bool = False
    # When they are included: one completed sweep is trusted this many days (the short
    # list is still checked every time); 0 = always sweep again.
    nmap_full_resweep_days: int = 7
    nmap_script_timeout: int = 60        # nmap --script-timeout seconds per NSE script (0 = none)

    # --- Wi-Fi scan tuning (red.wifi_scan reads these) --------------------
    # wifi_iface (above) "" / a non-present name -> the adapters are chosen by what they can
    # do (core/listening.py); set it to a present iface to pin one.
    wifi_scan_seconds: int = 0          # how long it listens; 0 = automatic: 30 s, and with an
                                        # adapter for 5 GHz 60 to 90 s
    wifi_scan_channel: str = ""         # "" -> channel-hop; else lock to this channel
    wifi_bands: str = ""                # "" -> 2.4 and 5 GHz, as far as the adapters can; "2.4"
                                        # or "5" -> only that one. Also for blue.kismet_monitor
    wifi_own_networks: str = ""         # the lab's network names / BSSIDs (CSV): the only
                                        # ones assessed. The network the appliance itself is
                                        # on, and access points that are scanned hosts, count
                                        # without being listed.

    # --- packet capture tuning (blue.capture_tshark reads these) ----------
    capture_iface: str = ""             # "" -> auto-select (default route / first up)
    capture_seconds: int = 30           # primary stop: -a duration:
    capture_max_packets: int = 20000    # stop: -c
    capture_max_filesize_kb: int = 51200  # stop: -a filesize:
    capture_filter: str = ""            # BPF, e.g. "not port 22"; "" -> the run's scope

    # --- ESP32-S3 wireless sensor (blue.esp_sensor reads these) -----------
    # Serial is PRIMARY (the flashed firmware defaults to MODE_SNIFFER = serial
    # only). esp_url is the alternate HTTP path for a MODE_CONNECTED reflash.
    esp_serial_port: str = "/dev/ttyACM0"  # S3 native-USB / UART bridge port
    esp_baud: int = 115200
    esp_url: str = ""                      # e.g. http://10.0.0.50 (MODE_CONNECTED)
    esp_listen_seconds: int = 30           # shortest listening window; through the bridge
                                           # the run's own duration counts towards it
    esp_active_sweep: bool = True          # ask the nRF24 radios for a 2.4 GHz sweep (they
                                           # only listen: status/scan/search/diag, nothing else)
    esp_scan_sweeps: int = 50              # passes for `scan`   (0 = do not send it; max 200)
    esp_search_sweeps: int = 20            # passes for `search` (0 = do not send it; max 200)
    esp_lookback_seconds: int = 0          # also read this much of the bridge's record from
                                           # before the run started
    esp_bridge_enabled: bool = True        # dashboard persistent serial bridge: FIRST-BOOT
                                           # default only. The dashboard toggle persists an
                                           # override (data/state/esp_bridge.json) that wins.
                                           # When on, the bridge owns the port and
                                           # blue.esp_sensor reads through it (core/esp_link.py).
                                           # Two-way env override:
                                           # SENTINEL_ESP_BRIDGE=1/true/on or =0/false/off.
    radio_enabled: bool = True             # the radio features (core/radio): they run in the
                                           # dashboard and only listen. Their own switches are
                                           # in data/state/radio/settings.json. SENTINEL_RADIO=0
                                           # switches all of it off.

    # --- Scan Engine v2: trigger engine (core/triggers.py) ----------------
    # All default-safe: triggers are ON but INERT while workflows/triggers.yaml
    # ships empty, so a run behaves exactly as before. Budgets bound any future
    # follow-up chain. (env > stored > default, parsed in from_env.)
    triggers_enabled: bool = True          # master switch for the trigger engine
    # The next three hold for code that calls the engine without options. A scan from a
    # page, a schedule or the command line has the budgets of its depth (core/enrichment.py).
    max_triggered_tasks: int = 50          # cap on follow-up checks on the network, per run
    max_trigger_depth: int = 3             # hops: original modules = depth 0
    chain_wall_clock_seconds: int = 600    # time spent IN the chain (steps don't count)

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
    detect_max_ports_per_host: int = 20        # web/TLS ports checked on one host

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

    # --- Scan Engine v3 (S1): Zeek passive intel (blue.passive_intel) ------
    # PASSIVE: reads a pcap or bounded live capture on the default iface; never
    # transmits/probes. in_scope marking from passive_intel_scope (empty = none); hosts
    # are recorded from passive_intel_scope, else from the run's own scope.
    passive_intel_duration_seconds: int = 60       # listening time, start-up not included
    passive_intel_max_bytes: int = 200000000       # advisory size cap (~200 MB)
    passive_intel_max_records_per_log: int = 5000  # per-log parse cap
    passive_intel_interface: str = ""              # "" -> default-route iface
    passive_intel_scope: str = ""                  # CIDR/IP list; empty = no active follow-up
    passive_intel_pcap: str = ""                   # read this pcap instead of live
    zeek_path: str = "zeek"

    # --- Scan Engine v3 (S2): Suricata IDS (blue.ids_monitor) --------------
    ids_duration_seconds: int = 60                 # inspecting time, rule loading not included
    ids_max_bytes: int = 200000000
    ids_max_records: int = 5000                    # alerts read per run
    ids_interface: str = ""                        # "" -> default-route iface
    ids_scope: str = ""                            # HOME_NET; empty = no active follow-up
    ids_pcap: str = ""                             # read this pcap instead of live
    suricata_path: str = "suricata"
    ids_ruleset_dir: str = "data/state/suricata-rules"  # gitignored cache

    # --- Scan Engine v3 (S3): Kismet wireless (blue.kismet_monitor) --------
    kismet_duration_seconds: int = 0               # 0 = automatic: 90 s, twice as long when
                                                   # one adapter listens on both bands
    kismet_max_records: int = 5000
    kismet_interface: str = ""                     # "" -> capability-detected adapter
    kismet_path: str = "kismet"
    kismet_db: str = ""                            # parse this kismetdb instead of a live run

    # --- Scan Engine v3 (S4): ProjectDiscovery active recon (red.pd_scan) --
    # ACTIVE: scope-locked + offensive-gated. Reads cached nuclei templates.
    pd_enabled: bool = True
    pd_rate_limit: int = 0                          # requests/second; 0 = 150, over Wi-Fi 60
    pd_timeout_seconds: int = 10                    # per-request timeout
    pd_max_requests: int = 1000                     # per-run request budget (advisory)
    pd_templates_dir: str = "data/state/nuclei-templates"  # gitignored cache
    pd_use_naabu: bool = False                      # optional fast-port backend (off)
    pd_nuclei_timeout_seconds: int = 420            # nuclei per web server (over Wi-Fi one takes
                                                    # 220 s); cut off = keeps its matches
    pd_nuclei_budget_seconds: int = 0               # nuclei over the whole run; 0 = automatic (30
                                                    # min; none under "max"; <= half a timed chain)
    httpx_path: str = "httpx"
    tlsx_path: str = "tlsx"
    nuclei_path: str = "nuclei"
    naabu_path: str = "naabu"

    # --- Scan Engine v4 (E3): service-type NSE deep enumeration (red.nse_enum)
    nse_enum_enabled: bool = True                   # module master switch
    nse_timeout_seconds: int = 120                  # per service; one nmap call, however many
                                                    # services it covers, gets at most 4x this
    nse_max_targets: int = 200                      # services per run; the rest is reported
    nse_max_scripts: int = 20                       # max scripts per service:port

    # --- Scan Engine v4 (E4): cert-SAN / DNS -> in-scope vhost targets (red.vhost_enum)
    vhost_enum_enabled: bool = True                 # module master switch
    vhost_max_targets: int = 100                    # per-run vhost-probe budget
    vhost_timeout_seconds: int = 10                 # per-probe timeout

    # --- Scan Engine v4 (E4b): FEED cert/dns discovery (red.name_discovery) --
    # Reverse-DNS in-scope hosts -> host(hostname) facts, and grab TLS certs on
    # in-scope HTTPS services that still have no tls_cert fact -> tls_cert facts.
    # Closes the gap where nothing resolved active-recon hosts to names and certs
    # only appeared when pd_scan/passive Zeek happened to run.
    name_discovery_enabled: bool = True             # module master switch
    name_discovery_max_targets: int = 256           # per-run resolve/grab budget
    name_discovery_timeout_seconds: int = 6         # per reverse-DNS / cert grab

    # --- Scan Engine v4 (E5): CVE verification + exploit availability (red.cve_verify)
    cve_verify_enabled: bool = True                 # nuclei verification of version CVEs
    exploit_lookup_enabled: bool = True             # offline searchsploit lookup
    cve_verify_max: int = 50                         # CVEs one step or follow-up tests with nuclei
    searchsploit_path: str = "searchsploit"
    exploitdb_path: str = ""                         # optional exploit-db checkout dir (gitignored)
    exploit_timeout_seconds: int = 30

    # --- Scan Engine v4 (E6): device enrichment (blue.device_enrich)
    device_enrich_enabled: bool = True              # module master switch
    oui_db_path: str = ""                           # one more list of makers (core.oui.maker_lists)
    device_expected_vendors: str = ""               # CSV allow-list; unexpected -> rogue signal

    # --- Scan Engine v4 (E7): fixpoint loop + adaptive depth (orchestrator)
    adaptive_shallow_depth: int = 2                  # depth low-signal hosts are capped at
                                                     # when adaptive_depth is active (<= max_depth)

    # --- Scan Engine v3 (S5): baseline + change detection (core/baseline.py)
    baseline_enabled: bool = True                   # terminal diff vs the prior run

    # --- Scan Engine v3 (S6): alerting (core/notify.py) --------------------
    # DEFAULT OFF; secrets (webhook URL, SMTP creds) come from ENV only.
    alert_enabled: bool = False
    # L5: which condition groups to alert on (subset of {"kev","chain","change"}).
    # Empty = all (the notifier's default behaviour — regression-safe).
    alert_conditions: List[str] = field(default_factory=list)
    alert_webhook_url: str = ""                     # env: SENTINEL_ALERT_WEBHOOK_URL
    alert_smtp_host: str = ""                       # env: SENTINEL_ALERT_SMTP_HOST
    alert_smtp_port: int = 587
    alert_smtp_user: str = ""                       # env: SENTINEL_ALERT_SMTP_USER
    alert_smtp_from: str = ""                       # env: SENTINEL_ALERT_SMTP_FROM
    alert_smtp_to: str = ""                         # env: SENTINEL_ALERT_SMTP_TO

    # --- Scan Engine v4: the depth (core.enrichment.PROFILES) of a run for which none
    # was chosen and whose workflow declares none (core.workflows.depth_for).
    default_profile: str = "standard"               # env: SENTINEL_PROFILE

    # --- Scan Engine L4: authorized scope (the one boundary for ACTIVE work).
    # A list of hosts/CIDRs. DEFAULT EMPTY -> the guardrails fall back to the
    # single launch target (byte-identical to pre-L4); a non-empty scope bounds
    # every active follow-up to those networks (fail-closed). `lab_subnet` pins
    # the "this network" preset when auto-detection is undesirable.
    scope: List[str] = field(default_factory=list)  # env: SENTINEL_SCOPE (CSV)
    lab_subnet: str = ""                             # env: SENTINEL_LAB_SUBNET

    # --- Scan Engine L6: device self-preservation guard (the ONLY stop other
    # than convergence for an uncapped "max" run). If free disk or memory crosses
    # these floors mid-run, the run stops GRACEFULLY and says so — this protects
    # the Pi from a runaway; it is not a strength cap.
    min_free_disk_bytes: int = 300_000_000          # ~300 MB; env SENTINEL_MIN_FREE_DISK
    min_free_mem_bytes: int = 120_000_000           # ~120 MB; env SENTINEL_MIN_FREE_MEM
    # For checks that log in to a device. No module does that yet, so it is not used (a run
    # at depth "max" says so). Never in a result; env SENTINEL_SCAN_CREDENTIALS only.
    scan_credentials: str = ""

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
            make_folder(d)

    @classmethod
    def from_env(cls) -> "Config":
        """Build a Config, letting environment variables override defaults.

        Authorization is ON by default (this appliance is only ever used in an
        isolated, authorized lab): offensive/intrusive work runs without a
        per-invocation flag. The old knobs still work for an explicit opt-OUT:
          * SENTINEL_AUTHORIZED_LAB=0 (or authorized_lab=False) disables the
            whole offensive surface for a cautious run.
          * SENTINEL_AUTHORIZED=0 disables only the intrusive-script gate.
        Scope-lock still confines every active task to the declared scope.
        """
        cfg = cls()
        _env_bool(cfg, "authorized_lab", "SENTINEL_AUTHORIZED_LAB")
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
                              ("SENTINEL_NMAP_TIMEOUT", "nmap_timeout"),
                              ("SENTINEL_NMAP_BROAD_TIMEOUT_FLOOR", "nmap_broad_timeout_floor")):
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
                              ("SENTINEL_RECON_HOST_DISCOVERY", "nmap_host_discovery"),
                              ("SENTINEL_RECON_THOROUGH_DISCOVERY", "nmap_thorough_discovery"),
                              ("SENTINEL_RECON_DISCOVERY_MEMORY", "nmap_discovery_memory"),
                              ("SENTINEL_RECON_DISCOVERY_PASSIVE", "nmap_discovery_passive"),
                              ("SENTINEL_RECON_FULL_SWEEP_SMALL_DEVICES",
                               "nmap_full_sweep_small_devices"),
                              ("SENTINEL_RECON_IDENTITY", "nmap_identity")):
            raw = os.environ.get(env_key)
            if raw is not None:
                v = raw.strip().lower()
                if v in ("1", "true", "yes", "on"):
                    setattr(cfg, attr, True)
                elif v in ("0", "false", "no", "off"):
                    setattr(cfg, attr, False)
        _env_int(cfg, "nmap_script_timeout", "SENTINEL_NMAP_SCRIPT_TIMEOUT")
        _env_int(cfg, "nmap_full_resweep_days", "SENTINEL_RECON_FULL_RESWEEP_DAYS")
        dplan = os.environ.get("SENTINEL_RECON_DISCOVERY_PLAN")
        if dplan is not None and dplan.strip().lower() in (
                "", "quick", "standard", "thorough", "classic"):
            cfg.nmap_discovery_plan = dplan.strip().lower()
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
        _env_str(cfg, "wifi_own_networks", "SENTINEL_WIFI_OWN_NETWORKS")
        if os.environ.get("SENTINEL_WIFI_BANDS", "").strip() in ("2.4", "5"):
            cfg.wifi_bands = os.environ["SENTINEL_WIFI_BANDS"].strip()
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
        _env_bool(cfg, "esp_active_sweep", "SENTINEL_ESP_ACTIVE_SWEEP")
        _env_bool(cfg, "radio_enabled", "SENTINEL_RADIO")
        _env_int(cfg, "esp_scan_sweeps", "SENTINEL_ESP_SCAN_SWEEPS")
        _env_int(cfg, "esp_search_sweeps", "SENTINEL_ESP_SEARCH_SWEEPS")
        _env_int(cfg, "esp_lookback_seconds", "SENTINEL_ESP_LOOKBACK_SECONDS")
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
                ("SENTINEL_DETECT_EVIDENCE_BYTES", "detect_evidence_bytes", int),
                ("SENTINEL_DETECT_MAX_PORTS_PER_HOST", "detect_max_ports_per_host", int)):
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
        # Scan Engine v3 (S1-S6) config
        _env_str(cfg, "passive_intel_interface", "SENTINEL_PASSIVE_IFACE")
        _env_str(cfg, "passive_intel_scope", "SENTINEL_PASSIVE_SCOPE")
        _env_str(cfg, "passive_intel_pcap", "SENTINEL_PASSIVE_PCAP")
        _env_str(cfg, "zeek_path", "SENTINEL_ZEEK_PATH")
        _env_int(cfg, "passive_intel_duration_seconds", "SENTINEL_PASSIVE_DURATION")
        _env_int(cfg, "passive_intel_max_records_per_log", "SENTINEL_PASSIVE_MAX_RECORDS")
        _env_str(cfg, "ids_interface", "SENTINEL_IDS_IFACE")
        _env_str(cfg, "ids_scope", "SENTINEL_IDS_SCOPE")
        _env_str(cfg, "ids_pcap", "SENTINEL_IDS_PCAP")
        _env_str(cfg, "suricata_path", "SENTINEL_SURICATA_PATH")
        _env_str(cfg, "ids_ruleset_dir", "SENTINEL_IDS_RULESET_DIR")
        _env_int(cfg, "ids_duration_seconds", "SENTINEL_IDS_DURATION")
        _env_int(cfg, "ids_max_records", "SENTINEL_IDS_MAX_RECORDS")
        _env_str(cfg, "kismet_interface", "SENTINEL_KISMET_IFACE")
        _env_str(cfg, "kismet_path", "SENTINEL_KISMET_PATH")
        _env_str(cfg, "kismet_db", "SENTINEL_KISMET_DB")
        _env_int(cfg, "kismet_duration_seconds", "SENTINEL_KISMET_DURATION")
        _env_bool(cfg, "pd_enabled", "SENTINEL_PD_ENABLED")
        _env_bool(cfg, "pd_use_naabu", "SENTINEL_PD_USE_NAABU")
        _env_int(cfg, "pd_rate_limit", "SENTINEL_PD_RATE_LIMIT")
        _env_int(cfg, "pd_timeout_seconds", "SENTINEL_PD_TIMEOUT")
        _env_int(cfg, "pd_max_requests", "SENTINEL_PD_MAX_REQUESTS")
        _env_int(cfg, "pd_nuclei_timeout_seconds", "SENTINEL_PD_NUCLEI_TIMEOUT")
        _env_int(cfg, "pd_nuclei_budget_seconds", "SENTINEL_PD_NUCLEI_BUDGET")
        _env_str(cfg, "pd_templates_dir", "SENTINEL_PD_TEMPLATES_DIR")
        _env_bool(cfg, "nse_enum_enabled", "SENTINEL_NSE_ENABLED")
        _env_int(cfg, "nse_timeout_seconds", "SENTINEL_NSE_TIMEOUT")
        _env_int(cfg, "nse_max_targets", "SENTINEL_NSE_MAX_TARGETS")
        _env_int(cfg, "nse_max_scripts", "SENTINEL_NSE_MAX_SCRIPTS")
        _env_bool(cfg, "vhost_enum_enabled", "SENTINEL_VHOST_ENABLED")
        _env_int(cfg, "vhost_max_targets", "SENTINEL_VHOST_MAX_TARGETS")
        _env_int(cfg, "vhost_timeout_seconds", "SENTINEL_VHOST_TIMEOUT")
        _env_bool(cfg, "name_discovery_enabled", "SENTINEL_NAME_DISCOVERY_ENABLED")
        _env_int(cfg, "name_discovery_max_targets", "SENTINEL_NAME_DISCOVERY_MAX_TARGETS")
        _env_int(cfg, "name_discovery_timeout_seconds", "SENTINEL_NAME_DISCOVERY_TIMEOUT")
        _env_bool(cfg, "cve_verify_enabled", "SENTINEL_CVE_VERIFY_ENABLED")
        _env_bool(cfg, "exploit_lookup_enabled", "SENTINEL_EXPLOIT_LOOKUP_ENABLED")
        _env_int(cfg, "cve_verify_max", "SENTINEL_CVE_VERIFY_MAX")
        _env_str(cfg, "searchsploit_path", "SENTINEL_SEARCHSPLOIT_PATH")
        _env_str(cfg, "exploitdb_path", "SENTINEL_EXPLOITDB_PATH")
        _env_int(cfg, "exploit_timeout_seconds", "SENTINEL_EXPLOIT_TIMEOUT")
        _env_bool(cfg, "device_enrich_enabled", "SENTINEL_DEVICE_ENRICH_ENABLED")
        _env_str(cfg, "oui_db_path", "SENTINEL_OUI_DB_PATH")
        _env_str(cfg, "device_expected_vendors", "SENTINEL_DEVICE_EXPECTED_VENDORS")
        _env_int(cfg, "adaptive_shallow_depth", "SENTINEL_ADAPTIVE_SHALLOW_DEPTH")
        _env_str(cfg, "httpx_path", "SENTINEL_HTTPX_PATH")
        _env_str(cfg, "tlsx_path", "SENTINEL_TLSX_PATH")
        _env_str(cfg, "nuclei_path", "SENTINEL_NUCLEI_PATH")
        _env_str(cfg, "naabu_path", "SENTINEL_NAABU_PATH")
        _env_bool(cfg, "baseline_enabled", "SENTINEL_BASELINE_ENABLED")
        # S6 alerting — flag + channel settings (secrets) from ENV only.
        _env_bool(cfg, "alert_enabled", "SENTINEL_ALERT_ENABLED")
        _env_str(cfg, "alert_webhook_url", "SENTINEL_ALERT_WEBHOOK_URL")
        _env_str(cfg, "alert_smtp_host", "SENTINEL_ALERT_SMTP_HOST")
        _env_int(cfg, "alert_smtp_port", "SENTINEL_ALERT_SMTP_PORT")
        _env_str(cfg, "alert_smtp_user", "SENTINEL_ALERT_SMTP_USER")
        _env_str(cfg, "alert_smtp_from", "SENTINEL_ALERT_SMTP_FROM")
        _env_str(cfg, "alert_smtp_to", "SENTINEL_ALERT_SMTP_TO")
        _env_str(cfg, "default_profile", "SENTINEL_PROFILE")
        cfg.default_profile = cfg.default_profile.strip().lower()
        _env_str(cfg, "lab_subnet", "SENTINEL_LAB_SUBNET")
        _env_int(cfg, "min_free_disk_bytes", "SENTINEL_MIN_FREE_DISK")
        _env_int(cfg, "min_free_mem_bytes", "SENTINEL_MIN_FREE_MEM")
        _env_str(cfg, "scan_credentials", "SENTINEL_SCAN_CREDENTIALS")
        scope_env = os.environ.get("SENTINEL_SCOPE")
        if scope_env is not None:
            from core.scope import parse_scope
            try:
                cfg.scope = parse_scope(scope_env)
            except ValueError:
                cfg.scope = []          # invalid env scope -> empty (fail-closed)
        return cfg
