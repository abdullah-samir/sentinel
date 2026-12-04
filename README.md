# Sentinel

**Author:** Abdullah Samir
**Copyright:** © 2026 Abdullah Samir — Sentinel. All rights reserved.

Sentinel is a portable, battery-powered **network-security assessment appliance**
built on a Raspberry Pi 4. It pairs mature security tools with engineered layers:
**orchestration** (one-press workflows), **intelligence** (on-device analysis),
and **reporting** (automatic findings reports), behind a tiny stable core with
auto-discovered plugins (`plugins/red`, `plugins/blue`, `plugins/ml`), a shared
JSON result store, a FastAPI dashboard, and hardware behind mock interfaces.

This is a university Seminar + PBL (CSE 315) project; the emphasis is on the
platform engineering around the tools.

## Overview

- **Core** (`core/`) — schema, module contract, registry, orchestrator, store,
  interface-reservation state, and the `sentinel` CLI.
- **Plugins** (`plugins/`) — role-organized modules (recon, Wi-Fi scan, capture,
  ESP sensor, …), auto-discovered; adding a module is "drop a file in a folder".
- **Dashboard** (`dashboard/`) — a FastAPI web UI (scans, scheduling, live view,
  interfaces panel, reports) served locally.
- **Reporting** (`reporting/`) — renders run results to HTML/PDF.
- **ESP32 firmware** (`esp32/`) — an ESP32-S3 passive wireless-attack detector.

See `CLAUDE.md` for the full design brief and `deploy/README.md` for deployment.

## Capabilities (Scan Engine v2 + v3)

Beyond the Phase-0 skeleton, Sentinel now runs a full assess → correlate → report
pipeline. Facts flow into a per-run **knowledge base** (SQLite); a declarative
**trigger engine** (`workflows/triggers.yaml`, scope-locked fail-closed + budget-
bounded) chains discovery into follow-up analysis; a terminal **correlation** pass
(`workflows/correlations.yaml`) joins evidence across modules into higher-order
"attack chain" findings; **baseline** diffing flags changes vs. the previous run;
optional **alerting** notifies on new KEV/critical findings; and the **report**
renders an executive summary, prioritized exposures, and attack chains.

### Modules (auto-discovered; organized by role)

| Module | Role | What it does |
|---|---|---|
| `red.recon_nmap` | red | Two-phase nmap recon (discovery → bounded service/OS scan) |
| `red.detect` | red | Read-only TLS/HTTP/TCP detection templates against discovered services |
| `red.pd_scan` | red | **(v3)** Active ProjectDiscovery recon (httpx/tlsx/nuclei), curated non-intrusive templates, scope-locked |
| `red.wifi_scan` | red | Passive Wi-Fi recon on a monitor adapter (hardware-gated) |
| `blue.capture_tshark` | blue | Bounded wired packet capture → pcap + summary findings |
| `blue.vuln_match` | blue | **(v2)** Offline CVE matching from the local cache, ranked KEV → EPSS → CVSS |
| `blue.passive_intel` | blue | **(v3)** Zeek passive intel (pcap or bounded live) → host/service/web/TLS facts |
| `blue.ids_monitor` | blue | **(v3)** Suricata passive IDS (af-packet, never inline) → alert findings |
| `blue.kismet_monitor` | blue | **(v3)** Passive Kismet wireless monitor on a capability-detected adapter |
| `blue.esp_sensor` | blue | Ingest wireless-attack detections from the ESP32-S3 node |

Terminal passes (not modules): **correlation** (`core/correlate.py`), **baseline/
change detection** (`core/baseline.py`), **alerting** (`core/notify.py`).

### Workflows (`workflows/workflows.yaml`)

`quick_recon` · `capture_only` · `wifi_scan` · `esp_monitor` · `full_audit` ·
`web_audit` · `vuln_audit` · `passive_intel` · `ids_monitor` · `kismet_monitor` ·
`asset_discovery`

### CLI

`sentinel modules | workflows | run <wf> [--target CIDR] | report <run> | analyze
| wifi-check | dashboard`. **Out-of-band cache builders (online; run before an
assessment, never during a scan):** `sentinel vuln-sync` (NVD/EPSS/KEV →
`data/state/vuln.sqlite`), `sentinel ids-update` (Suricata ruleset), `sentinel
pd-update` (nuclei templates). All downloaded data stays gitignored under
`data/state/` and is never committed.

### Key config (env > stored > default)

`authorized_lab`, `nmap_privileged`, `triggers_enabled`, `correlate_enabled`,
`correlate_risk_escalation`, `vuln_*` (match thresholds), `passive_intel_*`,
`ids_*`, `kismet_*`, `pd_*`, `baseline_enabled`, `alert_*` (webhook/SMTP;
secrets via env only). See `core/config.py` and `deploy/SCAN-ENGINE-V3.md`.

### Validation status (honest)

- **Unit-tested:** the whole pipeline — 818 tests green (core, plugins,
  correlation, baseline, alerting, reporting, contract test).
- **Live-validated** on an authorized lab `/24` (2026-12-04): two-phase
  `recon_nmap`, the scope-locked trigger engine, `red.detect`, `blue.vuln_match`
  (ran; see caveat), `baseline` (first-run), and the report's **executive summary**
  + per-host risk all ran against real hosts. `red.pd_scan`'s silent-when-tools-
  absent behavior was confirmed live. The scope-lock held: **only** the authorized
  `/24` was actively probed.
- **Caveat — CVE enrichment:** `vuln-sync` currently caches **EPSS + CISA KEV**
  successfully, but the **NVD CVE feed source (fkie-cad mirror) 404s** (its file
  layout changed upstream), so no CVE/CPE rows are cached. Consequently the
  **Prioritized exposures** and (CVE-driven) **Attack chains** report sections are
  wired and unit-tested but could not be demonstrated with live data. This is a
  data-source issue, not an engine fault — fixing the NVD feed URL/layout in
  `core/vuln/db.py` (or switching to an alternate NVD mirror) is the follow-up.
- **Not yet live-validated** (unit-tested only): `passive_intel` (Zeek),
  `ids_monitor` (Suricata), `kismet_monitor` (Kismet) — their external tools are
  not installed on this Pi — and `alerting` (default-off; not exercised live).

## License

This project is **proprietary** — © 2026 Abdullah Samir, all rights reserved. No
use, copying, modification, or distribution is permitted without prior written
permission. It also incorporates third-party open-source software (nmap, tshark,
aircrack-ng, FastAPI, the rtl8188eus driver, and others) that remains under its
own respective license. See [`LICENSE`](LICENSE) for the full terms.
