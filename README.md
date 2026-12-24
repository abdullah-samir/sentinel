# Sentinel

**Author:** Abdullah Samir
**Copyright:** © 2026 Abdullah Samir — Sentinel. All rights reserved.

Sentinel is a portable, battery-powered **network-security assessment appliance**
built on a Raspberry Pi 4. It pairs mature security tools with engineered layers:
**orchestration** (one-press workflows), **intelligence** (on-device analysis),
and **reporting** (automatic findings reports), behind a tiny stable core with
auto-discovered plugins, a shared JSON result store and a FastAPI dashboard.

This is a university Seminar + PBL (CSE 315) project; the emphasis is on the
platform engineering around the tools.

## Overview

- **Core** (`core/`) — schema, module contract, registry, orchestrator, knowledge
  base, trigger engine, store, and the `sentinel` command line.
- **Plugins** (`plugins/red`, `plugins/blue`) — the modules, organized by role and
  auto-discovered: adding one is "drop a file in a folder". `plugins/ml` is reserved
  for on-device models; there is none yet.
- **Dashboard** (`dashboard/`) — the web UI: launching and scheduling scans, live
  view, assets, topology, interfaces, ESP sensor, reports, settings.
- **Reporting** (`reporting/`) — renders a run to HTML, and to PDF or Markdown on
  request.
- **Front panel** (`display/`) — a 1.8 inch screen and five buttons on the appliance
  itself, as a service of its own: what it is doing, a quick scan, the two hotspot switches.
- **ESP32 firmware** (`esp32/`) — an ESP32-S3 passive wireless-attack detector.
- **Hardware backends** (`core/hardware/`) — the drivers of the panel's screen and buttons.
  Modules only ever get mock versions of them, so a scan cannot take the panel's pins.

`deploy/README.md` covers running it as a service, `deploy/SCAN-ENGINE-V5.md` how the scan
engine works and why, `display/README.md` the front panel, `HARDWARE-WIRING.md` the wiring,
`CLAUDE.md` the original design brief (parts of it are out of date).

## What a run does

1. **Discover.** Several independent methods are combined in rounds until nothing new
   turns up or the time for it is over: known hosts are asked again directly, the network
   is swept, nmap pings, and a listener notes who speaks on their own. The result says how
   each host was found, and whether some may still be missing.
2. **Scan.** Ports, then service versions, names and operating systems, as deep as the
   chosen depth asks for.
3. **Follow up.** Every finding becomes a fact in a per-run knowledge base (SQLite). A
   trigger engine (`workflows/triggers.yaml`) turns facts into further checks. Each one
   must lie inside the declared scope, and what cannot be proven to is not done.
4. **Conclude.** Correlation (`workflows/correlations.yaml`) joins evidence from several
   modules into attack chains, a comparison with the previous run lists what changed, and
   optional alerts go out.
5. **Report.** Grades, prioritized exposures, and what the run did *not* cover: every
   module that was skipped, cut short or worked with old data is named.

### Modules

`sentinel modules` shows what each of them can do on this machine right now, and what it
is missing.

| Module | What it does | Needs |
|---|---|---|
| `red.recon_nmap` | Host discovery, ports, service versions, OS, device names | nmap |
| `red.nse_enum` | Curated nmap scripts for each service found | nmap |
| `red.detect` | Read-only TLS and HTTP checks from `detections/` | — |
| `red.pd_scan` | Web fingerprinting and nuclei templates | httpx, nuclei; tlsx |
| `red.name_discovery` | Reverse DNS, and names from TLS certificates | tlsx for certificates |
| `red.vhost_enum` | Virtual hosts behind the names that were found | httpx |
| `red.cve_verify` | Tests CVE candidates, looks up public exploits offline | nuclei; searchsploit |
| `red.wifi_scan` | Lists access points and clients (listens only) | airodump-ng, monitor adapter |
| `blue.vuln_match` | Matches service versions to CVEs offline, ranked by KEV, EPSS, CVSS | `sentinel vuln-sync` |
| `blue.device_enrich` | Vendor and device type from the MAC address, unexpected vendors | an OUI file |
| `blue.capture_tshark` | Bounded packet capture and its analysis | tshark |
| `blue.passive_intel` | What Zeek sees in live traffic or a capture file | zeek |
| `blue.ids_monitor` | Suricata alerts, as a listener, never inline | suricata, `sentinel ids-update` |
| `blue.kismet_monitor` | Access points and devices seen by Kismet (listens only) | kismet, monitor adapter |
| `blue.esp_sensor` | Wi-Fi attacks and 2.4 GHz occupancy from the ESP32-S3 | the ESP sensor |

### Workflows

| Workflow | Depth | Steps |
|---|---|---|
| `quick_recon` | quick | recon |
| `web_audit` | standard | recon, detect |
| `vuln_audit` | deep | recon, detect, CVE match |
| `asset_discovery` | — | recon, ProjectDiscovery |
| `deep_assessment` | paranoid | recon |
| `full_audit` | paranoid | recon, Wi-Fi, capture, ESP sensor |
| `full_spectrum` | max | Zeek, Suricata, recon, vendors, detect, nmap scripts, virtual hosts, CVE match, CVE tests, Kismet, Wi-Fi, capture, ESP sensor |
| `watch` | standard | Zeek, Suricata, capture |
| `wireless_survey` | standard | Kismet, Wi-Fi, ESP sensor |
| `capture_only`, `passive_intel`, `ids_monitor`, `kismet_monitor`, `wifi_scan`, `esp_monitor` | — | one sensor each |

These are the steps every run of a workflow has. What they find leads to further checks.
The **depth** decides how much follows, and how thorough recon is:

| Depth | Follow-ups: levels / tasks / minutes | Recon |
|---|---|---|
| `quick` | 1 / 10 / 2, no chaining | fast on a /24, version detection on a single host |
| `standard` | 3 / 50 / 10, no chaining: detection, CVE match, a scan of hosts in scope that were only heard | as above |
| `deep` | 4 / 200 / 20: also scripts, names, virtual hosts, CVE verification | version detection, every discovery method |
| `paranoid` | 5 / 500 / 40: everything | also every TCP port |
| `max` | no limits: until nothing new is found | also every TCP port |

Without chaining, what a follow-up finds is not followed up, whatever the number of levels.
Tasks are checks that go out to the network; lookups on the appliance are not counted. A
workflow with the CVE match among its steps detects versions at every depth, because the
match needs them.

`--profile` on the command line, or the depth control in the launcher, overrides a
workflow's own depth. A workflow without one runs at `SENTINEL_PROFILE`, or at `standard`.
The scan page, a schedule, the command line and the front panel all follow this rule.
A category unticked in the launcher is also left out of the workflow's own steps.

## Command line

```
sentinel run <workflow> [--target CIDR] [--profile max]     # no target: the network it is on
sentinel stop                                               # end the scan that is running
sentinel modules | workflows
sentinel report <run_id|latest> [--pdf] [--md]              # or --history for the list
sentinel analyze <file.pcap>                                # offline
sentinel wifi-check                                         # the monitor-mode adapter
sentinel feeds [--update]                                   # age of the downloaded data
sentinel vuln-sync | ids-update | pd-update | oui-update    # refresh one of them
sentinel dashboard | dashboard-setpass
```

A run started in a shell is the run the dashboard would start. `deploy/sentinel.env`
fills in what the environment does not set, the choices on the Settings page apply, and
flags beat both. Without a target, a workflow that scans gets the network the appliance is
on, as far as the declared scope allows; one that only listens gets none, and what it hears
is probed only inside a scope that you declared.

Only one scan runs at a time, whether it was started in the dashboard, on the front panel or
in a shell. `sentinel run` is refused with exit status 3 while another one is running; a
scheduled scan waits for its turn. (Status 2: the request makes no sense, for example a
target outside the declared scope. Nothing was scanned.) `sentinel stop` ends the running
one, wherever it was started, and so does the Stop button of the dashboard. What it found
by then is kept.

Closing the terminal or the SSH session that a scan was started in stops that scan, and so
does `kill`: it ends with the tool that is at work, and what it found is kept (exit status
129 or 143). Start it with `nohup` when it should go on without you. After `kill -9`, or a
second `kill`, its nmap can still be running; then no new scan starts until that nmap has
ended, and the message names its process.

When the disk is full at the end of a scan, the scan waits up to two minutes for room to save
its last results; `sentinel stop`, given twice, ends the wait. Results that could not be saved
are lost, and the scan says so (exit status 1).

A scheduled scan that comes due while the appliance is off, or its dashboard is stopped, is
not made up for. One that comes due while the dashboard is read-only, or while the appliance
has the wrong time, still starts when it is no more than ten minutes late. The Schedule page
counts the others as missed.

### Keeping the data fresh

CVEs, IDS rules, nuclei templates and the list of hardware makers are downloaded **between**
scans; no scan ever goes online for them. `sentinel feeds` shows how old they are and
`sentinel feeds --update` refreshes all of them. The first download of the CVEs, every year since 2002, takes a
while. When it is cut short, `sentinel vuln-sync --missing` fetches the years that are not
there yet; until then `sentinel feeds`, `sentinel modules` and the reports say which ones.

`sentinel feeds` ends with status 1 when something is missing, incomplete or older than 14
days (the list of makers: half a year). A run that relied on data that old says so in its report, as a note that does not
affect any grade. `deploy/systemd/sentinel-feeds.timer` can do the refresh by itself;
installing it is up to you (see `deploy/README.md`).

### Settings

In order of precedence: a flag or launcher choice for one run, the environment,
`deploy/sentinel.env`, the dashboard's Settings page, the default. `core/config.py` lists
every setting with its `SENTINEL_*` name. The ones that matter most:

| Setting | Meaning |
|---|---|
| `SENTINEL_SCOPE` | The networks and hosts that may be assessed. Blank: only a run's own target |
| `SENTINEL_AUTHORIZED_LAB=0` | Leave out everything intrusive (on by default: this is a lab appliance) |
| `SENTINEL_NMAP_PRIVILEGED=1` | SYN scans and OS detection, through the scoped sudo rule |
| `SENTINEL_PROFILE` | The depth of a run whose workflow names none. Blank: `standard` |
| `SENTINEL_NUCLEI_PATH`, `_HTTPX_PATH`, `_TLSX_PATH`, `_ZEEK_PATH`, `_SEARCHSPLOIT_PATH` | Tools that are not on `PATH` |
| `SENTINEL_OUI_DB_PATH` | The vendor list for MAC addresses |
| `SENTINEL_PANEL_READONLY=1` | The front panel shows everything and changes nothing |

`deploy/sentinel.env.example` explains these and more, ready to be copied.

## Install

**On a new Raspberry Pi, with everything the old one had:** write Raspberry Pi OS Lite (64-bit)
to a card and run one command. [`deploy/RESTORE.md`](deploy/RESTORE.md) explains it from the
start, also without a backup:
```
curl -fsSL https://raw.githubusercontent.com/abdullah-samir/sentinel/main/deploy/install.sh | sudo bash
```
**By hand, for development:**

Raspberry Pi OS or Debian, 64 bit; developed on Debian 13 with Python 3.13 (3.11 is the
minimum).

```
sudo apt install -y nmap tshark python3-venv
sudo apt install -y libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0    # for PDF reports
python3 -m venv venv && . venv/bin/activate
pip install -e '.[dev]'          # leave out [dev] on an appliance that runs no tests
sentinel modules                 # what is there, what is missing
```

Every other tool is optional: a module without its tool is skipped, and the run says so.
`deploy/SCAN-ENGINE-V3.md` and `deploy/SCAN-ENGINE-V4.md` describe their installation. A tool
that is not on `PATH` is named in `deploy/sentinel.env`. Python brings a command `httpx` of
its own; it is never taken for ProjectDiscovery's.

Tests: `python -m pytest tests/core` (or `tests/red`, `tests/blue`, `tests/dashboard`,
`tests/reporting`, `tests/display`). They use synthetic data and stand-ins for every tool,
network and pin.

## What has been confirmed on a real network

State of 2026-12-23: two full-spectrum runs of Scan Engine v5, 18 and 37 minutes long, by the
appliance on its own, authorized lab network (about 20 devices, most of them on Wi-Fi). Every
report lists what its run covered.

- **Devices:** 19 and 18 found, with 59 and 58 open ports. Devices known from earlier runs that
  did not answer are named in the report, with the day they were last seen.
- **Ran and reported:** `red.recon_nmap`, `red.nse_enum`, `red.detect`, `red.pd_scan`,
  `blue.vuln_match`, `red.cve_verify`, `blue.device_enrich`, `blue.passive_intel`,
  `blue.ids_monitor`, `blue.kismet_monitor`, `red.wifi_scan`, `blue.capture_tshark`.
  `blue.vuln_match` needs the complete CVE data: run `sentinel vuln-sync` once after updating.
- **Skipped in both:** `blue.esp_sensor` and `red.vhost_enum`. Both had results before v5.
- **Side effects:** in the first run eight Wi-Fi devices stopped answering and the circuit
  breaker ended the long port sweep; after a fix, none did in the second. The active web checks
  made one device's web server restart, and it was back within about a minute. Where that
  matters, run without them.
- **Covered by tests only:** alerting (off by default), the front panel on the real display and
  buttons, and the new code of the two hotspots.

## Safety

Assess only networks and devices you own or are authorized to test. The declared scope
limits every active step, follow-ups included. Wi-Fi and IDS modules only listen.
Results, captures, downloaded data and settings stay on the appliance: they are
git-ignored and must not be committed.

## License

This project is **proprietary** — © 2026 Abdullah Samir, all rights reserved. No
use, copying, modification, or distribution is permitted without prior written
permission. It also incorporates third-party open-source software (nmap, tshark,
aircrack-ng, FastAPI, the rtl8188eus driver, and others) that remains under its
own respective license. See [`LICENSE`](LICENSE) for the full terms.
