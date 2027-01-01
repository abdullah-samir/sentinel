# Sentinel

Sentinel is a portable network-security assessment appliance built on a Raspberry Pi 4. It
finds the devices on a network, checks them for weaknesses with established tools, says what to
repair first, and proves that a repair worked. You use it from a web dashboard, a shell or five
buttons on its own case.

What it adds to the tools is the platform around them: modules that are found by themselves,
workflows that are plain data, follow-up checks that start from what was found, and reports
that also say what was *not* checked.

![The network map of the dashboard: a router in the middle, 20 devices around it in groups, and a mark on each one that needs attention](docs/images/network-map.webp)

All pictures show an invented home network.

**New here?** [`docs/Sentinel-explained.pdf`](docs/Sentinel-explained.pdf) explains the whole
project in plain English: what every feature does, how to use it, and how each part works.

**Contents:** [Highlights](#highlights) · [What it can do](#what-it-can-do) ·
[Pictures](#pictures) · [How it works](#how-it-works) · [Quick start](#quick-start) ·
[Presets and depths](#presets-and-depths) · [Modules](#modules) ·
[Command line](#command-line) · [Front panel](#front-panel) ·
[Add your own module](#add-your-own-module) · [Hardware](#hardware) ·
[Project layout](#project-layout) · [Guides](#guides) · [Tests](#tests) ·
[Limits](#limits-and-what-has-not-been-verified) · [Authorized use](#authorized-use) ·
[Authors and rights](#authors-and-rights)

## Highlights

<table>
<tr>
<td width="50%" valign="top"><b>Repairs: what to do first, and proof that it worked.</b> All findings become one list of things to do, the best first. After a repair, one press scans that device again and puts before and after side by side. A device that only sleeps never counts as repaired. <a href="deploy/REPAIRS.md">How it works</a><br><br><img src="docs/images/repairs.webp" alt="Repairs page with the grade of the network, what the best three repairs would change, and the list of things to do"></td>
<td width="50%" valign="top"><b>Tripwire: see who searches your network.</b> It keeps a few false doors open that nobody at home needs. Whoever touches one, or goes through the addresses, appears within a second on the dashboard and lights up the front panel, as a short story with what to do. Off until you switch it on. <a href="deploy/TRIPWIRE.md">How it works</a><br><br><img src="docs/images/tripwire.webp" alt="Tripwire page with an alarm: a laptop searched the network and then tried to sign in at the false camera page"></td>
</tr>
<tr>
<td width="50%" valign="top"><b>Movement radar: the Wi-Fi notices who walks by.</b> The sensor board measures how the waves of the devices around change when somebody walks between them. Draw your home from its rooms, walk through it once with your phone, and the plan shows in which room something moves, most likely. Watch only one room if you like, or look back over the last seven days. It calibrates itself and goes on after a restart. An experiment. <a href="deploy/MOVEMENT-RADAR.md">How it works</a><br><br><img src="docs/images/radar.webp" alt="Radar page: the plan of an invented home, the kitchen bright and marked as likely, the hall as possible, and a line from every device to the box"></td>
<td width="50%" valign="top"><b>One report with a grade.</b> The main reason and the totals come first, then the worst risks, attack chains that join the evidence of several modules, and every device. It also says what was skipped or cut short.<br><br><img src="docs/images/report-summary.webp" alt="Top of a report with the grade F and the number of findings"></td>
</tr>
</table>

## What it can do

- **Find:** devices, by several methods in rounds, also those on Wi-Fi that sleep through a normal
  sweep; their open ports, service versions, operating systems, names and makers
- **Assess:** known vulnerabilities (CVEs) of the versions it found, looked up offline and ranked by
  KEV (known to be exploited), EPSS (likely to be) and CVSS (how severe); weak TLS and HTTP
  settings; nmap scripts per service; nuclei templates for web servers
- **Listen:** to network traffic with Zeek, Suricata and tshark; to Wi-Fi with a monitor-mode
  adapter and Kismet; and day and night with an ESP32-S3 sensor: whether its attack alarms came
  from your own router, which device is new, and when one of your devices opened a hotspot. The
  sensor hears 2.4 GHz. With one USB stick for 5 GHz, scans and radio features listen there too:
  plug it in, nothing has to be set. [`deploy/FIVE-GHZ.md`](deploy/FIVE-GHZ.md)
- **Find and measure:** be led to a device by its radio signal, note where it stands, and see in
  which room your Wi-Fi is weak. [`deploy/RADIO.md`](deploy/RADIO.md) describes all ten radio
  features, and which of them need an addition to the sensor's program.
- **Report:** a grade per device and for the whole network, the worst risks first, attack chains
  that join the evidence of several modules, what changed since the last comparable scan, and what
  was skipped or cut short; as a web page, PDF or Markdown
- **Account for itself:** every report has a receipt of what the scan sent: how many packets, to which
  devices, how fast, and whether one of them left the network. A small program inside the Linux kernel
  counts them, not the scanner. [`deploy/RECEIPT.md`](deploy/RECEIPT.md) says how.
- **Repair:** the open findings as a list of things to do, with the steps for each kind of device, the
  grade that the network would have without them, and a check that proves a repair or says why not
- **Warn:** a device that searches the network or tries a false door, new devices, attacks on the
  Wi-Fi; on the dashboard, on the front panel, and by webhook or e-mail (off by default)
- **Run by itself:** a dashboard with live view, schedules, list of devices and network map; a front
  panel with a small screen; hotspots to reach it without a network
- **Change its Wi-Fi:** the page Interfaces lists the networks in reach and connects the Pi to
  another one; when that one does not work, the Pi goes back by itself. Tried with stand-ins only,
  not on the radio yet.
- **Stay up to date:** vulnerability data, IDS rules and templates can refresh themselves once a
  day; the Health page shows the version of every tool and updates most of them

## Pictures

<table>
<tr>
<td width="50%" valign="top"><b>Start a scan.</b> Pick a goal; the plan shows what will run and whether it is ready.<br><br><img src="docs/images/scan.webp" alt="Scan page with five goals and the plan of the chosen one"></td>
<td width="50%" valign="top"><b>Watch it.</b> Progress, findings so far and the console.<br><br><img src="docs/images/live.webp" alt="Live view of a running scan with its steps and the console"></td>
</tr>
<tr>
<td width="50%" valign="top"><b>Keep track of devices.</b> One row each, put together from every saved scan.<br><br><img src="docs/images/assets.webp" alt="Assets page with devices in groups"></td>
<td width="50%" valign="top"><b>Open a host in the report.</b> Hosts start folded, and their findings are grouped by severity.<br><br><img src="docs/images/report-hosts.webp" alt="List of hosts in a report, one of them opened"></td>
</tr>
<tr>
<td width="50%" valign="top"><b>Look at one repair.</b> What was found before, what is there now, and why that is a proof.<br><br><img src="docs/images/repair-proven.webp" alt="Page of one repair with the verdict: Repaired, proven"></td>
<td width="50%" valign="top"><b>Keep it up to date.</b> Every tool with its version, and a button where there is a newer one.<br><br><img src="docs/images/health.webp" alt="Health page with the installed and the newest version of each tool; two have an update"></td>
</tr>
<tr>
<td width="50%" valign="top"><b>Draw your home.</b> Rooms, the box and the devices at their places, by dragging, by taps alone or by keys. A rough sketch is enough, and it is saved by itself.<br><br><img src="docs/images/radar-plan.webp" alt="The plan of an invented home while it is edited: the kitchen is chosen, and a bar offers to move, resize or rename it"></td>
<td width="50%" valign="top"><b>Watch one room from your phone.</b> Only movement in that room is told brightly, likely and never for certain.<br><br><img src="docs/images/radar-phone.webp" width="260" alt="The page Radar on a phone: Movement in Kitchen, the kitchen green on the plan, and the last ten minutes below it"></td>
</tr>
</table>

The screens of the [front panel](#front-panel) are further down.

## How it works

![How a scan runs: started from the dashboard, a shell, the schedule or the front panel, the orchestrator runs the steps of the workflow. Modules write findings and devices to the result store, from which the report is made, and facts to the knowledge base, whose trigger engine starts further checks inside the scope](docs/images/how-it-works.svg)

1. **Discover.** Known hosts are asked again directly, the network is swept, nmap pings, and a
   listener notes who speaks. This goes on in rounds until nothing new turns up or its time is
   over. The result says how each host was found, and whether some may still be missing.
2. **Scan.** Ports, then service versions, names and operating systems, as deep as the chosen
   depth asks for.
3. **Follow up.** What was found becomes facts in a knowledge base (SQLite). Rules in
   `workflows/triggers.yaml` turn facts into further checks. Each one must lie inside the
   declared scope; what cannot be proven to is not done.
4. **Conclude.** Rules in `workflows/correlations.yaml` join evidence into attack chains, a
   comparison with the previous run lists what changed, and optional alerts go out.
5. **Report.** Grades, prioritized exposures, and every module that was skipped, cut short or
   worked with old data.
6. **Repair.** The open findings of all scans become things to do. *Check again* scans one device for
   one fault, and only what the scan has seen counts as proof.

Modules never call each other: they read what is there and write what they find. That is why
one more module needs no change to the core. [`deploy/SCAN-ENGINE-V5.md`](deploy/SCAN-ENGINE-V5.md)
explains the scan engine and the measurements behind it.

## Quick start

You need Raspberry Pi OS or Debian, 64 bit, with Python 3.11 or newer. It is developed on
Debian 13 with Python 3.13. The code is here to be read; to use it you need the author's
permission (see [Authors and rights](#authors-and-rights)).

**1. Install**

<!-- INSTALL -->
**On a new Raspberry Pi, with everything the old one had.** Write Raspberry Pi OS Lite (64-bit) to a
card of 32 GB or more, start the Pi, log in and run one command:

```
curl -fsSL https://raw.githubusercontent.com/abdullah-samir/sentinel/main/deploy/install.sh | sudo bash
```

It downloads the newest backup from the [releases](https://github.com/abdullah-samir/sentinel/releases),
puts code, settings, results and services back, and fetches the tools from their own sources. A menu
asks what to install: everything, the recommended parts, or your own choice. If something breaks off,
run it again. It also sets up a new appliance without a backup.
[`deploy/RESTORE.md`](deploy/RESTORE.md) goes through it step by step and says what has been tried:
the scripts ran on a test system, nobody has restored onto an empty card yet.

**By hand,** to look at it or to work on it:

```
sudo apt install -y git nmap tshark python3-venv
sudo apt install -y libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0    # for PDF reports
git clone https://github.com/abdullah-samir/sentinel.git ~/sentinel && cd ~/sentinel
python3 -m venv venv && . venv/bin/activate
pip install -e .
sentinel modules                 # what is there, what is missing
```
<!-- /INSTALL -->

Every other tool is optional: a module without its tool is skipped, and the run says so.
[Optional tools](docs/command-line.md#optional-tools) says where to get them.

**2. First scan.** Only on a network that you own or may test:

```
sentinel run quick_recon         # the network the machine is on
sentinel report latest           # writes the report and says where it is
```

**3. Open the dashboard**

```
sentinel dashboard-setpass       # choose the admin password
sentinel dashboard               # then open http://127.0.0.1:8000
```

Started like this it listens on the machine itself only. As a service it is also there for every
device in the same network, at `http://<name of the Pi>.local`:
[The dashboard in your network](deploy/README.md#the-dashboard-in-your-network).

[`deploy/README.md`](deploy/README.md) explains how to run it at every start, how to reach it from
elsewhere, and how to set up the front panel and the hotspots. The service files there expect the
user `sentinel` and the folder `/home/sentinel/sentinel`. For CVE matching, load the data once with
`sentinel vuln-sync`; the first time takes a while.

## Presets and depths

The scan page offers five goals. Each one is a workflow with a depth, which you can change:

| Goal | Workflow | Depth |
|---|---|---|
| Quick look | `quick_recon` | `quick` |
| Assess for vulnerabilities | `vuln_audit` | `standard` |
| Watch the network | `watch` | `standard` |
| Survey wireless | `wireless_survey` | `standard` |
| Everything (maximum strength) | `full_spectrum` | `max` |

The **depth** decides how many follow-up checks are made, and how thorough the search is:

| Depth | Follow-ups: levels / tasks / minutes | Recon |
|---|---|---|
| `quick` | 1 / 10 / 2, but no kind of follow-up is switched on, so none is made | fast on a /24, version detection on a single host |
| `standard` | 3 / 50 / 10, no chaining: detection, CVE match, a scan of hosts in scope that were only heard | as above |
| `deep` | 4 / 200 / 20: also scripts, names, virtual hosts, CVE verification | version detection, every discovery method |
| `paranoid` | 5 / 500 / 40: everything | also every TCP port |
| `max` | no limits: until nothing new is found | also every TCP port |

Without chaining, what a follow-up finds is not followed up, whatever the number of levels.
Tasks are checks that go out to the network; lookups on the appliance are not counted. A
workflow with the CVE match among its steps detects versions at every depth, because the match
needs them. Small smart-home devices get their usual ports instead of all of them, because a
full sweep can push them off the Wi-Fi.

### Workflows

These steps are in every run of a workflow. What they find leads to further checks. The depth
here is the workflow's own; `--profile`, or the depth control of the scan page, overrides it. A
workflow without one runs at `SENTINEL_PROFILE`, or at `standard`.

| Workflow | Depth | Steps |
|---|---|---|
| `quick_recon` | quick | recon |
| `web_audit` | standard | recon, detect |
| `vuln_audit` | deep | recon, Tripwire, radio guard, roll call, detect, CVE match |
| `asset_discovery` | — | recon, ProjectDiscovery |
| `deep_assessment` | paranoid | recon |
| `full_audit` | paranoid | recon, Tripwire, radio guard, Wi-Fi, capture, ESP sensor, reach test, ear check, air recogniser, jamming check, roll call, side doors |
| `full_spectrum` | max | Zeek, Suricata, recon, Tripwire, radio guard, vendors, detect, nmap scripts, virtual hosts, CVE match, CVE tests, Kismet, Wi-Fi, capture, ESP sensor, reach test, ear check, air recogniser, jamming check, roll call, side doors |
| `watch` | standard | Tripwire, radio guard, Zeek, Suricata, capture, jamming check |
| `wireless_survey` | standard | radio guard, Kismet, Wi-Fi, ESP sensor, reach test, ear check, air recogniser, jamming check, roll call, side doors |
| `roll_call` | quick | Kismet, Wi-Fi, recon, roll call |
| `radio_check` | — | radio guard, ESP sensor, reach test, ear check, air recogniser, jamming check |
| `capture_only`, `passive_intel`, `ids_monitor`, `kismet_monitor`, `wifi_scan`, `esp_monitor` | — | one sensor each |

### Modules

`red` modules send something to assess a target (except `red.wifi_scan`), `blue` ones listen or
work on data that is there (only `blue.roll_call` asks silent devices once more), and `ml` ones
judge what the others heard, on the appliance itself. `sentinel modules` shows what each of them can do on this machine
right now, and what it is missing.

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
| `blue.device_enrich` | Vendor and device type from the MAC address, unexpected vendors | — (newer devices: `sentinel oui-update`) |
| `blue.capture_tshark` | Bounded packet capture and its analysis | tshark |
| `blue.passive_intel` | What Zeek sees in live traffic or a capture file | zeek |
| `blue.ids_monitor` | Suricata alerts, as a listener, never inline | suricata, `sentinel ids-update` |
| `blue.kismet_monitor` | Access points and devices seen by Kismet (listens only) | kismet, monitor adapter |
| `blue.esp_sensor` | Wi-Fi attacks and 2.4 GHz occupancy from the ESP32-S3 | the ESP sensor |
| `blue.tripwire` | Who searched the network or tried a false door of the box since the last scan | the Tripwire switched on |
| `blue.radio_guard` | What the board heard since the last scan: hours, new devices, attacks | the ESP sensor, the dashboard's service |
| `blue.roll_call` | Compares who answered with who was heard on your Wi-Fi, and asks the silent ones once more | something that hears Wi-Fi: Kismet, the monitor adapter or the ESP sensor |
| `blue.ear_check` | How many of your router's calls each radio heard, and so what its silence is worth | the ESP sensor, Kismet or Wi-Fi |
| `blue.side_doors` | Hotspots that your own devices opened | Kismet or the Wi-Fi scan |
| `blue.jam_check` | Whether something disturbed the 2.4 GHz radio, and whether your Wi-Fi fell silent on 5 GHz | the ESP sensor, the dashboard's service |
| `blue.reach_test` | How strong your Wi-Fi is where the scan runs, and the last walk through the rooms | Wi-Fi |
| `ml.air_recogniser` | What probably sends on 2.4 GHz: Wi-Fi, Bluetooth, a microwave oven or something unknown | the ESP sensor |

## Command line

```
sentinel run <workflow> [--target CIDR] [--profile max]     # no target: the network it is on
sentinel stop                                               # end the scan that is running
sentinel modules | workflows
sentinel report <run_id|latest> [--pdf] [--md]              # or --history for the list
sentinel repairs [check ID]                                 # what to repair first; did it work?
sentinel receipt [run_id|test]                              # what a scan has sent, and whether it stayed inside
sentinel analyze <file.pcap>                                # offline
sentinel wifi-check                                         # the monitor-mode adapter
sentinel feeds [--update]                                   # age of the downloaded data
sentinel vuln-sync | ids-update | pd-update | oui-update    # refresh one of them
sentinel tools [--check] [--update NAME|all]                # versions of the tools, and updates
sentinel radio [FEATURE] [VERB]                             # what the radio features hear
sentinel tripwire [status|cases|on|off|test]                # who searched the network, or tried a false door
sentinel dashboard | dashboard-setpass
```

Only one scan runs at a time, wherever it was started, and each place can stop it. What it
found by then is kept.

- [`docs/command-line.md`](docs/command-line.md): every option, exit statuses, how a scan ends,
  schedules, and keeping the downloaded data fresh
- [`docs/settings.md`](docs/settings.md): the settings and which one wins

## Front panel

<!-- PANEL -->
![Twelve screens of the front panel: System, the live graphs, Radio, the scans, setting one up, a running scan, Hotspot, Overview, what to repair first, Results, Devices, and the idle screen after a break-in was tried](docs/images/panel.webp)

A 1.8 inch screen and five buttons on the case do most of what the dashboard does. The pages, in
their order:

- **System**, where it starts: voltage drops and throttling, internet, small graphs of processor,
  temperature and memory, load, disk, services and the Tripwire; also restart and shut down
- **Network:** signal, addresses and interfaces, what is missing when the internet is gone, and when
  it was gone before. *Restart* brings the connection back without a restart of the Pi.
- **Scan:** the five goals and every other workflow. Choose depth, network or device, ports, speed and
  listening time, see which steps will run, and hold OK to start. A running scan shows its step,
  what it found so far and its log, and can be stopped.
- **Hotspot, Provisioning:** the two hotspot switches, with a code that brings a phone onto the network
- **Live:** graphs that move every second: processor, temperature, memory, network and disk. OK
  shows one large, from the last two minutes to the last 24 hours.
- **Radio:** the ten radio features, for example *Find it*, which leads you to a device, and the
  *Reach test* for a walk through the rooms
- **Overview, Results, Devices, Changes:** grade, the three best repairs, problems with what to do
  about them, each device with its ports, and what is different from the scan before
- **Wi-Fi, History, Planned:** networks and alarms, the last 15 scans, the schedule. Each can start
  its scan again.
- **Data:** the age of the downloaded data and its update

LEFT and RIGHT change the page, UP and DOWN move, OK opens; the first row on System is a menu of all
pages. Whatever starts or changes something asks for OK to be held for a second and a half. After
three minutes without a press the screen shows the time, the last grade and how the Pi is, with
anything wrong in large letters. A new alarm of the Tripwire lights it up. The panel is a service of its own: if it fails, scans and dashboard
go on, and the other way round.

To see every page without the hardware:

```
pip install pillow
python -m display --preview panel-pictures
```
<!-- /PANEL -->

[`display/README.md`](display/README.md) describes its use and how to add a page.

## Add your own module

This one names every device that still offers Telnet.

**1.** Put a file into `plugins/blue/` (or `plugins/red/`). It is found by itself. Here
`plugins/blue/telnet_watch.py`:

```python
from core.module import Manifest, Module
from core.registry import register


@register
class TelnetWatch(Module):
    manifest = Manifest(
        name="blue.telnet_watch", category="blue", title="Telnet watch",
        description="Names every device that still offers Telnet",
        depends_on=["assets"])                 # red.recon_nmap provides it

    def is_available(self, ctx):
        return True, ""                        # or: False, "tool xyz is not installed"

    def run(self, ctx):
        for host in ctx.store.assets():
            if 23 in host.open_ports:
                ctx.store.add_finding(
                    module=self.manifest.name, type="telnet_open", severity="medium",
                    target=host.ip, title="Telnet is open",
                    detail="Telnet sends passwords unencrypted. Use SSH instead.")
```

**2.** Add a workflow to `workflows/workflows.yaml`. Steps run in this order:

```yaml
telnet_check:
  description: "Finds the devices that still offer Telnet."
  profile: quick
  steps: [red.recon_nmap, blue.telnet_watch]
```

**3.** See whether it was found: `sentinel modules` and `sentinel workflows`.

**4.** Test it without a network, in `tests/blue/test_telnet_watch.py`, with
`python -m pytest tests/blue/test_telnet_watch.py`:

```python
from types import SimpleNamespace

from core.schema import RunResult
from core.store import Store
from plugins.blue.telnet_watch import TelnetWatch


def test_it_names_the_device_with_telnet(tmp_path):
    run = RunResult("r", "telnet_check", "192.0.2.0/24", started_at="2026-01-01T00:00:00+00:00")
    store = Store(run, tmp_path / "run.json")
    store.add_asset("192.0.2.7", open_ports=[23, 80])
    store.add_asset("192.0.2.8", open_ports=[443])
    TelnetWatch().run(SimpleNamespace(store=store))
    assert [f.target for f in store.findings()] == ["192.0.2.7"]
```

**5.** Add both to the tables [Workflows](#workflows) and [Modules](#modules) above, and the word
that the Workflows table uses for the module to `words` in `tests/core/test_contracts.py`: this
test compares the tables with the code. Then run it: `sentinel run telnet_check`.

A module that sends something has more to do: it must stay inside the scope, and ask
`core/gating.py` before anything intrusive. Take `plugins/red/detect.py` as the model.

## Hardware

| Part | For | Needed |
|---|---|---|
| Raspberry Pi 4 (8 GB), microSD card, power supply or battery | everything | yes |
| USB Wi-Fi adapter TP-Link WN722N v2/v3 (RTL8188EUS) | `red.wifi_scan`, `blue.kismet_monitor`: the Pi's own Wi-Fi stays free | optional |
| A second USB Wi-Fi adapter | the management hotspot | optional |
| A USB stick for 5 GHz, first choice Mercusys MU6H (RTL8811CU) | the same listening on 5 GHz: [`deploy/FIVE-GHZ.md`](deploy/FIVE-GHZ.md) | optional |
| ESP32-S3 board with two nRF24L01+ PA/LNA radios | `blue.esp_sensor` and the radio features | optional |
| 1.8 inch ST7735R screen (128 x 160) and five push buttons | the front panel | optional |

[`HARDWARE-WIRING.md`](HARDWARE-WIRING.md) has every pin. The Wi-Fi adapter needs a driver of its
own: [`deploy/README.md`](deploy/README.md#wi-fi-monitor-adapter-redwifi_scan).

## Project layout

| Folder | What is in it |
|---|---|
| `core/` | module contract, registry, orchestrator, knowledge base, trigger engine, store, command line |
| `core/radio/`, `core/tripwire/` | the radio features with the movement radar; the Tripwire, a service of its own |
| `core/hardware/` | drivers of the panel. Modules only get stand-ins, so a scan cannot take its pins |
| `plugins/red`, `plugins/blue`, `plugins/ml` | the modules |
| `workflows/`, `detections/` | workflows, follow-up and correlation rules, repairs, TLS and HTTP checks, all as data |
| `reporting/` | a run as HTML, PDF or Markdown; in `reporting/repairs/` the list of repairs and the proof |
| `dashboard/` | the web dashboard (FastAPI) |
| `display/` | the front panel |
| `esp32/` | the firmware of the ESP32-S3 sensor, a passive detector of wireless attacks |
| `deploy/` | services, settings, backup, notes on the scan engine and the radio features, the kit that brings the radio addition onto the board |
| `docs/` | the project explained (PDF), command line, settings, pictures |
| `tests/` | the tests |

`data/` and `captures/` appear at the first run. They hold results, downloads and settings, and
are ignored by git. [`CLAUDE.md`](CLAUDE.md) is the original design brief.

## Guides

| Guide | What it is about |
|---|---|
| [`docs/Sentinel-explained.pdf`](docs/Sentinel-explained.pdf) | the whole project in plain English: every feature, how to use it, how it works |
| [`deploy/README.md`](deploy/README.md) | start with the Pi, reach it from elsewhere, front panel, hotspots, alerts, updates |
| [`docs/command-line.md`](docs/command-line.md), [`docs/settings.md`](docs/settings.md) | every command and every setting |
| [`display/README.md`](display/README.md) | the front panel, and how to add a page to it |
| [`deploy/REPAIRS.md`](deploy/REPAIRS.md) | the list of repairs, the rules of proof, and how to show it in two minutes |
| [`deploy/TRIPWIRE.md`](deploy/TRIPWIRE.md) | the false doors, the three levels, and what it cannot see |
| [`deploy/RADIO.md`](deploy/RADIO.md), [`deploy/MOVEMENT-RADAR.md`](deploy/MOVEMENT-RADAR.md) | the ten radio features; the radar in detail, with everything that was measured |
| [`deploy/FIVE-GHZ.md`](deploy/FIVE-GHZ.md) | 5 GHz: which stick, how to see that it is the right one, what works there and what cannot |
| [`deploy/SCAN-ENGINE-V5.md`](deploy/SCAN-ENGINE-V5.md) | the scan engine and the measurements behind it |
| [`deploy/RESTORE.md`](deploy/RESTORE.md) | the backup, and a new Pi from it |

## Tests

```
pip install -e '.[dev]'
python -m pytest tests/core      # or tests/red, blue, dashboard, reporting, display, radio
```

There are about 23,000. They use synthetic data and stand-ins for every tool, network and pin, so
they send nothing. Some compare this file with the code: modules, workflows, depths, commands.

## Limits and what has not been verified

- A device that is switched off, or a phone that sleeps through every round, is not found.
- Not every UDP port of a network can be checked in useful time; the most common ones are.
- Without privileged scans (`SENTINEL_NMAP_PRIVILEGED=1`) there is no SYN scan and no operating
  system detection.
- A CVE match rests on the version a service names. It is a candidate until it has been tested,
  and the report keeps the two apart.
- Active checks can disturb weak devices; see the side effects below.
- The ESP sensor hears 2.4 GHz only, and Wi-Fi on one channel at a time. Without a stick for 5 GHz
  the box can only look which networks are there, with the Pi's own Wi-Fi chip, and not who uses
  them. A device that is not heard, on a cable for example or asleep, is not said to be off.
- Whether an alarm was a real attack, whether something jams, and what is sending has been tried
  only with made-up signals.
- *Find it* says nearer or farther, never a direction or a distance.
- The *Movement radar* is an experiment. How often it is right was counted in recordings of others and
  in simulations; in your rooms *Test it* measures it. A pet counts too, who sits still is found only
  now and then, and two who walk look like one. Until January 2027 the sensor board restarted now and
  then while it measured, because of a mistake in the Wi-Fi library of the chip's maker; today's addition
  to its program catches what made it fall. Should it restart all the same, the radar goes on after 6 to
  9 seconds. On 5 GHz it listens with the Pi's own Wi-Fi chip and other firmware:
  there it said nothing wrong in two quiet recordings of ten minutes, and how often it finds somebody has
  not been measured.
- That the radar names the *room* was tried only in invented flats. After a walk of half a minute in
  each room, three times, the box alone named one in 91 of 100 seconds with movement, and was then
  right in 65 of 100, where the walk had promised 89; by chance it would be 22. It examines itself
  after every walk and names no room when that is not good enough, as after 7 of 10 short walks.
- The *Tripwire* hears only what reaches the box. A quiet attack on another device is not noticed, so
  silence proves nothing. It was tried with real nmap scans in a private test network, not in a home.
- The *Scan receipt* shows that a device fell silent while it was asked, not why. In a closed test
  network it agreed with the other end of the cable to the last packet, up to 12,000 a second. Without
  its program scans run as before, and the report says that there is no receipt.
- *Repairs* compares what scans have seen. A new version number is no proof that the hole is closed, and
  a repair that leaves the number as it was stays on the list. The check was tried on services of the
  Pi itself, not on another device yet.
- **Not tried on real hardware yet:** everything that needs the stick for 5 GHz (tested with
  invented adapters and frames); the two hotspots in their present form (their services run, but
  nobody has cut the internet to see the set-up hotspot come up and used it with a phone); the
  restart of the network from the panel, and updating a tool from the Health page, which have only
  run with stand-ins. The radio addition has been on the board since 26 December 2026, but no real
  attack and no real disturbance has met it yet.
- **Covered by tests only:** alerts by webhook and e-mail.
- **Not measured:** how long it runs on a battery.

### What has been confirmed on a real network

State of 2026-12-23: two full-spectrum runs of Scan Engine v5, 18 and 37 minutes long, by the
appliance on its own, authorized lab network (about 20 devices, most of them on Wi-Fi). Every
report lists what its run covered.

- **Devices:** 19 and 18 found, with 59 and 58 open ports. Devices known from earlier runs that
  did not answer are named in the report, with the day they were last seen.
- **Ran and reported:** `red.recon_nmap`, `red.nse_enum`, `red.detect`, `red.pd_scan`,
  `blue.vuln_match`, `red.cve_verify`, `blue.device_enrich`, `blue.passive_intel`,
  `blue.ids_monitor`, `blue.kismet_monitor`, `red.wifi_scan`, `blue.capture_tshark`.
- **Skipped in both:** `blue.esp_sensor` and `red.vhost_enum`. Both had results before v5.
- **Side effects:** in the first run eight Wi-Fi devices stopped answering and the circuit
  breaker ended the long port sweep; after a fix, none did in the second. The active web checks
  made one device's web server restart, and it was back within about a minute. Where that
  matters, run without them.
- **Front panel:** screen and buttons are in use on the appliance since the same day.

## Authorized use

Assess only networks and devices that you own or are authorized to test. The declared scope
limits every active step, follow-ups included. The Wi-Fi and IDS modules only listen. Intrusive
checks are on by default, because this is an appliance for a lab; `SENTINEL_AUTHORIZED_LAB=0`
leaves them out. Results, captures, downloaded data and settings stay on the appliance: git
ignores them, and they must not be committed.

## Authors and rights

© 2026 Abdullah Samir. All rights reserved.
Network map: Malak Mohamed, Abdullah Samir.

This project is **proprietary**. No use, copying, modification or distribution is permitted
without prior written permission. It also incorporates third-party open-source software (nmap,
tshark, aircrack-ng, FastAPI, the rtl8188eus driver, and others) that remains under its own
respective license. See [`LICENSE`](LICENSE) for the full terms.
