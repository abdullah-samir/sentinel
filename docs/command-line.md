# The command line

`sentinel --help`, and `--help` after any command, list the options too. The short overview is
in the [README](../README.md#command-line).

A run started in a shell is the run the dashboard would start. `deploy/sentinel.env` fills in
what the environment does not set, the choices on the Settings page apply, and flags beat both
([Settings](settings.md)).

## Running a scan

```
sentinel run <workflow> [--target CIDR] [--profile DEPTH]
```

The [workflows](../README.md#workflows) and [depths](../README.md#presets-and-depths) are in the
README. `sentinel workflows` prints the steps of each.

| Option | Meaning |
|---|---|
| `--target` | An address, a network (CIDR) or a host name |
| `--profile` | `quick`, `standard`, `deep`, `paranoid` or `max`, instead of the workflow's own depth |
| `--fast` | About the 100 most common ports, no version detection |
| `--full` | The 1,000 most common ports, with version detection |
| `--top-ports N` | The N most common ports |
| `--timeout SECONDS` | nmap's limit per host (300; 0 switches it off) |
| `--timing 0-5` | nmap's timing (4). 0, 1 and 2 send at most 10, 30 and 100 packets a second |
| `--pn` | Do not look for hosts first; for hosts that block ping, slow on a large network |

**Without a target**, a workflow that scans gets the network the appliance is on, as far as the
declared scope allows. One that only listens gets none, and what it hears is probed only inside
a scope that you declared.

### One scan at a time

Only one scan runs at a time, whether it was started in the dashboard, on the front panel or in
a shell. `sentinel run` is refused while another one is running; a scheduled scan waits for its
turn. `sentinel stop` ends the running one, wherever it was started, and so does the Stop button
of the dashboard. What it found by then is kept.

### Closing the terminal

Closing the terminal or the SSH session that a scan was started in stops that scan, and so does
`kill`: it ends with the tool that is at work, and what it found is kept. Start it with `nohup`
when it should go on without you:

```
nohup sentinel run full_audit > scan.log 2>&1 &
```

After `kill -9`, or a second `kill`, its nmap can still be running. Then no new scan starts until
that nmap has ended, and the message names its process.

### A full disk

When the disk is full at the end of a scan, the scan waits up to two minutes for room to save its
last results; `sentinel stop`, given twice, ends the wait. Results that could not be saved are
lost, and the scan says so.

### Exit status of `sentinel run`

| Status | Meaning |
|---|---|
| 0 | The scan ran, or was ended with `sentinel stop` |
| 1 | An error, for example results that could not be saved |
| 2 | Refused, because the request makes no sense, for example a target outside the declared scope. Nothing was scanned |
| 3 | Another scan is running |
| 130 | Ended with Ctrl-C |
| 129, 143 | The terminal was closed, or the scan was ended with `kill` |

## Schedules

Schedules are made on the dashboard's Schedule page and need the dashboard to run. A scan that
comes due while the appliance is off, or its dashboard is stopped, is not made up for. One that
comes due while the dashboard is read-only, or while the appliance has the wrong time, still
starts when it is no more than ten minutes late. The page counts the others as missed.

## Reports

```
sentinel report latest             # or a run id; writes HTML
sentinel report latest --pdf --md  # also PDF and Markdown
sentinel report --history 20       # an index page of the last 20 runs
sentinel report latest --open      # open it in a browser
```

Reports are written to `data/reports/`. When the libraries for PDF are missing, the HTML is
written all the same.

## Other commands

| Command | What it does |
|---|---|
| `sentinel modules` | The modules, and whether each can run here. `--category red`, `blue` or `ml` filters |
| `sentinel repairs [--all]` | [What to repair first](../deploy/REPAIRS.md), with the id of each entry; `--all` also lists the small things. Ends with status 0 when nothing is to do, and 1 when something is |
| `sentinel repairs check ID` | Scans that device again, only for that. Ends with status 0 when it is repaired and proven, 1 when it is still there, 2 when it is not proven, 3 when another scan is running |
| `sentinel receipt [RUN]` | The scan receipt: how many packets a scan has sent, to whom, how fast, and whether one left the network. Without RUN: of the newest scan. `--all` lists every device, `--json` prints the record. Ends with status 0 when nothing left the network it was allowed in, 1 when something needs a look, 2 when there is no receipt |
| `sentinel receipt test` | Sends a few packets whose number is known, to your router and to an address that nobody has, to see whether the witness counts every one of them |
| `sentinel analyze FILE` | Examines a `.pcap` or `.pcapng` file, offline |
| `sentinel wifi-check` | Looks at the Wi-Fi adapter for monitor mode, and its driver, and says who can listen on 2.4 and on 5 GHz |
| `sentinel dashboard` | Runs the dashboard here; `--host` and `--port` change 127.0.0.1 and 8000 |
| `sentinel dashboard-setpass` | Sets the admin password |
| `sentinel tools` | The installed tools with their versions. `--check` looks for newer ones on the internet, `--update NAME` updates them, `--update all` every one that has an update; refused while a scan runs |
| `sentinel radio [FEATURE]` | What the [radio features](../deploy/RADIO.md) hear now: one line for each, or everything about one. `--json` for programs |
| `sentinel tripwire` | The [Tripwire](../deploy/TRIPWIRE.md): `status`, `cases`, `on`, `off`, `test`. `--json` for programs. It ends with the same status as `sentinel radio` |

`sentinel -v <command>` writes a detailed log.

`sentinel radio` also switches: `guard on` or `off`, `motion on` or `off`, `jam check`, `ears compare`.
It ends with status 0 when nothing needs a look, 1 when something does, and 2 when it cannot tell, for
example because the dashboard is not running. Then it shows what the newest scan has kept.

`venv/bin/python deploy/train-air-model.py` trains a model for the live picture of the air. It reads
the examples in `data/state/radio/air/`, says how often the model and the fixed rules were wrong, and
writes `data/models/air.json` only when the model was better. It needs scikit-learn
(`pip install -e '.[ml]'`) and can run on another computer; Sentinel itself does not need it.

## Keeping the data fresh

CVEs, IDS rules, nuclei templates and the list of hardware makers are downloaded **between**
scans; no scan ever goes online for them.

```
sentinel feeds                      # how old they are, and what is missing
sentinel feeds --update             # refresh all of them (refused while a scan runs)
sentinel feeds --update --older-than 6    # only what is at least 6 days old
sentinel vuln-sync                  # CVE, EPSS and KEV only
sentinel vuln-sync --missing        # only the CVE years that are not there yet
sentinel vuln-sync --year 2025 2026 # only these years
sentinel ids-update                 # the Suricata rules
sentinel pd-update                  # the nuclei templates
sentinel oui-update                 # the hardware makers, at most once a week
```

The first download of the CVEs, every year since 2002, takes a while. When it is cut short,
`--missing` fetches the rest; until then `sentinel feeds`, `sentinel modules` and the reports say
which years are not there. `--no-nvd`, `--no-epss` and `--no-kev` leave out one of the three.

`sentinel feeds` ends with status 1 when something is missing, incomplete or older than 14 days
(the list of makers: half a year). A run that relied on data that old says so in its report, as a
note that does not affect any grade. The Pi can do the refresh by itself, once you install a
timer: see [`deploy/README.md`](../deploy/README.md#keeping-the-cve-ids-and-template-data-fresh).

## Optional tools

nmap is the only tool the basic scan needs. `sentinel modules` names what is missing.

| Tool | Used by | How to get it |
|---|---|---|
| tshark | `blue.capture_tshark` | Debian package, and [the right to capture](#the-right-to-capture) |
| Suricata | `blue.ids_monitor` | Debian package, [the right to capture](#the-right-to-capture), then `sentinel ids-update` |
| Zeek, Kismet | `blue.passive_intel`, `blue.kismet_monitor` | [their own package sources](../deploy/SCAN-ENGINE-V3.md#tool-installs-raspberry-pi-os--debian-none-auto-installed) |
| httpx, tlsx, nuclei | `red.pd_scan`, `red.vhost_enum`, `red.name_discovery`, `red.cve_verify` | the same page, then `sentinel pd-update` |
| searchsploit | `red.cve_verify` | [Exploit-DB](../deploy/SCAN-ENGINE-V4.md#new-optional-tools-none-auto-installed) |
| airodump-ng | `red.wifi_scan` | Debian package `aircrack-ng`, and [the adapter's driver](../deploy/README.md#wi-fi-monitor-adapter-redwifi_scan) |

### The right to capture

Sentinel does not run as root, so the listening tools need a permission of their own. For tshark,
answer the question of the first command with yes, and log in again afterwards:

```
sudo dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark $USER
```

Zeek and Suricata get it [on their program files](../deploy/SCAN-ENGINE-V3.md#capabilities--privileges-least-privilege-no-broad-sudo).
Without it `sentinel modules` says what is missing, and the module is skipped.

### Tools in other folders

A tool that is not on `PATH` is named in `deploy/sentinel.env`. Python brings a command `httpx` of
its own; it is never taken for ProjectDiscovery's.
