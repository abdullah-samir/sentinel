# Sentinel Scan Engine v5 — how it works and why

v3 and v4 added tools and follow-up checks. v5 rebuilds what they stand on: finding the
hosts, scanning them without harming the network, and saying truthfully what was covered.
[README.md](../README.md) describes the use; this file explains the design. No new tool is needed.

## The problem

A quick scan of ten seconds listed more hosts than a full one of an hour and a half. The
cause was physical. On its own network, `nmap -sn` asks with ARP **broadcasts**. A Wi-Fi
access point sends those once, without confirmation, and a device that sleeps misses them.
Measured on a home /24 with 22 devices: eleven sweeps found between 10 and 20 each, no two
the same, and only all of them together found the 22. The full scan was built on one such
sweep and never looked again. A **unicast** question is held back for a sleeping device and
repeated until it is confirmed: asked that way, 21 of 21 known devices answered in seven
seconds.

Three more faults hid behind it: a host that missed a second ping during the port scan was
dropped, a wide port scan ran out of time per host and reported what it had as complete, and
long fast sweeps pushed small Wi-Fi devices off the network, also ones that were not scanned.

## The stages of `red.recon_nmap`

| Stage | What happens |
|---|---|
| Discovery (`core/hostdisc.py`) | Known devices are asked directly, the network is swept with ARP, nmap pings, a listener notes who speaks, and the kernel's own table is read. In rounds, until one brings nothing new or the time of the plan is up; when the last round still found somebody, the report says so. Every host is recorded at once, with how it was found. Where cable and Wi-Fi are on the same network, the search uses the one the kernel sends by. |
| Address hold | The hardware address of each host is kept in the kernel's table until the whole run ends, follow-ups included, so that a lost broadcast cannot make a host "disappear" half-way. Once a minute each held host gets one direct ARP question, because it forgets the appliance's address too: after about five minutes, and its own broadcast to ask for it again is just as easily lost. Then it receives everything and cannot answer. The router is left out on purpose. |
| Identity | One small UDP question each to NetBIOS, SNMP, SSDP and mDNS: the services that name a device. It takes seconds, and tells which devices are small ones that need care. |
| Ports | Hosts proven alive are never pinged again. First the usual ports, the smart-home ports and those found open before; then the long rest, all in groups small enough to finish. A host that ran out of time, or fell silent during the long rest, is swept again alone. |
| Services | Versions, operating system and scripts, for many hosts in one nmap. |
| UDP | Its own pass with its own time, so that it cannot use up the time of TCP. |
| Late hosts | Who was heard for the first time during all this is scanned at the end. |

Three plans (`quick`, `standard`, `thorough`) differ in pace and time; the depth of the
workflow picks one. Each gives every method a turn, `thorough` in three rounds at least, and a
network of more than 1,024 addresses is asked twice if its limit (see the table below) allows.
After that no other round starts once 45 seconds, two or five minutes are over. The devices of
each network are remembered in `data/state`, by the router's hardware address, so that the next
scan starts from them wherever the appliance is plugged in.

## Protecting the network

The limits come from measurements, except where the table says so. Every scan mode keeps them.

| Rule | Value | Why |
|---|---|---|
| Port scan over Wi-Fi | 800 packets/s (UDP 300) | Every packet crosses the air at least twice. Only a higher minimum rate, set by the operator, raises it |
| Timing T0, T1 and T2 | 10, 30 and 100 packets/s | Chosen, not measured: nmap's own versions of them never finish a network. All 65,535 ports would take 11 minutes to two hours per host, so of more than 10,000 ports only the most common are checked, and launcher and report say so |
| Search for devices over Wi-Fi | 100 broadcasts/s at most, 10 to 40 on a network of up to 1,024 addresses; the plan `classic`, and nmap without root, keep only to the 800 above | Calculated: the access point repeats each one to all its devices at its slowest speed, and 100 a second take about a tenth of the air time. Asking a whole /16 once takes 22 minutes. After twelve times the time of the plan the rest is left out, and the report names it |
| All small devices together | 300 to 400 packets/s | Microcontrollers answer that with little or no loss; at 1,500/s more than half is lost |
| Longest single call over Wi-Fi | 240 s | Then results are saved, neighbours checked and Stop obeyed |
| Port range on small devices | 10,000 ports | They get their known, usual and smart-home ports instead of all 65,535 |
| Circuit breaker | one host in seven, at least two | When hosts that answered the first ports stop answering, also after a direct question and 20 s of rest, the long sweep ends for the rest of the run, or does not begin, and the report names them. It names fewer than that too, but goes on |
| Web checks (nuclei) over Wi-Fi | 60 requests/s, 10 at a time | One request is ten packets or more, because each opens a connection. By cable it is 150/s, for a small device 10/s |

`SENTINEL_RECON_FULL_SWEEP_SMALL_DEVICES=1`, or the switch in the launcher, lifts the limit
for small devices. It also lets nmap's heavier scripts run on them.

## Follow-ups

- Nothing outside the declared scope is touched, neither by a scan nor by "Scan for hosts" on
  the scan page. A scope that cannot be read stops both.
- A module that is a later step of the workflow is not started again as a follow-up.
- A device that was only heard on the Wi-Fi, and answers when the roll call asks it once more,
  becomes a host and is scanned like any other. An address in the air alone starts nothing.
- `red.nse_enum` picks scripts by service, runs them on unusual ports too, and trusts only a
  verdict that nmap states. A confirmed hole gets the severity of its CVEs or of nmap's own
  rating, not a fixed one; one hole is one finding.
- `red.pd_scan` runs the nuclei templates for WordPress, Joomla, Drupal and Magento only where
  the front page shows that product: they are a quarter of all requests. Its time counts per
  web server, and one that stops answering is reported as not fully checked.
- `red.cve_verify` tests a CVE with nuclei's own template for it. A request that got no answer
  makes the result "not checked", never "not vulnerable".
- `blue.vuln_match` compares with every CVE year. It is offline: `sentinel feeds --update`
  loads the data between scans, and a run says when years are missing.
- One scan at a time, whoever starts it: dashboard, schedule, front panel or shell. Each of
  them can stop it. Results are saved at least once a minute, so a stopped or broken run
  keeps what it found and says why it ended. "Scan for hosts" waits for the scan as well: its
  address hold makes devices that have left look reachable.

## Saying what was covered

Each run stores, next to its findings, what it did (`stats` in the run file):

| Key | Content |
|---|---|
| `status`, `status_reason` | complete, stopped or error, and why |
| `steps`, `chain` | every step and follow-up: ran, skipped or cut short, with the reason |
| `scope`, `network` | the boundary, the router, the connected networks |
| `discovery` | rounds, methods, who was found only one way, known devices that did not answer, how many the last round still found, what was not asked |
| `recon` | ports asked for and reached, hosts that ran out of time, groups that failed |
| `nse` | the verdict of every vulnerability script, per host and port |
| `passive_sensors`, `rf` | how long and how well Zeek, Suricata, the capture and the ESP32 listened |
| `radio` | what each [radio feature](RADIO.md) heard in this run, and how well |
| `vuln_data`, `feeds` | how complete and how old the downloaded data was |
| `changes` | what differs from the last comparable run |

The comparison rests on that record (`core/baseline.py`). A port counts as closed, a device
as gone or a hole as fixed only when this run demonstrably looked there; everything else is
"not checked". Something is new only when the earlier run would have seen it.

Findings are counted in one place (`core/findings.py`), hosts in one place
(`core.schema.host_counts`) and devices named in one place (`core/device_kinds.py`), so the
report, the dashboard and the front panel show the same numbers.

## Settings

Everything has a default that suits a home or lab /24; nothing needs to be set. The launcher
offers the same choices for a single scan, and `core/config.py` explains each one.

| Setting | Default |
|---|---|
| `SENTINEL_RECON_DISCOVERY_PLAN` | by depth; `quick`, `standard`, `thorough`, or `classic` for one `nmap -sn` |
| `SENTINEL_RECON_DISCOVERY_MEMORY`, `_PASSIVE` | on: ask known devices first, listen meanwhile |
| `SENTINEL_RECON_IDENTITY` | on (needs privileged scans) |
| `SENTINEL_RECON_FULL_SWEEP_SMALL_DEVICES` | off |
| `SENTINEL_RECON_FULL_RESWEEP_DAYS` | 7: a finished full sweep of a small device counts that long |
| `SENTINEL_WIFI_OWN_NETWORKS` | blank: only the network the appliance is on is assessed |

## What it cannot do

- A device that is switched off, or a phone that sleeps through all rounds, is not found. If
  it is known, the report lists it as "did not answer". When its Wi-Fi was heard, the report says
  so; a device on 5 GHz, on a cable or asleep is not heard either.
- Hosts behind another router are asked with ping, TCP and UDP only; ARP and the listener do
  not reach them.
- With `-Pn` a privileged nmap still leaves out the addresses of a local range that do not
  answer its ARP request. Given as a target of its own, an address is always checked. Without
  privileged scans every address is scanned. Either way the report names the silent ones.
- Every UDP port of a network cannot be checked in useful time. The most common ones are.
- Without privileged scans (`SENTINEL_NMAP_PRIVILEGED=1`) there is no SYN scan, no operating
  system and no identity pass. The run says so.

## How it is tested

The system is behind small interfaces: a simulated network with sleeping and deaf devices
(`tests/core/test_hostdisc.py`), an nmap that returns recorded results, a fake clock. The
tests send nothing. Behaviour on a real network is recorded in README.md, "What has been
confirmed on a real network".
