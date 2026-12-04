# Sentinel Scan Engine v3 — deploy notes

The v3 sensors shell out to external binaries. They are all **optional**: every
module reports absence via `is_available()` and skips-with-reason, so the suite
and a default run stay green without any of them. Install only what you need.

All downloaded rulesets/templates/caches live under `data/state/` (gitignored)
and are **never committed**. The `*-update` commands below are **ONLINE and
out-of-band** — run them manually on the Pi with internet BEFORE an assessment;
they are never invoked during a scan.

## Tool installs (Raspberry Pi OS / Debian; none auto-installed)

| Module            | Binary        | Install                                             |
|-------------------|---------------|-----------------------------------------------------|
| blue.passive_intel| `zeek`        | NOT in Debian 13 (trixie) apt — use the OBS `security:zeek` repo (arm64 present); see **Zeek on trixie** below. Installs to `/opt/zeek/bin/zeek`. ✓ zeek **8.0.12** (2026-12-04) |
| blue.ids_monitor  | `suricata`    | `sudo apt install -y suricata` ✓ suricata **7.0.10** (2026-12-04) |
| blue.kismet_monitor| `kismet`     | NOT in trixie apt — add Kismet's own repo (kismetwireless.net/packages) or build from source, then `sudo usermod -aG kismet $USER` (re-login). ✗ not installed (2026-12-04) |
| red.pd_scan       | `httpx`,`tlsx`,`nuclei`,`naabu` | ProjectDiscovery binaries — install from their GitHub releases, or `go install github.com/projectdiscovery/{httpx,tlsx,nuclei,naabu}/cmd/...@latest` |

### Zeek on Debian 13 (trixie): OBS binary repo (arm64) — verified 2026-12-04
`zeek` is not in the trixie base repos. The openSUSE Build Service publishes arm64
Zeek packages for `Debian_13` (both the `zeek-7.0` and `zeek-8.0` LTS lines):
```
curl -fsSL https://download.opensuse.org/repositories/security:/zeek/Debian_13/Release.key -o /tmp/zeek-obs.asc
sudo install -D -m644 /tmp/zeek-obs.asc /etc/apt/keyrings/zeek-obs.asc
echo 'deb [signed-by=/etc/apt/keyrings/zeek-obs.asc] http://download.opensuse.org/repositories/security:/zeek/Debian_13/ /' \
  | sudo tee /etc/apt/sources.list.d/security-zeek.list
sudo apt-get update && sudo apt-get -y install zeek-8.0        # -> /opt/zeek/bin/zeek (8.0.12)
```
The binary is **not** on `PATH`; point Sentinel at it via the gitignored env file
(the dashboard service reads it through `EnvironmentFile=`):
```
echo 'SENTINEL_ZEEK_PATH=/opt/zeek/bin/zeek' >> deploy/sentinel.env
```

## Capabilities / privileges (least-privilege; no broad sudo)

- **Passive capture (zeek, suricata) needs raw packets.** Grant the capability on
  the binary instead of running as root:
  ```
  sudo setcap cap_net_raw,cap_net_admin=eip $(command -v zeek)
  sudo setcap cap_net_raw,cap_net_admin=eip $(command -v suricata)
  ```
  Both read the default interface **read-only** (IDS mode only — Suricata is never
  inline/IPS/NFQUEUE and never drops a packet). Binaries: `/usr/bin/suricata` and
  `/opt/zeek/bin/zeek` (zeek still loads its `/opt/zeek/lib` libraries under setcap).
- **IMPORTANT — `is_available()` gates on euid, not on the capability.** The
  availability pre-check in `blue.passive_intel` / `blue.ids_monitor` returns
  "needs root or cap_net_raw" whenever `os.geteuid() != 0`; it does **not** inspect
  the binary's `cap_net_raw`. So under the **non-root** `sentinel` dashboard user
  these modules report *unavailable* even after `setcap` is applied — though a run as
  root shows them `[available]`, and the capture subprocess itself would inherit the
  capability. To run them unprivileged today, pass a **pcap** (`-r`, via the `*_pcap`
  config) — pcap mode needs no capture permission — or run the scan as root. (A
  capability-aware pre-check is a future code change.)
- **Kismet monitor mode** reuses the EXISTING scoped sudo grant for `iw`/`ip`
  (`deploy/sudoers.d/sentinel-wifi` — already installed for `red.wifi_scan`). No
  new grant is required. It selects a monitor-capable USB adapter by capability,
  refuses the default-route/SSH/`wlan0` interface, and always restores managed
  mode + releases the adapter on finish AND error.
- `red.pd_scan` needs no special privilege (ordinary outbound sockets).

## Out-of-band update commands (ONLINE; run before an audit, never during a scan)

```
sentinel vuln-sync      # CVE/EPSS/KEV cache  -> data/state/vuln.sqlite   (P4)
sentinel ids-update     # Suricata ET Open ruleset -> data/state/suricata-rules/ (S2)
sentinel pd-update      # nuclei templates    -> data/state/nuclei-templates/ (S4)
```

Each does an atomic swap and keeps the prior cache on failure. The modules that
consume them (`blue.ids_monitor`, `red.pd_scan`, `blue.vuln_match`) skip-with-
reason until the cache exists.

## New workflows

```
sentinel run passive_intel    # blue.passive_intel (Zeek; -r a pcap, or a bounded live capture)
sentinel run ids_monitor      # blue.ids_monitor   (Suricata IDS; needs ids-update first)
sentinel run kismet_monitor   # blue.kismet_monitor (Kismet; needs a monitor adapter)
sentinel run asset_discovery  # red.recon_nmap + red.pd_scan (needs pd-update first)
```

With triggers on (default), any recon workflow also chains into `red.pd_scan`
(scope-locked) and `blue.vuln_match` when it finds in-scope web/versioned services.

## Scope + ethics

Active recon (`red.pd_scan`) is scope-locked fail-closed and never probes a
passively-observed out-of-scope host. Passive sensors observe only. Assess only
networks you own or are authorized to test, in an isolated lab.
