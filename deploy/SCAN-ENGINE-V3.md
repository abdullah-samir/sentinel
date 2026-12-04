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
| blue.passive_intel| `zeek`        | `sudo apt install -y zeek` (or the OpenInfoSec repo) |
| blue.ids_monitor  | `suricata`    | `sudo apt install -y suricata`                       |
| blue.kismet_monitor| `kismet`     | `sudo apt install -y kismet` (adds the `kismet` group) |
| red.pd_scan       | `httpx`,`tlsx`,`nuclei`,`naabu` | ProjectDiscovery binaries — install from their GitHub releases, or `go install github.com/projectdiscovery/{httpx,tlsx,nuclei,naabu}/cmd/...@latest` |

## Capabilities / privileges (least-privilege; no broad sudo)

- **Passive capture (zeek, suricata) needs raw packets.** Grant the capability on
  the binary instead of running as root:
  ```
  sudo setcap cap_net_raw,cap_net_admin=eip $(command -v zeek)
  sudo setcap cap_net_raw,cap_net_admin=eip $(command -v suricata)
  ```
  Both read the default interface **read-only** (IDS mode only — Suricata is never
  inline/IPS/NFQUEUE and never drops a packet).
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
