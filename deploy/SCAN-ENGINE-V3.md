# Sentinel Scan Engine v3 — deploy notes

> **History.** This describes an earlier version of the engine. How scans work
> now is in [`SCAN-ENGINE-V5.md`](SCAN-ENGINE-V5.md), their use in the [README](../README.md). The
> tool installs and permissions below are still valid.

The v3 sensors shell out to external binaries. They are all **optional**: every
module reports absence via `is_available()` and skips-with-reason, so the suite
and a default run stay green without any of them. Install only what you need.

All downloaded rulesets/templates/caches live under `data/state/` (gitignored)
and are **never committed**. The `*-update` commands below are **ONLINE and
out-of-band** — run them on the Pi with internet BEFORE an assessment; they are
never invoked during a scan.

## Tool installs (Raspberry Pi OS / Debian; none auto-installed)

| Module            | Binary        | Install                                             |
|-------------------|---------------|-----------------------------------------------------|
| blue.passive_intel| `zeek`        | NOT in Debian 13 (trixie) apt — use the OBS `security:zeek` repo (arm64 present); see **Zeek on trixie** below. Installs to `/opt/zeek/bin/zeek`. ✓ zeek **8.0.12** (2026-12-04) |
| blue.ids_monitor  | `suricata`    | `sudo apt install -y suricata` ✓ suricata **7.0.10** (2026-12-04) |
| blue.kismet_monitor| `kismet`     | NOT in Debian's own packages — add Kismet's repository for trixie (kismetwireless.net/packages), `sudo apt install -y kismet`, then `sudo usermod -aG kismet sentinel` (log in again). ✓ kismet **2026-10-R1** (2026-12-23) |
| red.pd_scan       | `httpx`,`tlsx`,`nuclei` | ProjectDiscovery's release files for linux_arm64 from GitHub, unpacked into one folder such as `~/pd-tools`; name each of them in `deploy/sentinel.env` (`SENTINEL_HTTPX_PATH`, `SENTINEL_TLSX_PATH`, `SENTINEL_NUCLEI_PATH`). `naabu` is optional and off (`SENTINEL_PD_USE_NAABU=1`) |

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
The binary is **not** on `PATH`; point Sentinel at it via the gitignored env file. The
dashboard service reads it when it starts, `sentinel` in a shell reads it every time:
```
echo 'SENTINEL_ZEEK_PATH=/opt/zeek/bin/zeek' >> deploy/sentinel.env
```

## Capabilities / privileges (least-privilege; no broad sudo)

- **Passive capture (zeek, suricata) needs raw packets.** Grant the capability on
  the binary instead of running as root:
  ```
  sudo setcap cap_net_raw,cap_net_admin=eip /opt/zeek/bin/zeek
  sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/suricata
  ```
  Both read the default interface **read-only** (IDS mode only — Suricata is never
  inline/IPS/NFQUEUE and never drops a packet). Zeek still loads its `/opt/zeek/lib`
  libraries under setcap.
- **`is_available()` looks at the capability, not only at the user.** With it,
  `blue.passive_intel` and `blue.ids_monitor` are available to the unprivileged
  `sentinel` user, and so in the dashboard. Without it `sentinel modules` says
  "needs root or cap_net_raw". That also happens after an update of the package,
  which replaces the file: run the two commands again.
- A service unit with `NoNewPrivileges=yes` would switch the capability off, and the
  module then says so. The dashboard's unit does not have that line; leave it out.
- Reading a capture file (`SENTINEL_PASSIVE_PCAP`, `SENTINEL_IDS_PCAP`) needs no
  permission at all.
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
sentinel oui-update     # list of hardware makers -> data/state/ (since v5)
sentinel feeds          # how old each of them is; --update refreshes all of them
```

A failed download never replaces the data that is there, and the command says that
nothing was refreshed. `vuln-sync` loads one CVE year after the other and is swapped in
at the end; what it did not get, `sentinel vuln-sync --missing` fetches later.
`ids-update` swaps in a complete ruleset. nuclei updates its template folder itself.
The modules that consume them (`blue.ids_monitor`, `red.pd_scan`, `blue.vuln_match`)
skip-with-reason until the data exists.

## New workflows

```
sentinel run passive_intel    # blue.passive_intel (Zeek; -r a pcap, or a bounded live capture)
sentinel run ids_monitor      # blue.ids_monitor   (Suricata IDS; needs ids-update first)
sentinel run kismet_monitor   # blue.kismet_monitor (Kismet; needs a monitor adapter)
sentinel run asset_discovery  # red.recon_nmap + red.pd_scan (needs pd-update first)
```

With triggers on (default), every recon workflow except `quick_recon` also chains into
`red.pd_scan` (scope-locked) and `blue.vuln_match` when it finds in-scope web/versioned
services, unless the module is a later step of the same workflow.

## Scope + ethics

Active recon (`red.pd_scan`) is scope-locked fail-closed and never probes a
passively-observed out-of-scope host. Passive sensors observe only. Assess only
networks you own or are authorized to test, in an isolated lab.
