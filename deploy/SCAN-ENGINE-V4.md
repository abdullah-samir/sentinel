# Sentinel Scan Engine v4 — deploy notes (deep enrichment + per-scan control)

> **History.** This describes the version of the engine before the present one. How scans work
> now is in [`SCAN-ENGINE-V5.md`](SCAN-ENGINE-V5.md), their use in the [README](../README.md). The
> table of depths and the tool installs below are still valid.

v4 (phases E1–E9) adds deep inter-module enrichment driven by **scan profiles**
and a **per-run options** panel in the dashboard launcher. Like v3, every new
tool is **optional**: each module reports absence via `is_available()` and
skips-with-reason, so the suite and a default run stay green without any of them.
No new Python runtime dependency (stdlib + the already-present `httpx`).

All downloaded templates/datasets live under `data/state/` (gitignored) and are
**never committed**. The `*-update` commands are **ONLINE and out-of-band** — run
them on the Pi with internet BEFORE an assessment; never during a scan.

## Scan profiles (E1)
Most workflows declare a profile. `--profile`, or the depth control in the launcher,
overrides it; a workflow that names none runs with `SENTINEL_PROFILE`, or `standard` when
that is not set.

| Profile   | Depth / tasks / wall-clock | Enrichment it turns on |
|-----------|----------------------------|------------------------|
| quick     | 1 / 10 / 120 s             | recon only (no chaining) |
| standard  | 3 / 50 / 600 s             | detect + CVE match, as before v4, + passive feed: a scan of the in-scope hosts that only Zeek or Suricata heard |
| deep      | 4 / 200 / 1200 s           | + NSE, cert/DNS vhost discovery, CVE verify, device enrich, fixpoint loop, adaptive depth |
| paranoid  | 5 / 500 / 2400 s           | everything, incl. exploit lookup + NSE vuln scripts |
| max       | no limits                  | as paranoid, until nothing new turns up, with more kinds of NSE scripts (`dos`, `exploit`, `brute`, `fuzzer`, `external` only when ticked) |

Precedence for every knob: **launcher value > profile default > stored config >
built-in default**. So every run has a profile, whoever starts it. Only code that calls
the engine without options gets a **legacy** run, as before v4 (only `detect`/
`cve_match`/untagged rules fire; the fixpoint loop is a single hop). All budgets are
absolute ceilings; adaptive depth only reallocates within them. The depth number only
counts with the fixpoint loop, so from `deep` on; below that a follow-up is not followed
up. `deep` and above also make recon itself more thorough (see README.md).

## New optional tools (none auto-installed)

| Feature (category)            | Binary / data        | Install |
|-------------------------------|----------------------|---------|
| `red.nse_enum` (nse)          | `nmap` (already a core dep) | — NSE ships with nmap |
| `red.name_discovery`, `red.vhost_enum` (cert/dns/vhost) | `tlsx`, `httpx` | ProjectDiscovery release binaries (see v3 doc) |
| `red.cve_verify` verify (cve_verify) | `nuclei` + templates | `sentinel pd-update` (below) |
| `red.cve_verify` exploit (exploit_lookup) | `searchsploit` (Exploit-DB) | not in Debian: `git clone --depth 1 https://gitlab.com/exploit-database/exploitdb ~/exploitdb`, then `SENTINEL_SEARCHSPLOIT_PATH=/home/sentinel/exploitdb/searchsploit` in `deploy/sentinel.env` |
| `blue.device_enrich` (device_enrich) | list of hardware makers | `sentinel oui-update` (since v5). nmap's own list is used for what that one does not know, and one more file can be named in `SENTINEL_OUI_DB_PATH` |
| JA3/JA4 (optional)            | Zeek/Suricata plugin | out of scope — skipped cleanly when absent |

## Out-of-band cache builders (ONLINE; never run during a scan)
- `sentinel vuln-sync` — every CVE year since 2002 (NVD), EPSS and CISA KEV. The first
  one takes a while; `--missing` fetches only the years that are not there yet.
- `sentinel ids-update` — Suricata ET Open ruleset (v3).
- `sentinel pd-update` — nuclei templates into `data/state/nuclei-templates/`
  (needed by `red.pd_scan` and `red.cve_verify` verification). When nuclei cannot
  refresh them, the command fails and the old ones stay in use.
- `sentinel oui-update` — the list of hardware makers (since v5).
- `sentinel feeds --update` — all of them; `sentinel feeds` shows how old they are.

## New config keys (env > stored > default)
- `default_profile` = `standard` — `SENTINEL_PROFILE`
- `adaptive_shallow_depth` = `2` — `SENTINEL_ADAPTIVE_SHALLOW_DEPTH` (depth a
  low-signal host is capped at when adaptive depth is active; ≤ max_depth)
- E3: `nse_enum_enabled`, `nse_timeout_seconds`, `nse_max_targets`, `nse_max_scripts`
- E4: `vhost_enum_enabled`, `vhost_max_targets`, `vhost_timeout_seconds`
- E5: `cve_verify_enabled`, `exploit_lookup_enabled`, `cve_verify_max`,
  `searchsploit_path`, `exploitdb_path`, `exploit_timeout_seconds`
- E6: `device_enrich_enabled`, `oui_db_path`, `device_expected_vendors`

## New workflows & trigger rules
- Workflows: `deep_assessment` (paranoid, recon), plus the existing workflows now
  carry profiles (`quick_recon`=quick, `web_audit`/`vuln_audit`/`full_audit` =
  standard/deep/paranoid). README.md lists all of today's.
- Scope-locked trigger rules, each switched on by a category: `recon-discovered-host` from
  `standard` up; `nse-enum-service`, `vhost-from-cert`, `vhost-from-dns`, `cve-verify-vuln`
  and `device-enrich-host` from `deep` up; `exploit-lookup-vuln` from `paranoid` up. A
  legacy run has none of them.

## Safety invariants (unchanged from v2/v3)
Active enrichment is scope-locked fail-closed and never probes a passively-observed
out-of-scope host. Intrusive NSE / nuclei templates still pass the offensive gate. It is
open by default, because this appliance is only used in an authorized lab;
`SENTINEL_AUTHORIZED_LAB=0` closes it, and the launcher cannot bypass that.
Secrets stay env-only. The fixpoint loop is bounded by max_depth + max_total_tasks
+ wall-clock with (rule,fact) and (module,target,port) dedup, so it always
terminates. max_total_tasks counts checks that go out to the network; the lookups on
the appliance (`blue.vuln_match`, `blue.device_enrich`, the exploit lookup of
`red.cve_verify`) only have the time budget and the limit of their own rule.

A category unticked in the launcher is also left out of the workflow's own steps. What a
profile leaves out by itself only limits the follow-ups.
