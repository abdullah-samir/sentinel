# Sentinel Scan Engine v4 — deploy notes (deep enrichment + per-scan control)

v4 (phases E1–E9) adds deep inter-module enrichment driven by **scan profiles**
and a **per-run options** panel in the dashboard launcher. Like v3, every new
tool is **optional**: each module reports absence via `is_available()` and
skips-with-reason, so the suite and a default run stay green without any of them.
No new Python runtime dependency (stdlib + the already-present `httpx`).

All downloaded templates/datasets live under `data/state/` (gitignored) and are
**never committed**. The `*-update` commands are **ONLINE and out-of-band** — run
them manually on the Pi with internet BEFORE an assessment; never during a scan.

## Scan profiles (E1)
Workflows now declare a profile; manual/CLI runs use `default_profile` (standard).

| Profile   | Depth / tasks / wall-clock | Enrichment it turns on |
|-----------|----------------------------|------------------------|
| quick     | 1 / 10 / 120 s             | recon only (no chaining) |
| standard  | 3 / 50 / 600 s             | detect + CVE match + passive feed (**== pre-v4 behavior**) |
| deep      | 4 / 120 / 1200 s           | + NSE, cert/DNS vhost discovery, CVE verify, OS/device enrich, fixpoint loop, adaptive depth |
| paranoid  | 5 / 250 / 2400 s           | everything, incl. exploit lookup + NSE vuln scripts |

Precedence for every knob: **launcher value > profile default > stored config >
built-in default**. A run with no profile anywhere is **legacy** — byte-identical
to pre-v4 (only `detect`/`cve_match`/untagged rules fire; the fixpoint loop is a
single hop). All budgets are absolute ceilings; adaptive depth only reallocates
within them.

## New optional tools (none auto-installed)

| Feature (category)            | Binary / data        | Install |
|-------------------------------|----------------------|---------|
| `red.nse_enum` (nse)          | `nmap` (already a core dep) | — NSE ships with nmap |
| `red.pd_scan` vhost (cert/dns/vhost) | `httpx`,`tlsx`,`nuclei` | ProjectDiscovery release binaries (see v3 doc) |
| `red.cve_verify` verify (cve_verify) | `nuclei` + templates | `sentinel pd-update` (below) |
| `red.cve_verify` exploit (exploit_lookup) | `searchsploit` (Exploit-DB) | `sudo apt install -y exploitdb` **or** clone `https://gitlab.com/exploit-database/exploitdb`; point `SENTINEL_EXPLOITDB_PATH` at the DB dir if not on `PATH` |
| `blue.device_enrich` device (device_enrich) | offline IEEE/Wireshark OUI DB | ship a `manuf`/`oui.txt` file; set `SENTINEL_OUI_DB_PATH` to it (absent → device enrichment silently skips) |
| `blue.device_enrich` OS (os_fingerprint) | `p0f` (optional) | `sudo apt install -y p0f`; recon `-O` already provides an OS guess without it |
| JA3/JA4 (optional)            | Zeek/Suricata plugin | out of scope — skipped cleanly when absent |

## Out-of-band cache builders (ONLINE; never run during a scan)
- `sentinel vuln-sync` — EPSS + CISA KEV (+ NVD when the feed is reachable).
- `sentinel ids-update` — Suricata ET Open ruleset (v3).
- `sentinel pd-update` — nuclei templates into `data/state/nuclei-templates/`
  (needed by `red.pd_scan` and `red.cve_verify` verification). Atomic swap;
  a failed update keeps the prior cache.

## New config keys (env > stored > default)
- `default_profile` = `standard` — `SENTINEL_DEFAULT_PROFILE`
- `adaptive_shallow_depth` = `2` — `SENTINEL_ADAPTIVE_SHALLOW_DEPTH` (depth a
  low-signal host is capped at when adaptive depth is active; ≤ max_depth)
- E3: `nse_enum_enabled`, `nse_timeout_seconds`, `nse_max_targets`, `nse_max_scripts`
- E4: `vhost_enum_enabled`, `vhost_max_targets`, `vhost_timeout_seconds`
- E5: `cve_verify_enabled`, `exploit_lookup_enabled`, `cve_verify_max`,
  `searchsploit_path`, `exploitdb_path`, `exploit_timeout_seconds`
- E6: `device_enrich_enabled`, `oui_db_path`, `device_expected_vendors`, `p0f_path`

## New workflows & trigger rules
- Workflows: `deep_assessment` (paranoid, recon), plus the existing workflows now
  carry profiles (`quick_recon`=quick, `web_audit`/`vuln_audit`/`full_audit` =
  standard/deep/paranoid).
- Scope-locked trigger rules (all category-gated, so legacy/standard are
  unaffected): `recon-discovered-host`, `nse-enum-service`, `vhost-from-cert`,
  `vhost-from-dns`, `cve-verify-vuln`, `exploit-lookup-vuln`, `device-enrich-host`,
  `os-enrich-host`.

## Safety invariants (unchanged from v2/v3)
Active enrichment is scope-locked fail-closed and never probes a passively-observed
out-of-scope host. Intrusive NSE / nuclei templates still require the offensive
gate (`authorized_lab` + `SENTINEL_AUTHORIZED=1`); the launcher cannot bypass it.
Secrets stay env-only. The fixpoint loop is bounded by max_depth + max_total_tasks
+ wall-clock with (rule,fact) and (module,target,port) dedup, so it always
terminates.
