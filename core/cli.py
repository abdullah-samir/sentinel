# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The `sentinel` command-line entry point.

Subcommands:
  sentinel modules [--category red|blue|ml]   list discovered plugins
  sentinel workflows                          list workflows + their steps
  sentinel run <workflow> [--target CIDR]     execute a workflow
                        [--i-am-authorized]   per-run offensive confirmation

When `run` is given no --target, the local /24 is auto-detected.
"""
from __future__ import annotations

import argparse
import ipaddress
import logging
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from typing import Optional

from core import registry
from core.config import Config
from core.context import RunContext
from core.events import EventBus
from core.hardware import build_hardware
from core.log import setup_logging
from core.schema import RunResult, SEVERITY_RANK, make_run_id, utcnow_iso
from core.store import Store
from core.workflows import load_workflows


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def detect_local_cidr() -> Optional[str]:
    """Best-effort local /24. Uses the source IP the kernel would pick to reach
    a public address (no packets are actually sent) and widens it to a /24.
    Returns None if detection fails."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))  # UDP connect: route lookup only, no traffic
            ip = s.getsockname()[0]
        finally:
            s.close()
        net = ipaddress.ip_network(f"{ip}/24", strict=False)
        return str(net)
    except Exception:  # noqa: BLE001
        return None


def _probe_context(config: Config) -> RunContext:
    """A throwaway context for is_available() probes in listings (never saved)."""
    run = RunResult(run_id="probe", workflow="(probe)", target="", started_at=utcnow_iso())
    store = Store(run, config.results_dir / "_probe.json")
    return RunContext(
        target="", workflow="(probe)", config=config, store=store,
        log=logging.getLogger("sentinel.probe"), hw=build_hardware(config),
        events=EventBus(),
    )


# --------------------------------------------------------------------------
# subcommand: modules
# --------------------------------------------------------------------------
def cmd_modules(args) -> int:
    config = Config.from_env()
    registry.discover()
    mods = registry.by_category(args.category) if args.category else registry.all_modules()
    if not mods:
        print("no modules found" + (f" in category {args.category!r}" if args.category else ""))
        return 0

    ctx = _probe_context(config)
    rows = []
    for name in sorted(mods):
        m = mods[name].manifest
        try:
            ok, reason = mods[name]().is_available(ctx)
        except Exception as e:  # noqa: BLE001
            ok, reason = False, f"error: {e}"
        status = "available" if ok else f"unavailable: {reason}"
        rows.append((m.phase or "?", name, m.display or m.title, m.offensive, status))

    # group by phase (then name) and print one labeled line per module
    rows.sort(key=lambda r: (r[0], r[1]))
    print(f"Sentinel modules ({len(rows)}):")
    for phase, name, display, offensive, status in rows:
        off = " (offensive)" if offensive else ""
        print(f"  Phase {phase} · {name} — {display}{off} [{status}]")
    return 0


# --------------------------------------------------------------------------
# subcommand: workflows
# --------------------------------------------------------------------------
def cmd_workflows(args) -> int:
    config = Config.from_env()
    wfs = load_workflows(config)
    if not wfs:
        print("no workflows defined (workflows/workflows.yaml)")
        return 1
    for name in sorted(wfs):
        steps = wfs[name].get("steps", []) if isinstance(wfs[name], dict) else []
        print(f"{name}: {', '.join(steps) if steps else '(no steps)'}")
    return 0


# --------------------------------------------------------------------------
# subcommand: run
# --------------------------------------------------------------------------
def cmd_run(args) -> int:
    from core.orchestrator import run_workflow  # late import (pulls in plugins)

    config = Config.from_env()

    # CLI flags override config (which already absorbed env), which overrides
    # defaults. Only apply a flag that was explicitly provided (not None).
    if args.nmap_fast is not None:
        config.nmap_fast = args.nmap_fast
    if args.nmap_timeout is not None:
        config.nmap_timeout = args.nmap_timeout
    if args.nmap_top_ports is not None:
        config.nmap_top_ports = args.nmap_top_ports
    if args.nmap_timing is not None:
        config.nmap_timing = args.nmap_timing
    if args.nmap_pn:
        config.nmap_pn = True

    target = args.target
    if not target:
        target = detect_local_cidr()
        if target is None:
            print("could not auto-detect the local network; pass --target CIDR",
                  file=sys.stderr)
            return 2
        print(f"auto-detected target: {target}")

    options = None
    if getattr(args, "profile", None):
        from core.enrichment import resolve_options
        options = resolve_options(profile=args.profile, config=config)

    try:
        store = run_workflow(args.workflow, target, config=config,
                             authorized=args.i_am_authorized, options=options)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    run = store.run
    print(f"\nrun complete: {run.run_id}")
    print(f"  written to: {store.path}")
    by_sev = run.stats.get("findings_by_severity", {})
    ordered = sorted(by_sev, key=lambda s: SEVERITY_RANK.get(s, 0), reverse=True)
    summary = ", ".join(f"{s}={by_sev[s]}" for s in ordered if by_sev[s]) or "none"
    print(f"  findings: {run.stats.get('findings_total', 0)} ({summary})")
    print(f"  assets:   {run.stats.get('assets_total', 0)}")
    return 0


# --------------------------------------------------------------------------
# subcommand: report
# --------------------------------------------------------------------------
def _open_browser(path) -> None:
    import webbrowser
    try:
        webbrowser.open(path.resolve().as_uri())
    except Exception as e:  # noqa: BLE001
        print(f"  (could not open a browser: {e})", file=sys.stderr)


def cmd_report(args) -> int:
    from reporting import report_engine  # late import (pulls in jinja/weasyprint)

    config = Config.from_env()

    # History-index mode: sentinel report --history [N]
    if args.history is not None:
        index_path, rows = report_engine.generate_index(
            config, limit=args.history, want_md=args.md)
        print(f"history index: {index_path} ({len(rows)} run(s) listed)")
        if args.open:
            _open_browser(index_path)
        return 0

    if not args.run:
        print("error: provide a run_id (or 'latest'), or use --history",
              file=sys.stderr)
        return 2

    try:
        out, context = report_engine.generate_report(
            args.run, config, want_pdf=args.pdf, want_md=args.md)
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    diff = context.get("diff") or {}
    if diff.get("has_previous"):
        print(f"diff vs previous: {diff['new']} new, {diff['resolved']} resolved, "
              f"grade {diff['grade_from']}->{diff['grade_to']}")
    print(f"report for {context['run']['run_id']} "
          f"(overall grade {context['overall']['grade']}):")
    for kind, path in out.items():
        print(f"  {kind}: {path}")
    if args.pdf and "pdf" not in out:
        print("  (PDF skipped — WeasyPrint or its system libraries are unavailable)")
    if args.open:
        _open_browser(out["html"])
    return 0


# --------------------------------------------------------------------------
# subcommand: analyze (offline analysis of an existing pcap)
# --------------------------------------------------------------------------
def cmd_analyze(args) -> int:
    from plugins.blue.capture_tshark import CaptureTshark

    config = Config.from_env()
    config.ensure_dirs()
    pcap = args.pcap

    run = RunResult(run_id=make_run_id("analyze", os.path.basename(pcap)),
                    workflow="analyze", target=pcap, started_at=utcnow_iso())
    store = Store(run, config.results_dir / f"{run.run_id}.json")
    ctx = RunContext(target=pcap, workflow="analyze", config=config, store=store,
                     log=logging.getLogger("sentinel.analyze"),
                     hw=build_hardware(config), events=EventBus())

    # analyze is defensive: a missing/unreadable pcap yields a clean error
    # finding, never a traceback.
    CaptureTshark().analyze(pcap, ctx)
    run.finished_at = utcnow_iso()
    run.compute_stats()
    store.save()

    print(f"analysis complete: {run.run_id}")
    print(f"  pcap:       {pcap}")
    print(f"  written to: {store.path}")
    by_sev = run.stats.get("findings_by_severity", {})
    ordered = sorted(by_sev, key=lambda s: SEVERITY_RANK.get(s, 0), reverse=True)
    summary = ", ".join(f"{s}={by_sev[s]}" for s in ordered if by_sev[s]) or "none"
    print(f"  findings:   {run.stats.get('findings_total', 0)} ({summary})")
    return 0


# --------------------------------------------------------------------------
# subcommand: wifi-check (verify the RTL8188EUS monitor adapter)
# --------------------------------------------------------------------------
def cmd_wifi_check(args) -> int:
    from plugins.red.wifi_scan import wifi_check  # late import (plugin helper)

    config = Config.from_env()
    r = wifi_check(config)
    yn = lambda b: "yes" if b else "no"  # noqa: E731

    print("Sentinel Wi-Fi monitor check:")
    print(f"  rtl8188eus DKMS driver installed: {yn(r['driver_dkms'])}")
    loaded = r["module_loaded"] or "(none)"
    if r.get("monitor_ok"):
        loaded += "  (monitor-capable)" if r.get("known_driver") else "  (monitor-capable, accepted)"
    elif r["module_loaded"] == "r8188eu":
        loaded += "  <- legacy driver; no monitor mode — run setup + reboot"
    elif r["module_loaded"]:
        loaded += "  <- no monitor mode on this driver — run setup"
    print(f"  adapter driver: {loaded}")
    print(f"  Wi-Fi interfaces: {', '.join(r['wifi_interfaces']) or '(none)'}")
    print(f"  default-route interface (never the scan target): {r['default_iface'] or '(none)'}")
    print(f"  detected USB adapter: {r['adapter_iface'] or '(none detected)'}")
    print(f"  monitor mode available: {yn(r['monitor_ok'])}")
    for note in r["notes"]:
        print(f"  ! {note}")
    print(f"  READY: {yn(r['ready'])}")
    if not r["ready"]:
        print("  Run `deploy/wifi-monitor-setup.sh` (then reboot) if the driver is "
              "missing; re-run `sentinel wifi-check` after any kernel update.")
    return 0 if r["ready"] else 1


# --------------------------------------------------------------------------
# subcommands: dashboard (thin dispatch into the dashboard package)
# --------------------------------------------------------------------------
def cmd_vuln_sync(args) -> int:
    """Build/refresh the local CVE cache (ONLINE, out-of-band). Never run during
    a scan — blue.vuln_match only reads the cache this writes."""
    from core.vuln import sync as vuln_sync   # late import (pulls in httpx only here)

    config = Config.from_env()
    db_path = Path(config.vuln_db_path)
    if not db_path.is_absolute():
        db_path = config.root / db_path
    print(f"Sentinel vuln-sync -> {db_path}")
    if os.environ.get("SENTINEL_NVD_API_KEY"):
        print("  (SENTINEL_NVD_API_KEY is set but not needed — the CVE feeds use "
              "the fkie-cad mirror, which requires no auth; the key is not sent)")
    report = vuln_sync.sync(
        config, want_nvd=not args.no_nvd, want_epss=not args.no_epss,
        want_kev=not args.no_kev,
        nvd_years=[args.year] if args.year else None, log_fn=lambda m: print(f"  {m}"))
    print("sources:")
    for src in ("nvd", "epss", "kev", "epss_attribution"):
        if src in report:
            r = report[src]
            extra = f" ({r.get('count')} records, data {r.get('data_date', '—')})" \
                if r.get("status") == "ok" else f" — {r.get('error', '')}"
            print(f"  {src}: {r.get('status', '?')}{extra}")
    failed = [s for s, r in report.items() if r.get("status") not in ("ok", None)]
    return 1 if failed else 0


def cmd_ids_update(args) -> int:
    """Build/refresh the local Suricata IDS ruleset (ONLINE, out-of-band). Never
    run during a scan — blue.ids_monitor only reads the cache this writes."""
    from core import suricata

    config = Config.from_env()
    dest = suricata.ruleset_dir(config)
    print(f"Sentinel ids-update -> {dest}")
    report = suricata.update_ruleset(config)
    if report.get("status") == "ok":
        print(f"  ok: {report.get('count')} rules, data {report.get('date')}")
        return 0
    print(f"  error: {report.get('error')} (prior cache kept: {report.get('kept_prior')})")
    return 1


def cmd_pd_update(args) -> int:
    """Refresh the local nuclei template cache (ONLINE, out-of-band). Never run
    during a scan — red.pd_scan only reads the cache this writes."""
    from core import projectdiscovery as pd

    config = Config.from_env()
    dest = pd.templates_dir(config)
    binary = (getattr(config, "nuclei_path", "") or "nuclei").strip() or "nuclei"
    if shutil.which(binary) is None:
        print(f"error: {binary} not installed")
        return 1
    dest.mkdir(parents=True, exist_ok=True)
    print(f"Sentinel pd-update -> {dest}")
    rc = subprocess.run([binary, "-update-templates", "-update-template-dir", str(dest)],
                        check=False).returncode
    if rc == 0 and pd.templates_present(config):
        print(f"  ok: templates cached under {dest}")
        return 0
    print(f"  error: nuclei template update failed (rc={rc}); prior cache kept")
    return 1


def cmd_dashboard(args) -> int:
    from dashboard.cli import dashboard
    return dashboard(host=args.host, port=args.port)


def cmd_dashboard_setpass(args) -> int:
    from dashboard.cli import setpass
    return setpass()


# --------------------------------------------------------------------------
# argument parser
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sentinel",
                                description="Sentinel network-security assessment appliance")
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    sub = p.add_subparsers(dest="command", required=True)

    pm = sub.add_parser("modules", help="list discovered plugins")
    pm.add_argument("--category", choices=["red", "blue", "ml"], help="filter by role")
    pm.set_defaults(func=cmd_modules)

    pw = sub.add_parser("workflows", help="list workflows and their steps")
    pw.set_defaults(func=cmd_workflows)

    pr = sub.add_parser("run", help="execute a workflow")
    pr.add_argument("workflow", help="workflow name (see `sentinel workflows`)")
    pr.add_argument("--target", help="IP/CIDR/hostname; default = auto-detected local /24")
    pr.add_argument("--profile", choices=["quick", "standard", "deep", "paranoid"],
                    help="enrichment profile (overrides the workflow's default; v4)")
    pr.add_argument("--i-am-authorized", dest="i_am_authorized", action="store_true",
                    help="per-run confirmation required (with authorized_lab) for "
                         "offensive modules")
    # --- nmap recon tuning (red.recon_nmap); override config/defaults ----
    mode = pr.add_mutually_exclusive_group()
    mode.add_argument("--fast", dest="nmap_fast", action="store_true",
                      help="top ~100 ports, skip version detection "
                           "(default for /24-or-larger targets)")
    mode.add_argument("--full", dest="nmap_fast", action="store_false",
                      help="top-1000 ports + service/version detection "
                           "(default for a single host / small range)")
    pr.add_argument("--timeout", dest="nmap_timeout", type=int, metavar="SECONDS",
                    help="nmap per-host timeout in seconds (default 300; 0 disables)")
    pr.add_argument("--top-ports", dest="nmap_top_ports", type=int, metavar="N",
                    help="scan the N most common ports (overrides the fast/full default)")
    pr.add_argument("--timing", dest="nmap_timing", metavar="0-5",
                    help="nmap timing template (default 4)")
    pr.add_argument("--pn", dest="nmap_pn", action="store_true",
                    help="skip host discovery (nmap -Pn): treat every address as up. "
                         "Use for hosts that block ping; MUCH slower on a large CIDR.")
    # Neither --fast nor --full given -> None -> auto by target size.
    pr.set_defaults(func=cmd_run, nmap_fast=None, nmap_timeout=None,
                    nmap_top_ports=None, nmap_timing=None)

    prep = sub.add_parser("report", help="render a report, or build the history index")
    prep.add_argument("run", nargs="?",
                      help="run_id, or 'latest' for the newest run")
    prep.add_argument("--history", nargs="?", type=int, const=20, default=None,
                      metavar="N",
                      help="build data/reports/index.html for the N most recent runs "
                           "(default 20)")
    prep.add_argument("--pdf", action="store_true",
                      help="also write a PDF (WeasyPrint; optional, never fatal)")
    prep.add_argument("--md", action="store_true", help="also write Markdown")
    prep.add_argument("--open", dest="open", action="store_true",
                      help="open the result in a browser")
    prep.set_defaults(func=cmd_report)

    pa = sub.add_parser("analyze", help="analyze an existing pcap (offline)")
    pa.add_argument("pcap", help="path to a .pcap/.pcapng file")
    pa.set_defaults(func=cmd_analyze)

    pwc = sub.add_parser("wifi-check",
                         help="verify the RTL8188EUS Wi-Fi monitor adapter + driver")
    pwc.set_defaults(func=cmd_wifi_check)

    pv = sub.add_parser("vuln-sync",
                        help="build/refresh the local CVE cache (ONLINE, out-of-band; "
                             "needs internet). Not run during a scan.")
    pv.add_argument("--no-nvd", action="store_true", help="skip the NVD CVE/CPE feeds")
    pv.add_argument("--no-epss", action="store_true", help="skip the EPSS scores")
    pv.add_argument("--no-kev", action="store_true", help="skip the CISA KEV catalog")
    pv.add_argument("--year", type=int, metavar="YYYY",
                    help="fetch only this NVD CVE year feed (faster partial build)")
    pv.set_defaults(func=cmd_vuln_sync)

    pids = sub.add_parser("ids-update",
                          help="build/refresh the local Suricata IDS ruleset "
                               "(ONLINE, out-of-band; needs internet). Not run during a scan.")
    pids.set_defaults(func=cmd_ids_update)

    ppd = sub.add_parser("pd-update",
                         help="refresh the local nuclei template cache "
                              "(ONLINE, out-of-band; needs internet). Not run during a scan.")
    ppd.set_defaults(func=cmd_pd_update)

    pdash = sub.add_parser("dashboard", help="launch the web dashboard (needs auth)")
    pdash.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    pdash.add_argument("--port", type=int, default=8000, help="port (default 8000)")
    pdash.set_defaults(func=cmd_dashboard)

    pset = sub.add_parser("dashboard-setpass", help="set the dashboard admin password")
    pset.set_defaults(func=cmd_dashboard_setpass)
    return p


def main(argv: Optional[list] = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(level=logging.DEBUG if args.verbose else logging.INFO,
                  logs_dir=Config.from_env().logs_dir)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
