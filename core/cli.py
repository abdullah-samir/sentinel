# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The `sentinel` command-line entry point.

Subcommands:
  sentinel modules [--category red|blue|ml]   what each module can do here, right now
  sentinel workflows                          list workflows + their steps
  sentinel run <workflow> [--target CIDR]     execute a workflow
                          [--profile max]     how deep (default: as on the scan page)
  sentinel stop                               end the scan that is running, wherever it began
  sentinel report <run_id|latest>             render a report (HTML/PDF/Markdown)
  sentinel receipt [run_id|test]              what a scan has sent, and to whom
  sentinel repairs [check ID]                 what to repair first; prove that it worked
  sentinel feeds [--update]                   age of the CVE, IDS, template and maker data
  sentinel vuln-sync | ids-update | pd-update | oui-update   refresh one of them (online)
  sentinel tools [--check] [--update NAME|all]   the installed tools, their versions and updates
  sentinel radio [FEATURE] [VERB]             what the radio features hear; switch one on or off
  sentinel tripwire [on|off|cases|test]       the false doors, and who touched them
  sentinel analyze <pcap> | wifi-check | dashboard | dashboard-setpass

A run started here is the same run the dashboard would start: `deploy/sentinel.env`
fills in what the environment does not set, and the choices saved on the Settings page
apply. It takes the appliance's one run slot (core.readiness.run_lock) and is refused
while another scan holds it. `kill`, or the end of the session it was started in, stops it
as `sentinel stop` does: what it found is kept. The exit status is 0 for a run that is
saved (also one that was stopped), 1 when it broke or could not be saved, 2 when it was
refused, 3 when another scan is running, 130 after Ctrl-C, and 129 or 143 after such a
signal.

Without --target, a workflow that scans gets the network the appliance is on, within the
declared scope. One that only listens gets none: what it hears is then probed only where a
scope was declared.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Callable, Dict, List, Optional, Tuple

from core import registry
from core.config import Config, load_env_file
from core.context import RunContext
from core.enrichment import PROFILES, resolve_options
from core.events import EventBus
from core.hardware import build_hardware
from core.log import setup_logging
from core.schema import RunResult, make_run_id, utcnow_iso
from core.scope import uplink_network
from core.store import NotSaved, Store, why_not_saved
from core.workflows import depth_for, load_workflows, profile_for

log = logging.getLogger("sentinel.cli")

EXIT_BUSY = 3                     # another scan is running; nothing was started


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _default_target(config: Config) -> str:
    """What a run without --target scans, as for a target left blank in the dashboard.
    ValueError, with the reason, when there is no single answer."""
    from core.orchestrator import network_here

    try:
        return network_here(config, uplink_network(), list(config.scope))
    except ValueError as e:
        raise ValueError(f"{e}; name one with --target") from None


# Where airodump-ng and iw live. A login shell and the service have these on their
# PATH; a cron job, `su` or a tool's restricted shell may not.
_ADMIN_DIRS = ("/usr/local/sbin", "/usr/sbin", "/sbin")
# The dashboard is configured by the service that starts it, and by nothing else: what a
# shell added here could change what it exposes.
_OWN_ENVIRONMENT = ("dashboard", "dashboard-setpass")


@contextmanager
def _service_environment(command: str):
    """Give a command the settings and tool directories the dashboard's runs have, for as
    long as it runs. The real environment always wins. Yields the names that were added."""
    if command in _OWN_ENVIRONMENT:
        yield []
        return
    path = os.environ.get("PATH")
    dirs = [d for d in (path or os.defpath).split(os.pathsep) if d]
    added = load_env_file(Config.from_env().root)
    os.environ["PATH"] = os.pathsep.join(dirs + [d for d in _ADMIN_DIRS if d not in dirs])
    try:
        yield added
    finally:
        for key in added:
            os.environ.pop(key, None)
        if path is None:
            os.environ.pop("PATH", None)
        else:
            os.environ["PATH"] = path


def _config() -> Config:
    """The configuration a run started in the dashboard gets: the environment, else what
    was saved on the Settings page, else the default."""
    from dashboard import settings
    config = Config.from_env()
    settings.apply_to(config, SimpleNamespace(readonly=False))   # readonly: the web page's
    return config


# --------------------------------------------------------------------------
# subcommand: modules
# --------------------------------------------------------------------------
def cmd_modules(args) -> int:
    from core import readiness

    config = _config()
    registry.discover()
    mods = registry.by_category(args.category) if args.category else registry.all_modules()
    if not mods:
        print("no modules found" + (f" in category {args.category!r}" if args.category else ""))
        return 0

    rows = []
    for name in sorted(mods):
        m = mods[name].manifest
        r = readiness.probe_module(config, name, contact=True)
        status = f"unavailable: {r.reason}"
        if r.ok:
            status = "available" + (f", {r.detail}" if r.detail.startswith("limited:") else "")
        rows.append((m.phase or "?", name, m.display or m.title, m.offensive, status))

    # group by phase (then name) and print one labeled line per module
    rows.sort(key=lambda r: (r[0], r[1]))
    print(f"Sentinel modules ({len(rows)}):")
    for phase, name, display, offensive, status in rows:
        off = " (offensive)" if offensive else ""
        print(f"  Phase {phase} · {name} — {display}{off} [{status}]")
    for plugin, why in sorted(registry.load_errors().items()):
        print(f"  NOT LOADED · {plugin} — {why}")
    _print_old_feeds(readiness.feeds(config))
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
def _depth(config: Config, args) -> str:
    """--profile, else what the scan page preselects for this workflow."""
    default = config.default_profile
    if default and default not in PROFILES and not (
            args.profile or profile_for(config, args.workflow)):
        print(f"warning: SENTINEL_PROFILE={default} is not one of {', '.join(PROFILES)}; "
              "ignored", file=sys.stderr)
    return depth_for(config, args.workflow, args.profile)


def _config_for_depth(config: Config, args, profile: str, target: str) -> Config:
    """What the launcher makes of a depth: a deep one also turns on version detection and
    every port, unless the command line or the settings say otherwise. So does a workflow
    that looks up CVEs, for the versions."""
    from dashboard import launcher

    out = launcher.config_from_options(config, {"profile": profile}, target=target,
                                       workflow=args.workflow)
    if args.nmap_fast is not None:          # --fast / --full: that choice is made
        out = dataclasses.replace(out, nmap_all_ports=config.nmap_all_ports,
                                  nmap_version=config.nmap_version, nmap_os=config.nmap_os)
    return out


# The signals that end this process, in the words of the scan's record.
_ENDED_BY = {signal.SIGHUP: "the session was closed",
             signal.SIGTERM: "the process was asked to end"}
_AGAIN_S = 2.0                    # a session that closes, or `timeout`, sends its signal twice


class _Mute:
    """A stream whose reader may be gone: what it does not take any more is dropped. One
    failed write would otherwise end the scan, or change the exit status."""

    def __init__(self, stream) -> None:
        self._stream = stream

    def __getattr__(self, name):
        return getattr(self._stream, name)

    def write(self, text) -> int:
        try:
            return self._stream.write(text)
        except (OSError, ValueError):
            return len(text)

    def flush(self) -> None:
        try:
            self._stream.flush()
        except (OSError, ValueError):
            pass


class _Ending:
    """While a scan runs, a signal that ends this process stops the scan first, like Stop on
    the dashboard: the tool at work ends, what was found is saved, and the slot is held until
    then. The same signal once more, a while later, breaks off like Ctrl-C. A signal that is
    ignored (nohup) stays ignored."""

    def __init__(self, config: Config) -> None:
        self._config = config
        self._first: Dict[int, float] = {}        # signal -> when it first came, in order
        self._before: Dict[int, object] = {}

    @property
    def signals(self) -> List[int]:
        return list(self._first)

    def cause(self) -> str:
        """Why the scan has to stop; "" as long as it has not."""
        return _ENDED_BY[self.signals[0]] if self._first else ""

    def __enter__(self) -> "_Ending":
        if threading.current_thread() is threading.main_thread():
            self._before = {n: signal.signal(n, self._arrived) for n in _ENDED_BY
                            if signal.getsignal(n) is signal.SIG_DFL}
        return self

    def __exit__(self, *_exc) -> None:
        for number, handler in self._before.items():
            signal.signal(number, handler)

    def _arrived(self, number: int, _frame) -> None:
        from core import readiness

        now, known = time.monotonic(), bool(self._first)
        if number in self._first:
            if now - self._first[number] >= _AGAIN_S:
                raise KeyboardInterrupt
            return
        self._first[number] = now
        if not known:
            # The terminal is gone, or a `| tee` that got the same signal.
            sys.stdout, sys.stderr = (s and _Mute(s) for s in (sys.stdout, sys.stderr))
            # So that every page says it is stopping.
            running = readiness.active_run(self._config)
            if running and running["pid"] == os.getpid():
                readiness.ask_to_stop(self._config)


def cmd_run(args) -> int:
    from core import readiness
    from core.scope import unread_limit
    from dashboard import launcher

    config = _config()
    problem = unread_limit(config.scope)
    if problem:
        print(f"error: {problem}", file=sys.stderr)
        return 2

    # CLI flags override config (which already absorbed env and the saved settings), which
    # overrides defaults. Only apply a flag that was explicitly provided (not None).
    if args.nmap_fast is not None:
        config.nmap_fast = args.nmap_fast
        config.nmap_top_ports = 0               # how many is part of the flag, too
    if args.nmap_timeout is not None:
        config.nmap_timeout = args.nmap_timeout
    if args.nmap_top_ports is not None:
        config.nmap_top_ports = args.nmap_top_ports
    if args.nmap_timing is not None:
        config.nmap_timing = args.nmap_timing
    if args.nmap_pn:
        config.nmap_pn = True

    # A guessed target would do harm in a workflow that only listens: whatever is heard
    # there would count as in scope and be probed.
    target = args.target or ""
    if not target and launcher.needs_target(config, args.workflow):
        try:
            target = _default_target(config)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        print(f"auto-detected target: {target}")

    profile = _depth(config, args)
    options = resolve_options(profile=profile, config=config)
    config = _config_for_depth(config, args, profile, target)
    if not config.authorized_lab:
        print("lab authorization is off (Settings page or SENTINEL_AUTHORIZED_LAB): "
              "intrusive checks are left out")
    _print_old_feeds(readiness.feeds(config))

    with _Ending(config) as ending:
        try:
            code = _scan(args, config, target, options, ending.cause)
        except KeyboardInterrupt:
            if not ending.signals:
                raise
    return 128 + ending.signals[0] if ending.signals else code


def cmd_repairs(args) -> int:
    """What to repair first, or a check of one repair (exit status: dashboard/repairs_cli.py)."""
    from dashboard import repairs_cli

    config = _config()
    if args.verb is None:
        return repairs_cli.show(config, every=args.all)
    if not args.id:
        print("error: which one? `sentinel repairs` lists them with their ids", file=sys.stderr)
        return 2

    with _Ending(config) as ending:
        def scan(run_config, workflow, target, options, run_id, started) -> int:
            run = SimpleNamespace(workflow=workflow, i_am_authorized=False)
            return _scan(run, run_config, target, options, ending.cause, run_id, started)
        try:
            code = repairs_cli.run_check(config, args.id, scan)
        except KeyboardInterrupt:
            if not ending.signals:
                raise
    return 128 + ending.signals[0] if ending.signals else code


def _scan(args, config: Config, target: str, options, should_stop,
          run_id: Optional[str] = None, started: Callable[[], None] = lambda: None) -> int:
    """Run it in the appliance's one slot, and say how it ended. `started` is called when the
    slot is taken."""
    from core import readiness
    from core.orchestrator import run_workflow

    try:
        with readiness.run_lock(config, args.workflow, target):
            started()
            store = run_workflow(args.workflow, target, config=config,
                                 authorized=args.i_am_authorized, options=options,
                                 should_stop=should_stop,
                                 **({"run_id": run_id} if run_id else {}))
    except readiness.RunBusy as e:
        hint = ("" if e.holder.get("left_over") or e.holder.get("updating") else
                "; wait for it to finish, or end it with `sentinel stop`")
        print(f"error: {e}\n  nothing was started{hint}", file=sys.stderr)
        return EXIT_BUSY
    except NotSaved as e:
        print(f"error: {e}\n  the result of this scan is missing or incomplete; "
              f"{'make room' if e.disk_full else 'put that right'} and run it again",
              file=sys.stderr)
        return 1
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    run = store.run
    stopped = run.stats.get("status") == "stopped"
    print(f"\nrun {'stopped early' if stopped else 'complete'}: {run.run_id}")
    if stopped:
        print(f"  why:        {run.stats.get('status_reason', '')}")
    print(f"  written to: {store.path}")
    print(f"  findings: {_counted(store)}")
    print(f"  assets:   {run.stats.get('assets_total', 0)}")
    from core.radio import shell
    for line in shell.of_run({"stats": run.stats}):
        print(f"  {line}")
    from reporting.receipt import shell as receipt
    sent = receipt.of_run({"stats": run.stats, "target": run.target, "started_at": run.started_at,
                           "finished_at": run.finished_at})
    if sent:
        print(f"  {sent}")
    return 0


def cmd_stop(args) -> int:
    """Ask the scan that is running to stop, wherever it was started."""
    from core import readiness

    config = Config.from_env()
    before = readiness.active_run(config)
    asked = readiness.ask_to_stop(config)
    if asked is None:
        if readiness.active_run(config) is None:
            print("no scan is running")
            return 0
        print("error: a scan is running, but the request to stop could not be left for it "
              f"in {config.root / 'data' / 'state'}", file=sys.stderr)
        return 1
    print("asked to stop" + readiness.describe_run(asked))
    print("  it ends as soon as what it is doing now is done; " + (
        "asked twice, it no longer waits for room on a full disk"
        if before and before["stop_requested"]
        else "what it found is kept, unless the disk is full"))
    return 0


def _counted(store) -> str:
    """'31 (high=2, low=29)': the findings, counted as the report and the dashboard do."""
    from reporting.risk import severity_counts
    counts = severity_counts([dataclasses.asdict(f) for f in store.findings()])
    named = ", ".join(f"{severity}={n}" for severity, n in counts.items() if n)
    return f"{sum(counts.values())} ({named or 'none'})"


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

    try:
        return _report(args, Config.from_env(), report_engine)
    except OSError as e:
        print(f"error: the report could not be made: {why_not_saved(e)}", file=sys.stderr)
    return 1


def _report(args, config: Config, report_engine) -> int:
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
    except (FileNotFoundError, report_engine.UnreadableRun) as e:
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
    if context.get("pdf_error"):
        print(f"  {context['pdf_error']}")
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
    print(f"  findings:   {_counted(store)}")
    return 0


# --------------------------------------------------------------------------
# subcommand: wifi-check (verify the RTL8188EUS monitor adapter)
# --------------------------------------------------------------------------
def cmd_wifi_check(args) -> int:
    from plugins.red.wifi_scan import wifi_check  # late import (plugin helper)

    config = _config()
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
    for band, who in r["ears"].items():
        print(f"  listens on {band} GHz: {who or '(nobody)'}")
    if getattr(config, "radio_enabled", True) is not False:
        from core.radio import shell
        heard = shell.adapter_heard(config)
        if heard:
            print(f"  {heard}")
    for note in r["notes"]:
        print(f"  ! {note}")
    print(f"  READY: {yn(r['ready'])}")
    if not r["ready"]:
        print("  Run `deploy/wifi-monitor-setup.sh` (then reboot) if the driver is "
              "missing; re-run `sentinel wifi-check` after any kernel update.")
    return 0 if r["ready"] else 1


# --------------------------------------------------------------------------
# subcommand: radio
# --------------------------------------------------------------------------
def cmd_radio(args) -> int:
    """What the radio features show now. Exit status: 0 nothing to do, 1 something needs a
    look, 2 cannot tell."""
    from core.radio import shell

    config, key = _config(), shell.key_of(args.feature or "")
    if args.feature and not key:
        print(f"error: no such feature. There are: {', '.join(shell.CHOICES)}", file=sys.stderr)
        return shell.UNKNOWN
    shown = shell.ask(config, key, args.verb) if args.verb else shell.show(config, key)
    if args.json:
        print(json.dumps(shown.data, indent=2, default=str))
    else:
        print("\n".join(shown.lines))
    return shown.status


# --------------------------------------------------------------------------
# subcommand: tripwire
# --------------------------------------------------------------------------
def cmd_tripwire(args) -> int:
    """The false doors. Exit status: 0 nothing to do, 1 a case nobody has seen yet, 2 it does
    not listen, or something went wrong."""
    from core.tripwire import shell

    shown = shell.do(_config(), args.verb)
    print(json.dumps(shown.data, indent=2, default=str) if args.json else "\n".join(shown.lines))
    return shown.status


# --------------------------------------------------------------------------
# subcommand: receipt
# --------------------------------------------------------------------------
def cmd_receipt(args) -> int:
    """What a scan has sent. Exit status: 0 nothing left the network it was allowed in, 1
    something in it needs a look, 2 there is no receipt."""
    from reporting.receipt import shell

    config = _config()
    if args.run == "test":
        try:
            from core.receipt import tryout
        except ImportError:
            print("error: this version of Sentinel has no witness to test", file=sys.stderr)
            return shell.UNKNOWN
        shown = shell.tried(tryout.run(config))
    else:
        from core import device_names
        from reporting import report_engine
        try:
            run = report_engine.load_run(args.run, config)
        except (FileNotFoundError, report_engine.UnreadableRun) as e:
            print(f"error: {e}", file=sys.stderr)
            return shell.UNKNOWN
        shown = shell.show(run, report_engine.module_label,
                           shell.names_of(run, device_names.load(config)), args.all)
        if not args.json:
            print(f"Receipt of the scan {run['run_id']}")
    print(json.dumps(shown.data, indent=2, default=str) if args.json else "\n".join(shown.lines))
    return shown.status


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
        want_kev=not args.no_kev, nvd_years=args.year or None,
        only_missing=args.missing, log_fn=lambda m: print(f"  {m}", flush=True))
    print("sources:")
    for src in ("nvd", "epss", "kev"):
        if src in report:
            r = report[src]
            got = f" ({r['count']:,} records refreshed, data {r.get('data_date') or '—'})" \
                if "count" in r else ""
            why = f" — {r['error']}" if r.get("error") else ""
            print(f"  {src}: {r.get('status', '?')}{got}{why}")
    _print_vuln_coverage(report.get("coverage") or {})
    if report.get("nvd", {}).get("status") == "interrupted":
        raise KeyboardInterrupt            # what was loaded is saved; now really stop
    failed = [s for s, r in report.items() if r.get("status") not in ("ok", None)]
    return 1 if failed else 0


def _print_vuln_coverage(cov) -> None:
    """What the cache holds NOW - not just what this sync fetched."""
    if not cov:
        print("cache: none")
        return
    from core.vuln.db import year_ranges
    print(f"cache: {cov['cves']:,} CVEs, years {year_ranges(cov['years']) or 'none'}")
    missing = cov["kev_missing"]
    if cov["kev_total"]:
        print(f"  known-exploited (KEV): {cov['kev_total'] - len(missing):,} of "
              f"{cov['kev_total']:,} have a CVE record")
        if missing:
            print(f"    without a record: {', '.join(missing[:10])}"
                  + (f" and {len(missing) - 10:,} more" if len(missing) > 10 else ""))
    if cov["failed_years"]:
        print(f"  not refreshed this time, older data in use: "
              f"{year_ranges(cov['failed_years'])}")
    if cov["complete"]:
        print("  complete: every CVE year is loaded")
        return
    print("  INCOMPLETE - services cannot be checked against what is missing:")
    for reason in cov["reasons"]:
        print(f"    - {reason}")
    print("  run `sentinel vuln-sync --missing` to fetch the missing years")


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


# nuclei exits with 0 whatever happened, so only its words tell. Without -v it keeps a
# failure to itself, and with no internet it still says "no new updates" (tried with 3.11.1).
_NUCLEI_UPDATED_RE = re.compile(r"successfully (?:updated|installed) nuclei.templates", re.I)
_NUCLEI_CURRENT_RE = re.compile(r"no new updates|up[ -]to[ -]date", re.I)
_NUCLEI_NOT_DONE_RE = re.compile(
    r"version check failed|failed to (?:update|install) nuclei.templates", re.I)
_NUCLEI_LATEST_RE = re.compile(r"templates\s+are outdated\. Latest is (v[\d.]+\d)", re.I)
_NUCLEI_FAILED_RE = re.compile(r"failed to|could not|\[(?:ERR|FTL)\]", re.I)
_PD_UPDATE_TIMEOUT_S = 1800


def _nuclei_verdict(said: str) -> Tuple[bool, str]:
    """``(current, problem)`` from what nuclei printed: are the templates now known to be
    the newest, and if not, the line that says why ("" when it does not say)."""
    lines = [ln.strip() for ln in said.splitlines()]

    def first(pattern) -> str:
        return next((ln for ln in lines if pattern.search(ln)), "")
    if first(_NUCLEI_UPDATED_RE):
        return True, ""                      # a warning beside it is about something else
    problem = first(_NUCLEI_NOT_DONE_RE)
    if not problem and first(_NUCLEI_CURRENT_RE):
        return True, ""
    return False, problem or first(_NUCLEI_FAILED_RE)


def _own_template_download(config, version: str, stamp: Path) -> Tuple[bool, str]:
    """(current, problem) after fetching the templates without nuclei, whose own download
    gives up after half a minute. nuclei does not learn of it and goes on calling them
    outdated, so the version is noted in `stamp`."""
    from core import projectdiscovery as pd
    from core.vuln.sync import fetch_http
    try:
        if json.loads(stamp.read_text(encoding="utf-8")).get("version") == version \
                and pd.templates_present(config):
            return True, ""
    except (OSError, ValueError, AttributeError):
        pass
    print(f"  nuclei could not download them; fetching {version} without it", flush=True)
    try:
        count = pd.install_templates(config, version, fetch_http)
    except Exception as e:  # noqa: BLE001 — no internet, a refused request, a full disk
        return False, str(e) or type(e).__name__
    print(f"  {version}: {count:,} templates")
    return True, ""


def cmd_pd_update(args) -> int:
    """Refresh the local nuclei template cache (ONLINE, out-of-band). Never run
    during a scan — red.pd_scan only reads the cache this writes."""
    from core import projectdiscovery as pd
    from core import readiness

    config = Config.from_env()
    dest = pd.templates_dir(config)
    binary = (getattr(config, "nuclei_path", "") or "nuclei").strip() or "nuclei"
    if shutil.which(binary) is None:
        print(f"error: {binary} not installed")
        return 1
    dest.mkdir(parents=True, exist_ok=True)
    print(f"Sentinel pd-update -> {dest} (this can take a few minutes)", flush=True)
    said, current = "", False
    try:
        p = subprocess.run([binary, "-update-templates", "-update-template-dir", str(dest),
                            "-v"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                           errors="replace", timeout=_PD_UPDATE_TIMEOUT_S, check=False)
        # plain text: no colours, and no long queries in the addresses it names
        said = re.sub(r"\x1b\[[0-9;]*m|(?<=\w)\?\S+=\S+", "", p.stdout or "")
        current, problem = _nuclei_verdict(said)
        if p.returncode:
            problem = f"exit code {p.returncode}"
    except (OSError, subprocess.TimeoutExpired) as e:
        problem = str(e)
    if said.strip():
        print(said.rstrip())
    stamp, version = readiness.nuclei_stamp_path(config), ""
    latest = _NUCLEI_LATEST_RE.search(said)
    if problem and latest:                       # it got through, but not the whole download
        version = latest.group(1)
        current, problem = _own_template_download(config, version, stamp)
    if not problem and not pd.templates_present(config):
        problem = "no templates were written"
    if problem:
        day = next((f.date for f in readiness.feeds(config) if f.key == "nuclei"), "")
        print(f"  error: the nuclei templates were not refreshed ({problem})"
              + (f"; those of {day} stay in use" if day else ""))
        return 1
    if current:                                  # else their age is that of their files
        try:
            stamp.write_text(json.dumps({"date": utcnow_iso(), "version": version}),
                             encoding="utf-8")
        except OSError as e:
            log.warning("could not note the update: %s", e)
    print(f"  ok: templates cached under {dest}")
    return 0


def cmd_oui_update(args) -> int:
    """Refresh the list of hardware makers (ONLINE, out-of-band). A scan only reads it."""
    from core import oui, readiness
    from core.vuln.sync import fetch_http

    config = Config.from_env()
    print(f"Sentinel oui-update -> {oui.list_path(config)}")
    have = next((f for f in readiness.feeds(config) if f.key == "makers" and f.present), None)
    if have is not None and have.age_days < oui.LIST_REST_DAYS:
        print(f"  kept: fetched on {have.date}, and it changes once a week")
        return 0
    try:
        count = oui.save_list(config, fetch_http(oui.LIST_URL, timeout=60.0))
    except Exception as e:  # noqa: BLE001 — no internet, a refused request, a damaged file
        print(f"  error: {e}" + (f" (the list of {have.date} stays in use)" if have else ""))
        return 1
    print(f"  ok: {count:,} address blocks")
    return 0


# --------------------------------------------------------------------------
# subcommand: feeds (the age of all of the above, and one command to refresh them)
# --------------------------------------------------------------------------
def _print_old_feeds(items) -> None:
    from core.readiness import ages_text
    old = [f for f in items if f.old]
    if old:
        print(f"note: old data: {ages_text(old)}\n"
              "      refresh it with `sentinel feeds --update` (online, not during a scan)")


def cmd_feeds(args) -> int:
    """Show how old the downloaded data is; with --update, refresh it first."""
    from core import readiness, updates

    config = _config()
    if not args.update:
        return _show_feeds(config, 0, False)
    try:
        with updates.job(config, "data", "Update of the downloaded data") as now:
            rc = _show_feeds(config, _update_feeds(config, args.older_than), True)
            failed = updates.not_refreshed(now.output())
            labels = {f.key: f.label for f in readiness.feeds(config)}
            ok, said = updates.data_outcome(rc, [labels.get(key, key) for key in failed],
                                            len(failed) >= len(labels))
            now.end(ok, " ".join(said))
            return rc
    except updates.Busy as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_BUSY


def _show_feeds(config: Config, rc: int, updated: bool) -> int:
    """Print the ages. The exit status: ``rc`` of the refresh before it, else 1 when something
    is old or missing."""
    from core import readiness

    items = readiness.feeds(config)
    print("Sentinel feeds:")
    due = False
    for f in items:
        if not f.present:
            tool = _absent_updater(config, f.command)
            state = f"missing: {tool} is not installed" if tool else \
                f"missing: run `{f.command}`"
            due = due or not tool                # without its tool there is nothing to do
        elif f.age_days is None:
            state = "age unknown"
        else:
            state = f"{f.date}, {f.age_days} days old" + ("  OLD" if f.old else "")
            due = due or f.old
        print(f"  {f.label:<27} {state}")
    gaps, command = readiness.cve_gaps(config)
    if gaps:
        print(f"  the CVE records are incomplete: {gaps}: run `{command}`")
        due = True
    if rc == 0 and due:
        print("  still old or missing after the update: the source may have nothing newer"
              if updated else
              "  refresh with `sentinel feeds --update` (online, not during a scan)")
        return 1
    return rc


def _absent_updater(config: Config, command: str) -> str:
    """The program that an update command needs and that is not installed, else ""."""
    tool = {"sentinel ids-update": "suricata-update",
            "sentinel pd-update": (config.nuclei_path or "nuclei").strip() or "nuclei",
            }.get(command, "")
    return tool if tool and shutil.which(tool) is None else ""


def _update_feeds(config: Config, older_than: int) -> int:
    """Refresh every feed that is missing or at least ``older_than`` days old, one after
    the other. Never beside a scan: a sync keeps the Pi busy for a long time."""
    from core import readiness

    due = dict.fromkeys(f.command for f in readiness.feeds(config)
                        if not f.present or f.age_days is None or f.age_days >= older_than)
    missing_years = "sentinel vuln-sync --missing"       # recent, but it was cut short
    if "sentinel vuln-sync" not in due and readiness.cve_gaps(config)[1] == missing_years:
        due[missing_years] = None
    if not due:
        print(f"nothing to refresh: every feed is less than {older_than} days old")
    rc = 0
    for command in due:
        tool = _absent_updater(config, command)
        if tool:
            print(f"{command}: skipped, {tool} is not installed")
            continue
        busy = readiness.active_run(config)
        if busy is not None:
            print("not refreshed: a scan is running" + readiness.describe_run(busy)
                  + "; try again when it has finished", file=sys.stderr)
            return EXIT_BUSY
        args = build_parser().parse_args(command.split()[1:])
        rc = max(rc, args.func(args))
    return rc


# --------------------------------------------------------------------------
# subcommand: tools (what is installed, whether there is something newer, and updating it)
# --------------------------------------------------------------------------
def cmd_tools(args) -> int:
    """Show the installed tools and their versions; with --check, ask the internet for newer
    ones first; with --update, update them. Status 3: a scan or another update is running."""
    from core import tool_update, tools, updates
    from core.tool_list import BY_NAME

    names = args.update or []
    unknown = [name for name in names if name not in BY_NAME and names != ["all"]]
    if unknown:
        print(f"error: unknown tool: {', '.join(unknown)}. There are: all, "
              + ", ".join(sorted(BY_NAME)), file=sys.stderr)
        return 2
    if (args.check or names) and os.geteuid() == 0:
        print("error: do this without sudo: what root writes, Sentinel could not change any "
              "more. What needs root asks for the password by itself", file=sys.stderr)
        return 2
    config = _config()
    kind, title = ("update", "Update of the tools") if names else ("check", "Check for updates")
    try:
        if args.check or names:
            with updates.job(config, kind, title) as now:
                if args.check:
                    tool_update.tidy(config)
                    ok, said = tools.check(config)
                    now.end(ok, said)
                if names:
                    ok = tool_update.update(config, now, names)
            print(now.record["message"])
            return 0 if ok else 1
    except updates.Busy as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_BUSY
    _print_tools(tools.overview(config, wait=True))
    return 0


def _print_tools(seen: dict) -> None:
    for group in seen["groups"]:
        if not group["tools"]:
            continue
        print(f"{group['title']}:")
        for t in group["tools"]:
            state = t["label"] + (f": {t['newest']}" if t["newer"] else "")
            print(f"  {t['name']:<16} {t['installed'] or '-':<22} {state}")
            for more in (t["why_not"], t["note"] if t["state"] in ("damaged", "unknown") else "",
                         f"missing for: {', '.join(t['needed_by'])}" if t["needed_by"] else "",
                         f"{t['how']} {t['command']}".strip()
                         if t["command"] or t["state"] == "missing" else ""):
                if more:
                    print(f"  {'':<16} {more}")
    system = seen["system"]
    if system["known"]:
        print(f"Other packages of the system with an update: {system['waiting']}, of them kernel "
              f"or firmware: {system['kernel']}")
    for problem in seen["problems"]:
        print(f"No complete answer from {problem['source']}: {problem['why']}"
              + (f" (last one: {problem['last_good']})" if problem["last_good"] else ""))
    if seen["checked_at"]:
        print(f"{seen['said']}\nLast looked for updates: {seen['checked_at']}")
    else:
        print("Last looked for updates: never; do it with `sentinel tools --check` (online)")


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
    pr.add_argument("--profile", choices=PROFILES,
                    help="how deep to go (default: the depth the workflow declares, else "
                         "SENTINEL_PROFILE, else standard); deep and above also turn on "
                         "version detection, paranoid and max every TCP port")
    pr.add_argument("--i-am-authorized", dest="i_am_authorized", action="store_true",
                    help="accepted for older scripts, changes nothing: lab authorization "
                         "is a setting, on unless SENTINEL_AUTHORIZED_LAB=0 or the "
                         "dashboard's Settings page turns it off")
    # --- nmap recon tuning (red.recon_nmap); override config/defaults ----
    mode = pr.add_mutually_exclusive_group()
    mode.add_argument("--fast", dest="nmap_fast", action="store_true",
                      help="top ~100 ports, skip version detection (what a /24 or larger "
                           "gets anyway at quick and standard depth, except that a "
                           "workflow with the CVE match keeps version detection)")
    mode.add_argument("--full", dest="nmap_fast", action="store_false",
                      help="top-1000 ports + service/version detection (what a single "
                           "host gets anyway at quick and standard depth)")
    pr.add_argument("--timeout", dest="nmap_timeout", type=int, metavar="SECONDS",
                    help="nmap per-host timeout in seconds (default 300; 0 disables)")
    pr.add_argument("--top-ports", dest="nmap_top_ports", type=int, metavar="N",
                    help="scan the N most common ports (overrides the fast/full default)")
    pr.add_argument("--timing", dest="nmap_timing", metavar="0-5",
                    help="nmap timing template (default 4). 0, 1 and 2 send at most 10, 30 "
                         "and 100 packets/s and check only the most common ports of a very "
                         "long range")
    pr.add_argument("--pn", dest="nmap_pn", action="store_true",
                    help="skip host discovery (nmap -Pn). Use for hosts that block ping; "
                         "MUCH slower on a large CIDR. With privileged scans nmap still "
                         "leaves out, in a local range, every address that does not answer "
                         "its ARP request")
    # Neither --fast nor --full given -> None -> by target size and depth.
    pr.set_defaults(func=cmd_run, nmap_fast=None, nmap_timeout=None,
                    nmap_top_ports=None, nmap_timing=None)

    pst = sub.add_parser("stop", help="ask the scan that is running to stop, whether the "
                                      "dashboard, the front panel or a shell started it")
    pst.set_defaults(func=cmd_stop)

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

    pre = sub.add_parser("repairs", help="what to repair first; prove that a repair worked",
                         description="Exit status of the list: 0 nothing to do, 1 something to "
                                     "do. Of a check: 0 repaired and proven, 1 still there, 2 "
                                     "not proven, 3 another scan is running.")
    pre.add_argument("verb", nargs="?", choices=["check"], help="check one of them again")
    pre.add_argument("id", nargs="?", metavar="ID", help="its id, or the first letters of it")
    pre.add_argument("--all", action="store_true", help="list the small things, too")
    pre.set_defaults(func=cmd_repairs)

    pra = sub.add_parser("radio", help="what the radio features hear; switch one on or off",
                         description="Without a feature: one line for each. Exit status: 0 "
                                     "nothing to do, 1 something needs a look, 2 cannot tell.")
    pra.add_argument("feature", nargs="?", help="guard, rollcall, alarms, find, ears, doors, air, "
                                                "jam, reach or motion")
    pra.add_argument("verb", nargs="?", help="guard on|off, jam check, ears compare, "
                                             "motion on|off")
    pra.add_argument("--json", action="store_true", help="the same as JSON")
    pra.set_defaults(func=cmd_radio)

    ptw = sub.add_parser("tripwire", help="the false doors: who touched them; switch them on or off",
                         description="Exit status: 0 nothing to do, 1 a case nobody has seen "
                                     "yet, 2 it does not listen.")
    ptw.add_argument("verb", nargs="?", default="status",
                     choices=("status", "cases", "on", "off", "test"),
                     help="test: the box touches its own doors, to see that all of it works")
    ptw.add_argument("--json", action="store_true", help="the same as JSON")
    ptw.set_defaults(func=cmd_tripwire)

    prc = sub.add_parser("receipt", help="what a scan has sent, to whom, and whether something "
                                         "left the network",
                         description="Exit status: 0 nothing left the network it was allowed in, "
                                     "1 something needs a look, 2 there is no receipt.")
    prc.add_argument("run", nargs="?", default="latest", metavar="RUN",
                     help="a run_id (default: the latest); or `test`: the box sends a known number "
                          "of packets, to see that all of them are counted")
    prc.add_argument("--all", action="store_true", help="list every device")
    prc.add_argument("--json", action="store_true", help="the record itself")
    prc.set_defaults(func=cmd_receipt)

    pv = sub.add_parser("vuln-sync",
                        help="build/refresh the local CVE cache (ONLINE, out-of-band; "
                             "needs internet). Not run during a scan.")
    pv.add_argument("--no-nvd", action="store_true", help="skip the NVD CVE/CPE feeds")
    pv.add_argument("--no-epss", action="store_true", help="skip the EPSS scores")
    pv.add_argument("--no-kev", action="store_true", help="skip the CISA KEV catalog")
    pv.add_argument("--year", type=int, nargs="+", metavar="YYYY",
                    help="refresh only these NVD CVE years; the other years already in "
                         "the cache are kept")
    pv.add_argument("--missing", action="store_true",
                    help="fetch only the NVD CVE years the cache does not have yet, e.g. "
                         "after an interrupted or partly failed sync")
    pv.set_defaults(func=cmd_vuln_sync)

    pids = sub.add_parser("ids-update",
                          help="build/refresh the local Suricata IDS ruleset "
                               "(ONLINE, out-of-band; needs internet). Not run during a scan.")
    pids.set_defaults(func=cmd_ids_update)

    ppd = sub.add_parser("pd-update",
                         help="refresh the local nuclei template cache "
                              "(ONLINE, out-of-band; needs internet). Not run during a scan.")
    ppd.set_defaults(func=cmd_pd_update)

    po = sub.add_parser("oui-update",
                        help="refresh the list that tells who made a device (ONLINE, "
                             "out-of-band; at most once a week). Not run during a scan.")
    po.set_defaults(func=cmd_oui_update)

    pf = sub.add_parser("feeds",
                        help="show how old the CVE, IDS, template and maker data is, or "
                             "refresh all of it")
    pf.add_argument("--update", action="store_true",
                    help="refresh the data (ONLINE; refused while a scan is running)")
    pf.add_argument("--older-than", type=int, default=0, metavar="DAYS",
                    help="with --update: leave alone what is less than DAYS days old "
                         "(default 0: refresh everything)")
    pf.set_defaults(func=cmd_feeds)

    pt = sub.add_parser("tools",
                        help="show the installed tools with their versions, look for newer ones, "
                             "or update them")
    pt.add_argument("--check", action="store_true",
                    help="ask for the newest versions first (ONLINE; installs nothing)")
    pt.add_argument("--update", nargs="+", metavar="NAME",
                    help="update these tools, or `all` that have an update (ONLINE; refused "
                         "while a scan is running)")
    pt.set_defaults(func=cmd_tools)

    pdash = sub.add_parser("dashboard", help="launch the web dashboard (needs auth)")
    pdash.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    pdash.add_argument("--port", type=int, default=8000, help="port (default 8000)")
    pdash.set_defaults(func=cmd_dashboard)

    pset = sub.add_parser("dashboard-setpass", help="set the dashboard admin password")
    pset.set_defaults(func=cmd_dashboard_setpass)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    with _service_environment(args.command) as added:
        setup_logging(level=logging.DEBUG if args.verbose else logging.INFO,
                      logs_dir=Config.from_env().logs_dir)
        if added:
            log.debug("from deploy/sentinel.env: %s", ", ".join(sorted(added)))
        try:
            return args.func(args)
        except KeyboardInterrupt:
            print("\ninterrupted", file=sys.stderr)
            return 130


if __name__ == "__main__":
    raise SystemExit(main())
