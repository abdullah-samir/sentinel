# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""FastAPI dashboard app (Pass A).

Reuses the engine rather than reimplementing it: core.registry +
core.orchestrator for modules/scans, reporting.report_engine for reports,
reporting.history/risk for the run list. Server-rendered Jinja2 (autoescape on),
offline (no CDN), dark Sentinel theme. All routes except /login and /health
require a valid signed session.
"""
from __future__ import annotations

import gzip
import json
import logging
import os
import re
import secrets
import shutil
import tempfile
import time
from pathlib import Path
from typing import Optional

import asyncio
import threading
from contextlib import asynccontextmanager

from fastapi import BackgroundTasks, FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import (
    FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse,
    Response, StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import escape

from core import device_bonds, device_names, orchestrator, registry
from core.config import Config
from core.events import EventBus
from core import readiness as readiness_mod
from core import scope as scope_mod
from core import tools as tools_mod
from core import updates as updates_mod
from core.device_match import device_count
from core import notify
from core.radio import (KEYS, NAMES, air_five_words, air_record, doors_words, floor_plan, link, motion_book,
                        motion_ear_words, motion_sure, notices, outpost_book, places, room_book)
from core.radio import known as known_mod
from core.radio import settings as radio_settings
from core.radio.about import ABOUT
from core.schema import (host_counts, is_recheck, make_run_id, moment, run_end, run_order,
                         workflow_title)
from core.store import NotSaved
from core.state import (get_interface_registry, interface_safety_check,
                        esp_bridge_effective_enabled, set_esp_bridge_override,
                        default_route_iface)
from core.enrichment import (ALL_CATEGORIES, CATEGORY_HELP, PROFILES,
                             profile_presets_public, resolve_options)
from core.nse import nse_category_meta_public
from core.resources import read_resources
from core.tool_list import BY_NAME as TOOLS
from core.workflows import depth_for, load_workflows, steps_for
from core import goals as goals_mod
from dashboard.auth import (
    AccountThrottle, DEVICE_MAX_AGE, FORWARDED, PasswordGuard, RateLimiter, SessionRegistry,
    TERMINAL_MAX_AGE, TrustedProxyMiddleware, client_bucket, csrf_ok, derive_key,
    hash_password, make_device_token, make_session, make_terminal_token, new_csrf_token,
    open_old_session, open_session, read_device_token, read_terminal_token, verify_password,
)
from dashboard.config import DashConfig, load_dash_config, save_dash_config
from dashboard import radar_record
from dashboard import radio as radio_mod
from dashboard import radio_recording, radio_recording_five
from dashboard import radio_shown
from dashboard.esp_bridge import EspBridge
from dashboard.forms import STRANGER_BYTES, moved_switch, read_form as _parse_form, ticked
from dashboard.live import RUN_MARKS, attach_log_capture, detach_log_capture, run_facts, sse
from dashboard.manage import safe_path
from dashboard.run_sampler import ResourceSampler
from dashboard.schedule import Scheduler, local_text, why_not_saved
from dashboard.state import RunState, is_running
from dashboard import asset_view
from dashboard import assets as assets_mod
from dashboard import discovery as discovery_mod
from dashboard import esp as esp_mod
from dashboard import esp_control as esp_control_mod
from dashboard import health as health_mod
from dashboard import interfaces as interfaces_mod
from dashboard import lan as lan_mod
from dashboard import terminal as terminal_mod
from dashboard import provisioning_discovery as prov_disc
from dashboard import launcher, manage, settings as settings_mod
from dashboard import overview as overview_mod
from dashboard import repairs as repairs_mod
from dashboard import topology_data, updates_view
from dashboard import tripwire as tripwire_mod
from core.tripwire.notices import Teller as TripwireTeller
from core import provisioning as prov_mod
from core import provisioning_net as prov_net
from core import mgmt_ap as mgmt_mod
from core import wifi_choice
from reporting import risk, report_engine

_EVENT_TOPICS = ("run.start", "step.start", "step.done", "step.skip",
                 "step.refuse", "run.done", "trigger_queued", "trigger_skipped",
                 "trigger_done", "receipt")

SESSION_MAX_AGE = 12 * 3600        # the cookie; the signed token expires with it
LIVE_TICK_SECONDS = 3.0            # counters on the live stream
STREAM_RECHECK_SECONDS = 5.0       # how often an open stream's login is checked again
SCAN_STOP_GRACE_SECONDS = 8.0      # how long a service stop waits for a running scan
OVERVIEW_ROWS = 25                 # newest runs on the overview; /runs has them all
RUNS_PER_PAGE = 50

log = logging.getLogger("sentinel.dashboard")

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_COLOR = {"critical": "#FF4D5E", "high": "#FF9B3D", "medium": "#F2C94C",
             "low": "#2DD4BF", "info": "#7E8CA3"}
GRADE_COLOR = {"A": "#2DD4BF", "B": "#8FD16B", "C": "#F2C94C", "D": "#FF9B3D", "F": "#FF4D5E"}
GRADE_RANK = {"A": 0, "B": 1, "C": 2, "D": 3, "F": 4}

# Overview sort keys -> (row field accessor). Server-side so it works without JS
# and is deterministic for tests; column headers are plain links.
_SORT_KEYS = {
    "date": run_order,
    "workflow": lambda r: r["workflow"].lower(),
    "target": lambda r: r["target"].lower(),
    "hosts": lambda r: r["hosts_up"],
    "findings": lambda r: r["findings_total"],
    "grade": lambda r: GRADE_RANK.get(r["grade"], -1),
}


def _sorted_rows(rows: list, sort: str, direction: str) -> list:
    fn = _SORT_KEYS.get(sort)
    if fn is None:
        return rows                      # unknown key -> default (newest-first) order
    out = sorted(rows, key=fn, reverse=(direction != "asc"))
    if sort == "grade":                  # "not graded" is neither best nor worst: last
        out.sort(key=lambda r: r["grade"] not in GRADE_RANK)
    return out
_TEMPLATES = Path(__file__).parent / "templates"

SESSION_COOKIE = "sentinel_session"
CSRF_COOKIE = "sentinel_csrf"
TERM_COOKIE = "sentinel_term"        # short-lived web-terminal unlock token
DEVICE_COOKIE = "sentinel_device"    # "has signed in here before"; grants nothing


def _version() -> str:
    try:
        from importlib.metadata import version
        return version("sentinel")
    except Exception:  # noqa: BLE001
        return "0.1.0"


def _stop_wait_text(seconds: int) -> str:
    """How long until another password attempt is accepted, for a person."""
    if seconds >= 60:
        return f"about {seconds // 60 + 1} minutes"
    return f"{seconds} second{'s' if seconds != 1 else ''}"


def create_app(core_config: Optional[Config] = None,
               dash_config: Optional[DashConfig] = None,
               direct_ports=()) -> FastAPI:
    """`direct_ports`: listening port(s) whose clients come through a forwarder that
    adds no headers, so forwarded headers are never believed there (dashboard.cli). Only
    then can an address be relied on, so only then is there a brake on wrong passwords
    from many addresses together; otherwise the lockout is per address, as it always was."""
    core_config = core_config or Config.from_env()
    dash_config = dash_config or load_dash_config(core_config)
    settings_mod.apply_to(core_config, dash_config)   # stored runtime settings (env pins win)
    shared_lock = threading.RLock()                   # guards run-state AND schedules
    run_state = RunState(lock=shared_lock)
    # Interface reservation registry — shares the existing lock. On start,
    # release only reservations whose owning run/process is no longer alive
    # (keyed off PID liveness), so a genuinely-running CLI/scheduler process
    # still holding the adapter is left untouched.
    iface_registry = get_interface_registry(core_config, lock=shared_lock)
    radio_mod.put_back_strays(core_config)     # needs the reservations that go now
    _freed = iface_registry.reset_dead()
    if _freed:
        log.info("released stale interface reservations from dead runs: %s", _freed)
    # Background target monitor (mode b) — only engages with 2+ monitor adapters;
    # dormant otherwise. Released on shutdown.
    background_monitor = discovery_mod.BackgroundMonitor(core_config, iface_registry)
    # Persistent ESP serial bridge — constructed ALWAYS (construction never opens
    # the port), started on boot only when the effective on/off state is on (the
    # persisted dashboard override, else the config default). The live toggle flips
    # it without a restart. While active it is the single owner of the ESP serial
    # port, and blue.esp_sensor reads what it publishes (core/esp_link.py).
    esp_bridge = EspBridge(core_config)
    # The radio features (core/radio) listen to what the bridge hears, on a thread of their
    # own. None when they are switched off.
    radio = radio_mod.make_engine(core_config, esp_bridge)
    limiter = RateLimiter()
    # Every check of the dashboard password goes through this one.
    guard = PasswordGuard(limiter, AccountThrottle() if direct_ports else None)
    sessions = SessionRegistry(core_config.root / "data" / "dashboard_sessions.json")
    closing = threading.Event()        # the service is stopping
    stream_wakers: set = set()         # makes each open event stream look up (see _relay)
    scans_running = {"count": 0}
    pdf_lock = threading.Lock()        # one PDF render at a time: it takes a whole core
    esp_poll = {"at": 0.0, "last_cmd": ""}
    assets_cache: dict = {}            # signature-cached asset aggregation
    env = Environment(loader=FileSystemLoader(str(_TEMPLATES)),
                      autoescape=select_autoescape(["html", "xml"]),
                      trim_blocks=True, lstrip_blocks=True)
    def _asset_v() -> str:
        """Cache-bust token for /static CSS and JS — the newest file's mtime. An edit
        changes the token, so the URL changes and any cached copy is bypassed on the
        next load."""
        static = Path(__file__).parent / "static"
        try:
            return str(int(max(p.stat().st_mtime for p in
                               (*static.glob("css/**/*.css"), *static.glob("js/**/*.js")))))
        except Exception:  # noqa: BLE001
            return _version()

    env.globals.update(sev_order=SEV_ORDER, sev_color=SEV_COLOR, grade_color=GRADE_COLOR,
                       version=_version(), shell_enabled=dash_config.shell_enabled,
                       asset_v=_asset_v(), run_marks=RUN_MARKS)
    env.filters["workflow_title"] = workflow_title
    env.filters["module_label"] = report_engine.module_label
    env.globals.update(downloads=radio_recording.DOWNLOADS, recordings_most=air_record.MOST,
                       five_words=air_five_words)
    env.filters.update(recorded=radio_recording.recorded, lasted=radio_recording.lasted)

    @asynccontextmanager
    async def _lifespan(app):                 # fires under uvicorn / `with TestClient`
        mark_lost_runs(at_start=True)         # before anything can start a scan of our own
        sched = getattr(app.state, "scheduler", None)
        if sched is not None:
            sched.start()                     # not under bare TestClient(app)
        bridge = getattr(app.state, "esp_bridge", None)
        if bridge is not None and esp_bridge_effective_enabled(core_config):
            bridge.start()                    # starts iff effective-on; no-op when off
        sender = None
        if app.state.radio is not None:
            app.state.radio.start()           # shows why when the bridge is off
            sender = notices.Sender(core_config)      # messages about an attack, if wanted
            app.state.radio.on_event.append(sender.told)
            sender.start()
        teller = TripwireTeller(core_config)      # names and messages for the Tripwire's alarms
        teller.start()
        try:
            yield
        finally:
            begin_shutdown()                  # no-op when the server already said so
            # Let a running scan write its own end (stopped, with a finish time)
            # rather than be killed as a run that never finished.
            deadline = time.monotonic() + SCAN_STOP_GRACE_SECONDS
            while scans_running["count"] > 0 and time.monotonic() < deadline:
                await asyncio.sleep(0.1)
            if sched is not None:
                sched.stop()
            if sender is not None:
                sender.stop()
            teller.stop()
            if app.state.radio is not None:
                app.state.radio.stop()
            if bridge is not None:
                bridge.stop()                 # idempotent; releases the serial claim
            background_monitor.stop()         # release any dedicated monitor adapter

    app = FastAPI(title="Sentinel Dashboard", docs_url=None, redoc_url=None,
                  openapi_url=None, lifespan=_lifespan)
    app.add_middleware(TrustedProxyMiddleware, direct_ports=tuple(direct_ports))
    app.state.run_state = run_state
    app.state.limiter = limiter
    app.state.guard = guard
    app.state.sessions = sessions
    app.state.dash_config = dash_config
    app.state.iface_registry = iface_registry
    app.state.background_monitor = background_monitor
    app.state.esp_bridge = esp_bridge
    app.state.radio = radio
    app.state.lan = None               # dashboard.lan.Lan, when the service offers it there

    # Offline static assets (vendored xterm.js for the terminal, etc.).
    _static = Path(__file__).parent / "static"
    if _static.is_dir():
        app.mount("/static", StaticFiles(directory=str(_static)), name="static")

    # --- who is asking ----------------------------------------------------
    # Bound to the dashboard password: change it, by any route, and every session signed
    # under the old one stops verifying.
    def _session_key() -> str:
        return derive_key(dash_config.secret, "session", dash_config.password_hash)

    def _password_mark() -> str:
        return derive_key(dash_config.secret, "old-cookies", dash_config.password_hash)

    sessions.allow_old_cookies(_password_mark())

    def session_of(conn):
        """The valid, not logged-out session of a Request or WebSocket, or None."""
        tok = conn.cookies.get(SESSION_COOKIE)
        if not tok:
            return None
        sess = open_session(tok, _session_key(), SESSION_MAX_AGE)
        if sess is None and sessions.old_cookies_ok(_password_mark()):
            sess = open_old_session(tok, dash_config.secret, dash_config.user, SESSION_MAX_AGE)
        return None if sess is None or sessions.is_revoked(sess.sid) else sess

    def current_user(request: Request) -> Optional[str]:
        sess = session_of(request)
        return sess.user if sess else None

    def _address(conn) -> str:
        return conn.client.host if conn.client else "?"

    def _who(request: Request) -> dict:
        """Who is trying to sign in, for the guard: the address, the browser if it has
        signed in here before, and which way it came in."""
        addr = _address(request)
        return {"client": client_bucket(addr) if direct_ports else addr,
                "device": read_device_token(request.cookies.get(DEVICE_COOKIE),
                                            sessions.device_key()),
                "lane": "tunnel" if request.scope.get(FORWARDED) else "local"}

    def _set_cookie(request: Request, resp, name: str, value: str, max_age: int) -> None:
        # Secure when the browser came in over https (the tunnel). The hotspot path
        # is plain http, where a Secure cookie would never be sent back.
        resp.set_cookie(name, value, httponly=True, samesite="strict", max_age=max_age,
                        secure=request.url.scheme == "https")

    def _sign_in(request: Request, resp, user: str) -> None:
        """Issue a session, and remember this browser as one that has signed in."""
        _set_cookie(request, resp, SESSION_COOKIE, make_session(user, _session_key()),
                    SESSION_MAX_AGE)
        _set_cookie(request, resp, DEVICE_COOKIE, make_device_token(user, sessions.device_key()),
                    DEVICE_MAX_AGE)

    # --- helpers ----------------------------------------------------------
    def begin_shutdown() -> None:
        """The service is stopping: end the event streams, which would never end by
        themselves, and ask a running scan to stop."""
        if closing.is_set():
            return
        closing.set()
        live = run_state.live()
        if run_state.request_stop("the dashboard service was stopped") and live is not None:
            log.warning("service stopping: run %s asked to stop", live.run_id)
            live.mark_stopping()
        if live is not None:
            live.close_streams()
        _wake_streams()

    app.state.begin_shutdown = begin_shutdown

    def _wake_streams() -> None:
        """Have every open event stream check at once whether it may go on: after a
        logout or a password change, and when the service stops. From any thread."""
        for wake in list(stream_wakers):
            try:
                wake()
            except RuntimeError:                   # its event loop is gone, so is the stream
                pass

    async def _relay(request: Request, source):
        """Pass on an endless async generator for as long as the login that opened it is
        good. The cookie is only sent once, when the stream is opened, so nothing else
        would notice a logout, a changed password or an expired session. Also ends it
        when the service stops."""
        loop = asyncio.get_running_loop()
        woken = asyncio.Event()

        def wake() -> None:
            loop.call_soon_threadsafe(woken.set)

        stream_wakers.add(wake)
        waiter = asyncio.ensure_future(woken.wait())
        pending = None
        check_at = loop.time() + STREAM_RECHECK_SECONDS
        try:
            while not closing.is_set():
                if pending is None:
                    pending = asyncio.ensure_future(source.__anext__())
                await asyncio.wait({pending, waiter}, timeout=max(0.0, check_at - loop.time()),
                                   return_when=asyncio.FIRST_COMPLETED)
                # Before passing anything on, and on the clock: a busy stream never idles.
                if waiter.done() or loop.time() >= check_at:
                    if closing.is_set() or session_of(request) is None:
                        return
                    check_at = loop.time() + STREAM_RECHECK_SECONDS
                    if waiter.done():
                        woken.clear()
                        waiter = asyncio.ensure_future(woken.wait())
                if pending.done():
                    try:
                        item = pending.result()
                    except StopAsyncIteration:
                        return
                    pending = None
                    yield item
        finally:
            stream_wakers.discard(wake)
            waiter.cancel()
            if pending is not None and not pending.done():
                pending.cancel()
                try:
                    await pending
                except (asyncio.CancelledError, StopAsyncIteration):
                    pass
            await source.aclose()

    def active_run() -> Optional[dict]:
        """The running scan for the indicator, including a stop already asked for, here
        or elsewhere. One that was started elsewhere (front panel, command line) has no
        ``run_id`` here: it can be named and stopped, but not watched. ``result_id`` names the
        result file that is still being written, whoever started the scan. ``elapsed`` counts
        its seconds; ``started_at`` is the time of day, which can be corrected meanwhile."""
        cur = run_state.current()
        if cur is not None:
            live = run_state.live()
            if not run_state.stop_requested() and readiness_mod.stop_asked(core_config):
                if run_state.request_stop() and live is not None:
                    live.mark_stopping()             # asked for on the front panel
            cur["stop_requested"] = run_state.stop_requested()
            cur["step"] = live.activity() if live is not None else ""
            cur["title"] = workflow_title(cur["workflow"])
            cur["result_id"] = cur["run_id"]
            return cur
        other = readiness_mod.active_run(core_config)
        if other is None:
            return None
        workflow = other.get("workflow") or "scan"
        return {"workflow": workflow, "title": workflow_title(workflow),
                "target": other.get("target") or "", "run_id": "", "step": "",
                "result_id": other.get("run_id") or "",
                "started_at": _epoch(other.get("started_at")), "elapsed": other.get("elapsed"),
                "stop_requested": bool(other.get("stop_requested"))}

    def radio_now() -> dict:
        """What the radio features show now, for ``radio_shown``. From memory: it reads no file
        and asks nobody, so any page may call it."""
        return radio_mod.snapshot(app.state.radio, dash_config.readonly)

    def _nav_alerts() -> int:
        """High+critical count of the newest run, for the nav badge. Never raises;
        0 means the badge is absent."""
        try:
            by_sev = next((r["by_severity"] for r in run_rows() if not is_recheck(r)), {})
            return int(by_sev.get("critical", 0)) + int(by_sev.get("high", 0))
        except Exception:  # noqa: BLE001
            return 0

    def _alarm(tripwire: bool = True) -> Optional[dict]:
        """The bar on every page: the radio's alarm, else that of the Tripwire."""
        found = radio_shown.alarm(radio_now(), time.time()) if app.state.radio is not None else None
        return found or (tripwire_mod.alarm(core_config) if tripwire else None)

    def render(name: str, request: Request, **ctx) -> HTMLResponse:
        tok = request.cookies.get(CSRF_COOKIE) or new_csrf_token()
        # The global live-scan indicator (in base.html) needs the active run on
        # EVERY page; routes that already pass `active` keep their value.
        ctx.setdefault("active", active_run())
        user = current_user(request)
        ctx.setdefault("nav_alerts", _nav_alerts() if user else 0)
        if user and (app.state.radio is not None or tripwire_mod.is_on(core_config)):
            ctx.setdefault("radio_bar", True)
            ctx.setdefault("radio_alarm", _alarm(tripwire=ctx.get("nav_active") != "tripwire"))
        # What a pressed Stop did (the redirect of a browser without JavaScript).
        ctx.setdefault("stopped", request.query_params.get("stopped"))
        html = env.get_template(name).render(csrf_token=tok, readonly=dash_config.readonly,
                                             user=user, **ctx)
        resp = HTMLResponse(html)
        if request.cookies.get(CSRF_COOKIE) != tok:
            _set_cookie(request, resp, CSRF_COOKIE, tok, SESSION_MAX_AGE)
        return resp

    def login_redirect() -> RedirectResponse:
        return RedirectResponse("/login", status_code=303)

    def _run_summary(run: dict) -> dict:
        """The one line of a run the lists show (manage.RunSummaries adds the
        user-given name and tags, which live outside the result file)."""
        by_sev = risk.severity_counts(run.get("findings"))      # as in its report
        # The rule of the report's own headline, so a run has ONE grade everywhere
        # (including "not graded" when no host was assessed).
        grade = risk.grade_run(run, enabled=bool(
            getattr(core_config, "correlate_risk_escalation", True)))["grade"]
        return {
            "run_id": str(run.get("run_id") or ""), "workflow": str(run.get("workflow") or ""),
            "target": str(run.get("target") or ""),
            "started_at": str(run.get("started_at") or ""),
            "finished_at": str(run.get("finished_at") or ""), "status": run_end(run)[0],
            "hosts_up": host_counts(run)["hosts_up"], "devices_up": device_count(run),
            "findings_total": sum(by_sev.values()), "by_severity": by_sev,
            "grade": grade, "grade_color": GRADE_COLOR.get(grade, "#8B98AB"),
        }

    summaries = manage.RunSummaries(_run_summary)

    def run_rows() -> list:
        """Newest first, without the files that cannot be read (summaries.damaged). A run
        without an end is "running" while its scan holds the run slot. That is asked anew
        each time, and after reading: a process that dies leaves its file as it was."""
        rows = summaries.rows(core_config)
        active = active_run()
        for r in rows:
            if r["status"] == "unfinished" and is_running(r, active):
                r["status"] = "running"
        return rows

    def being_written() -> set:
        """The runs that must not be deleted now: the next save of the scan would bring the
        result back, without its capture."""
        active = active_run()
        rows = summaries.rows(core_config) if active else []
        return {r["run_id"] for r in rows if is_running(r, active)} \
            | {(active or {}).get("result_id")}

    looked = {"results": 0}            # when the results folder last changed, as of a look

    def mark_lost_runs(at_start: bool = False) -> None:
        """A scan can lose its process without a word: at a power cut, or while the dashboard
        runs, when somebody else started it. So this looks at the start, and at every tick
        when nothing is scanning and something was written since the last look."""
        try:
            active = active_run()
            changed = core_config.results_dir.stat().st_mtime_ns
            if not at_start and (active or changed == looked["results"]):
                return
            if any(r["status"] == "unfinished" for r in run_rows()):
                _mark_cut_off_runs(core_config, active=(active or {}).get("run_id", ""),
                                   not_saved=run_state.not_saved)
                changed = core_config.results_dir.stat().st_mtime_ns     # its own writes
            if active_run() is None:           # else that scan is still to be looked at
                looked["results"] = changed
        except Exception as e:  # noqa: BLE001 — the service and the schedules go on
            log.debug("no look at the saved runs: %s", e)

    def module_rows() -> list:
        """Every module: could a scan started now use it, and if not, or not fully, why?"""
        registry.discover()
        out = []
        mods = registry.all_modules()
        for name in sorted(mods):
            m = mods[name].manifest
            r = readiness_mod.probe_module(core_config, name, contact=True)
            limited = r.detail.removeprefix("limited:").strip() \
                if r.ok and r.detail.startswith("limited:") else ""
            out.append({"phase": m.phase or "?", "name": name, "category": m.category,
                        "display": m.display or m.title, "offensive": m.offensive,
                        "available": r.ok, "reason": r.reason, "limited": limited})
        out.sort(key=lambda r: (r["phase"], r["name"]))
        return out

    def resolve_target(workflow: str, target: str, options: dict, quiet: bool = False) -> str:
        """The (validated) target a run starts with. Raises ValueError when the run could
        not start. May look up names, so never call it on the event loop or under a lock.

        A target outside the scope declared for the run is refused here, where someone
        can still correct it: the orchestrator refuses it too, but only once the run has
        been launched, and before there is a result to show.

        A blank target means "the network I am on", as the launcher, the schedule page
        and the CLI all promise, within that scope. It is resolved when the run starts,
        so a schedule follows the appliance to whatever network it is on by then.
        Workflows with no network step (Wi-Fi, ESP, capture) keep it blank."""
        problem = scope_mod.unread_limit(options.get("scope") or core_config.scope)
        if problem:                            # before the target becomes the scope
            raise orchestrator.ScopeError(problem)
        scope = list(launcher.config_from_options(core_config, options, target=target).scope)
        if target:
            if scope:
                refused = orchestrator.launch_scope(target, scope).error
                if refused:
                    raise orchestrator.ScopeError(refused)
            return target
        needs = launcher.module_required(core_config, workflow)
        if not any("target" in keys for keys in needs.values()):
            return ""
        found = orchestrator.validate_target(
            _network_here(scope or list(core_config.scope or [])))
        if not quiet:                          # `quiet`: the launcher only wants to know
            log.info("blank target for %s resolved to %s", workflow, found)
        return found

    def _network_here(scope: list) -> str:
        """What a blank target stands for, inside `scope` ([] = no limits declared)."""
        try:
            return orchestrator.network_here(core_config, discovery_mod.default_subnet(), scope)
        except ValueError as e:
            raise ValueError(f"{e}: enter the one to scan") from None

    def _begin_run(workflow: str, target: str, options: dict):
        """Atomic check-and-set: claim the single run slot + register the LiveRun
        + wire the shared EventBus. Returns (run_id, run_config, events) or None
        if a run is already active. Shared by web triggers AND the scheduler, so
        both register in the same live-state and the lock guarantees one run."""
        if closing.is_set():
            return None                        # the service is on its way down
        if active_run() is not None:
            return None                        # ours, or one started outside the dashboard
        if updates_mod.tools_being_replaced(core_config):
            return None                        # a scheduled scan then waits, as for another scan
        # A copy: the scheduler hands over the options stored with the schedule.
        options = {**options, "profile": depth_for(core_config, workflow,
                                                   options.get("profile"))}
        run_config = launcher.config_from_options(core_config, options, target=target,
                                                  workflow=workflow)
        enrich = launcher.enrichment_from_options(core_config, workflow, options)
        run_id = make_run_id(workflow, target)
        live = run_state.try_start(workflow, target, run_id)   # atomic under shared lock
        if live is None:
            return None
        live.host_counter = lambda: _saved_host_count(run_config, run_id)
        launcher.save_launch(core_config, run_id, workflow, target, options)
        assets_mod.invalidate(assets_cache)
        events = EventBus()
        for topic in _EVENT_TOPICS:
            events.subscribe(topic, live.on_event)
        return run_id, run_config, events, enrich

    def _scan(workflow, target, run_config, run_state, events, run_id, enrich) -> None:
        """_bg_run, counted, so a service stop knows whether to wait for one."""
        with shared_lock:
            scans_running["count"] += 1
        try:
            problem = _bg_run(workflow, target, run_config, run_state, events, run_id, enrich)
            if problem:
                scheduler.start_failed(run_id, problem)     # if it was a scheduled one
        finally:
            with shared_lock:
                scans_running["count"] -= 1

    def _scheduler_launch(workflow: str, target: str, options: dict):
        """Scheduler's launch fn: start a run in a background thread (visible in
        live-state/SSE). Returns run_id, or None if busy. `target` has been through
        resolve_target (the scheduler's prepare fn)."""
        began = _begin_run(workflow, target, options)
        if began is None:
            return None
        run_id, run_config, events, enrich = began
        threading.Thread(target=_scan, name=f"scan-{run_id}",
                         args=(workflow, target, run_config, run_state, events, run_id, enrich),
                         daemon=True).start()
        return run_id

    def walk() -> str:
        """Why a planned scan should wait: the box is carried, so the own devices are far."""
        engine = app.state.radio
        return "the walk with the box" if engine is not None and engine.running \
            and engine.carried else ""

    scheduler = Scheduler(core_config, run_state, dash_config, shared_lock, _scheduler_launch,
                          prepare_fn=resolve_target, tend_fn=mark_lost_runs, wait_fn=walk)
    app.state.scheduler = scheduler

    # --- health (no auth) -------------------------------------------------
    @app.get("/health")
    def health(request: Request):
        # A person with a browser gets the page. Everything that watches the appliance
        # (sentinel-ctl, monitors) gets the short JSON answer, without signing in.
        if "text/html" in request.headers.get("accept", ""):
            if not current_user(request):
                return login_redirect()
            state = readiness_mod.system_health(core_config)
            return render("health.html", request, nav_active="health",
                          meters=health_mod.meters(read_resources(),
                                                   radio_shown.warmth(radio_now())),
                          services=health_mod.services(
                              state["tunnel_active"], prov_disc.service_status(core_config),
                              prov_disc.unit_states(health_mod.UNITS),
                              radio_shown.services(radio_now(), not core_config.radio_enabled),
                              app.state.lan.words() if app.state.lan else None),
                          modules=module_rows(),
                          updates=updates_view.page(core_config, state["feeds"]))
        try:
            registry.discover()
            modules = len(registry.all_modules())
        except Exception:  # noqa: BLE001
            modules = 0
        results = core_config.results_dir
        runs = len(list(results.glob("*.json"))) if results.exists() else 0
        try:
            free = shutil.disk_usage(results if results.exists() else core_config.root).free
        except Exception:  # noqa: BLE001
            free = -1
        return JSONResponse({"status": "ok", "version": _version(),
                             "modules": modules, "runs": runs, "free_disk_bytes": free})

    # --- auth -------------------------------------------------------------
    @app.get("/login")
    def login_form(request: Request):
        if current_user(request):
            return RedirectResponse("/", status_code=303)
        return render("login.html", request, error=request.query_params.get("error"))

    @app.post("/login")
    async def login(request: Request):
        form = await _parse_form(request, STRANGER_BYTES)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return render("login.html", request, error="Invalid request (CSRF). Try again.")
        who = _who(request)
        wait = guard.wait(**who)
        if wait:
            return render("login.html", request,
                          error="Too many failed attempts — sign-in is paused here for "
                                f"{_stop_wait_text(wait)}.")
        user = form.get("username", "")
        if guard.check(form.get("password", ""), dash_config.password_hash, **who,
                       user_ok=user == dash_config.user):
            resp = RedirectResponse("/", status_code=303)
            _sign_in(request, resp, user)
            return resp
        return render("login.html", request, error="Invalid username or password.")

    @app.post("/logout")
    async def logout(request: Request):
        # CSRF-protected like every other state-changing POST (the logout form
        # carries the token) — stops a forced-logout cross-site POST.
        form = await _parse_form(request, STRANGER_BYTES)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        # Clearing the cookie only tidies THIS browser. The session itself has to
        # end, so that a copy of the cookie dies here too.
        sess = session_of(request)
        if sess is not None:
            sessions.revoke(sess.sid, SESSION_MAX_AGE)
            _wake_streams()
            log.info("logout user=%s from %s", sess.user, _address(request))
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(SESSION_COOKIE)
        return resp

    def _sort_params(request: Request):
        sort = request.query_params.get("sort", "date")
        direction = request.query_params.get("dir", "desc")
        if sort not in _SORT_KEYS:
            sort, direction = "date", "desc"
        return sort, direction

    def _present_state(base_rows: list) -> Optional[dict]:
        """What stands above the scans on the overview (None before the first scan)."""
        if all(map(is_recheck, base_rows)):
            return None
        inv = assets_mod.inventory(core_config, assets_cache)
        return overview_mod.page(asset_view.page(inv, **known_here(inv)), inv["hosts"], base_rows)

    # --- overview ---------------------------------------------------------
    @app.get("/")
    def overview(request: Request):
        if not current_user(request):
            return login_redirect()
        base_rows = run_rows()                       # newest-first
        sort, direction = _sort_params(request)
        rows, live = _sorted_rows(base_rows, sort, direction), radio_now()
        return render("overview.html", request, rows=rows[:OVERVIEW_ROWS], show_stats=True,
                      total=len(rows), query="", pages=1, page=1, sig=_runs_signature(),
                      now=_present_state(base_rows), nav_active="overview",
                      radio=radio_shown.tile(live), findable=radio_shown.findable(live),
                      sort=sort, direction=direction, active=active_run(),
                      started=request.query_params.get("started"), damaged=summaries.damaged,
                      msg_deleted=request.query_params.get("deleted"),
                      msg_failed=request.query_params.get("failed"))

    @app.get("/runs")
    def runs_page(request: Request):
        if not current_user(request):
            return login_redirect()
        sort, direction = _sort_params(request)
        rows = _sorted_rows(run_rows(), sort, direction)
        # The filter runs here, not in the browser, so it searches every run and not
        # just the page being shown.
        query = (request.query_params.get("q") or "").strip()[:100]
        if query:
            q = query.lower()
            rows = [r for r in rows if any(
                q in str(r[k]).lower() for k in ("run_id", "workflow", "target", "name",
                                                 "tags", "started_at"))]
        pages = max(1, -(-len(rows) // RUNS_PER_PAGE))
        try:
            page = min(max(1, int(request.query_params.get("page") or 1)), pages)
        except ValueError:
            page = 1
        shown = rows[(page - 1) * RUNS_PER_PAGE:page * RUNS_PER_PAGE]
        return render("overview.html", request, rows=shown, show_stats=False,
                      total=len(rows), query=query, pages=pages, page=page,
                      sig=_runs_signature(), now=None,
                      nav_active="runs", sort=sort, direction=direction,
                      active=active_run(), damaged=summaries.damaged,
                      msg_deleted=request.query_params.get("deleted"),
                      msg_failed=request.query_params.get("failed"))

    def _runs_signature() -> str:
        return manage.results_signature(core_config,
                                        skip=(active_run() or {}).get("result_id", ""))

    @app.get("/api/status")
    def api_status(request: Request):
        """What the page-wide scan indicator and the run lists poll: a few hundred
        bytes instead of reloading the page. `runs` changes when a run is added,
        finished or deleted; it is not affected by a running scan's checkpoints."""
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return JSONResponse({"active": active_run(), "runs": _runs_signature(),
                             "radio": _alarm()},
                            headers={"Cache-Control": "no-store"})

    @app.get("/modules")
    def modules(request: Request):
        if not current_user(request):
            return login_redirect()
        wfs = load_workflows(core_config)
        wf_view = {name: (wf.get("steps", []) if isinstance(wf, dict) else [])
                   for name, wf in wfs.items()}
        return render("modules.html", request, modules=module_rows(), workflows=wf_view,
                      radio=[(key, NAMES[key], ABOUT[key]) for key in KEYS]
                      if radio_now()["running"] else [],
                      nav_active="modules")

    # --- report view (served standalone in an iframe) ---------------------
    @app.get("/run/{run_id}")
    def run_view(run_id: str, request: Request):
        return _run_page(run_id, request)

    def _run_page(run_id: str, request: Request, pdf_problem: str = "") -> HTMLResponse:
        if not current_user(request):
            return login_redirect()
        if not manage.valid_run_id(run_id):
            return HTMLResponse("Invalid run id", status_code=404)
        try:
            run = report_engine.load_run(run_id, core_config)
        except FileNotFoundError:
            return HTMLResponse(f"Run not found: {escape(run_id)}", status_code=404)
        # Surface the pcap as a TOP-LEVEL download link (outside the report iframe):
        # some mobile browsers refuse to start a download from a link inside an
        # embedded document, so the in-report link alone is unreliable.
        pcap_info = None
        try:
            pcap_path = Path(core_config.captures_dir) / f"{run_id}.pcap"
            if pcap_path.is_file():
                pcap_info = {"size_kb": round(pcap_path.stat().st_size / 1024, 1)}
        except Exception:  # noqa: BLE001 — a missing pcap must never break the run page
            pcap_info = None
        active = active_run()                  # asked after the file was read, see run_rows
        return render("run.html", request, run_id=run_id, pcap=pcap_info,
                      facts=run_facts(run), pdf_problem=pdf_problem,
                      active=active, running=is_running(run, active),
                      not_saved=run_state.not_saved.get(run_id),
                      can_rerun=(not dash_config.readonly and not is_recheck(run)
                                 and launcher.load_launch(core_config, run_id) is not None),
                      meta={
            "workflow": run.get("workflow", ""), "target": run.get("target", ""),
            "started_at": run.get("started_at", ""), "finished_at": run.get("finished_at", "")})

    @app.get("/run/{run_id}/report")
    def run_report(run_id: str, request: Request):
        if not current_user(request):
            return login_redirect()
        if not manage.valid_run_id(run_id):
            return HTMLResponse("Invalid run id", status_code=404)
        try:
            context = report_engine.report_context(run_id, core_config)
        except FileNotFoundError:
            return HTMLResponse("Run not found", status_code=404)
        context["repair_of"] = repairs.of_run(context["run"])
        return HTMLResponse(report_engine.render_html(context))

    # The report's HTML is labelled as a file, not as a page: download managers take a
    # text/html answer for the site's error page and refuse to save it.
    _EXPORTS = {"html": "application/octet-stream", "md": "text/markdown",
                "pdf": "application/pdf", "json": "application/json"}

    @app.get("/run/{run_id}/export/{fmt}")
    def run_export(run_id: str, fmt: str, request: Request):
        """Save a run as a file: the report as HTML, Markdown or PDF, or the raw
        result. A sync route on purpose: rendering runs in a worker thread."""
        if not current_user(request):
            return login_redirect()
        if not manage.valid_run_id(run_id) or fmt not in _EXPORTS:
            return error_page(request, 404, "Nothing to export",
                              "There is no such run or file format.")
        result = manage.safe_path(core_config.results_dir, f"{run_id}.json")
        if result is None or not result.is_file():
            return error_page(request, 404, "Nothing to export",
                              "That run does not exist (any more).")
        if fmt == "json":                      # as it is, even when damaged
            if not os.access(result, os.R_OK):
                raise report_engine.UnreadableRun(run_id, "permission denied")
            path = result
        elif fmt == "pdf":
            path, problem = _pdf_report(run_id, result)
            if path is None:
                return _run_page(run_id, request, pdf_problem=problem)
        else:
            form = report_engine.render_markdown if fmt == "md" else report_engine.render_html
            text = form(report_engine.report_context(run_id, core_config))
            return Response(text, media_type=_EXPORTS[fmt], headers={
                "Cache-Control": "no-store",
                "Content-Disposition": f'attachment; filename="{run_id}.{fmt}"'})
        return FileResponse(str(path), media_type=_EXPORTS[fmt], filename=f"{run_id}.{fmt}",
                            headers={"Cache-Control": "no-store"})

    def _pdf_report(run_id: str, result: Path) -> tuple:
        """(the run's PDF, ""), or (None, why there is none). Rendering takes the Pi a
        while, so an existing file is reused until the run, its extras, the names of the
        devices or of the rooms, or the report code change."""
        pdf = manage.safe_path(core_config.reports_dir, f"{run_id}.pdf")
        inputs = [result, device_names.path(core_config), places.path(core_config),
                  room_book.path(core_config), Path(report_engine.__file__)]
        inputs += [Path(core_config.reports_dir) / f"{run_id}{s}"
                   for s in (".launch.json", ".console.txt", ".resources.json")]
        inputs += list((Path(report_engine.__file__).parent / "templates").glob("**/*"))
        inputs += list((Path(report_engine.__file__).parent / "radio").glob("*.py"))
        with pdf_lock:
            problem = ""
            try:
                newest = max(p.stat().st_mtime for p in inputs if p.is_file())
                if pdf is not None and pdf.is_file() and pdf.stat().st_mtime >= newest:
                    return pdf, ""
                html = report_engine.render_html(report_engine.report_context(run_id, core_config))
                pdf.parent.mkdir(parents=True, exist_ok=True)
                # The report engine tells a missing library from a failed write.
                problem = report_engine.write_pdf(html, pdf)
                if not problem:
                    # As old as what it was made from: whatever changed meanwhile is newer.
                    os.utime(pdf, (newest, newest))
                    return pdf, ""
                log.warning("%s", problem)
            except Exception as e:  # noqa: BLE001 — a report must never 500 over its PDF
                log.warning("PDF export of %s failed: %s", run_id, e)
            try:
                if pdf is not None:                # half a file must not pass for the report
                    pdf.unlink(missing_ok=True)
            except OSError as e:
                log.warning("PDF export of %s: leftover not removed: %s", run_id, e)
            return None, problem or ("The PDF could not be made; the reason is in the "
                                     "dashboard's log.")

    @app.get("/run/{run_id}/capture")
    def run_capture(run_id: str, request: Request):
        """Download the run's captured traffic (pcap) if blue.capture_tshark wrote
        one. The pcap is deterministically named <run_id>.pcap under captures/."""
        if not current_user(request):
            return login_redirect()
        if not manage.valid_run_id(run_id):
            return HTMLResponse("Invalid run id", status_code=404)
        pcap = Path(core_config.captures_dir) / f"{run_id}.pcap"
        # Confine strictly to captures_dir (defence-in-depth against traversal).
        try:
            pcap.resolve().relative_to(Path(core_config.captures_dir).resolve())
        except ValueError:
            return HTMLResponse("Invalid run id", status_code=404)
        if not pcap.is_file():
            return HTMLResponse("No capture for this run", status_code=404)
        return FileResponse(str(pcap), media_type="application/vnd.tcpdump.pcap",
                            filename=f"{run_id}.pcap")

    @app.get("/api/health/meters")
    def api_health_meters(request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return JSONResponse(health_mod.meters(read_resources(), radio_shown.warmth(radio_now())),
                            headers={"Cache-Control": "no-store"})

    # --- updates of the tools and of the downloaded data ------------------
    @app.get("/api/health/updates")
    def api_health_updates(request: Request):
        """The two sections of the Health page that change while something is updated, as
        HTML: the page puts them in place of what it shows."""
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        resp = render("_updates.html", request, active=None, nav_alerts=0,
                      updates=updates_view.page(core_config))
        resp.headers["Cache-Control"] = "no-store"
        return resp

    async def _start_update(request: Request, kind: str, back: str):
        """Start a job of core/updates.py. The page's script asks for JSON and stays where it
        is; a browser without JavaScript is sent back to the section, or told why not."""
        as_json = "application/json" in request.headers.get("accept", "")

        def refused(code: int, message: str):
            if as_json:
                return JSONResponse({"ok": False, "message": message}, status_code=code)
            return error_page(request, code, "Nothing was updated", message)

        user = current_user(request)
        if not user:
            return refused(401, "You are not signed in any more. Load the page again.") \
                if as_json else login_redirect()
        if dash_config.readonly:
            return refused(403, "Read-only mode: updating is disabled.")
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return refused(403, "CSRF validation failed. Load the page again.")
        names = []
        if kind == "update":
            tool = form.get("tool", "")
            if tool != "all" and tool not in TOOLS:
                return refused(404, "There is no such tool.")
            seen = await run_in_threadpool(tools_mod.overview, core_config)
            names = [n for n in seen["can_update"] if tool in ("all", n)]     # what the page offers
            if not names:
                return refused(409, updates_view.why_not(seen, tool))
        started = await run_in_threadpool(updates_mod.start, core_config, kind, names)
        if not started.ok:
            return refused(409, started.message)
        log.info("job %s started by user=%s %s", kind, user, " ".join(names))
        return JSONResponse({"ok": True, "message": ""}) if as_json else \
            RedirectResponse(back, status_code=303)

    @app.post("/health/tools/check")
    async def tools_check(request: Request):
        return await _start_update(request, "check", "/health#tools")

    @app.post("/health/tools/update")
    async def tools_update(request: Request):
        return await _start_update(request, "update", "/health#tools")

    @app.post("/health/data/update")
    async def data_update(request: Request):
        return await _start_update(request, "data", "/health#data")

    @app.get("/api/resources")
    def api_resources(request: Request):
        """Live appliance resource snapshot (CPU/mem/temp/load/disk) — polled by the
        live run page so a heavy scan's pressure on the Pi is visible as it runs. With the
        temperature of the sensor board, None while it is not known."""
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        try:
            warmth = radio_shown.warmth(radio_now()) or {}
            return JSONResponse({**read_resources(), "board_temp_c": warmth.get("c"),
                                 "board_temp_level": warmth.get("level", "")})
        except Exception:  # noqa: BLE001 — monitoring must never 500
            return JSONResponse({})

    # --- trigger a scan ---------------------------------------------------
    @app.post("/run/{workflow}")
    async def trigger(workflow: str, request: Request, background_tasks: BackgroundTasks):
        if not current_user(request):
            return login_redirect()
        if dash_config.readonly:
            return HTMLResponse("Read-only mode: scans are disabled.", status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        if workflow not in load_workflows(core_config):
            return HTMLResponse(f"Unknown workflow: {escape(workflow)}", status_code=404)
        try:
            target = orchestrator.validate_target(form.get("target", ""))
        except ValueError as e:
            # Themed page (keeps the sidebar + a way back) instead of a bare white
            # one-liner that strands the user; the launcher also pre-validates the
            # target client-side so a typo never reaches here or loses the form.
            return error_page(request, 400, "Invalid target",
                              f"That target didn't validate: {e}. Go back and check the IP, "
                              f"CIDR, or hostname — or leave it blank to auto-detect.")
        # Per-run options -> a COPY of the config (global config/core untouched).
        try:
            options = launcher.parse_options(core_config, workflow, form)
        except ValueError as e:
            return error_page(request, 400, "Invalid option",
                              f"One of the scan options didn't validate: {e}. Head back to "
                              f"the scan page and adjust it.")
        try:
            target = await run_in_threadpool(resolve_target, workflow, target, options)
        except orchestrator.ScopeError as e:
            known = options.get("scope") or core_config.scope
            return error_page(request, 400, "Target outside the scope" if known else
                              "The scope cannot be read", f"Nothing was scanned: {e}")
        except ValueError as e:
            return error_page(request, 400, "No target",
                              f"The target was left blank, but {e}.")
        began = _begin_run(workflow, target, options)
        if began is None:
            other, replaced = active_run(), updates_mod.tools_being_replaced(core_config)
            if replaced and not other:
                return error_page(request, 409, "Not while tools are updated",
                                  f"No scan was started: {replaced['updating']}.")
            if other and not other["run_id"]:
                on = f" on {other['target']}" if other["target"] else ""
                return error_page(request, 409, "Scan already running",
                                  f"A scan started outside the dashboard, from the front panel "
                                  f"or the command line, is running: {other['workflow']}{on}. "
                                  f"Only one runs at a time.")
            return error_page(request, 409, "Scan already running",
                              "A scan is already in progress — only one runs at a time. "
                              "Watch it live from the overview, then launch the next one.")
        run_id, run_config, events, enrich = began
        background_tasks.add_task(_scan, workflow, target, run_config, run_state,
                                  events, run_id, enrich)
        return RedirectResponse(f"/run/{run_id}/live", status_code=303)

    @app.post("/scan/stop")
    async def stop_run(request: Request):
        """Ask the active run to stop, also one that another process runs (front panel,
        command line). The request is cooperative (the orchestrator and long-running
        modules poll it), so it is acknowledged here and on every open live view at
        once, well before the current tool has ended. The run's interface is released
        by its own finally + the _bg_run safety net."""
        if not current_user(request):
            return login_redirect()
        if dash_config.readonly:
            return HTMLResponse("Read-only mode: stopping is disabled.", status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        current = active_run()
        stopped = run_state.request_stop()
        live = run_state.live()
        if stopped and live is not None:
            live.mark_stopping()
        if not stopped:
            stopped = readiness_mod.ask_to_stop(core_config) is not None
        if stopped and current and not current["stop_requested"]:
            log.warning("STOP requested by user=%s for run=%s (workflow=%s)",
                        current_user(request), current.get("run_id"), current.get("workflow"))
        if "application/json" in request.headers.get("accept", ""):
            return JSONResponse({"ok": stopped, "active": active_run()})
        back = form.get("next") or "/"
        # Only a same-site absolute PATH. Reject protocol-relative ("//host") and
        # backslash ("/\\host") forms, which browsers resolve to another origin.
        if not back.startswith("/") or back.startswith(("//", "/\\")):
            back = "/"
        sep = "&" if "?" in back else "?"
        return RedirectResponse(f"{back}{sep}stopped={1 if stopped else 0}", status_code=303)

    # --- live run view + SSE stream --------------------------------------
    @app.get("/run/{run_id}/live")
    def live_view(run_id: str, request: Request):
        """Permanent, addressable live page. Active -> live view; finished ->
        redirect to the report; failed before there was a result -> the live view, which
        says why; unknown -> not found. Lets a user navigate away and return (e.g.
        after reconnecting over Tailscale)."""
        if not current_user(request):
            return login_redirect()
        if not manage.valid_run_id(run_id):
            return HTMLResponse("Invalid run id", status_code=404)
        live = run_state.live()
        if live and live.run_id == run_id and (not live.saved or (
                run_state.is_active() and not live.done)):
            # The page has its own Stop and status: no floating indicator on top of it.
            return render("live.html", request, run_id=run_id, snapshot=live.snapshot(),
                          hide_indicator=True)
        # Not the active run: if a result exists, it's finished -> show the report.
        try:
            report_engine.load_run(run_id, core_config)
            return RedirectResponse(f"/run/{run_id}", status_code=303)
        except FileNotFoundError:
            return HTMLResponse(f"Run not found: {escape(run_id)}", status_code=404)

    @app.get("/events/{run_id}")
    async def events_stream(run_id: str, request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        live = run_state.live()
        headers = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}

        # Scope strictly to this run_id so one stream never leaks another's events.
        if live is None or live.run_id != run_id:
            async def gone():
                # `gone`: this process knows nothing about the run (it finished a while
                # ago, or the service restarted), so do not claim how it ended.
                yield sse("snapshot", {"run_id": run_id, "active": False, "done": True,
                                       "gone": True})
                yield sse("done", {"run_id": run_id, "active": False, "gone": True})
            return StreamingResponse(gone(), media_type="text/event-stream", headers=headers)

        # A client that already has part of the log asks for the rest only: `since` on
        # a connect the page makes, Last-Event-ID on one the browser repeats by itself.
        since = 0
        for given in (request.query_params.get("since"), request.headers.get("last-event-id")):
            if given and given.isascii() and given.isdigit():
                since = max(since, int(given[:18]))

        async def gen():
            loop = asyncio.get_event_loop()
            queue: asyncio.Queue = asyncio.Queue()
            live.add_listener(loop, queue)      # register before snapshot (dedup by _seq)
            try:
                snap = live.snapshot(since=since)
                yield sse("snapshot", snap, id=snap["seq"])
                next_tick = loop.time() + LIVE_TICK_SECONDS
                while not live.done and not closing.is_set():
                    evt, data = "", {}
                    try:
                        evt, data = await asyncio.wait_for(
                            queue.get(), timeout=max(0.05, next_tick - loop.time()))
                    except asyncio.TimeoutError:
                        pass
                    if evt == "shutdown":
                        return
                    if evt:
                        yield sse(evt, data, id=data.get("_seq"))
                    # On the clock, not only when quiet: a talkative scan must not
                    # leave the counters standing still.
                    if loop.time() >= next_tick:
                        yield sse("tick", live.progress())
                        next_tick = loop.time() + LIVE_TICK_SECONDS
                await asyncio.sleep(0)          # let lines that raced with the end arrive
                while not queue.empty():
                    evt, data = queue.get_nowait()
                    if evt != "shutdown":
                        yield sse(evt, data, id=data.get("_seq"))
                if live.done:
                    yield sse("done", live.progress())
            finally:
                live.remove_listener(loop, queue)

        return StreamingResponse(_relay(request, gen()), media_type="text/event-stream",
                                 headers=headers)

    # --- network topology -------------------------------------------------
    def _topology_payload(ref: str, device: bool = False) -> dict:
        """The network map of a run ('latest' or a run_id); see dashboard.topology_data. With the
        keys and names of the asset inventory for a chosen scan that is over, and on the way to
        one `device`. After each change of a result file that takes a second, too long for a map
        that follows a running scan."""
        try:
            scanner_ips = frozenset(scope_mod.local_ips())
        except Exception:  # noqa: BLE001
            scanner_ips = frozenset()
        topo = topology_data.payload(core_config, ref, scanner_ips, active_run())
        if device or (ref != "latest" and not (topo["run"] or {}).get("running")):
            try:
                inv = assets_mod.inventory(core_config, assets_cache)
                topo = topology_data.with_keys(
                    topo, inv["hosts"], device_names.load(core_config),
                    places.places(core_config))
            except Exception as e:  # noqa: BLE001 — the map's own keys are nearly as good
                log.warning("topology: links without the asset inventory (%s)", e)
        return topo

    @app.get("/topology")
    def topology_page(request: Request):
        if not current_user(request):
            return login_redirect()
        ref = request.query_params.get("run") or "latest"
        if ref != "latest" and not manage.valid_run_id(ref):
            ref = "latest"
        # A chosen scan stays on the page; blank = follow the newest one.
        pinned = ref if ref != "latest" else ""
        # `sig` before the map is read: the page then notices whatever changes from here on.
        return render("topology.html", request, nav_active="topology", sig=_runs_signature(),
                      runs=topology_data.choices(run_rows(), pinned),
                      topo=_topology_payload(ref, bool(request.query_params.get("device"))),
                      pinned_run=pinned)

    @app.get("/api/topology")
    def api_topology(request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        ref = request.query_params.get("run") or "latest"
        if ref != "latest" and not manage.valid_run_id(ref):
            return JSONResponse({"error": "invalid run id"}, status_code=400)
        return JSONResponse(_topology_payload(ref))

    # --- scan launcher ----------------------------------------------------
    @app.get("/scan")
    def scan_page(request: Request):
        if not current_user(request):
            return login_redirect()
        wfs = sorted(load_workflows(core_config).keys())
        workflow = request.query_params.get("workflow") or (wfs[0] if wfs else "")
        if workflow not in wfs:
            workflow = wfs[0] if wfs else ""
        prefill = {"target": "", "options": {}}
        rerun, lj = request.query_params.get("rerun"), None
        if rerun and manage.valid_run_id(rerun):
            lj = launcher.load_launch(core_config, rerun)
            if lj:
                if lj.get("workflow") in wfs:
                    workflow = lj["workflow"]
                prefill = {"target": lj.get("target", ""), "options": lj.get("options", {})}
        # "Scan this device" of another page. A blank target means the whole network, so one
        # that cannot be used must be said, not dropped in silence.
        asked, bad_link = request.query_params.get("target"), False
        if asked and not lj:
            try:
                bad_link = not orchestrator.validate_target(asked)
            except ValueError:
                bad_link = True
            prefill["target"] = "" if bad_link else asked.strip()
        # L1/L3: a goal is the primary, human-facing entry point. A ?goal= picks
        # the goal's workflow (when it exists) + its default depth; otherwise the
        # selected goal is reverse-mapped from the chosen workflow.
        goal_param = request.query_params.get("goal") or ""
        goal_profile = ""
        if goal_param in goals_mod.GOALS:
            gw = goals_mod.GOALS[goal_param].workflow
            if gw in wfs:
                workflow = gw
            goal_profile = goals_mod.GOALS[goal_param].profile
        selected_goal = goal_param if goal_param in goals_mod.GOALS \
            else (goals_mod.goal_for_workflow(workflow) or "")
        # Interface picker choices for interface-using workflows (free vs busy,
        # with holder names); default to the configured monitor interface.
        iface_choices = interfaces_mod.monitor_interface_choices(
            core_config, iface_registry, default=core_config.wifi_iface, lent_ok=True)
        # v4: resolve the workflow's enrichment profile so the launcher panel
        # pre-fills budgets + active categories (all overridable per run).
        prof_opts = prefill.get("options", {})
        sel_profile = depth_for(core_config, workflow, prof_opts.get("profile") or goal_profile)
        # A re-run shows (and so launches) what the original run used: its budgets and
        # category choices, not the preset's. A freshly picked goal starts clean.
        relaunch = {} if goal_param in goals_mod.GOALS else {
            k: prof_opts[k] for k in ("max_depth", "max_total_tasks", "wall_clock_seconds",
                                      "enabled_categories", "nse_categories")
            if prof_opts.get(k) is not None}
        enrichment = resolve_options(profile=sel_profile, overrides=relaunch,
                                     config=core_config).as_dict()
        # L3: honest, readiness-aware plan preview + appliance health strip.
        plan = _scan_plan(selected_goal, workflow, sel_profile, prefill.get("target", ""),
                          prof_opts.get("scope"), relaunch)
        try:
            health = readiness_mod.system_health(core_config)
        except Exception:  # noqa: BLE001
            health = {}
        estimate = _initial_estimate(workflow, prefill.get("target", ""), {
            **(prefill.get("options", {}) or {}), "profile": sel_profile})
        if bad_link:
            estimate["problem"] = {"field": "target", "text": "The address in the link is not "
                                   "valid. Enter the target yourself."}
        return render("scan.html", request, nav_active="scan", workflows=wfs,
                      workflow=workflow, prefill=prefill, active=active_run(),
                      option_groups=launcher.workflow_option_groups(core_config, workflow),
                      module_required=launcher.module_required(core_config, workflow),
                      iface_choices=iface_choices,
                      wifi=launcher.wifi_view(core_config, workflow),
                      profiles=PROFILES, profile=sel_profile, enrichment=enrichment,
                      all_categories=sorted(ALL_CATEGORIES),
                      category_help=CATEGORY_HELP,
                      nse_category_meta=nse_category_meta_public(),
                      profile_presets_json=json.dumps(profile_presets_public()),
                      privileged=(bool(core_config.nmap_privileged) or os.geteuid() == 0),
                      scan_estimate=estimate,
                      discovery=_discovery_view(prof_opts.get("scope")),
                      goals=goals_mod.goals_public(core_config), selected_goal=selected_goal,
                      goal_workflows={g["key"]: g["workflow"] for g in goals_mod.goals_public(core_config)},
                      workflow_descriptions=launcher.workflow_descriptions(core_config),
                      configured_scope=list(core_config.scope or []),
                      needs_target=launcher.needs_target(core_config, workflow),
                      follow_ups=launcher.follow_ups(core_config, workflow),
                      module_titles=launcher.module_titles(core_config, workflow),
                      available_workflows=wfs, plan=launcher.plan_view(plan), health=health)

    def _scan_plan(goal: str, workflow: str, profile: str, target: str, typed="",
                   overrides: Optional[dict] = None):
        """Build the plan preview with the REAL readiness probe (L2). A goal with
        a not-yet-built workflow degrades gracefully to a workflow plan. `typed` is the
        scope field (a re-run has a list): left blank, the configured scope bounds the
        scan, else its target. `overrides`: the limits and categories of the follow-up
        checks, where they differ from the depth's."""
        probe = readiness_mod.readiness_probe(core_config)
        runs = goals_mod.GOALS[goal].workflow if goal in goals_mod.GOALS else workflow
        here = (target or "").strip()
        if not here and launcher.needs_target(core_config, runs):
            here = discovery_mod.default_subnet()
        if isinstance(typed, (list, tuple)):
            typed = " ".join(map(str, typed))
        scope = re.findall(r"[^,\s]+", str(typed or "")) or list(core_config.scope or []) \
            or ([here] if here else [])
        if goal in goals_mod.GOALS:
            return goals_mod.resolve_plan(core_config, goal, profile=profile, target=target,
                                          scope=scope, readiness=probe, overrides=overrides)
        return goals_mod.workflow_plan(core_config, workflow, profile=profile, target=target,
                                       scope=scope, readiness=probe, overrides=overrides)

    def _initial_estimate(workflow: str, target: str, options: dict = None) -> dict:
        """Whole-scan estimate for the first page render. Seeded with the selected
        profile (+ any prefilled options) so the DERIVED recon state (-sV / -O /
        technique / ports) reflects the chosen goal/depth on the FIRST render — not
        only after the first form change. The client re-estimates on every change.

        `problem` says why this scan would be refused, while the form can still be
        corrected. May look up names, so never call it on the event loop."""
        problem = None
        try:
            target = resolve_target(workflow, orchestrator.validate_target(target),
                                    options or {}, quiet=True)
        except ValueError as e:
            problem = launcher.refusal(e)
        try:
            est = launcher.global_estimate(core_config, workflow, options or {},
                                           target or "")
        except Exception:  # noqa: BLE001 — the estimate must never break the page
            est = {"category": "moderate", "drivers": [], "intrusive": False}
        live = radio_now()
        if live["running"]:
            here = link.here() if launcher.needs_target(core_config, workflow) else None
            est["notes"] = [*est.get("notes", ()),
                            *radio_shown.before_scan(radio_shown.walking(live), here)]
        return {**est, "problem": problem}

    @app.post("/api/scan/estimate")
    async def api_scan_estimate(request: Request):
        """Live, honest scope estimate for the current options (categories +
        drivers, never fake minutes). Read-only; routes through the same option
        parsing as a launch so what you see is what will run."""
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        form = await _parse_form(request)
        workflow = form.get("workflow", "")
        if workflow not in load_workflows(core_config):
            return JSONResponse({"error": "unknown workflow"}, status_code=404)
        try:
            options = launcher.parse_options(core_config, workflow, form)
        except ValueError as e:
            return JSONResponse({"error": str(e), "problem": launcher.refusal(e, form)},
                                status_code=400)
        return JSONResponse(await run_in_threadpool(_initial_estimate, workflow,
                                                    form.get("target", ""), options))

    @app.get("/api/scan/this-network")
    def api_this_network(request: Request):
        """L4 'this network' preset: the private network(s) the appliance is plugged into,
        the separate lab port's where there is one (core.scope.this_network).
        Read-only; the launcher fills the scope field from it."""
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        from core import scope as scope_mod
        try:
            nets = scope_mod.this_network(core_config)
        except Exception:  # noqa: BLE001
            nets = []
        return JSONResponse({"scope": nets})

    @app.post("/api/scan/plan")
    async def api_scan_plan(request: Request):
        """Live L1/L3 plan preview + L2 health for the launcher as the goal,
        depth or target changes. Read-only; routes through the SAME resolver +
        readiness probe a launch will use, so the preview is honest."""
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        form = await _parse_form(request)
        goal = form.get("goal", "")
        workflow = form.get("workflow", "")
        profile = form.get("profile", "") or ""
        target = form.get("target", "")
        if goal and goal not in goals_mod.GOALS:
            return JSONResponse({"error": "unknown goal"}, status_code=404)
        if not goal and workflow not in load_workflows(core_config):
            return JSONResponse({"error": "unknown workflow"}, status_code=404)
        try:
            overrides = launcher.parse_enrichment(form)
        except ValueError:                  # the estimate on the same page says what is wrong
            overrides = {}
        try:
            plan = _scan_plan(goal, workflow, profile, target, form.get("scope", ""), overrides)
        except Exception:  # noqa: BLE001 — the preview must never 500
            return JSONResponse({"error": "could not resolve plan"}, status_code=400)
        try:
            health = readiness_mod.system_health(core_config)
        except Exception:  # noqa: BLE001
            health = {}
        return JSONResponse({"plan": launcher.plan_view(plan), "health": health})

    # --- smart target discovery ------------------------------------------
    def _discovery_view(scope=None) -> dict:
        """`scope`: what the page's scope field starts with; blank = the configured scope."""
        prefs = settings_mod.discovery_prefs(core_config)
        eff_mode, note = discovery_mod.effective_discovery_mode(
            prefs["mode"], core_config, iface_registry)
        free_mon = discovery_mod.pick_free_monitor_iface(core_config, iface_registry)
        busy_holder = ""
        if not free_mon:
            for c in discovery_mod.monitor_capable_ifaces(core_config, iface_registry):
                if c["busy"]:
                    busy_holder = c["holder"]
                    break
        try:
            subnet = discovery_mod.offered_subnet(_under_scope(scope))
        except ValueError:                     # a stored scope that is no longer accepted
            subnet = ""
        return {"configured_mode": prefs["mode"], "mode": eff_mode, "note": note,
                "seconds": prefs["seconds"], "wifi_available": bool(free_mon),
                "busy_holder": busy_holder, "subnet": subnet}

    def _under_scope(typed) -> Config:
        """The configuration with the scope typed on the scan page, as a launch reads it."""
        return launcher.config_from_options(core_config, {"scope": typed or ""})

    @app.post("/discover/wifi")
    async def discover_wifi_route(request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if dash_config.readonly:
            return JSONResponse({"ok": False, "error": "read-only mode"}, status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return JSONResponse({"ok": False, "error": "CSRF validation failed"},
                                status_code=403)
        seconds = form.get("seconds") or settings_mod.discovery_prefs(core_config)["seconds"]
        # airodump sweep blocks up to ~2 min; run it OFF the event loop so the live
        # SSE stream, health polls, and /scan/stop stay responsive during discovery.
        result = await run_in_threadpool(
            discovery_mod.discover_wifi, core_config, iface_registry, seconds)
        return JSONResponse(result, status_code=200 if result["ok"] else 409)

    @app.post("/discover/nmap")
    async def discover_nmap_route(request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if dash_config.readonly:
            return JSONResponse({"ok": False, "error": "read-only mode"}, status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return JSONResponse({"ok": False, "error": "CSRF validation failed"},
                                status_code=403)
        if active_run() is not None:           # it keeps the addresses of its hosts valid
            return JSONResponse({"ok": False, "error": "a scan is running. Devices that have "
                                 "left can look reachable until it has finished; try again "
                                 "then."}, status_code=409)
        seconds = form.get("seconds") or discovery_mod.HOST_SWEEP_SECONDS
        try:
            config = _under_scope(form.get("scope"))
        except ValueError as e:
            return JSONResponse({"ok": False, "error": str(e)}, status_code=400)
        # Host discovery blocks for up to half a minute; keep it off the event loop too.
        # The config carries the per-LAN host memory the real scans use.
        result = await run_in_threadpool(
            discovery_mod.discover_hosts, form.get("subnet", ""), seconds, config=config)
        return JSONResponse(result, status_code=200 if result["ok"] else 400)

    @app.get("/discover/targets")
    def discover_targets_route(request: Request):
        """Background-mode live target poll. In on-demand mode (or read-only, or
        with one adapter) it engages nothing and returns an empty list + note."""
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        prefs = settings_mod.discovery_prefs(core_config)
        eff_mode, note = discovery_mod.effective_discovery_mode(
            prefs["mode"], core_config, iface_registry)
        if eff_mode != "background" or dash_config.readonly:
            return JSONResponse({"mode": eff_mode, "note": note, "active": False,
                                 "targets": []})
        state = background_monitor.refresh(min(prefs["seconds"], 8))
        return JSONResponse({"mode": "background", "note": "", "active": state["active"],
                             "iface": state.get("iface", ""), "targets": state["targets"]})

    # --- run management ---------------------------------------------------
    @app.post("/run/{run_id}/delete")
    async def delete_run_route(run_id: str, request: Request):
        if not current_user(request):
            return login_redirect()
        if dash_config.readonly:
            return HTMLResponse("Read-only mode: deletion is disabled.", status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        if run_id in being_written():
            return error_page(request, 409, "Scan still running",
                              "That run is still being written. Stop it first, then "
                              "delete it.")
        try:
            removed = manage.delete_run(core_config, run_id)
        except ValueError as e:
            return HTMLResponse(f"Invalid run id: {escape(str(e))}", status_code=400)
        log.info("run %s deleted by user=%s (%s)", run_id, current_user(request),
                 "removed" if removed else "nothing there")
        assets_mod.invalidate(assets_cache)
        return RedirectResponse(f"/runs?deleted={int(removed)}&failed={int(not removed)}",
                                status_code=303)

    @app.post("/runs/delete")
    async def bulk_delete_route(request: Request):
        if not current_user(request):
            return login_redirect()
        if dash_config.readonly:
            return HTMLResponse("Read-only mode: deletion is disabled.", status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        ids = [x for x in (form.get("run_ids", "").split(",")) if x]
        deleted, failed, errors = manage.bulk_delete(core_config, ids, protect=being_written())
        for msg in errors:
            log.warning("bulk delete: %s", msg)
        assets_mod.invalidate(assets_cache)
        return RedirectResponse(f"/runs?deleted={deleted}&failed={failed}", status_code=303)

    @app.post("/run/{run_id}/rename")
    async def rename_run_route(run_id: str, request: Request):
        if not current_user(request):
            return login_redirect()
        if dash_config.readonly:
            return HTMLResponse("Read-only mode: editing is disabled.", status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        try:
            manage.save_meta(core_config, run_id, name=form.get("name", ""),
                             tags=form.get("tags", ""))
        except ValueError as e:
            return HTMLResponse(f"Invalid run id: {escape(str(e))}", status_code=400)
        return RedirectResponse("/runs", status_code=303)

    # --- ESP wireless sensor panel ---------------------------------------
    @app.get("/esp")
    def esp_page(request: Request):
        if not current_user(request):
            return login_redirect()
        wfs = load_workflows(core_config)
        return render("esp.html", request, nav_active="esp",
                      esp=esp_mod.esp_panel(core_config, app.state.esp_bridge, radio_now(),
                                            getattr(app.state.radio, "home", None)),
                      radio_on=radio_now()["running"], warmth=radio_shown.warmth(radio_now()),
                      can_run=("esp_monitor" in wfs) and not dash_config.readonly,
                      active=active_run())

    # --- ESP live control (E3): console + SSE stream + spectrum chart -----
    @app.get("/esp/control")
    def esp_control_page(request: Request):
        if not current_user(request):
            return login_redirect()
        bridge = app.state.esp_bridge
        enabled = esp_bridge_effective_enabled(core_config)
        alive = enabled and bridge.is_alive()
        seed = {
            "status": bridge.latest_status(),
            "status_result": bridge.latest_result("status_result"),
            "scan_result": bridge.latest_result("scan_result"),
            # server-built ACTIVE MODE panel seed; the page JS applies the same
            # per-field merge (esp_control.merge_panel) to live frames.
            "panel": esp_control_mod.scanner_panel(bridge.latest_result("status_result")),
            "alive": alive,
            "warmth": radio_shown.warmth(radio_now()),
        }
        # Always render the full page; the toggle reflects `bridge_enabled` and the
        # command controls are live only when the bridge is on (never a dead end).
        return render("esp_control.html", request, nav_active="esp",
                      bridge_enabled=enabled, alive=alive, seed=seed,
                      commands=esp_control_mod.COMMANDS, modes=esp_control_mod.MODES,
                      radio_on=radio_now()["running"])

    @app.post("/esp/bridge")
    async def esp_bridge_toggle(request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if dash_config.readonly:
            return JSONResponse({"ok": False, "error": "read-only mode"}, status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return JSONResponse({"ok": False, "error": "CSRF validation failed"},
                                status_code=403)
        raw = str(form.get("enabled", "")).strip().lower()
        want = raw in ("1", "true", "yes", "on")
        set_esp_bridge_override(want, config=core_config)   # persists across restarts
        bridge = app.state.esp_bridge
        if want:
            bridge.start()                 # re-claims the port (idempotent)
        else:
            bridge.stop()                  # releases the claim + closes the port
        log.info("esp bridge toggle user=%s enabled=%s", current_user(request), want)
        return JSONResponse({"ok": True, "enabled": want, "alive": bridge.is_alive()})

    @app.post("/esp/command")
    async def esp_command_route(request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if dash_config.readonly:
            return JSONResponse({"ok": False, "error": "read-only mode"}, status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return JSONResponse({"ok": False, "error": "CSRF validation failed"},
                                status_code=403)
        cmd = esp_control_mod.sanitize_command(form.get("cmd", ""))
        if not cmd:
            return JSONResponse({"ok": False, "error": "empty command"}, status_code=400)
        if len(cmd) > esp_control_mod.ESP_CMD_MAX_LEN:
            return JSONResponse(
                {"ok": False,
                 "error": f"command too long (max {esp_control_mod.ESP_CMD_MAX_LEN})"},
                status_code=400)
        # The control page asks for `status` after every acknowledgement, including
        # that of its own `status`. Answer a repeat from the state already on the
        # page unless something was changed in between, and keep the polling out of
        # the log, where it used to push the security lines out within minutes.
        is_poll = cmd.lower() == "status"
        now = time.monotonic()
        if is_poll and esp_poll["last_cmd"] == "status" and now - esp_poll["at"] < 1.0:
            return JSONResponse({"ok": True, "sent": cmd, "cached": True, "reason": None})
        ok = app.state.esp_bridge.send_command(cmd)
        esp_poll.update(at=now if ok else 0.0, last_cmd="status" if is_poll else cmd)
        log.log(logging.DEBUG if is_poll else logging.INFO,
                "esp command user=%s cmd=%r ok=%s", current_user(request), cmd, ok)
        return JSONResponse({"ok": ok, "sent": cmd,
                             "reason": None if ok else "ESP serial port not open"})

    @app.get("/esp/command/catalog")
    def esp_catalog_route(request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        cat = esp_control_mod.catalog_from_logs(app.state.esp_bridge.recent_logs())
        return JSONResponse(cat)

    @app.get("/esp/stream")
    async def esp_stream_route(request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        headers = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}

        def judge(frame: dict) -> tuple:
            return radio_shown.raw(radio_now(), [frame], app.state.radio.home)[0]

        return StreamingResponse(
            _relay(request, esp_control_mod.esp_stream_events(
                app.state.esp_bridge, said=judge if app.state.radio is not None else None,
                warmth=lambda: radio_shown.warmth(radio_now()))),
            media_type="text/event-stream", headers=headers)

    # --- the radio features (dashboard/radio.py, core/radio) ----------------
    @app.get("/radio")
    def radio_page(request: Request):
        if not current_user(request):
            return login_redirect()
        live = radio_now()
        return render("radio.html", request, nav_active="radio", live=live,
                      warmth=radio_shown.warmth(live),
                      sections=radio_mod.sections(live))

    @app.get("/radar")
    def radar_page(request: Request):
        """The movement radar, with the whole window for itself."""
        if not current_user(request):
            return login_redirect()
        live = radio_now()
        live["parts"] = {k: v for k, v in live["parts"].items() if k == "motion"}
        return _packed(request, render(
            "radar.html", request, nav_active="radar", live=live, about=ABOUT["motion"], exact=motion_sure,
            curve=motion_sure.CURVE, ears_guide=motion_ear_words.GUIDE, v=radio_mod.view_of(live, "motion"),
            scripts=radio_mod.RADAR), store=True)          # 130 KB with all that its drawers can show

    @app.get("/api/radio")
    def radio_api(request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return JSONResponse(radio_now())

    def _packed(request: Request, resp: Response, store: bool = False) -> Response:
        """Ten minutes of looks are 600 KB of text, and a fifth of that when packed. ``store``: a browser may
        keep it, as it may keep any page."""
        if "gzip" in request.headers.get("accept-encoding", ""):
            resp.body = gzip.compress(resp.body, 1)
            resp.headers["Content-Encoding"] = "gzip"
            resp.headers["Content-Length"] = str(len(resp.body))
        resp.headers["Vary"] = "Accept-Encoding"
        if not store:
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def _no_recording(request: Request) -> HTMLResponse:
        return error_page(request, 404, "No such recording",
                          "It is not there (any more). All that there are stand on the page Radio, "
                          "below the live picture.")

    def _reader(rec: Optional[dict]):
        """The module that knows this kind of recording: the two bands hold different things."""
        return radio_recording_five if rec and rec["band"] == "5" else radio_recording

    # Sync routes: reading and drawing ten minutes takes some hundred milliseconds, on a worker.
    @app.get("/radio/recording/{rec_id}")
    def recording_page(rec_id: str, request: Request):
        if not current_user(request):
            return login_redirect()
        against = request.query_params.get("against", "")[:60]
        for reader in (radio_recording, radio_recording_five):         # it knows its own kind
            shown = reader.page(core_config, rec_id, against)
            if shown is not None:
                return _packed(request, render(reader.PAGE, request, nav_active="radio", **shown))
        return _no_recording(request)

    @app.get("/api/radio/recording/{rec_id}")
    def recording_api(rec_id: str, request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        rec = air_record.load(core_config, rec_id)
        if rec is None:
            return JSONResponse({"error": "not found"}, status_code=404)
        return _packed(request, JSONResponse(
            {"recording": rec, "study": air_record.study_of(core_config, rec_id)}))

    @app.get("/api/radio/recording/{rec_id}/against/{other_id}")
    def recording_against(rec_id: str, other_id: str, request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        rec = air_record.load(core_config, rec_id)
        found = rec and _reader(rec).compared(core_config, rec, other_id)
        return JSONResponse(found or {"error": "not found"}, status_code=200 if found else 404)

    @app.get("/radio/recording/{rec_id}/{file}")
    def recording_download(rec_id: str, file: str, request: Request):
        """``?show``: the picture inside of the page, for browsers without JavaScript."""
        if not current_user(request):
            return login_redirect()
        rec = air_record.load(core_config, rec_id) if file in radio_recording.TYPES else None
        found = air_record.study_of(core_config, rec_id) if rec else None
        if rec is None or file == "study.html" and found is None:
            return _no_recording(request)
        reader = _reader(rec)
        if file == "looks.csv":
            body = reader.spreadsheet(rec, found)
        elif file == "picture.png":
            body = [reader.picture(rec, found)]
            if not body[0]:
                return error_page(request, 503, "No picture", "The box has no library to draw "
                                  "with: sudo apt install python3-pil. The page of the "
                                  "recording and the other downloads work without it.")
        elif file == "recording.json":
            body = [reader.everything(rec, found)]
        else:
            body = [env.get_template(reader.FILE).render(
                **reader.study_page(rec, found)).encode()]
        how = "inline" if file == "picture.png" and "show" in request.query_params \
            else "attachment"
        name = radio_recording.file_name(rec_id, file)
        return StreamingResponse(body, media_type=radio_recording.TYPES[file], headers={
            "Cache-Control": "no-store",
            "Content-Disposition": f'{how}; filename="{name}"'})

    # --- what the movement radar has noted (dashboard/radar_record.py) ------
    # A read-only dashboard is often on a wall: it tells nobody whether something moved at home.
    # Sync routes, as above: a week or a long record takes a worker some hundred milliseconds.
    def _radar_refused(request: Request) -> Optional[Response]:
        api = request.url.path.startswith("/api/")
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401) if api \
                else login_redirect()
        if dash_config.readonly:
            words = "A read-only dashboard does not show what the movement radar has noted."
            return JSONResponse({"error": words}, status_code=403) if api \
                else error_page(request, 403, "Not shown here", words)
        return None

    def _no_record(request: Request) -> HTMLResponse:
        return error_page(request, 404, "No such record", "It is not there (any more). All that "
                          "there are stand on the page Radar, below the picture.")

    def _as_file(body, file: str, name: str) -> StreamingResponse:
        return StreamingResponse(body, media_type=radar_record.TYPES[file], headers={
            "Cache-Control": "no-store",
            "Content-Disposition": f'attachment; filename="{name}"'})

    @app.get("/api/radar/log")
    def radar_log(request: Request):
        refused = _radar_refused(request)
        if refused:
            return refused
        span = radar_record.span(request.query_params)
        if span is None:
            return JSONResponse({"error": "from and to: seconds, at most 31 days"},
                                status_code=400)
        return _packed(request, JSONResponse(
            radar_record.log(core_config, *span, request.query_params.get("slots"))))

    @app.get("/api/radar/rooms")
    def radar_rooms(request: Request):
        """In which rooms something moved in the last hour, for the page's list of rooms."""
        return _radar_refused(request) or _packed(request, JSONResponse(radar_record.rooms(core_config)))

    @app.get("/radar/log/events.csv")
    def radar_log_events(request: Request):
        refused = _radar_refused(request)
        if refused:
            return refused
        span = radar_record.span(request.query_params)
        if span is None:
            return error_page(request, 400, "No such time",
                              "Choose a beginning and an end, at most 31 days apart.")
        return _as_file(radar_record.happened(core_config, *span), "events.csv",
                        radar_record.file_name(span[0], "events.csv"))

    @app.get("/radar/record/{rec_id}")
    def radar_record_page(rec_id: str, request: Request):
        refused = _radar_refused(request)
        if refused:
            return refused
        about = motion_book.shown(core_config, rec_id)
        if about is None:
            return _no_record(request)
        return render("radar_record.html", request, nav_active="radar", about=about,
                      home=radio_mod.home_of(app.state.radio))

    @app.get("/api/radar/record/{rec_id}")
    def radar_record_api(rec_id: str, request: Request):
        refused = _radar_refused(request)
        if refused:
            return refused
        part = radar_record.hour(core_config, rec_id, request.query_params.get("from"))
        if part is None:
            return JSONResponse({"error": "not found"}, status_code=404)
        return _packed(request, JSONResponse(part))

    @app.get("/radar/record/{rec_id}/{file}")
    def radar_record_download(rec_id: str, file: str, request: Request):
        refused = _radar_refused(request)
        if refused:
            return refused
        rec = motion_book.load(core_config, rec_id) if file in radar_record.TYPES else None
        if rec is None:
            return _no_record(request)
        return _as_file(radar_record.download(core_config, rec, file), file,
                        radar_record.file_name(rec["from"], file, rec["zone"]))

    @app.get("/api/radio/stream")
    async def radio_stream(request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        look = request.query_params.get("look", "")[:200].split(",")
        return StreamingResponse(_relay(
            request, radio_mod.stream(app.state.radio, look, dash_config.readonly,
                                      request.query_params.get("only", "")[:20])),
                                 media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.post("/api/radio/{key}/{verb}")
    async def radio_ask(request: Request, key: str, verb: str):
        user = current_user(request)
        if not user:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if dash_config.readonly:
            return JSONResponse({"ok": False, "words": "This dashboard is read-only."},
                                status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return JSONResponse({"ok": False, "words": "Reload the page and try again."},
                                status_code=403)
        try:
            args = json.loads(form.get("args") or "{}") \
                if len(form.get("args") or "") <= radio_mod.ARGS_MAX else None
        except ValueError:
            args = None
        if not isinstance(args, dict):
            return JSONResponse({"ok": False, "words": "That request was damaged."},
                                status_code=400)
        quiet = key == "motion" and verb in ("heading", "inside", "past",      # by itself, often
                                             "record_flush", "plan", "plan_put")
        if quiet and verb == "heading":        # whose phone it is says the connection, not the page
            args["ip"] = "" if request.scope.get(FORWARDED) else _address(request)
        said = await asyncio.to_thread(radio_mod.ask, app.state.radio, key, verb, args,
                                       f"dashboard {user}")
        if not quiet:
            log.info("radio user=%s %s %s ok=%s", user, key[:20], verb[:20], said.ok)
        return JSONResponse({"ok": said.ok, "words": said.words, "data": said.data})

    # --- the Tripwire (dashboard/tripwire.py, core/tripwire) ----------------
    def _tripwire(request: Request, name: str, said: Optional[dict] = None):
        resp = render(name, request, nav_active="tripwire", v=tripwire_mod.page(core_config),
                      said=said)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/tripwire")
    def tripwire_page(request: Request):
        return _tripwire(request, "tripwire.html") if current_user(request) else login_redirect()

    @app.get("/api/tripwire/page")
    def tripwire_part(request: Request):
        """What changes on the page, as HTML: its script puts it in place of what it shows."""
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return _tripwire(request, "_tripwire.html")

    @app.get("/api/tripwire/news")
    async def tripwire_news(request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)

        async def frames():
            async for mark in tripwire_mod.news(core_config):
                yield sse("news", mark) if mark else ": here\n\n"
        return StreamingResponse(_relay(request, frames()), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.post("/api/tripwire/{verb}")
    async def tripwire_ask(request: Request, verb: str):
        """A button. The page's script asks for JSON; a browser without JavaScript gets the page."""
        user, as_json = current_user(request), "json" in request.headers.get("accept", "")
        if not user:
            return JSONResponse({"error": "unauthorized"}, status_code=401) if as_json \
                else login_redirect()
        form, code = await _parse_form(request), 200
        if dash_config.readonly:
            said, code = {"ok": False, "words": "This dashboard is read-only."}, 403
        elif not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            said, code = {"ok": False, "words": "Reload the page and try again."}, 403
        else:
            said = await asyncio.to_thread(tripwire_mod.ask, core_config, verb, form)
            log.info("tripwire user=%s %s ok=%s", user, verb[:20], said["ok"])
        if as_json:
            return JSONResponse(said, status_code=code)
        resp = await asyncio.to_thread(_tripwire, request, "tripwire.html", said)
        resp.status_code = code
        return resp

    # --- interfaces (read-only live panel + mode-assignment control) ------
    def _render_interfaces(request: Request, notice=None, notice_err=False):
        mgmt = mgmt_mod.load_mgmt_ap(core_config)
        return render("interfaces.html", request, nav_active="interfaces",
                      hotspot=mgmt["mgmt_ap_ssid"] if mgmt["mgmt_ap_enabled"] else "",
                      panel=interfaces_mod.interfaces_panel(core_config, iface_registry),
                      iface_choices=interfaces_mod.monitor_interface_choices(
                          core_config, iface_registry),
                      esp=esp_mod.esp_panel(core_config),
                      notice=notice, notice_err=notice_err)

    @app.get("/interfaces")
    def interfaces_page(request: Request):
        if not current_user(request):
            return login_redirect()
        return _render_interfaces(request)

    @app.get("/api/wifi")
    def api_wifi(request: Request):
        """The box's Wi-Fi network, those in reach and how the last change went. Never scans."""
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        # "clock": a phone's own clock may be wrong, and the page says how long ago things were.
        # "beside": the visitor is in the very network that the box would leave.
        state = wifi_choice.state()
        return JSONResponse({**state, "clock": round(time.time()),
                             "beside": lan_mod.beside(request.scope.get("server"),
                                                      state.get("iface", ""))},
                            headers={"Cache-Control": "no-store"})

    @app.post("/api/wifi/{verb}")
    async def api_wifi_ask(request: Request, verb: str):
        """Look for networks, or connect the box to one. The root service does it."""
        user = current_user(request)
        if not user:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if dash_config.readonly:
            return JSONResponse({"ok": False, "error": "This dashboard is read-only."},
                                status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return JSONResponse({"ok": False, "error": "Reload the page and try again."},
                                status_code=403)
        if verb == "look":
            said = await asyncio.to_thread(wifi_choice.look)
        elif verb == "use":
            said = await asyncio.to_thread(
                wifi_choice.use, form.get("uuid", ""), ssid=form.get("ssid", ""),
                password=form.get("password", ""), hidden=ticked(form, "hidden"),
                stay=ticked(form, "stay"))
        else:
            return JSONResponse({"ok": False, "error": "not found"}, status_code=404)
        log.info("wifi user=%s %s ok=%s", user, verb, said["ok"])
        return JSONResponse(said)

    @app.post("/interfaces/mode")
    async def interfaces_set_mode(request: Request):
        """Set an interface to monitor/managed. Gated by the central safety
        check (refuses default-route/SSH + busy) so we never touch an interface
        that is mid-task or the Pi's own uplink."""
        if not current_user(request):
            return login_redirect()
        if dash_config.readonly:
            return HTMLResponse("Read-only mode: interface changes are disabled.",
                                status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        iface = (form.get("iface", "") or "").strip()
        mode = (form.get("mode", "") or "").strip()
        if not re.match(r"^[A-Za-z0-9._:-]{1,32}$", iface):
            return _render_interfaces(request, notice="Invalid interface name.",
                                      notice_err=True)
        if mode not in ("monitor", "managed"):
            return _render_interfaces(request, notice="Invalid mode.", notice_err=True)
        # Central safety gate: refuse default-route/SSH and any busy interface.
        ok, reason = interface_safety_check(iface, run_id="interfaces-mode-set",
                                            reg=iface_registry)
        if not ok:
            return _render_interfaces(request, notice=f"Refused: {reason}",
                                      notice_err=True)
        # Briefly reserve it so a scan can't grab it mid-switch, then release.
        claimed, busy = iface_registry.claim(iface, "interfaces-mode-set", mode,
                                             label="Interface mode change")
        if not claimed:
            return _render_interfaces(request, notice=f"Refused: {busy}",
                                      notice_err=True)
        try:
            done, msg = interfaces_mod.set_interface_mode(iface, mode)
        finally:
            iface_registry.release(iface, "interfaces-mode-set")
        log.info("interface mode-set user=%s iface=%s mode=%s ok=%s",
                 current_user(request), iface, mode, done)
        return _render_interfaces(request, notice=msg, notice_err=not done)

    @app.post("/interfaces/release")
    async def interfaces_force_release(request: Request):
        """Force-free a stuck interface reservation without restarting the
        dashboard (operator override). Confirmed in the UI; logged."""
        if not current_user(request):
            return login_redirect()
        if dash_config.readonly:
            return HTMLResponse("Read-only mode: interface changes are disabled.",
                                status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        iface = (form.get("iface", "") or "").strip()
        if not re.match(r"^[A-Za-z0-9._:-]{1,32}$", iface):
            return _render_interfaces(request, notice="Invalid interface name.",
                                      notice_err=True)
        holder = iface_registry.holder_label(iface)
        if interfaces_mod.is_lent(iface_registry.reservations().get(iface)):
            # Freeing the name would not end the listening: a scan could take the adapter, and
            # the feature would put it back to normal in the middle of that scan.
            return _render_interfaces(
                request, notice_err=True, notice=f"{holder} gives it back by itself. Stop it on "
                                                 "the page Radio.")
        freed = iface_registry.release(iface)            # forced (any owner)
        log.warning("FORCE-RELEASE user=%s iface=%s holder=%r freed=%s",
                    current_user(request), iface, holder, freed)
        msg = (f"Released {iface}" + (f" (was held by {holder})" if holder else "")
               if freed else f"{iface} had no active reservation")
        return _render_interfaces(request, notice=msg, notice_err=not freed)

    # --- web terminal (RCE; off by default, trusted networks only) --------
    def _terminal_denied_reason() -> Optional[str]:
        if not dash_config.shell_enabled:
            return ("The web terminal is disabled. It grants a full shell and must "
                    "only be used on a trusted, non-public network. Enable it "
                    "deliberately with SENTINEL_DASH_SHELL=1 and restart.")
        if dash_config.readonly:
            return "The web terminal is disabled in read-only mode."
        return None

    def _terminal_unlocked_user(request: Request) -> Optional[str]:
        """The user a valid, unexpired terminal-unlock cookie belongs to, else
        None. The unlock is separate from the login session and short-lived."""
        tok = request.cookies.get(TERM_COOKIE)
        return read_terminal_token(tok, dash_config.secret) if tok else None

    def _terminal_unlocked(request: Request) -> bool:
        u = current_user(request)
        return bool(u) and _terminal_unlocked_user(request) == u

    @app.get("/terminal")
    def terminal_page(request: Request):
        if not current_user(request):
            return login_redirect()
        reason = _terminal_denied_reason()
        if reason:
            return render("terminal.html", request, nav_active="terminal",
                          mode="disabled", disabled=True, disabled_reason=reason)
        if not dash_config.terminal_password_set:
            mode = "setup"                            # first use: set a terminal password
        elif not _terminal_unlocked(request):
            mode = "locked"                           # password set, not yet unlocked
        else:
            mode = "open"
        notes = {"short": "Terminal password must be at least 8 characters.",
                 "mismatch": "The passwords do not match.",
                 "bad": "Incorrect terminal password.",
                 "locked": "Too many wrong terminal passwords — locked briefly.",
                 "csrf": "Invalid request (CSRF). Try again."}
        return render("terminal.html", request, nav_active="terminal", mode=mode,
                      disabled=False, disabled_reason="",
                      term_error=notes.get(request.query_params.get("e", "")),
                      term_minutes=TERMINAL_MAX_AGE // 60)

    @app.post("/terminal/unlock")
    async def terminal_unlock(request: Request):
        if not current_user(request):
            return login_redirect()
        reason = _terminal_denied_reason()
        if reason:
            return RedirectResponse("/terminal", status_code=303)
        user = current_user(request)
        ip = request.client.host if request.client else "?"
        tkey = f"{ip}#term"                           # own lockout bucket, separate from login
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return RedirectResponse("/terminal?e=csrf", status_code=303)
        if limiter.blocked(tkey):
            return RedirectResponse("/terminal?e=locked", status_code=303)
        if not dash_config.terminal_password_set:
            # first-use setup: choose the terminal password
            new = form.get("new", "")
            if len(new) < 8:
                return RedirectResponse("/terminal?e=short", status_code=303)
            if new != form.get("confirm", ""):
                return RedirectResponse("/terminal?e=mismatch", status_code=303)
            dash_config.terminal_password_hash = hash_password(new)
            save_dash_config(dash_config)
            log.warning("TERMINAL password set user=%s ip=%s", user, ip)
        else:
            if not verify_password(form.get("password", ""), dash_config.terminal_password_hash):
                limiter.record_failure(tkey)
                log.warning("TERMINAL unlock FAILED user=%s ip=%s", user, ip)
                return RedirectResponse("/terminal?e=bad", status_code=303)
        limiter.reset(tkey)
        log.warning("TERMINAL unlocked user=%s ip=%s (shell armed for %d min)",
                    user, ip, TERMINAL_MAX_AGE // 60)
        resp = RedirectResponse("/terminal", status_code=303)
        resp.set_cookie(TERM_COOKIE, make_terminal_token(user, dash_config.secret),
                        httponly=True, samesite="strict", max_age=TERMINAL_MAX_AGE)
        return resp

    @app.post("/terminal/lock")
    async def terminal_lock(request: Request):
        if not current_user(request):
            return login_redirect()
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return RedirectResponse("/terminal", status_code=303)
        resp = RedirectResponse("/terminal", status_code=303)
        resp.delete_cookie(TERM_COOKIE)
        return resp

    @app.websocket("/ws/terminal")
    async def ws_terminal(ws: WebSocket):
        # Authenticate from the signed session cookie BEFORE accepting, and honor
        # the same gates as the page (enabled + not read-only), PLUS a valid
        # short-lived terminal-unlock cookie bound to the same user.
        user = current_user(ws)
        term_tok = ws.cookies.get(TERM_COOKIE)
        term_user = read_terminal_token(term_tok, dash_config.secret) if term_tok else None
        if (not user or not dash_config.shell_enabled or dash_config.readonly
                or not dash_config.terminal_password_set or term_user != user):
            await ws.close(code=1008)                 # policy violation / not unlocked
            return
        await ws.accept()
        client_ip = ws.client.host if ws.client else "?"
        log.warning("TERMINAL session OPEN user=%s ip=%s (full shell granted)",
                    user, client_ip)
        loop = asyncio.get_event_loop()
        sess = terminal_mod.PtySession(cwd=str(core_config.root))
        stop = threading.Event()

        def pump() -> None:
            while not stop.is_set() and sess.alive():
                data = sess.read(0.1)
                if not data:
                    continue
                fut = asyncio.run_coroutine_threadsafe(
                    ws.send_text(data.decode("utf-8", "replace")), loop)
                try:
                    fut.result(timeout=5)
                except Exception:  # noqa: BLE001 — client gone / closing
                    break
            stop.set()
            asyncio.run_coroutine_threadsafe(_close_quietly(ws), loop)

        reader = threading.Thread(target=pump, name="terminal-pump", daemon=True)
        reader.start()
        try:
            while True:
                msg = await ws.receive_text()
                try:
                    obj = json.loads(msg)
                except (ValueError, TypeError):
                    continue
                kind = obj.get("type")
                if kind == "input":
                    sess.write(str(obj.get("data", "")).encode("utf-8"))
                elif kind == "resize":
                    sess.resize(obj.get("rows", 24), obj.get("cols", 80))
        except WebSocketDisconnect:
            pass
        except Exception as e:  # noqa: BLE001
            log.info("terminal ws error: %s", e)
        finally:
            stop.set()
            sess.close()
            log.warning("TERMINAL session CLOSE user=%s ip=%s", user, client_ip)

    # --- repairs ----------------------------------------------------------
    repairs = repairs_mod.register(app, core_config, repairs_mod.Around(
        readonly=lambda: dash_config.readonly, user=current_user, login=login_redirect,
        render=render, form=_parse_form,
        form_ok=lambda request, form: csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")),
        refuse=lambda *a: error_page(*a), active=active_run, resolve=resolve_target,
        begin=_begin_run, scan=lambda workflow, target, run_config, *rest: _scan(
            workflow, target, run_config, run_state, *rest)))

    # --- assets inventory -------------------------------------------------
    def follow_key(moves: dict) -> None:
        """A device that was known by its network address has a hardware address now. All that a person has said of
        it goes along with its name and its place: what it is one device with, where it stands on the plan, and
        in the movement radar whether it counts and is asked more often."""
        device_bonds.move(core_config, moves)
        for old, new in moves.items():
            floor_plan.key_moved(core_config, old, new)
        if app.state.radio is not None:
            app.state.radio.tell("motion", "entries_moved", moves)

    def known_here(inv: dict) -> dict:
        """What no scan can tell: which addresses are the appliance's own, and what the
        owner calls a device."""
        if dash_config.readonly:
            names = device_names.follow(device_names.load(core_config), inv["moved"])
            stands = device_names.follow(places.places(core_config), inv["moved"])
        else:
            names = device_names.move(core_config, inv["moved"])
            stands = places.move(core_config, inv["moved"])
            if inv["moved"]:
                follow_key(inv["moved"])
        live, engine = radio_now(), app.state.radio
        return {"current_ips": sorted(scope_mod.local_ips()),
                "own_macs": interfaces_mod.own_macs(), "names": names, "stands": stands,
                "heard": radio_shown.on_air(live),
                "own_points": tuple(engine.home.points) if live["running"] else ()}

    @app.get("/assets")
    def assets_page(request: Request):
        if not current_user(request):
            return login_redirect()
        view = request.query_params.get("view")
        inv = assets_mod.inventory(core_config, assets_cache)
        return render("assets.html", request, nav_active="assets",
                      view=view if view in ("wifi", "sensors") else "devices",
                      **asset_view.page(inv, **known_here(inv)))

    @app.post("/assets/name")
    async def asset_name(request: Request):
        if not current_user(request):
            return login_redirect()
        if dash_config.readonly:
            return HTMLResponse("Read-only mode: editing is disabled.", status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        row = assets_mod.find(assets_mod.inventory(core_config, assets_cache), form.get("key", ""))
        if row is None or row["kind"] != "host":
            return error_page(request, 404, "Asset not found", "No saved scan has seen this device.")
        try:
            device_names.save(core_config, row["key"], form.get("name", ""))
        except (OSError, ValueError) as e:
            return error_page(request, 500, "Name not saved", str(e))
        return RedirectResponse(row["href"], status_code=303)

    @app.post("/assets/place")
    async def asset_place(request: Request):
        """Where the owner found a device."""
        if not current_user(request):
            return login_redirect()
        if dash_config.readonly:
            return HTMLResponse("Read-only mode: editing is disabled.", status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        row = assets_mod.find(assets_mod.inventory(core_config, assets_cache), form.get("key", ""))
        if row is None or row["kind"] != "host":
            return error_page(request, 404, "Asset not found", "No saved scan has seen this device.")
        device = known_mod.known(core_config).by_key(row["key"])
        try:
            outpost_book.write_down(core_config, row["key"], form.get("place", ""), met=device.net if device else "")
        except (OSError, ValueError) as e:
            return error_page(request, 500, "Place not saved", str(e))
        return RedirectResponse(row["href"], status_code=303)

    @app.get("/assets/{key:path}")               # a sensor's key is a device path
    def asset_detail(key: str, request: Request):
        if not current_user(request):
            return login_redirect()
        inv = assets_mod.inventory(core_config, assets_cache)
        host = assets_mod.find(inv, key)
        if host is None:
            return error_page(request, 404, "Asset not found",
                              f"No saved scan has seen {key}.")
        shown, live = asset_view.detail(host, inv, **known_here(inv)), radio_now()
        dev = shown["dev"] or {}
        return render("asset_detail.html", request, nav_active="assets", host=host,
                      service_word=asset_view.service_word, rooms=places.offered(core_config),
                      can_place=core_config.radio_enabled or bool(dev.get("place")),
                      written=doors_words.day(dev["place_at"]) if dev.get("place_at") else "",
                      about=radio_shown.about(live, dev, dev.get("place", "")),
                      can_find=str(dev.get("key", "")).lower() in radio_shown.findable(live),
                      repairs=repairs.on_device(host["key"]), **shown)

    # --- schedule ---------------------------------------------------------
    @app.get("/schedule")
    def schedule_page(request: Request):
        if not current_user(request):
            return login_redirect()
        wfs = sorted(load_workflows(core_config).keys())
        offensive = {wf: scheduler.is_offensive(wf) for wf in wfs}
        sel = request.query_params.get("workflow")
        if sel not in wfs:
            sel = next((w for w in wfs if not offensive.get(w)), (wfs[0] if wfs else ""))
        return render("schedule.html", request, nav_active="schedule",
                      schedules=scheduler.list(), now_text=local_text(time.time()), walk=walk(),
                      save_problem=scheduler.save_problem,
                      workflows=wfs, offensive=offensive, depth=depth_for(core_config, sel),
                      workflow=sel, sel_offensive=offensive.get(sel, False),
                      descriptions=launcher.workflow_descriptions(core_config),
                      needs_target=launcher.needs_target(core_config, sel),
                      module_titles=launcher.module_titles(core_config, sel),
                      option_groups=launcher.workflow_option_groups(core_config, sel),
                      prefill={"target": "", "options": {}},
                      msg=request.query_params.get("msg"))

    @app.post("/schedule")
    async def schedule_create(request: Request):
        if not current_user(request):
            return login_redirect()
        if dash_config.readonly:
            return HTMLResponse("Read-only mode: scheduling is disabled.", status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        workflow = form.get("workflow", "")
        if workflow not in load_workflows(core_config):
            return HTMLResponse(f"Unknown workflow: {escape(workflow)}", status_code=404)
        try:
            options = launcher.parse_options(core_config, workflow, form)
            target = orchestrator.validate_target(form.get("target", ""))
            if target:            # refused now, not at every fire (blank: known only then)
                await run_in_threadpool(resolve_target, workflow, target, options)
            scheduler.create(workflow, target, options,
                             form.get("kind", "interval"),
                             every_hours=form.get("every_hours"), at=form.get("at"),
                             dow=form.get("dow"))
        except ValueError as e:
            return error_page(request, 400, "Cannot schedule",
                              f"That schedule was not saved: {str(e).rstrip('.')}. "
                              "Go back and adjust it.")
        except OSError as e:
            return error_page(request, 500, "Cannot schedule",
                              f"That schedule was not saved: {why_not_saved(e)}.")
        return RedirectResponse("/schedule?msg=created", status_code=303)

    @app.post("/schedule/{sched_id}/delete")
    async def schedule_delete(sched_id: str, request: Request):
        if not current_user(request):
            return login_redirect()
        if dash_config.readonly:
            return HTMLResponse("Read-only mode: scheduling is disabled.", status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        try:
            scheduler.delete(sched_id)
        except OSError as e:
            return error_page(request, 500, "Cannot delete",
                              f"That schedule was not deleted: {why_not_saved(e)}.")
        return RedirectResponse("/schedule?msg=deleted", status_code=303)

    # --- settings ---------------------------------------------------------
    def radio_choices() -> dict:
        """What the panel "Radio" of the settings shows."""
        if not core_config.radio_enabled:
            return {"radio_off": radio_mod.NOT_RUNNING}
        kept, points = radio_settings.load(core_config), {}
        if app.state.radio is not None:
            points = {m.upper(): p.ssid for m, p in app.state.radio.home.points.items()}
        return {"radio_off": "", "radio": kept, "radio_points": [
                    {"mac": mac, "name": points.get(mac.upper(), ""), "mine": mine}
                    for macs, mine in ((kept.mine, True), (kept.not_mine, False)) for mac in macs],
                "radio_messages": {"count": notices.would_have_sent(core_config, time.time()),
                                   "channels": notify.channels(core_config),
                                   "enabled": core_config.alert_enabled}}

    @app.get("/settings")
    def settings_page(request: Request):
        if not current_user(request):
            return login_redirect()
        try:
            registry.discover()
            modules = len(registry.all_modules())
        except Exception:  # noqa: BLE001
            modules = 0
        results = core_config.results_dir
        runs = len(list(results.glob("*.json"))) if results.exists() else 0
        try:
            free = shutil.disk_usage(results if results.exists() else core_config.root).free
        except Exception:  # noqa: BLE001
            free = -1
        adapters = prov_disc.ap_capable_interfaces(core_config)     # asks NetworkManager
        mgmt = mgmt_mod.load_mgmt_ap(core_config)
        forwarder = prov_disc.forwarder_addresses()
        return render("settings.html", request, nav_active="settings",
                      cfg={"nmap_timing": core_config.nmap_timing,
                           "nmap_top_ports": core_config.nmap_top_ports,
                           "nmap_timeout": core_config.nmap_timeout,
                           "wifi_iface": core_config.wifi_iface,
                           "wifi_bands": core_config.wifi_bands,
                           "nmap_privileged": core_config.nmap_privileged,
                           "authorized_lab": core_config.authorized_lab},
                      pins={f: settings_mod.env_pinned(f)
                            for f in ("readonly", "nmap_timing", "nmap_top_ports",
                                      "nmap_timeout", "wifi_iface", "wifi_bands",
                                      "nmap_privileged",
                                      "authorized_lab")},
                      info={"version": _version(), "modules": modules, "runs": runs,
                            "free_gb": round(free / 1e9, 1) if free >= 0 else "?"},
                      discovery=settings_mod.discovery_prefs(core_config),
                      hotspot_services=prov_disc.service_status(core_config),
                      prov=prov_mod.redacted(prov_mod.load_provisioning(core_config)),
                      prov_ifaces=adapters, mgmt=mgmt_mod.redacted(mgmt),
                      mgmt_ifaces=interfaces_mod.mgmt_ap_interface_choices(
                          core_config, iface_registry, iface_info=adapters,
                          selected=mgmt.get("mgmt_ap_ifname", "")),
                      forwarder=forwarder,
                      dashboard_at=prov_disc.offered_at(mgmt["mgmt_ap_ip"], forwarder),
                      how_to_offer=prov_disc.how_to_offer("<new address>", forwarder),
                      shell_enabled=dash_config.shell_enabled,
                      terminal_password_set=dash_config.terminal_password_set,
                      msg=request.query_params.get("msg"), **radio_choices())

    @app.post("/settings/password")
    async def settings_password(request: Request):
        sess = session_of(request)
        if sess is None:
            return login_redirect()
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        # The new password is checked FIRST: a request that could not change anything
        # must not say whether the current password it carries is right.
        new = form.get("new", "")
        if len(new) < 8:
            return RedirectResponse("/settings?msg=tooshort", status_code=303)
        if new != form.get("confirm", ""):
            return RedirectResponse("/settings?msg=mismatch", status_code=303)
        # Counted per login, not per address: a copied session cookie gets these few tries
        # wherever it is used from, and mistakes here never lock anyone's sign-in.
        login = f"settings:{sess.sid[:12]}"
        if guard.wait(login):
            return RedirectResponse("/settings?msg=pwlocked", status_code=303)
        if not guard.check(form.get("current", ""), dash_config.password_hash, client=login,
                           place="settings", seen_from=_address(request)):
            return RedirectResponse("/settings?msg=badcurrent", status_code=303)
        # Re-hash + persist, and ROTATE the session-signing secret so every
        # previously issued session cookie is invalidated (a password change must
        # log out all other sessions). Re-issue THIS browser a fresh cookie signed
        # with the new secret so the operator who just changed it stays logged in.
        dash_config.password_hash = hash_password(new)
        dash_config.secret = secrets.token_hex(32)
        save_dash_config(dash_config)
        _wake_streams()
        log.warning("DASHBOARD password changed via settings user=%s ip=%s (all other "
                    "sessions ended)", dash_config.user, _address(request))
        resp = RedirectResponse("/settings?msg=pwchanged", status_code=303)
        _sign_in(request, resp, dash_config.user)
        return resp

    @app.post("/settings/terminal_password")
    async def settings_terminal_password(request: Request):
        if not current_user(request):
            return login_redirect()
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        # When one already exists, require the current terminal password to change it.
        if dash_config.terminal_password_set and not verify_password(
                form.get("current", ""), dash_config.terminal_password_hash):
            return RedirectResponse("/settings?msg=badtermcurrent", status_code=303)
        new = form.get("new", "")
        if len(new) < 8:
            return RedirectResponse("/settings?msg=termtooshort", status_code=303)
        if new != form.get("confirm", ""):
            return RedirectResponse("/settings?msg=termmismatch", status_code=303)
        dash_config.terminal_password_hash = hash_password(new)
        save_dash_config(dash_config)
        log.warning("TERMINAL password changed via settings user=%s", current_user(request))
        return RedirectResponse("/settings?msg=termpwchanged", status_code=303)

    @app.post("/settings/config")
    async def settings_config(request: Request):
        if not current_user(request):
            return login_redirect()
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)

        def checkbox(name: str) -> bool:
            # HTML checkbox semantics: an UNCHECKED box sends no field at all, a
            # checked one sends its value. So absent -> False, present -> True.
            # Applied uniformly to every checkbox on this form.
            return form.get(name) in ("1", "on", "true")

        changes = {"readonly": checkbox("readonly")}
        for key in ("nmap_timing", "nmap_top_ports", "nmap_timeout"):
            if form.get(key) not in (None, ""):
                changes[key] = form[key]
        # Default monitor interface ("" = auto-detect is a valid value).
        for key in ("wifi_iface", "wifi_bands"):
            if key in form:
                changes[key] = form[key]
        # Target discovery: duration + mode toggle.
        if form.get("discovery_seconds") not in (None, ""):
            changes["discovery_seconds"] = form["discovery_seconds"]
        if "target_discovery_mode" in form:
            changes["target_discovery_mode"] = form["target_discovery_mode"]
        # Privileged scan mode — readonly-blocked (ignored while read-only).
        if not dash_config.readonly:
            changes["nmap_privileged"] = checkbox("nmap_privileged")
        # Lab authorization (allow offensive modules). Env-pinned value wins and
        # the field is shown disabled, so only accept the form value when not pinned.
        if not settings_mod.env_pinned("authorized_lab"):
            changes["authorized_lab"] = checkbox("authorized_lab")
        try:
            settings_mod.update(core_config, dash_config, changes)
        except ValueError:
            return RedirectResponse("/settings?msg=invalid", status_code=303)
        return RedirectResponse("/settings?msg=saved", status_code=303)

    @app.post("/settings/provisioning")
    async def settings_provisioning(request: Request):
        # Headless Wi-Fi provisioning settings (Phase P1). SHIPS DISABLED: this only
        # persists config; nothing on the Pi changes until provisioning_enabled is
        # turned on AND the device next goes offline. Auth + CSRF + readonly-gated.
        if not current_user(request):
            return login_redirect()
        if dash_config.readonly:
            return RedirectResponse("/settings?msg=readonly#provisioning", status_code=303)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)

        updates = {
            **moved_switch(form, "provisioning_enabled"),
            "ap_hidden": ticked(form, "ap_hidden"),
            "show_dashboard_link": ticked(form, "show_dashboard_link"),
            "dashboard_on_ap": ticked(form, "dashboard_on_ap"),
        }
        for key in ("ap_ifname", "ap_ssid", "ap_ip", "ap_prefix", "grace_seconds",
                    "probe_url", "probe_timeout", "join_timeout", "friendly_hostname",
                    "dashboard_port"):
            if form.get(key) not in (None, ""):
                updates[key] = form[key]
        # The masked PSK field: a blank value keeps the stored secret (never resent).
        pw = form.get("ap_password", "")
        updates["ap_password"] = pw if pw else prov_mod.KEEP_SECRET

        # Exclude provisioning's OWN AP profile so a re-save never self-clashes.
        iface_info, shared = prov_disc.settings_discovery(
            core_config, exclude_names=[prov_net.AP_CON_NAME])
        ok, errors, warnings, saved = prov_mod.save_provisioning(
            core_config, updates,
            iface_info=(iface_info or None), shared_subnets=shared)
        if not ok:
            log.info("provisioning settings rejected: %s", errors)
            return RedirectResponse("/settings?msg=provinvalid#provisioning",
                                    status_code=303)
        log.info("provisioning settings saved user=%s enabled=%s",
                 current_user(request), saved["provisioning_enabled"])
        tag = "provwarn" if warnings else "provsaved"
        return RedirectResponse(f"/settings?msg={tag}#provisioning", status_code=303)

    @app.post("/settings/radio")
    async def settings_radio(request: Request):
        user = current_user(request)
        if not user:
            return login_redirect()
        if dash_config.readonly:
            return RedirectResponse("/settings?msg=readonly#radio", status_code=303)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)

        def answer(said: str) -> RedirectResponse:
            return RedirectResponse(f"/settings?msg={said}#radio", status_code=303)

        try:
            if "forget" in form:                  # the answer to "is this one yours?" is taken back
                kept = radio_settings.load(core_config)
                radio_settings.save(core_config, **{
                    k: tuple(m for m in getattr(kept, k) if m != form["forget"])
                    for k in ("mine", "not_mine")})
                return answer("radiosaved")
            changes = {k: v for name in ("jam", "find_ping", "notify", "guard", "far_ear")
                       for k, v in moved_switch(form, name).items()}
            if "far_ear_was" not in form:         # a page from before there was this switch
                changes.pop("far_ear", None)
            hours = [form.get(k, "").strip() for k in ("quiet_from", "quiet_to")]
            changes["quiet_hours"] = "-".join(hours) if any(hours) else ""
            if not form.get("keep_days", "").isascii() or not form.get("keep_days", "").isdigit():
                return answer("radioinvalid")
            changes["keep_days"] = int(form["keep_days"][:9])
            guard, engine = changes.pop("guard", None), app.state.radio
            radio_settings.save(core_config, **changes)
            if guard is not None:
                # The guard itself remembers who switched it off, and forgives a faulty board.
                said = await asyncio.to_thread(radio_mod.ask, engine, "guard",
                                               "on" if guard else "off", {}, f"dashboard {user}") \
                    if engine is not None and engine.running else None
                if said is None or not said.ok:
                    radio_settings.save(core_config, guard=guard)
        except ValueError:
            return answer("radioinvalid")
        except OSError as e:
            log.warning("the radio settings could not be saved: %s", e)
            return answer("radionotsaved")
        log.info("radio settings saved user=%s", user)
        return answer("radiosaved")

    @app.post("/settings/mgmt_ap")
    async def settings_mgmt_ap(request: Request):
        # Always-on management hotspot settings (Phase P2). SHIPS DISABLED: this only
        # persists config; the root supervisor is a strict no-op (and reserves nothing)
        # until mgmt_ap_enabled is turned on. Auth + CSRF + readonly-gated. The AP can
        # never run on wlan0 or the uplink (validated here AND re-checked live).
        if not current_user(request):
            return login_redirect()
        if dash_config.readonly:
            return RedirectResponse("/settings?msg=readonly#mgmt-ap", status_code=303)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)

        updates = {
            **moved_switch(form, "mgmt_ap_enabled"),
            "mgmt_ap_hidden": ticked(form, "mgmt_ap_hidden"),
            "share_internet": ticked(form, "share_internet"),
        }
        for key in ("mgmt_ap_ifname", "mgmt_ap_ssid", "mgmt_ap_ip", "mgmt_ap_prefix",
                    "mgmt_ap_hostname", "mgmt_ap_band"):
            if form.get(key) not in (None, ""):
                updates[key] = form[key]
        # The masked PSK field: a blank value keeps the stored secret (never resent).
        pw = form.get("mgmt_ap_password", "")
        updates["mgmt_ap_password"] = pw if pw else mgmt_mod.KEEP_SECRET

        # Live facts for validation: AP-capability + reservations, existing shared
        # subnets PLUS P1's AP subnet (so the two hotspots never collide), and the
        # current uplink interface (never let the AP hijack it).
        # Exclude our OWN AP profile from the clash scan — otherwise an already-
        # provisioned hotspot (its sentinel-mgmt-ap NM profile still present) clashes
        # with itself and can never be re-enabled.
        iface_info, shared = prov_disc.settings_discovery(
            core_config, exclude_names=[mgmt_mod.MGMT_AP_CON_NAME])
        p1_subnet = mgmt_mod.mgmt_ap_subnet({
            "mgmt_ap_ip": prov_mod.load_provisioning(core_config).get("ap_ip", ""),
            "mgmt_ap_prefix": prov_mod.load_provisioning(core_config).get("ap_prefix", 24),
        })
        if p1_subnet:
            shared = list(shared) + [p1_subnet]
        uplink = default_route_iface() or ""
        # The hotspot moves to a new address by itself, the forwarder to the dashboard does
        # not, and whoever saves this over the hotspot would be locked out. So the forwarder
        # comes first, whatever else the form says, but not for an address that is wrong by
        # itself, and never when this switches the hotspot off.
        was = mgmt_mod.load_mgmt_ap(core_config)
        wanted = {**was, **updates}
        address = wanted["mgmt_ap_ip"]
        goes_off = was["mgmt_ap_enabled"] and not wanted["mgmt_ap_enabled"]
        alone = {**mgmt_mod.DEFAULTS, "mgmt_ap_ip": address,
                 "mgmt_ap_prefix": wanted["mgmt_ap_prefix"]}
        if address != was["mgmt_ap_ip"] and not goes_off \
                and not mgmt_mod.validate_settings(alone, shared_subnets=shared)[0]:
            offered = prov_disc.forwarder_addresses()
            if offered and not prov_disc.offered_at(address, offered):
                log.info("mgmt-ap address %s rejected: the forwarder listens on %s",
                         address, offered)
                return RedirectResponse("/settings?msg=mgmtforward#mgmt-ap", status_code=303)
        ok, errors, warnings, saved = mgmt_mod.save_mgmt_ap(
            core_config, updates, iface_info=(iface_info or None),
            shared_subnets=shared, uplink_iface=uplink)
        if not ok:
            log.info("mgmt-ap settings rejected: %s", errors)
            return RedirectResponse("/settings?msg=mgmtinvalid#mgmt-ap",
                                    status_code=303)
        log.info("mgmt-ap settings saved user=%s enabled=%s",
                 current_user(request), saved["mgmt_ap_enabled"])
        # A disable always succeeds (any blocking checks are downgraded in save_mgmt_ap);
        # show a clean "saved" rather than an interface warning you can't act on while off.
        tag = "mgmtwarn" if (warnings and saved["mgmt_ap_enabled"]) else "mgmtsaved"
        return RedirectResponse(f"/settings?msg={tag}#mgmt-ap", status_code=303)

    # --- JSON APIs (auth-required) ---------------------------------------
    @app.get("/api/runs")
    def api_runs(request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return JSONResponse({"runs": run_rows()})

    @app.get("/api/run/{run_id}")
    def api_run(run_id: str, request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if not manage.valid_run_id(run_id):
            return JSONResponse({"error": "invalid run id"}, status_code=404)
        try:
            return JSONResponse(report_engine.load_run(run_id, core_config))
        except FileNotFoundError:
            return JSONResponse({"error": "not found"}, status_code=404)

    @app.get("/api/modules")
    def api_modules(request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return JSONResponse({"modules": module_rows()})

    @app.get("/api/interfaces")
    def api_interfaces(request: Request):
        """Read-only live state for the interfaces panel's poll. Never mutates."""
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return JSONResponse(interfaces_mod.interfaces_panel(core_config, iface_registry))

    @app.get("/api/readiness")
    def api_readiness(request: Request):
        """Read-only L2 readiness + appliance health for the launcher's plan
        preview and health strip. Runs the REAL per-module runtime check (not
        the always-True is_available) plus free disk/memory, service state and
        the offline caches' data-dates. No scan, probe or network call."""
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        mods = {m: r.as_dict()
                for m, r in readiness_mod.all_module_readiness(core_config).items()}
        return JSONResponse({"modules": mods,
                             "health": readiness_mod.system_health(core_config)})

    # --- themed error pages (HTML navigations only; API/XHR stay machine-readable) ---
    def _wants_html(request: Request) -> bool:
        path = request.url.path
        if path.startswith(("/api", "/events", "/esp/stream", "/static")):
            return False
        return "text/html" in request.headers.get("accept", "")

    def error_page(request: Request, code: int, heading: str, message: str) -> HTMLResponse:
        user = current_user(request)
        html = env.get_template("error.html").render(
            code=code, heading=heading, message=message, user=user,
            readonly=dash_config.readonly, nav_alerts=_nav_alerts() if user else 0,
            active=active_run(),
            csrf_token=request.cookies.get(CSRF_COOKIE) or new_csrf_token())
        return HTMLResponse(html, status_code=code)

    @app.exception_handler(StarletteHTTPException)
    async def _http_exc_handler(request: Request, exc: StarletteHTTPException):
        if exc.status_code == 404 and _wants_html(request):
            return error_page(request, 404, "Signal lost",
                              "That page isn't on the grid — it may have moved, or never "
                              "existed. Head back to the overview to pick up the trail.")
        # Preserve default (non-HTML) behaviour for every other case.
        return PlainTextResponse(exc.detail or "", status_code=exc.status_code,
                                 headers=getattr(exc, "headers", None))

    @app.exception_handler(report_engine.UnreadableRun)
    async def _unreadable_handler(request: Request, exc: report_engine.UnreadableRun):
        """For every route that opens a run; each has checked the login by then."""
        log.warning("%s", exc)
        if request.url.path.startswith("/api"):
            return JSONResponse({"error": "this result cannot be read"}, status_code=422)
        resp = render("error.html", request, heading="This result cannot be read",
                      damaged=exc.run_id, message=(
                          "The file of this scan is damaged, or it belongs to another user of "
                          "the appliance. Other scans are not affected."))
        resp.status_code = 422
        return resp

    @app.exception_handler(Exception)
    async def _server_err_handler(request: Request, exc: Exception):
        # Best-effort themed 500 for browser navigations; API/XHR get plain text.
        # (Under TestClient with raise_server_exceptions the exception still propagates.)
        log.exception("unhandled error serving %s", request.url.path)
        if _wants_html(request):
            return error_page(request, 500, "Sensor fault",
                              "Something broke on our side while scanning that request. "
                              "The error was logged; try again from the overview.")
        return PlainTextResponse("Internal Server Error", status_code=500)

    return app


async def _close_quietly(ws: WebSocket) -> None:
    """Close a WebSocket, ignoring errors (it may already be closing)."""
    try:
        await ws.close()
    except Exception:  # noqa: BLE001
        pass


def _bg_run(workflow: str, target: str, run_config: Config, run_state: RunState,
            events=None, run_id=None, enrich=None) -> str:
    """Background scan runner. Passes the per-run config + shared EventBus +
    pre-assigned run_id to the orchestrator and streams its logs into the live
    view. The offensive gate follows the appliance's lab-authorization setting
    (run_config.authorized_lab, controlled in Settings; default authorized): when
    it is off, offensive modules are refused exactly as before. A cooperative stop
    predicate lets the operator abort between steps; on finish/stop/error any
    interface the run still holds is released (no stuck reservation).

    Returns "" for a run with a result, however it ended. A run that failed before it
    had one returns the reason, and leaves none of its files behind: with no result to
    belong to, nothing would ever list or delete them."""
    unsaved = ""
    live = run_state.live()
    handle = attach_log_capture(live) if live else None
    sampler = None
    if run_id and live:
        try:
            sampler = ResourceSampler(live, run_config, run_id)
            sampler.start()
        except Exception as e:  # noqa: BLE001 — telemetry must never block a run
            log.debug("resource sampler failed to start: %s", e)
            sampler = None
    try:
        orchestrator.run_workflow(workflow, target, config=run_config,
                                  authorized=bool(getattr(run_config, "authorized_lab", False)),
                                  events=events, run_id=run_id,
                                  should_stop=run_state.stop_signal, options=enrich)
    except Exception as e:  # noqa: BLE001
        log.error("dashboard-triggered run failed: %s", e)
        error = str(e) or type(e).__name__
        disk_full = isinstance(e, NotSaved) and e.disk_full
        if isinstance(e, NotSaved):    # "was": there may be room again when this is read
            run_state.not_saved[run_id] = {
                "why": "not saved: the disk was full" if disk_full else error,
                "disk_full": disk_full}
        if run_id and not (Path(run_config.results_dir) / f"{run_id}.json").is_file():
            unsaved = error
        if live:
            live.finalize(error=error, saved=not unsaved, disk_full=disk_full)
    finally:
        # Stop resource sampling and flush <run_id>.resources.json for the report.
        if sampler is not None:
            try:
                sampler.stop_and_save()
            except Exception as e:  # noqa: BLE001
                log.warning("run %s: resource sampler stop failed: %s", run_id, e)
        # Safety net: free any interface this run still holds (a module's own
        # finally normally does this; this guarantees no stuck reservation even
        # on a stop/crash).
        if run_id:
            try:
                freed = get_interface_registry(run_config).release_run(run_id)
                if freed:
                    log.info("run %s: released interface(s) on finish: %s", run_id, freed)
            except Exception as e:  # noqa: BLE001
                log.warning("run %s: interface release failed: %s", run_id, e)
        detach_log_capture(handle)
        if live and not live.done:
            live.finalize()
        # Persist the live console so the finished report can show it (the live
        # LiveRun is in-memory only; this is the only record of the run's log).
        try:
            if unsaved:
                manage.delete_run(run_config, run_id)
            elif run_id and live:
                _save_console(run_config, run_id, live.log)
        except Exception as e:  # noqa: BLE001 — never fail a run over this
            log.warning("run %s: could not tidy up after it: %s", run_id, e)
        run_state.finish()
    repairs_mod.prepare(run_config)
    return unsaved


def _saved_host_count(config: Config, run_id: str) -> Optional[int]:
    """The hosts of a run as of its last checkpoint, by the definition every page and
    report uses. None when that cannot be told."""
    try:
        path = Path(config.results_dir) / f"{run_id}.json"
        return host_counts(json.loads(path.read_text(encoding="utf-8")))["hosts_up"]
    except Exception as e:  # noqa: BLE001 — a counter must never disturb a run
        log.debug("run %s: hosts not counted: %s", run_id, e)
        return None


# --- runs that lost their process ------------------------------------------
CUT_OFF_REASON = ("cut off before it finished, for example by a power cut, a restart or a "
                  "full disk")


def _epoch(stamp) -> float:
    return max(0.0, moment(stamp))             # JSON has no -inf


def _closed_steps(run: dict, reason: str, planned: list) -> list:
    """The step rows of a run that lost its process, as the engine leaves them when it ends
    a run itself: the one at work is over, and the `planned` ones it never got to are named."""
    rows = [{**s, "status": "stopped", "reason": reason, "seconds": None}
            if isinstance(s, dict) and s.get("status") == "running" else s
            for s in run["stats"]["steps"]]
    listed = [s.get("module") for s in rows if isinstance(s, dict)]
    return rows + [{"module": name, "status": "not_run", "reason": reason, "seconds": 0.0,
                    "findings": 0, "assets": 0, "triggered": 0, "chain_seconds": 0.0}
                   for name in planned if name not in listed]


def _mark_cut_off_runs(config: Config, active: str = "",
                       not_saved: Optional[dict] = None) -> int:
    """A run without a finish time that nobody is executing any more lost its process, or
    could not save its end (`not_saved`: run id -> why, as far as it is known). Record that
    in its file, which otherwise says nothing about how the run ended: ``stats["status"]``,
    ``["status_reason"]`` and the step rows, as the orchestrator does for a run that fails.
    `active` is the dashboard's own scan. Returns how many were marked."""
    marked = 0
    # the files first: a scan that another process starts after this has none among them
    files = sorted(Path(config.results_dir).glob("*.json"))
    other = readiness_mod.active_run(config)
    if other:
        other = {"result_id": other.get("run_id"), "started_at": _epoch(other.get("started_at"))}
    for path in files:
        if path.name.startswith((".", "_")) or path.stem == active:
            continue
        tmp = ""
        try:
            before = path.stat()
            run = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(run, dict) or not run.get("run_id") or run.get("finished_at"):
                continue
            stats = {} if run.get("stats") is None else run["stats"]
            if not isinstance(stats, dict) or stats.get("status") == "error":
                continue
            if is_running(run, other):
                continue
            reason, lost = CUT_OFF_REASON, (not_saved or {}).get(path.stem)
            planned = steps_for(config, str(run.get("workflow") or ""))
            if lost:
                reason = f"its last results were {lost['why']}"
                planned = []   # its later steps may well have run
            run["stats"] = {**stats, "status": "error", "status_reason": reason}
            if isinstance(stats.get("steps"), list):
                run["stats"]["steps"] = _closed_steps(run, reason, planned)
            fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=".json")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(run, indent=2))
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, before.st_mode & 0o777)
            now = path.stat()
            if (now.st_mtime_ns, now.st_size) == (before.st_mtime_ns, before.st_size):
                os.replace(tmp, path)          # else somebody is still writing it: alive
                tmp = ""
                marked += 1
        except Exception as e:  # noqa: BLE001 — one bad file must not stop the service
            log.warning("could not check %s for a cut-off run: %s", path.name, e)
        finally:
            if tmp:
                Path(tmp).unlink(missing_ok=True)
    if marked:
        log.warning("%d run(s) never finished; marked as failed", marked)
    return marked


def _save_console(config: Config, run_id: str, entries) -> None:
    """Write the run's live console lines to <run_id>.console.txt in reports_dir so
    the report can embed them. One readable line per captured log/event entry."""
    lines = []
    for e in (entries or []):
        if not isinstance(e, dict):
            continue
        msg = e.get("message")
        if msg:
            lines.append(str(msg))
            continue
        ev = e.get("event") or e.get("topic")
        if ev:                      # a lifecycle event with no message -> compact label
            step = e.get("step") or e.get("module") or e.get("name") or ""
            lines.append(f"[{ev}] {step}".rstrip())
    if not lines:
        return
    p = safe_path(config.reports_dir, f"{run_id}.console.txt")
    Path(config.reports_dir).mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
