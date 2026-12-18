# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""FastAPI dashboard app (Pass A).

Reuses the engine rather than reimplementing it: core.registry +
core.orchestrator for modules/scans, reporting.report_engine for reports,
reporting.history/risk for the run list. Server-rendered Jinja2 (autoescape on),
offline (no CDN), dark Sentinel theme. All routes except /login and /health
require a valid signed session.
"""
from __future__ import annotations

import json
import logging
import os
import re
import secrets
import shutil
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs

import asyncio
import threading
from contextlib import asynccontextmanager

from fastapi import BackgroundTasks, FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import (
    FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import escape

from core import orchestrator, registry
from core.config import Config
from core.context import RunContext
from core.events import EventBus
from core.hardware import build_hardware
from core import readiness as readiness_mod
from core import scope as scope_mod
from core import topology_roles
from core.schema import RunResult, make_run_id, utcnow_iso
from core.state import (get_interface_registry, interface_safety_check,
                        esp_bridge_effective_enabled, set_esp_bridge_override,
                        default_route_iface)
from core.store import Store
from core.enrichment import (ALL_CATEGORIES, CATEGORY_HELP, PROFILES,
                             profile_presets_public, resolve_options)
from core.nse import nse_category_meta_public
from core.resources import read_resources
from core.workflows import load_workflows, profile_for
from core import goals as goals_mod
from dashboard.auth import (
    RateLimiter, TERMINAL_MAX_AGE, csrf_ok, hash_password, make_session,
    make_terminal_token, new_csrf_token, read_session, read_terminal_token,
    verify_password,
)
from dashboard.config import DashConfig, load_dash_config, save_dash_config
from dashboard.esp_bridge import EspBridge
from dashboard.live import attach_log_capture, detach_log_capture, sse
from dashboard.manage import safe_path
from dashboard.run_sampler import ResourceSampler
from dashboard.schedule import Scheduler
from dashboard.state import RunState
from dashboard import assets as assets_mod
from dashboard import discovery as discovery_mod
from dashboard import esp as esp_mod
from dashboard import esp_control as esp_control_mod
from dashboard import interfaces as interfaces_mod
from dashboard import terminal as terminal_mod
from dashboard import provisioning_discovery as prov_disc
from dashboard import launcher, manage, settings as settings_mod
from core import provisioning as prov_mod
from core import provisioning_net as prov_net
from core import mgmt_ap as mgmt_mod
from reporting import history, risk, report_engine

_EVENT_TOPICS = ("run.start", "step.start", "step.done", "step.skip",
                 "step.refuse", "run.done")

log = logging.getLogger("sentinel.dashboard")

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_COLOR = {"critical": "#FF4D5E", "high": "#FF9B3D", "medium": "#F2C94C",
             "low": "#2DD4BF", "info": "#7E8CA3"}
GRADE_COLOR = {"A": "#2DD4BF", "B": "#8FD16B", "C": "#F2C94C", "D": "#FF9B3D", "F": "#FF4D5E"}
GRADE_RANK = {"A": 0, "B": 1, "C": 2, "D": 3, "F": 4}

# Overview sort keys -> (row field accessor). Server-side so it works without JS
# and is deterministic for tests; column headers are plain links.
_SORT_KEYS = {
    "date": lambda r: r["started_at"],
    "workflow": lambda r: r["workflow"].lower(),
    "target": lambda r: r["target"].lower(),
    "hosts": lambda r: r["hosts_up"],
    "findings": lambda r: r["findings_total"],
    "grade": lambda r: GRADE_RANK.get(r["grade"], 99),
}


def _sorted_rows(rows: list, sort: str, direction: str) -> list:
    fn = _SORT_KEYS.get(sort)
    if fn is None:
        return rows                      # unknown key -> default (newest-first) order
    return sorted(rows, key=fn, reverse=(direction != "asc"))
_TEMPLATES = Path(__file__).parent / "templates"

SESSION_COOKIE = "sentinel_session"
CSRF_COOKIE = "sentinel_csrf"
TERM_COOKIE = "sentinel_term"        # short-lived web-terminal unlock token


def _version() -> str:
    try:
        from importlib.metadata import version
        return version("sentinel")
    except Exception:  # noqa: BLE001
        return "0.1.0"


async def _parse_form(request: Request) -> dict:
    body = await request.body()
    parsed = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
    return {k: v[0] for k, v in parsed.items()}


def create_app(core_config: Optional[Config] = None,
               dash_config: Optional[DashConfig] = None) -> FastAPI:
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
    # port and blue.esp_sensor stands down.
    esp_bridge = EspBridge(core_config)
    limiter = RateLimiter()
    assets_cache: dict = {}            # signature-cached asset aggregation
    env = Environment(loader=FileSystemLoader(str(_TEMPLATES)),
                      autoescape=select_autoescape(["html", "xml"]),
                      trim_blocks=True, lstrip_blocks=True)
    def _asset_v() -> str:
        """Cache-bust token for /static CSS — the file's mtime. A CSS edit changes
        the token, so the <link> URL changes and any cached copy (browser or an
        older service worker) is bypassed on the next load."""
        try:
            return str(int((Path(__file__).parent / "static" / "css" / "sentinel.css").stat().st_mtime))
        except Exception:  # noqa: BLE001
            return _version()

    env.globals.update(sev_order=SEV_ORDER, sev_color=SEV_COLOR, grade_color=GRADE_COLOR,
                       version=_version(), shell_enabled=dash_config.shell_enabled,
                       asset_v=_asset_v())

    @asynccontextmanager
    async def _lifespan(app):                 # fires under uvicorn / `with TestClient`
        sched = getattr(app.state, "scheduler", None)
        if sched is not None:
            sched.start()                     # not under bare TestClient(app)
        bridge = getattr(app.state, "esp_bridge", None)
        if bridge is not None and esp_bridge_effective_enabled(core_config):
            bridge.start()                    # starts iff effective-on; no-op when off
        try:
            yield
        finally:
            if sched is not None:
                sched.stop()
            if bridge is not None:
                bridge.stop()                 # idempotent; releases the serial claim
            background_monitor.stop()         # release any dedicated monitor adapter

    app = FastAPI(title="Sentinel Dashboard", docs_url=None, redoc_url=None,
                  openapi_url=None, lifespan=_lifespan)
    app.state.run_state = run_state
    app.state.limiter = limiter
    app.state.dash_config = dash_config
    app.state.iface_registry = iface_registry
    app.state.background_monitor = background_monitor
    app.state.esp_bridge = esp_bridge

    # Offline static assets (vendored xterm.js for the terminal, etc.).
    _static = Path(__file__).parent / "static"
    if _static.is_dir():
        app.mount("/static", StaticFiles(directory=str(_static)), name="static")

    # --- helpers ----------------------------------------------------------
    def current_user(request: Request) -> Optional[str]:
        tok = request.cookies.get(SESSION_COOKIE)
        return read_session(tok, dash_config.secret) if tok else None

    def _nav_alerts() -> int:
        """Open high+critical count for the nav badge — best-effort from the
        newest run's severity stats (run_ids sort lexically by time). Cheap
        (one file) and never raises; 0 means the badge is absent."""
        try:
            results = core_config.results_dir
            files = [p for p in results.glob("*.json") if not p.name.startswith("_")]
            if not files:
                return 0
            newest = max(files, key=lambda p: p.name)
            data = json.loads(newest.read_text())
            by_sev = (data.get("stats") or {}).get("findings_by_severity") or {}
            return int(by_sev.get("critical", 0)) + int(by_sev.get("high", 0))
        except Exception:  # noqa: BLE001
            return 0

    def render(name: str, request: Request, **ctx) -> HTMLResponse:
        tok = request.cookies.get(CSRF_COOKIE) or new_csrf_token()
        # The global live-scan indicator (in base.html) needs the active run on
        # EVERY page; routes that already pass `active` keep their value.
        ctx.setdefault("active", run_state.current())
        user = current_user(request)
        ctx.setdefault("nav_alerts", _nav_alerts() if user else 0)
        html = env.get_template(name).render(csrf_token=tok, readonly=dash_config.readonly,
                                             user=user, **ctx)
        resp = HTMLResponse(html)
        if request.cookies.get(CSRF_COOKIE) != tok:
            resp.set_cookie(CSRF_COOKIE, tok, httponly=True, samesite="strict", max_age=43200)
        return resp

    def login_redirect() -> RedirectResponse:
        return RedirectResponse("/login", status_code=303)

    def probe_ctx() -> RunContext:
        run = RunResult(run_id="probe", workflow="(probe)", target="", started_at=utcnow_iso())
        store = Store(run, core_config.results_dir / "_dash_probe.json")
        return RunContext(target="", workflow="(probe)", config=core_config, store=store,
                          log=logging.getLogger("sentinel.dashboard.probe"),
                          hw=build_hardware(core_config), events=EventBus())

    def run_rows() -> list:
        rows = []
        for run in history.load_all_runs(core_config):   # newest first, skips malformed
            stats = run.get("stats") or {}
            by_sev = stats.get("findings_by_severity") or {}
            findings = run.get("findings") or []
            grade = risk.grade_for_score(risk.score(findings))
            run_id = run.get("run_id", "")
            meta = manage.load_meta(core_config, run_id)
            rows.append({
                "run_id": run_id, "workflow": run.get("workflow", ""),
                "target": run.get("target", ""), "started_at": run.get("started_at", ""),
                "hosts_up": int(stats.get("hosts_up", 0)),
                "findings_total": int(stats.get("findings_total", len(findings))),
                "by_severity": {s: int(by_sev.get(s, 0)) for s in SEV_ORDER},
                "grade": grade, "grade_color": GRADE_COLOR.get(grade, "#8B98AB"),
                "name": meta.get("name", ""), "tags": meta.get("tags", ""),
            })
        return rows

    def module_rows() -> list:
        registry.discover()
        ctx = probe_ctx()
        out = []
        mods = registry.all_modules()
        for name in sorted(mods):
            m = mods[name].manifest
            try:
                ok, reason = mods[name]().is_available(ctx)
            except Exception as e:  # noqa: BLE001
                ok, reason = False, f"error: {e}"
            out.append({"phase": m.phase or "?", "name": name, "category": m.category,
                        "display": m.display or m.title, "offensive": m.offensive,
                        "available": ok, "reason": "" if ok else reason})
        out.sort(key=lambda r: (r["phase"], r["name"]))
        return out

    def _begin_run(workflow: str, target: str, options: dict, credentials: str = ""):
        """Atomic check-and-set: claim the single run slot + register the LiveRun
        + wire the shared EventBus. Returns (run_id, run_config, events) or None
        if a run is already active. Shared by web triggers AND the scheduler, so
        both register in the same live-state and the lock guarantees one run.

        `credentials` is an optional per-run secret (user:pass): it is applied onto
        the in-memory run_config only and NEVER saved to the launch sidecar/report.
        The scheduler calls without it, so scheduled runs never carry a secret."""
        run_config = launcher.config_from_options(core_config, options, target=target)
        run_config = launcher.apply_credentials(run_config, credentials)
        enrich = launcher.enrichment_from_options(core_config, workflow, options)
        run_id = make_run_id(workflow, target)
        live = run_state.try_start(workflow, target, run_id)   # atomic under shared lock
        if live is None:
            return None
        launcher.save_launch(core_config, run_id, workflow, target, options)
        assets_mod.invalidate(assets_cache)
        events = EventBus()
        for topic in _EVENT_TOPICS:
            events.subscribe(topic, live.on_event)
        return run_id, run_config, events, enrich

    def _scheduler_launch(workflow: str, target: str, options: dict):
        """Scheduler's launch fn: start a run in a background thread (visible in
        live-state/SSE). Returns run_id, or None if busy."""
        began = _begin_run(workflow, target, options)
        if began is None:
            return None
        run_id, run_config, events, enrich = began
        threading.Thread(target=_bg_run, name=f"scan-{run_id}",
                         args=(workflow, target, run_config, run_state, events, run_id, enrich),
                         daemon=True).start()
        return run_id

    scheduler = Scheduler(core_config, run_state, dash_config, shared_lock, _scheduler_launch)
    app.state.scheduler = scheduler

    # --- health (no auth) -------------------------------------------------
    @app.get("/health")
    def health():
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
        ip = request.client.host if request.client else "?"
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return render("login.html", request, error="Invalid request (CSRF). Try again.")
        if limiter.blocked(ip):
            mins = limiter.locked_for(ip) // 60 + 1
            return render("login.html", request,
                          error=f"Too many failed attempts — this IP is locked for ~{mins} min.")
        user = form.get("username", "")
        password = form.get("password", "")
        if (user == dash_config.user and dash_config.password_hash
                and verify_password(password, dash_config.password_hash)):
            limiter.reset(ip)
            resp = RedirectResponse("/", status_code=303)
            resp.set_cookie(SESSION_COOKIE, make_session(user, dash_config.secret),
                            httponly=True, samesite="strict", max_age=43200)
            return resp
        limiter.record_failure(ip)
        return render("login.html", request, error="Invalid username or password.")

    @app.post("/logout")
    async def logout(request: Request):
        # CSRF-protected like every other state-changing POST (the logout form
        # carries the token) — stops a forced-logout cross-site POST.
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(SESSION_COOKIE)
        return resp

    def _sort_params(request: Request):
        sort = request.query_params.get("sort", "date")
        direction = request.query_params.get("dir", "desc")
        if sort not in _SORT_KEYS:
            sort, direction = "date", "desc"
        return sort, direction

    def _stat_cards(base_rows: list) -> dict:
        sev_tot = {s: sum(r["by_severity"][s] for r in base_rows) for s in SEV_ORDER}
        latest = base_rows[0]["grade"] if base_rows else "—"
        worst = (max((r["grade"] for r in base_rows), key=lambda g: GRADE_RANK.get(g, 0))
                 if base_rows else "—")
        return {"runs": len(base_rows),
                "hosts": len(assets_mod.aggregate(core_config, assets_cache)),
                "by_severity": sev_tot, "latest_grade": latest, "worst_grade": worst}

    # --- overview ---------------------------------------------------------
    @app.get("/")
    def overview(request: Request):
        if not current_user(request):
            return login_redirect()
        base_rows = run_rows()                       # newest-first
        sort, direction = _sort_params(request)
        rows = _sorted_rows(base_rows, sort, direction)
        return render("overview.html", request, rows=rows, show_stats=True,
                      stat_cards=_stat_cards(base_rows), nav_active="overview",
                      sort=sort, direction=direction, active=run_state.current(),
                      started=request.query_params.get("started"),
                      msg_deleted=request.query_params.get("deleted"),
                      msg_failed=request.query_params.get("failed"))

    @app.get("/runs")
    def runs_page(request: Request):
        if not current_user(request):
            return login_redirect()
        sort, direction = _sort_params(request)
        rows = _sorted_rows(run_rows(), sort, direction)
        return render("overview.html", request, rows=rows, show_stats=False,
                      stat_cards=None, nav_active="runs", sort=sort, direction=direction,
                      active=run_state.current(),
                      msg_deleted=request.query_params.get("deleted"),
                      msg_failed=request.query_params.get("failed"))

    @app.get("/modules")
    def modules(request: Request):
        if not current_user(request):
            return login_redirect()
        wfs = load_workflows(core_config)
        wf_view = {name: (wf.get("steps", []) if isinstance(wf, dict) else [])
                   for name, wf in wfs.items()}
        return render("modules.html", request, modules=module_rows(), workflows=wf_view,
                      nav_active="modules")

    # --- report view (served standalone in an iframe) ---------------------
    @app.get("/run/{run_id}")
    def run_view(run_id: str, request: Request):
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
        return render("run.html", request, run_id=run_id, pcap=pcap_info, meta={
            "workflow": run.get("workflow", ""), "target": run.get("target", ""),
            "started_at": run.get("started_at", ""), "finished_at": run.get("finished_at", "")})

    @app.get("/run/{run_id}/report")
    def run_report(run_id: str, request: Request):
        if not current_user(request):
            return login_redirect()
        if not manage.valid_run_id(run_id):
            return HTMLResponse("Invalid run id", status_code=404)
        try:
            out, _ = report_engine.generate_report(run_id, core_config)
        except FileNotFoundError:
            return HTMLResponse("Run not found", status_code=404)
        return FileResponse(str(out["html"]), media_type="text/html")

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

    @app.get("/api/resources")
    def api_resources(request: Request):
        """Live appliance resource snapshot (CPU/mem/temp/load/disk) — polled by the
        live run page so a heavy scan's pressure on the Pi is visible as it runs."""
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        try:
            return JSONResponse(read_resources())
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
            # Secret, kept OFF the options dict (never persisted/reported).
            credentials = launcher.credentials_from_form(form)
        except ValueError as e:
            return error_page(request, 400, "Invalid option",
                              f"One of the scan options didn't validate: {e}. Head back to "
                              f"the scan page and adjust it.")
        began = _begin_run(workflow, target, options, credentials=credentials)
        if began is None:
            return error_page(request, 409, "Scan already running",
                              "A scan is already in progress — only one runs at a time. "
                              "Watch it live from the overview, then launch the next one.")
        run_id, run_config, events, enrich = began
        background_tasks.add_task(_bg_run, workflow, target, run_config, run_state,
                                  events, run_id, enrich)
        return RedirectResponse(f"/run/{run_id}/live", status_code=303)

    @app.post("/scan/stop")
    async def stop_run(request: Request):
        """Abort the active run (cooperative between-steps cancel). Its interface
        is released by the run's own finally + the _bg_run safety net."""
        if not current_user(request):
            return login_redirect()
        if dash_config.readonly:
            return HTMLResponse("Read-only mode: stopping is disabled.", status_code=403)
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        current = run_state.current()
        stopped = run_state.request_stop()
        if stopped and current:
            log.warning("STOP requested by user=%s for run=%s (workflow=%s)",
                        current_user(request), current.get("run_id"), current.get("workflow"))
        back = form.get("next") or "/"
        # Only a same-site absolute PATH. Reject protocol-relative ("//host") and
        # backslash ("/\\host") forms, which browsers resolve to another origin.
        if not back.startswith("/") or back.startswith(("//", "/\\")):
            back = "/"
        return RedirectResponse(f"{back}?stopped={1 if stopped else 0}", status_code=303)

    # --- live run view + SSE stream --------------------------------------
    @app.get("/run/{run_id}/live")
    def live_view(run_id: str, request: Request):
        """Permanent, addressable live page. Active -> live view; finished ->
        redirect to the report; unknown -> not found. Lets a user navigate away
        and return (e.g. after reconnecting over Tailscale)."""
        if not current_user(request):
            return login_redirect()
        if not manage.valid_run_id(run_id):
            return HTMLResponse("Invalid run id", status_code=404)
        live = run_state.live()
        if run_state.is_active() and live and live.run_id == run_id and not live.done:
            return render("live.html", request, run_id=run_id, snapshot=live.snapshot())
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
                yield sse("snapshot", {"run_id": run_id, "active": False, "done": True})
                yield sse("done", {"run_id": run_id, "active": False})
            return StreamingResponse(gone(), media_type="text/event-stream", headers=headers)

        async def gen():
            loop = asyncio.get_event_loop()
            queue: asyncio.Queue = asyncio.Queue()
            live.add_listener(loop, queue)      # register before snapshot (dedup by _seq)
            try:
                yield sse("snapshot", live.snapshot())
                if live.done:
                    yield sse("done", live.snapshot())
                    return
                while True:
                    try:
                        evt, data = await asyncio.wait_for(queue.get(), timeout=3.0)
                    except asyncio.TimeoutError:
                        yield sse("tick", live.snapshot())   # keeps the stream moving
                        if live.done:
                            yield sse("done", live.snapshot())
                            return
                        continue
                    yield sse(evt, data)
                    if evt == "run.done":
                        yield sse("done", live.snapshot())
                        return
            finally:
                live.remove_listener(loop, queue)

        return StreamingResponse(gen(), media_type="text/event-stream", headers=headers)

    # --- network topology -------------------------------------------------
    def _topology_payload(ref: str):
        """(hosts, run_meta) for a run ref ('latest' or a run_id). hosts are L3
        rows tagged with role/subnet via the shared derivation so the live page
        and the PDF report agree. Missing run -> ([], None)."""
        try:
            run = report_engine.load_run(ref, core_config)
        except Exception:  # noqa: BLE001 - a missing OR corrupt run must degrade, never 500
            return [], None
        if not isinstance(run, dict):
            return [], None
        try:
            scanner_ips = frozenset(scope_mod.local_ips())
        except Exception:  # noqa: BLE001
            scanner_ips = frozenset()
        hosts = topology_roles.topology_hosts(run.get("assets") or [], scanner_ips)
        meta = {"run_id": run.get("run_id", ""), "workflow": run.get("workflow", ""),
                "target": run.get("target", ""),
                "finished_at": run.get("finished_at", "") or run.get("started_at", "")}
        return hosts, meta

    @app.get("/topology")
    def topology_page(request: Request):
        if not current_user(request):
            return login_redirect()
        ref = request.query_params.get("run") or "latest"
        if ref != "latest" and not manage.valid_run_id(ref):
            ref = "latest"
        hosts, meta = _topology_payload(ref)
        subnet = hosts[0]["subnet"] if hosts else ""
        # Pin live-refresh to a specific historical run; blank = follow 'latest'.
        pinned = ref if ref != "latest" else ""
        return render("topology.html", request, nav_active="topology",
                      hosts=hosts, run_meta=meta, subnet=subnet, pinned_run=pinned,
                      runs=run_rows())

    @app.get("/api/topology")
    def api_topology(request: Request):
        if not current_user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        ref = request.query_params.get("run") or "latest"
        if ref != "latest" and not manage.valid_run_id(ref):
            return JSONResponse({"error": "invalid run id"}, status_code=400)
        hosts, meta = _topology_payload(ref)
        return JSONResponse({"hosts": hosts, "run": meta})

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
        rerun = request.query_params.get("rerun")
        if rerun and manage.valid_run_id(rerun):
            lj = launcher.load_launch(core_config, rerun)
            if lj:
                if lj.get("workflow") in wfs:
                    workflow = lj["workflow"]
                prefill = {"target": lj.get("target", ""), "options": lj.get("options", {})}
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
            core_config, iface_registry, default=core_config.wifi_iface)
        # v4: resolve the workflow's enrichment profile so the launcher panel
        # pre-fills budgets + active categories (all overridable per run).
        prof_opts = prefill.get("options", {})
        sel_profile = (prof_opts.get("profile") or goal_profile
                       or profile_for(core_config, workflow) or core_config.default_profile)
        enrichment = resolve_options(profile=sel_profile, config=core_config).as_dict()
        # L3: honest, readiness-aware plan preview + appliance health strip.
        plan = _scan_plan(selected_goal, workflow, sel_profile,
                          prefill.get("target", ""), _scope_list(prefill.get("target", "")))
        try:
            health = readiness_mod.system_health(core_config)
        except Exception:  # noqa: BLE001
            health = {}
        return render("scan.html", request, nav_active="scan", workflows=wfs,
                      workflow=workflow, prefill=prefill, active=run_state.current(),
                      option_groups=launcher.workflow_option_groups(core_config, workflow),
                      module_required=launcher.module_required(core_config, workflow),
                      iface_choices=iface_choices,
                      profiles=PROFILES, profile=sel_profile, enrichment=enrichment,
                      all_categories=sorted(ALL_CATEGORIES),
                      category_help=CATEGORY_HELP,
                      nse_category_meta=nse_category_meta_public(),
                      profile_presets_json=json.dumps(profile_presets_public()),
                      privileged=(bool(core_config.nmap_privileged) or os.geteuid() == 0),
                      scan_estimate=_initial_estimate(
                          workflow, prefill.get("target", ""),
                          {**(prefill.get("options", {}) or {}), "profile": sel_profile}),
                      discovery=_discovery_view(),
                      goals=goals_mod.goals_public(), selected_goal=selected_goal,
                      goal_workflows={g["key"]: g["workflow"] for g in goals_mod.goals_public()},
                      available_workflows=wfs, plan=plan.as_dict(), health=health)

    def _scope_list(target: str) -> list:
        t = (target or "").strip()
        return [t] if t else []

    def _scan_plan(goal: str, workflow: str, profile: str, target: str, scope: list):
        """Build the plan preview with the REAL readiness probe (L2). A goal with
        a not-yet-built workflow degrades gracefully to a workflow plan."""
        probe = readiness_mod.readiness_probe(core_config)
        if goal in goals_mod.GOALS:
            return goals_mod.resolve_plan(core_config, goal, profile=profile,
                                          target=target, scope=scope, readiness=probe)
        return goals_mod.workflow_plan(core_config, workflow, profile=profile,
                                       target=target, scope=scope, readiness=probe)

    def _recon_estimate(cfg, target: str) -> dict:
        from plugins.red.recon_nmap import estimate_cost
        try:
            return estimate_cost(cfg, target or "")
        except Exception:  # noqa: BLE001 — the estimate must never break the page
            return {"category": "moderate", "drivers": [], "intrusive": False}

    def _initial_estimate(workflow: str, target: str, options: dict = None) -> dict:
        """Whole-scan estimate for the first page render. Seeded with the selected
        profile (+ any prefilled options) so the DERIVED recon state (-sV / -O /
        technique / ports) reflects the chosen goal/depth on the FIRST render — not
        only after the first form change. The client re-estimates on every change."""
        try:
            return launcher.global_estimate(core_config, workflow, options or {},
                                            target or "")
        except Exception:  # noqa: BLE001 — the estimate must never break the page
            return {"category": "moderate", "drivers": [], "intrusive": False}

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
            return JSONResponse({"error": str(e)}, status_code=400)
        try:
            est = launcher.global_estimate(core_config, workflow, options,
                                           form.get("target", ""))
        except Exception:  # noqa: BLE001 — the estimate must never break the page
            est = {"category": "moderate", "drivers": [], "intrusive": False}
        return JSONResponse(est)

    @app.get("/api/scan/this-network")
    def api_this_network(request: Request):
        """L4 'this network' preset: the lab subnet(s), excluding the uplink.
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
        scope = _scope_list(target)
        if goal and goal not in goals_mod.GOALS:
            return JSONResponse({"error": "unknown goal"}, status_code=404)
        if not goal and workflow not in load_workflows(core_config):
            return JSONResponse({"error": "unknown workflow"}, status_code=404)
        try:
            plan = _scan_plan(goal, workflow, profile, target, scope)
        except Exception:  # noqa: BLE001 — the preview must never 500
            return JSONResponse({"error": "could not resolve plan"}, status_code=400)
        try:
            health = readiness_mod.system_health(core_config)
        except Exception:  # noqa: BLE001
            health = {}
        return JSONResponse({"plan": plan.as_dict(), "health": health})

    # --- smart target discovery ------------------------------------------
    def _discovery_view() -> dict:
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
        return {"configured_mode": prefs["mode"], "mode": eff_mode, "note": note,
                "seconds": prefs["seconds"], "wifi_available": bool(free_mon),
                "busy_holder": busy_holder, "subnet": discovery_mod.default_subnet()}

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
        seconds = form.get("seconds") or settings_mod.discovery_prefs(core_config)["seconds"]
        # nmap -sn sweep blocks for its duration; keep it off the event loop too.
        result = await run_in_threadpool(
            discovery_mod.discover_hosts, form.get("subnet", ""), seconds)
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
        try:
            manage.delete_run(core_config, run_id)
        except ValueError as e:
            return HTMLResponse(f"Invalid run id: {escape(str(e))}", status_code=400)
        assets_mod.invalidate(assets_cache)
        return RedirectResponse("/runs?deleted=1&failed=0", status_code=303)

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
        deleted, failed, errors = manage.bulk_delete(core_config, ids)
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
                      esp=esp_mod.esp_panel(core_config, app.state.esp_bridge),
                      can_run=("esp_monitor" in wfs) and not dash_config.readonly,
                      active=run_state.current())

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
        }
        # Always render the full page; the toggle reflects `bridge_enabled` and the
        # command controls are live only when the bridge is on (never a dead end).
        return render("esp_control.html", request, nav_active="esp",
                      bridge_enabled=enabled, alive=alive, seed=seed,
                      commands=esp_control_mod.COMMANDS, modes=esp_control_mod.MODES)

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
        ok = app.state.esp_bridge.send_command(cmd)
        log.info("esp command user=%s cmd=%r ok=%s", current_user(request), cmd, ok)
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
        return StreamingResponse(
            esp_control_mod.esp_stream_events(app.state.esp_bridge),
            media_type="text/event-stream", headers=headers)

    # --- interfaces (read-only live panel + mode-assignment control) ------
    def _render_interfaces(request: Request, notice=None, notice_err=False):
        return render("interfaces.html", request, nav_active="interfaces",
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
        tok = ws.cookies.get(SESSION_COOKIE)
        user = read_session(tok, dash_config.secret) if tok else None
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

    # --- assets inventory -------------------------------------------------
    @app.get("/assets")
    def assets_page(request: Request):
        if not current_user(request):
            return login_redirect()
        return render("assets.html", request, nav_active="assets",
                      hosts=assets_mod.aggregate(core_config, assets_cache))

    @app.get("/assets/{key}")
    def asset_detail(key: str, request: Request):
        if not current_user(request):
            return login_redirect()
        data = assets_mod.aggregate(core_config, assets_cache)
        host = next((h for h in data if h["key"] == key), None)
        if host is None:
            return HTMLResponse(f"Host not found: {escape(key)}", status_code=404)
        return render("asset_detail.html", request, nav_active="assets", host=host)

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
                      schedules=scheduler.list(), workflows=wfs, offensive=offensive,
                      workflow=sel, sel_offensive=offensive.get(sel, False),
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
            scheduler.create(workflow, form.get("target", ""), options,
                             form.get("kind", "interval"),
                             every_hours=form.get("every_hours"), at=form.get("at"),
                             dow=form.get("dow"))
        except ValueError as e:
            return HTMLResponse(f"Cannot schedule: {escape(str(e))}", status_code=400)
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
        scheduler.delete(sched_id)
        return RedirectResponse("/schedule?msg=deleted", status_code=303)

    # --- settings ---------------------------------------------------------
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
        return render("settings.html", request, nav_active="settings",
                      cfg={"nmap_timing": core_config.nmap_timing,
                           "nmap_top_ports": core_config.nmap_top_ports,
                           "nmap_timeout": core_config.nmap_timeout,
                           "wifi_iface": core_config.wifi_iface,
                           "nmap_privileged": core_config.nmap_privileged,
                           "authorized_lab": core_config.authorized_lab},
                      pins={f: settings_mod.env_pinned(f)
                            for f in ("readonly", "nmap_timing", "nmap_top_ports",
                                      "nmap_timeout", "wifi_iface", "nmap_privileged",
                                      "authorized_lab")},
                      info={"version": _version(), "modules": modules, "runs": runs,
                            "free_gb": round(free / 1e9, 1) if free >= 0 else "?"},
                      discovery=settings_mod.discovery_prefs(core_config),
                      prov=prov_mod.redacted(prov_mod.load_provisioning(core_config)),
                      prov_ifaces=prov_disc.ap_capable_interfaces(core_config),
                      mgmt=mgmt_mod.redacted(mgmt_mod.load_mgmt_ap(core_config)),
                      mgmt_ifaces=interfaces_mod.mgmt_ap_interface_choices(
                          core_config, iface_registry,
                          selected=mgmt_mod.load_mgmt_ap(core_config).get(
                              "mgmt_ap_ifname", ""),
                          iface_info=prov_disc.ap_capable_interfaces(core_config)),
                      shell_enabled=dash_config.shell_enabled,
                      terminal_password_set=dash_config.terminal_password_set,
                      msg=request.query_params.get("msg"))

    @app.post("/settings/password")
    async def settings_password(request: Request):
        if not current_user(request):
            return login_redirect()
        form = await _parse_form(request)
        if not csrf_ok(request.cookies.get(CSRF_COOKIE), form.get("csrf")):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        if not verify_password(form.get("current", ""), dash_config.password_hash):
            return RedirectResponse("/settings?msg=badcurrent", status_code=303)
        new = form.get("new", "")
        if len(new) < 8:
            return RedirectResponse("/settings?msg=tooshort", status_code=303)
        if new != form.get("confirm", ""):
            return RedirectResponse("/settings?msg=mismatch", status_code=303)
        # Re-hash + persist, and ROTATE the session-signing secret so every
        # previously issued session cookie is invalidated (a password change must
        # log out all other sessions). Re-issue THIS browser a fresh cookie signed
        # with the new secret so the operator who just changed it stays logged in.
        dash_config.password_hash = hash_password(new)
        dash_config.secret = secrets.token_hex(32)
        save_dash_config(dash_config)
        resp = RedirectResponse("/settings?msg=pwchanged", status_code=303)
        resp.set_cookie(SESSION_COOKIE,
                        make_session(dash_config.user, dash_config.secret),
                        httponly=True, samesite="strict", max_age=43200)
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
        if "wifi_iface" in form:
            changes["wifi_iface"] = form["wifi_iface"]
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

        def checkbox(name: str) -> bool:
            return form.get(name) in ("1", "on", "true")

        updates = {
            "provisioning_enabled": checkbox("provisioning_enabled"),
            "ap_hidden": checkbox("ap_hidden"),
            "show_dashboard_link": checkbox("show_dashboard_link"),
            "dashboard_on_ap": checkbox("dashboard_on_ap"),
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
        ok, errors, warnings, _ = prov_mod.save_provisioning(
            core_config, updates,
            iface_info=(iface_info or None), shared_subnets=shared)
        if not ok:
            log.info("provisioning settings rejected: %s", errors)
            return RedirectResponse("/settings?msg=provinvalid#provisioning",
                                    status_code=303)
        log.info("provisioning settings saved user=%s enabled=%s",
                 current_user(request), updates["provisioning_enabled"])
        tag = "provwarn" if warnings else "provsaved"
        return RedirectResponse(f"/settings?msg={tag}#provisioning", status_code=303)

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

        def checkbox(name: str) -> bool:
            return form.get(name) in ("1", "on", "true")

        updates = {
            "mgmt_ap_enabled": checkbox("mgmt_ap_enabled"),
            "mgmt_ap_hidden": checkbox("mgmt_ap_hidden"),
            "share_internet": checkbox("share_internet"),
        }
        for key in ("mgmt_ap_ifname", "mgmt_ap_ssid", "mgmt_ap_ip", "mgmt_ap_prefix",
                    "mgmt_ap_hostname"):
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
        ok, errors, warnings, _ = mgmt_mod.save_mgmt_ap(
            core_config, updates, iface_info=(iface_info or None),
            shared_subnets=shared, uplink_iface=uplink)
        if not ok:
            log.info("mgmt-ap settings rejected: %s", errors)
            return RedirectResponse("/settings?msg=mgmtinvalid#mgmt-ap",
                                    status_code=303)
        log.info("mgmt-ap settings saved user=%s enabled=%s",
                 current_user(request), updates["mgmt_ap_enabled"])
        # A disable always succeeds (any blocking checks are downgraded in save_mgmt_ap);
        # show a clean "saved" rather than an interface warning you can't act on while off.
        tag = "mgmtwarn" if (warnings and updates["mgmt_ap_enabled"]) else "mgmtsaved"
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
            active=run_state.current(),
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
            events=None, run_id=None, enrich=None) -> None:
    """Background scan runner. Passes the per-run config + shared EventBus +
    pre-assigned run_id to the orchestrator and streams its logs into the live
    view. The offensive gate follows the appliance's lab-authorization setting
    (run_config.authorized_lab, controlled in Settings; default authorized): when
    it is off, offensive modules are refused exactly as before. A cooperative stop
    predicate lets the operator abort between steps; on finish/stop/error any
    interface the run still holds is released (no stuck reservation)."""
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
                                  should_stop=run_state.stop_requested, options=enrich)
    except Exception as e:  # noqa: BLE001
        log.error("dashboard-triggered run failed: %s", e)
        if live:
            live.finalize(error=str(e))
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
        if run_id and live:
            try:
                _save_console(run_config, run_id, live.log)
            except Exception as e:  # noqa: BLE001 — never fail a run over this
                log.warning("run %s: console persist failed: %s", run_id, e)
        run_state.finish()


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
