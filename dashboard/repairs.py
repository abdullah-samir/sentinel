# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The page Repairs: what to do first, what that would change, how it is done, and the check
that proves it.

``reporting.repairs`` knows all of that. Here it becomes two pages (the list and one thing to
do), one answer for the ticks of "What if", and the few buttons. :func:`register` adds them to
the dashboard; it is told by :class:`Around` how the dashboard signs people in and starts a
scan, so that a check goes through the same door as every other scan.
"""
from __future__ import annotations

import logging
import threading
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple

from fastapi import BackgroundTasks, FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from core import orchestrator
from core.device_kinds import describe
from dashboard import manage
from reporting.repairs import board as board_mod
from reporting.repairs import cases, check, decisions, whatif, words
from reporting.repairs.board import Board, Entry
from reporting.repairs.rules import load as load_rules

log = logging.getLogger("sentinel.dashboard.repairs")

BEST = 3
MOST_TICKS = 200
# What a button did, for the line at the top of the page it leads to.
_SAID = {"accept": "Noted. It is left as it is, and it still counts in the grade.",
         "take-back": "Noted. It is on the list again.",
         "done": "Noted. If a scan reports it again, it comes back to the list by itself.",
         "not-done": "Noted. It is on the list again."}


class Around(NamedTuple):
    """What the dashboard lends to these pages."""
    readonly: Callable[[], bool]
    user: Callable[[Request], Optional[str]]
    login: Callable[[], Response]
    render: Callable[..., HTMLResponse]
    form: Callable[[Request], Any]                    # -> the fields; awaited
    form_ok: Callable[[Request, Dict[str, str]], bool]
    refuse: Callable[[Request, int, str, str], HTMLResponse]
    active: Callable[[], Optional[dict]]
    resolve: Callable[..., str]                       # the target within the declared scope
    begin: Callable[[str, str, dict], Optional[tuple]]
    scan: Callable[..., None]


class Known:
    """The story of the stored scans, read again only when one of them has changed."""

    def __init__(self, config, active: Callable[[], Optional[dict]]) -> None:
        self._config, self._active = config, active
        self._lock = threading.Lock()
        self._mark: Optional[str] = None
        self._story: Optional[cases.Story] = None

    def running(self) -> str:
        return str((self._active() or {}).get("result_id") or "")

    def story(self) -> cases.Story:
        with self._lock:
            # A scan that is still going on saves its result again and again.
            mark = manage.results_signature(self._config, skip=self.running())
            if self._story is None or mark != self._mark:
                self._story, self._mark = cases.load(self._config), mark
            return self._story

    def board(self) -> Board:
        story = self.story()
        return board_mod.make(story, decisions.load(self._config),
                              board_mod.names_of(self._config, story), self.running())

    def entry(self, case_id: str) -> Tuple[cases.Story, Optional[Entry]]:
        story = self.story()
        case = story.find(case_id)
        return story, None if case is None else board_mod.entry(
            case, story, decisions.load(self._config), board_mod.names_of(self._config, story),
            load_rules(), self.running())

    def on_device(self, key: str) -> List[Entry]:
        """What is to do on one device, the best first. Never raises: the page of a device
        has more to show than this."""
        try:
            b = self.board()
            entries = [*b.todo, *(e for _title, few in b.small for e in few), *b.away]
            return [e for e in entries if key in (e.device.key, *e.device.old_keys)]
        except Exception as e:  # noqa: BLE001
            log.warning("no things to do for a device: %s", e)
            return []

    def of_run(self, run: dict) -> Dict[str, str]:
        """The thing to do of each finding of a run: finding id -> id of the thing to do."""
        try:
            return self.story().filed.get(str(run.get("run_id")), {})
        except Exception as e:  # noqa: BLE001
            log.warning("no things to do for a report: %s", e)
            return {}


def what_if(b: Board, ticked: Sequence[str], best: bool = False) -> Dict[str, Any]:
    """The grades now and with the ticked things done."""
    offered = [*b.todo, *(e for _title, few in b.small for e in few)]
    if best:
        chosen = whatif.best(b.here, [e.case for e in offered], BEST)
        ticked = [c.id for c in chosen]
    ids = [e.id for e in offered if e.id in set(ticked[:MOST_TICKS])]
    then = whatif.outcome(b.here, ids)
    names = {e.device.key: e.on for e in offered}
    touched = dict.fromkeys(e.device.key for e in offered if e.id in ids)
    rows = [{"name": names[key], "before": b.now.devices[key], "after": then.devices[key]}
            for key in touched]
    return {"ids": ids, "before": b.now, "after": then, "devices": rows,
            "worst": max(b.here, key=lambda d: then.devices[d.key].rank, default=None)}


def register(app: FastAPI, config, around: Around) -> Known:
    """Add the pages. Returns what the other pages ask about things to do."""
    known = Known(config, around.active)

    @app.get("/repairs")
    def repairs_page(request: Request):
        if not around.user(request):
            return around.login()
        b, query = known.board(), request.query_params
        return around.render("repairs.html", request, nav_active="repairs", b=b, words=words,
                             describe_kind=describe,
                             what=what_if(b, query.getlist("without"), "best" in query))

    @app.get("/api/repairs/what-if")
    def repairs_what_if(request: Request):
        if not around.user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        b, query = known.board(), request.query_params
        what = what_if(b, query.getlist("without"), "best" in query)
        part = around.render("_repairs_whatif.html", request, b=b, what=what)
        return JSONResponse({"ids": what["ids"], "html": part.body.decode("utf-8")})

    @app.get("/repairs/{case_id}")
    def repair_page(case_id: str, request: Request):
        if not around.user(request):
            return around.login()
        story, entry = known.entry(case_id)
        if entry is None:
            return around.refuse(request, 404, "Not on the list", "No saved scan knows this thing "
                                 "to do. The scans that knew it may have been deleted.")
        case = entry.case
        plan = check.plan(case, entry.device, root=config.nmap_privileged,
                          neighbours=check.neighbours() if case.open else {})
        return around.render(
            "repair.html", request, nav_active="repairs", e=entry, case=case, words=words,
            describe_kind=describe,
            steps=case.action.steps(entry.device.kind), plan=plan, days=decisions.DAYS,
            proof=words.changes(case.periods[-1].answers),
            other=around.active() is not None,
            said=_SAID.get(request.query_params.get("said", "")))

    @app.get("/api/repairs/{case_id}")
    def repair_state(case_id: str, request: Request):
        """Is its check still going on? (The page asks while it waits.)"""
        if not around.user(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        active = around.active() or {}
        _story, entry = known.entry(case_id)
        running = entry is not None and entry.verdict.value == check.RUNNING
        return JSONResponse({"running": running, "step": active.get("step") or ""})

    @app.post("/repairs/{case_id}/{verb}")
    async def repair_do(case_id: str, verb: str, request: Request, tasks: BackgroundTasks):
        if not around.user(request):
            return around.login()
        if around.readonly():
            return HTMLResponse("Read-only mode: nothing can be changed.", status_code=403)
        form = await around.form(request)
        if not around.form_ok(request, form):
            return HTMLResponse("CSRF validation failed.", status_code=403)
        _story, entry = await run_in_threadpool(known.entry, case_id)
        if entry is None or verb not in ("check", *_SAID):
            return around.refuse(request, 404, "Not on the list",
                                 "No saved scan knows this thing to do.")
        if verb == "check":
            return await _start_check(request, entry, tasks)
        try:
            _decide(verb, entry, form)
        except ValueError as e:
            return around.refuse(request, 400, "Not noted", f"Nothing was changed: {e}.")
        except OSError as e:
            return around.refuse(request, 500, "Not saved", f"It could not be stored: {e}")
        return RedirectResponse(f"/repairs/{entry.id}?said={verb}", status_code=303)

    def _decide(verb: str, entry: Entry, form: Dict[str, str]) -> None:
        if verb == "accept":
            days = {**{str(d): d for d in decisions.DAYS}, "open": None}
            if form.get("days") not in days:
                raise ValueError("choose for how long")
            decisions.accept(config, entry.case, days[form["days"]], form.get("reason"))
        elif verb == "take-back":
            decisions.take_back(config, entry.case)
        elif not entry.case.action.listen_only:
            raise ValueError("a check can prove this, so it has a button for one")
        else:
            decisions.say_done(config, entry.case, verb == "done")

    async def _start_check(request: Request, entry: Entry, tasks: BackgroundTasks) -> Response:
        near = await run_in_threadpool(check.neighbours)
        plan = check.plan(entry.case, entry.device, root=config.nmap_privileged, neighbours=near)
        if plan.why_not:
            return around.refuse(request, 409, "This cannot be checked now", plan.why_not)
        try:
            target = await run_in_threadpool(around.resolve, plan.workflow, plan.target,
                                             plan.options)
        except (orchestrator.ScopeError, ValueError) as e:
            return around.refuse(request, 400, "Outside the scope", f"Nothing was scanned: {e}")
        began = around.begin(plan.workflow, target, plan.options)
        if began is None:
            return around.refuse(request, 409, "Another scan is running",
                                 "Only one scan runs at a time. Check this again when it has "
                                 "ended; nothing was started.")
        run_id, run_config, events, enrich = began
        try:
            decisions.note_check(config, entry.case, run_id)
        except OSError as e:                      # its result still counts, as of any scan
            log.warning("the check of a repair could not be noted: %s", e)
        tasks.add_task(around.scan, plan.workflow, target, run_config, events, run_id, enrich)
        return RedirectResponse(f"/repairs/{entry.id}", status_code=303)

    return known
