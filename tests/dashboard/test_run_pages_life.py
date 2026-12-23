# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the dashboard says about a scan while it runs, once it has lost its process, and when
its last results could not be saved, whoever started it: here, on the front panel or on the
command line."""
from __future__ import annotations

import errno
import json
import re
import shutil
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

import dashboard.app as app_mod
from core import readiness
from core.schema import utcnow_iso
from core.store import NotSaved
from dashboard import manage, run_sampler
from dashboard.live import LiveRun
from reporting import report_engine
from tests.dashboard.test_v5_dashboard import login, make_env, seed_run

JS = Path(__file__).resolve().parents[2] / "dashboard" / "static" / "js"
STEPS = [{"module": "red.recon_nmap", "status": "ran", "seconds": 12.5},
         {"module": "red.detect", "status": "running", "seconds": 0.0}]
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")


@pytest.fixture
def env(tmp_path):
    cfg, _, app = make_env(tmp_path)
    with open(tmp_path / "workflows" / "workflows.yaml", "a", encoding="utf-8") as fh:
        fh.write("three: { steps: [red.recon_nmap, red.detect, blue.vuln_match] }\n")
    c, csrf = login(app)
    return cfg, app, c, csrf


def checkpoint(cfg, run_id, **more):
    """The file of a scan at work, as the engine saves it after each step."""
    seed_run(cfg, run_id, **{"started": utcnow_iso(), "finished_at": "", "workflow": "three",
                             "stats": {"steps": STEPS}, **more})


@contextmanager
def outside_scan(cfg, run_id):
    """A scan that another process runs. Leaving it is what kill -9 does to that process: the
    kernel takes the run slot back, and the file stays as the last checkpoint left it."""
    with readiness.run_lock(cfg, "three", "10.77.0.0/24"):
        readiness.name_run(cfg, run_id)
        checkpoint(cfg, run_id)
        yield


def saved(cfg, run_id):
    return json.loads((cfg.results_dir / f"{run_id}.json").read_text(encoding="utf-8"))


def words(html):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


def row(c, run_id, path="/runs"):
    return words(re.search(rf'<tr class="runrow" data-id="{run_id}">.*?</tr>', c.get(path).text,
                           re.S).group(0))


# --- while it runs ---------------------------------------------------------------------
def test_a_scan_that_somebody_else_started_is_shown_as_running(env):
    cfg, _, c, _ = env
    with outside_scan(cfg, "run-out"):
        page = c.get("/run/run-out").text
        assert "This scan is still running" in page and "never finished" not in page
        assert "/run/run-out/live" not in page           # there is nothing to watch it with
        assert "running" in row(c, "run-out") and "running" in row(c, "run-out", "/")
        assert "Three (running)" in words(c.get("/").text)


def test_the_page_of_the_dashboards_own_scan_leads_to_the_live_view(env):
    cfg, app, c, _ = env
    app.state.run_state.try_start("three", "10.77.0.0/24", "run-own")
    checkpoint(cfg, "run-own")
    page = c.get("/run/run-own").text
    assert "This scan is still running" in page
    assert '<a href="/run/run-own/live">Watch it live</a>' in page


def test_only_the_running_scan_is_called_running(env):
    cfg, _, c, _ = env
    checkpoint(cfg, "run-lost")
    with outside_scan(cfg, "run-out"):
        assert "not finished" in row(c, "run-lost") and "running" not in row(c, "run-lost")
        assert "This scan never finished" in c.get("/run/run-lost").text


@pytest.mark.parametrize("named", [True, False])
def test_a_scan_of_somebody_else_cannot_be_deleted_while_it_runs(env, named, monkeypatch):
    """Its next save would bring the result back, but not the captured traffic."""
    cfg, _, c, csrf = env
    if not named:                                        # an engine that does not say which
        monkeypatch.setattr(readiness, "name_run", lambda config, run_id: None)
    seed_run(cfg, "run-old")
    capture = Path(cfg.captures_dir) / "run-out.pcap"
    capture.write_bytes(b"x")
    with outside_scan(cfg, "run-out"):
        r = c.post("/run/run-out/delete", data={"csrf": csrf}, follow_redirects=False)
        assert r.status_code == 409 and "still being written" in r.text
        r = c.post("/runs/delete", data={"csrf": csrf, "run_ids": "run-out,run-old"},
                   follow_redirects=False)
        assert r.headers["location"] == "/runs?deleted=1&failed=1"
        assert capture.exists() and saved(cfg, "run-out")
        assert not (cfg.results_dir / "run-old.json").exists()
    r = c.post("/run/run-out/delete", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and not capture.exists()


def test_lists_are_not_loaded_again_at_each_checkpoint_of_a_scan(env):
    cfg, _, c, _ = env
    seed_run(cfg, "run-old")

    def signature():
        return c.get("/api/status").json()["runs"]
    with outside_scan(cfg, "run-out"):
        seen = {signature()}
        for n in range(3):
            checkpoint(cfg, "run-out", assets=[{"ip": f"10.77.0.{n}"}] * n)
            seen.add(signature())
        assert len(seen) == 1
    assert signature() not in seen                       # it has ended: that is news


# --- once it has lost its process ------------------------------------------------------
def test_a_scan_that_was_killed_is_marked_while_the_dashboard_runs(env):
    cfg, app, c, _ = env
    with outside_scan(cfg, "run-out"):
        app.state.scheduler.tick()
        assert saved(cfg, "run-out")["stats"] == {**saved(cfg, "run-out")["stats"], "steps": STEPS}
    # true at once, before anything is written
    assert "not finished" in row(c, "run-out") and "running" not in row(c, "run-out", "/")
    assert "Three (not finished)" in words(c.get("/").text)
    assert "This scan never finished" in c.get("/run/run-out").text

    app.state.scheduler.tick()
    stats = saved(cfg, "run-out")["stats"]
    assert stats["status"] == "error" and stats["status_reason"].startswith("cut off before")
    assert "failed" in row(c, "run-out") and "This scan failed" in c.get("/run/run-out").text
    before = (cfg.results_dir / "run-out.json").stat().st_mtime_ns
    app.state.scheduler.tick()
    assert (cfg.results_dir / "run-out.json").stat().st_mtime_ns == before


def test_the_steps_of_a_marked_run_say_what_became_of_them(env):
    cfg, app, c, _ = env
    checkpoint(cfg, "run-out")
    app.state.scheduler.tick()
    ran, cut, missing = saved(cfg, "run-out")["stats"]["steps"]
    assert ran == STEPS[0]
    assert (cut["module"], cut["status"]) == ("red.detect", "stopped")
    assert (missing["module"], missing["status"]) == ("blue.vuln_match", "not_run")
    assert cut["reason"] == missing["reason"] and "cut off" in cut["reason"]
    table = words(re.search(r"<h3>Steps</h3>.*?</table>", c.get("/run/run-out").text, re.S).group(0))
    assert "red.recon_nmap ran 12 s" in table and "red.detect stopped — cut off" in table
    assert "blue.vuln_match not run — cut off" in table and "running" not in table


def test_the_report_tells_a_step_that_was_cut_off_from_one_that_never_ran(env):
    cfg, app, c, _ = env
    checkpoint(cfg, "run-out")
    app.state.scheduler.tick()
    report = words(c.get("/run/run-out/report").text)
    assert "2 modules did not run or did not finish" in report
    assert "Their checks are missing from this report, or only partly in it." in report
    assert "Detection templates: cut off" in report and "CVE matching: not reached" in report

    seed_run(cfg, "run-ok", stats={"steps": [STEPS[0], {"module": "red.detect", "status": "skipped",
                                                        "reason": "no templates"}]})
    report = words(c.get("/run/run-ok/report").text)
    assert "1 module did not run" in report and "did not finish" not in report
    assert "Their checks are missing from this report." in report
    assert "Detection templates: no templates" in report


def test_a_look_at_the_saved_runs_costs_nothing_until_something_was_written(env, monkeypatch):
    cfg, app, _, _ = env
    looks = []
    rows = manage.RunSummaries.rows
    monkeypatch.setattr(manage.RunSummaries, "rows",
                        lambda self, config: looks.append(1) or rows(self, config))
    seed_run(cfg, "run-ok")
    app.state.scheduler.tick()
    assert looks
    del looks[:]
    app.state.scheduler.tick()
    with outside_scan(cfg, "run-out"):
        app.state.scheduler.tick()
    assert looks == []
    app.state.scheduler.tick()
    assert looks and saved(cfg, "run-out")["stats"]["status"] == "error"


def test_a_scan_that_begins_while_another_one_is_marked_is_not_missed(env, monkeypatch):
    cfg, app, _, _ = env
    checkpoint(cfg, "run-lost")
    mark, scan = app_mod._mark_cut_off_runs, outside_scan(cfg, "run-out")
    with monkeypatch.context() as m:
        m.setattr(app_mod, "_mark_cut_off_runs", lambda *a, **k: (mark(*a, **k), scan.__enter__()))
        app.state.scheduler.tick()
    scan.__exit__(None, None, None)                      # killed before it saved anything more
    app.state.scheduler.tick()
    assert saved(cfg, "run-out")["stats"]["status"] == "error"


def test_a_scan_that_saves_while_it_is_being_marked_is_alive_after_all(env, monkeypatch):
    """Whoever writes the file has not lost its process, even when nobody holds the run slot."""
    cfg, _, _, _ = env
    checkpoint(cfg, "run-out")
    steps_for = app_mod.steps_for

    def meanwhile(*args):
        checkpoint(cfg, "run-out", assets=[{"ip": "10.77.0.1"}])
        return steps_for(*args)
    monkeypatch.setattr(app_mod, "steps_for", meanwhile)
    assert app_mod._mark_cut_off_runs(cfg) == 0
    now = saved(cfg, "run-out")
    assert now["assets"] == [{"ip": "10.77.0.1"}] and "status" not in now["stats"]
    assert [p.name for p in cfg.results_dir.iterdir()] == ["run-out.json"]


def test_read_only_mode_does_not_keep_a_dead_run_alive(tmp_path):
    cfg, _, app = make_env(tmp_path, readonly=True)
    checkpoint(cfg, "run-out")
    app.state.scheduler.tick()
    assert saved(cfg, "run-out")["stats"]["status"] == "error"


def test_a_mark_that_cannot_be_written_stops_neither_the_schedules_nor_the_start(env, monkeypatch):
    cfg, app, c, _ = env
    checkpoint(cfg, "run-out")
    tries = []

    def full(*args, **kwargs):
        tries.append(1)
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(app_mod.tempfile, "mkstemp", full)
    app.state.scheduler.tick()
    app.state.scheduler.tick()
    assert len(tries) == 1                               # not again before something changes
    assert "status" not in saved(cfg, "run-out")["stats"]
    assert "not finished" in row(c, "run-out")


# --- how long it has been running ------------------------------------------------------
def test_the_time_a_scan_takes_does_not_follow_the_clock_of_the_appliance(env, monkeypatch):
    cfg, app, c, _ = env
    live = app.state.run_state.try_start("three", "10.77.0.0/24", "run-own")
    live._began -= 60
    live.on_event("run.start", {"run_id": "run-own", "steps_total": 3})
    live.on_event("step.start", {"name": "red.recon_nmap", "index": 1})
    real = time.time
    with monkeypatch.context() as m:                     # the time arrives over the network
        m.setattr(time, "time", lambda: real() + 7200)
        live.on_event("step.skip", {"name": "red.recon_nmap", "index": 1, "reason": "no nmap"})
        eta = live.eta()
        assert 60 <= eta["elapsed"] < 90 and eta["remaining"] < 300
        assert 0 <= live.progress()["steps"][0]["seconds"] < 30
        assert 60 <= c.get("/api/status").json()["active"]["elapsed"] < 90
    app.state.run_state.finish()
    with outside_scan(cfg, "run-out"), monkeypatch.context() as m:
        m.setattr(time, "time", lambda: real() + 7200)
        assert 0 <= c.get("/api/status").json()["active"]["elapsed"] < 30


def test_the_resource_curve_does_not_follow_the_clock_of_the_appliance(env, monkeypatch):
    cfg, _, _, _ = env
    monkeypatch.setattr(run_sampler, "read_resources", lambda **kw: {})
    sampler, real = run_sampler.ResourceSampler(None, cfg, "run-own"), time.time
    sampler._sample()
    monkeypatch.setattr(time, "time", lambda: real() + 7200)
    sampler._sample()
    first, second = (s["t"] for s in sampler._samples)
    assert 0 <= first <= second < 30


def test_the_time_of_an_ended_scan_stands_still():
    live = LiveRun("run-own", "three", "10.77.0.0/24")
    live._began -= 60
    live.finalize()
    live._began, live._ended = live._began - 500, live._ended - 500      # ten minutes later
    assert 60 <= live.eta()["elapsed"] < 90


@needs_node
def test_the_scan_indicator_counts_on_from_what_the_appliance_said():
    js = r"""
      const els = {}, on = {}, timers = [];
      const el = id => els[id] = els[id] || { id, textContent: "", hidden: false, attrs: {},
        hasAttribute(k) { return k in this.attrs; }, getAttribute(k) { return this.attrs[k] ?? null; },
        addEventListener() {}, querySelector: () => null };
      let up = 5000, status = null;                          // milliseconds since the page loaded
      Date.now = () => Date.UTC(2031, 0, 1);                 // this phone lives in another year
      Object.defineProperty(globalThis, "performance", { value: { now: () => up } });
      globalThis.document = { hidden: false, getElementById: el, querySelectorAll: () => [],
        body: { classList: { toggle() {} } }, dispatchEvent() {},
        addEventListener: (k, f) => on[k] = f };
      globalThis.window = { addEventListener() {} };
      globalThis.CustomEvent = class {};
      globalThis.setInterval = (f, ms) => timers.push([f, ms]);
      globalThis.fetch = () => Promise.resolve({ ok: true, status: 200,
        json: () => Promise.resolve({ active: status, runs: "x" }) });
      const [src, began] = process.argv.slice(1);
      el("live-indicator").attrs = { "data-run": "run-own", "data-elapsed": began };
      eval(require("fs").readFileSync(src, "utf8"));
      const said = [], look = () => said.push(el("li-elapsed").textContent);
      const each = timers.find(t => t[1] === 1000)[0];
      (async () => {
        look(); up += 5000; each(); look();
        status = { run_id: "run-own", title: "Three", target: "", elapsed: 3700.4 };
        on.visibilitychange();
        for (let i = 0; i < 20; i++) await null;
        look(); up += 60000; each(); look();
        console.log(JSON.stringify(said));
      })();
    """
    def said(began):
        r = subprocess.run(["node", "-e", js, str(JS / "status.js"), began], capture_output=True,
                           text=True, timeout=30, check=False)
        assert r.returncode == 0, r.stderr
        return json.loads(r.stdout)
    assert said("75.2") == ["· 1m 15s", "· 1m 20s", "· 1h 1m 40s", "· 1h 2m 40s"]
    assert said("")[:2] == ["", ""]                      # a scan that did not say


# --- when its last results could not be saved ------------------------------------------
FULL = OSError(errno.ENOSPC, "No space left on device")


def run_here(app, cfg, monkeypatch, problem, first=lambda: None):
    """The dashboard's own scan `run-own`, whose engine gives up with `problem`."""
    live = app.state.run_state.try_start("three", "10.77.0.0/24", "run-own")

    def engine(*args, **kwargs):
        first()
        if isinstance(problem, NotSaved):                # the engine says so before it raises
            live.on_event("run.done", {"run_id": "run-own", "status": "error",
                                       "status_reason": str(problem)})
            assert not live.done                         # nobody knows yet whether there is a result
        raise problem
    monkeypatch.setattr(app_mod.orchestrator, "run_workflow", engine)
    return app_mod._bg_run("three", "10.77.0.0/24", cfg, app.state.run_state, run_id="run-own")


def test_a_scan_whose_end_was_not_saved_says_so_and_where_to_make_room(env, monkeypatch):
    cfg, app, c, _ = env
    assert run_here(app, cfg, monkeypatch, NotSaved(FULL), lambda: checkpoint(cfg, "run-own")) == ""
    told = app.state.run_state.live().progress()
    assert told["error"] == "not saved: the disk is full"
    assert told["done"] and told["disk_full"] and told["saved"] and told["status"] == "error"
    said = [e["event"] for e in app.state.run_state.live().snapshot()["log"]]
    assert said.count("run.done") == 1

    page = c.get("/run/run-own").text
    assert "They were not saved: the disk was full." in page and "never finished" not in page
    assert '<a href="/health">Health</a>' in page and '<a href="/runs">runs</a>' in page
    assert "not finished" in row(c, "run-own")

    app.state.scheduler.tick()                           # there is room again
    stats = saved(cfg, "run-own")["stats"]
    assert stats["status"] == "error"
    assert stats["status_reason"] == "its last results were not saved: the disk was full"
    assert [s["status"] for s in stats["steps"]] == ["ran", "stopped"]   # the third may have run
    assert "Its last results were not saved: the disk was full." in c.get("/run/run-own").text


@pytest.mark.parametrize("path", ["report", "export/html", "export/md", "export/pdf"])
def test_a_report_is_shown_without_writing_it_to_the_disk(env, monkeypatch, path):
    """There may be no room, and the file that the command line made is nobody else's."""
    cfg, _, c, _ = env
    monkeypatch.setattr(report_engine, "write_pdf", lambda html, path: "PDF not written: no room")
    checkpoint(cfg, "run-own")
    kept = cfg.reports_dir / "run-own.html"
    kept.write_text("made earlier", encoding="utf-8")
    r = c.get(f"/run/run-own/{path}")
    assert r.status_code == 200 and "10.0.0.0/24" in r.text
    assert ("<html" in r.text) == (path != "export/md")
    assert list(cfg.reports_dir.iterdir()) == [kept]
    assert kept.read_text(encoding="utf-8") == "made earlier"


@pytest.mark.parametrize("status,said", [("complete", ""), ("stopped", "stopped early")])
def test_a_scan_that_only_lacks_the_note_about_its_alert_is_not_called_incomplete(
        env, monkeypatch, status, said):
    """The engine saves what it found before it sends the alert, and once more after it."""
    cfg, app, c, _ = env
    run_here(app, cfg, monkeypatch, NotSaved(FULL), lambda: checkpoint(
        cfg, "run-own", finished_at=utcnow_iso(), stats={"steps": STEPS[:1], "status": status}))
    page = c.get("/run/run-own").text
    assert "<strong>Everything this scan found is saved</strong>" in page and said in page
    assert "it was not saved: the disk was full." in page and "are missing" not in page
    assert '<a href="/health">Health</a>' in page and "frees up space" not in page
    app.state.scheduler.tick()
    assert saved(cfg, "run-own")["stats"]["status"] == status         # it did end


def test_another_reason_is_named_as_it_is(env, monkeypatch):
    cfg, app, c, _ = env
    problem = NotSaved(OSError(errno.EROFS, "Read-only file system"))
    run_here(app, cfg, monkeypatch, problem, lambda: checkpoint(cfg, "run-own"))
    assert not app.state.run_state.live().progress()["disk_full"]
    page = c.get("/run/run-own").text
    assert "They were not saved: Read-only file system." in page and "frees up space" not in page
    app.state.scheduler.tick()
    assert saved(cfg, "run-own")["stats"]["status_reason"] == \
        "its last results were not saved: Read-only file system"


def test_a_scan_without_any_result_is_not_offered_as_a_report(env, monkeypatch):
    cfg, app, _, _ = env
    assert run_here(app, cfg, monkeypatch, NotSaved(FULL)) == "not saved: the disk is full"
    told = app.state.run_state.live().progress()
    assert not told["saved"] and told["disk_full"] and "disk is full" in told["error"]


@needs_node
@pytest.mark.parametrize("problem,hint", [(NotSaved(FULL), True), (ValueError("no such target"), False)])
def test_the_live_page_shows_how_to_make_room_only_when_there_is_none(env, monkeypatch, problem, hint):
    cfg, app, c, _ = env
    seen = []                                            # by somebody who watches the scan
    run_here(app, cfg, monkeypatch, problem, lambda: seen.append(c.get("/run/run-own/live").text))
    page, snap = seen[0], json.dumps(app.state.run_state.live().snapshot())
    assert re.search(r'<p id="fullhint"[^>]* hidden>[^<]*<a href="/runs">', page)
    script = next(s for s in re.findall(r"<script>(.*?)</script>", page, re.S) if "RUN_ID" in s)
    js = r"""
      const els = {};
      const el = id => els[id] = els[id] || { id, textContent: "", hidden: true, style: {},
        classList: { add() {} }, addEventListener() {}, appendChild() {}, scrollIntoView() {},
        querySelector: () => null, removeChild() {}, childElementCount: 0 };
      globalThis.document = { hidden: false, getElementById: el, createElement: () => el("new"),
        createTextNode: () => ({}), addEventListener() {} };
      globalThis.window = { addEventListener() {} };
      globalThis.setInterval = () => 1; globalThis.clearInterval = () => {};
      globalThis.fetch = () => new Promise(() => {});
      const [snap, script] = JSON.parse(require("fs").readFileSync(0, "utf8"));
      el("snap").textContent = snap;
      eval(script);
      console.log(JSON.stringify([el("status").textContent, el("step").textContent,
                                  el("fullhint").hidden]));
    """
    r = subprocess.run(["node", "-e", js], input=json.dumps([snap, script]), capture_output=True,
                       text=True, timeout=30, check=False)
    assert r.returncode == 0, r.stderr
    status, step, hidden = json.loads(r.stdout)
    assert (status, step, hidden) == ("failed", f"error: {problem}", not hint)
