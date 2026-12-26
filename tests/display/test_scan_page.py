# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the Scan page and Overview know about the kinds of scan and about the one that is running:
read from made-up result files and logs, and drawn with all kinds of data."""
from __future__ import annotations

import json
import os
import shutil
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from core import readiness
from core.goals import GOALS
from dashboard import launcher
from display import facts as F, facts_scan
from display.facts import Facts
from display.model import Job, Model, Preset, Running, Step
from display.page_scan import _log, _steps
from display.pages import Clock, Layout, View, compose, discover
from display.sheets import Text
from tests.display.fakes import MODEL, NOW, SCAN, Rig
from tests.display.test_pages import SCAN_PAGE, check, everything_written, written
from tests.display.test_scan_setup import LONG, ODD, texts, walk

REPO = Path(__file__).resolve().parents[2]
HERE = "192.0.2.0/24"
CLOCK = Clock(NOW, 5.0)
RUN = "2026-03-14_13-54_vuln-audit_192.0.2.0-24_abc123"


@pytest.fixture
def facts(config, monkeypatch):
    """Facts with the real workflows, a clock that the test moves, and no network."""
    (config.root / "workflows").mkdir()
    shutil.copy(REPO / "workflows" / "workflows.yaml", config.root / "workflows")
    (config.root / "data" / "logs").mkdir()
    facts = Facts(config)
    facts.time = 1000.0
    monkeypatch.setattr(facts, "clock", lambda: facts.time)
    return facts


# --------------------------------------------------------------------------- #
# the kinds of scan
# --------------------------------------------------------------------------- #
def test_the_goals_come_first_and_then_every_other_workflow(facts):
    presets = facts_scan.read_presets(facts)["presets"]
    goals = [p for p in presets if p.goal]
    assert [(p.key, p.workflow, p.depth, p.text) for p in goals] == [
        (g.key, g.workflow, g.profile, g.description) for g in GOALS.values()]
    assert presets[:len(goals)] == tuple(goals)
    workflows = facts_scan.load_workflows(facts.config)
    assert sorted(p.workflow for p in presets) == sorted(workflows)
    told = launcher.workflow_descriptions(facts.config)
    assert all(p.text == told[p.workflow] and p.text for p in presets if not p.goal)
    # the same question as the dashboard's form asks
    assert all(p.needs_target == launcher.needs_target(facts.config, p.workflow) ==
               (p.where == "scan") for p in presets)


def test_the_two_radio_scans_have_a_sign_and_are_gone_with_the_radio(facts):
    of = {p.workflow: p for p in facts_scan.read_presets(facts)["presets"]}
    assert (of["radio_check"].icon, of["roll_call"].icon, of["web_audit"].icon) == (
        "broadcast", "list", "play")
    assert (of["radio_check"].where, of["radio_check"].needs_target) == ("", False)
    facts.config.radio_enabled = False
    presets = facts_scan.read_presets(facts)["presets"]
    assert not {"radio_check", "roll_call"} & {p.workflow for p in presets}
    assert [p.text for p in presets if p.goal] == [
        g.without_radio or g.description for g in GOALS.values()]


def test_what_a_network_means_and_what_listens(facts):
    of = {p.workflow: p for p in facts_scan.read_presets(facts)["presets"]}
    assert [of[name].where for name in ("quick_recon", "watch", "wireless_survey")] == [
        "scan", "heard", ""]
    assert [of[name].listens for name in ("quick_recon", "vuln_audit", "watch", "wireless_survey",
                                          "full_spectrum")] == [False, False, True, True, True]
    facts.config.scope = ["192.0.2.0/24"]
    of = {p.workflow: p for p in facts_scan.read_presets(facts)["presets"]}
    assert of["watch"].where == "scope" and of["quick_recon"].where == "scan"


def test_every_title_is_short_enough_for_its_row(facts):
    m = replace(MODEL, **facts_scan.read_presets(facts))
    assert "…" not in everything_written(SCAN_PAGE, m)
    assert set(facts_scan.ICONS) == set(GOALS)


def test_a_scan_has_the_same_name_on_its_row_and_in_its_record(facts):
    """Who starts "Everything" must not find a "Full spectrum" running."""
    for p in facts_scan.read_presets(facts)["presets"]:
        ended = F.summary({"workflow": p.workflow, "finished_at": "2026-03-14T14:00:00+00:00"})
        assert ended.title == p.title == F._title(p.workflow)


def test_a_workflow_of_the_owner_and_a_broken_one(facts):
    path = facts.config.root / "workflows" / "workflows.yaml"
    path.write_text("mine: {steps: [red.recon_nmap], description: My own}\nempty: {steps: []}\n"
                    "quick_recon: {steps: [red.recon_nmap]}\n")
    presets = facts_scan.read_presets(facts)["presets"]
    assert [(p.title, p.goal, p.text) for p in presets if not p.goal] == [("Mine", False, "My own")]
    assert [p.workflow for p in presets if p.goal] == ["quick_recon"]


def test_the_networks_begin_with_the_one_that_is_scanned(facts, monkeypatch):
    asked = []
    monkeypatch.setattr(facts_scan, "this_network", lambda config: asked.append(1) or [
        "198.51.100.0/24", HERE])
    now = {"target": {"target": HERE}, "network": {"address": "192.0.2.17"}}
    monkeypatch.setattr(facts, "values", lambda name: now[name])
    for _ in range(5):
        assert facts_scan.read_networks(facts) == {"networks": (HERE, "198.51.100.0/24")}
        facts.time += 5
    assert len(asked) == 1                              # this starts a program
    now["network"] = {"address": "203.0.113.17"}
    facts_scan.read_networks(facts)
    assert len(asked) == 2
    facts.time += F.AIM_S
    now["target"] = {"target": ""}
    assert facts_scan.read_networks(facts)["networks"] == ("198.51.100.0/24", HERE)
    assert len(asked) == 3


def test_both_are_among_the_sources():
    of = {s.name: s for s in F.all_sources()}
    assert of["presets"].late and of["presets"].direct and of["networks"].direct
    assert {"presets", "networks"} <= set(Model.__dataclass_fields__)


# --------------------------------------------------------------------------- #
# the scan that is running
# --------------------------------------------------------------------------- #
def row(module, status="not_run", **more):
    return {"module": module, "status": status, **more}


ROWS = [row("red.recon_nmap", "ran", seconds=65.4, chain_seconds=20.2),
        row("red.detect", "running"), row("blue.vuln_match")]


def save(facts, rows=ROWS, run_id=RUN, **more):
    path = facts.config.results_dir / f"{run_id}.json"
    path.write_text(json.dumps({
        "run_id": run_id, "workflow": "vuln_audit", "stats": {"steps": rows}, "assets": [
            {"ip": f"192.0.2.{i}", "mac": f"02:00:00:00:00:0{i}", "alive": True}
            for i in range(1, 4)],
        "findings": [{"severity": s, "type": "x", "target": "192.0.2.1", "title": s}
                     for s in ("high", "medium", "medium", "info")], **more}))
    return path


SINCE = datetime(2026, 3, 14, 13, 54, 46).astimezone()


def heard(facts, *lines, mode="a"):
    """Write lines to the log, each ``(time, logger, message)``."""
    path = facts.config.root / "data" / "logs" / "sentinel.log"
    with path.open(mode) as f:
        for time, name, message in lines:
            f.write(f"2026-03-14 {time},123 INFO    sentinel.{name}: {message}\n")
    return path


def progress(facts, workflow="vuln_audit", run_id=RUN):
    return Running("Vuln audit", HERE, SINCE, **facts_scan.progress(
        facts, {"run_id": run_id, "workflow": workflow}, SINCE))


def test_how_far_it_is_comes_from_its_result_file(facts):
    facts_scan.read_presets(facts)                      # it has the names of the steps
    save(facts)
    now = progress(facts)
    names = facts_scan.steps_for(facts.config, "vuln_audit")
    assert len(now.steps) == len(names) and now.place[1] == len(names)
    assert now.steps[0] == Step("Recon (nmap)", "ran", 86)      # with its follow-ups
    running = [s.title for s in now.steps if s.status == "running"]
    assert running == ["Detection engine"] and now.steps[now.place[0] - 1].title == running[0]
    assert 0 < now.done < 1 and now.devices == 3
    assert {k: v for k, v in now.severities.items() if v} == {"high": 1, "medium": 2, "info": 1}


def test_the_file_is_read_again_only_when_it_has_changed(facts, monkeypatch):
    path, read = save(facts), []
    real = json.loads
    monkeypatch.setattr(facts_scan.json, "loads", lambda text: read.append(1) or real(text))
    for _ in range(5):
        assert progress(facts).devices == 3
    assert len(read) == 1
    save(facts, [*ROWS[:1], row("red.detect", "skipped", reason="no web server"), *ROWS[2:]])
    os.utime(path, (1, 1))
    assert "no web server" in [s.reason for s in progress(facts).steps] and len(read) == 2


@pytest.mark.parametrize("text", ["", "{", "[]", "null", '{"stats": 5}', '{"stats": {"steps": 5}}',
                                  '{"stats": {"steps": [5]}}', '{"stats": {"steps": [{}]}}',
                                  "[" * 100000, '{"stats": {"steps": [{"module": "x"}]}, '
                                                '"findings": 5}'])
def test_a_file_that_makes_no_sense_costs_only_the_progress(facts, text):
    (facts.config.results_dir / f"{RUN}.json").write_text(text)
    now = progress(facts)
    assert now.title == "Vuln audit" and now.devices is None and now.place == (0, 0)
    everything_written(SCAN_PAGE, replace(MODEL, running=now))


@pytest.mark.parametrize("run_id", ["", "missing", "../../../etc/passwd", "a/b", ".."])
def test_only_a_file_of_that_name_in_the_results_is_opened(facts, run_id):
    assert progress(facts, run_id=run_id).steps == ()


def test_before_anything_was_counted_no_number_is_said(facts):
    save(facts, [row("red.recon_nmap", "running")], assets=[], findings=[])
    now = progress(facts)
    assert now.devices is None and now.place[0] == 1
    assert "Found" not in everything_written(SCAN_PAGE, replace(MODEL, running=now))


@pytest.mark.parametrize("rows, place, done", [
    ((), (0, 0), 0.0), (("", ""), (0, 0), 0.0), (("running", ""), (1, 2), 0.0),
    (("ran", "running", ""), (2, 3), 1 / 3), (("ran", "skipped", ""), (1, 3), 2 / 3),
    (("skipped", "error", "ran"), (3, 3), 1.0)])
def test_which_step_it_is_at(rows, place, done):
    now = Running(steps=tuple(Step(str(i), s) for i, s in enumerate(rows)))
    assert now.place == place and now.done == pytest.approx(done)


def test_a_reason_is_told_without_the_command_for_a_shell(facts):
    save(facts, [row("red.recon_nmap", "skipped", reason="nmap not installed (apt install nmap)"),
                 row("red.detect", "refused", reason="it needs a permission — run `sentinel x`")])
    steps = progress(facts).steps
    assert [s.reason for s in steps if s.reason] == ["nmap not installed", "it needs a permission"]
    assert {s.status for s in steps} == {"skipped", ""}


# --- the log ---------------------------------------------------------------------
BEGIN = ("13:54:46", "run", f"run {RUN}: workflow=vuln_audit target={HERE}")


def test_the_last_lines_are_those_of_this_scan(facts):
    facts_scan.read_presets(facts)
    heard(facts, ("13:20:00", "run", "recon: 9 host(s) up in the scan before"),
          ("13:54:45", "dashboard", "GET /"), BEGIN,
          ("13:54:47", "orchestrator", "step red.recon_nmap: running"),
          ("13:55:10", "dashboard", "somebody opened a page"),
          ("13:55:40", "run", "recon: 1 live host(s) found in 40s"),
          ("13:56:00", "orchestrator", "step blue.vuln_match skipped: the list is missing"))
    now = progress(facts)
    assert now.said == ("13:54 Step: Recon (nmap)", "13:55 1 live host found in 40s",
                        "13:56 Skipped: Vuln match (CVE). The list is missing")


def test_without_its_first_line_the_time_tells_which_lines_are_its_own(facts):
    """That line is too far back in the log once the panel is restarted during a long scan."""
    heard(facts, ("13:20:00", "run", "recon: of the scan before"),
          ("13:55:00", "run", "recon: of this one"))
    assert progress(facts).said == ("13:55 Recon: of this one",)


def test_the_file_name_of_the_scan_is_not_read_out(facts):
    heard(facts, BEGIN, ("13:56:00", "orchestrator", f"run {RUN}: stop requested — skipping 2"),
          ("13:57:00", "orchestrator", f"run {RUN} stopped: by the operator"))
    assert progress(facts).said == ("13:56 Stop requested — skipping 2",
                                    "13:57 Stopped: by the operator")


def test_the_stage_is_what_the_dashboard_calls_it(facts):
    facts_scan.read_presets(facts)
    heard(facts, BEGIN, ("13:54:47", "orchestrator", "step red.recon_nmap: running"),
          ("13:55:00", "run", "recon: stage 2 — TCP sweep (part 2/4)"))
    assert progress(facts).stage == f"{facts_scan.STAGE_LABELS[2]}, 2 of 4"
    heard(facts, ("13:56:00", "orchestrator", "step red.detect: running"))
    assert progress(facts).stage == ""                  # that was the step before


def test_only_what_is_new_is_read(facts, monkeypatch):
    path = heard(facts, BEGIN, ("13:55:00", "run", "recon: one"))
    assert len(progress(facts).said) == 1
    opened = []
    real = Path.open
    monkeypatch.setattr(Path, "open", lambda self, *a, **k: (
        opened.append(self), real(self, *a, **k))[1])
    progress(facts)
    assert not opened                                   # nothing was added
    with real(path, "a") as f:
        f.write("2026-03-14 13:56:00,123 INFO    sentinel.run: recon: tw")
    assert len(progress(facts).said) == 1               # half a line
    with real(path, "a") as f:
        f.write("o\n")
    assert progress(facts).said[-1] == "13:56 Recon: two"


def test_a_log_that_was_full_goes_on_in_a_new_file(facts):
    path = heard(facts, BEGIN, ("13:55:00", "run", "recon: one"))
    progress(facts)
    path.rename(path.with_suffix(".log.1"))
    heard(facts, ("13:56:00", "run", "recon: two"))
    assert [s[6:] for s in progress(facts).said] == ["Recon: one", "Recon: two"]


def test_a_long_log_is_not_read_from_its_beginning(facts):
    heard(facts, *[("13:55:00", "run", f"recon: line {i} {'x' * 90}") for i in range(3000)])
    now = progress(facts)
    assert len(now.said) == facts_scan.LINES and "line 2999" in now.said[-1]
    assert all(len(s) <= facts_scan.LINE + 7 for s in now.said)


@pytest.mark.parametrize("lost", ["the log", "everything"])
def test_without_a_log_the_steps_are_still_shown(facts, lost):
    if lost == "the log":
        save(facts)
    now = progress(facts)
    assert now.said == () and bool(now.steps) is (lost == "the log")
    assert "Log" not in everything_written(SCAN_PAGE, replace(MODEL, running=now))


def test_a_scan_that_runs_is_seen_whoever_started_it(facts, monkeypatch):
    """With the real lock file of the engine."""
    with readiness.run_lock(facts.config, "vuln_audit", HERE):
        now = F.read_scan(facts)["running"]
        assert (now.title, now.target) == ("Vulnerabilities", HERE) and now.place == (0, 0)
    assert F.read_scan(facts)["running"] is None


# --------------------------------------------------------------------------- #
# the page
# --------------------------------------------------------------------------- #
STEPS = (Step("Recon (nmap)", "ran", 9820), Step("Detection engine", "running"),
         Step("Vuln match (CVE)", "skipped", reason="the list is missing"), Step("CVE verify"))
NOWRUN = Running("Vuln audit", HERE, NOW - timedelta(minutes=12), began="b", steps=STEPS,
                 stage="Templates, 2 of 4", said=("14:01 Step: Recon (nmap)", "14:06 Two found"),
                 devices=23, severities={"high": 1, "low": 4})


def test_the_running_scan_tells_how_far_it_is(config):
    rig = Rig(config, replace(MODEL, running=NOWRUN)).begin().go("scan")
    text = everything_written(SCAN_PAGE, rig.app.model())
    for words in ("Scanning", "12:00", "Step 2 of 4", "Detection engine", "Templates, 2 of 4",
                  "Stop scan", "2 of 4", "14:06", "Found: 23 devices", HERE, "Vuln audit"):
        assert words in text, words
    assert "Start" not in text and "Vulnerabilities" not in text
    assert rig.app.view().focus == "stop"
    rig.tap("down", "ok")
    assert rig.app.overlay.title == "Steps"
    said = texts(rig.app.overlay, rig.app.model())
    assert "2 h 43 min" in said and "now" in said and "the list is missing" in said
    rig.tap("left", "down", "ok")
    assert rig.app.overlay.title == "Log"
    said = texts(rig.app.overlay, rig.app.model())
    assert said.index("Two found") < said.index("Recon (nmap)")         # the newest first
    rig.facts_are(running=None)
    assert "has ended" in texts(rig.app.overlay, rig.app.model())
    rig.tap("left")
    assert rig.overlay == "" and rig.app.page.name == "scan"


def test_the_steps_open_where_the_scan_is(config):
    """And not at the first of thirteen."""
    steps = (*(Step(f"Step {i}", "ran", i) for i in range(11)), Step("Present", "running"),
             Step("The last one"))
    rig = Rig(config, replace(MODEL, running=replace(NOWRUN, steps=steps))).begin().go("scan")
    rig.tap("down", "ok")
    rig.wait(.1)
    sheet, m = rig.app.overlay, rig.app.model()
    frame = sheet.draw(m, CLOCK, 0.0)
    end = Layout(sheet.blocks(m, CLOCK)).end(sheet.view.offset)
    seen = [what for what, box, _ in frame.canvases[1].ink if sheet.view.offset <= box[1] < end]
    assert sheet.view.offset and "text 'Present'" in seen and "text 'Step 10'" in seen


@pytest.mark.parametrize("stage, status, said", [
    ("Active web recon", "ran", True), ("", "ran", False), ("Port sweep", "running", False)])
def test_a_step_that_is_followed_up_says_so(stage, status, said):
    """It has run, and still nothing else begins: sometimes for an hour."""
    now = replace(NOWRUN, stage=stage, steps=(Step("Recon", status, 60), Step("Detect")))
    text = texts(Text("Steps", _steps), replace(MODEL, running=now))
    assert ("Follow-up: Active web recon" in text) is said and ("Follow-up" in text) is said


def test_the_stop_row_is_in_the_first_view_and_so_are_the_steps(config):
    frame = compose(SCAN_PAGE, replace(MODEL, running=NOWRUN), CLOCK, View())
    assert {"text 'Stop scan'", "text 'Steps'"} <= {what for what, box, _ in frame.canvases[1].ink
                                                    if box[3] <= 130}


def test_the_overview_says_how_far_it_is_too():
    text = written("overview", replace(MODEL, running=NOWRUN))
    assert "Step 2 of 4" in text and "Vuln audit" in text and "12:00" in text
    text = written("overview", replace(MODEL, running=replace(NOWRUN, steps=())))
    assert "Step" not in text and "Vuln audit" in text


@pytest.mark.parametrize("presets, late, words", [
    ((), ("presets",), "Reading"), ((), (), "cannot be read")])
def test_without_the_kinds_the_page_says_why(presets, late, words):
    text = written("scan", replace(MODEL, presets=presets, late=late))
    assert words in text and "2 h ago" in text


def test_a_starting_scan_moves_and_offers_nothing(config):
    m = replace(MODEL, job=Job("scan", 0.0))
    assert SCAN_PAGE.moving(m) and not SCAN_PAGE.moving(MODEL)
    assert SCAN_PAGE.moving(replace(MODEL, running=NOWRUN))
    text = written("scan", m)
    assert "Starting" in text and "Vulnerabilities" not in text


def test_the_last_scan_leads_to_its_results(rig, monkeypatch):
    shown = []
    monkeypatch.setattr(rig.app, "show_page", shown.append)
    rig.go("scan")
    for _ in range(20):
        if rig.app.view().focus == "last":
            break
        rig.tap("down")
    rig.tap("ok")
    assert shown == ["results"]


EXTREME = {
    "nothing": Running(),
    "only-steps": Running(steps=(Step(""),) * 3),
    "usual": NOWRUN,
    "full": Running(LONG, "2001:db8:1234:5678:9abc:def0:1234:5678/128", NOW - timedelta(days=99),
                    steps=tuple(Step(LONG[:60] if i % 2 else "W" * 50, s, 10 ** 7, LONG) for i, s in
                                enumerate(("ran", "error", "running", "skipped", "") * 2)),
                    stage=LONG, said=tuple(f"14:0{i} {'W' * 90 if i % 2 else LONG[:90]}"
                                           for i in range(10)),
                    severities={"high": 10 ** 9, "medium": None, "low": "many"}, devices=10 ** 7),
    "odd-letters": Running(ODD, ODD, None, steps=(Step(ODD, "running", None, ODD),), stage=ODD,
                           said=("14:06 " + ODD, "14:07", "14:07 "), devices=0),
    "stopping": replace(NOWRUN, stopping=True),
    "all-over": replace(NOWRUN, steps=(Step("One", "ran", 1), Step("Two", "ran", 0))),
    "from-1970": replace(NOWRUN, since=NOW + timedelta(days=9)),
}


@pytest.mark.parametrize("name", EXTREME)
@pytest.mark.parametrize("state", [{}, {"readonly": True}, {"job": Job("mgmt", 0.0)},
                                   {"job": Job("stop", 0.0)}],
                         ids=["", "read-only", "busy", "stop"])
def test_the_pages_stay_in_their_boxes(name, state):
    m = replace(MODEL, running=EXTREME[name], **state)
    for page in (p for p in discover() if p.name in ("overview", "scan")):
        everything_written(page, m)
        for held in (0.0, .5, 1.0):
            check(compose(page, m, CLOCK, View(), place=(1, 5), held=held))


@pytest.mark.parametrize("name", EXTREME)
def test_the_sheets_of_a_running_scan_stay_in_their_boxes(name):
    m = replace(MODEL, running=EXTREME[name])
    walk(Text("Steps", _steps), m)
    walk(Text("Log", _log), m)


@pytest.mark.parametrize("presets", [
    (Preset("x", "W" * 90, "", "bolt", "x", goal=True),) * 1, (Preset("x", ""),),
    tuple(Preset(str(i), f"Scan {i}", LONG, workflow=f"w{i}", goal=i < 9) for i in range(40))])
def test_any_kinds_of_scan_can_be_listed(presets):
    m = replace(MODEL, presets=presets, scan=replace(SCAN, title=LONG, reason=LONG))
    everything_written(SCAN_PAGE, m)
