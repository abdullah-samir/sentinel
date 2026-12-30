# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How deep a run goes does not depend on who starts it. The scan page, the Schedule page,
the command line and the front panel all run a workflow at the depth that the scan page
preselects for it, and the run, its re-run, its report and the schedule list say which.

Nothing is scanned: every run ends in a stand-in for the engine, and recon is asked what
it would do with the settings that the run was given."""
from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
import time
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from fastapi.testclient import TestClient

from core import cli
from core import scope as scope_mod
from core.config import Config
from core.schema import RunResult, utcnow_iso
from core.store import Store
from dashboard import discovery, launcher
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig
from display import actions
from display.model import Request
from plugins.red import recon_nmap as recon

REPO = Path(__file__).resolve().parents[2]
WORKFLOWS = {name: flow for name, flow in yaml.safe_load(
    (REPO / "workflows" / "workflows.yaml").read_text(encoding="utf-8")).items()
    if not flow.get("hidden")}                  # those that somebody can choose
NET = "192.0.2.0/24"
PW = "correct-horse-battery-staple"


class _Form(HTMLParser):
    """What a browser sends for one form of a page when nobody changes anything in it."""

    def __init__(self, page, name):
        super().__init__()
        self.name, self.inside, self.select, self.fields = name, False, None, {}
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.inside = self.name in (a.get("id"), a.get("action")) and a["method"] == "post"
        if tag == "option" and self.select:
            self.select[1].append((a.get("value", ""), "selected" in a))
        if not (self.inside or a.get("form") == self.name) or not a.get("name") or "disabled" in a:
            return
        if tag == "select":
            self.select = (a["name"], [])
        elif tag == "input" and (a.get("type") not in ("checkbox", "radio") or "checked" in a):
            self.fields.setdefault(a["name"], []).append(a.get("value") or "")

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside = False
        if tag == "select" and self.select:
            name, options = self.select
            chosen = [value for value, selected in options if selected] or [options[0][0]]
            self.fields.setdefault(name, []).extend(chosen)
            self.select = None


class Appliance:
    """The shipped workflows, a signed-in browser, and the runs that reached the engine."""

    def __init__(self, root):
        self.calls = []
        self.cfg = Config.from_env()
        self.cfg.esp_bridge_enabled = False       # its default would open the real serial port
        self.app = create_app(self.cfg, DashConfig(
            user="admin", password_hash=hash_password(PW), secret="fixed-test-secret-0123456789",
            readonly=False, path=root / "data" / "dashboard.json"))
        self.scheduler = self.app.state.scheduler
        self.web = TestClient(self.app)
        self.csrf = _Form(self.web.get("/login").text, "/login").fields["csrf"][0]
        self.web.post("/login", data={"username": "admin", "password": PW, "csrf": self.csrf})

    def run_workflow(self, workflow, target, *, config, options, run_id="", **kw):
        self.calls.append(SimpleNamespace(workflow=workflow, target=target, config=config,
                                          options=options))
        now = utcnow_iso()
        run = RunResult(run_id=run_id or f"cli-{len(self.calls)}", workflow=workflow,
                        target=target, started_at=now, finished_at=now)
        run.stats["status"] = "complete"
        run.compute_stats()
        store = Store(run, config.results_dir / f"{run.run_id}.json")
        store.save()
        return store

    def plan(self):
        """What the one run since the last question was told to do."""
        for _ in range(500):
            if self.calls and not self.app.state.run_state.is_active():
                break
            time.sleep(0.01)
        run, = self.calls
        self.calls.clear()
        assert run.target == NET
        return {"enrichment": run.options.as_dict(),
                "recon": recon.effective_recon(run.config, run.target)}

    # --- the four starters, each as its user meets it ---
    def scan_page(self, workflow):
        form = _Form(self.web.get(f"/scan?workflow={workflow}").text, "scan-form").fields
        self.web.post(f"/run/{workflow}", data={**form, "target": NET})
        return form["profile"][0], self.plan()

    def schedule(self, workflow):
        form = _Form(self.web.get(f"/schedule?workflow={workflow}").text, "/schedule").fields
        assert "profile" not in form              # there is no such field on that page
        self.web.post("/schedule", data={**form, "target": NET})
        return self.scheduler.schedules[-1]

    def scheduled(self, workflow):
        self.schedule(workflow)["next_run"] = time.time()
        self.scheduler.tick()
        return self.plan()

    def command_line(self, workflow):
        assert cli.main(["run", workflow, "--target", NET]) == 0
        return self.plan()

    def front_panel(self, workflow):
        assert actions.scan(self.cfg, Request(workflow, target=NET)).ok
        return self.plan()


class _Child:
    """The command line that the front panel starts, without a process of its own."""

    def __init__(self, argv, **kw):
        assert argv[1:3] == ["-m", "core.cli"]
        self.argv = argv[3:]

    def wait(self, timeout=None):
        return cli.main(self.argv)


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    root = tmp_path_factory.mktemp("appliance")
    shutil.copytree(REPO / "workflows", root / "workflows")
    with pytest.MonkeyPatch.context() as patch:
        for key in [k for k in os.environ if k.startswith("SENTINEL_")]:
            patch.delenv(key)
        patch.setenv("SENTINEL_NMAP_PRIVILEGED", "1")       # without it no depth can ask for -O
        real = Config.from_env.__func__

        def from_env(cls):
            cfg = real(cls)
            cfg.root = root
            return cfg
        patch.setattr(Config, "from_env", classmethod(from_env))
        patch.setattr(cli, "setup_logging", lambda **kw: None)
        patch.setattr(scope_mod, "_iface_networks", lambda: [("eth0", NET)])
        patch.setattr(scope_mod, "_uplink_iface", lambda: "eth0")
        patch.setattr(scope_mod, "local_ips", lambda: {"192.0.2.99"})
        patch.setattr(discovery, "default_subnet", lambda: NET)
        patch.setattr(recon, "_route_is_wireless", lambda target: False)
        patch.setattr(actions, "subprocess", SimpleNamespace(
            Popen=_Child, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired))
        appliance = Appliance(root)
        patch.setattr("core.orchestrator.run_workflow", appliance.run_workflow)
        yield appliance


@pytest.fixture
def appliance(shared):
    yield shared
    shared.calls.clear()
    with shared.scheduler.lock:
        shared.scheduler.schedules.clear()
        shared.scheduler.queue.clear()


@pytest.fixture
def preferred_depth(appliance, monkeypatch):
    def prefer(name):
        monkeypatch.setenv("SENTINEL_PROFILE", name)
        monkeypatch.setattr(appliance.cfg, "default_profile", Config.from_env().default_profile)
    return prefer


@pytest.mark.parametrize("workflow", list(WORKFLOWS))
def test_every_starter_goes_as_deep_as_the_scan_page_offers(appliance, workflow):
    offered, wanted = appliance.scan_page(workflow)
    assert wanted["enrichment"]["profile"] == offered == WORKFLOWS[workflow].get(
        "profile", "standard")
    assert appliance.scheduled(workflow) == wanted
    assert appliance.command_line(workflow) == wanted
    assert appliance.front_panel(workflow) == wanted


@pytest.mark.parametrize("preferred, gets", [
    ("deep", "deep"), (" Paranoid ", "paranoid"), ("deepest", "standard"), ("", "standard")])
def test_a_workflow_without_a_depth_gets_the_preferred_one(appliance, preferred_depth,
                                                           preferred, gets):
    assert "profile" not in WORKFLOWS["asset_discovery"]
    preferred_depth(preferred)
    offered, wanted = appliance.scan_page("asset_discovery")
    assert offered == gets
    assert appliance.scheduled("asset_discovery") == wanted
    assert appliance.command_line("asset_discovery") == wanted
    # one that names its own depth keeps it
    assert appliance.scheduled("vuln_audit")["enrichment"]["profile"] == "deep"


def test_a_deep_schedule_really_scans_deep(appliance):
    """In plain values: the recon of a nightly full audit made on the Schedule page."""
    plan = appliance.scheduled("full_audit")["recon"]
    assert (plan["ports"], plan["version"], plan["os"], plan["discovery_plan"]) == (
        "all 65535", True, True, "thorough")


@pytest.mark.parametrize("depth", ["quick", "standard", "deep"])
def test_a_workflow_that_matches_cves_detects_versions_at_every_depth(appliance, depth):
    """Without a version there is nothing to match: at "standard" it never found a CVE."""
    page = appliance.web.get("/scan?workflow=vuln_audit").text
    form = {**_Form(page, "scan-form").fields, "profile": depth, "target": NET}
    appliance.web.post("/run/vuln_audit", data=form)
    assert appliance.plan()["recon"]["version"] is True
    sched = appliance.scheduler.create("vuln_audit", NET, {"profile": depth}, "daily", at="03:00")
    sched["next_run"] = time.time()
    appliance.scheduler.tick()
    assert appliance.plan()["recon"]["version"] is True
    assert cli.main(["run", "vuln_audit", "--target", NET, "--profile", depth]) == 0
    assert appliance.plan()["recon"]["version"] is True
    # what the owner chose for one scan counts more
    appliance.web.post("/run/vuln_audit", data={**form, "nmap_version": "off"})
    assert appliance.plan()["recon"]["version"] is False


def test_the_estimate_without_a_depth_is_about_the_run_that_would_start(appliance):
    for workflow, about in WORKFLOWS.items():
        depth = about.get("profile", "standard")
        assert launcher.global_estimate(appliance.cfg, workflow, {}, NET) == \
            launcher.global_estimate(appliance.cfg, workflow, {"profile": depth}, NET), workflow


def test_the_run_says_its_depth_and_the_schedule_stays_as_it_was(appliance, preferred_depth):
    stored = appliance.scheduler._path()
    preferred_depth("deep")
    sched = appliance.schedule("asset_discovery")
    before = copy.deepcopy(sched["options"])
    sched["next_run"] = time.time()
    appliance.scheduler.tick()
    appliance.plan()
    assert "profile" not in before and sched["options"] == before
    assert json.loads(stored.read_text(encoding="utf-8"))[-1]["options"] == before
    run_id = sched["last_run_id"]
    # what the run used, also after somebody prefers another depth
    preferred_depth("quick")
    assert launcher.load_launch(appliance.cfg, run_id)["options"]["profile"] == "deep"
    page = appliance.web.get(f"/scan?rerun={run_id}").text
    assert _Form(page, "scan-form").fields["profile"] == ["deep"]
    report = appliance.web.get(f"/run/{run_id}/report").text
    assert re.search(r"(?i)(profile|depth)\s*</t[hd]>\s*<td[^>]*>\s*deep\b", report)


def _words(page):
    return " ".join(re.sub(r"<[^>]+>", " ", page).split())


def test_the_schedule_page_names_the_depth(appliance):
    appliance.schedule("full_audit")
    assert appliance.scheduler.list()[0]["details"] == ["depth paranoid"]
    page = _words(appliance.web.get("/schedule?workflow=vuln_audit").text)
    assert "Full audit depth paranoid" in page                     # the one in the list
    assert "A schedule made here runs at depth deep." in page      # the one about to be made


@pytest.mark.parametrize("workflow", [
    name for name, about in WORKFLOWS.items() if "red.recon_nmap" not in about["steps"]
    and {"blue.passive_intel", "blue.ids_monitor"} & set(about["steps"])])
def test_a_workflow_that_listens_says_that_scans_can_follow(appliance, workflow):
    """At its depth the hosts that it hears in the scope are scanned, whoever starts it."""
    assert "passive_feed" in appliance.scheduled(workflow)["enrichment"]["enabled_categories"]
    page = _words(appliance.web.get(f"/schedule?workflow={workflow}").text)
    assert "Follow-up scans only reach hosts in your scope." in page
    # and a blank target is not the network the appliance is on
    assert "This workflow does not need a target." in page and "Blank scans" not in page
    assert "Blank scans the network" in _words(appliance.web.get("/schedule").text)


@pytest.mark.parametrize("options", [None, ["deep"], {"profile": ["deep"]}, {"profile": "?"}])
def test_an_edited_schedule_does_not_break_the_list(appliance, options):
    sched = appliance.scheduler.create("asset_discovery", NET, {}, "daily", at="03:00")
    sched["options"] = options
    assert appliance.scheduler.list()[0]["details"] == ["depth standard"]


def test_a_depth_chosen_for_a_schedule_is_kept(appliance):
    sched = appliance.scheduler.create("full_audit", NET, {"profile": "quick"}, "daily",
                                       at="03:00")
    assert appliance.scheduler.list()[0]["details"] == ["depth quick"]
    sched["next_run"] = time.time()
    appliance.scheduler.tick()
    assert appliance.plan()["enrichment"]["profile"] == "quick"
