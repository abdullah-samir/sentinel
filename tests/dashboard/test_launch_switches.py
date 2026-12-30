# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The switches of the launch form, on the shipped workflows and rules: what is unticked does
not run, what the page announces is what the run will do, and a form that nobody touched
changes nothing. Nothing is scanned."""
from __future__ import annotations

import html
import json
import re
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from fastapi.testclient import TestClient

from core import orchestrator
from core import scope as scope_mod
from core.config import Config
from core.enrichment import PROFILE_PRESETS, PROFILES, RETIRED_CATEGORIES
from dashboard import discovery, launcher
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig
from plugins.red import recon_nmap as recon
from tests.dashboard.test_schedule_depth import _Form
from tests.dashboard.test_v5_launcher import needs_node, run_page_script

REPO = Path(__file__).resolve().parents[2]
WORKFLOWS = {name: flow for name, flow in yaml.safe_load(
    (REPO / "workflows" / "workflows.yaml").read_text(encoding="utf-8")).items()
    if not flow.get("hidden")}                  # those that the scan page offers
NET = "192.0.2.0/24"
PW = "correct-horse-battery-staple"
OFF = "switched off for this run"


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    """The dashboard with the shipped workflows and rules, and a signed-in browser."""
    root = tmp_path_factory.mktemp("site")
    shutil.copytree(REPO / "workflows", root / "workflows")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(scope_mod, "_iface_networks", lambda: [("eth0", NET)])
        patch.setattr(scope_mod, "_uplink_iface", lambda: "eth0")
        patch.setattr(scope_mod, "local_ips", lambda: {"192.0.2.99"})
        patch.setattr(discovery, "default_subnet", lambda: NET)
        patch.setattr(recon, "_route_is_wireless", lambda target: False)
        cfg = Config(root=root, esp_bridge_enabled=False)
        web = TestClient(create_app(cfg, DashConfig(
            user="admin", password_hash=hash_password(PW), secret="fixed-test-secret-0123456789",
            readonly=False, path=root / "data" / "dashboard.json")))
        csrf = _Form(web.get("/login").text, "/login").fields["csrf"][0]
        web.post("/login", data={"username": "admin", "password": PW, "csrf": csrf})
        yield SimpleNamespace(cfg=cfg, web=web)


def page(site, workflow, **query):
    r = site.web.get("/scan", params={"workflow": workflow, **query})
    assert r.status_code == 200
    return r.text


def words(text):
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", text)).split())


def sent_form(site, workflow, depth="", untick=(), **fields):
    """What the browser sends: the form as the page offers it, with the limits and categories
    its script fills in when another ``depth`` is picked, and without the unticked ones."""
    body = page(site, workflow)
    form = {name: values[0] for name, values in _Form(body, "scan-form").fields.items()}
    if depth:
        preset = json.loads(re.search(r'id="en_presets"[^>]*>(.*?)</script>', body, re.S)
                            .group(1))[depth]
        form.update({"profile": depth, "en_categories": ",".join(preset["categories"]) or "none",
                     "en_nse_categories": ",".join(preset["nse_categories"]) or "none"})
        form.update({f"en_{k}": str(preset[k]) for k in
                     ("max_depth", "max_total_tasks", "wall_clock_seconds")})
    kept = [c for c in form["en_categories"].split(",") if c not in untick]
    form["en_categories"] = ",".join(kept) or "none"
    return {**form, "target": NET, **fields}


def outcome(site, workflow, form):
    """(options of the run, its steps, the plan and the estimate the page shows)."""
    options = launcher.parse_options(site.cfg, workflow, form)
    enrichment = launcher.enrichment_from_options(site.cfg, workflow, options)
    ask = {**form, "workflow": workflow}
    return SimpleNamespace(
        options=enrichment,
        steps=orchestrator._plan_steps(site.cfg, WORKFLOWS[workflow]["steps"], [], enrichment),
        plan=site.web.post("/api/scan/plan", data=ask).json()["plan"],
        estimate=site.web.post("/api/scan/estimate", data=ask).json())


# --- the categories ---------------------------------------------------------------------
@pytest.mark.parametrize("workflow", list(WORKFLOWS))
def test_a_form_nobody_touched_leaves_nothing_out(site, workflow):
    """At every depth, also at one that does not have a category a step stands for."""
    steps = WORKFLOWS[workflow]["steps"]
    for depth in ("", *PROFILES):
        got = outcome(site, workflow, sent_form(site, workflow, depth))
        assert got.options.profile == (depth or WORKFLOWS[workflow].get("profile", "standard"))
        assert not got.options.switched_off and got.steps == steps, depth
        assert [s["module"] for s in got.plan["steps"]] == steps
        assert OFF not in [s["reason"] for s in got.plan["steps"]], depth


@pytest.mark.parametrize("workflow, untick, left_out", [
    ("full_spectrum", ["nse"], ["red.nse_enum"]),
    ("full_spectrum", ["cve_verify", "exploit_lookup"], ["red.cve_verify"]),
    ("full_spectrum", list(PROFILE_PRESETS["max"].categories),
     ["blue.device_enrich", "red.detect", "red.nse_enum", "red.vhost_enum", "blue.vuln_match",
      "red.cve_verify"]),
    ("vuln_audit", ["cve_match"], ["blue.vuln_match"]),
    ("web_audit", ["detect"], ["red.detect"]),
    ("asset_discovery", ["detect"], ["red.pd_scan"]),
    ("deep_assessment", list(PROFILE_PRESETS["paranoid"].categories), []),
])
def test_the_plan_shows_what_unticking_leaves_out(site, workflow, untick, left_out):
    got = outcome(site, workflow, sent_form(site, workflow, untick=untick))
    assert got.steps == [s for s in WORKFLOWS[workflow]["steps"] if s not in left_out]
    assert [s["module"] for s in got.plan["steps"] if s["reason"] == OFF] == left_out
    assert not [s for s in got.plan["steps"] if s["reason"] == OFF and s["available"]]


def test_the_estimate_counts_only_what_will_run(site):
    def of(workflow, *args, **fields):
        est = outcome(site, workflow, sent_form(site, workflow, *args, **fields)).estimate
        return est["intrusive"], " / ".join(est["drivers"])

    everything = list(PROFILE_PRESETS["max"].categories)
    intrusive, said = of("full_spectrum")
    assert intrusive and "NSE: 8 categories" in said and "active CVE verification" in said
    assert "active web probing" in said and "crash-risk" not in said
    assert "credential" not in said                            # no check uses any
    intrusive, said = of("full_spectrum", untick=everything)
    assert not intrusive and not re.search("NSE|CVE|web probing|virtual-host|enrichment", said)
    assert "timed passive capture" in said
    # a depth without these categories still runs the steps
    intrusive, said = of("full_spectrum", "quick")
    assert intrusive and "active CVE verification" in said and "NSE: 2 categories" in said
    # one of the two parts of a step is enough to keep it, but not to start the other part
    assert "active CVE verification" not in of("full_spectrum", untick=["cve_verify"])[1]
    # the web scan is no step here: it is started for the web ports that recon finds
    assert of("web_audit") == of("web_audit", "standard")
    intrusive, said = of("web_audit")
    assert intrusive and "active web probing" in said
    for left_out in (of("web_audit", untick=["detect"]), of("asset_discovery", untick=["detect"]),
                     of("quick_recon")):
        assert left_out[0] is False and "web probing" not in left_out[1]


@pytest.mark.parametrize("workflow", ["watch", "passive_intel", "ids_monitor"])
def test_the_estimate_of_a_listening_scan_names_the_web_scan_it_may_start(site, monkeypatch,
                                                                          workflow):
    """A web server that a sensor hears inside the scope is followed up like a found one."""
    def probes(*args, **fields):
        est = outcome(site, workflow, sent_form(site, workflow, *args, **fields)).estimate
        said = [d for d in est["drivers"] if "web probing" in d]
        assert est["intrusive"] is bool(said)
        return said

    named = ["active web probing of hosts heard in your scope (httpx/nuclei)"]
    assert probes(target="", scope=NET) == named
    assert probes() == named                                    # the target is the scope
    assert probes(target="") == []                              # nothing is in bounds
    assert probes("quick", scope=NET) == probes(untick=["detect"], scope=NET) == []
    monkeypatch.setattr(site.cfg, "triggers_enabled", False)
    assert probes(scope=NET) == []


def test_a_rerun_shows_its_plan_with_the_choices_it_had(site):
    options = launcher.parse_options(site.cfg, "full_spectrum", sent_form(
        site, "full_spectrum", untick=["nse"]))
    launcher.save_launch(site.cfg, "run-part", "full_spectrum", NET, options)
    plan = re.search(r'<ul[^>]*id="plan-steps".*?</ul>',
                     page(site, "full_spectrum", rerun="run-part"), re.S).group(0)
    off = [words(li) for li in re.findall(r"<li.*?</li>", plan, re.S) if OFF in li]
    assert len(off) == 1 and re.search("nse|script", off[0], re.I)
    assert OFF not in page(site, "full_spectrum")


@pytest.mark.parametrize("ticked, gate, says", [
    ("external", True, "NSE: 1 category"),
    ("safe,external", True, "NSE: 2 categories"),
    ("safe,external", False, "NSE: 1 category"),                # the lab gate leaves it out
    ("safe,broadcast", True, "NSE: 2 categories"),              # noisy, but it crashes nothing
    ("safe,dos,exploit", True, "NSE: 3 categories incl. 2 crash-risk"),
    ("safe,dos,auth", False, "NSE: 1 category"),                # the lab gate leaves them out
])
def test_the_estimate_counts_the_script_categories_that_may_run(site, monkeypatch, ticked, gate,
                                                                says):
    monkeypatch.setattr(site.cfg, "authorized_lab", gate)
    est = outcome(site, "deep_assessment", sent_form(
        site, "deep_assessment", "deep", untick=["cve_verify", "detect"],
        en_nse_categories=ticked)).estimate
    assert [d for d in est["drivers"] if d.startswith("NSE")] == ([says] if says else [])
    assert est["intrusive"] is ("crash-risk" in says or (gate and "external" in ticked))


def test_a_retired_category_is_accepted_and_does_nothing(site):
    """A stored launch or schedule may still hold the name; the form offers it no longer."""
    old, = RETIRED_CATEGORIES
    form = sent_form(site, "full_spectrum")
    want = outcome(site, "full_spectrum", form)
    got = outcome(site, "full_spectrum", {**form, "en_categories": f"{form['en_categories']},{old}"})
    assert (got.options, got.steps, got.estimate) == (want.options, want.steps, want.estimate)
    launcher.save_launch(site.cfg, "run-old", "vuln_audit", NET, {
        "profile": "deep", "enabled_categories": ["detect", "cve_match", old]})
    again = page(site, "vuln_audit", rerun="run-old")
    assert _Form(again, "scan-form").fields["en_categories"] == ["cve_match,detect"]
    assert old not in again


# --- the limits ---------------------------------------------------------------------------
def test_the_page_says_when_the_follow_up_depth_is_not_used(site):
    def notes(workflow):
        found = re.findall(r'<\w+ id="en_depth_(used|unused)"([^>]*)>', page(site, workflow))
        return {name: "display:none" not in style for name, style in found}

    assert notes("web_audit") == {"used": False, "unused": True}
    assert notes("vuln_audit") == {"used": True, "unused": False}
    # and the plan of the same scan
    assert "one step per host" in outcome(site, "web_audit", sent_form(
        site, "web_audit")).plan["estimate"]
    assert "up to 4 in a row for one host" in outcome(site, "vuln_audit", sent_form(
        site, "vuln_audit")).plan["estimate"]


@needs_node
def test_the_note_on_the_depth_follows_the_box(site):
    out = run_page_script(page(site, "vuln_audit"), "en_reset", """
      const loop = Object.assign(el("loop"), { value: "fixpoint_loop", checked: true });
      lists[".en-cat"] = [loop, Object.assign(el("d"), { value: "detect", checked: true })];
      lists[".nse-cat"] = [];
      //RUN
      const now = () => ["en_depth_used", "en_depth_unused"].map(i => el(i).style.display !== "none");
      loop.checked = false; fire("loop", "change"); const without = now();
      loop.checked = true; fire("loop", "change");
      console.log(JSON.stringify([without, now()]));
    """)
    assert out == [[False, True], [True, False]]


@needs_node
def test_the_note_on_the_depth_follows_another_depth(site):
    """Which ticks and unticks that box as well."""
    body = page(site, "vuln_audit")
    out = run_page_script(body, "en_reset", """
      lists[".en-cat"] = [Object.assign(el("loop"), { value: "fixpoint_loop", checked: true })];
      lists[".nse-cat"] = [];
      el("en_presets").textContent = %s;
      //RUN
      const seen = {};
      for (const p of ["standard", "deep", "quick", "max"]) {
        el("en_profile").value = p; fire("en_profile", "change");
        seen[p] = ["en_depth_used", "en_depth_unused"].map(i => el(i).style.display !== "none"); }
      console.log(JSON.stringify(seen));
    """ % json.dumps(re.search(r'id="en_presets"[^>]*>(.*?)</script>', body, re.S).group(1)))
    assert out == {"standard": [False, True], "deep": [True, False], "quick": [False, True],
                   "max": [True, False]}


REVIEW = r"""
      const plain = document.querySelector;
      const ticked = %s;
      lists[".nse-cat"] = [Object.assign(el("safe"), { checked: true })];
      document.querySelector = q => {
        const m = /^\.en-cat\[value="(\w+)"\]$/.exec(q);
        return m ? Object.assign(el("cat_" + m[1]), { checked: ticked.includes(m[1]) }) :
          q === ".en-cat" || q === ".nse-cat" ? el("cat") : plain(q); };
      const f = [["en_max_depth", "3"], ["en_max_total_tasks", "50"], ["en_wall_clock_seconds", "600"]]
        .map(([name, value]) => Object.assign(el("x_" + name), { name, value, type: "number",
          tagName: "INPUT" }));
      f.forEach(x => { f[x.name] = x; });
      el("scan-form").elements = f;
      el("alert_on").checked = true;
      const cond = v => Object.assign(el("cond_" + v), { value: v });
      el("scan-form").querySelectorAll = q => q === ".alert-cond:checked" ? %s.map(cond) : [];
      //RUN
      reply = {}; fire("scan-form", "submit"); await settle();
      console.log(JSON.stringify(Object.fromEntries(
        el("sum-list").children.map(li => li.children.map(x => x.textContent)))));
"""


@needs_node
@pytest.mark.parametrize("ticked, conditions, limits, scripts, alerts", [
    ([], ["kev", "chain"], "one step per host, 50 checks on the network, 600 s", None,
     "new kev, chain; a new low finding never alerts"),
    (["fixpoint_loop", "nse"], [], "depth 3, 50 checks on the network, 600 s", "1 enabled",
     "new kev, chain, change (none chosen = all three); a new low finding never alerts"),
])
def test_the_review_says_what_the_choices_mean(site, ticked, conditions, limits, scripts, alerts):
    rows = run_page_script(page(site, "web_audit"), "sum-confirm",
                           REVIEW % (json.dumps(ticked), json.dumps(conditions)))
    assert rows["Enrichment limits"] == limits
    assert rows.get("NSE categories") == scripts           # without nse no script is started
    assert rows["Alert me on"] == alerts


@needs_node
@pytest.mark.parametrize("workflow, depth, ticked, scripts", [
    ("full_spectrum", "standard", [], "1 enabled"),       # no follow-up, but a step of its own
    ("full_spectrum", "max", ["nse"], "1 enabled"),
    ("full_spectrum", "max", [], None),                   # taken away, so the step goes too
    ("web_audit", "standard", [], None),
])
def test_the_review_names_the_script_categories_whenever_scripts_run(site, workflow, depth, ticked,
                                                                     scripts):
    body = page(site, workflow)
    presets = re.search(r'id="en_presets"[^>]*>(.*?)</script>', body, re.S).group(1)
    rows = run_page_script(body, "sum-confirm", "el('en_profile').value = %s; "
                           "el('en_presets').textContent = %s;\n" % (
                               json.dumps(depth), json.dumps(presets))
                           + REVIEW % (json.dumps(ticked), "[]"))
    assert rows.get("NSE categories") == scripts


def test_the_review_opens_in_the_window(site):
    """It is fixed to the window, unless the part of the page around it keeps a transform: then
    it stands in the middle of a page that is several screens long."""
    before, dialog, _ = page(site, "web_audit").partition('class="modal-scrim"')
    assert dialog and '<main class="main">' in before
    css = (REPO / "dashboard" / "static" / "css" / "sentinel.css").read_text(encoding="utf-8")
    entrance = re.search(r"^\.main\{[^}]*\banimation:pageIn([^;}]*)", css, re.M).group(1)
    assert not {"both", "forwards"} & set(entrance.split())


def test_the_page_explains_the_alert_conditions(site):
    said = words(page(site, "web_audit"))
    assert "None ticked = all three." in said and "for example a finding rated low" in said


# --- what is not there --------------------------------------------------------------------
def test_scripts_that_ask_other_companies_are_offered_but_not_ticked(site):
    body = page(site, "full_spectrum")
    boxes = {name: tag for tag, name in re.findall(
        r'(<input type="checkbox" class="nse-cat" value="(\w+)"[^>]*>)', body)}
    assert not [n for n, tag in boxes.items() if "disabled" in tag]
    assert "checked" in boxes["safe"] and "checked" not in boxes["external"]
    row = words(re.search(r'value="external".*?</label>', body, re.S).group(0))
    assert "CAUTION" in row and "sends them software versions" in row
    # once ticked, it is still ticked when the launch is repeated
    options = launcher.parse_options(site.cfg, "full_spectrum", sent_form(
        site, "full_spectrum", en_nse_categories="safe,external"))
    assert options["nse_categories"] == ["safe", "external"]
    launcher.save_launch(site.cfg, "run-ext", "full_spectrum", NET, options)
    again = page(site, "full_spectrum", rerun="run-ext")
    assert _Form(again, "scan-form").fields["en_nse_categories"] == ["external,safe"]


def test_no_page_asks_for_a_password_that_no_check_uses(site):
    for body in (page(site, "full_spectrum"), site.web.get("/schedule?workflow=full_spectrum").text):
        assert 'type="password"' not in body
        assert not re.search(r"scan_credentials|credentialed", body, re.I)


# --- service versions for the CVE lookup -----------------------------------------------------
def test_the_page_says_why_versions_are_detected(site):
    def recon_of(workflow, depth, **fields):
        got = outcome(site, workflow, sent_form(site, workflow, depth, **fields)).estimate["effective"]
        return got["version"], got["version_note"], got["readout"]

    for depth in PROFILES:
        version, why, readout = recon_of("vuln_audit", depth)
        assert version is True and why == "the CVE lookup needs the versions", depth
        assert f"service detection on ({why})" in readout
    assert recon_of("web_audit", "standard")[:2] == (False, "")
    assert recon_of("vuln_audit", "standard", nmap_version="off")[:2] == (False, "")
    # no lookup, no need for them
    assert recon_of("vuln_audit", "standard", untick=["cve_match"])[:2] == (False, "")


@needs_node
def test_the_badge_next_to_version_detection_gives_the_reason(site):
    est = outcome(site, "vuln_audit", sent_form(site, "vuln_audit", "standard")).estimate
    out = run_page_script(page(site, "vuln_audit"), "applyEffective", """
      el("f_nmap_version").value = "";
      //RUN
      reply = %s; fire("scan-form", "change"); await settle();
      console.log(JSON.stringify(shown("badge_nmap_version")));
    """ % json.dumps(est))
    assert out == "will run: service detection ON (the CVE lookup needs the versions)"
