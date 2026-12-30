# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The page Repairs: what it shows, what its buttons do, and that it asks before it changes."""
from __future__ import annotations

import html
import json
import re

import pytest
from fastapi.testclient import TestClient

import core.orchestrator as orch
from core import device_names
from core.config import Config
from dashboard import repairs
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig
from reporting import risk
from reporting.repairs import cases, decisions
from tests.repairs.world import (FTP, PC, PC_MAC, SSH, TELNET, TV, TV_MAC, WEB, check as fault,
                                 cve, finding, host, recheck, scan)

HOME = scan(0, host(ports={23: TELNET, 80: WEB}, hostname="tvbox"),
            host(PC, PC_MAC, ports={21: FTP, 22: SSH, 80: WEB}, hostname="office"),
            found=[cve("CVE-2026-0001", 80, tags=["kev"]), cve("CVE-2026-0002", 80),
                   fault("http-missing-csp", 80), fault("http-missing-csp", 80, PC),
                   finding("blue.capture_tshark", "mail_cred", PC, "high",
                           "<script>alert(1)</script>", tags=["imap"])])


class Site:
    def __init__(self, root, runs, readonly=False):
        self.config = Config(root=root, scope=["192.0.2.0/24"], radio_enabled=False)
        self.config.results_dir.mkdir(parents=True)
        for run in runs:
            self.save(run)
        self.web = TestClient(create_app(self.config, DashConfig(
            user="admin", password_hash=hash_password("a long password"), readonly=readonly,
            secret="fixed-test-secret-0123456789abcdef", path=root / "data" / "dashboard.json")))
        self.csrf = re.search(r'name="csrf" value="([0-9a-f]+)"',
                              self.web.get("/login").text).group(1)

    def sign_in(self):
        self.web.post("/login", data={"username": "admin", "password": "a long password",
                                      "csrf": self.csrf}, follow_redirects=False)
        return self

    def save(self, run):
        (self.config.results_dir / f"{run['run_id']}.json").write_text(json.dumps(run))

    def id(self, action, device=TV_MAC):
        return next(c.id for c in cases.load(self.config).cases
                    if (c.action.id, c.device) == (action, device))

    def get(self, path):
        return self.web.get(path)

    def text(self, path):
        found = self.get(path)
        assert found.status_code == 200, (path, found.status_code)
        body = re.sub(r"<(script|style).*?</\1>", " ", found.text, flags=re.S)
        return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", body)).split())

    def do(self, case_id, verb, **form):
        return self.web.post(f"/repairs/{case_id}/{verb}", data={"csrf": self.csrf, **form},
                             follow_redirects=False)


@pytest.fixture
def site(tmp_path):
    return Site(tmp_path, [HOME]).sign_in()


@pytest.fixture
def ran(monkeypatch):
    """What the engine was asked to scan, instead of a scan."""
    calls = []
    monkeypatch.setattr(orch, "run_workflow", lambda workflow, target, **k: calls.append(
        (workflow, target, k["config"], k["run_id"])))
    return calls


# --- the list ----------------------------------------------------------------
def test_the_list_says_what_to_do_first_and_what_it_brings(site):
    text = site.text("/repairs")
    assert "0 repaired and proven, 4 to do, 0 accepted" in text
    assert "Ends 2 findings, one of them is used by real attackers. This device goes from F" \
        in text
    first = text.index("Update the software of this device")
    second = text.index("Switch off Telnet")
    assert first < second
    assert "Not on this list, because nobody can repair it" in text


def test_the_menu_leads_to_it_and_every_page_asks_for_the_password(tmp_path):
    site = Site(tmp_path, [HOME])
    for path in ("/repairs", f"/repairs/{site.id('telnet')}"):
        found = site.web.get(path, follow_redirects=False)
        assert found.status_code == 303 and found.headers["location"] == "/login"
    for path in ("/api/repairs/what-if", "/api/repairs/abc"):
        assert site.get(path).status_code == 401
    assert site.do(site.id("telnet"), "check").headers["location"] == "/login"
    assert 'href="/repairs"' in site.sign_in().get("/").text


def test_before_the_first_scan_and_with_nothing_to_repair(tmp_path):
    assert "No scan yet" in Site(tmp_path / "a", []).sign_in().text("/repairs")
    clean = Site(tmp_path / "b", [scan(0, host(ports={22: SSH}))]).sign_in()
    text = clean.text("/repairs")
    assert "found nothing of medium or higher severity" in text
    assert "says nothing about what they did not look at" in text


def test_what_is_on_a_device_that_is_long_gone_is_counted(site):
    here = sum(c.device == TV_MAC for c in cases.load(site.config).cases)
    site.save(scan(60 * 24 * 20, host(PC, PC_MAC, ports={22: SSH}, hostname="office")))
    page = site.text("/repairs")
    assert "tvbox" not in page
    assert f"{here} more things to do are on devices that no scan has seen for 14 days." in page


def test_the_list_is_ready_when_a_scan_has_ended(site, monkeypatch):
    repairs.prepare(site.config)
    monkeypatch.setattr(cases, "build", None)                   # nobody goes through them again
    assert "Switch off Telnet" in site.text("/repairs")
    site.save(scan(60, host()))
    repairs.prepare(site.config)                                # it fails, and nothing happens


def test_the_owners_name_for_a_device_is_used(site):
    device_names.save(site.config, TV_MAC, "Living room TV")
    assert "Living room TV" in site.text("/repairs")


# --- what if -----------------------------------------------------------------
def test_ticking_answers_with_the_new_grades(site):
    ids = [site.id("update"), site.id("telnet")]
    answer = site.get("/api/repairs/what-if?without=" + "&without=".join(ids)).json()
    assert sorted(answer["ids"]) == sorted(ids)
    left = dict(HOME, findings=[f for f in HOME["findings"] if not (
        f["target"] == TV and (f["type"] == "vuln" or "telnet" in f["title"]))])
    grade = risk.grade_run(left)["hosts"][TV]
    assert f"{grade['grade']} ({grade['score']})" in answer["html"]
    # and the same without JavaScript
    page = site.get(f"/repairs?without={ids[0]}&without={ids[1]}").text
    assert page.count(" checked>") == 2 and "2 things you ticked" in page


def test_the_best_three(site):
    answer = site.get("/api/repairs/what-if?best=1").json()
    assert len(answer["ids"]) == 3 and site.id("update") in answer["ids"]


def test_ids_that_nobody_offered_are_ignored(site):
    assert site.get("/api/repairs/what-if?without=nope&without=" + "x" * 500).json()["ids"] == []


# --- one thing to do ---------------------------------------------------------
def test_how_to_do_it(site):
    text = site.text(f"/repairs/{site.id('telnet')}")
    for part in ("What is wrong:", "Who could use it:", "What to do:", "If that is not possible:",
                 "Its exact model is not known here", "Not checked yet", "Check again",
                 f"Scans only this device ({TV})"):
        assert part in text, part


def test_what_a_device_calls_itself_is_only_text(site):
    page = site.get(f"/repairs/{site.id('clear_logins', PC_MAC)}").text
    assert "<script>alert" not in page and "&lt;script&gt;alert" in page


def test_an_unknown_thing_to_do(site):
    for path in ("/repairs/ffffffff", "/repairs/..%2f..", "/repairs/%00"):
        assert site.get(path).status_code in (404, 405)
    assert site.do("ffffffff", "accept", days="30", reason="x").status_code == 404
    assert site.do(site.id("telnet"), "explode").status_code == 404


# --- check again ---------------------------------------------------------------
def test_one_press_starts_an_ordinary_run_of_this_device_only(site, ran):
    case = site.id("telnet")
    answer = site.do(case, "check")
    assert answer.status_code == 303 and answer.headers["location"] == f"/repairs/{case}"
    (workflow, target, config, run_id), = ran
    assert (workflow, target, config.scope) == ("recheck", TV, ["192.0.2.0/24"])
    assert config.nmap_port_spec == "23,2323,80" and not config.nmap_all_ports
    assert not config.alert_enabled and not config.baseline_enabled and not config.pd_enabled
    assert decisions.load(site.config)["checks"][case]["run_id"] == run_id
    # its result arrives: the page shows the proof
    result = recheck(60, host(ports={80: WEB}), closed=[23, 2323], asked="23,2323,80",
                     steps=["red.recon_nmap"])
    site.save(dict(result, run_id=run_id))
    text = site.text(f"/repairs/{case}")
    assert "Repaired, proven" in text and "port 23 is closed" in text
    assert "1 repaired and proven, 3 to do" in site.text("/repairs")


def test_a_check_without_an_answer_does_not_say_repaired(site, ran):
    case = site.id("telnet")
    site.do(case, "check")
    site.save(dict(recheck(60, asked="23,2323,80"), run_id=ran[0][3]))
    text = site.text(f"/repairs/{case}")
    assert "Not proven" in text and "Silence is not a repair" in text
    assert "Repaired, proven" not in text


def test_a_device_outside_the_scope_is_not_scanned(tmp_path, ran):
    site = Site(tmp_path, [HOME]).sign_in()
    site.config.scope = ["198.51.100.0/24"]
    answer = site.do(site.id("telnet"), "check")
    assert answer.status_code == 400 and "Nothing was scanned" in answer.text and not ran


def test_two_scans_at_once_are_refused(site, ran, monkeypatch):
    from core import readiness
    monkeypatch.setattr(readiness, "active_run", lambda config: {
        "workflow": "full_audit", "target": "192.0.2.0/24", "run_id": "r9"})
    answer = site.do(site.id("telnet"), "check")
    assert answer.status_code == 409 and "Another scan is running" in answer.text and not ran
    assert not decisions.load(site.config)["checks"]


def test_while_it_runs_the_page_waits(site, monkeypatch):
    from core import readiness
    case = next(c for c in cases.load(site.config).cases if c.action.id == "telnet")
    decisions.note_check(site.config, case, "r9")
    monkeypatch.setattr(readiness, "active_run", lambda config: {
        "workflow": "recheck", "target": TV, "run_id": "r9"})
    page = site.get(f"/repairs/{case.id}").text
    assert f'data-waiting="{case.id}"' in page and "takes about a minute" in page
    assert site.get(f"/api/repairs/{case.id}").json()["running"] is True
    monkeypatch.undo()
    assert site.get(f"/api/repairs/{case.id}").json()["running"] is False


def test_what_can_only_be_heard_has_no_check(site, ran):
    case = site.id("clear_logins", PC_MAC)
    text = site.text(f"/repairs/{case}")
    assert "there is no button to check it" in text and "I have done this" in text
    assert site.do(case, "check").status_code == 409 and not ran
    assert site.do(case, "done").status_code == 303
    assert "You said on" in site.text("/repairs")
    site.do(case, "not-done")
    assert "You said on" not in site.text("/repairs")
    assert site.do(site.id("telnet"), "done").status_code == 400        # that one has a check


# --- leave it ----------------------------------------------------------------
def test_leaving_it_moves_it_and_does_not_better_the_grade(site):
    case, before = site.id("telnet"), site.get("/api/repairs/what-if").json()["html"]
    assert site.do(case, "accept", days="30", reason="").status_code == 400
    assert site.do(case, "accept", days="7", reason="x").status_code == 400
    assert site.do(case, "accept", days="30", reason="An <old> remote").status_code == 303
    text = site.text("/repairs")
    assert "3 to do, 1 accepted" in text and "Your reason: An <old> remote" in text
    assert site.get("/api/repairs/what-if").json()["html"] == before
    assert site.do(case, "take-back").status_code == 303
    assert "4 to do, 0 accepted" in site.text("/repairs")


# --- who may -----------------------------------------------------------------
def test_read_only_has_no_buttons_and_refuses(tmp_path, ran):
    site = Site(tmp_path, [HOME], readonly=True).sign_in()
    case = site.id("telnet")
    for path in ("/repairs", f"/repairs/{case}"):
        page = site.get(path).text
        assert "/check" not in page and "/accept" not in page
    for verb in ("check", "accept", "done", "take-back"):
        assert site.do(case, verb, days="30", reason="x").status_code == 403
    assert not ran and "Best three" in site.get("/repairs").text


def test_a_form_of_another_site_is_refused(site, ran):
    case = site.id("telnet")
    for verb in ("check", "accept"):
        answer = site.web.post(f"/repairs/{case}/{verb}", data={"csrf": "0" * 64, "days": "30",
                                                                "reason": "x"})
        assert answer.status_code == 403
    assert not ran and not decisions.path(site.config).exists()


# --- the pages around it -----------------------------------------------------
def test_the_page_of_a_device_names_its_things_to_do(site):
    page = site.get(f"/assets/{TV_MAC}").text
    assert f"/repairs/{site.id('telnet')}" in page and f"/repairs/{site.id('update')}" in page
    assert site.id("ftp", PC_MAC) not in page


def test_a_finding_in_the_report_leads_to_its_thing_to_do(site):
    page = site.get(f"/run/{HOME['run_id']}/report").text
    assert f'href="/repairs/{site.id("telnet")}" target="_top"' in page
    saved = site.get(f"/run/{HOME['run_id']}/export/html").text       # a file has no server
    assert "/repairs/" not in saved and "What to do first" in saved


def test_a_check_does_not_pass_for_the_last_scan(site):
    before = site.text("/")
    result = recheck(6000, host(ports={80: WEB}), closed=[23, 2323])
    site.save(result)
    assert result["run_id"] in site.get("/runs").text                 # it is a run like others
    now = site.text("/")
    tile = r"last scan .{5,60}? \d+ scans? saved"
    assert re.search(tile, before).group() == re.search(tile, now).group()
    assert f'/run/{HOME["run_id"]}"' in site.get("/").text
    assert HOME["run_id"] in site.get("/api/topology").text
    choice = f'value="{result["run_id"]}"'                            # no map of the network
    assert choice not in site.get("/topology").text
    assert choice in site.get(f"/topology?run={result['run_id']}").text
    assert "/scan?rerun" not in site.get(f"/run/{result['run_id']}").text


def test_damaged_runs_leave_the_pages_up(site):
    odd = scan(60, host(ports={80: WEB}))
    odd["stats"]["network"] = 5
    for n, run in enumerate([
            odd, dict(HOME, started_at=""), dict(HOME, started_at=None, finished_at=7),
            dict(HOME, stats=[]), dict(HOME, findings={"a": 1}, assets="x"),
            dict(HOME, findings=[None, 5, {"tags": 3, "target": ["x"], "severity": {}}]),
            dict(HOME, assets=[None, {"ip": 5, "ports": [None, {"port": "x"}], "mac": []}]),
            dict(recheck(90, host(ports={80: WEB})), stats=None)]):
        site.save(dict(run, run_id=f"20260301T0{n}0000_full_audit"))
    (site.config.results_dir / "20260301T230000_full_audit.json").write_text("[1, 2")
    entry = site.id("telnet")
    for path in ("/repairs", f"/repairs/{entry}", "/", "/assets", f"/run/{HOME['run_id']}/report"):
        assert site.get(path).status_code == 200, path


def test_the_report_says_what_was_repaired_since(site):
    site.save(recheck(60, host(ports={80: WEB}), closed=[23, 2323]))
    page = site.text(f"/run/{HOME['run_id']}/report")
    assert "Repaired since then" in page and "port 23 is closed" in page
    from reporting import report_engine
    markdown = report_engine.render_markdown(report_engine.report_context("latest", site.config))
    assert "**What to do first:**" in markdown and "**Repaired since then:**" in markdown
