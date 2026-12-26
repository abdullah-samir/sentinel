# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""History, Planned and Wi-Fi: what is read from the results and the schedule, what the pages
make of it, and that nothing odd in either breaks them."""
from __future__ import annotations

import json
import os
import re
import shutil
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from core import device_names
from dashboard.schedule import WEEKDAYS
from display import facts, facts_past, report_sheets, scan_setup
from display.model import Air, Issue, Past, Planned, Radio, Running, Scan
from display.page_air import NetworkSheet
from display.preview_alarms import ATTACK, JAM, OVER, with_radio
from display.page_history import PastSheet, same_kind
from display.page_planned import PlannedSheet, until
from display.pages import Clock, Layout, View, compose, discover
from reporting import report_engine
from tests.display.fakes import MODEL, NOW, SCAN, Rig
from tests.display.test_pages import check, everything_written

CLOCK = Clock(NOW, 5.0)
AP, GUEST, OTHER = "02:00:00:00:10:01", "02:00:00:00:10:02", "02:00:00:00:20:01"
WIDE = "W" * 32


# --------------------------------------------------------------------------- #
# reading
# --------------------------------------------------------------------------- #
@pytest.fixture
def here(config):
    (config.root / "workflows").mkdir()
    shutil.copy(Path(facts.__file__).parent.parent / "workflows" / "workflows.yaml",
                config.root / "workflows")
    return config


def write(config, hour, workflow="quick_recon", **more):
    """A result file of a scan that began at that hour and took 20 minutes."""
    run_id = f"2026-03-14_{hour:02d}-00_{str(workflow).replace('_', '-')}_{hour:06d}"
    run = {"run_id": run_id, "workflow": workflow, "target": "192.0.2.0/24",
           "started_at": f"2026-03-14T{hour:02d}:00:00Z",
           "finished_at": f"2026-03-14T{hour:02d}:20:00Z", "findings": [], "assets": [],
           "stats": {"status": "complete", "enrichment": {"profile": "deep"}}, **more}
    path = Path(config.results_dir) / f"{run_id}.json"
    path.write_text(json.dumps(run))
    return path


def read(config, reader=facts_past.read_past, running=None):
    f = facts.Facts(config, sources=())
    f.values = lambda name: {"running": running} if name == "scan" else {}
    return f, reader(f)


def step(module, status="ran", reason=""):
    return {"module": module, "status": status, "reason": reason}


def ap(mac, ssid="", network="neighbour", **more):
    return {"ip": mac, "mac": mac, "kind": "wifi_ap", "ssid": ssid, "channel": "6",
            "signal": "-60", "encryption": "WPA2", "vendor": "Zyxel Communications Corp",
            "extra": {"network": network, **more.pop("extra", {})}, **more}


def chain(target, title, severity="high", seen="blue.esp_sensor|evil_twin"):
    """As core/correlate.py writes them: the evidence names the findings it is made of."""
    return {"type": "rule", "severity": severity, "target": target, "title": f"{title} — {target}",
            "detail": "Two receivers.", "tags": ["chain"], "module": "correlate",
            "evidence": f"Chain: {title}\n- {seen}|{OTHER} — a reason\n- fact:x:1 — another"}


def finding(kind, severity, target, title, detail="", *tags, module="blue.esp_sensor"):
    return {"type": kind, "severity": severity, "target": target, "title": title,
            "detail": detail, "tags": ["wireless", *tags], "module": module}


SURVEY = {
    "target": "",
    "stats": {"status": "complete", "enrichment": {"profile": "standard"}, "steps": [
        step("blue.kismet_monitor"), step("red.wifi_scan"), step("blue.esp_sensor")]},
    "assets": [
        ap(OTHER, "Cafe", encryption="OPEN", signal="-40"), ap(GUEST, signal="-1"),
        ap(AP, "Workshop", "own", extra={"own_because": "the appliance is connected to it",
                                         "wps": "on"}),
        {"ip": "02:00:00:00:30:01", "kind": "wifi_client", "extra": {"bssid": AP.lower()}},
        {"ip": "02:00:00:00:30:02", "kind": "wifi_client", "extra": {}},
        {"ip": "192.0.2.1", "mac": AP, "kind": "host", "hostname": "gw", "extra": {}},
        {"ip": "192.0.2.9", "kind": "host",
         "extra": {"wifi": {"role": "client", "ap": AP}}}],
    "findings": [
        finding("wifi_wps", "low", AP, "WPS enabled: Workshop", "It announces WPS.",
                "own_network", module="red.wifi_scan"),
        finding("wifi_neighbours", "info", "(wifi)", "1 Wi-Fi network(s) belong to others"),
        finding("evil_twin", "medium", "Workshop", "ESP: Evil twin (duplicate SSID) — Workshop",
                "9 occurrence(s) collapsed within this run. SSID=Workshop, channel=6. A second "
                "access point has this name. The sensor rated it high; lowered to medium for that "
                "reason. ESP evidence: 2 BSSIDs (thr 2)."),
        finding("evil_twin", "high", AP, f"ESP: Evil twin (duplicate SSID) — {AP}", "Worse."),
        finding("deauth_flood_aggregate", "low", "ch6", "ESP: Deauth flood — ch6", "Few."),
        finding("evil_twin", "info", "Other", "ESP: Harmless — Other"),
        finding("module_error", "low", "wlan1", "Wi-Fi scan failed"),
        chain(AP, "Attack seen twice"),
        chain("192.0.2.1", "Exploited flaw", "critical", "blue.vuln_match|vuln")]}


def test_the_history_has_what_the_results_say(here):
    write(here, 1)
    write(here, 2, "wireless_survey", stats={"status": "stopped", "status_reason":
                                             "stopped by the operator"}, target="")
    write(here, 3, "analyze", target="/home/lab/a.pcap")
    write(here, 4, finished_at="", stats={"status": "error", "status_reason": "cut off"})
    write(here, 5, finished_at="", stats={})                            # has not ended
    (Path(here.results_dir) / "2026-03-14_06-00_broken_000006.json").write_text("{")
    _, got = read(here)
    lost, analyzed, stopped, quick = got["history"]
    assert (quick.workflow, quick.depth, quick.took, quick.repeats) == \
        ("quick_recon", "deep", 1200, True)
    assert quick.run_id == "2026-03-14_01-00_quick-recon_000001"
    assert quick.began == quick.scan.at - timedelta(minutes=20)
    assert stopped.scan.trouble == "cut short" and stopped.depth == ""
    assert not analyzed.repeats and lost.took is None and lost.scan.trouble == "failed"
    assert got["air"] is None


def test_each_file_is_read_once_and_the_running_one_not_at_all(here, monkeypatch):
    for hour in range(20):
        write(here, hour)
    reads, real = [], facts_past._read
    monkeypatch.setattr(facts_past, "_read", lambda f, path, *a: (
        reads.append(path.name), real(f, path, *a))[1])
    f, got = read(here, running=Running(since=NOW.replace(hour=19, minute=0)))
    assert len(got["history"]) == facts_past.SCANS and len(reads) == 19     # looking for Wi-Fi
    assert got["history"][0].scan.at.hour == 18
    assert facts_past.read_past(f) == got and len(reads) == 19
    path = write(here, 18, target="198.51.100.0/24")
    os.utime(path, (1, 1))
    f.listing = None
    assert facts_past.read_past(f)["history"][0].scan.target == "198.51.100.0/24"
    assert len(reads) == 20


def test_a_scan_that_was_deleted_leaves_the_history(here):
    paths = [write(here, hour) for hour in range(3)]
    f, _ = read(here)
    paths[2].unlink()
    f.listing = None
    assert [p.scan.at.hour for p in facts_past.read_past(f)["history"]] == [1, 0]
    assert len(f.cache["past"]) == 2


def test_the_networks_are_those_of_the_report_in_its_order(here):
    write(here, 1, "wireless_survey", **SURVEY)
    air = read(here)[1]["air"]
    hosts = {a["ip"]: {"asset": a} for a in SURVEY["assets"] if a["kind"] == "host"}
    table = report_engine._wireless_view(SURVEY["assets"], [], hosts)["aps"]
    assert [(r.bssid, r.name, r.channel, r.security, r.signal) for r in air.radios] == \
        [(a["mac"], a["ssid"], a["channel"], a["encryption"], a["signal"]) for a in table]
    ours, hidden, cafe = air.radios
    assert ours.own and ours.why == "the appliance is connected to it" and ours.wps == "on"
    assert (ours.maker, ours.device, ours.clients) == ("Zyxel", "gw", 2)
    assert [i.title for i in ours.issues] == ["WPS enabled"] and "WPS" in ours.issues[0].fix
    assert not cafe.own and not cafe.issues and cafe.clients == 0 and hidden.signal is None
    assert hidden.own and hidden.device == "gw"         # the next address: its second radio
    assert air.clients == 3 and air.listed == air.at and not air.note


def test_the_name_the_owner_gave_the_access_point_is_used_at_once(here):
    write(here, 1, "wireless_survey", **SURVEY)
    f, _ = read(here)
    device_names.save(here, AP, "Hall router")
    assert facts_past.read_past(f)["air"].radios[0].device == "Hall router"


def test_alarms_are_the_attacks_the_worst_first_and_each_once(here):
    write(here, 1, "wireless_survey", **SURVEY)
    path, twin, flood = read(here)[1]["air"].alarms
    assert (path.title, path.severity, path.path) == ("Attack seen twice", "high", True)
    assert (twin.title, twin.severity, twin.detail) == \
        ("Evil twin (duplicate SSID)", "high", "Worse.")
    assert twin.where == "Workshop" and "second access point" in twin.fix
    assert (flood.title, flood.where) == ("Deauth flood", "channel 6")


@pytest.mark.parametrize("target", ["Workshop", "6", "192.0.2.9"])
def test_an_attack_is_an_alarm_whatever_it_is_aimed_at(here, target):
    """A second access point with our own name is reported by that name, not by an address."""
    write(here, 1, "wireless_survey", **survey(step("blue.esp_sensor"), findings=[
        chain(target, "Second access point announcing the lab network's name")]))
    alarm, = read(here)[1]["air"].alarms
    assert alarm.title == "Second access point announcing the lab network's name"
    assert alarm.where == target and alarm.path


def test_only_what_explains_an_alarm_is_kept_of_its_text():
    issue = facts_past._issue([SURVEY["findings"][2]], "Evil twin", "Workshop")
    assert issue.detail == "A second access point has this name."


BUSY = [step(m, "skipped", "wlan1 is busy — in use by provisioning AP") for m in facts_past.LISTS]


def survey(*steps, findings=()):
    return {"target": "", "findings": list(findings), "stats": {"status": "complete",
                                                                "steps": list(steps)}}


def test_without_the_adapter_the_older_list_stays_and_says_so(here):
    write(here, 1, "wireless_survey", **SURVEY)
    write(here, 2, "wireless_survey", **survey(*BUSY, step("blue.esp_sensor"), findings=[
        finding("evil_twin", "low", "Workshop", "ESP: Evil twin — Workshop")]))
    air = read(here)[1]["air"]
    assert air.at.hour == 2 and [a.severity for a in air.alarms] == ["low"]     # the newest
    assert air.listed.hour == 1 and len(air.radios) == 3
    assert air.note == "wlan1 is busy — in use by provisioning AP" and air.noted.hour == 2


def test_an_attempt_that_heard_nothing_at_all_does_not_clear_the_alarms(here):
    write(here, 1, "wireless_survey", **SURVEY)
    write(here, 2, "wireless_survey", **survey(*BUSY))
    air = read(here)[1]["air"]
    assert air.at.hour == 1 and len(air.alarms) == 3 and air.noted.hour == 2 and air.note


def test_steps_that_were_switched_off_are_no_attempt(here):
    write(here, 1, "full_audit", **survey(*(
        step(m, "skipped", "switched off for this run") for m in facts_past.LISTENS)))
    assert read(here)[1]["air"] is None


FAILED = finding("module_error", "low", "wlan1", "Wi-Fi scan failed", module="red.wifi_scan")


def test_a_scan_that_failed_has_not_found_that_nothing_is_there(here):
    write(here, 1, "wireless_survey", **SURVEY)
    write(here, 2, "wifi_scan", **survey(step("red.wifi_scan"), findings=[FAILED]))
    air = read(here)[1]["air"]
    assert air.note == "Wi-Fi scan failed" and air.noted.hour == 2
    assert air.at.hour == air.listed.hour == 1 and len(air.radios) == len(air.alarms) == 3
    # ... but when the other step had no trouble, there is nothing on the air
    write(here, 3, "wifi_scan", **survey(step("red.wifi_scan"), step("blue.kismet_monitor"),
                                         findings=[FAILED]))
    air = read(here)[1]["air"]
    assert air.note == "" and air.listed.hour == 3 and air.radios == () and air.clients == 0


@pytest.mark.parametrize("run, why", [
    (survey(*BUSY), "wlan1 is busy — in use by provisioning AP"),
    (survey(step("red.wifi_scan"), findings=[FAILED]), "Wi-Fi scan failed")])
def test_when_nothing_could_listen_the_page_says_why_and_not_that_all_is_well(here, run, why):
    write(here, 1, "wireless_survey", **run)
    m = replace(MODEL, **read(here)[1])
    text = words("air", m).replace(" | ", " ")
    assert why.split()[-1] in text and "could listen" in text and "Listen now" in text
    assert "alarm" not in text and "0 networks" not in text


def test_no_alarms_is_only_said_when_something_watched_for_attacks(here):
    write(here, 1, "wifi_scan", assets=SURVEY["assets"], **survey(step("red.wifi_scan")))
    m = replace(MODEL, **read(here)[1])
    assert "Networks only" in words("air", m) and "No alarms" not in words("air", m)
    assert "look for attacks" in words("air", m)
    write(here, 2, "wireless_survey", assets=SURVEY["assets"],
          **survey(step("red.wifi_scan"), step("blue.esp_sensor")))
    assert "No alarms" in words("air", replace(MODEL, **read(here)[1]))


def test_what_an_old_result_does_not_say_is_unknown_and_not_zero(here):
    """They do not say who is in which network, and rate the neighbours' ones."""
    alone = {"ip": "02:00:00:00:30:01", "kind": "wifi_client", "extra": {}}
    open_ = finding("wifi_open", "medium", OTHER, "Open Wi-Fi: Cafe", module="red.wifi_scan")
    write(here, 1, "full_audit", assets=[ap(OTHER, "Cafe", encryption="OPEN"), alone],
          findings=[open_], stats={"status": "complete"})
    air = read(here)[1]["air"]
    assert air.clients == 1 and air.radios[0].clients is None and air.radios[0].issues == ()
    assert "Devices heard" not in said(NetworkSheet(air.radios[0]), replace(MODEL, air=air))


@pytest.mark.parametrize("damage", [
    {"assets": None, "findings": "x", "stats": []}, {"assets": [None, 7, {}, {"kind": "wifi_ap"}]},
    {"findings": [None, {}, {"type": None, "severity": 7, "tags": 3}]}, {"target": None},
    {"assets": [ap(AP, None, extra={"wps": 1}, signal="x", channel=None, vendor=None,
                   encryption=None)]},
    {"stats": {"steps": [None, {}, {"module": ["x"]}], "enrichment": 3}},
    {"started_at": 7, "finished_at": "2026-03-14T02:00:00"}, {"workflow": None}])
def test_a_damaged_result_costs_at_most_itself(here, damage):
    write(here, 1)
    write(here, 2, **damage)
    _, got = read(here)
    assert got["history"][-1].scan.at.hour == 1
    m = replace(MODEL, **got)
    for page in PAGES:
        scroll(page, m)


# --- the schedule -----------------------------------------------------------
def plan(**more):
    return {"id": "a1", "workflow": "vuln_audit", "target": "192.0.2.0/24", "kind": "daily",
            "at": "03:00", "options": {"profile": "deep"}, "last_run_at": "",
            "next_run": (NOW + timedelta(hours=3)).timestamp(), **more}


def schedule(config, rows):
    (config.root / "data" / "schedules.json").write_text(json.dumps(rows))
    return read(config, facts_past.read_planned)[1]["planned"]


def test_planned_scans_in_the_words_of_the_schedule(here):
    assert read(here, facts_past.read_planned)[1] == {"planned": ()}
    later = plan(id="b2", workflow="quick_recon", target="", kind="weekly", dow=2, options={},
                 next_run=(NOW + timedelta(days=2)).timestamp(), missed=2,
                 last_run_at="2026-03-10T03:00+01:00", last_problem="came due\n again")
    first, second = schedule(here, [later, plan()])
    assert (first.key, first.when, first.depth, first.next) == \
        ("a1", "daily at 03:00", "deep", NOW + timedelta(hours=3))
    assert first.repeats and first.target == "192.0.2.0/24" and first.last is None
    assert second.when == f"weekly, {WEEKDAYS[2]} at 03:00" and second.depth == "quick"
    assert (second.problem, second.missed) == ("came due again", 2) and second.last.day == 10


def test_a_plan_for_one_network_can_be_started_and_one_for_several_not(here):
    one, two = schedule(here, [
        plan(target="", options={"scope": ["192.0.2.0/24"]}),
        plan(target="", options={"scope": ["192.0.2.0/24", "198.51.100.0/24"]})])
    assert one.repeats and one.target == "192.0.2.0/24"
    assert not two.repeats and two.target == "192.0.2.0/24, 198.51.100.0/24"
    assert not schedule(here, [plan(workflow="gone")])[0].repeats


def test_what_waits_comes_first_and_a_time_that_cannot_be_read_last(here):
    got = schedule(here, [plan(id="x", next_run="soon"), plan(id="y"), None, {"id": "z"},
                          plan(id="w", waiting_since="2026-03-14T14:00", next_run=9e99)])
    assert [p.key for p in got] == ["w", "y", "x"]
    assert got[0].waiting and got[0].next is None and got[2].next is None


def test_a_damaged_schedule_is_not_an_empty_one(here):
    (here.root / "data" / "schedules.json").write_text("[{")
    with pytest.raises(ValueError):
        read(here, facts_past.read_planned)
    rig = Rig(here, replace(MODEL, failed=("planned",))).begin().go("planned")
    assert "Nothing planned" not in str(rig.app.frame(rig.app.model(), rig.t).canvases[0].ink)


@pytest.mark.parametrize("env, stored, paused", [
    (None, {}, False), (None, {"readonly": True}, True), ("0", {"readonly": True}, False),
    ("1", {}, True), (None, None, False)])
def test_a_read_only_dashboard_starts_nothing(here, monkeypatch, env, stored, paused):
    monkeypatch.delenv("SENTINEL_DASH_READONLY", raising=False)
    if env is not None:
        monkeypatch.setenv("SENTINEL_DASH_READONLY", env)
    file = here.root / "data" / "dashboard.json"
    if stored is not None:
        file.write_text(json.dumps(stored))
    assert schedule(here, [plan()])[0].paused is paused
    assert file.exists() is (stored is not None)        # the panel makes no settings for it


# --------------------------------------------------------------------------- #
# the pages
# --------------------------------------------------------------------------- #
def past(i=0, hours=2, **more):
    scan = replace(SCAN, **{"at": NOW - timedelta(hours=hours), **more.pop("scan", {})})
    return replace(Past(f"r{i}", "quick_recon", "quick", scan, 1200,
                        scan.at - timedelta(minutes=20), True), **more)


ISSUE = Issue("WPS enabled", "low", "Workshop", AP, "Words.", "Turn it off.")
RADIOS = (Radio("Workshop", AP, "6", -47, "WPA2", True, 2, "Zyxel", "gw", "it is connected", "on",
                (ISSUE,)),
          Radio("", OTHER, "3", -72, "OPEN", False, 0, "TP-Link"))
AIR = Air("Wireless survey", NOW - timedelta(hours=1), RADIOS, (replace(ISSUE, title="Evil twin",
          severity="high"),), 5, NOW - timedelta(hours=1))
PLAN = Planned("Vuln audit", "192.0.2.0/24", "daily at 03:00", NOW + timedelta(hours=3), "deep",
               key="a", workflow="vuln_audit", repeats=True)
USUAL = replace(MODEL, history=(past(0), past(1, 30)), planned=(PLAN,), air=AIR)
LONG = replace(ISSUE, title="W" * 90, severity="critical", detail="x " * 300)
MODELS = {
    "usual": USUAL,
    "reading": replace(MODEL, late=("past",)),
    "read-only": replace(USUAL, readonly=True),
    "full": replace(
        MODEL, history=tuple(past(
            i, i * 99, depth="paranoid", took=10**7, scan=dict(
                title=WIDE, target="2001:db8::/32 " * 5, devices=99999, attention=99999,
                severities=dict.fromkeys(("critical", "high", "medium", "low"), 10**7),
                status="stopped" if i % 2 else "complete", reason="Because. " * 20 * (i % 2)))
            for i in range(15)),
        planned=tuple(Planned(WIDE, "192.0.2.0/24, " * 9, "weekly, Wednesday at 03:00" * 2,
                              NOW + timedelta(days=i * 9), "paranoid", "Failed. " * 60, str(i),
                              "x", NOW - timedelta(days=999), 10**6, i == 0, i == 1, i % 2 == 0)
                      for i in range(35)),
        air=Air(WIDE, NOW, tuple(Radio(WIDE, f"{AP}{i}", "165", -100, "WPA3 WPA2 WPA WEP", i < 9,
                                       10**6, "M" * 60, WIDE, "words " * 30, "locked",
                                       (LONG, LONG)) for i in range(60)),
                (LONG,) * 14, 10**6, NOW - timedelta(days=1), "busy " * 60, NOW)),
    "missing": replace(
        MODEL, history=(Past("r"), Past("s", scan=Scan(grade="–"))), planned=(Planned(""),),
        air=Air(radios=(Radio(), Radio(signal=-1), Radio("x", "y")), alarms=(Issue(""),))),
    "odd": replace(
        MODEL, history=(past(scan=dict(title="Ünï 网络 \U0001F4F6", grade="?", severities={
            "high": None}, at=NOW + timedelta(days=9))),),
        planned=(replace(PLAN, title="a\tb\nc\x00", next=NOW - timedelta(days=3), when=""),),
        air=replace(AIR, radios=(replace(RADIOS[0], name="مقهى\u202e\u200b", security="WEP"),))),
    "never-heard": replace(MODEL, air=Air(note="busy " * 60, noted=NOW)),
    "no-list": replace(MODEL, air=replace(AIR, radios=(), alarms=(), clients=None, listed=None,
                                          note="wlan1 is busy", noted=NOW)),
}
PAGES = [p for p in discover() if p.name in ("history", "planned", "air")]


def scroll(page, m):
    """Through the whole page, with every check at every place."""
    view = View()
    for _ in range(200):
        for held in (0.0, .5):
            check(compose(page, m, CLOCK, view, place=(2, 13), held=held))
        layout = Layout(page.blocks(m, CLOCK))
        names = [b.name for b in layout.blocks]
        assert len(names) == len(set(names))
        if not layout.can(view, 1):
            return
        layout.move(view, 1)
    pytest.fail("DOWN never comes to an end")


@pytest.mark.parametrize("name", MODELS)
@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.name)
def test_nothing_leaves_its_box(page, name):
    scroll(page, MODELS[name])


@pytest.mark.parametrize("name", MODELS)
def test_no_sheet_leaves_its_box(name):
    m = MODELS[name]
    sheets = [PastSheet(p) for p in m.history[:3]] + [PlannedSheet(p) for p in m.planned[:3]] + \
        [NetworkSheet(r) for r in (m.air.radios[:2] if m.air else ())]
    for sheet in sheets:
        for _ in range(90):
            check(sheet.draw(m, CLOCK, 0.0))
            layout = Layout(sheet.blocks(m, CLOCK))
            if not layout.can(sheet.view, 1):
                break
            layout.move(sheet.view, 1)
        check(sheet.draw(MODEL, CLOCK, 0.0))        # what it is about has gone


def words(name, m):
    return everything_written(next(p for p in PAGES if p.name == name), m)


def said(sheet, m):
    """Every text of a sheet, its lines joined."""
    texts = []
    for block in sheet.blocks(m, CLOCK):
        c = compose(type("P", (), {"blocks": lambda self, m, c, b=block: [b], "ok": "",
                                   "heading": lambda *a: None})(), m, CLOCK).canvases[1]
        texts += re.findall(r"text ['\"](.*?)['\"]$", "\n".join(w for w, _, _ in c.ink), re.M)
    return " ".join(texts)


def test_ordinary_values_are_shown_whole():
    for page in ("history", "planned", "air"):
        assert "…" not in words(page, USUAL)
    text = words("history", USUAL)
    assert "Quick scan" in text and "2 h ago, 12 devices" in text and "| C |" in text
    assert all(w in words("planned", USUAL) for w in ("Vuln audit", "in 3 h", "daily at 03:00"))
    text = words("air", USUAL)
    assert all(w in text for w in ("1 alarm, high", "2 networks", "1 h ago", "Evil twin", "ch 6",
                                   "-47 dBm", "Yours", "Others nearby", "Hidden name", "open"))


def test_an_alarm_names_the_network_but_no_address():
    assert "high, Workshop" in words("air", replace(MODEL, air=replace(AIR, alarms=(
        replace(ISSUE, severity="high"),))))
    assert "high, " not in words("air", replace(MODEL, air=replace(AIR, alarms=(
        replace(ISSUE, severity="high", where=AP),)))).replace("1 alarm, high", "")


def test_nothing_to_show_says_what_to_do():
    assert "No scan has ended" in words("history", MODEL)
    assert "Nothing planned" in words("planned", MODEL) and "Schedule" in words("planned", MODEL)
    assert "Listen now" in words("air", MODEL)
    assert "Listen now" not in words("air", replace(MODEL, readonly=True))
    for page in ("history", "air"):
        text = words(page, MODELS["reading"])
        assert "Reading" in text and "No" not in text.replace("Now", "")


def test_what_is_left_out_is_said():
    text = words("air", MODELS["full"])
    assert "4 more alarms" in text.replace(" | ", " ") and "30 weaker" in text
    assert "5 more in the" in words("planned", MODELS["full"])


def test_a_sheet_tells_everything_about_a_scan():
    text = said(PastSheet(USUAL.history[0]), USUAL)
    for word in ("192.0.2.0/24", "Quick", "14 Mar 11:47", "20 min", "12 devices",
                 "3 need attention", "Findings", "Scan again"):
        assert word in text, word
    cut = replace(MODEL, history=(past(scan=dict(status="stopped", reason="Stopped by hand.")),))
    assert said(PastSheet(cut.history[0]), cut).startswith("Stopped by hand.")
    old = replace(MODEL, history=(past(workflow="analyze", repeats=False,
                                       scan=dict(target="/home/lab/a.pcap")),))
    text = said(PastSheet(old.history[0]), old)
    assert "Scan again" not in text and "cannot be repeated" in text
    assert "a.pcap" in text and "/home" not in text


def test_only_scans_that_can_be_compared_make_the_bars():
    history = (past(0), past(1, scan=dict(attention=5)), past(2, depth="deep"),
               past(3, scan=dict(target="198.51.100.0/24")), past(4, scan=dict(status="stopped")),
               past(5, scan=dict(grade="–")), *(past(i) for i in range(6, 12)))
    assert [p.run_id for p in same_kind(history, history[0])] == \
        ["r9", "r8", "r7", "r6", "r1", "r0"]
    assert [p.run_id for p in same_kind(history, history[1])][-1] == "r1"       # up to itself
    assert same_kind(history, history[4]) == []
    assert "Need attention" not in said(PastSheet(history[2]), replace(MODEL, history=history))


def test_a_time_at_the_end_of_the_calendar_does_not_cost_the_sheet():
    last = datetime(9999, 12, 31, 23, 59, tzinfo=timezone.utc)
    there = Clock(NOW.astimezone(timezone(timedelta(hours=5))), 0.0)
    m = replace(USUAL, history=(past(began=last),), planned=(replace(PLAN, next=last),))
    for sheet in (PastSheet(m.history[0]), PlannedSheet(PLAN)):
        sheet.view.offset = 999 if isinstance(sheet, PastSheet) else 0
        assert "unknown" in str(sheet.draw(m, there, 0.0).canvases[1].ink)


@pytest.mark.parametrize("before, text", [
    (timedelta(seconds=20), "now"), (timedelta(minutes=12.5), "in 12 min"),
    (timedelta(hours=3.9), "in 3 h"), (timedelta(days=2.2), "in 2 d"),
    (-timedelta(minutes=5), "now"), (-timedelta(minutes=11), "overdue")])
def test_how_long_it_is_until_then(before, text):
    assert until(NOW + before, NOW) == text


def test_when_no_plan_can_start_the_page_says_so_first():
    stopped = replace(USUAL, system=replace(MODEL.system, dashboard="failed"))
    paused = replace(USUAL, planned=(replace(PLAN, paused=True),))
    for m, word in ((stopped, "not running"), (paused, "read-only")):
        assert word in words("planned", m) and word in said(PlannedSheet(PLAN), m)
    assert "not running" not in words("planned", replace(
        USUAL, system=replace(MODEL.system, dashboard="")))         # nobody has asked yet


def test_a_plan_that_waits_or_was_missed_explains_itself():
    m = replace(USUAL, planned=(replace(PLAN, waiting=True, problem="too late", missed=3),))
    text = said(PlannedSheet(PLAN), m)
    assert "waits for the scan" in text and "Last time: too late" in text and "3 in total" in text
    assert "At" not in text.split()                     # that is the time after this one
    several = replace(USUAL, planned=(replace(PLAN, target="a, b", repeats=False),))
    text = said(PlannedSheet(PLAN), several)
    assert "several networks" in text and "Start it now" not in text


def test_a_network_tells_what_is_known_and_whose_it_is():
    text = said(NetworkSheet(RADIOS[0]), USUAL)
    for word in ("Yours: it is connected.", "WPS enabled", "WPA2", "-47 dBm", "very strong", "gw",
                 "Zyxel", AP):
        assert word in text, word
    text = said(NetworkSheet(RADIOS[1]), USUAL)
    assert "Not known to be yours" in text and "Anybody can read along" in text


# --------------------------------------------------------------------------- #
# the keys
# --------------------------------------------------------------------------- #
@pytest.fixture
def opened(monkeypatch):
    calls = []
    monkeypatch.setattr(scan_setup, "open_setup", lambda app, workflow, *, target="", depth="":
                        calls.append((workflow, target, depth)))
    monkeypatch.setattr(report_sheets, "open_report", lambda app, run_id: calls.append(run_id))
    monkeypatch.setattr(report_sheets, "open_issue", lambda app, issue: calls.append(issue.title))
    return calls


def test_a_scan_can_be_opened_and_repeated(config, opened):
    rig = Rig(config, USUAL).begin().go("history")
    rig.tap("ok")
    assert rig.overlay == "PastSheet"
    rig.tap("ok", "down", "ok")
    assert opened == ["r0", ("quick_recon", "192.0.2.0/24", "quick")]
    rig.facts_are(history=())                                       # deleted meanwhile
    rig.tap("ok")
    assert rig.overlay == "PastSheet" and len(opened) == 2


def test_a_planned_scan_can_be_started_now(config, opened):
    rig = Rig(config, USUAL).begin().go("planned")
    rig.tap("ok", "ok")
    assert opened == [("vuln_audit", "192.0.2.0/24", "deep")]


def test_alarms_networks_and_listening_again(config, opened):
    rig = Rig(config, USUAL).begin().go("air")
    rig.tap("ok", "down", "ok")
    assert opened == ["Evil twin", ("wireless_survey", "", "")]
    rig.tap("down", "ok")
    assert rig.overlay == "NetworkSheet" and rig.app.overlay.title == "Workshop"
    rig.tap("ok")
    assert opened[-1] == "WPS enabled"


def test_a_read_only_panel_offers_no_start():
    m = MODELS["read-only"]
    assert "Listen" not in words("air", m)
    assert "again" not in said(PastSheet(m.history[0]), m)
    assert "Start it now" not in said(PlannedSheet(PLAN), m)


def test_the_time_is_the_panels_own():
    there = Clock(NOW.astimezone(timezone(timedelta(hours=5))), 0.0)
    sheet = PastSheet(USUAL.history[0])
    sheet.view.offset = 999
    assert "14 Mar 16:47" in str(sheet.draw(USUAL, there, 0.0).canvases[1].ink)


# --------------------------------------------------------------------------- #
# page Wi-Fi: what the radio features add
# --------------------------------------------------------------------------- #
def ears(seconds, share=None, watched="board", level="none", until=180, key="board"):
    return {"ears": [{"key": key, "seconds": seconds, "share": share, "channel": 6}],
            "watched": watched, "since": 0, "until": until, "level": level, "state": "ok"}


def _listened(here, record=None, findings=()):
    run = survey(step("red.wifi_scan"), step("blue.esp_sensor"), findings=findings)
    if record is not None:
        run["stats"]["radio"] = {"ears": record}
    write(here, 1, "wireless_survey", assets=SURVEY["assets"], **run)
    return replace(MODEL, **read(here)[1])


@pytest.mark.parametrize("record, worth, title, sentence", [
    (ears(175, .97), "well", "No alarms", ""),
    (ears(30), "open", "No alarms", "too short"),                    # the board of today
    (ears(120), "open", "No alarms", "not measured"),
    (ears(175, .41), "bad", "Heard too little", "could not hear well enough"),
    (ears(None, key="link"), None, "No alarms", ""), ("damaged", None, "No alarms", ""),
    (None, None, "No alarms", "")])
def test_no_alarms_says_what_it_is_worth(here, record, worth, title, sentence):
    m = _listened(here, record)
    assert (m.air.hearing[0] if m.air.hearing else None) == worth
    text = words("air", m).replace(" | ", " ")
    assert title in text and sentence in text
    if title != "No alarms":
        assert "No alarms" not in text
    if worth in (None, "well"):             # and nothing is added to the page
        page = next(p for p in PAGES if p.name == "air")
        old = replace(m, air=replace(m.air, hearing=None))
        assert compose(page, m, CLOCK, View()).img.tobytes() == \
            compose(page, old, CLOCK, View()).img.tobytes()


def test_an_alarm_of_the_scan_comes_before_how_well_it_heard(here):
    m = _listened(here, ears(175, .41), [finding("evil_twin", "high", AP, "ESP: Evil twin")])
    text = words("air", m)
    assert "1 alarm, high" in text and "Heard too little" not in text and "could not" not in text


def test_an_unknown_device_is_a_question_and_no_alarm(here):
    new = finding("radio_new_device", "low", "02:00:00:00:00:21", "Unknown device on your Wi-Fi",
                  module="blue.radio_guard")
    assert _listened(here, findings=[new]).air.alarms == ()
    attack = finding("radio_attack", "high", AP, "Forged disconnects", module="blue.radio_guard")
    assert len(_listened(here, findings=[new, attack]).air.alarms) == 1


def test_each_network_stands_under_whose_it_is(here):
    door = "02:00:00:00:40:01"
    write(here, 1, "wireless_survey", **{**SURVEY, "assets": [
        *SURVEY["assets"], ap("00:00:5E:00:53:99", "Workshop", "own", encryption="OPEN", extra={
            "own_by": "name", "own_because": "it has the name of your network"}),
        ap(door, "lamp-1234", encryption="OPEN", extra={"hotspot_of": "hall lamp"}),
        {"ip": "192.0.2.30", "mac": door, "kind": "host", "hostname": "x", "extra": {}}],
        "findings": [finding("own_device_hotspot", "high", door, "hall lamp has opened its own "
                             "hotspot", module="blue.side_doors")]})
    m = with_radio(replace(MODEL, **read(here)[1]))
    assert [(r.own, r.named, r.hotspot) for r in m.air.radios] == [
        (True, False, ""), (True, False, ""), (False, True, ""), (False, False, "hall lamp"),
        (False, False, "")]
    text = words("air", m)
    order = [text.index(f"| {title} |") for title in ("Yours", "With your name",
                                                      "Hotspots of yours", "Others nearby")]
    assert order == sorted(order)
    assert m.air.alarms[0].where == "hall lamp"             # not the name that it sends
    ours, _, named, lamp, _ = m.air.radios
    assert "Hotspot of hall lamp." in said(NetworkSheet(lamp), m)
    assert "Side doors" in said(NetworkSheet(lamp), m)
    assert "It has your network's name" in said(NetworkSheet(named), m).replace("\\", "")
    assert "Yours" not in said(NetworkSheet(named), m)
    assert "Reach test" in said(NetworkSheet(ours), m)
    for sheet in map(NetworkSheet, m.air.radios):
        check(sheet.draw(m, CLOCK, 0.0))
        assert "Side doors" not in said(sheet, replace(m, radio=MODEL.radio))


def test_what_happens_now_stands_above_what_the_scan_heard():
    quiet = replace(USUAL, air=replace(AIR, alarms=()))
    page = next(p for p in PAGES if p.name == "air")

    def names(m):
        return [b.name for b in page.blocks(m, CLOCK)]
    assert names(with_radio(quiet, ATTACK, JAM))[:3] == ["radio-proof", "radio-jam", "summary"]
    assert names(with_radio(quiet))[0] == "summary"
    assert names(with_radio(quiet, OVER))[0] == "radio-proof"
    assert names(with_radio(MODEL, ATTACK))[:2] == ["radio-proof", "none"]
    silent = {"proof": {"state": "unavailable", "level": "warn"}, "jam": {"level": "warn"}}
    assert names(with_radio(quiet, silent))[0] == "summary"      # the guard speaks for the board


def test_the_live_picture_is_one_press_away(config):
    m = with_radio(USUAL)
    rig = Rig(config, m).begin().go("air")
    names = [b.name for b in rig.app.page.blocks(m, CLOCK)]
    assert names[names.index("again") + 1] == "radio-air"
    rig.app._shown().focus = "radio-air"
    rig.tap("ok")
    assert rig.app.overlay.part.key == "air"
    rig.tap("left")
    assert rig.app.page.name == "air" and rig.app._shown().focus == "radio-air"
