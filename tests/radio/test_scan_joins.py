# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Where the radio features and the scans meet: the helpers that both sides use, and what one
step of a scan leaves for another."""
import json
import os
import threading
from types import SimpleNamespace

import pytest

from core import notify, orchestrator
from core.baseline import why_silent
from core.config import Config
from core.radio import (KEYS, NAMES, ONLY_RADIO, STEPS, files, jam_book, jam_run, jam_words, known,
                        link, parts, reach_words, record)
from core.radio.words import needs_look
from core.mgmt_ap_service import MgmtApSupervisor
from core.provisioning_backend import MockBackend
from core.provisioning_monitor import ProvisioningMonitor
from core.radio import adapter
from core.schema import RunResult
from core.state import InterfaceRegistry
from dashboard import assets
from dashboard.schedule import Scheduler
from dashboard.state import RunState
from tests.radio import simboard as sim
from tests.radio.helpers import START, stats_store

LAMP = sim.LAMP


# --------------------------------------------------------------------------- #
# H3: why is a device missing?
# --------------------------------------------------------------------------- #
def _door(**more) -> dict:
    return {"kind": "hotspot", "sure": True, "imitated": False, "where": "away",
            "device": {"mac": LAMP}, **more}


def _run(**radio) -> dict:
    return {"stats": {"radio": radio}}


def test_a_device_that_opened_a_hotspot_is_called_so_before_all_else():
    run = _run(doors={"doors": [_door()]}, rollcall={"missing": [{"mac": LAMP}]})
    assert why_silent(run, LAMP) == why_silent(run, LAMP.lower()) == "hotspot"


@pytest.mark.parametrize("more", [
    {"sure": False}, {"imitated": True}, {"where": "beside"}, {"where": "back"},
    {"kind": "elsewhere"}, {"device": None}, {"device": {"mac": sim.CAMERA}}])
def test_what_is_only_probable_is_no_reason(more):
    assert why_silent(_run(doors={"doors": [_door(**more)]}), LAMP) == ""


def test_heard_without_an_answer_or_only_when_asked_again():
    assert why_silent(_run(rollcall={"missing": [{"mac": LAMP}]}), LAMP) == "heard"
    assert why_silent(_run(rollcall={"asked": {"back": [{"mac": LAMP}]}}), LAMP) == "heard"
    assert why_silent(_run(rollcall={"missing": [{"mac": LAMP}]}), sim.CAMERA) == ""


@pytest.mark.parametrize("run", [
    None, {}, {"stats": []}, {"stats": {"radio": "x"}}, _run(doors=7, rollcall=[]),
    _run(doors={"doors": [None, 3, {"device": "x"}]}, rollcall={"missing": {}, "asked": 1})])
def test_a_damaged_record_gives_no_reason(run):
    assert why_silent(run, LAMP) == why_silent(run, "") == why_silent(run, None) == ""


# --------------------------------------------------------------------------- #
# H4: one name for each
# --------------------------------------------------------------------------- #
def test_every_feature_has_one_name_and_every_step_exists():
    from core import registry
    registry.discover()
    assert tuple(NAMES) == KEYS and len(STEPS) == 7 and len(ONLY_RADIO) == 2
    assert set(STEPS) <= set(registry.all_modules())
    assert {p.key: p.title for p in parts.discover()} == NAMES


# --------------------------------------------------------------------------- #
# H5: did a radio listen?
# --------------------------------------------------------------------------- #
LISTENED = {
    "guard": {"heard_s": 60}, "proof": {"heard_s": 30}, "jam": {"listened_s": [60, 600]},
    "ears": {"ears": [{"key": "link"}, {"key": "board"}]}, "rollcall": {"listened": {"by": "both"}},
    "doors": {}, "air": {}}
SILENT = {
    "guard": {"heard_s": 0}, "proof": {"heard_s": None}, "jam": {"listened_s": [0, 600]},
    "ears": {"ears": [{"key": "link"}]}, "rollcall": {"listened": {"by": ""}},
    "reach": {"here": {"word": "good"}}, "find": {}, "motion": {}}


@pytest.mark.parametrize("key", LISTENED)
def test_a_record_with_an_ear_behind_it(key):
    assert record.heard(_run(**{key: {"state": "ok", **LISTENED[key]}}))
    assert not record.heard(_run(**{key: {"state": "unavailable", **LISTENED[key]}}))
    assert not record.heard(_run(**{key: {"state": "ok", "noted": True, **LISTENED[key]}}))


def test_ok_alone_is_no_listening():
    for key, more in SILENT.items():
        assert not record.heard(_run(**{key: {"state": "ok", **more}})), key
    for junk in (None, 7, "x", [], {}, [None], 10 ** 400):
        assert not record.heard(_run(jam={"state": "ok", "listened_s": junk},
                                     ears={"state": "ok", "ears": junk},
                                     rollcall={"state": "ok", "listened": junk}))


def _saved(config, name: str, day: int, **radio) -> None:
    folder = config.results_dir
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{name}.json").write_text(json.dumps({
        "run_id": name, "started_at": f"2027-01-{day:02}T08:00:00Z",
        "finished_at": f"2027-01-{day:02}T08:10:00Z", "stats": {"radio": radio}}))


def test_the_newest_record_with_and_without_the_noted_ones(tmp_path):
    config = Config(root=tmp_path)
    _saved(config, "survey", 1, jam={"headline": "a"})
    _saved(config, "quick", 2, jam={"headline": "b", "noted": True})
    assert record.newest(config, "jam")[0] == "quick"
    assert record.newest(config, "jam", noted=False)[0] == "survey"
    assert record.newest(config, "air") is None
    assert known.runs(config)


# --------------------------------------------------------------------------- #
# H7: the strength of the own connection
# --------------------------------------------------------------------------- #
ROUTE = ("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
         "eth0\t00000000\t010200C0\t0003\t0\t0\t900\t00000000\t0\t0\t0\n"
         "wlan9\t00000000\t010200C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n")
WIRELESS = ("Inter-| sta-|   Quality        |   Discarded packets\n face | tus | link level noise\n"
            " wlan8: 0000   30.  -80.  -256        0\n wlan9: 0000   55.  -55.  -256        0\n")


def test_the_strength_belongs_to_the_interface_with_the_way_out(tmp_path):
    (tmp_path / "route").write_text(ROUTE)
    (tmp_path / "wireless").write_text(WIRELESS)
    assert link.here(tmp_path) == -55


@pytest.mark.parametrize("route, wireless", [
    (ROUTE.replace("wlan9", "eth1"), WIRELESS), ("", WIRELESS), (ROUTE, ""), (ROUTE, None),
    (ROUTE, WIRELESS.replace("-55.", "x")), (ROUTE, WIRELESS.replace("-55.", "0.")),
    (ROUTE, "a\nb\n wlan9: 0000\n")])
def test_over_a_cable_or_unknown_there_is_no_strength(tmp_path, route, wireless):
    (tmp_path / "route").write_text(route)
    if wireless is not None:
        (tmp_path / "wireless").write_text(wireless)
    assert link.here(tmp_path) is None


# --------------------------------------------------------------------------- #
# weak places
# --------------------------------------------------------------------------- #
def _spot(n, label, signal, why="", sure=True):
    return {"n": n, "label": label, "at": 1.0, "signal": signal, "ap": "", "why": why, "sure": sure,
            "big": None, "big_on": False}


def test_a_weak_place_was_measured_and_is_inside():
    test = {"id": 1, "outside": False, "began": 1.0, "end": 9.0, "network": "Lab-WiFi",
            "router": sim.ROUTER, "points": [], "ear": "adapter", "open": False, "more": 0,
            "alone": False, "touched": 9.0, "channels": [6],
            "spots": [_spot(1, "Hallway", -50), _spot(2, "Garage", -85), _spot(3, "Attic", None),
                      _spot(4, "Lab", None, sure=False), _spot(5, "Office", None, why="busy")]}
    assert reach_words.weak_places(reach_words.finished(test)) == {"garage", "attic"}
    assert not reach_words.weak_places(reach_words.finished({**test, "outside": True}))
    for junk in (None, 7, [], {}, {"outside": False, "spots": [None, {"label": 3}]}):
        assert reach_words.weak_places(junk) == frozenset()


# --------------------------------------------------------------------------- #
# H6: the message itself
# --------------------------------------------------------------------------- #
def test_an_event_goes_out_on_every_channel_and_a_failure_keeps_the_secret(monkeypatch, tmp_path):
    config = Config(root=tmp_path, alert_webhook_url="https://hook.invalid/secret",
                    alert_smtp_host="mail.invalid", alert_smtp_to="owner@example.invalid")
    sent = []
    monkeypatch.setattr(notify, "_post_webhook", lambda url, body: sent.append(body))
    monkeypatch.setattr(notify, "_send_email", lambda *a: (_ for _ in ()).throw(
        OSError("https://hook.invalid/secret")))
    items = [{"kind": "radio-attack", "severity": "high", "target": "", "title": "An attack"}]
    assert notify.channels(config) == ["webhook", "email"]
    assert notify.send_event(config, "An attack", "Look.", items) == {
        "webhook": "", "email": "OSError"}
    assert sent[0]["workflow"] == "radio" and sent[0]["items"] == items
    assert sent[0]["alert_count"] == 1 and sent[0]["run_id"] == ""
    assert notify.send_event(config, "x", "y", items, only=()) == {}


# --------------------------------------------------------------------------- #
# a run that listened, and a disturbance in every run
# --------------------------------------------------------------------------- #
def _ended(*modules, **radio) -> RunResult:
    run = RunResult(run_id="r", workflow="w", target="192.0.2.0/24", started_at="t")
    run.stats = {"steps": [{"module": m} for m in modules], "radio": radio}
    return run


def test_a_run_that_listened_is_not_empty_but_a_search_without_hosts_is():
    guard = {"state": "ok", "heard_s": 600}
    empty = orchestrator._empty_run_reason
    assert empty(_ended("blue.radio_guard"), ["192.0.2.0/24"]).startswith("nothing assessed")
    assert empty(_ended("blue.radio_guard", guard=guard), ["192.0.2.0/24"]) == ""
    assert "no live" in empty(_ended("red.recon_nmap", "blue.radio_guard", guard=guard), ["x"])
    reach = {"state": "ok", "here": {"word": "good"}}
    assert empty(_ended("blue.reach_test", reach=reach), ["x"]).startswith("nothing assessed")


PAUSED = {"state": "waiting", "why": jam_words.STATES["scan"][3], "level": "none",
          "headline": "Paused by a scan", "verdict": None, "channel": 6, "learned_h": 6,
          "need_h": 6, "quiet_since": START - 7200, "hindered": ""}


def _jam(config, now, *spells, **view) -> None:
    files.make_live(config)
    files.write_json(files.live_dir(config) / "live.json", {
        "at": now, "pid": os.getpid(), "slot": None, "parts": {"jam": {**PAUSED, **view}}})
    files.write_json(jam_book.path(config), {"v": 1, "at": now, "places": {}, "spells": [
        {"from": a, "to": b, "verdict": v, "cut": False, "told": True, "over": True,
         "scan": False, "signs": []} for a, b, v in spells]}, durable=True)
    book = files.Log(files.folder(config) / "diary.jsonl", 10**6)
    for at in range(int(now) - 86400, int(now), 600):
        book.add({"at": at - at % 600, "heard_s": 600, "ch": 6, "own_s": 600})


@pytest.mark.parametrize("spells, view, state, level, headline", [
    ((), {}, "ok", "none", "Nothing noticed"),
    (((300, 700, "strong"),), {}, "ok", "bad", "The Wi-Fi was disturbed for"),
    (((300, 700, "reserved"),), {}, "ok", "bad", "The Wi-Fi was disturbed for"),
    (((300, 700, "unclear"),), {}, "ok", "warn", "Nothing heard, reason unclear"),
    (((300, 700, "router_off"),), {}, "ok", "warn", "Your router seems to be off"),
    (((-7000, -6000, "strong"),), {}, "ok", "warn", "Was disturbed"),
    ((), {"learned_h": 2}, "learning", "none", "Learning: 2 of 6"),
    ((), {"hindered": "No alarm was possible. X."}, "ok", "note", "No alarm possible now"),
    ((), {"hindered": jam_words.STATES["partly"][3]}, "ok", "note", "Partly disturbed"),
    ((), {"state": "off", "headline": "Switched off"}, "off", "none", "Switched off")])
def test_the_record_of_a_disturbance_has_a_head_of_its_own(tmp_path, spells, view, state, level,
                                                           headline):
    config, now = Config(root=tmp_path), START + 1200
    _jam(config, now, *((START + a, START + b, v) for a, b, v in spells), **view)
    got = jam_run.during(config, START, now)
    assert (got["state"], got["level"]) == (state, level)
    assert got["headline"].startswith(headline)
    assert needs_look("jam", got) is (level in ("warn", "bad"))


def test_when_nobody_listened_the_record_says_nothing_new(tmp_path):
    config = Config(root=tmp_path)
    _jam(config, START + 1200)
    files.Log(files.folder(config) / "diary.jsonl", 10**6).clear()
    assert jam_run.during(config, START, START + 1200)["headline"] == "Paused by a scan"


def _noted(tmp_path, monkeypatch, *spells, **more) -> dict:
    config = Config(root=tmp_path, **more)
    now = START + 1200
    _jam(config, now, *spells)
    store = stats_store()
    store.run.started_at = "2027-01-15T08:00:00Z"
    monkeypatch.setattr(orchestrator, "time", SimpleNamespace(time=lambda: now))
    orchestrator._note_disturbance(store, config, [])
    return record.of({"stats": store.run.stats})


def test_every_run_notes_a_disturbance_but_only_a_disturbance(tmp_path, monkeypatch):
    assert _noted(tmp_path / "calm", monkeypatch) == {}
    assert _noted(tmp_path / "before", monkeypatch, (START - 900, START - 800, "strong")) == {}
    spell = START + 60, START + 400, "strong"
    assert _noted(tmp_path / "off", monkeypatch, spell, radio_enabled=False) == {}
    got = _noted(tmp_path / "jam", monkeypatch, spell)["jam"]
    assert got["noted"] is True and got["disturbed_s"] == 340 and got["level"] == "bad"
    assert not record.heard({"stats": {"radio": {"jam": got}}})


def test_a_quick_look_does_not_hide_the_disturbance_of_the_night(tmp_path):
    """03:00 disturbed, 08:00 a quick look that noted its own one, 09:00 a survey."""
    config, now = Config(root=tmp_path), START + 3600
    _saved(config, "quick", 15, jam={"until": START + 600, "noted": True})
    _jam(config, now, (START - 5 * 3600, START - 5 * 3600 + 300, "strong"))
    got = jam_run.during(config, START + 3000, now)
    assert len(got["spells"]) == 1 and got["level"] == "warn"
    _saved(config, "survey", 15, jam={"until": START + 600})
    assert jam_run.during(config, START + 3000, now)["spells"] == []


# --------------------------------------------------------------------------- #
# the inventory: a chain on an alarm that was none, and a lamp that is back
# --------------------------------------------------------------------------- #
def _inventory(config, day: int, findings=(), lamp=True, spot=False) -> None:
    config.results_dir.mkdir(parents=True, exist_ok=True)

    def host(ip, mac, port):
        return {"ip": ip, "mac": mac, "kind": "host", "alive": True, "open_ports": [port],
                "ports": [{"port": port, "proto": "tcp", "state": "open"}],
                "discovered_by": ["arp-sweep"]}
    at = f"2027-01-{day:02}T08:00:00Z"
    assets = [host("192.0.2.1", sim.ROUTER.lower(), 53)]
    assets += [host("192.0.2.30", LAMP.lower(), 80)] if lamp else []
    assets += [{"ip": m, "mac": m, "kind": "wifi_ap", "alive": True, "ssid": "x"}
               for m in (sim.ROUTER, *(["02:00:00:00:00:99"] if spot else []))]
    (config.results_dir / f"run-{day}.json").write_text(json.dumps({
        "schema_version": 1, "run_id": f"run-{day}", "workflow": "full_audit",
        "target": "192.0.2.0/24", "started_at": at, "finished_at": at, "assets": assets,
        "findings": list(findings), "stats": {
            "status": "complete", "network": {"gateway": "192.0.2.1", "lans": ["192.0.2.0/24"]},
            "recon": {"ports": "top-100 ports", "techniques": ["SYN"], "hosts_alive": 2,
                      "hosts_port_scanned": 2, "not_port_scanned": [], "timed_out": []},
            "steps": [{"module": m, "status": "ran"} for m in (
                "red.recon_nmap", "red.wifi_scan", "blue.esp_sensor", "blue.side_doors")]}}))


def _alarm(severity: str, *tags: str) -> dict:
    return {"module": "blue.esp_sensor", "type": "deauth_flood_src", "severity": severity,
            "target": sim.ROUTER, "title": f"ESP: deauth — {sim.ROUTER}", "detail": "",
            "evidence": f"3x mac={sim.ROUTER}", "tags": ["wireless", "asset:192.0.2.1", *tags]}


CHAIN = {"module": "correlate", "type": "esp_attack_from_inventory_host",
         "severity": "high", "target": "192.0.2.1", "title": "Wi-Fi attack traffic", "detail": "",
         "tags": ["chain"], "evidence":
         f"Chain: x\n- blue.esp_sensor|deauth_flood_src|{sim.ROUTER}| — forged"}


@pytest.mark.parametrize("later, over", [
    ([_alarm("info", "deauth:own")], True), ([_alarm("high", "deauth:own")], True),
    ([_alarm("low")], True), ([_alarm("high", "deauth:forged")], False)])
def test_a_chain_is_over_when_its_alarm_turned_out_to_be_the_own_router(tmp_path, later, over):
    config = Config(root=tmp_path)
    _inventory(config, 1, [_alarm("high", "deauth:forged"), CHAIN])
    _inventory(config, 2, later)
    row = next(r for r in assets.compute(config) if r["ip"] == "192.0.2.1")
    where = {f["title"]: where for where in ("findings", "earlier_findings") for f in row[where]}
    assert where[CHAIN["title"]] == ("earlier_findings" if over else "findings")


def test_a_hotspot_counts_for_its_device_until_the_device_is_back(tmp_path):
    config = Config(root=tmp_path)
    door = {"module": "blue.side_doors", "type": "own_device_hotspot", "severity": "high",
            "target": "02:00:00:00:00:99", "title": "lamp opened its own hotspot", "detail": "",
            "evidence": "", "tags": ["radio", "doors", "wireless", "asset:192.0.2.1",
                                     f"own_device:{LAMP.lower()}", "door:away"]}

    def open_ones() -> list:
        return [f["title"] for r in assets.compute(config) for f in r["findings"]]
    _inventory(config, 1)
    _inventory(config, 2, [door], lamp=False, spot=True)
    assert door["title"] in open_ones()
    _inventory(config, 3, lamp=False)
    assert door["title"] in open_ones()                   # not heard proves nothing
    _inventory(config, 4)
    assert door["title"] not in open_ones()


# --------------------------------------------------------------------------- #
# the hotspots and a lent adapter
# --------------------------------------------------------------------------- #
def _management(config, registry, clock):
    settings = {"mgmt_ap_enabled": True, "mgmt_ap_ifname": "wlan8", "mgmt_ap_ssid": "Lab-WiFi",
                "mgmt_ap_password": "x" * 12, "mgmt_ap_ip": "192.0.2.1", "mgmt_ap_prefix": 24,
                "mgmt_ap_hidden": False, "mgmt_ap_hostname": "lab.local", "share_internet": False}
    return MgmtApSupervisor(MockBackend(), config, settings_fn=lambda: settings,
                            registry=registry, present_fn=lambda: {"wlan8"}, dns_path=None)


def _setup(config, registry, clock):
    settings = {"provisioning_enabled": True, "ap_ifname": "wlan8", "grace_seconds": 1,
                "ap_ssid": "Lab-WiFi", "ap_password": "x" * 10, "ap_ip": "192.0.2.1",
                "ap_prefix": 24}
    monitor = ProvisioningMonitor(MockBackend(online=False), config, registry=registry,
                                  settings_fn=lambda: settings, now_fn=lambda: clock[0])
    monitor.step()
    clock[0] += 2
    return monitor


@pytest.mark.parametrize("service", [_management, _setup])
def test_a_hotspot_gets_an_adapter_that_a_feature_has_borrowed(tmp_path, monkeypatch, service):
    config, clock = Config(root=tmp_path), [1000.0]
    (tmp_path / "data" / "state").mkdir(parents=True)
    registry = InterfaceRegistry(tmp_path / "data" / "state" / "interfaces.json")
    monkeypatch.setattr(adapter, "get_interface_registry", lambda config: registry)
    assert registry.claim("wlan8", "radio-find", label="Find it")[0]
    hotspot = service(config, registry, clock)
    assert not adapter.wanted_back(config)
    assert hotspot.step()["action"] == "iface_busy"
    assert adapter.wanted_back(config)                    # the search sees this and ends
    registry.release("wlan8", "radio-find")
    clock[0] += 11                                        # it tries again after ten seconds
    hotspot.step()
    assert hotspot.ap_active and registry.busy_reason("wlan8").startswith("wlan8 is busy")


# --------------------------------------------------------------------------- #
# planned scans and a walk with the box
# --------------------------------------------------------------------------- #
class Plan:
    """A scheduler with one scan every hour, whose time and walk the test sets."""

    def __init__(self, root, wait_fn=None) -> None:
        self.now, self.walk, self.started, self.asked = START, "", [], 0
        lock = threading.RLock()
        more = {} if wait_fn is None else {"wait_fn": wait_fn}
        self.sched = Scheduler(
            Config(root=root), RunState(lock=lock), SimpleNamespace(readonly=False), lock,
            lambda workflow, target, options: self.started.append(self.now) or "run-1",
            clock=lambda: self.now, **({"wait_fn": self.why} if wait_fn is None else more))
        self.entry = self.sched.create("quick_recon", "192.0.2.5", {}, "interval", every_hours=1)

    def why(self) -> str:
        self.asked += 1
        return self.walk

    def minutes(self, n: int) -> "Plan":
        for _ in range(2 * n):
            self.now += 30
            self.sched.tick()
        return self


@pytest.fixture
def workflows(tmp_path):
    (tmp_path / "workflows").mkdir()
    (tmp_path / "workflows" / "workflows.yaml").write_text("quick_recon: {steps: []}\n")
    return tmp_path


def test_a_planned_scan_waits_for_the_end_of_a_walk_and_says_so_once(workflows):
    plan = Plan(workflows)
    plan.minutes(58)
    assert plan.asked == 0                            # nothing is in line, nobody is asked
    plan.walk = "the walk with the box"
    plan.minutes(12)
    said = dict(plan.entry)
    assert not plan.started
    assert said["last_problem"] == "waits until the walk with the box is over"
    plan.walk = ""
    plan.minutes(1)
    assert len(plan.started) == 1
    assert plan.entry["last_problem_at"] == said["last_problem_at"]
    assert plan.entry["last_problem"] == "waited until the walk with the box was over"
    plan.minutes(60)
    assert len(plan.started) == 2 and "last_problem" not in plan.entry


def test_a_walk_that_never_ends_costs_forty_minutes(workflows):
    plan = Plan(workflows)
    plan.walk = "the walk with the box"
    plan.minutes(99)
    assert not plan.started
    plan.minutes(2)
    assert len(plan.started) == 1
    assert plan.entry["last_problem"] == (
        "waited 40 minutes for the walk with the box, then started all the same")


def test_a_question_that_fails_holds_nothing_up(workflows):
    def broken():
        raise RuntimeError("no engine")
    plan = Plan(workflows, wait_fn=broken)
    plan.minutes(61)
    assert len(plan.started) == 1
