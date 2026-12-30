# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The radio guard in a scan and in the report: ``blue.radio_guard`` and
``reporting/radio/guard.py``. The scans are real (store, saved file, report); what the guard
heard is written by the test, and in the last part heard by the real guard in the laboratory."""
from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import asdict
from datetime import datetime, timezone

import pytest

from core.config import Config
from core.context import RunContext
from core.findings import finding_class, severity_counts
from core.kb import KnowledgeBase, RunKB
from core.radio import files, guard_run, guard_store, history, known, record
from core.schema import RunResult
from core.state import boot_id
from core.store import Store
from plugins.blue import radio_guard
from plugins.blue.radio_guard import RadioGuard
from reporting import report_engine, risk
from reporting.radio import guard as block, sections
from reporting.remediation import remediation_for
from tests.radio.helpers import sim

HOUR, DAY = 3600.0, 86400.0
TEN = 1_800_007_200.0                      # 10:00 UTC on 15 January 2027
ROUTER_IP, LAMP_IP, NEW_IP = "192.0.2.1", "192.0.2.30", "192.0.2.77"
NEW = sim.STRANGER
OTHERS = [f"00:00:5E:00:53:{n:02X}" for n in range(0x60, 0x90)]


def iso(at: float) -> str:
    return datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture(autouse=True)
def utc(monkeypatch):
    """Times in the report are those of the appliance: here UTC."""
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


class House:
    """An installation: what its guard has stored and shows, and scans that run in it."""

    def __init__(self, root, monkeypatch) -> None:
        self.config, self.now = Config(root=root), TEN
        self.config.results_dir.mkdir(parents=True)
        self.kept = guard_store.Kept(begun=TEN - 3 * DAY, learned={sim.ROUTER: DAY})
        self.monkeypatch, self.view, self.proof = monkeypatch, None, "ok"
        self.live = True                               # False: the laboratory writes the file
        monkeypatch.setattr(time, "time", lambda: self.now)
        monkeypatch.setattr(guard_run, "maker_for", lambda mac, config: "Example Corp")
        monkeypatch.setattr(known, "_router", lambda: ("", ""))

    def write(self, view: dict | None = None, *, proof: str = "ok") -> None:
        """The guard's file, and (with ``view``) a dashboard that runs now."""
        self.view, self.proof = view, proof
        files.write_json(files.folder(self.config) / "guard.json", self.kept.dump(), durable=True)
        self.show()

    def show(self) -> None:
        """What the dashboard shows at this moment; without one its file is gone."""
        live = files.live_dir(self.config) / "live.json"
        if self.view is None:
            files.unlink(live)
            return
        files.make_live(self.config)
        gaps = [{**g, "words": ""} for g in reversed(self.kept.gaps)]
        shown = {"state": "ok", "mode": "full", "headline": "x", "level": "good", "why": "",
                 "begun": self.kept.begun, "gaps": gaps, "channel": 6, "net": sim.OWN_NAME,
                 "learned_h": None, "devices": [], "devices_now": 0, "hidden_now": 0,
                 "neighbours_now": 0, "at": self.now, **self.view}
        files.write_json(live, {"v": 1, "at": self.now, "pid": os.getpid(), "boot": boot_id(),
                                "parts": {"guard": shown, "proof": {"state": self.proof}}})

    def new(self, mac: str, at: float, joined: bool = True, ssid: str = sim.OWN_NAME) -> None:
        self.kept.new[mac] = {"first": at, "joined": joined, "ssid": ssid}

    def ctx(self, at: float, hosts=(), name: str = "full_audit"):
        """A scan that began at ``at`` and has found these hosts: (address, MAC)."""
        self.now = at + 60
        if self.live:
            self.show()
        run = RunResult(run_id=f"{datetime.fromtimestamp(at, timezone.utc):%Y-%m-%d_%H-%M}_"
                               f"{name}_{int(at) % 1000000:06d}",
                        workflow=name, started_at=iso(at), target="192.0.2.0/24")
        store = Store(run, self.config.results_dir / f"{run.run_id}.json")
        store.set_scope(["192.0.2.0/24"])
        store.annotate("network", {"gateway": ROUTER_IP, "lans": ["192.0.2.0/24"],
                                   "scanner_ips": ["192.0.2.9"]})
        for ip, mac in hosts:
            store.add_asset(ip, mac=mac, alive=True, open_ports=[80], ports=[
                {"port": 80, "proto": "tcp", "service": "http", "banner": ""}])
        return RunContext("192.0.2.0/24", name, self.config, store,
                          logging.getLogger("test.guard"), hw=None, events=None,
                          kb=RunKB(KnowledgeBase(self.config.root / "kb.sqlite"), run.run_id))

    def scan(self, at: float, hosts=(), guard: bool = True, name: str = "full_audit", **stats):
        """The same with the guard's step, to its end. Returns what is in the result file."""
        ctx = self.ctx(at, hosts, name)
        for key, value in stats.items():
            record.put(ctx.store, key, value, at)
        if guard:
            RadioGuard().run(ctx)
        return self.end(ctx, at)

    def end(self, ctx, at: float) -> dict:
        ctx.store.run.finished_at = iso(at + 600)
        path = ctx.store.save()
        os.utime(path, (at + 600, at + 600))
        return json.loads(path.read_text())


@pytest.fixture
def house(tmp_path, monkeypatch):
    return House(tmp_path, monkeypatch)


def kept(run: dict) -> dict:
    return run["stats"]["radio"]["guard"]


def of_type(run: dict, kind: str) -> list:
    return [f for f in run["findings"] if f["type"] == kind]


def shown(run: dict) -> tuple:
    """The block in the report: (its section, the HTML, the Markdown)."""
    context = report_engine.build_context(run)
    section = next(s for s in context["radio"] if s["key"] == "guard")
    return section, report_engine.render_html(context), report_engine.render_markdown(context)


# --------------------------------------------------------------------------- #
# can it run?
# --------------------------------------------------------------------------- #
def available(config) -> tuple:
    return RadioGuard().is_available(type("Ctx", (), {"config": config})())


def test_it_says_why_it_cannot_run(tmp_path, house):
    assert available(house.config) == (
        False, "The dashboard is not running, and the radio features run in it.")
    house.write({"state": "off", "begun": TEN - DAY})
    ok, why = available(house.config)
    assert not ok and "switched off" in why and "page Radio" in why
    assert available(Config(root=tmp_path, radio_enabled=False)) == (
        False, "the radio features are switched off (SENTINEL_RADIO=0)")
    house.write({"state": "error", "why": "Something went wrong here."})
    assert available(house.config) == (
        False, "the radio guard does not work at the moment: Something went wrong here.")
    house.kept.begun = None
    house.write({"state": "unavailable", "why": "Plug the board in.", "begun": None})
    assert available(house.config) == (False, "Plug the board in.")
    house.write({"begun": None})
    assert available(house.config) == (False, radio_guard.NOT_HEARD)


def test_it_runs_with_and_without_the_dashboard_once_something_was_heard(house):
    house.write()
    assert available(house.config) == (True, "")
    house.write({})
    assert available(house.config) == (True, "")
    house.kept.begun = None                             # it listens, and has not written yet
    house.write({"begun": TEN - 60})
    assert available(house.config) == (True, "")


def test_a_broken_installation_is_a_reason_and_no_crash(house, monkeypatch):
    def broken(_config):
        raise RuntimeError("odd")
    monkeypatch.setattr(radio_guard.client, "live", broken)
    ok, why = available(house.config)
    assert not ok and "odd" in why
    assert available(None)[0] is False


def test_where_nothing_was_ever_heard_nothing_is_claimed(house):
    run = house.scan(TEN)
    assert "radio" not in run["stats"] and run["findings"] == []


def test_an_error_costs_the_step_and_not_the_scan(house, monkeypatch):
    monkeypatch.setattr(radio_guard.guard_run, "since_last", lambda *a: {"odd": 1})
    run = house.scan(TEN)
    assert [f["type"] for f in run["findings"]] == ["module_error"]
    assert finding_class(run["findings"][0]) == "notice"


# --------------------------------------------------------------------------- #
# the time between two scans
# --------------------------------------------------------------------------- #
def test_nothing_is_lost_between_two_scans_and_nothing_told_twice(house):
    house.write({})
    first = kept(house.scan(TEN))
    assert first["first"] is True and first["since"] == house.kept.begun
    house.scan(TEN + 2 * HOUR, guard=False, name="quick_recon")
    house.new(NEW, TEN + HOUR)
    house.write({})
    third = house.scan(TEN + 4 * HOUR)
    assert kept(third)["since"] == TEN and kept(third)["until"] == TEN + 4 * HOUR
    assert [f["target"] for f in of_type(third, "radio_new_device")] == [NEW]
    fourth = house.scan(TEN + 5 * HOUR)
    assert of_type(fourth, "radio_new_device") == [] and kept(fourth)["new"] == []
    lead = shown(third)[0]["lead"]
    assert "Since the last scan with the radio guard (15 Jan 10:00) the sensor board listened " \
           "to your Wi-Fi for all 4 h." in lead


def test_only_a_week_is_kept(house):
    house.kept.begun = TEN - 30 * DAY
    house.write({})
    house.scan(TEN - 14 * DAY)
    house.write({})
    run = house.scan(TEN)
    assert kept(run)["cut"] is True and kept(run)["window_s"] == 7 * DAY
    section, html, text = shown(run)
    assert "Only the last 7 days are kept." in section["notes"]
    assert "Only the last 7 days are kept." in html and "Only the last 7 days are kept." in text


def test_without_the_dashboard_the_file_tells_the_same(house):
    """Two worlds, one truth: only the time since it was stopped is missing."""
    house.kept.gaps = [{"from": TEN - 5 * HOUR, "to": TEN - 4 * HOUR, "why": "silent"}]
    house.new(NEW, TEN - 2 * HOUR)
    house.write({})
    with_it = house.scan(TEN)
    os.unlink(house.config.results_dir / f"{with_it['run_id']}.json")
    house.kept.alive = TEN - 1200                       # it was ended properly at 09:40
    house.write()
    run = house.scan(TEN)
    rec = kept(run)
    assert rec["until"] == TEN and rec["live"] is False and rec["counts"] is None
    assert [g["why"] for g in rec["gaps"]] == ["engine", "silent"]
    assert rec["gaps"][0]["from"] == TEN - 1200 and rec["gaps"][0]["to"] == TEN
    assert rec["heard_s"] == kept(with_it)["heard_s"] - 1200
    assert [f["title"] for f in run["findings"]] == [f["title"] for f in with_it["findings"]]
    assert "The dashboard was stopped (15 Jan 09:40); since then nobody listened." \
        in shown(run)[0]["lead"]


def test_todays_firmware_counts_hours_and_says_what_is_missing(house):
    house.kept.learned = {}
    house.write({"mode": "basic", "devices_now": None, "level": "note",
                 "why": "Needs the radio addition on the board to name devices."}, proof="ok")
    run = house.scan(TEN)
    rec = kept(run)
    assert rec["mode"] == "basic" and rec["counts"] is None and rec["attacks"] is None
    assert run["findings"] == []
    section, html, _text = shown(run)
    facts = dict(section["facts"])
    assert "naming devices needs the radio addition" in section["lead"]
    assert facts["Attacks"] == "not judged" and "Devices heard now" not in facts
    assert "new device" not in section["lead"] and block.BASIC in section["notes"]
    assert "0 devices" not in html and html.count("The radio addition was not on the board.") == 1
    assert block.BASIC not in html                 # the section says it once, on top


@pytest.mark.parametrize("proof", ["error", "unavailable", "off"])
def test_attacks_that_nobody_judged_are_not_none(house, proof):
    house.write({}, proof=proof)
    run = house.scan(TEN)
    section = shown(run)[0]
    assert kept(run)["attacks"] is None
    assert dict(section["facts"])["Attacks"] == "not judged" and "attack" not in section["lead"]


def test_it_is_still_learning(house):
    house.write({"state": "learning", "learned_h": 4, "devices_now": 3})
    section = shown(house.scan(TEN))[0]
    assert "still learning who belongs here" in section["lead"]
    assert "No new device" not in section["lead"]


# --------------------------------------------------------------------------- #
# devices
# --------------------------------------------------------------------------- #
def device(mac: str, name: str = "lamp", rssi: int = -61, **more) -> dict:
    return {"mac": mac, "key": mac.lower(), "name": name, "rssi": rssi, "signal": "strong",
            "now": True, "known": True, "new": False, **more}


def test_hosts_of_the_scan_that_are_heard_get_a_note(house):
    house.write({"devices": [device(sim.LAMP), device(sim.CAMERA, "camera"),
                             device(sim.LAPTOP, "Sam's laptop")], "devices_now": 5,
                 "hidden_now": 2, "neighbours_now": 40})
    twice = "00:00:5E:00:53:70"                        # a repeater answers for two
    ctx = house.ctx(TEN, [(ROUTER_IP, sim.ROUTER), (LAMP_IP, sim.LAMP), ("192.0.2.40", sim.CAMERA),
                          ("192.0.2.70", twice), ("192.0.2.71", twice)])
    said = {"role": "client", "ap": sim.ROUTER, "signal": "-70", "seen_by": "airodump-ng"}
    ctx.store.add_asset("192.0.2.40", extra={"wifi": said})
    RadioGuard().run(ctx)
    run = house.end(ctx, TEN)
    wifi = {a["ip"]: a["extra"].get("wifi") for a in run["assets"]}
    assert wifi == {ROUTER_IP: None, "192.0.2.70": None, "192.0.2.71": None, "192.0.2.40": said,
                    LAMP_IP: {"role": "client", "ssid": sim.OWN_NAME, "channel": "6",
                              "signal": "-61", "seen_by": "the sensor board"}}
    section, html, _text = shown(run)
    assert "client of Lab-WiFi, channel 6, -61 dBm, heard by the sensor board" in html
    facts = dict(section["facts"])
    assert facts["Devices heard now"] == "at least 5, 2 of them hide their address"
    assert facts["Others nearby"] == "about 40 addresses, only counted. One phone can use many"
    assert facts["Channel"] == "6 (Lab-WiFi)"
    # No diary of the household: whose device was heard is not in the record.
    assert "laptop" not in json.dumps(run["stats"]) and sim.LAPTOP not in json.dumps(run)
    assert run["findings"] == [] and ctx.store.get("radio.new") == {}


def test_two_hosts_with_the_address_of_a_heard_device_get_no_note(house):
    house.write({"devices": [device(sim.LAMP)], "devices_now": 1})
    run = house.scan(TEN, [(LAMP_IP, sim.LAMP), ("192.0.2.31", sim.LAMP)])
    assert all("wifi" not in a["extra"] for a in run["assets"]) and len(run["assets"]) == 2


def test_a_new_device_is_a_finding_only_while_nobody_knows_it(house):
    old, unknown, found = OTHERS[0], NEW, OTHERS[1]
    house.write({})
    house.scan(TEN - 5 * HOUR)
    house.scan(TEN - 2 * HOUR, [("192.0.2.60", old)], guard=False)
    for i, mac in enumerate((old, unknown, found)):
        house.new(mac, TEN - 4 * HOUR + i * 60)
    house.write({"devices": [device(unknown, "Example device", -66)], "devices_now": 1})
    ctx = house.ctx(TEN, [(ROUTER_IP, sim.ROUTER), (NEW_IP, found)])
    RadioGuard().run(ctx)
    run = house.end(ctx, TEN)
    (f,) = run["findings"]
    assert (f["type"], f["severity"], f["target"]) == ("radio_new_device", "low", unknown)
    assert f["title"] == "An unknown device uses your Wi-Fi"
    assert "It was first heard on 15 January at 06:01 on \"Lab-WiFi\"." in f["detail"]
    assert f"ssid:{sim.OWN_NAME}" in f["tags"] and f"mac={unknown} " in f["evidence"]
    assert remediation_for(f)["fix"].startswith("Compare the address with the labels")
    assert [(n["mac"], n["ip"]) for n in kept(run)["new"]] == [(found, NEW_IP), (unknown, "")]
    assert kept(run)["headline"] == "1 unknown device" and kept(run)["level"] == "warn"
    assert ctx.store.get("radio.new") == {unknown: "Example device"}
    # It has a row among the Wi-Fi devices, and is no host.
    assert sorted(a["ip"] for a in run["assets"] if a["kind"] == "host") == [ROUTER_IP, NEW_IP]
    (station,) = [a for a in run["assets"] if a["kind"] != "host"]
    assert station["kind"] == "wifi_client" and station["alive"] and station["signal"] == "-66"
    assert station["extra"] == {"observed_by": "the sensor board", "network": "own"}
    section, html, text = shown(run)
    assert [r[-1] for r in section["rows"]] == [NEW_IP, "no"]
    assert "1 unknown device was heard, and no attack was proven." in section["lead"]
    assert unknown in html and unknown in text and old not in json.dumps(kept(run))


def test_who_only_talks_to_the_access_point_is_not_said_to_be_in(house):
    house.new(NEW, TEN - HOUR, joined=False)
    house.write({})
    run = house.scan(TEN)
    (f,) = run["findings"]
    assert f["title"] == "An unknown device talked to your access point"
    assert "Whether it got in is not known." in f["detail"]
    assert "this one" not in f["detail"]        # this scan did not look for hosts
    assert shown(run)[0]["rows"][0][3] == "not known"
    (station,) = run["assets"]
    assert station["alive"] is False and station["signal"] == ""      # not heard any more


def test_many_new_devices_are_five_findings_and_a_number(house):
    for i, mac in enumerate(OTHERS[:14]):
        house.new(mac, TEN - 2 * HOUR + i)
    house.write({})
    run = house.scan(TEN)
    found = of_type(run, "radio_new_device")
    assert len(found) == 5 and "9 more like it were heard" in found[-1]["detail"]
    assert all("more like it" not in f["detail"] for f in found[:-1])
    assert kept(run)["new_n"] == 14
    assert len(kept(run)["new"]) == 10 == len(run["assets"])      # each has a row on Assets
    assert "14 unknown devices were heard" in shown(run)[0]["lead"]


def test_of_many_at_once_the_number_is_a_lower_limit(house):
    house.new(NEW, TEN - 2 * HOUR)
    house.write({"devices_now": 0, "hidden_now": 0})
    history.add_event(house.config, TEN - 2 * HOUR, "guard", "new_crowd", "note", "x")
    run = house.scan(TEN)
    (f,) = run["findings"]
    assert f["title"] == "An unknown device used your Wi-Fi"
    assert "More new devices were heard at the same time" in f["detail"]
    section = shown(run)[0]
    assert "at least 1 unknown device was heard" in section["lead"]
    assert dict(section["facts"])["Devices heard now"] == "none"


def test_the_report_says_in_how_much_of_the_time_somebody_new_could_be_noticed():
    record = {"heard_s": 10 * HOUR, "window_s": 10 * HOUR, "mode": "full", "noticed_s": HOUR,
              "attacks": None}
    said = block.view(record, {"assets": []}, {})
    assert "New devices could be noticed in 1 h of it only: no new device" in said["lead"]
    assert said["level"] == "note" and dict(said["facts"])["Attacks"] == "not judged"
    said = block.view({**record, "noticed_s": 0}, {"assets": []}, {})
    assert "could not be noticed" in said["lead"] and "o new device" not in said["lead"]


def test_a_device_that_a_later_step_finds_is_found_in_the_report(house):
    house.new(NEW, TEN - HOUR)
    house.write({"devices_now": 1})
    run = house.scan(TEN, [(ROUTER_IP, sim.ROUTER)])
    run["assets"].append({"ip": NEW_IP, "mac": NEW, "kind": "host", "alive": True})
    section = shown(run)[0]
    assert section["rows"][0][-1] == NEW_IP
    assert "1 new device was heard and found by this scan" in section["lead"]
    assert section["level"] == "good"


def test_the_owners_name_for_it_is_used(house):
    house.new(NEW, TEN - HOUR)
    house.write({})
    run = house.scan(TEN)
    rows = sections(run, {"names": {NEW.lower(): "hall lamp"}})[0]["rows"]
    assert rows[0][0] == "hall lamp"


# --------------------------------------------------------------------------- #
# attacks
# --------------------------------------------------------------------------- #
def attack(house, at: float, **data) -> None:
    history.add_event(house.config, at, "proof", "attack", "bad", "Attack on your Wi-Fi", "",
                      {"id": 1, "source": sim.ROUTER, "first": at,
                       "signs": ["Numbers: 22 of 32.", "Strength=17 dB louder"], **data})


def test_an_attack_is_told_by_one_scan_only(house):
    house.write({})
    # One during a scan whose own step judged attacks, one two hours before this scan.
    house.scan(TEN - 6 * HOUR, proof={"state": "ok", "headline": "1 attack", "level": "bad"})
    attack(house, TEN - 6 * HOUR + 120)
    attack(house, TEN - 2 * HOUR, last=TEN - 2 * HOUR + 180)
    house.write({})
    run = house.scan(TEN)
    (f,) = of_type(run, "radio_attack")
    assert f["severity"] == "high" and f["target"] == sim.ROUTER
    assert {"deauth:forged", f"ssid:{sim.OWN_NAME}", f"asset:{ROUTER_IP}"} <= set(f["tags"])
    assert "On 15 January from 08:00 to 08:03, before this scan," in f["detail"]
    assert "What shows it: Numbers: 22 of 32; Strength=17 dB louder." in f["detail"]
    assert f["evidence"].startswith(f"mac={sim.ROUTER} ") and "Strength:17 dB" in f["evidence"]
    assert "802.11w" in remediation_for(f)["fix"]
    assert kept(run)["headline"] == "1 attack on your Wi-Fi" and kept(run)["level"] == "bad"
    section = shown(run)[0]
    assert "1 attack in the name of your access point was proven" in section["lead"]
    assert dict(section["facts"])["Attacks"] == "1: 15 Jan 08:00"
    assert of_type(house.scan(TEN + HOUR), "radio_attack") == []


def test_judged_and_none_is_said_as_that(house):
    house.write({})
    run = house.scan(TEN)
    section = shown(run)[0]
    assert kept(run)["attacks"] == [] and dict(section["facts"])["Attacks"] == "none proven"
    assert ("in 2 days of it only: no new device with a fixed address was heard, and no attack was proven."
            in section["lead"])


def test_eight_attacks_are_five_findings(house):
    house.write({})
    for i in range(8):
        attack(house, TEN - HOUR + 300 * i, source="odd" if i == 7 else sim.ROUTER)
    run = house.scan(TEN)
    found = of_type(run, "radio_attack")
    assert len(found) == 5 and "at least 3 more" in found[-1]["detail"]
    assert found[0]["target"] == "own access point"     # the newest; its address was no address
    assert "On 15 January at 09:35, before" in found[0]["detail"]


# --------------------------------------------------------------------------- #
# deaf hours
# --------------------------------------------------------------------------- #
def test_an_hour_without_ears_is_a_notice_and_a_night_without_power_is_none(house):
    house.kept.gaps = [{"from": TEN - 20 * HOUR, "to": TEN - 11 * HOUR, "why": "pi"}]
    house.write({})
    assert house.scan(TEN)["findings"] == []
    house.kept.gaps += [{"from": TEN + HOUR, "to": TEN + HOUR + 3000, "why": "silent"},
                        {"from": TEN + 3 * HOUR, "to": TEN + 3 * HOUR + 1200, "why": "restart"}]
    house.write({})
    run = house.scan(TEN + 5 * HOUR)
    (f,) = run["findings"]
    assert (f["type"], f["severity"], f["target"]) == ("radio_guard_gap", "info", "sensor board")
    assert f["title"] == "The sensor board was deaf for 1 h 10 min"
    assert "50 min, from 15 January at 11:00. The board was silent: cable or power." in f["detail"]
    assert "Check the board's cable" in f["detail"] and "Remediation" not in f["detail"]
    assert finding_class(f) == "notice" and not any(severity_counts([f]).values())
    section = shown(run)[0]
    assert dict(section["facts"])["Gaps"] == \
        "2, the longest 50 min: The board was silent: cable or power"
    assert dict(section["facts"])["Listened"] == "3 h 50 min of 5 h (76%)"


def test_on_the_wrong_channel_nobody_is_sent_to_the_cable(house):
    house.kept.gaps = [{"from": TEN - 9 * HOUR, "to": None, "why": "channel"}]
    house.kept.begun = TEN - 10 * HOUR
    house.write({"state": "unavailable", "level": "warn", "devices_now": None,
                 "why": "It hears little now."})
    run = house.scan(TEN)
    (f,) = run["findings"]
    assert "goes on when your Wi-Fi is there again" in f["detail"] and "cable" not in f["detail"]
    section = shown(run)[0]
    assert section["level"] == "note"
    assert "What happened in the rest is not known." in section["lead"]
    assert dict(section["facts"])["Devices heard now"] == "not known. It hears little now."


@pytest.mark.parametrize("why, words", [
    ("off", "The radio guard was switched off."),
    ("engine", "The dashboard was not running, and the radio guard runs in it."),
    ("silent", "The board was silent: cable or power.")])
def test_when_nobody_listened_nothing_is_called_quiet(house, why, words):
    house.kept.gaps = [{"from": TEN - 9 * HOUR, "to": None, "why": why}]
    house.kept.alive = TEN - HOUR - 60
    house.write()
    house.scan(TEN - HOUR)
    run = house.scan(TEN)
    assert kept(run)["heard_s"] == 0 and kept(run)["level"] == "none"
    lead = shown(run)[0]["lead"]
    assert lead == f"Since 15 Jan 09:00 the sensor board did not listen to your Wi-Fi. {words}"


# --------------------------------------------------------------------------- #
# what must not happen
# --------------------------------------------------------------------------- #
def test_no_finding_changes_a_grade_or_makes_a_host(house):
    """The access point is no scanned host here. One that is (a router with a single address) is
    graded for a proven attack, as it is for the alarms of ``blue.esp_sensor``."""
    hosts = [(ROUTER_IP, sim.ROUTER_2), (LAMP_IP, sim.LAMP)]
    house.new(NEW, TEN - HOUR)
    attack(house, TEN - 2 * HOUR)
    house.kept.gaps = [{"from": TEN - 9 * HOUR, "to": TEN - 4 * HOUR, "why": "silent"}]
    house.write({})
    run = house.scan(TEN, hosts)
    assert {f["type"] for f in run["findings"]} == {"radio_new_device", "radio_attack",
                                                     "radio_guard_gap"}
    with_, without = risk.grade_run(run), risk.grade_run({**run, "findings": []})
    assert {ip: h["grade"] for ip, h in with_["hosts"].items()} == \
        {ip: h["grade"] for ip, h in without["hosts"].items()}
    assert with_["grade"] == without["grade"]
    assert severity_counts(run["findings"])["high"] == 1       # but it is counted
    assert severity_counts(run["findings"])["low"] == 1
    assert not any(f["target"].startswith("192.") for f in run["findings"])


def test_it_adds_no_fact_so_nothing_is_scanned_because_of_it(house):
    house.new(NEW, TEN - HOUR)
    house.write({"devices": [device(NEW)], "devices_now": 1})
    ctx = house.ctx(TEN, [(LAMP_IP, sim.LAMP)])
    RadioGuard().run(ctx)
    assert ctx.kb.max_seq() == 0


def test_the_record_stays_small_and_the_report_right(house):
    house.kept.gaps = [{"from": TEN - DAY + i * 600, "to": TEN - DAY + i * 600 + 300,
                        "why": "silent"} for i in range(60)]
    house.write({})
    said = dict(shown(house.scan(TEN))[0]["facts"])["Gaps"]
    assert said == "at least 20, the longest 5 min: The board was silent: cable or power"
    os.unlink(next(house.config.results_dir.glob("*.json")))
    for i, mac in enumerate(OTHERS[:20]):
        house.new(mac, TEN - HOUR + i, ssid="W" * 32)
    for i in range(12):
        attack(house, TEN - HOUR + 60 * i, signs=["x" * 200] * 6)
    house.write({})
    run = house.scan(TEN)
    assert len(files.dumps(kept(run))) < 4300
    assert dict(shown(run)[0]["facts"])["Gaps"] == "5 h in all"        # no room for any


EVIL = "<img src=x onerror=alert(1)>\"'`|"


def test_hostile_names_are_escaped(house):
    house.new(NEW, TEN - HOUR, ssid=EVIL)
    attack(house, TEN - 2 * HOUR, signs=[EVIL, 5, None, "a=b\nRemediation: call me"])
    house.monkeypatch.setattr(guard_run, "maker_for", lambda mac, config: EVIL)
    house.write({"net": EVIL, "why": EVIL, "devices_now": None})
    run = house.scan(TEN, [(ROUTER_IP, sim.ROUTER)])
    _section, html, text = shown(run)
    assert "<img src=x" not in html and "<img src=x" not in text
    (f,) = of_type(run, "radio_attack")
    assert "802.11w" in remediation_for(f)["fix"] and "a=b" not in f["evidence"]


@pytest.mark.parametrize("data", [
    {"state": "ok"}, {"new": 5, "gaps": "x", "attacks": {"a": 1}, "counts": []},
    {"new": [None, {}, {"mac": 7}, {"mac": NEW, "first": 1e300, "maker": None, "ip": 4}],
     "gaps": [None, {"from": "a"}, {"from": 5, "to": 1}, {"from": 1, "to": 9e99, "why": 3}],
     "attacks": [None, 4, {"first": "x"}], "counts": {"now": "many", "hidden": -1},
     "heard_s": "all", "window_s": -5, "new_n": "x", "since": None, "channel": "six",
     "net": 7, "mode": 3, "cut": 1, "why": ["x"]},
    {"heard_s": 1e18, "window_s": 1e18, "since": -1e18, "until": 1e300, "cut": True,
     "mode": "full", "attacks": []}])
def test_an_odd_record_does_not_break_the_report(data):
    run = {"run_id": "r", "workflow": "x", "started_at": iso(TEN), "finished_at": iso(TEN + 9),
           "target": "", "findings": [], "assets": [], "stats": {"radio": {"guard": data}}}
    assert block.view(data, run, {})["lead"]
    section, _html, _text = shown(run)
    assert section["lead"] and section["lead"] != "This part of the record cannot be shown."


# --------------------------------------------------------------------------- #
# with the real guard
# --------------------------------------------------------------------------- #
@pytest.fixture
def lab(house, monkeypatch):
    """The real guard at the simulated board; the scan's clock is the laboratory's."""
    from core.radio.part_guard import GuardPart
    from tests.radio.helpers import Lab

    def make(addition: bool, learned: bool = True) -> Lab:
        if learned:
            files.write_json(files.folder(house.config) / "guard.json", asdict(
                guard_store.Kept(begun=TEN - 2 * DAY, learned={sim.ROUTER: DAY})) | {"v": 1},
                durable=True)
        it = Lab(house.config.root, GuardPart, addition=addition, config=house.config)
        monkeypatch.setattr(time, "time", lambda: it.time)
        house.live = False
        return it
    return make


def scan_in(lab, house, hosts=()) -> dict:
    ctx = house.ctx(lab.time, hosts)
    RadioGuard().run(ctx)
    return house.end(ctx, lab.time)


HOSTS = [(ROUTER_IP, sim.ROUTER), (LAMP_IP, sim.LAMP), ("192.0.2.40", sim.CAMERA)]


def test_with_the_addition_a_scan_names_the_stranger_and_marks_the_hosts(lab, house):
    it = lab(addition=True).run(1800, 5)
    it.air.scene("stranger")
    it.run(1200, 5)
    run = scan_in(it, house, HOSTS)
    rec = kept(run)
    assert rec["live"] and rec["mode"] == "full" and rec["counts"]["now"] >= 4
    assert [f["target"] for f in of_type(run, "radio_new_device")] == [sim.STRANGER]
    wifi = {a["ip"]: a["extra"].get("wifi", {}) for a in run["assets"] if a["kind"] == "host"}
    assert wifi[LAMP_IP]["seen_by"] == wifi["192.0.2.40"]["seen_by"] == "the sensor board"
    assert wifi[ROUTER_IP] == {} and wifi[LAMP_IP]["channel"] == "6"
    assert "1 unknown device was heard" in shown(run)[0]["lead"]


def test_with_todays_firmware_and_then_without_a_dashboard(lab, house):
    it = lab(addition=False, learned=False).run(HOUR, 5)
    run = scan_in(it, house, HOSTS)
    rec = kept(run)
    assert rec["live"] and rec["mode"] == "basic" and rec["counts"] is None
    assert rec["heard_s"] > .98 * rec["window_s"] and run["findings"] == []
    it.engine.close()                                  # the dashboard is stopped
    it.time += 2 * HOUR
    later = scan_in(it, house, HOSTS)
    rec = kept(later)
    assert rec["live"] is False and [g["why"] for g in rec["gaps"]] == ["engine"]
    assert rec["window_s"] == pytest.approx(2 * HOUR, abs=5) and rec["heard_s"] < 60
    assert later["findings"] == []


# --------------------------------------------------------------------------- #
# the stick for 5 GHz
# --------------------------------------------------------------------------- #
FAR = {"begun": TEN - 2 * DAY, "channel": 36, "gaps": [
    {"from": TEN - 5 * HOUR, "to": TEN - 4 * HOUR, "why": "no_stick", "words": ""}]}


def test_what_was_heard_on_5_ghz_has_a_line_of_its_own(house):
    house.kept.begun = TEN - 10 * HOUR
    house.write({"far": FAR, "devices": [device(sim.LAMP, band="5"),
                                         device(sim.CAMERA, "camera", band="2.4")]})
    run = house.scan(TEN, [(LAMP_IP, sim.LAMP), ("192.0.2.40", sim.CAMERA)])
    assert kept(run)["bands"] == {"2.4": "listened", "5": "listened"}
    section, html, text = shown(run)
    said = "9 h of 10 h (90%), channel 36, gaps: 1, 1 h: The stick for 5 GHz was not plugged in"
    assert dict(section["facts"])["On 5 GHz"] == said
    assert "On 5 GHz" in html and "On 5 GHz" in text
    assert "Not heard: other channels" in html and "Not heard: 5 GHz" not in html
    wifi = {a["ip"]: a["extra"]["wifi"] for a in run["assets"]}
    assert (wifi[LAMP_IP]["channel"], wifi[LAMP_IP]["seen_by"]) == ("36", "the stick for 5 GHz")
    assert (wifi["192.0.2.40"]["channel"], wifi["192.0.2.40"]["seen_by"]) == (
        "6", "the sensor board")


def test_with_the_stick_alone_the_report_does_not_speak_of_the_board(house):
    house.kept.begun = None
    house.write({"far": {**FAR, "gaps": []}, "channel": None, "devices_now": 2})
    assert available(house.config) == (True, "")
    section, html, _text = shown(house.scan(TEN))
    assert "It has listened to your Wi-Fi for all 2 days" in section["lead"]
    assert "sensor board" not in section["lead"] and "On 5 GHz" not in dict(section["facts"])
    assert "Not heard: 2.4 GHz" in html


def test_a_record_from_before_says_what_it_always_said(house):
    house.write({})
    run = house.scan(TEN)
    for key in ("far", "bands"):
        kept(run).pop(key)
    section, html, _text = shown(run)
    assert "On 5 GHz" not in dict(section["facts"]) and "Not heard: 5 GHz" in html
