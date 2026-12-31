# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The jamming alarm in a scan: the step ``blue.jam_check`` and its block in the report. The
alarm itself (what it hears and when it calls it a disturbance) has tests of its own; here its
files are written by hand, with invented times, and read by the real code."""
import copy
import json
import logging
import os
import re
import time
from types import SimpleNamespace

import pytest

from core import registry
from core.config import Config
from core.findings import finding_class, severity_counts
from core.radio import client, files, jam_book, jam_far, record
from core.radio import jam_words as words
from core.radio.link import Reading
from core.schema import SEVERITY_RANK
from display.facts_past import _alarms
from plugins.blue import jam_check
from plugins.blue.jam_check import JamCheck
from reporting import report_engine, risk
from reporting.radio import jam as block, sections
from tests.radio.helpers import START, Lab, sim, stats_store

NOW = START + 68 * 60                      # the scan began at START, 08:00, and the step runs now
MIN, H = 60.0, 3600.0
QUIET = START - 30 * MIN                   # since then an alarm was possible, and there was none
NOTHING = words.REPORT["nothing"].format(at="07:30")
HEARD = {"key": "heard", "text": "3 messages a second on channel 6, of all networks.",
         "usual": "Under 9 is unusual."}
STRONG = {"key": "strong", "text": "Strong signals 97% of the time on channel 6.",
          "usual": "Over 63% is unusual."}
STEPS = [{"module": "red.recon_nmap", "status": "ran", "seconds": 1200.0, "chain_seconds": 600.0},
         {"module": "red.wifi_scan", "status": "skipped", "seconds": 0.0, "chain_seconds": 0.0},
         {"module": "blue.esp_sensor", "status": "ran", "seconds": 1500.0, "chain_seconds": 0.0},
         {"module": "blue.jam_check", "status": "running"}]
EVIL = "<img src=x onerror=alert(1)>\"'`|"


@pytest.fixture(autouse=True)
def utc(monkeypatch):
    """The clock times in the sentences are those of the box; here it stands in UTC."""
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setattr(jam_check, "_now", lambda: NOW)
    return Box(Config(root=tmp_path))


def spell(begin, end, verdict="strong", **more):
    """From minute ``begin`` to minute ``end`` of the scan (before it: below 0; None: lasts)."""
    return {"from": START + begin * MIN, "to": None if end is None else START + end * MIN,
            "verdict": verdict, "cut": False, "told": True, "over": False, "scan": False,
            "signs": [HEARD, STRONG], **more}


class Box:
    """What the dashboard leaves on the disk, written by hand."""

    def __init__(self, config):
        self.config = config

    def live(self, at=NOW, parts=None, **view):
        """The engine shows this now. By default the alarm rests during the scan, as it does."""
        view = {"state": "waiting", "why": words.STATES["scan"][3], "level": "none",
                "headline": "Paused by a scan", "verdict": None, "channel": 6, "learned_h": 6,
                "need_h": 6, "signs": [], "not_measured": words.NO_ADDITION,
                "quiet_since": QUIET, "hindered": "", **view}
        files.make_live(self.config)
        files.write_json(files.live_dir(self.config) / "live.json", {
            "at": at, "pid": os.getpid(), "slot": None,
            "parts": {"jam": view} if parts is None else parts})
        return self

    def spells(self, *rows, at=NOW):
        files.write_json(jam_book.path(self.config),
                         {"v": 1, "at": at, "places": {}, "spells": list(rows)}, durable=True)
        return self

    def diary(self, begin=-600, end=70, heard=600.0):
        """The board was heard from minute ``begin`` to minute ``end`` of the scan."""
        book = files.Log(files.folder(self.config) / "diary.jsonl", 10**6)
        for minute in range(begin, end, 10):
            book.add({"at": START + minute * MIN, "heard_s": heard, "ch": 6, "own_s": heard})
        return self

    def ctx(self, **stats):
        store = stats_store(**{"network": {"gateway": "192.0.2.1"}, "steps": STEPS, **stats})
        return SimpleNamespace(config=self.config, store=store, target="192.0.2.0/24",
                               log=logging.getLogger("test.jam"))

    def run(self, **stats):
        """The step runs. Returns the whole scan as it is saved."""
        ctx = self.ctx(**stats)
        JamCheck().run(ctx)
        return json.loads(json.dumps(ctx.store.to_dict(), default=str))


def shown(run):
    """(the block of the report, HTML, Markdown), through the real report."""
    context = report_engine.build_context(run)
    html, text = report_engine.render_html(context), report_engine.render_markdown(context)
    part = next(s for s in sections(run) if s["key"] == "jam")
    assert 'id="radio-jam"' in html and "### Jamming alarm" in text
    for said in (*(str(v) for f in run["findings"] for v in f.values()), part["lead"],
                 *(v for _, v in part["facts"])):
        assert not re.search(r"\{\w*\}|\bNone\b", said), said
    return part, html, text


def plain(text):
    return text.replace(words.NB, " ")


# --------------------------------------------------------------------------- #
# can it run?
# --------------------------------------------------------------------------- #
def test_it_is_found_and_needs_no_other_step():
    manifest = registry.discover()["blue.jam_check"].manifest
    assert not (manifest.offensive or manifest.depends_on or manifest.requires_hw)
    assert manifest.phase and manifest.provides == ["radio_disturbance"]


def test_without_the_dashboard_it_is_skipped_and_says_why(box):
    assert JamCheck().is_available(box.ctx()) == (False, client.NOT_RUNNING)
    box.live(at=time.time() - 60)                          # it stands still
    assert JamCheck().is_available(box.ctx()) == (
        False, "The radio features do not answer. Restart the dashboard.")
    off = Box(Config(root=box.config.root / "other", radio_enabled=False))
    ok, why = JamCheck().is_available(off.ctx())
    assert not ok and "switched off" in why


@pytest.mark.parametrize("view, why", [
    ({"state": "off", "why": words.STATES["off"][3]}, words.STATES["off"][3]),
    ({"state": "error", "why": "Something went wrong here."}, "Something went wrong here."),
    ({"state": "unavailable", "why": "The sensor board says nothing."}, ""),
    ({"state": "learning", "why": words.LEARN}, ""), ({"state": "waiting"}, ""),
    ({"state": "ok"}, "")])
def test_only_a_part_that_is_off_or_broken_stops_it(box, view, why):
    """Without the board it still runs: the report must say that nobody listened."""
    box.live(at=time.time(), **view)
    assert JamCheck().is_available(box.ctx()) == (not why, why)


def test_a_part_that_did_not_start_is_named(box):
    box.live(at=time.time(), parts={})
    ok, why = JamCheck().is_available(box.ctx())
    assert not ok and "did not start" in why


@pytest.mark.parametrize("raw", ["", "{", "[]", "null", '{"at": "x", "pid": "x", "parts": 7}',
                                 '{"at": 1e999, "parts": {"jam": []}}'])
def test_a_damaged_file_of_the_engine_raises_nothing(box, raw):
    box.live()
    (files.live_dir(box.config) / "live.json").write_text(raw)
    ok, why = JamCheck().is_available(box.ctx())
    assert not ok and why


# --------------------------------------------------------------------------- #
# what it says
# --------------------------------------------------------------------------- #
def test_nothing_happened(box, caplog):
    caplog.set_level(logging.INFO)
    run = box.live().diary().run()
    assert run["findings"] == []
    assert "jam_check: 0 disturbances, listened 68 of 68 min" in caplog.text
    part, _html, _text = shown(run)
    assert part["lead"] == NOTHING and part["level"] == "none"
    assert part["rows"] == [] and words.NO_ADDITION in part["notes"]
    assert {k: plain(v) for k, v in part["facts"]} == {
        "Listened": "1 h 8 min of this scan, 11 h 8 min in all since Thu 08:00",
        "Channel": "6", "Learned here": "6 of 6 h"}


def test_a_disturbance_before_the_scan(box):
    run = box.live().diary().spells(spell(-90, -86)).run()
    (found,) = run["findings"]
    assert (found["type"], found["severity"], found["target"]) == (
        "radio_jam", "medium", "Wi-Fi channel 6")
    assert plain(found["title"]) == "The Wi-Fi was disturbed for 4 min"
    assert found["detail"].startswith("From 06:30 to 06:34 the box heard almost no Wi-Fi. "
                                      "3 messages a second on channel 6, of all networks. "
                                      "Under 9 is unusual. Strong signals 97%")
    assert found["detail"].endswith(words.FINDING["before"])
    assert found["evidence"] == (
        "verdict=strong from=2027-01-15T06:30:00Z to=2027-01-15T06:34:00Z spells=1. "
        f"{HEARD['text']} {STRONG['text']}")
    assert found["tags"] == ["radio", "jam", "wireless", "asset:192.0.2.1", "channel:6"]
    part, html, text = shown(run)
    assert part["level"] == "warn"
    assert part["lead"] == words.REPORT["before"].format(n="once")
    assert [[plain(v) for v in row] for row in part["rows"]] == [
        ["06:30", "4 min", "Strong signals disturb the Wi-Fi", "no"]]
    assert "Strong signals disturb the Wi-Fi" in html and "| 06:30 |" in text


def test_a_disturbance_while_the_scan_ran_names_the_steps(box):
    run = box.live().diary().spells(spell(-3, 7)).run()
    (found,) = run["findings"]
    assert "These steps ran meanwhile: Recon (nmap). Devices on 2.4 GHz" in found["detail"]
    part, _html, _text = shown(run)
    assert part["level"] == "bad"
    assert plain(part["lead"]).startswith("The Wi-Fi was disturbed for 7 min while this scan ran")
    assert dict(part["facts"])["Steps that ran meanwhile"] == "Recon (nmap)"
    assert part["rows"][0][3] == "yes" and plain(part["rows"][0][1]) == "10 min"


def test_only_the_steps_of_the_disturbance_itself_stand_in_the_finding(box):
    run = box.live().diary().spells(spell(-3, 7), spell(40, 45, "unclear")).run()
    (found,) = run["findings"]
    assert "meanwhile: Recon (nmap). " in found["detail"]
    assert run["stats"]["radio"]["jam"]["steps"] == ["Recon (nmap)", "ESP wireless sensor"]


def test_a_disturbance_that_ended_as_the_scan_began_names_no_step(box):
    (found,) = box.live().diary().spells(spell(-5, .05)).run()["findings"]
    assert "meanwhile" not in found["detail"]
    assert " Devices on 2.4 GHz Wi-Fi may be missing in this report" in found["detail"]


def test_a_disturbance_whose_signs_were_lost_still_reads_well(box):
    (found,) = box.live().diary().spells(spell(-90, -86, signs=[{"key": "x"}])).run()["findings"]
    assert "almost no Wi-Fi. Some ordinary devices" in found["detail"]


def test_a_disturbance_of_a_blink_is_not_called_nothing(box):
    """It ended within the first half second of the scan: no second of it is counted there."""
    part, _html, _text = shown(box.live().diary().spells(spell(-5, .005)).run())
    assert part["lead"] == words.REPORT["before"].format(n="once") and part["level"] == "warn"


def test_a_disturbance_that_goes_on(box):
    run = box.live().diary().spells(spell(55, None)).run()
    (found,) = run["findings"]
    assert found["title"] == "The Wi-Fi has been disturbed since 08:55"
    assert found["detail"].startswith("From 08:55 to 09:08 ")
    part, _html, _text = shown(run)
    assert plain(part["rows"][0][1]) == "13 min so far" and part["level"] == "bad"
    assert "Jamming check" not in found["detail"]          # that step was not hit, it asked
    assert run["stats"]["radio"]["jam"]["steps"] == []


def test_an_end_that_nobody_heard_is_called_unknown(box):
    run = box.live().diary().spells(spell(-200, -200, cut=True),
                                    spell(-150, -145, "reserved", cut=True)).run()
    (found,) = run["findings"]
    assert found["title"] == "The Wi-Fi was disturbed at 04:40"
    assert found["detail"].startswith(
        "The end is not known, but from 04:40 on the box heard")
    assert "to=unknown" in found["evidence"]
    part, _html, _text = shown(run)
    assert [plain(r[1]) for r in part["rows"]] == ["5 min or more", "not known"]


def test_several_disturbances_are_one_finding_about_the_newest(box):
    rows = [spell(m, m + 4) for m in (-500, -300, -100)]
    run = box.live().diary().spells(*rows, spell(-50, -40, "reserved")).run()
    (found,) = run["findings"]
    assert found["title"] == "The Wi-Fi was disturbed 3 times" and "spells=3" in found["evidence"]
    assert found["detail"].startswith("From 06:20 to 06:24 ")
    part, _html, _text = shown(run)
    assert part["lead"] == words.REPORT["before"].format(n="4 times")
    assert [r[0] for r in part["rows"]] == ["07:10", "06:20", "03:00", "Thu 23:40"]


def test_silence_without_a_cause_is_no_finding(box):
    run = box.live().diary().spells(spell(20, 23, "unclear", scan=True)).run()
    assert run["findings"] == []
    part, _html, _text = shown(run)
    assert part["level"] == "warn"
    assert plain(part["lead"]).startswith("For 3 min almost no Wi-Fi was heard while this scan")
    assert part["rows"][0][2] == "Nothing heard, reason unclear"


@pytest.mark.parametrize("verdict, level", [("reserved", "warn"), ("router_off", "none"),
                                            ("unclear", "warn")])
def test_what_is_not_strong_stands_in_the_table_only(box, verdict, level):
    run = box.live().diary().spells(spell(-90, -80, verdict)).run()
    assert run["findings"] == []
    part, _html, _text = shown(run)
    assert part["level"] == level and part["rows"][0][2] == words.STATES[verdict][2]


def test_a_box_that_still_learns_says_so(box):
    run = box.live(state="learning", why=words.LEARN, learned_h=3).diary().run()
    part, _html, _text = shown(run)
    assert part["lead"] == words.REPORT["learning"].format(n=3, need=6)
    assert part["level"] == "none"
    assert plain(dict(part["facts"])["Learned here"]) == "3 of 6 h"


def test_nobody_listened(box):
    why = "The sensor board says nothing. Unplug it and plug it in again."
    box.live(state="unavailable", why=why, headline="The board is silent", channel=None)
    run = box.diary(end=0).run()
    part, _html, _text = shown(run)
    assert part["lead"] == f"{words.REPORT['nobody']} {why}" and part["level"] == "none"
    assert dict(part["facts"])["Listened"].startswith("not during this scan, 10")
    assert "Channel" not in dict(part["facts"])


def test_small_radios_that_did_not_work_are_named(box):
    """In a scan the alarm is always "paused", so the reason has a place of its own."""
    why = words.NO_ALARM.format(why=words.STATES["broken"][3])
    part, _html, _text = shown(box.live(hindered=why, quiet_since=None).diary().run())
    assert part["lead"] == why and part["level"] == "none"


def test_nothing_is_said_only_of_the_time_in_which_it_watched(box):
    lead = shown(box.live(quiet_since=START + 50 * MIN).diary().run())[0]["lead"]
    assert lead == words.REPORT["part"].format(at="08:50")
    lead = shown(box.live(quiet_since=START - 90 * H).diary().run())[0]["lead"]
    assert lead == words.REPORT["nothing"].format(at="Thu 08:00")      # what this record covers


def test_silent_hours_before_the_scan_are_told(box):
    part, _html, _text = shown(box.live().diary().spells(spell(-150, -30, "unclear")).run())
    assert part["level"] == "warn"
    assert plain(part["lead"]).startswith("Before this scan almost no Wi-Fi was heard for 2 h.")


def test_a_router_that_was_off_while_the_scan_ran_is_told(box):
    part, _html, _text = shown(box.live().diary().spells(spell(5, 45, "router_off")).run())
    assert part["level"] == "warn"
    assert plain(part["lead"]).startswith("The router was not heard for 40 min while this scan")


def test_quiet_minutes_in_a_disturbance_are_not_called_disturbed(box):
    pauses = [[START - 110 * MIN, START - 20 * MIN]]
    run = box.live().diary().spells(spell(-120, -13, pauses=pauses)).run()
    (found,) = run["findings"]
    assert plain(found["title"]) == "The Wi-Fi was disturbed for 1 h 47 min, on and off"
    assert found["detail"].startswith("From 06:00 to 07:47, with pauses, the box heard")
    assert plain(shown(run)[0]["rows"][0][1]) == "1 h 47 min, on and off"
    (found,) = box.spells(spell(-120, -119.9)).run()["findings"]
    assert found["detail"].startswith("At 06:00 the box heard")


def test_only_the_disturbed_minutes_of_a_scan_are_counted(box):
    """It came back in the sensor's step: the search for devices, in a pause, was not hit."""
    pauses = [[START - 20 * MIN, START + 32 * MIN]]
    run = box.live().diary().spells(spell(-40, 36, pauses=pauses)).run()
    record = run["stats"]["radio"]["jam"]
    assert record["disturbed_s"] == 4 * 60 and record["steps"] == ["ESP wireless sensor"]
    assert plain(shown(run)[0]["lead"]).startswith("The Wi-Fi was disturbed for 4 min while")
    assert "These steps ran meanwhile: ESP wireless sensor." in run["findings"][0]["detail"]


def test_an_earlier_disturbance_does_not_say_that_the_scan_was_undisturbed(box):
    """Nobody listened while the scan ran, so "but not while this scan ran" would be a guess."""
    run = box.live().diary(end=0).spells(spell(-90, -86)).run()
    part, _html, _text = shown(run)
    assert part["lead"] == words.REPORT["nobody"] and part["level"] == "warn"
    assert part["rows"][0][3] == "no" and len(run["findings"]) == 1


def test_a_short_scan_that_was_listened_to_is_not_called_unheard(box, monkeypatch):
    monkeypatch.setattr(jam_check, "_now", lambda: START + 40)
    part, _html, _text = shown(box.live(at=START + 40).diary().run())
    assert part["lead"] == NOTHING


def test_a_clock_that_was_set_back_during_the_scan_costs_nothing(box, monkeypatch):
    monkeypatch.setattr(jam_check, "_now", lambda: START - 3600)
    run = box.live(at=START - 3600).diary().spells(spell(-90, -86)).run()
    data = run["stats"]["radio"]["jam"]
    assert data["began"] == data["until"] == START - 3600 and len(run["findings"]) == 1
    shown(run)


@pytest.mark.parametrize("addition", [True, False], ids=["with the addition", "today's board"])
def test_the_alarm_and_the_step_understand_each_other(tmp_path, monkeypatch, addition):
    """The real alarm in the real engine, with invented air: disturbed for two minutes, then a
    scan, and in the scan three minutes in which nothing is heard. No file is written by hand
    but what is usual here."""
    from core.radio.part_jam import JamPart
    config = Config(root=tmp_path)
    row = {"n": 360, "frames": 45.0, "own": .93 if addition else None, "peak": [0, 0, 0]}
    files.write_json(jam_book.path(config), {"v": 1, "at": START, "spells": [], "places": {
        f"{sim.ROUTER}/6": {"at": START, "rows": [row] * 6, "calm": [[.02, 0]] * 8}}},
        durable=True)
    lab = Lab(tmp_path, JamPart, addition=addition)

    def lost(yes, **air):
        lab.air.energy, lab.air.deaf = air.get("energy", {}), .97 if yes else 0.0
        lab.reading = Reading(True, sim.ROUTER, signal=-53, inactive_ms=9000 if yes else 20)
    lab.run(180, 1)
    lost(True, energy={mhz: .97 for mhz in range(2402, 2481)})
    lab.run(120, 1)
    lost(False)
    lab.run(1000, 5)                       # less than 15 minutes apart they would be one
    began, lab.scan = lab.time, {"workflow": "watch"}
    lab.run(120, 5)
    lost(True)
    lab.run(180, 5)
    lost(False)
    lab.run(120, 5)

    monkeypatch.setattr(jam_check, "_now", lambda: lab.time)
    monkeypatch.setattr(client, "time", SimpleNamespace(time=lambda: lab.time))
    box = Box(config)
    assert JamCheck().is_available(box.ctx()) == (True, "")
    ctx = box.ctx(steps=[{"module": "red.recon_nmap", "status": "ran", "seconds": 400.0}])
    ctx.store.run.started_at = jam_check._iso(began)
    JamCheck().run(ctx)
    run = json.loads(json.dumps(ctx.store.to_dict(), default=str))
    (found,) = run["findings"]
    assert found["title"].startswith("The Wi-Fi was disturbed for ")
    assert "Strong signals 9" in found["detail"] and "before this scan" in found["detail"]
    data = run["stats"]["radio"]["jam"]
    assert [(s["verdict"], s["in_run"]) for s in data["spells"]] == [
        ("strong", False), ("unclear", True)]
    assert 60 <= data["silent_s"] <= 240 and data["disturbed_s"] == 0
    assert data["listened_s"][0] >= 400 and data["steps"] == ["Recon (nmap)"]
    part, _html, _text = shown(run)
    assert "almost no Wi-Fi was heard while this scan ran" in part["lead"]
    assert (words.NO_ADDITION in part["notes"]) is not addition

    lab.engine.close()
    lab.time += 60
    assert not JamCheck().is_available(box.ctx())[0]


# --------------------------------------------------------------------------- #
# beside other scans, other findings, other places
# --------------------------------------------------------------------------- #
def _saved(config, name, began, until, **stats):
    iso = [time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)) for t in (began, until)]
    run = {"schema_version": 1, "run_id": name, "workflow": "watch", "target": "192.0.2.0/24",
           "started_at": iso[0], "finished_at": iso[1], "findings": [], "assets": [],
           "stats": {"status": "complete", **stats}}
    config.results_dir.mkdir(parents=True, exist_ok=True)
    (config.results_dir / f"{name}.json").write_text(json.dumps(run))


def test_a_disturbance_is_told_by_one_scan_only(box):
    """The scan at 06:00 has a record, the one at 07:00 was of a kind without this step."""
    box.live().diary()
    _saved(box.config, "2027-01-15_06-00_watch_1", START - 2 * H, START - 1.8 * H,
           radio={"jam": {"state": "ok"}})
    _saved(box.config, "2027-01-15_07-00_quick_2", START - H, START - .9 * H)
    box.spells(spell(-150, -146))                          # told by the scan at 06:00
    assert box.run()["findings"] == []
    run = box.spells(spell(-150, -146), spell(-30, -26)).run()       # after both
    assert [f["title"] for f in run["findings"]] == [
        f"The Wi-Fi was disturbed for 4{words.NB}min"]
    assert box.spells(spell(-100, -96)).run()["findings"]  # between them: nobody told it yet


def test_a_disturbance_after_the_step_of_the_last_scan_is_told(box):
    """That step spoke until 06:05, and its scan went on until 06:12."""
    box.live().diary()
    _saved(box.config, "2027-01-15_06-00_full_1", START - 2 * H, START - 1.8 * H,
           radio={"jam": {"state": "ok", "until": START - 2 * H + 5 * MIN}})
    assert box.spells(spell(-113, -109)).run()["findings"]
    assert box.spells(spell(-119, -117)).run()["findings"] == []


def test_a_busy_band_beside_no_disturbance_is_explained(box):
    busy = {"module": "blue.esp_sensor", "type": "rf_wideband_activity", "severity": "medium"}

    def lead(run):
        run["findings"].append(busy)
        return shown_lead(run)

    def shown_lead(run):
        return next(s for s in sections(run) if s["key"] == "jam")["lead"]
    quiet = box.live().diary().run()
    assert words.REPORT["energy"] not in shown_lead(copy.deepcopy(quiet))
    assert lead(quiet) == f"{NOTHING} {words.REPORT['energy']}"
    assert lead(box.spells(spell(-90, -86)).run()).endswith(words.REPORT["energy"])
    assert words.REPORT["energy"] not in lead(box.spells(spell(20, 23, "unclear")).run())


def test_a_busy_band_is_not_explained_when_the_wifi_was_not_judged(box):
    """Then nobody knows whether the Wi-Fi went on."""
    for change in ({"learned_h": 2}, {}):
        run = box.live(**change).run()                     # no diary: nobody listened
        run["findings"].append({"type": "rf_wideband_activity"})
        assert words.REPORT["energy"] not in sections(run)[0]["lead"]


def _network(findings):
    def host(n, kind):
        return {"ip": f"192.0.2.{n}", "alive": True, "mac": f"00:00:5E:00:53:0{n}",
                "open_ports": [80], "device_type": kind, "device_reasoning": "x", "kind": "host",
                "ports": [{"port": 80, "proto": "tcp", "state": "open", "service": "http",
                           "banner": "", "method": "probed"}]}
    return {"run_id": "2027-01-15_08-00_test_000001", "workflow": "full_spectrum",
            "target": "192.0.2.0/24", "started_at": "2027-01-15T08:00:00Z",
            "finished_at": "2027-01-15T09:10:00Z", "assets": [host(1, "router"), host(7, "")],
            "findings": findings, "stats": {
                "status": "complete", "network": {"gateway": "192.0.2.1", "scanner_ips": [],
                                                  "lans": ["192.0.2.0/24"]},
                "recon": {"hosts_port_scanned": 2, "hosts_alive": 2,
                          "stages": {"port_sweep": 1.0}}}}


def test_the_finding_counts_and_is_an_alarm_but_costs_the_router_no_grade(box):
    (found,) = box.live().diary().spells(spell(-90, -86)).run()["findings"]
    with_it, without = _network([found]), _network([])
    assert risk.grade_run(with_it)["grade"] == risk.grade_run(without)["grade"]
    assert finding_class(found) == "wireless"
    assert severity_counts([found])["medium"] == 1
    (alarm,) = _alarms(with_it, ())
    assert plain(alarm.title) == "The Wi-Fi was disturbed for 4 min"
    assert alarm.where == "Wi-Fi channel 6" and alarm.severity == "medium"


# --------------------------------------------------------------------------- #
# damaged and hostile
# --------------------------------------------------------------------------- #
def test_a_damaged_file_of_the_alarm_costs_only_itself(box):
    box.live().diary().spells(spell(-90, -86))
    path = jam_book.path(box.config)
    path.write_text(path.read_text()[:120])
    run = box.run()
    assert run["findings"] == [] and shown(run)[0]["lead"] == NOTHING


def test_an_error_costs_the_scan_nothing(box, monkeypatch, caplog):
    monkeypatch.setattr(jam_check.jam_run, "during", lambda *a: 1 / 0)
    assert box.run()["findings"] == [] and "ZeroDivisionError" in caplog.text


ODD = [None, True, -1, 10**400, 1e308, "x" * 5000, EVIL, [], [[]], {}, {"a": 1}, [None, EVIL]]


@pytest.mark.parametrize("odd", ODD, ids=lambda v: type(v).__name__)
def test_a_hostile_record_breaks_nothing_and_stays_text(box, odd):
    good = box.live().diary().spells(spell(-90, -86), spell(-3, 7)).run()
    data = good["stats"]["radio"]["jam"]
    for key in data:
        run = copy.deepcopy(good)
        run["stats"]["radio"]["jam"] = {**data, key: odd}
        assert block.view(run["stats"]["radio"]["jam"], run, {})["lead"]
    for key in data["spells"][0]:
        run = copy.deepcopy(good)
        run["stats"]["radio"]["jam"]["spells"][0][key] = odd
        assert block.view(run["stats"]["radio"]["jam"], run, {})["lead"]
    hostile = {k: odd for k in data}
    run = {**good, "findings": [], "stats": {"radio": {"jam": hostile}}}
    context = report_engine.build_context(run)
    assert "<img src=x" not in report_engine.render_html(context)
    assert "<img" not in report_engine.render_markdown(context)


def test_far_too_many_disturbances_stay_a_short_table(box):
    run = box.live().diary().run()
    run["stats"]["radio"]["jam"]["spells"] = [
        {"from": START + i, "to": START + i, "verdict": "strong"} for i in range(-100_000, 1)]
    (part,) = sections(run)
    assert len(part["rows"]) == block.SPELLS_MAX and part["rows"][0][0] == "08:00"


def test_no_sentence_accuses_or_soothes(box):
    said = []
    for rows in ([], [spell(-90, -86)], [spell(-3, 7)], [spell(55, None)],
                 [spell(-90, -90, cut=True)], [spell(20, 23, "unclear")]):
        run = box.live().diary().spells(*rows).run()
        part, _html, _text = shown(run)
        said += [part["lead"], *part["notes"], *(v for _, v in part["facts"]),
                 *(f"{f['title']} {f['detail']}" for f in run["findings"])]
        assert part["level"] != "good"
    assert not re.search(r"jammed|jammer|attacked|\bsafe\b|\bclear\b|neighbour|!|\d:\d\d:\d\d",
                         " ".join(said), re.IGNORECASE)
    assert all(SEVERITY_RANK[f["severity"]] <= 2 for f in run["findings"])


def test_the_record_is_small_and_has_what_the_report_needs(box):
    rows = [spell(-600 + 20 * i, -590 + 20 * i) for i in range(28)]
    run = box.live().diary().spells(*rows).run()
    data = record.of(run)["jam"]
    assert len(data["spells"]) == 20 and len(json.dumps(data)) < 12_000
    assert {"state", "why", "headline", "level", "since", "until"} <= set(data)


# --------------------------------------------------------------------------- 5 GHz
def far_view(**more):
    return {"state": "ok", "headline": "Nothing noticed", "why": "", "channel": 36,
            "learned_h": 9, "need_h": 6, "quiet_since": QUIET, **more}


def with_far(box, *rows, heard=600.0, **view):
    """A stick has listened on 5 GHz as well."""
    files.write_json(jam_book.path(box.config, jam_far.NAME),
                     {"v": 1, "at": NOW, "places": {}, "spells": list(rows)}, durable=True)
    book = files.Log(files.folder(box.config) / "diary-5.jsonl", 10**6)
    for minute in range(-60, 70, 10) if heard else ():
        book.add({"at": START + minute * MIN, "heard_s": heard, "ch": 36, "own_s": heard})
    return box.live(far=far_view(**view)).diary()


def test_a_box_without_a_stick_says_nothing_about_5_ghz(box):
    run = box.live().diary().run()
    told = run["stats"]["radio"]["jam"]
    assert told["far"] is None and told["bands"] == {"2.4": "listened", "5": "none"}
    part, _, _ = shown(run)
    assert "5 GHz" not in part["lead"] and not any("5 GHz" in k for k, _ in part["facts"])
    assert words.NOTES[0] in part["notes"]


def test_a_quiet_scan_on_both_bands(box):
    run = with_far(box).run()
    assert run["stats"]["radio"]["jam"]["bands"] == {"2.4": "listened", "5": "listened"}
    part, html, _ = shown(run)
    assert part["lead"].endswith("On 5 GHz nothing was noticed either, on channel 36.")
    assert part["level"] == "none" and dict(part["facts"])["Listened on 5 GHz"].endswith("36")
    assert words.NOTES[0] not in part["notes"]
    assert "What the box heard on 2.4 and 5 GHz" in html or len(sections(run)) == 1


def test_a_silence_on_5_ghz_is_told_without_a_cause_and_makes_no_finding(box):
    spell = {"from": NOW - 900, "to": NOW - 300, "verdict": "unclear", "cut": False,
             "told": False, "over": False, "scan": False, "pauses": [], "signs": []}
    run = with_far(box, spell).run()
    part, _, _ = shown(run)
    assert "On 5 GHz your Wi-Fi was silent for 10\u00a0min while this scan ran. Why cannot be " \
        "told." in part["lead"] and part["level"] == "warn"
    assert run["findings"] == [] and run["stats"]["radio"]["jam"]["disturbed_s"] == 0


def test_5_ghz_that_nobody_heard_or_that_still_learns_is_not_called_quiet(box):
    run = with_far(box, heard=0).run()
    assert "Nobody listened on 5 GHz during this scan." in shown(run)[0]["lead"]
    assert run["stats"]["radio"]["jam"]["bands"]["5"] == "none"
    learns = with_far(box, learned_h=2, state="learning", quiet_since=None).run()
    assert "still learned what is usual" in shown(learns)[0]["lead"]


def test_nonsense_about_5_ghz_in_a_run_file(box):
    run = with_far(box).run()
    for far in ("x", [], {"silent_s": "x", "channel": 6, "listened_s": 5}, {"reserved_s": 1e300}):
        run["stats"]["radio"]["jam"]["far"] = far
        shown(run)
