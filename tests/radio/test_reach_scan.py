# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The reach test in a scan: what ``blue.reach_test`` keeps of the place and of the newest walk,
its one notice, and the block in the report. The scans are real ones with this single step;
the walks are invented, and no radio, dashboard or network takes part."""
from __future__ import annotations

import json
from datetime import datetime
from types import SimpleNamespace

import pytest

from core import orchestrator
from core.config import Config
from core.findings import severity_counts
from core.radio import files, known, link, reach_book, record
from core.radio.link import Reading
from core.radio.reach_words import WHY
from core.schema import RunResult
from core.store import Store
from plugins.blue import reach_test
from reporting import report_engine
from tests.radio import simboard as sim
from tests.radio.helpers import home as lab_home
from tests.radio.reach_walk import WalkLab, walks_end  # noqa: F401

NOW = datetime(2026, 12, 25, 21, 0).timestamp()
DAY = 86400
OTHER_ROUTER = "00:00:5E:00:53:C9"
EVIL = "<img src=x>|`*"
MISSED = "Devices that did not answer may be there all the same."


def spot(signal, label="", why="", sure=False, **more):
    return {"n": 1, "label": label, "at": NOW - 3 * DAY, "signal": signal,
            "ap": "" if signal is None else sim.ROUTER, "why": why, "sure": sure, "big": None,
            "big_on": False, **more}


def walk(*spots, days=3, **more):
    began = NOW - days * DAY - 3 * 3600                # at 18:00
    return {"id": 7, "outside": False, "began": began, "end": began + 420,
            "touched": began + 420, "network": sim.OWN_NAME, "router": sim.ROUTER,
            "points": [sim.ROUTER], "channels": [6], "ear": "adapter", "open": False, "more": 0,
            "alone": False, "spots": list(spots), **more}


WEAK = (spot(-46, "Hallway"), spot(-61, "Kitchen"), spot(-64), spot(-81, "Bedroom"),
        spot(-73), spot(None, "Garage", sure=True))
STRONG = (spot(-46), spot(-55), spot(-61))


class House:
    """A box with a connection, a file of walks and scans that really run."""

    def __init__(self, root, monkeypatch) -> None:
        self.config = Config(root=root)
        self.home, self.reading, self.now = lab_home(), Reading(True, sim.ROUTER, -64, 20), NOW
        monkeypatch.setattr(reach_test, "time", SimpleNamespace(time=lambda: self.now))
        monkeypatch.setattr(known, "home", lambda config: self.home)
        monkeypatch.setattr(link, "read", lambda now: self.reading if now else Reading(False))
        (root / "workflows").mkdir()
        (root / "workflows" / "workflows.yaml").write_text(
            "reach_only: {steps: [blue.reach_test]}\n")

    def walked(self, *tests) -> None:
        files.write_json(files.folder(self.config) / "reach.json",
                         {"next": 8, "running": None, "tests": list(tests)}, durable=True)

    def scan(self) -> dict:
        """The run as its file holds it."""
        store = orchestrator.run_workflow("reach_only", "", config=self.config)
        self.file = self.config.results_dir / f"{store.to_dict()['run_id']}.json"
        return json.loads(self.file.read_text())


@pytest.fixture
def house(tmp_path, monkeypatch):
    monkeypatch.setattr(known, "wifi_ifaces", lambda: ["wlan9"])
    return House(tmp_path, monkeypatch)


def notices(run):
    return [f for f in run["findings"] if f["type"] == "radio_weak_spot"]


def shown(run):
    return next((s for s in report_engine.build_context(run)["radio"] if s["key"] == "reach"),
                None)


# --------------------------------------------------------------------------- #
# the record
# --------------------------------------------------------------------------- #
def test_a_scan_keeps_the_place_and_the_newest_walk_of_this_network(house):
    house.walked(walk(*WEAK))
    data = record.of(house.scan())["reach"]
    assert (data["state"], data["headline"], data["level"]) == ("ok", "Weak at 2 of 6 spots",
                                                                "note")
    assert data["here"] == {"at": NOW, "signal": -64, "word": "strong", "network": "Lab-WiFi",
                            "band": "2.4"}
    assert data["walk"]["days"] == 3 and len(data["walk"]["spots"]) == 6
    assert (data["since"], data["until"]) == (data["walk"]["at"], data["walk"]["end"])


def test_the_record_names_no_hardware_address(house):
    house.walked(walk(*WEAK, points=[sim.ROUTER, sim.ROUTER_2]))
    said = json.dumps(record.of(house.scan())["reach"]).upper()
    assert "00:00:5E" not in said


def test_not_a_word_of_a_walk_in_another_network(house):
    house.walked(walk(spot(-88, "Sam's attic"), spot(-50), network="Elsewhere",
                      router=OTHER_ROUTER, points=[OTHER_ROUTER]))
    run = house.scan()
    assert record.of(run)["reach"]["walk"] is None and notices(run) == []
    assert not any(word in house.file.read_text() for word in ("attic", "Elsewhere", "-88"))
    assert record.of(run)["reach"]["headline"] == "Strong where this scan ran"


def test_a_walk_counts_for_30_days_and_one_from_the_future_is_of_today(house):
    house.walked(walk(*WEAK, days=31))
    assert record.of(house.scan())["reach"]["walk"] is None
    house.walked(walk(*WEAK, days=29))
    assert record.of(house.scan())["reach"]["walk"]["days"] == 29
    house.walked(walk(*WEAK, days=-40))                # the clock was wrong during the walk
    assert record.of(house.scan())["reach"]["walk"]["days"] == 0


def test_over_a_cable_there_is_no_strength_but_still_the_walk(house):
    house.home = known.Home({}, frozenset(), ("192.0.2.1", sim.ROUTER), ready=True)
    house.walked(walk(*STRONG))
    data = record.of(house.scan())["reach"]
    assert data["here"] is None and data["headline"] == "Strong at all 3 spots"


def test_neither_a_connection_nor_a_walk_is_said_and_no_block_is_drawn(house):
    house.home = known.Home(ready=True)
    run = house.scan()
    data = record.of(run)["reach"]
    assert (data["state"], data["headline"], data["level"]) == ("unavailable",
                                                                "No reach test here", "none")
    assert data["why"].startswith("The box was not on Wi-Fi, and there is no reach test")
    assert shown(run) is None


@pytest.mark.parametrize("raw", ['{"next": 8, "tests": [{"id"', "\0" * 400, "[1, 2]",
                                 '{"tests": [{"id": 1, "spots": "x"}, 5, null]}'])
def test_a_damaged_file_costs_only_the_walk(house, raw):
    path = files.folder(house.config) / "reach.json"
    path.parent.mkdir(parents=True)
    path.write_text(raw)
    data = record.of(house.scan())["reach"]
    assert data["walk"] is None and data["here"]["signal"] == -64 and data["state"] == "ok"


def test_a_step_that_fails_costs_only_itself(house, monkeypatch):
    house.walked(walk(*WEAK))
    monkeypatch.setattr(link, "read", lambda now: 1 / 0)
    data = record.of(house.scan())["reach"]
    assert data["here"] is None and data["headline"] == "Weak at 2 of 6 spots"
    monkeypatch.setattr(known, "home", lambda config: 1 / 0)
    run = house.scan()
    assert "reach" not in record.of(run)               # nothing is known, so nothing is said
    assert not [f for f in run["findings"] if f["type"] == "module_error"]


@pytest.mark.parametrize("signal", [-40, -60, -70, -85, -99])
@pytest.mark.parametrize("spots", [(), STRONG, WEAK, (spot(None, sure=True), spot(-90))])
@pytest.mark.parametrize("outside", [False, True])
def test_a_weak_place_is_a_note_and_never_an_alarm(house, signal, spots, outside):
    house.reading = Reading(True, sim.ROUTER, signal, 20)
    if spots:
        house.walked(walk(*spots, outside=outside))
    here = reach_test._here(house.home, NOW)
    said = reach_test._summary(here, reach_test._walk(house.config, house.home, NOW), NOW)
    assert said["level"] in ("good", "note") and len(said["headline"]) <= 34
    assert said["level"] == "note" or signal >= -78


def test_later_steps_can_ask_how_well_the_box_was_connected(house):
    store = Store(RunResult(run_id="r1", workflow="w", target="", started_at="t"),
                  house.config.root / "r1.json")
    reach_test.ReachTest().run(SimpleNamespace(config=house.config, store=store,
                                               log=orchestrator.log))
    assert store.get("reach.here")["signal"] == -64


def test_it_needs_a_wifi_adapter_and_neither_a_walk_nor_the_dashboard(house, monkeypatch):
    module = reach_test.ReachTest()
    ctx = SimpleNamespace(config=house.config)
    assert module.is_available(ctx) == (True, "")
    house.walked(walk(*WEAK))
    assert record.of(house.scan())["reach"]["state"] == "ok"
    assert not files.live_dir(house.config).exists()   # so no engine has ever run here
    monkeypatch.setattr(known, "wifi_ifaces", lambda: [])
    assert module.is_available(ctx) == (False, "this box has no Wi-Fi adapter")


# --------------------------------------------------------------------------- #
# the notice
# --------------------------------------------------------------------------- #
def test_one_notice_in_the_first_scan_after_a_walk_and_none_later(house):
    house.walked(walk(*WEAK))
    first = house.scan()
    [said] = notices(first)
    assert said["title"] == "Your Wi-Fi is weak at 2 of 6 spots"
    assert said["evidence"] == "Reach test of 22 Dec 2026: spot 4 -81 dBm, spot 6 nothing heard"
    assert "an access point there may help" in said["detail"]
    assert (said["severity"], said["target"]) == ("info", "(wifi)")
    second = house.scan()
    assert notices(second) == [] and record.of(second)["reach"]["walk"]

    there, house.home = house.home, known.Home(ready=True)     # a scan somewhere else ...
    house.scan()
    house.home = there                                         # ... does not start it again
    assert notices(house.scan()) == []
    house.walked(walk(*WEAK, days=1, id=8), walk(*WEAK))
    assert len(notices(house.scan())) == 1


def test_the_notice_changes_no_count(house):
    house.walked(walk(*WEAK))
    run = house.scan()
    without = [f for f in run["findings"] if f["type"] != "radio_weak_spot"]
    assert len(without) < len(run["findings"])
    assert severity_counts(run["findings"]) == severity_counts(without)


@pytest.mark.parametrize("test", [
    walk(*WEAK, outside=True), walk(*STRONG), walk(spot(-50), spot(-70)),
    walk(spot(-50), spot(None)),                       # not sure: nothing was heard after it
    walk(spot(-50), spot(None, why="scan"))])
def test_no_notice_outside_or_without_a_surely_weak_spot(house, test):
    house.walked(test)
    run = house.scan()
    assert record.of(run)["reach"]["walk"] and notices(run) == []


# --------------------------------------------------------------------------- #
# the report
# --------------------------------------------------------------------------- #
def test_the_block_tells_the_walk_and_the_place(house):
    house.walked(walk(*WEAK, more=2))
    block = shown(house.scan())
    assert block["title"] == "Reach test" and block["level"] == "note"
    assert block["lead"].startswith("Weak at 2 of 6 spots. From spot 3 to spot 4 it falls from "
                                    "strong to weak.")
    assert dict(block["facts"]) == {
        "Where this scan ran": "-64 dBm, strong (the box's own connection)",
        "Walk": "Inside, 22 Dec 2026, 18:00 to 18:07 (3 days before this scan), only 2.4 GHz",
        "Network": "Lab-WiFi"}
    assert block["columns"] == ["Spot", "Name", "Wi-Fi", "Strength"]
    assert block["rows"][3] == ["4", "Bedroom", "Weak", "-81 dBm"]
    assert block["rows"][5] == ["6", "Garage", "Nothing heard", ""]
    assert block["notes"][-2:] == ["Only these spots were measured.",
                                   "A phone or a camera can hear more or less than this box."]


def test_the_block_of_a_walk_on_both_bands(house):
    house.walked(walk(spot(-46, "Hallway", five=-51, five_on=True),
                      spot(-70, "Bedroom", five_on=True), spot(-75, "Attic"),
                      five="search", high=[36], days=0))
    run = house.scan()
    block = shown(run)
    assert block["columns"] == ["Spot", "Name", "Wi-Fi", "Strength", "5 GHz"]
    assert [row[-1] for row in block["rows"]] == ["strong, -51 dBm", "not heard", ""]
    assert dict(block["facts"])["Walk"].endswith("18:00 to 18:07, 2.4 and 5 GHz")
    assert "5 GHz was not heard at spot 2: devices there need 2.4 GHz." in block["notes"]
    assert record.of(run)["reach"]["walk"]["bands"] == {"2.4": "listened", "5": "searched"}


def test_a_record_from_before_5_ghz_still_makes_its_block(house):
    from reporting.radio import reach as block_of
    house.walked(walk(*WEAK))
    data = record.of(house.scan())["reach"]
    del data["walk"]["bands"], data["here"]["band"]
    for s in data["walk"]["spots"]:
        del s["five"], s["only"]
    old = block_of.view(data, {}, {})
    assert old["columns"] == ["Spot", "Name", "Wi-Fi", "Strength"]
    assert dict(old["facts"])["Walk"].endswith("only 2.4 GHz")


def test_a_connection_at_5_ghz_is_said(house):
    from reporting.radio import reach as block_of
    here = {"at": NOW, "signal": -58, "word": "strong", "network": "Lab-WiFi", "band": "5"}
    facts = dict(block_of.view({"here": here, "walk": None, "headline": "x"}, {}, {})["facts"])
    assert facts["Where this scan ran"] == \
        "-58 dBm, strong (the box's own connection at 5 GHz)"


def test_the_block_of_a_walk_outside_judges_nothing(house):
    house.walked(walk(spot(-60, "Street", big=-55, big_on=True), spot(None, "Gate", big_on=True),
                      spot(-83), days=0, outside=True))
    run = house.scan()
    block = shown(run)
    assert block["columns"][-1] == "Big antenna"
    assert [row[-1] for row in block["rows"]] == ["-55 dBm", "nothing", ""]
    assert dict(block["facts"])["Walk"] == "Outside, 25 Dec 2026, 18:00 to 18:07, only 2.4 GHz"
    said = json.dumps([block["lead"], block["facts"], block["rows"], block["notes"]]).lower()
    assert not any(word in said for word in ("good", "safe", "out of reach", "metre"))


def gaps(run) -> dict:
    return {g["key"]: g for g in report_engine.build_context(run)["coverage"]["gaps"]}


def test_a_weak_place_explains_missing_devices_only_where_devices_were_asked(house):
    house.reading = Reading(True, sim.ROUTER, -81, 20)
    run = house.scan()
    assert shown(run)["lead"] == "Weak where this scan ran."
    assert "radio_weak" not in gaps(run)               # it asked nobody
    run["stats"]["recon"] = {"wireless": True}
    assert MISSED in gaps(run)["radio_weak"]["text"]   # said once, where the holes are listed
    assert shown(run)["lead"] == "Weak where this scan ran."
    assert shown(run)["level"] == "note" and shown(run)["rows"] == []
    run["stats"]["recon"] = {"wireless": False}        # asked over a cable
    assert "radio_weak" not in gaps(run)
    house.walked(walk(*STRONG))
    run = house.scan()
    run["stats"]["recon"] = {"wireless": True}
    assert shown(run)["notes"][0] == "Your Wi-Fi was weak where this scan ran."
    assert shown(run)["lead"].startswith("Strong at all 3 spots.")


def test_a_run_without_the_record_has_no_block(house):
    house.walked(walk(*WEAK))
    run = house.scan()
    del run["stats"]["radio"]                          # as every run from before this step
    assert shown(run) is None
    assert 'id="radio' not in report_engine.render_html(report_engine.build_context(run))


def test_the_record_of_another_version_costs_only_its_block(house):
    run = house.scan()
    run["stats"]["radio"]["reach"]["walk"] = {"spots": 5}
    assert shown(run)["lead"] == "This part of the record cannot be shown."
    assert "Reach test" in report_engine.render_html(report_engine.build_context(run))


def test_hostile_names_are_text_in_html_and_markdown(house):
    house.walked(walk(*(spot(-60, EVIL) for _ in range(3)), spot(-85, "a|b"), network=EVIL))
    run = house.scan()
    context = report_engine.build_context(run)
    html, text = report_engine.render_html(context), report_engine.render_markdown(context)
    assert "&lt;img src=x&gt;" in html and "<img src=x" not in html
    assert "<img" not in text
    table = [row for row in text.splitlines() if row.startswith("| ") and "dBm" in row]
    assert len(table) == 4 and all(row.replace("\\|", "").count("|") == 5 for row in table)


@pytest.mark.parametrize("addition", [False, True])
def test_a_walk_with_the_real_engine_comes_into_the_report(house, addition):
    from core.radio.part_reach import ReachPart
    lab = WalkLab(house.config.root, ReachPart, addition=addition)
    lab.run(1)
    assert lab.ask("reach", "begin", outside=True).ok
    for shift in (0, -24):
        lab.walk((8, shift))
        assert lab.ask("reach", "spot").ok
        lab.run(12)
    assert lab.ask("reach", "finish").ok
    lab.run(2)
    house.now, last = lab.time, lab.view("reach")["last"]
    block = shown(house.scan())
    assert block["lead"] == f"{last['headline']}. {last['advice']}"
    assert [row[2] for row in block["rows"]] == [s["word"] for s in last["spots"]]
    assert ("Big antenna" in block["columns"]) is addition
    assert any("needs the radio addition" in note for note in block["notes"]) is not addition


def test_every_reason_for_a_missing_spot_can_be_told(house):
    house.walked(walk(spot(-60), *(spot(None, why=why) for why in WHY), spot(-62)))
    block = shown(house.scan())
    assert [row[2] for row in block["rows"][1:-1]] == ["Not measured"] * len(WHY)
    assert sum("not measured:" in note for note in block["notes"]) == len(WHY)


def test_the_longest_walk_fits(house):
    spots = [spot(-60 - i % 35, "W" * 24, why="busy" if i % 9 == 8 else "")
             if i % 9 != 8 else spot(None, "W" * 24, why="busy") for i in range(40)]
    house.walked(walk(*spots))
    run = house.scan()
    assert len(shown(run)["rows"]) == reach_book.SPOTS_MAX
    assert len(json.dumps(record.of(run)["reach"])) < 16_000
