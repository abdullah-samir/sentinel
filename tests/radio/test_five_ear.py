# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The live picture of 5 GHz in the whole engine: when it runs, when it gives the adapter back, what
it shows, and that 2.4 GHz goes on beside it. The stick and its air are invented."""
import pytest

from core import adapters
from core.radio import air_five_words, air_record, five_ear
from core.radio.engine import NoAdapter
from core.radio.part_air import AirPart
from tests.radio import simboard as sim
from tests.radio.air_five_world import FiveAir, World
from tests.radio.helpers import Lab
from tests.radio.simfar import HIGH


@pytest.fixture
def lab(tmp_path, monkeypatch):
    lab = Lab(tmp_path, AirPart)
    lab.plug()
    lab.stick = ""                                     # the standing ear stays out of this
    lab.five = FiveAir(lab, World().network().sends(36, 80, .4), monkeypatch)
    lab.five.run(1)
    return lab


def five(lab):
    return lab.view("air")["five"]


def pulse(lab):
    return lab.engine.pulses.get("air") or {}


# --------------------------------------------------------------------------- it runs
def test_nobody_has_started_it_and_nothing_runs(lab):
    lab.five.run(5)
    assert five(lab)["active"] is False and five(lab)["free"] and "five" not in pulse(lab)
    assert not lab.held


def test_somebody_starts_it_and_sees_how_much_is_used_and_how_wide(lab):
    assert lab.ask("air", "five").ok
    lab.five.run(3)
    first = pulse(lab)["five"]
    assert first["round"] == 0 and 5 <= len(first["columns"]) <= 10
    lab.five.run(21)
    view, now = five(lab), pulse(lab)["five"]
    there = {c[0]: c for c in now["columns"]}
    assert len(there) == len(now["channels"]) == 25
    assert all(.3 < there[c][1][2] < .5 for c in (36, 40, 44, 48)) and there[52][1][2] == 0
    assert view["active"] and view["own"] == [36] and 860 < view["left"] < 900
    assert view["headline"].startswith("Busiest: 36 to 48, ")
    assert now["said"].endswith("Your Wi-Fi is there.") and "at least" in now["said"]
    assert now["who"][0]["name"] == "Sam's phone" and now["who"][0]["channel"] == 36
    assert now["networks"][0] == {"channel": 36, "words": sim.OWN_NAME, "own": True, "width": 80}
    rows = pulse(lab)["five_rows"]
    assert len(rows["rows"]) == 2 and len(rows["rows"][0]) == 25 and 30 < rows["rows"][0][2] < 50


def test_the_picture_of_2_4_ghz_goes_on_beside_it_and_does_not_change(tmp_path, monkeypatch, lab):
    lab.ask("air", "start")
    lab.ask("air", "five")
    lab.five.run(20)
    beside, both = lab.view("air"), pulse(lab)
    alone = Lab(tmp_path / "alone", AirPart)
    alone.ask("air", "start")
    alone.watch("air", 21)
    assert beside["active"] and beside["headline"] == alone.view("air")["headline"]
    assert beside["labels"] == alone.view("air")["labels"]
    assert both["rate"] == alone.engine.pulses["air"]["rate"] and both["five"]


# --------------------------------------------------------------------------- it ends
def test_it_ends_when_nobody_looks_and_the_adapter_goes_back(lab):
    lab.ask("air", "five")
    lab.five.run(5)
    lab.five.run(90, watched=False)
    assert not five(lab)["active"] and not lab.held and five(lab)["why"] == ""


def test_it_ends_after_a_quarter_of_an_hour_and_says_why(lab):
    lab.five.world.senders = []
    lab.ask("air", "five")
    lab.engine.parts["air"].five._until = lab.steady + 4
    lab.five.run(5)
    assert not five(lab)["active"] and five(lab)["why"] == air_five_words.ENDED["long"]
    assert "five" in pulse(lab)                        # the last picture stays for a while
    lab.five.run(1)
    assert not lab.held


def test_a_scan_gets_the_adapter_at_once(lab):
    lab.ask("air", "five")
    lab.five.run(3)
    lab.scan = {"run_id": "run-2", "workflow": "full_audit"}
    lab.five.run(2)
    assert not five(lab)["active"] and five(lab)["why"] == air_five_words.ENDED["scan"]
    assert not lab.held
    assert lab.ask("air", "five").words == air_five_words.SCANNING


@pytest.mark.parametrize("error, words", [
    (RuntimeError("pulled out"), air_five_words.ENDED["deaf"]),
    (NoAdapter(adapters.NO_EAR["5"]), adapters.NO_EAR["5"])])
def test_an_adapter_that_fails_is_told(lab, error, words):
    lab.ask("air", "five")
    lab.five.run(2)
    lab.five.leave(error)
    lab.five.run(1)
    assert not five(lab)["active"] and five(lab)["why"] == words
    assert lab.ask("air", "five").ok                   # and it can be tried again


def test_without_an_adapter_for_5_ghz_one_sentence_says_what_is_missing(lab):
    lab.five.there = adapters.NO_EAR["5"], ""
    lab.engine.parts["air"].five._look_due = 0
    lab.five.run(3)
    assert five(lab)["missing"] == adapters.NO_EAR["5"] and not five(lab)["free"]
    answer = lab.ask("air", "five")
    assert not answer.ok and answer.words == adapters.NO_EAR["5"]
    assert lab.ask("air", "record", minutes=1, band="5").words == adapters.NO_EAR["5"]


def test_until_it_has_looked_it_says_that_it_does_not_know(lab):
    """A button that does nothing needs a reason beside it."""
    part = lab.engine.parts["air"].five
    part._looked(None, OSError("the kernel does not answer"))
    v = part.view()
    assert (v["why"], v["missing"], v["free"]) == (air_five_words.NOT_LOOKED, "", False)
    part._looked(("", ""), None)
    assert part.view()["free"] and part.view()["why"] == ""


def test_it_starts_again_after_it_was_stopped(lab):
    lab.ask("air", "five")
    lab.five.run(12)
    before = pulse(lab)["five_rows"]["n"]
    lab.ask("air", "five_stop")
    assert lab.ask("air", "five").ok                   # before the adapter is back
    lab.five.run(14)
    assert five(lab)["active"] and pulse(lab)["five_rows"]["n"] > before
    assert len(pulse(lab)["five_rows"]["rows"]) == 1


# --------------------------------------------------------------------------- recordings
def record(lab, minutes=1, seconds=62, **more):
    answer = lab.ask("air", "record", minutes=minutes, band="5", **more)
    assert answer.ok, answer.words
    lab.five.run(seconds, watched=False)
    return answer.data["id"]


def test_a_recording_keeps_every_visit_and_goes_on_when_nobody_looks(lab):
    id_ = record(lab, name="Evening")
    item = lab.view("air")["recordings"][0]
    assert (item["id"], item["name"], item["band"]) == (id_, "Evening", "5")
    got = air_record.load(lab.config, id_)
    assert got["band"] == "5" and got["seconds"] == pytest.approx(60, abs=1)
    assert got["own_channel"] == 36 and got["note"] == "" and got["pauses"] == []
    assert 170 < len(got["visits"]) < 230 and {v[1] for v in got["visits"]} >= {36, 100, 165}
    assert got["networks"] == [[36, [sim.OWN_NAME], 0, 80]]
    assert [s["name"] for s in got["senders"]][:1] == ["Sam's phone"] \
        or "Sam's phone" in [s["name"] for s in got["senders"]]


def test_a_recording_that_a_scan_ends_is_kept(lab):
    lab.ask("air", "record", minutes=5, band="5")
    lab.five.run(10)
    assert lab.view("air")["recording"]["band"] == "5" and pulse(lab)["record_left"] > 280
    lab.scan = {"run_id": "run-2", "workflow": "full_audit"}
    lab.five.run(2)
    item = lab.view("air")["recordings"][0]
    assert lab.view("air")["recording"] is None
    assert air_record.load(lab.config, item["id"])["note"] == air_five_words.CUT_SHORT["scan"]


def test_stop_ends_it_and_a_damaged_wish_is_refused(lab):
    assert not lab.ask("air", "record", minutes=1, band="6").ok
    lab.ask("air", "record", minutes=0, band="5")
    lab.five.run(5)
    assert not lab.ask("air", "record", minutes=1).ok  # one at a time, on whatever band
    assert lab.ask("air", "record_stop").ok
    lab.five.run(1)
    assert lab.view("air")["recording"] is None and len(lab.view("air")["recordings"]) == 1


def test_a_damaged_file_gives_what_is_sound_or_nothing(lab):
    got = air_record.load(lab.config, record(lab, seconds=62))
    raw = {**got, "visits": [*got["visits"][:20], [1], None, [5, 36, 250, 0, [1, 2, 3], 1, 1, 1, 1, []],
                             [5, 6, 250, 0, [1, 2, 3, 4], 1, 1, 1, 1, []]],
           "senders": [*got["senders"], "x"], "networks": [[36, "x", 0, 80], [36, ["A" * 99], 0, 80]],
           "own_channel": 6, "note": 7}
    sound = air_record.checked(raw, got["id"])
    assert len(sound["visits"]) == 20 and sound["own_channel"] is None
    assert sound["networks"] == [[36, ["A" * 32], 0, 80]]
    for bad in ({"seconds": "x"}, {"seconds": 1e9}, {"v": 2}, {"band": "6"}):
        broken = air_record.checked({**raw, **bad}, got["id"])
        assert broken is None or broken["band"] == "2.4"
    assert air_record.checked({"v": 1, "band": "5", "seconds": 3}, got["id"])["visits"] == []


def test_the_name_of_its_loan_says_whose_it_is(lab):
    assert five_ear.KEY.partition("-")[0] == AirPart.key
    assert HIGH in lab.home.points
