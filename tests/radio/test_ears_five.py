# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Ear check on 5 GHz: the stick counts all day as the big antenna does, the own network may be on
5 GHz only, and without an ear for 5 GHz everything is as it was and says what is missing."""
import json
from dataclasses import replace

import pytest

from core.adapters import NO_EAR
from core.radio import ears_view as views, hearing, settings
from core.radio.far_ear import own_channels
from core.radio.known import Point
from core.radio.part_ears import EarsPart
from core.radio.parts import HEADLINE_MAX
from tests.radio import simboard as sim
from tests.radio.helpers import Lab
from tests.radio.simfar import HIGH
from tests.radio.test_ears_live import long_tap

GHZ = "5\u00a0GHz"


def lab_(tmp_path, *, addition=True, stick=True) -> Lab:
    lab = Lab(tmp_path, EarsPart, addition=addition)
    lab.plug()
    lab.stick = lab.stick if stick else ""
    return lab


def far(lab) -> dict:
    return next((e for e in lab.view("ears")["ears"] if e["key"] == "far"), {})


def only_five(lab) -> None:
    lab.home = lab.engine.home = replace(lab.home, link=None, points={
        HIGH: Point(HIGH, sim.OWN_NAME, 36, "router")})


# --- the stick counts all day ------------------------------------------------------------------
def test_the_stick_counts_beside_the_big_antenna(tmp_path):
    lab = lab_(tmp_path).run(90)
    e, v = far(lab), lab.view("ears")
    assert e["state"] == "ok" and e["of100"] >= 95 and e["channel"] == 36
    assert e["name"] == f"Stick for {GHZ}" and e["words"].startswith("Hears well.")
    assert -62 <= e["signal"] <= -54 and e["wanted"] > 100 and e["at"] is not None
    assert [x["key"] for x in v["ears"]] == ["board", "adapter", "link", "radios", "far"]
    assert len({tuple(x) for x in v["ears"]}) == 1, "the same fields in each"
    assert v["main"] == "board" and v["headline"].startswith("Hears well")


def test_each_ear_counts_the_radio_that_it_can_hear(tmp_path, monkeypatch):
    lab = lab_(tmp_path).run(90)
    due = lab.engine.far._due_now                              # behind three walls
    monkeypatch.setattr(lab.engine.far, "_due_now", lambda what, a_second: due(
        what, a_second * (.3 if what == HIGH else 1)))
    lab.run(400)
    v, e = lab.view("ears"), far(lab)
    assert e["of100"] < hearing.HALF and v["ears"][0]["of100"] >= hearing.WELL
    assert (v["headline"], v["level"], v["main"]) == (f"Hears badly on {GHZ}", "warn", "board")
    assert f"{e['of100']} of 100" in v["why"] and "nearer" in v["why"]


def test_a_router_that_is_quiet_on_5_ghz_is_not_a_deaf_stick(tmp_path):
    lab = lab_(tmp_path).run(90)
    lab.air.radios["far"] = sim.Radio("00:00:5E:00:53:D5", -80, 149, ssid="Next door", ap=True)
    lab.air.radios[HIGH].on = False
    lab.run(100)
    e = far(lab)
    assert e["of100"] is None and e["small"] in ("router not heard", "looks for your Wi-Fi")
    assert lab.view("ears")["headline"].startswith("Hears well"), "2.4 GHz is as good as ever"


def test_without_a_stick_the_row_says_what_is_missing(tmp_path):
    lab = lab_(tmp_path, stick=False).run(60)
    e = far(lab)
    assert (e["state"], e["small"], e["words"]) == ("not_installed", "no ear", NO_EAR["5"])
    assert e["of100"] is None and lab.view("ears")["main"] == "board"
    lab.stick, lab.engine.far._next = "wlan7", 0.0
    assert lab.run(90) and far(lab)["of100"] >= 95
    lab.unplug()
    lab.run(5)
    assert far(lab)["of100"] is None, "an old number would be a lie"


def test_without_5_ghz_there_are_four_rows_as_ever(tmp_path):
    lab = Lab(tmp_path, EarsPart, addition=True).run(60)
    assert [e["key"] for e in lab.view("ears")["ears"]] == ["board", "adapter", "link", "radios"]


@pytest.mark.parametrize("state, small", [
    ("lent", "in use"), ("scan", "a scan uses it"), ("busy", "a scan uses it"),
    ("nowhere", "router not heard"), ("search", "looks for your Wi-Fi"),
    ("error", "does not listen"), ("off", "switched off"), ("", "one moment"),
    ("anything new", "one moment")])
def test_every_state_of_the_stick_has_words(tmp_path, monkeypatch, state, small):
    lab = lab_(tmp_path).run(60)
    now = replace(lab.engine.far.ear(), state=state, on=False, why="Because.")
    monkeypatch.setattr(lab.engine.far, "ear", lambda gaps=True: now)
    lab.run(2)
    e = far(lab)
    assert (e["small"], e["words"], e["of100"]) == (small, "Because.", None)


def test_what_is_usual_belongs_to_one_ear_and_outlasts_a_restart(tmp_path):
    lab = lab_(tmp_path).run(21 * 60, step=10)
    part = lab.engine.parts["ears"]
    assert set(part.far.usual.slots[-1]) == {HIGH} and HIGH not in part.usual.slots[-1]
    lab.restart_engine()
    lab.run(1)
    part = lab.engine.parts["ears"]
    assert len(part.far.usual.slots) == 2 == len(part.usual.slots)


def test_a_file_from_before_5_ghz_is_read(tmp_path):
    lab = Lab(tmp_path, EarsPart, addition=True).run(21 * 60, step=10)
    lab.engine.close()
    path = next(p for p in tmp_path.rglob("ears.json"))
    kept = json.loads(path.read_text())
    del kept["usual_far"]
    path.write_text(json.dumps(kept))
    lab.restart_engine()
    lab.run(1)
    part = lab.engine.parts["ears"]
    assert len(part.usual.slots) == 2 and not part.far.usual.slots


# --- the own network is on 5 GHz only ------------------------------------------------------------
def test_a_wifi_on_5_ghz_only_has_a_number_now(tmp_path):
    lab = lab_(tmp_path)
    only_five(lab)
    lab.run(90)
    v = lab.view("ears")
    assert v["headline"].startswith(f"On {GHZ}: hears well") and v["level"] == "good"
    assert v["main"] == "far" and "\u201cNo alarm\u201d on" in v["say"] and v["busy"] is None
    assert v["ears"][0]["words"] == views.FIVE_ONLY.why, "the big antenna hears 2.4 GHz"
    lab.plugged = False
    lab.run(60)
    assert lab.view("ears")["main"] == "far", "the board has nothing to do with it"


def test_a_check_of_a_minute_counts_on_5_ghz(tmp_path):
    lab = lab_(tmp_path)
    only_five(lab)
    lab.run(60)
    lab.tap, lab.hold = long_tap(lab, .6), {"adapter ears"}
    assert lab.ask("ears", "compare").ok
    lab.finish("adapter ears")
    lab.run(1)
    v = lab.view("ears")
    rows = v["compare"]["rows"]
    assert [r["key"] for r in rows] == ["adapter"], "the board cannot count there"
    assert .5 < rows[0]["share"] < .7 and v["checks"][0]["channel"] == 36
    lab.restart_engine()
    lab.run(1)
    assert lab.view("ears")["checks"][0]["channel"] == 36


def test_without_any_ear_for_it_the_reason_is_said(tmp_path):
    lab = lab_(tmp_path, stick=False)
    only_five(lab)
    lab.run(40)
    v = lab.view("ears")
    assert v["headline"] == "Your Wi-Fi is on 5 GHz only"
    assert v["why"] == f"Your Wi-Fi is on 5 GHz only. {NO_EAR['5']}"
    assert v["busy"]["short"] == "5 GHz only" and not lab.ask("ears", "compare").ok


def test_with_two_bands_a_check_compares_on_2_4_ghz_as_ever(tmp_path):
    lab = lab_(tmp_path).run(60)
    lab.tap, lab.hold = long_tap(lab, .9), {"adapter ears"}
    assert lab.ask("ears", "compare").ok
    lab.finish("adapter ears")
    lab.run(1)
    v = lab.view("ears")
    assert [r["key"] for r in v["compare"]["rows"]] == ["board", "adapter"]
    assert v["checks"][0]["channel"] == 6


# --- without a number of the big antenna -------------------------------------------------------
def test_the_stick_speaks_when_the_big_antenna_has_no_number(tmp_path):
    lab = lab_(tmp_path, addition=False).run(90)
    v = lab.view("ears")
    assert v["main"] == "far" and v["headline"].startswith(f"On {GHZ}: hears well")
    assert "The big antenna needs the radio addition" in v["why"]
    settings.save(lab.config, guard=False)
    lab.run(70)
    assert far(lab)["small"] == "switched off" and lab.view("ears")["main"] is None


def test_a_router_without_a_known_channel_is_counted_where_the_stick_found_it(tmp_path):
    """Its owner has said "mine"; no scan has noted yet where it is."""
    lab = lab_(tmp_path)
    lab.home = lab.engine.home = replace(lab.home, points={
        **lab.home.points, HIGH: Point(HIGH, sim.OWN_NAME, None, "marked")})
    lab.run(120)
    assert not lab.home.channels("5") and own_channels(lab.engine.parts["ears"].box) == (36,)
    assert far(lab)["of100"] >= 95 and far(lab)["channel"] == 36
    lab.home = lab.engine.home = replace(lab.home, link=None, points={
        HIGH: Point(HIGH, sim.OWN_NAME, None, "marked")})
    lab.run(90)
    assert lab.view("ears")["main"] == "far" and lab.view("ears")["busy"] is None


def test_every_headline_fits_on_the_panel():
    for n in range(0, 101):
        e = views.row("far", of100=n, share=n / 100, level=hearing.level(n / 100))
        assert len(views.of_far(e).headline) <= HEADLINE_MAX, n
        assert len(f"{hearing.words(n / 100)} on {GHZ}") <= HEADLINE_MAX


# --- for a scan ----------------------------------------------------------------------------------
def test_a_scan_gets_the_numbers_of_both_ears(tmp_path):
    lab = lab_(tmp_path).run(400)
    said = lab.ask("ears", "window", since=lab.time - 300, until=lab.time)
    low, high = said.data["rows"][0], said.data["far"][0]
    assert low["bssid"] == sim.ROUTER and high["bssid"] == HIGH and set(low) == set(high)
    assert high["channel"] == 36 and high["share"] > .95 and 280 <= high["seconds"] <= 310
