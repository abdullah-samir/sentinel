# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Wi-Fi alarms: what only a whole day showed, played from the serial port to the screens."""
from __future__ import annotations

from core.radio import proof_words as words
from core.radio.proof_incidents import PAUSE, Incident
from tests.radio import simboard as sim
from tests.radio.test_proof_live import FOUND, LOST, Kept, cases, events, make, part


def router_row(lab) -> dict:
    part(lab)._due["numbers"] = 0
    return part(lab).view(lab.time)["router"]


def test_an_impostor_is_no_second_access_point_of_yours(tmp_path):
    """The board names the router as well when somebody else uses its name."""
    lab = make(tmp_path)
    Kept(lab)
    lab.run(60)
    lab.air.twin(lab.board.now)
    lab.run(60)
    assert cases(lab, "second")
    row = router_row(lab)
    assert words.TWO_OWN not in row["notes"] and "Same name twice" not in dict(row["facts"])


def test_two_of_yours_with_one_name_are_told_as_such(tmp_path):
    lab = make(tmp_path, two=True)
    Kept(lab)
    lab.run(60)
    row = router_row(lab)
    assert words.TWO_OWN in row["notes"] and "Same name twice" in dict(row["facts"])


def test_a_short_scan_has_a_check_of_its_own(tmp_path):
    """Else the scan says "not proven" for what the panel calls normal."""
    lab = make(tmp_path)
    Kept(lab)
    lab.run(130)
    lab.scan = {"run_id": "run-2", "workflow": "wireless_survey"}
    since = lab.time
    lab.run(35)
    (row,) = lab.ask("proof", "during", since=since, until=lab.time).data["rows"]
    assert row["checks"] and (row["verdict"], row["covered"]) == ("own", row["stretches"])


def test_a_router_that_stays_away_is_no_good_news_after_it_was_cleared(tmp_path):
    lab = make(tmp_path)
    Kept(lab)
    lab.run(1000, 1)
    lab.air.scene("router_off")
    lab.reading = LOST
    lab.run(1000, 1)
    assert cases(lab, "gone")[0]["on"] and lab.ask("proof", "clear").ok
    v = lab.run(5).view("proof")
    assert (v["headline"], v["level"]) == ("Cannot say: heard too little", "note")
    assert "is not heard on channel 6" in v["why"]


def test_last_heard_is_only_said_of_a_silent_board():
    case = Incident(1, "disconnect", sim.ROUTER, 100, 160, verdict="attack", level="bad")
    now = 161 + PAUSE                      # over, and in a moment the engine closes it
    assert not words.case(case, words.Around(now, 1.8e9))["when"].startswith("last heard")
    assert words.case(case, words.Around(now, 1.8e9, talking=False))["when"].startswith(
        "last heard")


def test_what_was_your_wifi_does_not_become_an_access_point(tmp_path):
    """The Pi is connected again some seconds before the board hears the router."""
    lab = make(tmp_path)
    Kept(lab)
    lab.run(130)
    lab.air.scene("router_off")
    lab.reading = LOST
    lab.run(60)
    lab.reading = FOUND
    lab.run(35)
    lab.air.router_back(lab.board.now)
    lab.run(30)
    (c,) = cases(lab, "gone")
    assert not c["on"] and c["title"] == "Your Wi-Fi was gone"
    assert [e["title"] for e in events(lab)] == ["Your Wi-Fi is gone", "Your Wi-Fi is back"]
