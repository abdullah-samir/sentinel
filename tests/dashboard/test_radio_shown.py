# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the pages beside /radio show of the radio features (``dashboard/radio_shown.py``)."""
from __future__ import annotations

import itertools
import json

import pytest

from core.radio import KEYS
from dashboard import radio as radio_mod
from dashboard import radio_shown as shown

NOW = 1_800_000_000.0
ROUTER, LAMP = "02:00:00:00:00:01", "02:00:00:00:00:30"
CASE = {"kind": "disconnect", "verdict": "attack", "level": "bad", "on": True, "first": NOW - 60,
        "last": NOW - 5, "count": 8, "source": ROUTER, "title": "Probably an attack on your Wi-Fi",
        "words": "Somebody throws devices off.", "signs": [], "facts": []}
OWN = {**CASE, "kind": "router", "verdict": "own", "level": "note", "title": "Your router"}
GUARD = {"state": "ok", "level": "good", "word": "Listening", "headline": "Listening since 1 Dec",
         "why": "", "devices_now": 21, "heard_day": 0.97, "begun": NOW - 3 * 86400,
         "devices": [{"key": LAMP.lower(), "now": True, "known": True, "signal": "strong"},
                     {"key": "x", "now": False, "known": True, "signal": "weak"},
                     {"key": "y", "now": True, "known": False, "signal": "weak"}]}
JAM = {"state": "ok", "level": "bad", "headline": "Your Wi-Fi is disturbed", "since": NOW - 60}
EARS = {"state": "ok", "level": "good", "since": 0, "until": 600, "watched": "board",
        "ears": [{"key": "board", "share": .97, "seconds": 600, "channel": 6}]}


def _live(**parts) -> dict:
    return {"running": True, "at": NOW, "why": "", "board": {}, "parts": parts}


NOTHING = [None, {}, {"running": False, "parts": {"guard": GUARD, "jam": JAM}},
           radio_mod.snapshot(None)]


@pytest.mark.parametrize("live", NOTHING)
def test_without_an_engine_every_answer_is_empty(live):
    dev = {"key": LAMP, "mac": LAMP, "state": "away", "radios": []}
    assert shown.view(live, "guard") == {} and shown.alarm(live, NOW) is None
    assert shown.tile(live) is None and shown.esp(live) is None
    assert not shown.findable(live) and not shown.on_air(live)
    assert shown.about(live, dev, "Garage") == [] and not shown.walking(live)
    assert shown.raw(live, [{"type": "deauth_flood_src", "mac": ROUTER}]) == [("", "")]


# --- the bar ------------------------------------------------------------------------------- #
@pytest.mark.parametrize("parts, key", [
    ({"proof": {"incidents": [CASE]}}, "proof"),
    ({"jam": JAM}, "jam"),
    ({"jam": JAM, "proof": {"incidents": [CASE]}}, "proof"),            # the attack wins
    ({"proof": {"incidents": [{**CASE, "on": False, "last": NOW - 14 * 60}]}}, "proof"),
    ({"proof": {"incidents": [{**CASE, "on": False, "last": NOW - 16 * 60}]}}, None),
    ({"proof": {"incidents": [{**CASE, "verdict": "own"}]}}, None),
    ({"proof": {"incidents": [{**CASE, "kind": "second"}]}}, None),
    ({"doors": {"doors": [{"level": "bad", "last": NOW, "title": "x"}]}}, None),
])
def test_the_bar_is_for_an_attack_and_a_disturbed_radio_only(parts, key):
    found = shown.alarm(_live(**parts), NOW)
    assert (found and found["key"]) == key
    if found:
        assert found["href"] == f"/radio#radio-{key}" and found["title"]
        assert bool(found["more"]) is (key == "jam")
        json.dumps(found)


# --- the tile ------------------------------------------------------------------------------ #
def test_the_tile_of_a_quiet_day():
    assert shown.tile(_live(guard=GUARD)) == {
        "n": 21, "word": "heard on your Wi-Fi", "line": "Listened 23 of the last 24 hours",
        "level": "", "href": "/radio#radio-guard"}


def test_the_tile_without_the_addition_and_on_the_first_day():
    basic = {**GUARD, "devices_now": None, "heard_day": None, "headline": "For attacks only"}
    said = shown.tile(_live(guard=basic))
    assert (said["n"], said["word"], said["line"]) == (None, "Radio guard: listening", "For attacks only")
    young = {**GUARD, "begun": NOW - 3600}
    assert shown.tile(_live(guard=young))["line"] == "Listening since 1 Dec"


def test_the_tile_shows_the_worst_and_one_cause_once():
    warn = {"state": "ok", "level": "warn", "headline": "w"}
    bad_door = {"state": "ok", "level": "bad", "headline": "lamp opened its own hotspot",
                "doors": [{"level": "bad", "last": NOW, "title": "x"}]}
    said = shown.tile(_live(guard=GUARD, proof={**warn, "headline": "Router gone"}, ears=warn))
    assert (said["line"], said["level"]) == ("Router gone", "warn")
    said = shown.tile(_live(guard=GUARD, proof=warn, doors=bad_door))
    assert (said["level"], said["href"]) == ("bad", "/radio#radio-doors")
    silent = {"state": "unavailable", "level": "warn", "headline": "No sensor board"}
    said = shown.tile(_live(guard=silent, proof={**silent, "headline": "x"}))
    assert (said["line"], said["href"]) == ("No sensor board", "/radio#radio-guard")


def test_a_second_access_point_is_amber_not_red():
    second = {"state": "ok", "level": "bad", "headline": "Second access point",
              "incidents": [{**CASE, "kind": "second"}]}
    assert shown.tile(_live(guard=GUARD, proof=second))["level"] == "warn"


def test_the_tile_tells_of_silent_devices():
    line = shown.tile(_live(guard=GUARD, rollcall={"missing_n": 2}))
    assert line["line"] == "2 were heard but did not answer the last scan"
    assert line["href"] == "/radio#radio-rollcall"
    assert shown.tile(_live(guard=GUARD, rollcall={"missing_n": 1}))["line"].startswith("1 was heard")


# --- a device ------------------------------------------------------------------------------ #
def _dev(mac=LAMP, state="here", **more) -> dict:
    return {"key": mac, "mac": mac, "state": state, "radios": [], **more}


def test_only_known_devices_that_are_heard_now():
    assert shown.on_air(_live(guard=GUARD)) == {LAMP.lower(): "strong"}


def test_a_device_that_is_heard_now():
    here, = shown.about(_live(guard=GUARD), _dev())
    assert here["text"] == "On your Wi-Fi now, signal strong."
    away, = shown.about(_live(guard=GUARD), _dev(state="away"))
    assert "switched on and in range" in away["text"]
    assert shown.about(_live(guard=GUARD), _dev("02:00:00:00:00:99")) == []   # not "not heard"


def test_a_side_door_and_alarms_in_its_name():
    door = {"id": "ab12", "title": "lamp opened its own hotspot", "device": {"key": LAMP}}
    said = shown.about(_live(doors={"doors": [door], "earlier": []}), _dev())
    assert said[0]["href"] == "/radio#door-ab12"
    assert shown.about(_live(doors={"doors": [], "earlier": [door]}), _dev()) == []
    router = shown.about(_live(proof={"incidents": [], "router": OWN}), _dev(ROUTER))
    assert router[0]["text"] == "Your router sent these itself. That is normal."
    unproven = {**OWN, "verdict": "unclear", "words": "Not proven."}
    said = shown.about(_live(proof={"incidents": [], "router": unproven}), _dev(ROUTER))
    assert said[0]["text"] == "Not proven."
    assert shown.about(_live(proof={"incidents": [CASE], "router": OWN}), _dev()) == []
    heard_as = _dev("02:00:00:00:00:77", radios=[{"key": ROUTER}])
    assert shown.about(_live(proof={"incidents": [CASE]}), heard_as)[0]["text"] == CASE["words"]


def test_a_place_with_weak_wifi():
    live = _live(reach={"last": {"end": NOW, "outside": False, "spots": [
        {"label": "Garage", "tone": "weak", "word": "Weak", "state": "heard"},
        {"label": "Kitchen", "tone": "weak", "word": "Not sure", "state": "silent"}]}})
    said, = shown.about(live, _dev(), "Garage")
    assert said["text"].startswith("Garage is weak in your Wi-Fi (walk of ")
    assert shown.about(live, _dev(), "Kitchen") == [] == shown.about(live, _dev(), "")


def test_which_devices_can_be_looked_for():
    rows = [{"key": LAMP}, {"key": None}, 5, {}]
    assert shown.findable(_live(find={"candidates": rows})) == {LAMP.lower()}


# --- the ESP page -------------------------------------------------------------------------- #
def test_the_cases_of_now():
    said = shown.esp(_live(proof={"incidents": [CASE], "router": OWN}, guard=GUARD))
    assert [c["title"] for c in said["cases"]] == [CASE["title"]]
    assert said["router"]["count"] == 8 and said["listened"].startswith("It listened 23 of")


def test_what_nothing_heard_is_worth():
    def quiet(**parts):
        return shown.esp(_live(proof={"incidents": []}, **parts))["quiet"]
    bad = {**EARS, "ears": [{**EARS["ears"][0], "share": .3}]}
    short = {**EARS, "until": 30, "ears": [{**EARS["ears"][0], "seconds": 30}]}
    assert quiet() is None                                  # the words of before
    assert (quiet(ears=EARS)["title"], quiet(ears=EARS)["level"]) == ("No attack heard", "good")
    assert (quiet(ears=bad)["title"], quiet(ears=bad)["level"]) == ("Too weak to say", "warn")
    assert (quiet(ears=short)["title"], quiet(ears=short)["level"]) == ("", "none")
    for verdict in ("strong", "reserved", "unclear"):       # comes before the ears
        assert quiet(ears=EARS, jam={"verdict": verdict})["title"].startswith("Hardly any")
    assert quiet(ears=EARS, jam={"verdict": "router_off"})["level"] == "good"


def test_a_finished_run():
    record = {"proof": {"cases": [CASE], "rows": [{"source": ROUTER}], "headline": "h"}}
    said = shown.esp({}, record)
    assert len(said["cases"]) == 1 and said["headline"] == "h" and said["router"] is None
    assert shown.esp(_live(proof={"incidents": []}), {}) is None      # a run of before
    disturbed = {"proof": {"cases": []}, "jam": {"disturbed_s": 60}, "ears": EARS}
    assert "disturbed" in shown.esp({}, disturbed)["quiet"]["title"]
    assert shown.esp({}, {**disturbed, "jam": {"disturbed_s": 59}})["quiet"]["level"] == "good"


# --- Health and the launcher --------------------------------------------------------------- #
def test_health_has_one_row_when_all_is_well():
    row, = shown.services(_live(guard=GUARD, jam={"state": "learning", "level": "none"}), False)
    assert (row["label"], row["level"]) == ("listening, 23 of the last 24 h", "ok")


def test_health_says_why_nothing_listens():
    assert shown.services({}, True)[0]["label"] == "switched off"
    assert shown.services({}, True)[0]["level"] == ""
    down, = shown.services({"running": False}, False)
    assert (down["label"], down["level"], down["notes"]) == (
        "not running", "warn", ["Restart the dashboard."])
    off, = shown.services(_live(guard={"state": "off", "level": "none"}), False)
    assert (off["label"], off["level"]) == ("switched off", "")


def test_a_pulled_cable_is_told_once():
    silent = {"state": "unavailable", "level": "warn", "headline": "No sensor board", "why": "w"}
    row, = shown.services(_live(guard=silent, ears=silent, jam=silent), False)
    assert (row["label"], row["level"]) == ("no sensor board", "warn")


def test_ears_and_jam_only_with_a_warning_and_movement_without_a_word_about_it():
    warn = {"state": "ok", "level": "warn", "headline": "Hears badly", "why": "w"}
    rows = shown.services(_live(guard=GUARD, ears=warn, motion={"now": "moving"}), False)
    assert [r["name"] for r in rows] == ["Radio guard", "Ear check", "Movement radar"]
    assert shown.services(_live(guard=GUARD, jam=JAM), False)[1]["name"] == "Jamming alarm"
    assert rows[-1]["label"] == "on" and "moving" not in json.dumps(rows)
    paused = shown.services(_live(guard=GUARD, motion={"now": "paused"}), False)[-1]
    assert paused["label"] == "paused"
    assert len(shown.services(_live(guard=GUARD, motion={"now": "off"}), False)) == 1


@pytest.mark.parametrize("jam, blamed", [
    (JAM, False), ({"state": "ok", "level": "note", "last_alarm": {"to": NOW - 100}}, False),
    ({"state": "ok", "level": "good", "last_alarm": {"to": NOW - 700}}, True),
    ({"state": "ok", "level": "good", "last_alarm": None}, True)])
def test_a_disturbance_is_not_blamed_on_the_antenna(jam, blamed):
    """While it lasts and shortly after it, "Check the antenna's plug" leads to a healthy plug."""
    ears = {"state": "ok", "level": "warn", "headline": "Hears badly", "why": "Check the plug."}
    live = _live(guard=GUARD, ears=ears, jam=jam)
    assert ("Ear check" in [r["name"] for r in shown.services(live, False)]) is blamed
    assert (shown.tile(live)["line"] == "Hears badly") is blamed


def test_before_a_scan():
    assert shown.before_scan(False, None) == [] == shown.before_scan(False, -60)
    walk, weak = shown.before_scan(True, -81)
    assert walk.startswith("You are walking with the box.") and "\u221281 dBm" in weak
    assert shown.walking(_live(reach={"running": {"n": 1}}))
    assert not shown.walking(_live(reach={"running": None}))


# --- whatever a view holds ----------------------------------------------------------------- #
JUNK = [None, 5, "x", [], [None, 5], {}, {"a": [1]}, True, 10 ** 400, float("nan"), ["x"],
        [{"key": 5, "kind": None}], "<script>\n"]
_FIELDS = sorted({"state", "level", "word", "headline", "why", "devices_now", "heard_day", "begun",
                  "devices", "incidents", "router", "doors", "candidates", "missing_n", "verdict",
                  "ears", "watched", "since", "until", "last", "running", "now", "alarms_s"})


@pytest.mark.parametrize("junk", JUNK, ids=lambda j: repr(j)[:12])
def test_no_view_can_break_a_page(junk):
    good = {"guard": GUARD, "proof": {"state": "ok", "level": "bad", "incidents": [CASE],
                                      "router": OWN}, "jam": JAM, "ears": EARS,
            "doors": {"doors": [{"device": {"key": LAMP}, "id": "a", "level": "bad"}]},
            "reach": {"last": {"spots": [{}]}}, "find": {"candidates": [{"key": LAMP}]},
            "rollcall": {"missing_n": 1}, "motion": {"now": "still"}}
    lives = [junk, {"running": True, "parts": junk}, _live(**dict.fromkeys(KEYS, junk))]
    lives += [_live(**{**good, key: {**good[key], field: junk}})
              for key, field in itertools.product(good, _FIELDS)]
    for live in lives:
        assert isinstance(shown.services(live, False), list)
        for made in (shown.alarm(live, NOW), shown.tile(live), shown.esp(live),
                     shown.about(live, _dev(), "Garage"), sorted(shown.findable(live)),
                     shown.on_air(live), shown.raw(live, [{"type": "evil_twin", "mac": LAMP}])):
            json.dumps(made)
    for record in ({"proof": junk}, {"proof": {"cases": [CASE]}, "ears": junk, "jam": junk},
                   {"proof": {"cases": junk, "rows": junk}}, junk):
        shown.esp({}, record)
