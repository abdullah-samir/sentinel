# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The words of "Wi-Fi alarms": short enough, honest, and never a name from the air in them."""
from __future__ import annotations

import json
import time
from dataclasses import replace

import pytest

from core import deauth
from core.radio import proof_words as words
from core.radio.parts import HEADLINE_MAX
from core.radio.proof_incidents import DISCONNECT, SECOND, Incident
from tests.radio import proof_views as views
from tests.radio import simboard as sim
from tests.radio.proof_views import NOW, VIEWS

FIELDS = {"id", "kind", "verdict", "level", "on", "runs", "first", "last", "count", "source",
          "title", "when", "sheet", "words", "do", "asks", "signs", "facts", "notes", "mine"}
VIEW = {"state", "why", "headline", "level", "at", "incidents", "more", "router", "others",
        "cleared", "today", "limits", "can_clear", "can_scan", "scanning"}
CASES = [(name, c) for name, v in VIEWS.items() for c in [*v.get("incidents", ()),
                                                          *filter(None, [v.get("router")])]]
FORBIDDEN = ("deauth", "BSSID", "SSID", "evil twin", "beacon", "offender", "attacker's", "!",
             "culprit", "RSSI")


def local(text: str) -> float:
    return time.mktime(time.strptime(text, "%Y-%m-%d %H:%M"))


@pytest.mark.parametrize("name", VIEWS)
def test_every_view_has_what_the_screens_read(name):
    v = VIEWS[name]
    assert len(v["headline"]) <= HEADLINE_MAX and v["headline"]
    assert v["why"] or v["state"] == "ok"
    assert len(json.dumps(v)) < 12_000
    if name != "fault":
        assert set(v) == VIEW


@pytest.mark.parametrize("name, c", CASES, ids=[f"{n}-{c['id']}" for n, c in CASES])
def test_every_case_has_all_fields_and_plain_words(name, c):
    # The row of the own access points is one for both bands.
    assert set(c) == FIELDS | ({"band"} if c["id"] else set())
    assert isinstance(c["first"], int) and isinstance(c["last"], int) and c["first"] <= c["last"]
    assert c["level"] in ("good", "note", "warn", "bad") and c["words"].endswith(".")
    assert not c["do"] or c["do"].endswith(".")
    assert all(set(s) == {"key", "fits", "short", "long"} and len(s["short"]) <= 20
               and s["long"].endswith((".", "?")) for s in c["signs"])
    assert bool(c["asks"]) == bool(c["signs"])
    assert all(len(f) == 2 and all(isinstance(x, str) and x for x in f) for f in c["facts"])
    said = " ".join([c["title"], c["sheet"], c["words"], c["do"], *c["notes"],
                     *(s["long"] + s["short"] for s in c["signs"])])
    assert not [w for w in FORBIDDEN if w in said]
    sentences = " ".join([c["title"], c["words"], c["do"], c["when"]])
    assert not any(n in sentences for n in (sim.OWN_NAME, views.LONG, views.ARABIC, "lamp"))
    if c["verdict"] == "attack" and c["kind"] == DISCONNECT:
        assert "in the name of" in c["words"] and ["Sender", "unknown"] in c["facts"]


def test_a_word_for_every_moment():
    now = local("2026-12-25 14:30")
    assert words.stamp(local("2026-12-25 14:02"), now) == "14:02"
    assert words.stamp(local("2026-12-24 22:10"), now) == "Thu 22:10"
    assert words.stamp(local("2026-12-12 22:10"), now) == "12 Dec"
    assert words.stamp(float("inf"), now) == "?"
    assert [words.lasted(s) for s in (0, 40, 61, 240, 4320, 7200, 90_000)] == [
        "1 s", "40 s", "1 min", "4 min", "1 h 12 min", "2 h", "25 h"]
    assert [words.number(n) for n in (0, 412, 999, 1000, 63_343)] == [
        "0", "412", "999", "1k", "63k"]


@pytest.mark.parametrize("hours, said", [
    (0.1, "Listening since "), (.2, "No attack seen in 10 minutes"),
    (.75, "No attack seen in 40 minutes"), (1.9, "No attack seen in 1 hour"),
    (23.4, "No attack seen in 23 hours"), (30, "No attack seen in 24 hours")])
def test_silence_is_measured(hours, said):
    a = words.Around(9e4, NOW)
    headline, level = words.headline([], None, hours * 3600, {}, a)
    assert headline.startswith(said) and level == ("none" if hours == .1 else "good")


def test_what_comes_first_in_the_headline():
    """A case that matters stands before a bad state; a harmless one behind it."""
    a = words.Around(9e4, NOW)
    silent = {"state": "unavailable", "headline": "The board is silent", "level": "warn"}
    attack = VIEWS["attack_over"]["incidents"][0]
    second, gone = VIEWS["second"]["incidents"][0], VIEWS["gone"]["incidents"][0]
    odd, unclear = VIEWS["odd"]["incidents"][0], VIEWS["unclear"]["incidents"][0]
    say = lambda *cases, state={}: words.headline(cases, None, 9e4, state, a)[0]  # noqa: E731
    assert say(attack, second, gone, state=silent).startswith("Probably an attack, ")
    assert say(second, gone, state=silent) == "Second Wi-Fi with your name"
    assert say(gone, odd, state=silent).startswith("Your Wi-Fi is gone since ")
    assert say(odd, unclear, state=silent) == "The board is silent"
    assert say(odd, odd, unclear) == "2 unclear alarms" and say(unclear) == "1 unclear alarm"


def test_signs_say_what_is_known():
    get = lambda **k: {s["key"]: (s["fits"], s["short"]) for s in words.signs(  # noqa: E731
        k.pop("judged"), k.pop("names", ()))}
    own = {"compared": 32, "odd": 0, "weaker": 2}
    assert get(judged=own) == {"numbers": (True, "Numbers: 32 of 32"),
                               "strength": (True, "Same strength")}
    assert get(judged={}) == {"numbers": (None, "Numbers: too few"),
                              "strength": (None, "Strength unknown")}
    assert get(judged={"compared": 32, "odd": 10, "weaker": 12}, names=[
        deauth.NUMBERS, deauth.STRENGTH]) == {"numbers": (False, "Numbers: 22 of 32"),
                                              "strength": (False, "12 dB quieter")}
    # Its row of numbers is not known to be one: then breaking out of it proves nothing.
    assert get(judged={"compared": 32, "odd": 32, "weaker": 0})["numbers"][0] is None
    # One number again and again: nothing "breaks out", and it does not fit all the same.
    assert get(judged={"compared": 0, "odd": 0}, names=[deauth.NUMBERS])["numbers"] == (
        False, "Numbers: wrong")
    assert get(judged={**own, "weaker": 12})["strength"] == (True, "Usual strength")


def test_reasons_for_the_middle_of_a_sentence():
    judged = {"compared": 32, "odd": 10, "weaker": -17}
    assert words.reasons(judged, deauth.SIGNS[:3]) == (
        "10 of 32 do not continue its count, they arrived 17 dB louder, "
        "they were sent to all devices at once")
    assert words.reasons({}, []) == ""


def test_an_access_point_that_is_not_the_router():
    i = Incident(1, DISCONNECT, sim.ROUTER_2, 10, 20, verdict="attack", level="bad", apart=True,
                 judged={"compared": 9, "odd": 9}, signs=[deauth.NUMBERS])
    a = words.Around(21, NOW, whose=lambda mac: words.YOUR_POINT)
    assert "in the name of your access point." in words.case(i, a)["words"]
    assert "your access point's count" in words.case(i, a)["signs"][0]["long"]


def test_a_long_list_stays_small():
    """Twenty attacks do not travel to every open page again and again."""
    attacks = [replace(views._attack(n, 3600.0 * n + 700, 60.0), ssid=views.ARABIC)
               for n in range(1, 41)]
    v = views._view(*attacks)
    assert len(json.dumps(v)) < 12_000 and len(v["incidents"]) + v["more"] == 40
    assert v["incidents"][0]["id"] == 1 and len(v["incidents"]) >= 5


def test_like_yours_is_only_said_when_yours_was_heard():
    i = Incident(1, SECOND, sim.TWIN, 10, 20, level="warn", open=False)
    long = lambda: words.case(i, words.Around(21, NOW))["signs"][-1]["long"]     # noqa: E731
    assert long() == "It has a password."
    i.judged["own_open"] = False
    assert long() == "It has a password, like yours."


def test_the_question_whose_it_is_ends_with_an_answer():
    i = Incident(1, SECOND, sim.TWIN, 10, 20, level="warn")
    assert words.case(i, words.Around(21, NOW))["mine"] == sim.TWIN
    assert words.case(i, words.Around(21, NOW, not_mine={sim.TWIN}))["mine"] == ""


def test_a_second_one_is_only_called_probably_yours_beside_yours():
    beside = Incident(1, SECOND, sim.TWIN, 10, 20, level="note", judged={"beside": True})
    stays = Incident(2, SECOND, sim.TWIN, 10, 90_000, level="note", judged={"beside": False})
    a = words.Around(90_010, NOW)
    assert "probably yours" in words.case(beside, a)["words"]
    assert "probably yours" not in words.case(stays, a)["words"]
