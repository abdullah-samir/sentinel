# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The blocks of the section "Radio" beside each other: what comes first, and what is said once
(``reporting/radio/together.py``)."""
from __future__ import annotations

from datetime import datetime

import pytest

from reporting import report_engine
from reporting.radio import sections, together
from tests.radio.simboard import ROUTER as AP

T = datetime(2026, 3, 14, 14, 0).timestamp()
H = 3600.0
EVIL = "<img src=x onerror=alert(1)>"


def records(full: bool) -> dict:
    """An evening: with today's board and calm, or with the addition and an attack."""
    needs = "" if full else "Needs the radio addition on the board."
    case = {"id": 17, "kind": "disconnect", "verdict": "attack", "level": "bad", "on": False,
            "first": T + 600, "last": T + 840, "count": 412, "source": AP, "name": "Lab-WiFi",
            "title": "Attack on your Wi-Fi", "when": "14:10, 4 min", "words": "Somebody nearby "
            "sends disconnect messages in the name of your router.", "do": "", "facts": [],
            "signs": [{"key": "numbers", "fits": False, "short": "Numbers: 22 of 32",
                       "long": "x"}], "notes": []}
    row = {"source": AP, "name": "Lab-WiFi", "verdict": "own" if full else "probably",
           "alarms": 654, "checks": 41 if full else 0, "stretches": 7, "covered": 7 if full else 0,
           "by": "board" if full else "", "words": "", "level": "good"}
    return {
        "guard": {
            "state": "ok", "why": needs, "headline": "x", "level": "none", "since": T - 10 * H,
            "until": T + 60, "live": True, "mode": "full" if full else "basic", "channel": 6,
            "net": "Lab-WiFi", "window_s": 10 * H, "heard_s": 9.4 * H, "gaps": [],
            "counts": {"now": 17, "hidden": 3, "others": 31} if full else None, "new": [],
            "new_n": 0, "learning": False, "attacks": [] if full else None},
        "proof": {
            "state": "ok", "why": needs, "headline": "h", "level": "bad" if full else "good",
            "since": T, "until": T + 2400, "heard_s": 2400, "channel": 6, "addition": full,
            "recorded": None, "alarms": 654, "rows": [row], "cases": [case] if full else [],
            "others": {"devices": 3, "networks": 4}, "kismet": {}},
        "ears": {
            "state": "ok", "why": "" if full else "Its calls are not counted.", "headline": "h",
            "level": "good", "since": T, "until": T + 2400, "watched": "board", "alarms_s": 2400,
            "ears": [{"key": "board", "name": "Big antenna", "channel": 6, "seconds": 2400,
                      "heard": 970 if full else None, "wanted": 1000 if full else None,
                      "share": .97 if full else None, "signal": -53, "words": "Hears well."}]},
        "jam": {
            "state": "ok", "why": "", "headline": "Nothing noticed", "level": "none",
            "since": T - 10 * H, "until": T + 2400, "verdict": "clear", "channel": 6,
            "learned_h": 6, "need_h": 6, "signs": [], "not_measured": "", "began": T,
            "listened_s": [2400, 11.8 * H], "disturbed_s": 0, "silent_s": 0, "spells": [],
            "steps": [], "quiet_since": T - 10 * H},
        "air": {
            "state": "ok", "why": "", "headline": "Wi-Fi", "level": "none", "since": T,
            "until": T + 21, "looks": 15, "passes": 150, "seconds": 21, "reason": "",
            "labels": [{"kind": "wifi", "name": "Wi-Fi on channel 6", "sure": "sure",
                        "from": 2427, "to": 2447}], "by": "rules 1"},
        "reach": {
            "state": "ok", "why": "", "headline": "Weak where this scan ran", "level": "note",
            "since": T, "until": T, "walk": None,
            "here": {"at": T, "signal": -81, "word": "weak", "network": "Lab-WiFi"}}}


def run(full: bool = True, **radio) -> dict:
    return {"run_id": "r1", "workflow": "full_spectrum", "target": "192.0.2.0/24",
            "started_at": "2026-03-14T13:00:00+00:00", "finished_at": "2026-03-14T13:40:00+00:00",
            "findings": [], "assets": [], "stats": {"radio": {**records(full), **radio}}}


def told(r: dict) -> dict:
    return together.arrange(sections(r), r["stats"]["radio"])


def both(r: dict) -> list:
    context = report_engine.build_context(r)
    return [report_engine.render_html(context), report_engine.render_markdown(context)]


def block(key: str, level: str = "none", **more) -> dict:
    return {"key": key, "title": key, "level": level, "lead": "", "facts": [], "notes": [],
            "columns": [], "rows": [], "more": 0, "template": "", **more}


@pytest.mark.parametrize("levels, wanted", [
    ({}, "proof jam ears doors rollcall guard reach air find"),
    ({"guard": "bad"}, "guard proof jam ears doors rollcall reach air find"),
    ({"guard": "bad", "jam": "warn"}, "guard jam proof ears doors rollcall reach air find"),
    ({"doors": "bad", "proof": "bad", "air": "warn"},
     "proof doors air jam ears rollcall guard reach find"),
    ({"reach": "note", "rollcall": "good"}, "proof jam ears doors rollcall guard reach air find"),
])
def test_what_needs_a_look_comes_first(levels, wanted):
    from core.radio import KEYS
    known = {k: {"state": "ok"} for k in KEYS}
    got = together.arrange([block(k, levels.get(k, "none")) for k in KEYS if k != "motion"],
                           known)["blocks"]
    assert " ".join(b["key"] for b in got) == wanted
    assert [b["key"] for b in got if b["look"]] == [
        k for k in wanted.split() if levels.get(k) in ("warn", "bad")]


def test_a_feature_that_only_misses_the_board_is_no_news():
    """Without the board every feature is amber. Only the guard speaks for all of them."""
    off = {"state": "unavailable", "level": "warn"}
    got = together.arrange([block(k, "warn") for k in ("guard", "proof", "jam")],
                           {k: off for k in ("guard", "proof", "jam")})["blocks"]
    assert [(b["key"], b["look"]) for b in got] == [
        ("guard", True), ("proof", False), ("jam", False)]


@pytest.mark.parametrize("key", ["guard", "proof", "ears", "jam", "air", "reach"])
def test_a_block_that_stands_alone_loses_nothing(key):
    r = run(True)
    r["stats"]["radio"] = {key: r["stats"]["radio"][key]}
    plain = sections(r)[0]
    got = told(r)
    assert [v for _k, v in got["blocks"][0]["facts"]] == [v for _k, v in plain["facts"]]
    text = " ".join([*got["top"], *got["blocks"][0]["notes"], *(t for _n, t in got["limits"])])
    for note in plain["notes"]:
        assert note in text or note in together._said(key, "COMMON")


@pytest.mark.parametrize("full", [True, False])
def test_what_stands_on_top_is_not_said_again(full):
    r = run(full)
    for text in both(r):
        for sentence in told(r)["top"]:
            assert text.count(sentence) == 1
        assert text.count("made-up") == 1
        # On top, and in the first sentence of the guard, which would be empty without it.
        assert text.count("radio addition") == (0 if full else 2)
        assert text.count("The names tell the kind of sender") == 1


def test_a_fact_goes_only_when_its_other_place_is_there():
    facts = {b["key"]: dict(b["facts"]) for b in told(run(True))["blocks"]}
    assert "Listened" not in facts["proof"] and "Channel" not in facts["jam"]
    assert facts["guard"]["Channel"] == "6 (Lab-WiFi)" and "Network" not in facts["reach"]
    assert not {"Listened", "Attacks"} & set(facts["guard"])
    assert "Devices heard now" in facts["guard"]                # nobody else counted them

    r = run(True)
    del r["stats"]["radio"]["ears"]
    r["stats"]["radio"]["guard"].update(net="Other", attacks=[
        {"source": AP, "first": T - H, "last": T - H + 60, "signs": []}])
    facts = {b["key"]: dict(b["facts"]) for b in told(r)["blocks"]}
    assert facts["proof"]["Listened"] and facts["reach"]["Network"] == "Lab-WiFi"
    assert facts["guard"]["Attacks"] == "1: 14 Mar 13:00"       # no sentence has the time


def test_two_channels_are_not_made_one():
    r = run(True)
    r["stats"]["radio"]["jam"]["channel"] = 11
    got = told(r)
    assert "listened on channel" not in got["top"][0]
    assert dict(next(b for b in got["blocks"] if b["key"] == "jam")["facts"])["Channel"] == "11"


def test_both_bands_and_both_ears_are_named_and_never_one_that_did_not_listen():
    def top(jam: dict, board=None) -> str:
        r = {"jam": jam, "proof": {"heard_s": 600, "channel": board}}
        return together.arrange([block("jam")], r)["top"][0]
    both = {"bands": {"2.4": "listened", "5": "listened"}, "far": {"channel": 36}}
    assert top(both, 6).startswith("What the box heard on 2.4 and 5 GHz, from where it stood. The "
                                   "board listened on channel 6, the stick for 5 GHz on channel 36. ")
    for board in (None, 36):                                    # the board never hears channel 36
        assert " stood. The stick for 5 GHz listened on channel 36. Not heard" in top(both, board)
    for bands in (None, {"2.4": "listened", "5": "none"}, {"2.4": "listened", "5": "searched"}):
        said = top({**both, "bands": bands})
        assert "heard on 2.4 GHz, " in said and "stick" not in said


def test_a_missing_addition_is_only_said_when_it_was_missing():
    assert together.WITHOUT in told(run(False))["top"]
    assert together.WITHOUT not in told(run(True))["top"]
    r = run(False)                                              # it is there, but switched off
    for key in ("proof", "guard"):
        r["stats"]["radio"][key]["why"] = "The radio addition on the board is not switched on now."
    assert together.WITHOUT not in told(r)["top"]
    r = run(False)                                              # nobody listened at all
    for key in ("proof", "guard"):
        r["stats"]["radio"][key]["heard_s"] = 0
    assert together.WITHOUT not in told(r)["top"]
    assert "listened on channel" not in told(r)["top"][0]


def test_places_alone_say_nothing_about_listening():
    got = together.arrange([block("find", lead="1 of the 2 devices of this scan has a place.")], {})
    assert got["top"] == got["limits"] == [] and len(got["blocks"]) == 1
    assert together.arrange([], {}) == {"top": [], "blocks": [], "limits": []}


def test_the_calm_blocks_are_folded_and_their_links_still_lead_there():
    page = both(run(True))[0]
    assert '<h3 id="radio-proof">' in page
    assert '<summary id="radio-jam">Jamming alarm: <span class="said">' in page
    assert page.count("What these checks cannot tell") == 1


@pytest.mark.parametrize("junk", [None, [], "x", 5, {}, 10 ** 400, [None, 3, {"key": []}],
                                  {"state": [], "level": {}, "heard_s": 10 ** 400}])
def test_damaged_records_cost_no_report(junk):
    for key in records(True):
        for text in both(run(True, **{key: junk})):
            assert "Radio" in text
    broken = {k: {n: junk for n in v} for k, v in records(True).items()}
    assert len(both(run(True, **broken))) == 2


def test_a_file_that_cannot_be_loaded_costs_only_its_own_block(monkeypatch):
    import importlib
    real = importlib.import_module

    def load(name, *rest):
        if name == "reporting.radio.jam":
            raise SyntaxError("half a file")
        return real(name, *rest)
    monkeypatch.setattr("importlib.import_module", load)
    got = {b["key"]: b for b in told(run(True))["blocks"]}
    assert "cannot be shown" in got["jam"]["lead"] and got["proof"]["rows"]


def test_names_from_the_air_stay_text():
    r = run(True)
    r["stats"]["radio"]["guard"]["net"] = EVIL
    r["stats"]["radio"]["reach"]["here"]["network"] = EVIL + "2"
    page, _markdown = both(r)
    assert "<img src=x" not in page and "&lt;img" in page
