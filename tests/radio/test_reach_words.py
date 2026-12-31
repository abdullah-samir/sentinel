# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The sentences of the reach test: true for every walk, short enough for the panel, and never
more than was measured."""
from __future__ import annotations

import random
import re

import pytest

from core.radio import reach_words as W
from core.radio.words import signal_word

JUDGING = re.compile(r"\b(safe|good|bad|out of reach|metres?|percent|speed|nobody|all clear)\b|%")


def spots(*heard, **more):
    """-60: measured. None: nothing heard, for sure. "?": nothing heard, not sure. "scan": not
    measured."""
    out = []
    for n, x in enumerate(heard, 1):
        out.append({"n": n, "label": "", "at": 0, "signal": x if isinstance(x, int) else None,
                    "ap": "", "why": x if x in W.WHY else "", "sure": x is None, "big": None,
                    "big_on": False, **more})
    return out


def walk(*heard, outside=False, **more):
    return {"id": 1, "outside": outside, "began": 0, "end": 9, "network": "Lab-WiFi", "router": "",
            "points": [], "ear": "adapter", "open": False, "more": 0, "alone": False,
            "spots": spots(*heard), **more}


def test_the_word_of_a_strength_is_the_same_as_on_every_other_page():
    for dbm in range(-94, -19):
        shown = W.shown(spots(dbm)[0], False, True)
        assert shown["word"].lower() == signal_word(dbm) and 1 <= shown["bars"] <= 4
        assert shown["strength"] == (f"{dbm} dBm" if dbm >= -90 else "below -90 dBm")


@pytest.mark.parametrize("heard, finished, state, word, tone", [
    (None, True, "silent", "Nothing heard", "weak"), ("?", True, "silent", "Not sure", "weak"),
    ("?", False, "silent", "Nothing heard", "weak"),       # he may still walk back
    ("gone", True, "failed", "Not measured", "weak"), (-60, True, "heard", "Strong", "good"),
    (-70, True, "heard", "Fair", "plain"), (-80, True, "heard", "Weak", "weak")])
def test_three_kinds_of_answer_are_never_mixed(heard, finished, state, word, tone):
    shown = W.shown(spots(heard)[0], False, finished)
    assert (shown["state"], shown["word"], shown["tone"]) == (state, word, tone)
    assert bool(shown["why"]) == (state == "failed")


def test_a_spot_does_not_go_on_saying_that_a_scan_is_running():
    for why in W.PASSING:                      # the view says it, as long as it is so
        shown = W.shown(spots(why)[0], False, False)
        assert shown["why"] == "" and shown["about"] == W.WHY[why][0]


def test_outside_nothing_is_good_or_bad():
    for heard in (-40, -70, -85, None):
        assert W.shown(spots(heard)[0], True, True)["tone"] == "plain"
    test = walk(-40, -60, -70, outside=True)
    assert W.level(test) == "note" and W.headline(test) == "Heard at all 3 spots"


def test_what_only_the_big_antenna_heard_is_heard():
    spot = {**spots(None)[0], "big": -84, "big_on": True}
    shown = W.shown(spot, True, True)
    assert (shown["state"], shown["word"], shown["big"]) == ("heard", "Weak", "-84 dBm")
    assert shown["about"] == "only the big antenna" and shown["strength"] == ""
    assert W.shown({**spot, "big": None}, True, True)["big"] == "nothing"


@pytest.mark.parametrize("heard, headline, level", [
    ((-60, -80, None), "Weak at 2 of 3 spots", "note"),
    ((-60, -70), "Fair at 1 of 2 spots", "note"),
    ((-60, -45), "Strong at both spots", "good"),
    ((-60, -45, -52), "Strong at all 3 spots", "good"),
    ((-60, -61, -62), "Strong at all 3 spots", "note"),    # was the box carried at all?
    ((-60,), "Strong at 1 spot", "good"),
    ((-60, "?"), "Strong at 1 of 2 spots", "note"),
    ((-59, "router", "router", "router", -60), "Strong at 2 of 5 spots", "note"),
    ((-60, "scan"), "Strong at 1 of 2 spots", "note")])    # nobody listened at the second one
def test_the_headline_counts_every_spot(heard, headline, level):
    assert (W.headline(walk(*heard)), W.level(walk(*heard))) == (headline, level)


@pytest.mark.parametrize("heard, sentence", [
    ((-40, -80, -82), "Spot 3 is weak. Measure one or two spots on the way there"),
    ((-60, -45), "The signal is strong enough for calls"),
    ((-40, -63, -80), "From spot 2 to spot 3 it falls from strong to weak"),
    ((-40, -63, None), "it falls from strong to nothing"),
    ((-60, -61, -62), "All spots are alike. Did you carry the box?"),
    ((-60, "?", "?"), "Nothing was heard at spot 2, and nothing after it."),
    ((-60,), "One spot only."), ((-72, -90), "Begin beside the router next time.")])
def test_one_piece_of_advice(heard, sentence):
    assert sentence in W.advice(walk(*heard))


def test_the_small_print_says_what_is_missing():
    notes = " ".join(W.notes(walk(-60, "scan", "gone", "gone", "?", alone=True, more=2)))
    for words in ("Spot 5 is not sure", "Spot 2 was not measured: a scan had started.",
                  "Spots 3 and 4 were not measured", "only at 2.4 GHz", "2 more access points",
                  "ended by itself", "a busy channel can still be slow"):
        assert words in notes
    assert notes.startswith("2 more access points")        # it can turn the advice round
    many = W.notes(walk(-60, *["scan"] * 6))
    assert many[0].startswith("Spots 2, 3, 4, 5 and more were not measured")
    assert "own Wi-Fi connection" in W.notes(walk(-60, ear="link"))[0]
    assert not any("big antenna" in n for n in W.notes(walk(-60)))


def test_ready_names_begin_with_those_of_the_last_walk():
    names = W.names(["Hall", "", "Kitchen", "Room 1"], ["Kitchen", "Kitchen 2", "Room 1"], False)
    assert names[:2] == ["Hall", "Living room"] and len(names) <= 24
    assert "Kitchen 3" in names and "Kitchen" not in names and "Room 1 2" not in names
    assert W.names([], [], True)[0] == "Front door"
    assert W.names(["Hall"], ["Study"], False, ["Study", "Hall", "Kitchen"]) == ["Hall", "Kitchen", "Study 2"]


def test_every_invented_walk_gets_true_and_short_sentences():
    r = random.Random(3)
    for _ in range(1500):
        outside, listens = r.random() < .4, r.random() < .5
        heard = [r.choice([*W.WHY, None, "?"]) if r.random() < .35 else r.randint(-96, -40)
                 for _ in range(r.randint(1, 12))]
        test = walk(*heard, outside=outside, ear=r.choice(["adapter", "link"]),
                    open=r.random() < .1, more=r.choice([0, 1, 4]))
        for s in test["spots"]:
            s["big_on"] = outside and listens and not s["why"]
            s["big"] = r.randint(-95, -40) if s["big_on"] and r.random() < .6 else None
        if all(W.state(s) != "heard" for s in test["spots"]):
            continue
        f = W.finished(test)
        text = " ".join([f["headline"], f["advice"], *f["notes"]])
        assert len(f["headline"]) <= 34 and f["level"] in ("good", "note")
        assert all(len(s["about"]) <= 21 for s in f["spots"])
        assert not re.search(r"\b1 spots|\bat 0 |spot 0\b", text)
        assert all(1 <= int(n) <= len(heard) for n in re.findall(r"\bspot (\d+)", text))
        assert not JUDGING.search(text.lower()), text


def test_every_reason_fits_on_the_card():
    for about, what_to_do, later in W.WHY.values():
        assert len(about) <= 21 and what_to_do.endswith((".", "?")) and not later.endswith(".")
    listening = W.listening(3, "Attic")
    assert set(listening) == set(W.shown(spots(-60)[0], False, False))
