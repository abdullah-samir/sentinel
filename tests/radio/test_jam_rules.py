# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The rules of the jamming alarm at their borders, its signs, its file and its words."""
import json

import pytest

from core.radio import band, jam_book, jam_rules as rules, jam_signs, jam_words as W
from core.radio.jam_rules import Energy, Look, Usual, Watch
from tests.radio import simboard as sim

USUAL = Usual(frames=50.0, own=.9, energy=.1, steady=1)
FULL = Energy(.95, 17)


def look(**known) -> Look:
    return Look(**known)


def sweep(passes=12, share=(.0, .0), covered=range(2401, 2481), ok=(True, True), inside=None):
    """A sweep in which the two radios meet energy in these shares of the passes."""
    return band.Sweep(passes, "r", tuple(covered), tuple(
        band.Module(i, "", ok[i], {mhz: share[i] for mhz in inside or covered}) for i in (0, 1)))


# --- is Wi-Fi heard? ---------------------------------------------------------------------
@pytest.mark.parametrize("known, expected", [
    ({"own": .26, "weaker": .29}, "lost"), ({"own": .26, "weaker": .31}, "router"),
    ({"own": .26, "weaker": .1, "frames": 15.1}, "router"),       # the devices go on
    ({"own": .26, "weaker": .1, "frames": 14.9}, "lost"),
    ({"own": .26}, "lost"), ({"own": .28}, "worse"), ({"own": .62}, "worse"),
    ({"own": .64}, "fine"), ({"weaker": .29}, "lost"), ({"weaker": .31}, "fine"),
    ({"frames": 14.9}, "lost"), ({"frames": 15.1}, "fine"), ({}, None),
    ({"own": .95, "weaker": .1, "frames": 1.0}, "fine")])
def test_what_is_heard_against_the_usual(known, expected):
    assert rules.hearing(look(**known), USUAL) == expected


def test_a_router_far_away_or_too_few_frames_say_nothing():
    far = Usual(frames=4.9, own=.49)
    assert rules.hearing(look(own=0.0, frames=0.0), far) is None
    assert rules.hearing(look(own=0.0, weaker=.9, frames=0.0), far) == "fine"
    assert rules.hearing(look(own=0.0, frames=0.0), Usual()) is None


# --- is there a cause? -------------------------------------------------------------------
def test_strong_is_most_of_what_was_free_or_two_more_slices():
    assert rules.strong(Energy(.641, 0), USUAL) and not rules.strong(Energy(.639, 0), USUAL)
    assert rules.strong(Energy(.2, 3), USUAL) and not rules.strong(Energy(.2, 2), USUAL)
    assert not rules.strong(None, USUAL) and not rules.strong(FULL, Usual())
    assert not rules.strong(Energy(1.0, 17), Usual(energy=.91))     # no witness any more


@pytest.mark.parametrize("said, expected", [
    ((.5, 8.0, 0.0), True), ((.49, 30.0, .5), False), ((.7, 7.9, .5), False),
    ((.8, 1.0, .9), True), ((.79, 1.0, .95), False)])
def test_reservations_are_too_long_or_leave_nothing_else(said, expected):
    assert rules.much(said) is expected


def test_reserved_is_not_known_when_the_board_did_not_say_it():
    assert rules.reserved(5000, None, 1, 2, 3) is None
    assert rules.reserved(5000, 0, 0, 0, 0) == (0.0, 0.0, 0.0)
    assert rules.reserved(5000, 10 ** 9, 0, 1, 1)[0] == 1.0


LOST = {"own": 0.0, "weaker": 0.0}


@pytest.mark.parametrize("known, expected", [
    ({**LOST, "energy": FULL}, "strong"), (LOST, "unclear"), ({"energy": FULL}, "clear"),
    ({**LOST, "energy": FULL, "link": True}, "clear"),
    ({**LOST, "energy": FULL, "link": False}, "strong"),
    ({"own": 0.0, "weaker": 1.0, "energy": FULL}, "router_off"),
    ({"own": .4, "energy": FULL}, "clear"),                       # half lost: an oven
    ({"own": .4, "reserved": (.9, 30.0, .9)}, "reserved"),
    ({"own": .4, "reserved": (.9, 1.0, .95)}, "clear"),
    ({**LOST, "reserved": (.9, 1.0, .95), "energy": FULL}, "reserved"),
    ({"own": .9, "reserved": (.9, 30.0, .9)}, "clear")])
def test_an_alarm_needs_silence_and_a_cause(known, expected):
    assert rules.judge(look(**known), USUAL) == expected


# --- over time ---------------------------------------------------------------------------
def turns(watch, *verdicts, at=0.0):
    return [watch.turn(at + 10 * i, v) for i, v in enumerate(verdicts)]


def test_three_bad_looks_of_six_begin_it_and_six_good_ones_end_it():
    w = Watch()
    assert turns(w, "unclear", "clear", "clear", "strong", "clear", "clear") == [""] * 6
    assert w.now == "clear" and w.suspicious
    assert turns(w, "strong", "strong", "strong", at=60) == ["", "begins", "changes"]
    assert w.now == "strong" and w.since == 50
    assert turns(w, *["clear"] * 6, at=80) == [""] * 5 + ["ends"]
    assert w.now == "clear" and not w.suspicious


def test_strong_signals_need_three_looks_in_a_row_and_stay_until_the_end():
    w = Watch()
    assert turns(w, "strong", "strong", "router_off") == ["", "", "begins"]
    assert w.now == "unclear"
    assert turns(w, "strong", "strong", "unclear", "strong") == [""] * 4     # one was calm
    assert w.turn(200, "unclear", measured=False) == ""     # nobody looked at the band
    assert turns(w, "strong", "strong") == ["", "changes"] and w.now == "strong"
    assert turns(w, "reserved", "reserved", "unclear") == [""] * 3 and w.now == "strong"


def test_a_reserved_channel_needs_two_looks():
    w = Watch()
    assert turns(w, "unclear", "unclear", "reserved", "reserved") == ["", "", "begins", "changes"]
    assert w.now == "reserved"


def test_twelve_looks_an_hour_and_then_enough_for_a_proof_now_and_then():
    times = []
    for now in range(0, 7200, 10):
        if rules.may_look(times, now):
            times.append(now)
    first, second = ([t for t in times if a <= t < a + 3600] for a in (0, 3600))
    assert first[:12] == list(range(0, 120, 10))
    assert len(first) <= 36 and len(second) <= 36
    assert all(b - a >= 440 for a, b in zip(first[12:], first[15:]))
    assert first[14] - first[12] <= 20


# --- the small radios --------------------------------------------------------------------
def test_one_look_needs_36_passes_of_the_last_seconds():
    three = [(0.0, sweep()), (1.0, sweep()), (2.0, sweep())]
    assert len(rules.newest(three, 10.0)) == 3 and rules.newest(three[:2], 10.0) == []
    assert rules.newest(three, 15.5) == []                 # the first is too old by now
    assert len(rules.newest([*three, (3.0, sweep(50))], 10.0)) == 1


def test_the_calmer_radio_counts_and_longer_sweeps_count_more():
    assert rules.energy([sweep(share=(1.0, 0.0))], 6) == Energy(0.0, 0)
    assert rules.energy([sweep(12, (1.0, 1.0)), sweep(36, (0.0, 0.0))], 6) == Energy(.25, 0)
    narrow = rules.energy([sweep(share=(1.0, .95), inside=range(2435, 2438))], 6)
    assert narrow.steady == 3 and narrow.share < .2


def test_what_was_not_listened_to_is_not_measured():
    assert rules.energy([sweep(ok=(True, False))], 6) is None
    assert rules.energy([sweep(covered=range(2401, 2440))], 6) is None
    assert rules.energy([sweep(covered=range(2401, 2481))], 14) is None
    assert rules.energy([], 6) is None


# --- what is usual -----------------------------------------------------------------------
def test_a_row_is_the_lowest_twentieth_and_leaves_out_a_far_router():
    assert rules.row_of([(50.0, .9)] * 29) is None
    row = rules.row_of([(5.0, .2)] * 19 + [(40.0, .9)] * 341)
    assert row == {"n": 360, "frames": 5.0, "own": .9}
    assert rules.row_of([(5.0, .2)] * 18 + [(40.0, .9)] * 342)["frames"] == 40.0
    assert rules.row_of([(40.0, .4)] * 200 + [(40.0, .9)] * 160)["own"] is None
    assert rules.row_of([(None, None)] * 40) == {"n": 40, "frames": None, "own": None}


def test_the_usual_is_the_quietest_hour_but_for_one_in_twenty():
    hours = [{"n": 360, "frames": f, "own": .9} for f in (3.0, *[40.0] * 19)]
    assert rules.usual(hours, []).frames == 40.0 and rules.usual(hours[:19], []).frames == 3.0
    assert rules.usual([], [FULL]).energy is None                      # one look is not enough
    assert rules.usual([], [Energy(.1, 0), Energy(.3, 2)]) == Usual(None, None, .3, 2)


def test_the_other_networks_against_the_minutes_before():
    o = rules.Others()
    near, far = "00:00:5E:00:53:A1", "00:00:5E:00:53:B1"
    usual = {near: (97, -45), far: (90, -80)}
    for _ in range(3):
        weaker = o.turn(usual, -60, True)
    assert weaker == 1.0
    assert o.turn({near: (97, -45)}, -60, False) == 0.0     # the strong one says nothing
    assert o.turn({near: (97, -45)}, -60, False, full=True) is None     # there was no room
    assert o.turn({near: (97, -45)}, None, False) == pytest.approx(97 / 187)


def test_only_a_thousand_networks_do_not_grow_the_memory():
    o = rules.Others()
    for i in range(1000):
        o.turn({f"02:00:00:00:{i >> 8:02X}:{i & 255:02X}": (90, -70)}, None, True)
    assert len(o.before) <= rules.OTHERS_MAX


def test_the_connection_works_when_four_of_five_readings_are_young():
    assert rules.works([20, 300, 100, 5, 99999]) and rules.works([20] * 5)
    assert rules.works([20, 301, 100, 5, 99999]) is False
    assert rules.works([20, 20, 20, 20]) is None and rules.works([None] * 5) is None


def test_frames_a_second_go_by_the_clock_of_the_board():
    def beat(up, seen):
        return {"t": "heartbeat", "uptime_ms": up, "frames_seen": seen}
    assert rules.frames_per_s(beat(5000, 100), beat(10000, 400)) == 60.0
    for then, now in ((beat(5000, 100), beat(5000, 400)), (beat(5000, 400), beat(10000, 1)),
                      (beat(5000, 1), beat(60000, 9)), ({}, beat(5000, 1)),
                      (beat("5000", 1), beat(10000, 9)), (beat(5000, 1), beat(None, True))):
        assert rules.frames_per_s(then, now) is None


# --- the signs ---------------------------------------------------------------------------
def by_key(*args, **kw):
    return {s["key"]: s for s in jam_signs.make(*args, **kw)}


def test_signs_without_anything_to_compare_have_no_word():
    signs = by_key(look(frames=62.4, own=.97, reserved=(.031, 2.0, .1)), USUAL, FULL, 6, False)
    assert [s["value"] for s in signs.values()] == ["62/s", "97%", "95%", "3%"]
    assert {s["word"] for s in signs.values()} == {s["usual"] for s in signs.values()} == {""}
    assert not any(s["bad"] for s in signs.values())
    assert jam_signs.make(look(), USUAL, None, 6, True) == []


@pytest.mark.parametrize("own, frames, words", [
    (.63, 15.0, ("usual", "usual")), (.62, 14.9, ("half", "little")),
    (.26, 5.0, ("badly", "little")), (.04, 4.9, ("none", "none"))])
def test_the_words_for_what_is_heard(own, frames, words):
    signs = by_key(look(own=own, frames=frames), USUAL, None, 6, True)
    assert (signs["router"]["word"], signs["heard"]["word"]) == words
    assert signs["router"]["bad"] is (words[0] != "usual")
    assert signs["router"]["usual"] == "Under 63% is unusual."
    assert signs["heard"]["usual"] == "Under 15 is unusual."


def test_strong_signals_count_only_when_wifi_is_gone():
    alone = by_key(look(own=.9), USUAL, FULL, 6, True)["strong"]
    assert (alone["word"], alone["bad"], alone["about"]) == ("many", False, W.ALONE)
    both = by_key(look(**LOST), USUAL, FULL, 6, True)["strong"]
    assert both["bad"] and both["about"] != W.ALONE and "channel 6" in both["about"]
    narrow = by_key(look(**LOST), USUAL, Energy(.2, 4), 6, True)["strong"]
    assert narrow["value"] == "4 MHz" and narrow["usual"] == "3 MHz or more is unusual."


def test_numbers_have_no_decimals_and_an_end():
    one = by_key(look(frames=1.2), USUAL, None, 6, True)["heard"]
    assert one["text"] == "1 message a second on channel 6, of all networks."
    signs = by_key(look(frames=123456.7, own=1.7, reserved=(.555, 9.0, .1)), USUAL, None, 6, True)
    assert [s["value"] for s in signs.values()] == ["999+/s", "100%", "56%"]
    assert signs["reserved"]["bad"] and signs["reserved"]["about"] == W.ALONE


def test_the_summary_counts_what_is_unusual():
    assert W.summary(["usual"] * 2) == "2 signs, all usual"
    assert W.summary(["many", "usual", "", "usual"]) == "1 of 4 signs is unusual"
    assert W.summary(["none", "usual", "many", "usual"]) == "2 of 4 signs are unusual"
    assert W.summary(["", ""]) == "2 signs, not compared yet" and W.summary([]) == ""
    assert W.summary(["usual", "", "usual"]) == "2 of 3 signs are usual"


# --- the file ----------------------------------------------------------------------------
def spell(**more) -> dict:
    return {"from": 100.0, "to": 160.0, "verdict": "strong", "cut": False, "told": True,
            "over": True, "scan": False, "signs": [], **more}


def test_a_damaged_file_is_an_empty_one():
    for raw in (None, [], "x", {}, {"v": 2, "places": {}}, {"v": 1, "places": 3, "spells": {}}):
        assert jam_book.clean(raw) == jam_book.empty()


def test_a_damaged_row_or_spell_costs_only_itself():
    row = {"n": 360, "frames": 45.0, "own": .9, "peak": [.1, .2, 3.0]}
    place = {"at": 5, "calm": [[.1, 0], [2, 0], "x", [.2, 3.5], [.3, 2]], "rows": [
        row, {**row, "n": 0}, {**row, "n": 10 ** 9}, {**row, "own": 1.2}, {**row, "frames": "9"},
        {**row, "frames": -1}, {**row, "own": None}, 7, None, {**row, "peak": "x"}]}
    spells = [spell(), spell(verdict="clear"), spell(to=50.0), spell(to="x"), 5, spell(to=None),
              spell(**{"from": float("inf")}), spell(**{"from": 1e12, "to": 2e12}), spell(signs=[{"key": "x"}, {"key": "heard",
                                                                           "text": "a\nb"}])]
    raw = json.loads(json.dumps({"v": 1, "at": 9, "spells": spells, "places": {
        f"{sim.ROUTER}/6": place, "somewhere/6": place, f"{sim.ROUTER}/99": place, "-/6": 4}}))
    book = jam_book.clean(raw)
    assert list(book["places"]) == [f"{sim.ROUTER}/6"]
    kept = book["places"][f"{sim.ROUTER}/6"]
    assert [r["own"] for r in kept["rows"]] == [.9, None, .9]
    assert kept["rows"][2]["peak"] == [0, 0, 0] and kept["calm"] == [[.1, 0], [.3, 2]]
    assert [s["to"] for s in book["spells"]] == [160.0, None, 160.0]
    assert book["spells"][2]["signs"] == [{"key": "heard", "text": "a b", "usual": ""}]
    assert jam_book.clean(json.loads(json.dumps(book))) == book


def test_the_order_in_which_they_happened_is_kept():
    """The clock was set back between the two."""
    raw = {"v": 1, "at": 9, "places": {},
           "spells": [spell(), spell(**{"from": 50.0, "to": 60.0})]}
    assert [s["from"] for s in jam_book.clean(raw)["spells"]] == [100.0, 50.0]


def test_only_so_much_is_kept():
    places = {f"00:00:5E:00:53:{i:02X}/6": {"at": float(i), "rows": [
        {"n": 360, "frames": 1.0, "own": None}] * 200, "calm": [[.1, 0]] * 20}
        for i in range(9)}
    book = jam_book.clean({"v": 1, "at": 1, "places": places,
                           "spells": [spell(**{"from": float(i)}) for i in range(80)]})
    assert len(book["spells"]) == 50 and book["spells"][-1]["from"] == 79.0
    assert [p["at"] for p in book["places"].values()] == [8.0, 7.0, 6.0, 5.0, 4.0, 3.0]
    assert {(len(p["rows"]), len(p["calm"])) for p in book["places"].values()} == {(168, 8)}
    here = {"at": 0.0, "rows": [], "calm": []}
    book["places"]["-/6"] = here
    assert jam_book.trim(book, "-/6")["places"]["-/6"] is here         # where we are stays


# --- the words ---------------------------------------------------------------------------
def test_every_word_fits_and_nobody_is_accused():
    words = json.dumps([W.STATES, W.TODO, W.SIGNS, W.VALUE, W.USUAL, W.ANSWERS, W.FINDING,
                        W.REPORT, W.NOTES, W.LIMITS, W.ALONE, W.NO_ADDITION, W.TOO_FAR]).lower()
    for bad in ("jammer", "jammed", "attacker", "safe", "all clear", "neighbour", "!"):
        assert bad not in words
    for _state, _level, headline, why in W.STATES.values():
        text = headline.format(n=5, need=6, own=11, ch=6, day="today 14:02")
        assert len(text) <= 34 and why
