# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The study of a recording: it finds what is there, and says nothing where nothing is. The air is
invented (``air_evening``), with senders that have a beginning and an end. How often it errs in
some hundred recordings stands in the notes of its making; here are a few of each kind."""
import json
import re
from statistics import fmean

import pytest

from core.radio import air_names, air_record, air_repeats, air_story, air_study
from core.radio.air_looks import Looks
from core.radio.air_study import compare, study
from tests.radio.air_evening import Sky, chance

CHECKED = "20270115-080000-4f3a"


def read_back(recording):
    """As the study gets it: through the check of everything that comes from a file."""
    out = air_record.checked(json.loads(json.dumps(recording)), CHECKED)
    assert len(out["rows"]) == len(recording["rows"])
    return out


def evening(seed, seconds=60, *more, **how):
    """An ordinary evening and ``more``: (what, *arguments)."""
    sky = Sky(seed, seconds).evening()
    for what, *args in more:
        options = args.pop() if args and isinstance(args[-1], dict) else {}
        getattr(sky, what)(*args, **options)
    return read_back(sky.recording(**how))


def words(s):
    return [s["sentence"], *s["more"], s["busy"]["calmest"]["words"],
            *(x["words"] for x in s["repeats"] + s["events"])]


def false_ones(s):
    return s["repeats"], s["events"], s["busy"]["calmest"]["channel"]


# ------------------------------------------------------------------- nothing where nothing is
@pytest.mark.parametrize("seed", range(6))
def test_pure_chance_repeats_nothing_changes_nothing_and_has_no_calmest_channel(seed):
    s = study(read_back(chance(seed)))
    assert false_ones(s) == ([], [], None)
    assert re.search("about alike|None of", s["busy"]["calmest"]["words"])


@pytest.mark.parametrize("seed", range(600, 606))
def test_an_ordinary_evening_is_called_one(seed):
    """Channels 1 and 11 follow the same law, so neither may be called the calmest."""
    s = study(evening(seed))
    assert false_ones(s) == ([], [], None)
    assert not {"oven", "steady", "hopping"} & {x["kind"] for x in s["names"]}
    assert "found nothing that comes back" in " ".join(s["more"])


def test_looks_that_beat_against_the_beacons_are_no_sender():
    """Beacons come every 102.4 ms and the box looks nearly as often, so they are met for some
    looks and then missed for some, on and on."""
    for seed in range(4):
        sky = Sky(seed, 60)
        sky.beacons(6)
        assert false_ones(study(read_back(sky.recording(hurry=.0005))))[:2] == ([], [])


# --------------------------------------------------------------------------- what is there is found
def test_an_oven_that_runs_for_a_minute():
    r = evening(11, 180, ("oven", 60, 120), close=(75, 87))
    s = study(r)
    (oven,) = [x for x in s["names"] if x["kind"] == "oven"]
    assert abs(oven["from_ms"] - 60_000) <= 3000 and abs(oven["to_ms"] - 120_000) <= 3000
    assert 2438 <= oven["lo"] <= 2446 and 2464 <= oven["hi"] <= 2474
    assert re.search(r"microwave oven ran for (5[789]|6[0-3]) seconds, around", s["sentence"])
    ups = [e for e in s["events"] if e["after"] > e["before"]]
    downs = [e for e in s["events"] if e["after"] < e["before"]]
    assert len(ups) == len(downs) == 1
    assert abs(ups[0]["ms"] - 60_000) <= 1000 and abs(downs[0]["ms"] - 120_000) <= 1000
    assert "busier" in ups[0]["words"] and ups[0]["words"].startswith(("1:00", "0:59", "1:01"))


def test_an_oven_that_was_named_while_it_was_recorded_is_taken_over():
    """The closer look was over before the recording began, so there is no whole sweep in it."""
    r = evening(12, 60, ("oven", 0, 40))
    without = study(r)
    assert not any(x["kind"] == "oven" for x in without["names"])
    r["names"] = [{"kind": "oven", "name": "Microwave oven", "short": "Microwave", "sure": "maybe",
                   "from_ms": 500, "to_ms": 52_000, "lo": 2442, "hi": 2468}]
    s = study(r)
    (oven,) = [x for x in s["names"] if x["kind"] == "oven"]
    assert oven["from_ms"] == 0 and abs(oven["to_ms"] - 40_000) <= 2000
    assert not any(x["kind"] == "unknown" and x["lo"] > 2435 for x in s["names"])
    assert s["sentence"].startswith("Maybe a microwave oven ran for ")


@pytest.mark.parametrize("every, seconds, lasts", [(1.28, 60, .12), (10.24, 120, .15),
                                                   (.5, 60, .06), (25.0, 600, .3)])
def test_a_sender_that_comes_back(every, seconds, lasts):
    s = study(evening(21, seconds, ("comes", every, lasts, 76, 80)))
    (r,) = s["repeats"]
    assert r["every_s"] == pytest.approx(every, rel=.005)
    assert 2475 <= r["lo"] <= 2477 and 2479 <= r["hi"] <= 2481
    assert r["met"] >= (.5 if lasts < .1 else .8) * r["rounds"]
    assert r["rounds"] >= .85 * seconds / every - 1
    assert f"every {every:g} seconds" in r["words"] or abs(r["every_s"] - every) > .004
    assert r["words"] in s["more"]


def test_something_too_short_for_most_looks_is_told_with_its_own_period_and_how_often_it_was_met():
    s = study(evening(22, 300, ("comes", 1.28, .03, 76, 80)))
    (r,) = s["repeats"]
    assert r["every_s"] == 1.28 and .15 < r["met"] / r["rounds"] < .6


def test_a_wobbling_or_a_random_sender_is_not_called_regular():
    for i, more in enumerate((("comes", 5.0, .2, 76, 80, {"wobble": 1.0}),
                              ("traffic", 13, 20, .3), ("traffic", 3, 60, .2))):
        assert study(evening(30 + i, 120, more))["repeats"] == []


def test_two_senders_with_their_own_beat():
    s = study(evening(24, 120, ("comes", 1.28, .12, 76, 80), ("comes", 7.0, .15, 48, 52)))
    assert sorted(round(r["every_s"], 1) for r in s["repeats"]) == [1.3, 7.0]


def test_a_download_on_channel_11():
    s = study(evening(41, 120, ("pack", 11, 30, 90, .7)))
    assert re.fullmatch(r"Wi-Fi channel 11 was busy in (59|60|61) of 120 seconds\.", s["sentence"])
    up, down = s["events"]
    assert abs(up["ms"] - 30_000) <= 1000 and abs(down["ms"] - 90_000) <= 1000
    assert 2453 <= up["lo"] <= 2455 and 2469 <= up["hi"] <= 2471
    row = next(w for w in s["busy"]["wifi"] if w["channel"] == 11)
    assert .2 < row["busy"] < .42 and row["worst"] > .6
    assert row["seconds"] == pytest.approx(.5, abs=.02)
    assert s["busy"]["calmest"]["channel"] == 1 and s["busy"]["calmest"]["clear"]
    assert s["busy"]["calmest"]["words"].startswith("Channel 1 was the calmest")
    assert any(x["name"] == "Wi-Fi, channel 11" and abs(x["from_ms"] - 30_000) < 3000
               for x in s["names"])


def test_bluetooth_music():
    s = study(evening(52, 120, ("music", 30)))
    x = next(x for x in s["names"] if x["kind"] == "hopping")
    assert abs(x["from_ms"] - 30_000) <= 7000 and x["to_ms"] >= 115_000
    assert s["sentence"].startswith("Bluetooth was in use, or something like it, for ")
    assert s["repeats"] == []


def test_the_whole_band_full_says_so_and_does_not_know_why():
    sky = Sky(61, 60).evening()
    for _ in range(3):
        sky._add(20, 25, 0, 83)
    s = study(read_back(sky.recording()))
    assert re.fullmatch(r"The whole band was busy for 2[4-7] seconds\. We cannot say why\.",
                        s["sentence"]) and s["level"] == "note"
    ((begin, end),) = s["full"]
    assert abs(begin - 20_000) <= 1000 and abs(end - 45_000) <= 1000


def test_two_full_times_do_not_run_into_each_other_nor_over_the_evening():
    sky = Sky(63, 120).evening()
    for begin, end in ((20, 40), (60, 90)):
        sky._add(begin, end - begin, 0, 83)
    _, full = air_names.timeline(r := read_back(sky.recording()), Looks(r))
    assert [(round(a / 5000) * 5, round(b / 5000) * 5) for a, b in full] == [(20, 40), (60, 90)]


def test_a_steady_signal():
    sky = Sky(62, 60).evening()
    sky._add(0, 60, 51, 53)
    s = study(read_back(sky.recording()))
    assert s["sentence"].startswith("A signal that never pauses was there the whole time, between")


# --------------------------------------------------------------------------- before and after
def test_a_router_that_was_moved_to_another_channel():
    before = Sky(71, 60)
    before.beacons(6), before.traffic(6, 40, 1, .6), before.calls(8)
    after = Sky(72, 60)
    after.beacons(11), after.traffic(11, 40, 1, .6), after.calls(8)
    c = compare(read_back(before.recording()), read_back(after.recording(own_channel=11)))
    assert c["sentence"] == ("Your Wi-Fi was on channel 6 in the first recording and on channel "
                             "11 in the second.")
    clear = {r["channel"]: r["after"] > r["before"] for r in c["wifi"] if r["clear"]}
    assert clear.get(6) is False and clear.get(11) is True and 1 not in clear
    assert any("busier in the second" in x and "channel 11" in x for x in c["more"])
    assert any("calmer in the second" in x and "channel 6" in x for x in c["more"])
    mhz = {m: (a, b, clear) for m, a, b, clear in c["mhz"]}
    assert mhz[2437][2] and mhz[2462][2] and not mhz[2410][2]


def test_two_recordings_of_the_same_evening_do_not_differ():
    for seed in range(80, 84):
        c = compare(evening(seed, 60), read_back(chance(seed)))     # any two can be compared
        assert set(c) == {"sentence", "more", "wifi", "mhz"}
        a, b = Sky(seed, 60), Sky(seed + 500, 60)
        for sky in (a, b):                     # the same law, other chances
            sky.beacons(6), sky.traffic(6, 12, .5, .4), sky.beacons(1, .3), sky.calls(9)
        c = compare(read_back(a.recording()), read_back(b.recording()))
        assert not any(r["clear"] for r in c["wifi"])
        assert c["sentence"].startswith("No Wi-Fi channel was clearly busier")


# --------------------------------------------------------------------------- the numbers
def test_busy_is_hits_by_looks_and_its_busiest_second():
    r = read_back({**chance(1), "rows": [
        [100 + 200 * i, "F" * 20 if i >= 45 else "0" * 20, "0" * 20] for i in range(50)],
        "seconds": 10})
    s = study(r)
    assert s["busy"]["mhz"][0] == [2401, .05, .5, .1] and len(s["busy"]["mhz"]) == 80
    assert s["busy"]["wifi"][5] == {"channel": 6, "busy": .05, "worst": .5, "seconds": .1}
    assert s["busy"]["calmest"] == {"channel": None, "clear": False, "words":
                                    "Too little was heard to say which channel was the calmest."}


def test_whole_sweeps_and_one_radio_count_as_what_they_are():
    whole = {**chance(1), "rows": [[1000 * i + 500, "A" * 40 + "0" * 40, None] for i in range(20)],
             "seconds": 20, "fast": 0}
    looks = Looks(read_back(whole))
    assert looks.total_share(20) == 1 and looks.total_share(60) == 0 and not looks.single
    s = study(read_back(whole))
    assert "about once a second: too few looks in all to find something" in s["more"][-1]


def test_who_used_the_air():
    seconds = [[i, [[0, 80, 90_000, 120_000, 0], [-1, 40, 9000, 90_000, 2]]] for i in range(60)]
    s = study(read_back({**evening(91), "air": {
        "channel": 6, "from_ms": 0, "to_ms": 60_000, "why": "", "points": 3,
        "senders": [{"key": "k", "name": "camera"}], "seconds": seconds}}))
    a = s["air"]
    assert (a["channel"], a["free"], a["others"], a["unknown_points"], a["untimed"]) == (
        6, .79, .09, 3, 120)
    assert a["own"] == [{"key": "k", "name": "camera", "share": .12, "frames": 4800}]
    told = next(x for x in s["more"] if "USB adapter" in x)
    assert told.startswith("Of the time on channel 6 the USB adapter counted 12 of 100 parts for "
                           "camera and 9 for others. In 79 nobody was heard.")
    assert "120 of 7200 frames" in told


def test_how_much_wifi_was_heard():
    fine = [[100 * i, 200 if i < 10 else 90, 38_000, int(i == 5)] for i in range(100)]
    s = study(read_back({**evening(92), "heard": fine}))
    assert s["wifi_heard"] == {"mean": 101, "most": 200, "kb_s": 38, "kicks": 1}
    s = study(read_back({**evening(92), "heard": [[5000, 80, None, None]]}))
    assert s["wifi_heard"] == {"mean": 80, "most": 80, "kb_s": None, "kicks": None}
    assert study(evening(92))["wifi_heard"] is None


@pytest.mark.parametrize("rows", [[], [[5, "0" * 20, "0" * 20]], [[5, "F" * 20, None]] * 3])
def test_a_recording_with_next_to_nothing_in_it(rows):
    s = study(read_back({**chance(1), "rows": rows, "pauses": [[0, 60_000, "x"]]}))
    assert s["sentence"] and false_ones(s) == ([], [], None)
    c = compare(read_back({**chance(1), "rows": rows}), read_back(chance(2)))
    assert c["sentence"].startswith("No Wi-Fi channel") and json.dumps(c)


def test_a_pause_is_no_event_and_no_beginning():
    sky = Sky(95, 120).evening()
    s = study(read_back(sky.recording(pauses=[(10 * i, 10 * i + 3) for i in range(1, 11)])))
    assert s["events"] == [] and s["repeats"] == []
    assert "but not for 30 of 120 seconds, and found nothing" in s["more"][-1]


def test_only_periods_that_the_looks_can_show_are_said_to_be_missing():
    s = study(read_back(Sky(4, 60).evening().recording(hurry=.45)))        # three looks a second
    assert .7 <= s["looked"]["shortest_s"] <= 1.3 and s["looked"]["longest_s"] == 11
    assert f"every {s['looked']['shortest_s']:g} to 11 seconds" in s["more"][-1]
    short = read_back({**(r := evening(5)), "seconds": 4, "rows": r["rows"][:35]})
    assert study(short)["sentence"] == \
        "Hardly anything strong was heard, but the recording is very short."


def test_a_name_never_reaches_over_a_time_in_which_nobody_listened():
    """Mostly nothing at its place, and it went back over the pause to the very beginning."""
    for seed in (6, 7, 8, 9):
        r = read_back(Sky(seed, 60).evening().recording(pauses=[(10, 40)]))
        assert not any(x["from_ms"] < 15_000 and x["to_ms"] > 39_000
                       for x in study(r)["names"])


def test_a_full_band_is_not_said_again_as_wifi():
    s = study(chance(1, 60, .95))
    assert s["sentence"].startswith("The whole band was busy the whole time.")
    assert not any(x.startswith(("Wi-Fi channel", "Your Wi-Fi")) for x in s["more"])


def test_a_bit_everywhere_is_told_with_its_amount_and_not_called_busy():
    r = chance(1, 60, .06)
    s = study(r)
    assert s["band"] == {"share": pytest.approx(.06, abs=.005), "own": False}
    assert s["sentence"] == ("Something was heard all over the band the whole time, in 6 of 100 "
                             "looks. We cannot say why.")
    jumps = {"kind": "hopping", "from_ms": 0, "to_ms": 60_000, "lo": 2402, "hi": 2480}
    assert air_story._all_over({**s, "names": [jumps]}, "x").endswith("It may have been Bluetooth.")


def test_when_the_box_itself_lit_the_band_it_says_so():
    r = read_back({**chance(1, 60, .3), "own": [[1000 * i, .3] for i in range(60)]})
    assert study(r)["sentence"] == ("The whole band was busy the whole time. This box itself was "
                                    "sending much then.")


# --------------------------------------------------------------------------- the words
def test_every_study_has_a_sentence_and_two_to_five_more_and_promises_nothing():
    several = [evening(1), evening(2, 120, ("oven", 30, 90), close=(40, 52)), chance(3),
               evening(4, 120, ("music", 10), ("comes", 1.28, .12, 76, 80), ("pack", 1, 5, 60, .6)),
               evening(5, 60, note="Ended early: a scan began.")]
    for r in several:
        s = study(read_back(r))
        assert 2 <= len(s["more"]) <= 5 and s["level"] in ("none", "note")
        json.dumps(s)
        for text in words(s):
            assert text.endswith(".") and "%" not in text and "  " not in text
            assert not re.search(r"\b(free|empty|clean|best|should|safe|dBm)\b|!", text), text
    assert s["more"][-1] == "Ended early: a scan began."


def test_the_beacons_of_the_own_network_do_not_end_when_nobody_loads_anything():
    sky = Sky(97, 120)
    sky.beacons(6, lasts=.004), sky.pack(6, 10, 40, .5)
    names, _ = air_names.timeline(r := read_back(sky.recording()), Looks(r))
    (x,) = [x for x in names if x["name"] == "Wi-Fi, channel 6"]
    assert x["from_ms"] <= 3000 and x["to_ms"] >= 117_000


def test_shuffled_looks_and_the_search_for_a_beat():
    looks = Looks(evening(21, 60, ("comes", 1.28, .12, 76, 80)))
    (found,) = air_repeats.find(looks)
    looks.single = [(ms, a, b) for (ms, _, _), (_, a, b) in zip(
        looks.single, sorted(looks.single, key=lambda x: hash(x[1:])))]
    assert found.score > 20 and air_repeats.find(looks) == []


def test_the_exact_chance_and_its_bound():
    exact = air_repeats._log_chance([.1] * 10, 10)
    assert exact == pytest.approx(10 * -2.302585, abs=1e-6)
    assert air_repeats._log_chance([.1] * 80, 20) <= air_repeats._log_chance([.1] * 81, 20) <= 0
    assert air_repeats._log_chance([.5], 2) == float("-inf")


def test_the_parts_of_a_second_add_up():
    r = evening(98, 30)
    looks = Looks(r)
    hits = sum(int(side, 16).bit_count() for _, *sides in r["rows"] for side in sides)
    assert sum(sum(x.hits) for x in looks.seconds.values()) == hits
    assert fmean(looks.total_share(n) for n in looks.heard) == pytest.approx(
        hits / (2 * len(r["rows"]) * 80), rel=1e-6)
    assert air_story.of_100(.123) == "12 of 100 looks"
