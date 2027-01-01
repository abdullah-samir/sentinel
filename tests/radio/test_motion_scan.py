# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The mathematics of the movement radar, on the only real recording and on invented ones: calm
is a score of about 5 to 20, movement 40 and more. They show that the rules do what they say, not how often the radar
is right in a real room. At the end: it makes way for a scan, and has no part in one."""
from __future__ import annotations

import random
from pathlib import Path
from statistics import median

import pytest

from core import readiness, registry
from core.config import Config
from core.radio import motion_math as maths
from core.radio.motion_math import FIT_S, KNOWN_FROM, Fit, Hour, Judge, Seconds, second
from core.radio.part_motion import MotionPart, _hour
from core.workflows import load_workflows
from reporting import radio
from tests.radio.helpers import Lab, sim


def lines(rng, seconds, moving=False, lost=0.0):
    """What the board says in so many seconds: ``(at, score, samples, dBm)``, four a second,
    with this share of the 20 samples lost."""
    for i in range(4 * seconds):
        n = sum(rng.random() >= lost for _ in range(5))
        yield i / 4, rng.randint(40, 120) if moving else rng.randint(5, 20), n, \
            -53 if n else None


def values(recording):
    """The seconds of a recording, as (value, dBm)."""
    seconds, out = Seconds(), []
    for line in recording:
        out += seconds.line(*line)
    return [(value, rssi) for _at, value, rssi in out + seconds.until(int(line[0]) + 1)]


def answers(judge, seconds, limit=20):
    return [judge.second(value, limit) for value in seconds]


def radar(seconds):
    """A whole run as the feature has it: ``(answers, limits, fit)``."""
    fit, judge, told, limits = Fit(), Judge(), [], []
    for value in seconds:
        limits.append(fit.limit)
        told.append(judge.second(value, fit.limit))
        fit.second(value)
    return told, limits, fit


def pieces(rng, real, seconds, times=1.0):
    """As long as asked for, out of pieces of eight seconds of a real recording."""
    out = []
    while len(out) < seconds:
        at = rng.randrange(len(real) - 7)
        out += [times * value for value in real[at:at + 8]]
    return out[:seconds]


# --- one second --------------------------------------------------------------------------
@pytest.mark.parametrize("samples, value", [
    ((0, 0, 0, 0), None), ((2, 2, 2, 1), None), ((2, 2, 2, 2), 12), ((8, 0, 0, 0), 12)])
def test_a_second_counts_from_eight_samples_on(samples, value):
    assert second([(12, n, -53) for n in samples])[0] == value


def test_a_score_of_zero_is_a_value_and_no_sample_is_none():
    assert second([(0, 5, -53)] * 4) == (0, -53)
    assert second([]) == (None, None)
    assert second([(900, 0, None)] * 900) == (None, None)      # a score without samples


def test_a_line_without_samples_does_not_pull_the_value_down():
    assert second([(0, 0, None), (50, 5, -60), (60, 5, -62), (70, 5, -61)]) == (60, -61)


def test_a_second_without_a_strength_still_has_a_value():
    assert second([(12, 5, None)] * 4) == (12, None)


# --- lines become seconds ----------------------------------------------------------------
def test_every_second_is_told_once_and_only_when_it_is_over():
    seconds = Seconds()
    assert [seconds.line(100 + i / 4, 12, 5, -53) for i in range(4)] == [[]] * 4
    assert seconds.until(100.9) == []
    assert seconds.line(101.0, 80, 5, -53) == [(100, 12, -53)]
    assert seconds.until(101.5) == [] and seconds.until(102.1) == [(101, None, None)]


def test_silence_is_not_measured_and_never_calm():
    seconds = Seconds()
    seconds.line(100.0, 12, 20, -53)
    assert seconds.until(104.0) == [(100, 12, -53)] + [(at, None, None) for at in (101, 102, 103)]


def test_a_very_long_hole_is_cut_short_and_it_goes_on_after_it():
    seconds = Seconds()
    seconds.until(100.0)
    hole = seconds.until(9_000_000.0)
    assert len(hole) == 60 and all(value is None for _at, value, _rssi in hole)
    seconds.line(9_000_000.2, 12, 20, -53)
    assert seconds.until(9_000_001.0) == [(9_000_000, 12, -53)]


def test_time_that_goes_back_starts_anew():
    seconds = Seconds()
    seconds.line(100.0, 90, 20, -53)
    assert seconds.line(50.0, 12, 20, -53) == []
    assert seconds.until(51.0) == [(50, 12, -53)]              # without the old line


# --- the limit fits itself ------------------------------------------------------------------
# What the real board said on 26 December 2026, second by second: somebody was about for half a
# minute, then it was calm.
ABOUT = [10, 16, 30, 50, 22, 31, 26, 89, 76, 73, 56, 24, 102, 97, 56, 54, 69, 70, 37, 25, 30, 34,
         22, 44, 22, 31, 50, 26, 15, 18, 38]
CALM = [10, 9, 12, 5, 3, 7, 9, 8, 10, 9, 9, 12, 9, 8, 2, 8, 9, 2, 10, 2, 18, 13, 8, 9, 12, 9, 6, 3,
        8, 8, 4, 6, 4, 6, 7, 8, 0, 8, 10, 11, 10, 8, 5, 6, 7, 6, 7, 4, 10, 8, 7, 8, 4, 7, 6, 10, 9,
        6, 3, 0, 0, 7, 6, 7, 6, 2, 2, 5]


def test_it_answers_at_once_on_the_real_two_minutes():
    told, limits, fit = radar([None, *ABOUT, *CALM])
    assert told[:4] == [None, None, False, False]              # two quiet seconds, and one higher
    assert told[4:36] == [True] * 32                           # from the first step to the last
    assert set(told[36:]) == {False}
    assert limits[0] == 28 and 18 <= fit.limit <= 30 and fit.known


def test_a_very_quiet_place_gets_a_low_limit_quickly_and_never_one_below_18():
    _, limits, fit = radar([0, 2, 1, 0, 8, 3] * 20)
    assert limits[19] == 28 and limits[40] < 22 and fit.limit <= 20
    assert radar([0] * 600)[2].limit == 18


def test_the_calm_seconds_need_not_be_in_a_row():
    seconds = pieces(random.Random(1), ABOUT, 400)
    seconds[::3] = [1] * len(seconds[::3])                     # one of three
    _, _, fit = radar(seconds)
    assert fit.limit == 20 and fit.known


@pytest.mark.parametrize("times", [.5, 1, 2])
def test_somebody_who_walks_about_all_the_time_never_becomes_calm(times):
    for seed in range(5):
        told, limits, fit = radar(pieces(random.Random(seed), ABOUT, 3600, times))
        assert max(limits) <= 40 and limits[-1] >= 28
        assert sum(x is True for x in told[-600:]) > (300 if times < 1 else 590), times


def test_the_limit_rises_slowly_in_a_noisy_place_and_not_above_40():
    seconds = pieces(random.Random(2), CALM, 300) + [35, 33, 37, 34, 36] * 200
    _, limits, fit = radar(seconds)
    assert max(limits[:480]) <= 30                             # minutes, not seconds
    assert max(b - a for a, b in zip(limits, limits[1:])) <= .11 and fit.limit == 40


def test_what_was_not_measured_changes_no_limit():
    fit = Fit()
    for _ in range(600):
        fit.second(None)
    assert fit.limit == 28 and not fit.known and fit.rssi is None


def test_it_knows_the_place_after_a_calm_minute_and_not_while_somebody_walks():
    assert not radar(CALM[:59])[2].known and radar(CALM[:60])[2].known
    assert not radar(ABOUT * 20)[2].known


def test_the_usual_strength_is_the_middle_of_the_last_minutes_and_follows_each_second():
    """It is asked for many times between two seconds, so it is worked out once for each of them."""
    fit, all_ = Fit(), []
    for n in range(500):
        rssi = None if n % 9 == 0 else -50 - n % 7 - (20 if n > 250 else 0)
        fit.second(5, rssi)
        all_ = [*all_, rssi][-FIT_S:]
        heard = sorted(x for x in all_ if x is not None)
        assert fit.rssi == fit.rssi == (int(median(heard)) if len(heard) >= KNOWN_FROM else None), n
        fit.second(None, -90)                              # a second that was not measured is none
    assert fit.rssi < -60


def test_the_usual_strength_is_the_middle_of_the_last_minutes():
    fit = Fit()
    for rssi in [-50, -53, None, -80, -53, -52] * 12:
        fit.second(10, rssi)
    assert fit.rssi == -53


# --- quiet, movement, cannot tell --------------------------------------------------------
def test_movement_needs_two_seconds_in_a_row_or_one_far_above_the_limit():
    assert answers(Judge(), [10, 10, 30, 20, 30, 30]) == [None] + [False] * 4 + [True]
    assert answers(Judge(), [10, 10, 31]) == [None, False, True]   # on the limit is not above it


def test_among_many_lines_one_second_is_never_enough():
    judge = maths.Judge()
    assert [judge.second(v, 1.0, at_once=False) for v in (.2, .2, 9.0, .2, 9.0, 9.0)] == [
        None, False, False, False, False, True]


def test_the_first_quiet_needs_two_seconds_and_a_later_one_five():
    assert answers(Judge(), [10, 10]) == [None, False]
    assert answers(Judge(), [30, 30, 10, 10, 10, 10, 30] + [10] * 5) == \
        [None] + [True] * 10 + [False]


def test_a_second_that_was_not_measured_breaks_both_rows():
    assert answers(Judge(), [None, 10, None, 10, 10]) == [None] * 4 + [False]
    assert answers(Judge(), [10, 10, 30, None, 30]) == [None] + [False] * 4


@pytest.mark.parametrize("before, answer", [([30] * 3, True), ([10] * 10, False)])
def test_a_short_hole_keeps_the_answer_and_a_longer_one_ends_it(before, answer):
    judge = Judge()
    answers(judge, before)
    assert answers(judge, [None, None]) == [answer] * 2
    assert answers(judge, [None, 10, 10, 90, 90]) == [None] * 5


@pytest.mark.parametrize("before, answer", [([30] * 3, True), ([10] * 10, False), ([], None)])
def test_after_a_restart_of_the_board_the_first_measured_second_brings_the_answer_back(before, answer):
    judge = Judge()
    answers(judge, before)
    for _ in range(3):                                         # one restart after another
        judge.again()
        assert judge.moving is None and answers(judge, [None] * 9) == [None] * 9
    assert answers(judge, [30 if answer else 10]) == [answer]
    assert answers(judge, [None] * 3)[-1] is None              # from now on a hole is a hole


def test_after_a_restart_what_is_measured_counts_and_not_the_old_answer():
    judge = Judge()
    answers(judge, [30] * 5)
    judge.again()
    assert answers(judge, [None, None, 10, 10, 10, 10, 10]) == [None] * 2 + [True] * 4 + [False]
    judge.again()
    judge.sees()                                               # the signal chain is sure
    assert answers(judge, [None, 30]) == [True] * 2


@pytest.mark.parametrize("seconds", [[None, None, 10], [None, None, 90], [90, 90, None]])
def test_an_answer_does_not_live_on_among_regular_holes(seconds):
    judge = Judge()
    answers(judge, [10] * 10)
    assert answers(judge, seconds * 20)[-30:] == [None] * 30


def test_how_much_moves():
    def much(seconds):
        judge = Judge()
        answers(judge, seconds)
        return judge.much
    assert not much([10] * 5) and not much([10, 25, 25]) and much([10, 25, 36])
    assert much([90, 30, 30, 30, 30]) and not much([90] + [30] * 5)
    assert not much([90] * 3 + [10] * 5)                       # quiet is not much


def test_four_high_lines_in_one_second_are_one_observation():
    """The board looks back over a whole second."""
    recording = [(at / 4, 25 if at // 4 == 12 else 10, 5, -53) for at in range(4 * 30)]
    assert set(answers(Judge(), [v for v, _ in values(recording)])[1:]) == {False}


# --- whole days and evenings ---------------------------------------------------------------
def changes_to_yes(rng, bursts_an_hour):
    """One day: calm air scatters around 10; a burst is two seconds, three times as high."""
    air = [rng.lognormvariate(2.3, .25) for _ in range(86_400)]
    for _ in range(24 * bursts_an_hour):
        at = rng.randrange(60, len(air) - 1)
        air[at], air[at + 1] = 3 * air[at], 3 * air[at + 1]
    told = radar(air)[0]
    return sum(now is True and before is not True for before, now in zip([None, *told], told))


def test_a_calm_day_has_hardly_a_false_movement():
    assert changes_to_yes(random.Random(7), 0) <= 1


@pytest.mark.parametrize("lost", [0, .1, .5])
def test_five_seconds_of_movement_are_noticed_also_when_samples_are_lost(lost):
    for seed in range(10):
        rng = random.Random(seed)
        fit, judge = Fit(), Judge()
        for moving, seconds in ((False, 120), (True, 5)):
            told = []
            for value, _ in values(lines(rng, seconds, moving, lost)):
                told.append(judge.second(value, fit.limit))
                fit.second(value)
            assert (True in told) == moving


# --- the hour ------------------------------------------------------------------------------
def test_an_hour_is_60_numbers_and_a_hole_stays_a_hole():
    hour = Hour()
    for minute in range(110):
        for _ in range(60):
            hour.second(None if 80 <= minute < 90 else minute >= 100)
    assert hour.minutes() == [0] * 30 + [None] * 10 + [0] * 10 + [1] * 10


def test_a_minute_is_the_share_of_the_seconds_that_have_an_answer():
    hour = Hour()
    for moving in [None] * 20 + [True] * 10 + [False] * 30 + [None] * 31 + [True] * 29:
        hour.second(moving)
    assert hour.minutes() == [.25, None]                       # 29 of 60 are too few
    hour.second(True)
    assert len(hour.minutes()) == 2                            # a minute that is not over


def test_the_minute_that_goes_on_counts_as_soon_as_something_has_moved_in_it():
    """"No movement noticed in the 3 minutes it measured" stood there some seconds after a movement of half a minute."""
    hour = Hour()
    for _ in range(180):
        hour.second(False)
    for _ in range(5):
        hour.second(None)
        hour.second(False)
    assert hour.running() == 0 and _hour(hour) == [None] * 57 + [0, 0, 0], "a calm one waits until it is over"
    said = []
    for moving in [True] * 15 + [False] * 30:
        hour.second(moving)
        said.append(_hour(hour)[-1])
    assert said[0] == 25 and said[-1] in (25, 50) and len([1 for a, b in zip(said, said[1:]) if a != b]) <= 4, "in steps, not another one in every second"
    assert _hour(hour)[:-1] == [None] * 56 + [0, 0, 0]
    for _ in range(5):
        hour.second(False)
    assert hour.running() == 0 and _hour(hour) == [None] * 56 + [0, 0, 0, round(100 * 15 / 55)], "over: what it was"
    for _ in range(60 * 60):
        hour.second(False)
    hour.second(True)
    assert len(_hour(hour)) == 60 and _hour(hour)[-1] == 100

# --- scans -----------------------------------------------------------------------------------
def test_it_pauses_for_a_real_scan_and_goes_on_afterwards(tmp_path):
    """With the lock that every scan holds, also one from the command line."""
    lab = Lab(tmp_path, MotionPart, addition=True).run(5)
    lab.engine._running_scan = lambda: readiness.active_run(lab.config)
    assert lab.ask("motion", "on").ok
    lab.run(6)
    assert lab.view("motion")["now"] == "still" and lab.board.motion == sim.ROUTER
    with readiness.run_lock(lab.config, "quick_recon", "192.0.2.0/24"):
        lab.run(3)
        assert lab.view("motion")["now"] == "paused" and not lab.view("motion")["pinging"]
        assert not lab.engine.pinger.asked and not lab.board.motion
        assert not lab.engine.parts["motion"].asker.wishes and lab.board.waves_until == 0
        lab.air.scene("movement")                              # nobody measures this
        lab.run(30)
        assert lab.view("motion")["now"] == "paused"
        lab.air.scene("still")
    lab.run(3)
    assert lab.view("motion")["pinging"] and lab.board.motion == sim.ROUTER
    lab.run(12)
    assert lab.view("motion")["now"] == "still"
    lab.air.scene("movement")
    lab.run(6)
    assert lab.view("motion")["now"] == "moving"


def test_all_lines_together_ask_for_more_than_one_that_is_just_above():
    calm, hot, high = [.3] * 10, [.3] * 7 + [1.4] * 3, [.3] * 7 + [1.7] * 3
    assert maths.together([]) is None and maths.together([[None]]) is None
    assert maths.together([[.3, 1.2]]) == 1.2                  # one line is judged as ever
    assert maths.together([hot, calm]) < 1 < maths.together([high, calm])
    assert maths.together([hot, calm, calm]) < 1 < maths.together([high, calm, calm])
    assert maths.together([[.3] * 9 + [9.0], calm, calm]) < 1  # one second of one line alone
    assert maths.together([hot, hot, calm]) > 1                # two at once are hardly chance
    assert maths.together([hot, hot, *[calm] * 30]) < 1 < maths.together([hot] * 3 + [calm] * 30)
    assert maths.together([[*calm[:-1], None], hot]) == 1.4    # who was not measured is not asked


def test_no_module_no_workflow_and_no_report_file_belongs_to_it():
    """When something moved is nobody's business, so a run must have no place for it."""
    folder = Path(radio.__file__).parent
    names = [*registry.discover(), *load_workflows(Config()),
             *(p.name for p in folder.iterdir()),
             *(p.name for p in (folder.parent / "templates").rglob("*"))]
    assert "red.recon_nmap" in names and "quick_recon" in names and "__init__.py" in names
    assert not [name for name in names if "motion" in name]
