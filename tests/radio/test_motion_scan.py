# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The mathematics of the movement radar, on invented recordings: calm is a score of about 5
to 20, movement 40 and more. They show that the rules do what they say, not how often the radar
is right in a real room. At the end: it makes way for a scan, and has no part in one."""
from __future__ import annotations

import random
from pathlib import Path

import pytest

from core import readiness, registry
from core.config import Config
from core.radio import motion_math as maths
from core.radio.motion_math import Hour, Judge, Level, Seconds, learn, second, to_go
from core.radio.part_motion import MotionPart
from core.workflows import load_workflows
from reporting import radio
from tests.radio.helpers import Lab, sim

CALM_10 = [10] * maths.LEARN_S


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


def answers(judge, seconds):
    return [judge.second(value) for value in seconds]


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


# --- learning ----------------------------------------------------------------------------
def test_fifty_measured_seconds_are_enough_to_learn_and_fewer_are_not():
    assert learn(CALM_10[:50] + [None] * 10) == Level(20, 10, None)
    assert learn(CALM_10[:49] + [None] * 11) == "thin"
    assert learn([None] * 60) == learn([]) == "thin"


def test_the_limit_keeps_a_distance_from_the_highest_calm_second():
    assert learn([4] * 59 + [6]).limit == 16                   # at least 10 above it
    assert learn([20] * 59 + [30]).limit == 45                 # or half of it
    assert learn([0] * 60) == Level(10, 0, None)


def test_it_keeps_the_middle_strength():
    assert learn(CALM_10, [-50, -53, None, -80, -53, -52]).rssi == -53


def test_one_high_second_is_noise_up_to_25_and_movement_above():
    assert isinstance(learn([5] * 59 + [25]), Level)
    assert learn([5] * 59 + [26]) == "restless"


def test_the_highest_limit_is_60():
    assert learn([40] * 60).limit == 60
    assert learn([41] * 60) == "restless"


def test_it_does_not_learn_while_something_moves():
    assert learn([10] * 45 + [50] * 15) == "restless"          # somebody comes back
    assert learn([v for v, _ in values(lines(random.Random(1), 60, True))]) == "restless"
    assert learn([random.Random(i).randint(100, 160) for i in range(60)]) == "restless"


# What the real board said on 26 December 2026, second by second: somebody was about for half a
# minute, then it was calm.
REAL = [None, 10, 16, 30, 50, 22, 31, 26, 89, 76, 73, 56, 24, 102, 97, 56, 54, 69, 70, 37, 25, 30, 34,
        22, 44, 22, 31, 50, 26, 15, 18, 38, 10, 9, 12, 5, 3, 7, 9, 8, 10, 9, 9, 12, 9, 8, 2, 8, 9, 2,
        10, 2, 18, 13, 8, 9, 12, 9, 6, 3, 8, 8, 4, 6, 4, 6, 7, 8, 0, 8, 10, 11, 10, 8, 5, 6, 7, 6, 7,
        4, 10, 8, 7, 8, 4, 7, 6, 10, 9, 6, 3, 0, 0, 7, 6, 7, 6, 2, 2, 5]


def test_it_learns_from_the_first_calm_minute_that_the_real_board_brought():
    ends = [n for n in range(60, len(REAL) + 1) if isinstance(learn(REAL[n - 60:n]), Level)]
    assert ends[0] == 92 and REAL[31] == 38                    # a minute after the last movement
    level = learn(REAL[ends[0] - 60:ends[0]])
    assert (level.limit, level.usual) == (28, 8)
    judge = Judge(level.limit)
    said = [judge.second(value) for value in REAL]
    assert said.index(True) == 10 and said.index(False) == 41  # ten calm seconds after it
    assert said[41:] == [False] * len(said[41:])


def test_the_countdown_begins_anew_with_every_movement():
    assert to_go([]) == 60 and to_go([5] * 20) == 40 and to_go([5] * 80) == 0
    assert to_go([5] * 20 + [80]) == 60 and to_go([5] * 20 + [80] + [5] * 7) == 53
    assert to_go([90] * 30 + [5] * 10) == 50                   # calm is what the calm ones say
    assert to_go([5] * 10 + [None] * 5) == 45                  # not measured is not movement
    for n in range(1, len(REAL) + 1):
        window = REAL[max(0, n - 60):n]
        if to_go(window) == 0:
            assert isinstance(learn(window), Level)
            break
    assert n == 92


# --- yes, no, cannot tell ----------------------------------------------------------------
def test_yes_needs_three_seconds_in_a_row():
    judge = Judge(20)
    assert answers(judge, [30, 30, 20, 30, 30]) == [None] * 5  # on the limit is not above it
    assert judge.second(30) is True


def test_no_needs_ten_seconds_in_a_row():
    judge = Judge(20)
    answers(judge, [30] * 3)
    assert answers(judge, [10] * 9 + [30] + [10] * 9) == [True] * 19
    assert judge.second(10) is False


def test_a_second_that_was_not_measured_breaks_both_rows():
    judge = Judge(20)
    assert answers(judge, [30, 30, None, 30, 30]) == [None] * 5
    judge = Judge(20)
    assert answers(judge, [10] * 9 + [None] + [10] * 9) == [None] * 19


@pytest.mark.parametrize("before, answer", [([30] * 3, True), ([10] * 10, False)])
def test_a_short_hole_keeps_the_answer_and_a_longer_one_ends_it(before, answer):
    judge = Judge(20)
    answers(judge, before)
    assert answers(judge, [None, None]) == [answer] * 2
    assert judge.second(None) is None
    assert judge.second(10) is None                            # one calm second is no answer


@pytest.mark.parametrize("seconds", [[None, None, 10], [None, None, 90], [90, 90, None]])
def test_an_answer_does_not_live_on_among_regular_holes(seconds):
    judge = maths.Judge(20)
    for _ in range(10):
        judge.second(10)
    assert [judge.second(v) for v in seconds * 20][-30:] == [None] * 30


def test_four_high_lines_in_one_second_change_nothing():
    """The board looks back over a whole second, so its four lines are one observation."""
    recording = [(at / 4, 90 if at // 4 == 12 else 10, 5, -53) for at in range(4 * 30)]
    judge = Judge(20)
    assert set(answers(judge, [v for v, _ in values(recording)])[9:]) == {False}


# --- whole days and evenings ---------------------------------------------------------------
def changes_to_yes(rng, bursts_an_hour):
    """One day: calm air scatters around 10; a burst is two seconds, three times as high."""
    air = [rng.lognormvariate(2.3, .25) for _ in range(60 + 86_400)]
    for _ in range(24 * bursts_an_hour):
        at = rng.randrange(60, len(air) - 1)
        air[at], air[at + 1] = 3 * air[at], 3 * air[at + 1]
    told = answers(Judge(learn(air[:60]).limit), air[60:])
    return sum(now is True and before is not True for before, now in zip([None, *told], told))


def test_a_calm_day_has_hardly_a_false_yes():
    assert changes_to_yes(random.Random(7), 0) <= 1


def test_short_bursts_all_day_give_only_a_few():
    assert changes_to_yes(random.Random(7), 30) <= 15


@pytest.mark.parametrize("lost", [0, .1, .5])
def test_ten_seconds_of_movement_are_noticed_also_when_samples_are_lost(lost):
    for seed in range(10):
        rng = random.Random(seed)
        level = learn([v for v, _ in values(lines(rng, 60))])
        judge = Judge(level.limit)
        before = answers(judge, [v for v, _ in values(lines(rng, 60, lost=lost))])
        during = answers(judge, [v for v, _ in values(lines(rng, 10, True, lost))])
        assert True not in before and True in during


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


# --- scans -----------------------------------------------------------------------------------
def test_it_pauses_for_a_real_scan_and_goes_on_afterwards(tmp_path):
    """With the lock that every scan holds, also one from the command line."""
    lab = Lab(tmp_path, MotionPart, addition=True).run(5)
    lab.engine._running_scan = lambda: readiness.active_run(lab.config)
    assert lab.ask("motion", "on").ok
    lab.run(100)
    assert lab.view("motion")["now"] == "still" and lab.board.motion == sim.ROUTER
    with readiness.run_lock(lab.config, "quick_recon", "192.0.2.0/24"):
        lab.run(3)
        assert lab.view("motion")["now"] == "paused" and not lab.view("motion")["pinging"]
        assert not lab.engine.pinger.asked and not lab.board.motion
        assert not lab.ask("motion", "on").ok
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


def test_no_module_no_workflow_and_no_report_file_belongs_to_it():
    """When something moved is nobody's business, so a run must have no place for it."""
    folder = Path(radio.__file__).parent
    names = [*registry.discover(), *load_workflows(Config()),
             *(p.name for p in folder.iterdir()),
             *(p.name for p in (folder.parent / "templates").rglob("*"))]
    assert "red.recon_nmap" in names and "quick_recon" in names and "__init__.py" in names
    assert not [name for name in names if "motion" in name]
