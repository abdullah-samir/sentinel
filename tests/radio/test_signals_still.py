# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who keeps still and breathes. Most tests use clean streams made of random numbers and swings,
because there the truth is known and minutes pass quickly; the last ones go the whole way from an
invented room through the front."""
import math

import numpy as np
import pytest

from core.radio.signals import still as S
from core.radio.signals.front import Front, gone_ways
from tests.radio import simwaves as sim

SLOTS = 8                                          # a stream's values a second


class Air:
    """One line's clean stream: noise of size 1, and swings on top of it."""
    other, line = None, "d1"

    def __init__(self, seed=1, seconds=200, waves=1.25):
        self.r, self.now = np.random.default_rng([seed, 9]), 0.0
        self.t = np.arange(seconds * SLOTS) / SLOTS
        self.n = self.r.poisson(waves, len(self.t))
        self.x = self.r.standard_normal((len(self.t), 104)) \
            / np.sqrt(np.maximum(self.n, 1))[:, None]
        far, strong = self.r.uniform(0, 12, 4), self.r.normal(size=4) + 1j * self.r.normal(size=4)
        strong[0] = 3
        self.still = (strong[:, None] * np.exp(-1j * S.APART * np.outer(far, S.NUMBER))) \
            .sum(axis=0).astype(np.complex64)
        self._back, self.breaks = np.eye(104, dtype=np.float32) * .02, ()

    def body(self, swing, metres, strong):
        """A way over a body, so many metres longer, that swings (radians) in time."""
        way = np.exp(-1j * (S.APART * metres * S.NUMBER + 1.0)) * self.still.conj() \
            / np.abs(self.still)
        z = strong * way * (np.exp(1j * swing(self.t)) - 1)[:, None]
        z = np.concatenate([z.real, z.imag], axis=1)
        gone = gone_ways(self.still)               # the front has taken these out
        left = z - (z @ gone) @ gone.T
        self.x += left * np.linalg.norm(z) / np.linalg.norm(left)
        return self

    def slow(self, seconds=128.0):
        end = int(self.now * SLOTS)
        cut = slice(max(0, end - int(seconds * SLOTS)), end)
        return self.t[cut], np.where(self.n[cut, None] > 0, self.x[cut], 0).astype(np.float32), \
            self.n[cut]


def chest(rate, seed=1, uneven=.08, radians=.5):
    return lambda t: radians * sim.breath(t, rate, np.random.default_rng(seed), uneven)


def listen(lines, seconds, begin=0.0, still=None):
    """``[(now, breaths)]`` and the Still."""
    still, out = still or S.Still(), []
    for now in np.arange(begin + 1.0, seconds, 1.0):
        for a in lines.values():
            a.now = now
        out.append((now, still.look(now, lines)))
    return out, still


# --- the parts --------------------------------------------------------------------------
def test_few_directions_hold_what_a_body_can_do():
    air = Air(3)
    to = S.ways(air.still, air._back)
    assert to.shape[1] <= 8 and np.allclose(to.T @ to, np.eye(to.shape[1]), atol=1e-6)
    before = air.x.copy()
    air.body(lambda t: .4 * np.sin(t), 4.0, 5.0)
    change = air.x - before
    assert np.sum((change @ to) ** 2) > .9 * np.sum(change ** 2)


@pytest.mark.parametrize("seconds", [40, 64])
def test_pure_noise_passes_a_limit_as_often_as_its_chance_says(seconds):
    r, over, many = np.random.default_rng(4), 0, 0
    for i in range(150):
        n = r.poisson(2.5, seconds * S.HZ).astype(float)
        y = r.standard_normal((len(n), 5)) / np.sqrt(np.maximum(n, 1))[:, None]
        y, w = S.calm(y * (n > 0)[:, None], n)
        chance = S.rare(S.roots(S.spectrum(y, w, n), S.near(len(n)))[0], 5, len(n))
        over += np.sum(chance > math.log(100))
        many += np.sum(S.GRID[S.FIRST:S.LAST] * seconds > S.CYCLES)
    assert .003 < over / many < .015


def test_a_shift_on_the_chair_leaves_the_breath_as_it_was():
    r, t = np.random.default_rng(5), np.arange(256) / 4
    n = np.full(256, 3.0)
    swing = 3 * np.sin(2 * np.pi * .25 * t)[:, None] * np.array([1.0, .5, 0, 0])
    y = swing + r.standard_normal((256, 4)) / np.sqrt(3)
    y[100:105] += r.normal(size=(5, 4)) * 40
    y[105:] += 15
    clean, w = S.calm(y, n)
    assert np.all(w[101:104] == 0) and np.mean(w > 0) > .9
    rest = (clean - swing)[w > 0]
    assert np.mean(rest ** 2) < 1


def test_a_line_on_which_somebody_walks_says_nothing():
    r = np.random.default_rng(6)
    n = np.full(256, 3.0)
    way = np.cumsum(r.normal(size=(256, 4)) * 1.5, axis=0) + r.normal(size=(256, 4)) * 8
    assert S.calm(way, n) is None


def test_one_good_line_is_enough_and_many_weak_ones_are_too():
    none = np.random.default_rng(7).exponential(1, (25, 77))
    one = none.copy()
    one[3, 40] = 16
    assert S.together(one)[40] > 11 and S.together(none).max() < 8
    weak = none.copy()
    weak[:4, 40] = 6
    assert S.together(weak)[40] > S.together(weak[:1])[40] + 5


# --- whole minutes ----------------------------------------------------------------------
def test_somebody_who_breathes_is_found_within_a_minute_at_his_rate():
    air = Air(13).body(chest(15), 3.0, 2.2)
    said, _ = listen({"d1": air}, 120)
    first = next(now for now, b in said if b)
    assert first <= 60
    for now, b in said:
        if now > 60:
            assert len(b) == 1 and abs(b[0].rate - 15) < 1.5
            assert b[0].lines == ["d1"] and .6 <= b[0].sure < 1 and b[0].chance < 1e-3


def test_the_swing_is_the_measured_one():
    air = Air(12).body(chest(14), 3.0, 2.5)
    said, still = listen({"d1": air}, 100)
    swing = np.array(said[-1][1][0].swing)
    assert len(swing) == int(S.SWING_S * S.HZ)
    last = still._ears["d1"].look.at
    t = last - S.SWING_S + (np.arange(len(swing)) + .5) / S.HZ
    assert abs(np.corrcoef(swing, chest(14)(t))[0, 1]) > .85
    ends = [np.array(b[0].swing) for now, b in said if b and now > 80]
    shift = int(S.LOOK_S * S.HZ)                   # the picture does not turn over between looks
    looks = [ends[0]] + [b for a, b in zip(ends, ends[1:]) if not np.array_equal(a, b)]
    for a, b in zip(looks, looks[1:]):
        assert np.corrcoef(a[shift + 4:-4], b[4:-shift - 4])[0, 1] > .5


def test_twenty_minutes_of_noise_are_nobody():
    for seed in (13, 14):
        said, _ = listen({k: Air(seed * 10 + i, 620) for i, k in enumerate("abc")}, 600)
        assert not any(b for _, b in said)


def test_a_pump_is_a_machine_and_nobody():
    air = Air(15).body(lambda t: .4 * np.sin(2 * np.pi * .27 * t), 3.0, 4.0)
    said, still = listen({"d1": air}, 198)
    assert not any(b for _, b in said)
    assert still.machines and abs(still.machines[0][0] - 16.2) < .5


def test_a_fan_that_turns_its_head_is_nobody():
    def head(t):
        x = 2 * np.pi * t / 12
        return .5 * np.sin(x) + .3 * np.sin(2 * x + 1) + .5 * np.sin(3 * x + 2) + .3 * np.sin(4 * x)
    said, _ = listen({"d1": Air(35, 260).body(head, 3.0, 4.0)}, 250)
    assert not any(b for _, b in said)


def test_somebody_beside_a_pump_is_still_found():
    air = Air(22, 260).body(lambda t: .4 * np.sin(2 * np.pi * .40 * t), 3.0, 4.0) \
        .body(chest(13), 9.0, 3.5)
    said, still = listen({"d1": air}, 250)
    assert still.machines
    late = [b for now, b in said if now > 230]
    assert all(len(b) == 1 and abs(b[0].rate - 13) < 1.5 for b in late)


def test_two_rates_are_two_people_and_never_more():
    a = Air(17, 260).body(chest(12, 1), 2.0, 3.0).body(chest(19, 2), 9.0, 3.0)
    said, _ = listen({"d1": a}, 250)
    assert max(len(b) for _, b in said) == 2
    rates = sorted(b.rate for b in said[-1][1])
    assert abs(rates[0] - 12) < 1.5 and abs(rates[1] - 19) < 1.5


@pytest.mark.parametrize("seed", [21, 22, 23, 24])
def test_one_person_is_never_two_however_deep_he_breathes(seed):
    """A deep breath has harmonics, and it wanders."""
    deep = chest(9 + seed % 4 * 3, seed, .12, 1.4)
    lines = {k: Air(seed * 10 + i, 260).body(deep, 2.0 + 3 * i, 4.0) for i, k in enumerate("ab")}
    said, _ = listen(lines, 250)
    assert max(len(b) for _, b in said) == 1


def test_the_same_rate_twice_is_at_least_one():
    lines = {"a": Air(25).body(chest(15, 1), 3.0, 3.0), "b": Air(26).body(chest(15, 2), 5.0, 3.0)}
    said, _ = listen(lines, 150)
    # The first one breathes so evenly that he passes for a machine for a while.
    assert {len(b) for now, b in said if now > 90} == {1}


def test_deaf_lines_do_not_hide_the_one_that_hears():
    lines = {f"d{i}": Air(300 + i, 130) for i in range(12)}
    lines["d5"].body(chest(16), 3.0, 3.0)
    said, _ = listen(lines, 120)
    assert all(b and b[0].lines[0] == "d5" for now, b in said if now > 80)


def test_lost_and_uneven_waves_do_not_matter():
    air = Air(27).body(chest(15, 2), 3.0, 4.0)
    air.n[(air.t > 50) & (air.t < 55)] = 0
    air.n[air.r.random(len(air.n)) < .35] = 0
    said, _ = listen({"d1": air}, 150)
    assert all(b and abs(b[0].rate - 15) < 1.5 for now, b in said if now > 80)


def test_who_goes_is_gone_a_minute_and_a_half_later():
    air = Air(28, 260).body(lambda t: chest(15)(t) * (t < 120), 3.0, 4.0)
    said, _ = listen({"d1": air}, 250)
    assert any(b for now, b in said if now < 120)
    assert not any(b for now, b in said if now > 215)


def test_only_shifting_about_is_no_breath():
    r = np.random.default_rng(29)
    at = np.cumsum(r.exponential(14, 40))
    air = Air(30, 260).body(lambda t: 2 * np.searchsorted(at, t) + 0.0, 3.0, 4.0)
    said, _ = listen({"d1": air}, 250)
    assert not any(b for _, b in said)


def test_a_silent_line_a_clock_that_begins_again_and_nonsense():
    air = Air(31).body(chest(15), 3.0, 4.0)
    said, still = listen({"d1": air}, 100)
    assert said[-1][1]
    assert still.look(101.0, {}) is not None
    said, _ = listen({"d1": Air(32)}, 60, still=still)             # the board began again
    assert not any(b for _, b in said)
    dead = Air(33)
    dead.still, dead.x = dead.still * 0, dead.x * 0
    said, _ = listen({"d1": dead}, 80)
    assert not any(b for _, b in said)


# --- the whole way ----------------------------------------------------------------------
def through(place, seconds):
    front, still, out = Front(), S.Still(), []
    rows, i = place.rows(seconds), 0
    for now in np.arange(1.0, seconds, 1.0):
        j = i
        while j < len(rows) and rows[j].t < now:
            j += 1
        front.add(rows[i:j])
        i = j
        out.append((now, still.look(now, front.streams(now))))
    return out


@pytest.mark.parametrize("seed, count", [(41, 3), (42, 1)])
def test_somebody_sits_in_an_invented_room(seed, count):
    who = sim.Sitter(seed, at=(3.6, 2.6), rate=14.0, deep=.008, fidget=45.0)
    place = sim.Place(sim.spread(count, seed=seed, rate=10.0), [who], seed=seed)
    said = through(place, 110)
    late = [b for now, b in said if now > 75]
    assert np.mean([bool(b) and abs(b[0].rate - 14) < 1.8 for b in late]) > .8


def test_nobody_in_an_invented_room():
    said = through(sim.Place(sim.spread(3, seed=43, rate=10.0), [], seed=43), 240)
    assert not any(b for _, b in said)


def test_a_weak_breath_that_goes_on_for_minutes_is_found_in_the_end():
    """Each window alone says too little; that they say the same for minutes does not happen by
    chance."""
    weak, alone = Air(32, 420).body(chest(14), 3.0, .22), S.Still()
    said, _ = listen({"d1": weak}, 400, still=alone)
    first = next(now for now, b in said if b)
    assert first > 90 and all(abs(b[0].rate - 14) < 1.5 for now, b in said if b)


def test_what_was_long_ago_does_not_come_back_by_chance():
    air = Air(29, 420).body(lambda t: chest(15)(t) * (t < 120), 3.0, 4.0)
    said, still = listen({"d1": air}, 400)
    assert not any(b for now, b in said if now > 215) and still.evidence.max() < S.TELL


def test_a_first_idea_can_be_taken_back():
    """A pump that begins together with the radar may look like a person in the first window."""
    air = Air(33, 260).body(lambda t: .5 * np.sin(2 * np.pi * .26 * t), 3.0, 4.0)
    still = S.Still()
    listen({"d1": air}, 60, still=still)
    person = still._people[0]
    person.votes, person.machine, person.told = S.SURELY, -1, True          # so it seemed
    said, _ = listen({"d1": air}, 250, begin=60, still=still)
    assert any(b for now, b in said if now < 80) and not any(b for now, b in said if now > 120)
    assert still.machines


def test_since_when_something_swings():
    t, r = np.arange(512) / 4, np.random.default_rng(5)
    z = np.sin(2 * np.pi * .25 * t) + r.normal(0, .3, 512)
    assert S.began(z, np.ones(512), .25) == 0
    z[:200] = r.normal(0, .5, 200)
    assert 180 <= S.began(z, np.ones(512), .25) <= 225


def test_a_pump_that_starts_is_nobody_from_the_beginning_on():
    """That it has begun made its line as wide as a breath, and it was a person for two minutes."""
    for seed, hz in ((41, .25), (42, .4)):
        air = Air(seed, 260).body(lambda t: .8 * np.sin(2 * np.pi * hz * t) * (t > 60), 3.0, 4.0)
        said, still = listen({"d1": air}, 250)
        assert sum(bool(b) for _, b in said) <= 20 and still.machines
