# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who moves: chances that keep their word, crashes and breath that are no movement, machines,
speed, and many lines that are never made many people."""
import math

import numpy as np
import pytest

from core.radio.signals import movers as V
from core.radio.signals.front import Front, gone_ways
from core.radio.signals.rows import NUMBER
from tests.radio import simwaves as sim


def seen(r, n=80, seconds=8.0, now=8.0, move=None, louder=1.0, learned=1.0, slow=None):
    """A line with noise, and ``move`` (times -> n x 8) on top of it."""
    t = np.sort(now - seconds + seconds * r.random(n))
    z = math.sqrt(louder) * r.standard_normal((n, V.WIDTH)) + (0 if move is None else move(t))
    return V.Seen(now, t, z.astype(np.float32), louder * r.chisquare(V.OTHERS, n), n / seconds,
                  np.eye(V.WIDTH) / 1e4, learned, slow)


def walk(r, metres, much=2.0, ways=12):
    """What somebody gives who walks at this speed: ways that turn at all rates up to twice it."""
    hz = 2 * metres / V.WAVE * np.cos(r.uniform(0, np.pi, (ways, V.WIDTH))) \
        * np.cos(r.uniform(0, np.pi, (ways, V.WIDTH)))
    begin = r.uniform(0, 2 * np.pi, (ways, V.WIDTH))
    return lambda t: much * np.sqrt(2 / ways) * np.sum(
        np.cos(2 * np.pi * hz * t[:, None, None] + begin), axis=1)


def rows_of(place, seconds):
    rows, front, movers, out, i = place.rows(seconds), Front(), V.Movers(), [], 0
    for now in np.arange(.5, seconds, .5):
        j = i
        while j < len(rows) and rows[j].t < now:
            j += 1
        front.add(rows[i:j])
        i = j
        out.append((now, movers.look(now, front.streams(now), {})))
    return out


# --- chance -----------------------------------------------------------------------------
@pytest.mark.parametrize("n,seconds,louder", [
    (80, 2.5, 1), (160, 1.0, 1), (640, 2.5, 1), (120, 6.0, 9)])
def test_noise_is_no_more_often_loud_than_chance_says(n, seconds, louder):
    """Also when all of the noise grows: it is measured at the same moment."""
    r = np.random.default_rng(n)
    looks = [x for _ in range(40)
             for x in V.looks([seen(r, n, louder=louder) for _ in range(25)], seconds)]
    z = np.array([V.sigmas(x.ratio, x.a, x.b) for x in looks])
    assert np.mean(z > 2.33) <= .013 and -1.6 < z.mean() < .1 and .85 < z.std() < 1.1
    like = np.array([x.alike / math.sqrt(x.pairs) for x in looks])
    assert abs(like.mean()) < .25 and .75 < like.std() < 1.2


def test_the_sigmas_are_those_of_the_distribution():
    r = np.random.default_rng(5)
    f = r.chisquare(48, 200_000) / 48 / (r.chisquare(900, 200_000) / 900)
    for z in (1, 2, 3):
        border = np.quantile(f, 1 - V.chance(z))
        assert V.sigmas(border, 48, 900) == pytest.approx(z, abs=.08)


def test_too_few_waves_say_nothing():
    r = np.random.default_rng(1)
    assert V.look(seen(r, 6), 1.0) is None
    assert V.Movers().judge(8.0, {"d1": seen(r, 6)}).least == 0


# --- where a movement can lie -----------------------------------------------------------
def test_a_way_over_a_body_lies_in_the_directions_and_noise_does_not():
    r = np.random.default_rng(2)
    metres = np.r_[0, r.uniform(1, 12, 6)]
    still = np.exp(-2j * np.pi * V.APART_HZ / V.LIGHT * np.outer(metres, NUMBER)).T @ np.r_[
        1, .4 * np.exp(2j * np.pi * r.random(6))]
    turn = V.directions(still, np.eye(104))
    assert np.allclose(turn.T @ turn, np.eye(V.WIDTH), atol=1e-4)
    shares = []
    for more in (.5, 2, 5, 9, 14):
        for phase in np.linspace(0, 2 * np.pi, 7):
            way = .01 * np.exp(1j * phase - 2j * np.pi * V.APART_HZ / V.LIGHT * more * NUMBER)
            u = way * still.conj() / np.abs(still)
            x, gone = np.r_[u.real, u.imag], gone_ways(still)
            x = x - gone @ (gone.T @ x)                            # as the front does
            shares.append(np.sum((x @ turn) ** 2) / np.sum(x * x))
    assert np.median(shares) > .9 and min(shares) > .5


def test_the_directions_follow_when_only_the_noise_is_learned_anew():
    r = np.random.default_rng(3)
    still, eye = np.exp(1j * np.arange(52) / 9), V.Eye()
    a = V.Stream("d1", "d", 1.0, np.zeros(0), np.zeros((0, 104)), 9.0, 0.0, 1.0, -50.0, 1.0, (),
                 still, np.eye(104), None)
    eye.see(a, False)
    a._back = np.diag(r.uniform(.5, 3, 104))
    eye.see(a, False)
    assert np.allclose(eye._turn, V.directions(still, a._back))


# --- movement ---------------------------------------------------------------------------
def test_one_crash_on_the_air_is_no_movement():
    r = np.random.default_rng(3)
    s = seen(r)
    s.z[-5] += 40
    assert V.Movers().judge(8.0, {"d1": s}).least == 0


def test_somebody_who_walks_is_seen_at_once_and_with_few_waves():
    r = np.random.default_rng(4)
    for n in (24, 80, 640):
        said = V.Movers().judge(8.0, {"d1": seen(r, n, move=walk(r, 1.0, 3.0)), "d2": seen(r, n)})
        assert said.least == 1 and said.groups == [["d1"]] and said.lines["d1"].move > 0
        assert said.lines["d2"].sure < .5


def test_who_has_left_is_gone_after_five_seconds():
    r, movers = np.random.default_rng(16), V.Movers()
    way = walk(r, 1.0, 5.0)
    gone = lambda t: way(t) * (t < 20)[:, None]                                # noqa: E731
    said = {now: movers.judge(now, {"d1": seen(r, now=now, move=gone)}).least
            for now in np.arange(8, 40, .5)}
    assert said[20.0] == 1 and not any(m for now, m in said.items() if now > 25)


def test_a_breath_is_no_movement():
    r = np.random.default_rng(5)
    way = r.standard_normal(V.WIDTH)
    breath = lambda t: 6 * np.sin(2 * np.pi * .28 * t)[:, None] * way          # noqa: E731
    movers = V.Movers()
    for now in np.arange(8, 30, .5):
        s = seen(r, now=now, move=breath)
        assert movers.judge(now, {"d1": s}).least == 0


def test_a_noise_that_is_always_a_little_louder_there_is_learned():
    r, movers = np.random.default_rng(6), V.Movers()
    louder = lambda t: 1.0 * r.standard_normal((len(t), V.WIDTH))              # noqa: E731
    said = [movers.judge(now, {"d1": seen(r, now=now, move=louder)}).least
            for now in np.arange(8, 60, .5)]
    assert not any(said[30:])
    assert movers.judge(60.0, {"d1": seen(r, now=60.0, move=walk(r, 1.0, 5.0))}).least == 1


def test_who_walks_from_the_beginning_does_not_become_noise():
    """The front has learned his movement as noise: only its likeness in time is left."""
    r, movers, found = np.random.default_rng(7), V.Movers(), []
    for now in np.arange(8, 60, .5):
        s = seen(r, 264, now=now, move=walk(r, .7, 1.0))
        s.z = s.z / math.sqrt(2)
        found.append(movers.judge(now, {"d1": s}).least)
    assert np.mean(found[60:]) > .8


def test_in_an_invented_room_nothing_is_said_until_somebody_comes():
    """And then within a second. The noise is not known yet at the beginning."""
    room = sim.Room()
    place = sim.Place(sim.spread(3, seed=31, room=room),
                      [sim.Walker(31, way=((1, 1), (5, 4), (4, 1)), begin=20.0)],
                      room=room, seed=31)
    said = rows_of(place, 26.0)
    assert not any(m.least for t, m in said if t <= 20)
    assert next(t for t, m in said if m.least) <= 21.0
    assert all(m.least == 1 for t, m in said if t > 21.5)


# --- machines ---------------------------------------------------------------------------
def slots(r, make, noise=1.0, seconds=128):
    t = np.arange(seconds * 8) / 8
    n = np.where(r.random(len(t)) < .1, 0, 1)
    return (make(t) + noise * r.standard_normal((len(t), V.WIDTH))) * n[:, None], n


def test_a_machine_does_the_same_again_and_again_and_nobody_else():
    r = np.random.default_rng(8)
    way = r.standard_normal((3, V.WIDTH))
    def fan(t):
        a = 5 * np.sin(2 * np.pi * t / 11.3)
        return np.stack([np.cos(a), np.sin(a), np.cos(2 * a)], 1) @ way
    assert V.repeats(*slots(r, fan)) == pytest.approx(11.3, abs=.15)
    pump = lambda t: 2 * np.sin(2 * np.pi * .31 * t)[:, None] * way[0]         # noqa: E731
    assert V.repeats(*slots(r, pump)) == pytest.approx(1 / .31, abs=.1)
    for seed in range(12):
        q = np.random.default_rng(seed)
        breath = lambda t: 4 * sim.breath(t, 14, q)[:, None] * way[1]          # noqa: E731, B023
        assert V.repeats(*slots(q, breath)) is None
        assert V.repeats(*slots(q, walk(q, .4))) is None
        assert V.repeats(*slots(q, lambda t: 0 * t[:, None])) is None


def test_who_moves_besides_a_machine_is_seen():
    r, movers = np.random.default_rng(9), V.Movers()
    fan = lambda t: 1.5 * np.stack([np.cos(5 * np.sin(2 * np.pi * t / 9 + k))  # noqa: E731
                                    for k in range(V.WIDTH)], 1)
    for now in np.arange(8, 100, .5):
        slow = slots(r, lambda t: fan(t + now)) if now % 10 == 0 else None     # noqa: B023
        said = movers.judge(now, {"d1": seen(r, now=now, move=fan, slow=slow)})
    assert said.lines["d1"].machine and said.least == 0
    # To and fro in 9 seconds: with the cosine alone both halves are the same.
    assert said.lines["d1"].period == pytest.approx(4.5, abs=.1)
    both = lambda t: fan(t) + walk(r, 1.0, 8.0)(t)                             # noqa: E731
    said = movers.judge(100.0, {"d1": seen(r, now=100.0, move=both)})
    assert said.least == 1 and said.lines["d1"].machine


def test_noise_that_is_only_louder_is_no_machine():
    r, movers = np.random.default_rng(15), V.Movers()
    louder = lambda t: 1.6 * r.standard_normal((len(t), V.WIDTH))              # noqa: E731
    for now in np.arange(8, 30, .5):
        said = movers.judge(now, {"d1": seen(r, 720, now=now, move=louder, learned=.3)})
        assert not said.lines["d1"].machine and said.lines["d1"].speed is None


def test_a_blade_has_no_memory_and_a_motor_one_tone():
    r = np.random.default_rng(10)
    blade = V.Memory.of(seen(r, 640, move=walk(r, 40.0)))
    assert blade.short < V.NO_MEMORY and blade.speed() is None
    assert V.Memory.of(seen(r, 640, move=walk(r, 1.0))).short > .5
    motor = lambda t: 2 * np.sin(2 * np.pi * 12.5 * t)[:, None] * np.ones(V.WIDTH)     # noqa: E731
    assert V.tone(seen(r, 640, move=motor)) == pytest.approx(12.5, abs=.1)
    assert V.tone(seen(r, 640, move=walk(r, 1.0, ways=30))) == 0


def loud(s, times):
    """The same waves with the rest of the wave so much above its noise."""
    s.rest = s.rest * times
    return s


def test_a_blade_that_is_a_little_alike_is_a_machine_after_four_seconds():
    r, movers = np.random.default_rng(16), V.Movers()
    some = lambda t: 1.6 * walk(r, 1.0)(t) + 5 * r.standard_normal((len(t), V.WIDTH))      # noqa: E731
    first = V.Memory.of(seen(r, 720, move=some)).short
    assert V.NO_MEMORY < first < V.HARDLY
    said = [movers.judge(now, {"d1": seen(r, 720, now=now, move=some)}).lines["d1"].machine
            for now in np.arange(8, 13, .5)]
    assert not any(said[:V.TIMES_OF - 1]) and said[V.TIMES_OF - 1]


def test_no_memory_proves_nothing_while_the_rest_of_the_wave_is_loud():
    """So it is with a few wild waves."""
    r, movers = np.random.default_rng(17), V.Movers()
    for now in np.arange(8, 20, .5):
        s = loud(seen(r, 720, now=now, move=walk(r, 40.0, much=9.0)), V.ALONE * 1.2)
        assert V.Memory.of(s).short < V.HARDLY
        assert not movers.judge(now, {"d1": s}).lines["d1"].machine


def test_beside_a_sender_with_two_antennas_no_memory_proves_nothing():
    """There real walkers had none either (a home router, twelve walks of strangers)."""
    r, movers = np.random.default_rng(18), V.Movers()
    for now in np.arange(8, 20, .5):
        s = seen(r, 720, now=now, move=walk(r, 40.0, much=9.0))
        s.first = V.TWO_LEVEL
        assert not movers.judge(now, {"d1": s}).lines["d1"].machine


# --- speed ------------------------------------------------------------------------------
@pytest.mark.parametrize("metres,said", [(.3, "slow"), (1.1, "walk")])
def test_the_speed_in_words(metres, said):
    r, movers = np.random.default_rng(11), V.Movers()
    words = [movers.judge(now, {"d1": seen(r, 720, now=now, move=walk(r, metres))})
             .lines["d1"].speed for now in np.arange(8, 28, .5)]
    assert words[0] is None and words[5:].count(said) > .8 * len(words[5:])


def test_no_speed_without_enough_waves_or_without_movement():
    r = np.random.default_rng(12)
    for s in (seen(r, 240, move=walk(r, 1.0)), seen(r, 720)):
        assert V.Memory.of(s) is None


# --- how many ---------------------------------------------------------------------------
def test_ten_restless_lines_are_one_mover():
    r, movers = np.random.default_rng(14), V.Movers()
    for now in np.arange(8, 20, .5):
        said = movers.judge(now, {f"d{i}": seen(r, now=now, move=walk(r, .5 + i / 5, 1 + i))
                                  for i in range(10)})
        assert said.least == 1 and len(said.groups) == 1


def test_a_line_that_comes_and_goes_does_not_make_it_stumble():
    r, movers = np.random.default_rng(13), V.Movers()
    movers.judge(8.0, {"d1": seen(r), "d2": seen(r, 5)})
    movers.judge(8.5, {"d2": seen(r, now=8.5)})
    assert movers.look(9.0, {}, {}).lines == {} and movers.judge(9.5, {}).least == 0


# --- one wild wave, two pictures --------------------------------------------------------
def test_a_wild_wave_between_two_calm_ones_is_no_movement_and_two_together_are():
    def look(*wild):
        r = np.random.default_rng(8)
        s = seen(r, 60)
        s.z[list(wild)] += 14 * r.normal(size=(len(wild), V.WIDTH))
        return V.Movers().judge(8.0, {"d1": s}).lines["d1"]
    assert look(50).sure < .5 and look(42, 47, 52).sure < .5      # also several of them
    assert look(48, 49, 50, 51).sure > .5


def test_the_second_picture_of_a_sender_must_agree():
    r = np.random.default_rng(9)
    loud_, calm = seen(r, move=walk(r, 1.0)), seen(r)
    alone = V.Movers().judge(8.0, {"d1": loud_})
    one = V.Movers().judge(8.0, {"d1": loud_, "d1" + V.TWICE: calm})
    two = V.Movers().judge(8.0, {"d1": loud_, "d1" + V.TWICE: seen(r, move=walk(r, 1.0))})
    few = V.Movers().judge(8.0, {"d1": loud_, "d1" + V.TWICE: seen(r, 6)})
    assert alone.least == two.least == few.least == 1 and one.lines["d1"].sure < .5
    assert all(set(m.lines) == {"d1"} for m in (one, two, few))


# --- few waves a second -----------------------------------------------------------------
def test_a_line_with_two_waves_a_second_shows_a_movement_and_no_breath():
    """Most lines of a real place have one to three waves a second."""
    r = np.random.default_rng(12)

    def play(move):
        movers = V.Movers()
        said = [movers.judge(now, {"d1": seen(r, 16, now=now, move=move(now))})
                for now in np.arange(8.0, 128.0, 2.0)]
        return np.mean([m.least for m in said[10:]])
    way = 4 * r.normal(size=V.WIDTH) / math.sqrt(V.WIDTH)
    assert play(lambda now: None) == 0
    assert play(lambda now: lambda t: np.sin(2 * np.pi * .25 * t)[:, None] * way) == 0
    assert play(lambda now: walk(r, 1.0, much=4.0) if now > 40 else None) > .7


def test_a_jump_among_few_waves_never_keeps_it_searching_for_ever():
    """Each multiple of a period lay back where the last one had been, and the process hung."""
    for seed in (133, 287):
        g = np.random.default_rng(seed)
        n, t = (g.random(1024) < g.choice([.12, .3, .6, 1])).astype(int), np.arange(1024)
        z, at = np.zeros((1024, 8)), int(g.integers(300, 900))
        z[at:] += g.normal(size=8) * 20
        z += np.outer(np.sin(2 * np.pi * t / g.uniform(20, 400)), g.normal(size=8)) \
            * g.choice([0, 1, 5])
        z[at - 40:at] += g.normal(size=(40, 8)) * g.choice([0, 3, 9])
        z += g.normal(size=z.shape) * .3
        z[n == 0] = 0
        assert V.repeats(z, n) is None
