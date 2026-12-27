# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The front of the signal chain: what it takes out, what it lets through, and that it finds its way
alone in every place. The rooms are invented (simwaves.py); what real boards gave stands in the
bench."""
import numpy as np
import pytest

from core.radio.signals import front as F
from core.radio.signals.rows import NUMBER, Row, raw
from tests.radio import simwaves as sim


def run(rows, seconds=None, front=None, step=.5, begin=0.0):
    """Rows in as they come, two looks a second: ``[(now, streams)]`` and the front."""
    front, out, i = front or F.Front(), [], 0
    end = seconds or rows[-1].t
    for now in np.arange(begin + step, end + step / 2, step):
        j = i
        while j < len(rows) and rows[j].t < now:
            j += 1
        front.add(rows[i:j])
        i = j
        out.append((now, front.streams(now)))
    return out, front


def loud(s, seconds=8.0):
    """How strong it is beside noise (1), without what stays the same."""
    x = s.x[s.t > s.now - seconds]
    return float(np.mean((x - x.mean(axis=0)) ** 2) * len(x) / (len(x) - 1))


def alike(s):
    """How alike neighbouring waves are, in sigmas of pure noise: 0 is none."""
    x = s.x - s.x.mean(axis=0)
    each = float(np.mean(x * x))                           # and what taking out the mean costs
    return float(np.sum(x[1:] * x[:-1]) / each / np.sqrt(x[1:].size)) + (104 / len(x)) ** .5


def place(people=(), seed=3, count=3, rate=10.0, **more):
    return sim.Place(sim.spread(count, seed=seed, rate=rate), list(people), seed=seed, **more)


# --- the parts --------------------------------------------------------------------------
def test_phase_and_delay_of_a_frame_are_taken_out():
    r = np.random.default_rng(1)
    still = (r.normal(size=52) + 1j * r.normal(size=52)).astype(np.complex64) + 3
    y = 1.7 * still * np.exp(1j * (r.uniform(0, 6, 40)[:, None] + r.uniform(-.4, .4, 40)[:, None]
                                   * NUMBER))
    assert np.max(np.abs(F.fit(y, still) - 1.7 * still)) < 1e-3
    assert np.max(F.misfit(F.fit(y, still), still)) < 1e-5


def test_the_still_picture_stays_the_rooms_while_somebody_walks_a_third_of_the_time():
    r = np.random.default_rng(2)
    still = np.exp(1j * r.uniform(0, 6, 52)).astype(np.complex64)
    noise = r.normal(size=(60, 52)) + 1j * r.normal(size=(60, 52))
    a = np.repeat(still[None], 60, 0) + .02 * noise
    a[::3] += .5 * np.exp(1j * r.uniform(0, 6, (20, 1)))
    assert F.misfit(F.picture(a.astype(np.complex64), np.ones(60))[None], still)[0] < .002


def test_noise_between_neighbours_keeps_its_size_and_a_slow_change_does_not_count():
    r = np.random.default_rng(3)
    t = np.cumsum(r.uniform(.05, .15, 4000))
    x = r.normal(size=(4000, 2)) + 5 * np.sin(2 * np.pi * .25 * t)[:, None]
    assert np.std(F.between(t, x)) == pytest.approx(1, abs=.05)


# --- calm air ---------------------------------------------------------------------------
@pytest.mark.parametrize("told", (True, False))
def test_calm_air_is_white_noise_of_size_one(told):
    out, _ = run(place(chip=sim.Chip(told=told, seed=3)).rows(60))
    last = [s for now, all_ in out if now > 30 for s in all_.values()]
    assert .8 < np.median([loud(s) for s in last]) < 1.3
    assert np.quantile(np.abs([alike(s) for s in last]), .9) < 4
    assert all(s.learned > .9 and s.rate > 5 for s in last[-3:])


def test_a_step_of_the_gain_does_not_look_like_a_movement():
    """Faults four times as large as supposed; the first ones are learned within a minute."""
    rows = place(chip=sim.Chip(fault=1.0, ripple=.04, seed=3)).rows(120)
    _, front = run(rows)
    line = front._lines[("d1", "d")]
    level = {a: line.x[line.agc == a].mean(axis=0) for a in set(line.agc)
             if (line.agc == a).sum() > 12}
    assert len(level) >= 2
    a, b, *_ = level.values()
    assert np.sqrt(np.mean((a - b) ** 2)) < .6             # noise of these two means is about .4


def test_a_sender_with_two_antennas_gets_two_pictures_and_nobody_else_does():
    p = place([sim.Walker(way=((2, 1), (5, 4), (1, 4)), begin=50)])
    p.devices["router"].second = .6
    out, _ = run(p.rows(56))
    calm = [a["router"] for now, a in out if 30 < now < 50]
    assert all(s.other is not None and s.rate > s.other.rate > 1 for s in calm)
    assert np.median([loud(s) for s in calm]) < 1.3 > np.median([loud(s.other) for s in calm])
    assert min(loud(out[-1][1]["router"], 4), loud(out[-1][1]["router"].other, 4)) > 5
    assert all(a[k].other is None for _, a in out for k in ("d1", "d2") if k in a)


def test_a_chip_that_halves_its_numbers_without_telling():
    out, _ = run(place(chip=sim.Chip(halves=.3, half_told=False, seed=3)).rows(60))
    assert np.median([loud(s) for now, a in out if now > 30 for s in a.values()]) < 1.3


def test_a_sender_that_changes_its_power_from_frame_to_frame_is_calm():
    """As access points do, up to 5 dB for each speed; the chip tells it by its gain."""
    r = np.random.default_rng(4)
    rows = [x._replace(agc=x.agc - d, rssi=x.rssi + d) for x in place().rows(40)
            for d in [int(r.integers(-3, 4))]]
    out, front = run(rows)
    late = [s for now, a in out if now > 20 for s in a.values()]
    assert front.gains.believed and np.quantile([loud(s) for s in late], .95) < 1.5


def test_frames_of_old_and_new_speeds_are_two_kinds():
    old = [r._replace(rate=11) for r in place(count=1).rows(30)]
    other = sim.Place({"router": sim.Device((2.0, 4.0, 1.0), rate=3)}).rows(30)
    front = F.Front()
    front.add(old + [r._replace(rate=20, how="r") for r in other])
    assert {how for _, how in front._lines} == {"r", "r+"}
    assert front.streams(30.0)["router"].how == "r"               # the one that comes more often
    assert np.mean(front.streams(30.0)["router"].x ** 2) < 1.5


def test_a_slow_sender_with_two_antennas_shows_them_within_a_minute():
    p = sim.Place({"router": sim.Device((1.0, 4.0, 1.0), rate=2.5)}, (), box=(3, 2.5, 1), seed=5)
    p.devices["router"].second = .6
    out, _ = run(p.rows(70))
    late = [a["router"] for now, a in out if now > 40]
    assert all(s.other is not None for s in late)
    t, x, n = late[-1].other.slow(60)
    assert n[t < 40].sum() > 10                                    # what came before is not lost


def test_gain_bytes_that_are_something_else_are_not_used():
    r = np.random.default_rng(1)
    rows = [x._replace(agc=int(r.integers(0, 60)), fft=int(r.integers(-20, 20)))
            for x in place([sim.Walker(way=((2, 1), (5, 4)), begin=40)]).rows(44)]
    out, front = run(rows)
    assert not front.gains.believed
    assert np.median([loud(s) for now, a in out if 25 < now < 40 for s in a.values()]) < 1.3
    assert max(loud(s, 3) for s in out[-1][1].values()) > 10
    assert run(place([sim.Walker()]).rows(20))[1].gains.believed


# --- people -----------------------------------------------------------------------------
def test_who_walks_stands_out_within_two_seconds():
    walker = sim.Walker(way=((2, 1), (5, 4)), begin=40)
    out, _ = run(place([walker]).rows(43))
    before, after = (next(a for now, a in out if now == t) for t in (39.5, 42.0))
    assert max(loud(s, 2) for s in before.values()) < 2 < 10 < max(
        loud(s, 2) for s in after.values())


def test_a_breath_is_in_the_slow_stream_with_its_true_rate():
    out, _ = run(place([sim.Sitter(at=(3, 3), fidget=0, rate=15)]).rows(80))
    s = max(out[-1][1].values(), key=lambda s: s.good)
    t, x, n = s.slow(60)
    x = x[n > 0] - x[n > 0].mean(axis=0)
    hz = np.arange(.12, .6, .005)
    power = [np.sum(np.abs(np.exp(-2j * np.pi * f * t[n > 0]) @ x) ** 2) for f in hz]
    assert hz[int(np.argmax(power))] * 60 == pytest.approx(15, abs=1.5)


def test_spoilt_waves_are_left_out_and_a_walk_is_not():
    calm, _ = run(place(bursts=.02).rows(40))
    walk, _ = run(place([sim.Walker(way=((2, 1), (5, 4)))], bursts=0, rate=20).rows(40))
    assert max(loud(s) for s in calm[-1][1].values()) < 2
    assert all(.01 < s.lost < .2 for s in calm[-1][1].values())
    assert np.mean([s.lost for s in walk[-1][1].values()]) < .08


# --- it finds its way alone -------------------------------------------------------------
def test_it_may_begin_while_somebody_walks_about():
    out, _ = run(place([sim.Walker(way=((2, 1), (5, 4), (1, 4)), end=45)]).rows(80))
    assert np.median([loud(s) for s in out[-1][1].values()]) < 1.5
    assert max(loud(s) for _, a in out if 20 < _ < 40 for s in a.values()) > 5


def test_the_box_is_carried_to_another_place():
    first, then = place(), place()
    then.box = (4.5, 1.2, 1.1)
    out, _ = run(first.rows(60) + then.rows(60, 60))
    assert all(abs(s.breaks[-1] - 60) < 2 for s in out[-1][1].values())
    assert np.median([loud(s) for now, a in out if now > 75 for s in a.values()]) < 1.4


def test_a_chair_is_put_elsewhere():
    first, then = place(), place()
    then.things[0] = then.things[0] + (.7, .4, 0)
    out, _ = run(first.rows(60) + then.rows(90, 60))
    late = out[-1][1].values()
    assert np.median([loud(s) for s in late]) < 1.4
    assert max(np.sqrt(np.mean(s.x.mean(axis=0) ** 2)) for s in late) < 1      # the new normal


def test_a_new_device_and_one_that_falls_silent():
    p = place()
    p.devices["d2"].hush = (30.0, 70.0)
    rows = [r for r in p.rows(90) if r.line != "d1" or r.t > 40]
    out, _ = run(rows)
    at = {now: a for now, a in out}
    assert "d1" not in at[39.5] and at[80.0]["d1"].learned > .8
    assert at[60.0]["d2"].rate == 0 and at[60.0]["d2"].good == 0 and not len(at[60.0]["d2"].t)
    t, x, n = at[90.0]["d2"].slow(80)
    hush = (t > 31) & (t < 69)
    assert not n[hush].any() and not x[hush].any() and n[t > 71].any()


def test_two_kinds_of_frames_are_never_mixed_and_not_changed_all_the_time():
    p = place(count=1, rate=8)
    rows = p.rows(30) + [r._replace(how="t", t=r.t + .01) for r in
                         sim.Place({"router": sim.Device((2.0, 4.0, 1.0), rate=9)}).rows(30)]
    out, _ = run(sorted(rows, key=lambda r: r.t))
    assert len({a["router"].how for now, a in out if now > 2}) == 1
    assert np.median([loud(a["router"]) for now, a in out if now > 20]) < 1.4


def test_twenty_minutes_of_calm_stay_calm():
    p, front, last = place(count=1, rate=5), None, []
    for minute in range(20):
        out, front = run(p.rows(60, minute * 60), front=front, step=5, begin=minute * 60,
                         seconds=minute * 60 + 60)
        last += [a["router"] for _, a in out]
    assert .85 < np.median([loud(s) for s in last[-100:]]) < 1.15
    assert np.quantile([abs(alike(s)) for s in last[24:]], .95) < 3
    assert not last[-1].breaks and last[-1].learned == 1


def test_a_wave_without_its_gain_does_not_spoil_a_line_that_tells_it():
    rows = [r._replace(agc=None) if i % 9 == 4 else r._replace(rssi=None) if i % 9 == 7 else r
            for i, r in enumerate(place().rows(40))]
    out, _ = run(rows)
    assert np.median([loud(s) for now, a in out if now > 25 for s in a.values()]) < 1.3
    assert all(s.learned > .8 for s in out[-1][1].values())


def test_a_board_that_begins_again_and_nonsense_from_the_air():
    rows = place(count=1).rows(20)
    again = [r._replace(t=r.t - 15) for r in rows]
    bad = [Row(5.0, "router", "r", -50, 20, 0, bytes(104)),
           Row(5.1, "x", "q", None, None, 3, bytes(104)),
           Row(5.2, "one", "d", -90, 300, -900, raw(np.ones((1, 52), complex))[0])]
    front = F.Front()
    front.add(rows)
    front.add(bad)
    front.add(again)
    s = front.streams(5.0)
    assert s["router"].t.max() <= 5.0 and np.isfinite(s["router"].x).all()
    front.forget("router")
    assert "router" not in front.streams(5.0)


def test_two_antennas_are_found_when_one_picture_is_stronger_and_gets_another_gain():
    """The chip then chooses another gain for it, so the gain goes with the heaps."""
    p = place(rate=20.0, chip=sim.Chip(fault=.3, each=.022, seed=3))
    p.devices["d1"].second = .5
    out, _ = run(p.rows(25))
    assert all(a["d1"].other is not None for now, a in out if now > 8)
    assert len({r.agc for r in p.rows(25) if r.line == "d1"}) > 2
    assert all(a[k].other is None for _, a in out for k in ("router", "d2") if k in a)
