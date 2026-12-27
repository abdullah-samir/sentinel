# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The waves' way through the pipe, and the physics of the invented rooms against formulas."""
import math

import numpy as np
import pytest

from core.radio.signals import pipe, rows as R
from tests.radio import simwaves as sim

ROW = R.Row(12.3456, "d12", "d", -61, 23, -3, bytes(range(104)), 11)


# --- the pipe ---------------------------------------------------------------------------
def test_a_wave_goes_through_the_pipe_unchanged():
    bare = R.Row(1e6, "router", "r", None, None, None, bytes(104))
    assert R.Reader().feed(R.pack(ROW) + R.pack(bare)) == [ROW, bare]


def test_the_pipe_may_cut_it_anywhere():
    data = R.pack(ROW) + R.pack_say({"who": {"d12": {"kind": "fixed"}}}) + R.pack(ROW)
    for step in (1, 7, 131):
        reader, out = R.Reader(), []
        for i in range(0, len(data), step):
            out += reader.feed(data[i:i + step])
        assert out == [ROW, {"who": {"d12": {"kind": "fixed"}}}, ROW] and reader.lost == 0


def test_after_rubbish_the_next_frame_is_found():
    reader = R.Reader()
    assert reader.feed(b"xyz\xa5\x07\x00\x00" + R.pack(ROW)) == [ROW] and reader.lost == 7
    assert reader.feed(pipe._HEAD.pack(0xA5, 2, 3) + b"{]!" + R.pack(ROW)) == [ROW]


def test_bytes_and_complex_numbers():
    iq = bytes([1, 2]) + bytes([256 - 3, 4]) + bytes(100)
    h = R.waves([iq])
    assert h[0, 0] == 2 + 1j and h[0, 1] == 4 - 3j and h.shape == (1, 52)
    assert R.raw(h) == [iq]


# --- the physics ------------------------------------------------------------------------
class Point(sim.Body):
    """One small thing on a straight way."""
    def __init__(self, start, speed=(0, 0, 0), swing=None):
        super().__init__(0)
        self.start, self.speed, self.swing = np.array(start, float), np.array(speed, float), swing

    def parts(self, t):
        at = self.start + np.outer(t, self.speed)
        if self.swing:
            at[:, 0] += self.swing(t)
        return [sim.Part(at, np.full(len(t), .5), 0 * t)]


def _empty(people=(), box=(0.5, 3.0, 1.0), device=(7.5, 3.0, 1.0), send=0.0):
    room = sim.Room((8.0, 6.0, 2.6), send=send, floor=send)
    return sim.Place({"d1": sim.Device(device, 10.0)}, list(people), box, room, furniture=0)


def test_strength_falls_as_in_free_space():
    place = _empty()
    row = place.rows(2)[0]
    assert row.rssi == pytest.approx(10 + 20 * math.log10(sim.WAVE / (4 * math.pi * 7)), abs=1)


def test_a_wall_adds_the_way_over_its_mirror_image():
    place = _empty(send=.45)
    got = place.wave(place.devices["d1"], np.zeros(1))[0]
    room, tx, rx = place.room, np.array([7.5, 3, 1.0]), np.array([.5, 3, 1.0])
    k = 2 * np.pi * (sim.HZ + 312_500 * np.array(R.NUMBER, float)) / sim.LIGHT
    want = np.zeros(52, complex)
    for i in range(-2, 3):
        for j in range(-2, 3):
            for m in range(-2, 3):
                if abs(i) + abs(j) + abs(m) <= 2:
                    q = [n * s + (x if n % 2 == 0 else s - x)
                         for n, s, x in zip((i, j, m), room.size, tx)]
                    d = math.dist(q, rx)
                    want += (-.45) ** (abs(i) + abs(j) + abs(m)) / d * np.exp(-1j * k * d)
    # The grid of 40 cm counts the phase of the middle carrier exactly.
    assert np.max(np.abs(got - want)) < 2e-3 * np.max(np.abs(want))


def test_who_walks_gives_the_doppler_shift_that_he_must():
    walker = Point((2, 5, 1.0), (.9, -.4, 0))
    place, t = _empty([walker]), np.arange(0, .5, 1 / 400)
    h = place.wave(place.devices["d1"], t)[:, 26] - _empty().wave(place.devices["d1"], t)[:, 26]
    tx, rx, at = np.array([7.5, 3, 1.0]), np.array([.5, 3, 1.0]), walker.start + .25 * walker.speed
    ahead = (tx - at) / np.linalg.norm(tx - at) + (rx - at) / np.linalg.norm(rx - at)
    must = float(walker.speed @ ahead) / sim.WAVE                  # turns a second
    got = np.polyfit(t, np.unwrap(np.angle(h)), 1)[0] / (2 * np.pi)
    assert got == pytest.approx(must, abs=.15) and abs(must) > 1


def test_a_chest_gives_the_swing_that_it_must():
    deep = .006
    chest = Point((3.0, 4.0, 1.0), swing=lambda t: deep * np.sin(2 * np.pi * .25 * t))
    place, t = _empty([chest]), np.linspace(0, 8, 200)
    h = place.wave(place.devices["d1"], t)[:, 26] - _empty().wave(place.devices["d1"], t)[:, 26]
    u = [(np.array(p) - chest.start) / np.linalg.norm(np.array(p) - chest.start)
         for p in ((7.5, 3, 1.0), (.5, 3, 1.0))]
    must = 2 * np.pi / sim.WAVE * 2 * deep * abs(u[0][0] + u[1][0])       # from end to end
    assert np.ptp(np.unwrap(np.angle(h))) == pytest.approx(must, rel=.03)
    d1, d2 = (np.linalg.norm(np.array(p) - chest.start) for p in ((7.5, 3, 1.0), (.5, 3, 1.0)))
    echo = math.sqrt(.5 / (4 * math.pi)) / (d1 * d2)
    assert .3 * echo < np.mean(np.abs(h)) <= echo * 1.001


def test_shadow_of_an_edge_and_of_a_body():
    far = np.array([1e3])
    assert abs(sim.behind(-far, far)[0] - 1) < .02                 # a wall takes everything
    assert abs(sim.behind(0 * far, far)[0] - .5) < .02             # an edge on the line half of it
    body = sim.Sitter(at=(4.0, 3.0), fidget=0)
    place = _empty([body])
    t = np.zeros(1)
    with_, without = (np.mean(np.abs(p.wave(p.devices["d1"], t)) ** 2) for p in (place, _empty()))
    assert -20 < 10 * math.log10(with_ / without) < -3            # who sits on the line: 3 to 20 dB


def test_breath_has_the_rate_that_was_asked_for_and_wanders():
    t = np.arange(0, 600, .1)
    b = sim.breath(t, 15.0, np.random.default_rng(3))
    ups = t[1:][(b[1:] > .3) & (b[:-1] <= .3)]
    assert 140 < len(ups) < 160 and .03 < np.std(np.diff(ups)) / 4 < .15
    assert b.min() >= 0 and b.max() < 1.7


# --- the chip ---------------------------------------------------------------------------
def test_rows_are_whole_numbers_of_the_usual_size_with_a_gain_in_steps():
    place = sim.Place(sim.spread(3, seed=2), seed=2)
    rows = place.rows(20)
    assert [r.t for r in rows] == sorted(r.t for r in rows)
    h = np.abs(R.waves([r.iq for r in rows]))
    assert 40 < h.mean() < 56 and {r.line for r in rows} == {"router", "d1", "d2"}
    assert all(-95 < r.rssi < -20 and r.agc is not None for r in rows)
    assert 1 < len({r.agc for r in rows if r.line == "d1"}) < 8


def test_a_chip_that_does_not_tell_its_gain():
    place = sim.Place(sim.spread(1), seed=2, chip=sim.Chip(told=False))
    assert all(r.agc is None and r.fft is None for r in place.rows(5))


def test_the_same_seed_gives_the_same_rows_and_the_truth_is_known():
    def place():
        return sim.Place(sim.spread(2), [sim.Walker(begin=5, end=20), sim.Sitter(fidget=0)], seed=4)
    assert place().rows(10) == place().rows(10)
    assert place().truth(2) == (0, 1) and place().truth(10) == (1, 1)
