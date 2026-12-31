# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The movement radar with two ears: the board on 2.4 GHz and the Pi's own chip on 5 GHz. What the
board's lines say must be the same to the last digit, whether the second ear is there or not."""
import math
from dataclasses import replace

import numpy as np
import pytest

from core.radio import protocol
from core.radio.known import Device, Home, Known
from core.radio.measure import Measured
from core.radio.motion_lines import AGAIN_S, OTHER_S, SENDERS, Lines
from core.radio.motion_signals import _keys, _name
from core.radio.signals import movers as V
from core.radio.signals.front import Front
from core.radio.signals.mind import Chain
from core.radio.signals.rows import NUMBER, WAVE, Row, length, raw
from tests.radio import simwaves as sim
from tests.radio.simsignals import line
from tests.radio.test_signals_movers import seen, walk

FIVE = sim.FIVE
ROUTER, POINT_5, PI = "00:00:5E:00:53:01", "00:00:5E:00:53:02", "00:00:5E:00:53:10"
LAMP, CAMERA, THEIRS = "00:00:5E:00:53:34", "00:00:5E:00:53:36", "00:00:5E:00:53:A1"
HOME = Home(router=("192.0.2.1", ROUTER), own=frozenset({PI}), ready=True,
            points={})
BOOK = Known((Device(LAMP.lower(), LAMP, "192.0.2.52", "lamp", "smart_device", named=True),
              Device(CAMERA.lower(), CAMERA, "192.0.2.54", "camera", "camera", named=True)),
             ready=True)


# --- the length of the wave belongs to the line ---------------------------------------------------
@pytest.mark.parametrize("told", [
    None, {}, {"wave": None}, {"wave": "0.05"}, {"wave": 1}, {"wave": math.nan}, {"wave": 0.0},
    {"wave": -.05}, {"wave": 5.0}, [], "wave"])
def test_who_tells_no_length_or_nonsense_is_a_line_of_the_board(told):
    assert length(told) == WAVE


def test_on_the_boards_band_nothing_is_multiplied():
    assert length({"wave": FIVE}) == FIVE
    assert V.quicker(WAVE) == 1.0 and 2.1 < V.quicker(FIVE) < 2.2


def test_the_same_step_is_the_same_speed_on_both_bands():
    """On a shorter wave everything goes by quicker by just that; the words must not."""
    r = np.random.default_rng(11)
    slow, quick = [], []
    for metres, into in ((.3, slow), (1.1, quick)):
        for _ in range(6):
            s = replace(seen(r, 1300, move=walk(r, metres * V.quicker(FIVE))), wave=FIVE)
            into.append(V.Memory.of(s).speed())
    assert None not in slow + quick
    assert np.median(slow) == pytest.approx(.3, rel=.35)
    assert np.median(quick) == pytest.approx(1.1, rel=.35)


def test_what_is_too_quick_for_the_chips_waves_gets_no_speed():
    """They come at least 8 ms apart. In that time a slow step turns a wave a little, a quick one
    any number of times: that must not be taken for a slow one."""
    def speeds(metres):
        for seed in range(8):
            r, t = np.random.default_rng(seed), .0085 * np.arange(900)
            way = walk(r, metres * V.quicker(FIVE))(t)
            yield V.Memory.of(replace(seen(r, 900), t=t, now=t[-1], wave=FIVE,
                                      z=way + r.standard_normal(way.shape))).speed()
    assert np.median(list(speeds(.5))) == pytest.approx(.5, rel=.3)
    assert list(speeds(4.0)).count(None) >= 7


def test_lines_of_both_bands_are_looked_at_together_and_each_by_its_own_measure():
    r = np.random.default_rng(13)
    board = [seen(r, 160) for _ in range(4)]
    chip = [replace(seen(r, 160), wave=FIVE) for _ in range(3)]
    mixed = V.looks([board[0], chip[0], board[1], chip[1], chip[2], board[2], board[3]], 2.5)
    apart = V.looks(board, 2.5)
    for i, j in ((0, 0), (2, 1), (5, 2), (6, 3)):
        assert mixed[i].ratio == apart[j].ratio and mixed[i].alike == apart[j].alike
    assert None not in mixed


@pytest.mark.parametrize("wave", [V.WAVE, FIVE])
def test_a_sender_whose_waves_are_all_the_same_does_not_silence_the_others(wave):
    r = np.random.default_rng(13)
    good = [seen(r, 160) for _ in range(3)]
    stuck = replace(seen(r, 160), wave=wave)
    stuck.z[:] = 0
    alone, mixed = V.looks(good, 2.5), V.looks([*good, stuck], 2.5)
    assert mixed[3] is None and [x.ratio for x in mixed[:3]] == [x.ratio for x in alone]
    said = V.Movers().judge(0.0, {"a": good[0], "b": good[1], "x": stuck})
    assert {"a", "b"} <= set(said.lines)


# --- the chain with two ears -----------------------------------------------------------------------
def said_of(place, other, seconds, names, pings=()):
    """All that a chain says about the board's lines, with or without the other ear."""
    chain, rows, i, out = Chain(), place.rows(seconds), 0, []
    told = {k: {"kind": "fixed"} for k in place.devices}
    if other is not None:
        rows = sorted(rows + [r._replace(how="t", rate=11) for r in other.rows(seconds)],
                      key=lambda r: r.t)
        told.update({k: {"kind": "fixed", "wave": FIVE} for k in other.devices})
    chain.who(told)
    for now in np.arange(.5, seconds, .5):
        j = i
        while j < len(rows) and rows[j].t < now:
            j += 1
        said = chain.look(rows[i:j], float(now))
        i = j
        out.append((said, {k: v for k, v in said["lines"].items() if k in names}))
    return out


def test_the_boards_lines_say_the_same_with_and_without_the_second_ear():
    somebody = sim.Walker(way=((1.0, 3.0), (4.2, 2.0)), begin=22)
    two = sim.Place(sim.spread(3, seed=8), [somebody], seed=8)
    five = sim.Place({f"D{i}": d for i, d in enumerate(sim.spread(2, seed=9).values())},
                     [somebody], (1.15, 1.0, .8), seed=8, long=FIVE)
    alone, both = (said_of(two, other, 34, two.devices) for other in (None, five))
    assert [x for _, x in alone] == [x for _, x in both]
    heard = both[-1][0]["lines"]
    assert set(heard) == {*two.devices, *five.devices}
    prints = [{k: p for k, p in said["prints"].items() if k in two.devices} for said, _ in both]
    assert prints == [said["prints"] for said, _ in alone]
    assert not any(said["movers"]["least"] for said, _ in both[:42])
    assert max(said["least"] for said, _ in both) == 1, "one person is one on both bands"


def test_the_second_ear_alone_finds_who_comes_in():
    somebody = sim.Walker(way=((1.0, 3.0), (4.2, 2.0)), begin=45)
    five = sim.Place({f"D{i}": replace(d, rate=20.0)
                      for i, d in enumerate(sim.spread(4, seed=8).values())}, [somebody], seed=8,
                     long=FIVE)
    nobody = sim.Place({}, seed=8)
    said = said_of(nobody, five, 60, five.devices)
    moving = [bool(x["movers"]["least"]) for x, _ in said]
    assert not any(moving[:89]) and sum(moving[92:]) > .7 * len(moving[92:])


@pytest.mark.parametrize("long, apart", [(FIVE, True), (WAVE, False)])
def test_a_router_that_calls_from_two_antennas_in_turns_is_known_on_five(long, apart):
    """So it was on the real chip on 30 December 2026: two pictures, .08 of a wave from each other,
    one as often as the other, and in each of them little noise. Taken for one, the router was
    never known, and every call looked like a movement. The board's lines are judged as before."""
    calls = replace(sim.spread(1, seed=5, rate=9.8)["router"], second=.042, turned=.5)
    calm = sim.Chip(told=False, each=.006, shake=.006, halves=0.0, delay=3.5, level=80.0,
                    ripple=0.0, seed=5, wave=long)
    rows = sim.Place({"router": calls}, seed=5, long=long, chip=calm).rows(60)
    front, i = Front(wave=lambda key: long), 0
    for now in np.arange(.5, 60, .5):
        j = i
        while j < len(rows) and rows[j].t < now:
            j += 1
        front.add(rows[i:j])
        i = j
        if now == 8:
            early = front.streams(now)["router"]
    last = front.streams(60.0)["router"]
    assert (early.other is not None) == (last.other is not None) == apart
    if apart:
        assert last.learned > .9
        assert .6 < len(last.t) / len(last.other.t) < 1.7


def test_who_calls_from_two_antennas_is_no_movement_while_nobody_knows_it_yet():
    """The same router, from its first call on. On the real chip the radar said "Movement" for the
    first seven seconds, each time that it began."""
    calls = replace(sim.spread(1, seed=5, rate=9.8)["router"], second=.06, turned=.5)
    calm = sim.Chip(told=False, each=.006, shake=.006, halves=0.0, delay=3.5, level=80.0,
                    ripple=0.0, seed=5, wave=FIVE)
    rows = sim.Place({"router": calls}, seed=5, long=FIVE, chip=calm).rows(30)
    chain = Chain()
    chain.who({"router": {"kind": "router", "wave": FIVE}})
    assert not any(moving(chain, rows, 30))
    front = Front(wave=lambda key: FIVE)
    front.add([r for r in rows if r.t < 2])
    assert not front.streams(2.0)["router"].asked
    front.add([r for r in rows if r.t > 2])
    assert front.streams(30.0)["router"].asked


def two_widths(seconds, seed, mixed=False, rate=3.5):
    """The receipts of a device as the real chip measured them: 20 or 80 MHz wide, by turns, each
    sent in its own way, and both from two antennas, the second one 200 ns later. How strong that
    one is goes one small step up or down from frame to frame."""
    r = np.random.default_rng(seed)
    n = r.poisson(rate * seconds)

    def way():
        late = (0, 60e-9 * r.random() + 20e-9, 150e-9)
        return sum(a * np.exp(-2j * np.pi * (NUMBER * 312_500 * d + p))
                   for a, d, p in zip((1, .5, .3), late, r.random(3)))
    first, second = way(), way() * np.exp(-2j * np.pi * NUMBER * 312_500 * 200e-9)
    t, wide = np.sort(r.uniform(0, seconds, n)), r.random(n) < .6
    step = r.choice([-1, 0, 1], n, p=[.22, .5, .28])[:, None]
    shape = np.where(wide[:, None], 1 + .25 * np.exp(1j * (.4 + NUMBER / 9)), 1)
    h = first * shape + second * (.8 + .12 * step) * np.where(wide[:, None], .9, 1)
    h = h / np.sqrt(np.mean(np.abs(h) ** 2, axis=1))[:, None]
    h = h + .0067 * (r.normal(size=h.shape) + 1j * r.normal(size=h.shape))
    h = h * np.exp(1j * (r.uniform(0, 6.28, n)[:, None] + r.normal(0, .12, n)[:, None] * NUMBER))
    waves = raw(h * 96 / np.abs(h).max(axis=1)[:, None])
    return [Row(float(a), "D1", "w" if w and not mixed else "t", -60, None, None, b, 11)
            for a, w, b in zip(t, wide, waves)]


def moving(chain, rows, seconds):
    out, i = [], 0
    for now in np.arange(.5, seconds, .5):
        j = i
        while j < len(rows) and rows[j].t < now:
            j += 1
        out.append(bool(chain.look(rows[i:j], float(now))["movers"]["least"]))
        i = j
    return out


@pytest.mark.parametrize("seed", [1, 4, 6])
@pytest.mark.parametrize("mixed", [False, True])
def test_a_device_that_answers_in_two_widths_is_no_movement(seed, mixed):
    """In ten quiet minutes in the night of 31 December 2026 such a device, together with the
    receipts of the router, looked like somebody who walks in 404 of 1,200 answers. Each width is a
    kind of frame of its own now. Even if they were mixed, what is not known yet is no movement."""
    chain = Chain()
    chain.who({"D1": {"kind": "fixed", "wave": FIVE}})
    assert not any(moving(chain, two_widths(120, seed, mixed), 120))


def test_of_the_pis_chip_only_the_directions_of_its_noise_make_a_line_known():
    """How large it is on average is known after seconds, and says nothing about how much louder the
    smooth directions are. Whoever moves from the beginning is found on the board's lines at once, on
    the chip's only when its noise is known."""
    def level(known, learned=.6):
        return usual.level(False, learned, V.CHIP_LEVEL, known=known)
    usual = V.Usual()
    assert [level(n) for n in (0, 208, 5000)] == [150, 1, 1]
    limits = [level(n) for n in range(0, 208, 8)]
    assert limits == sorted(limits, reverse=True) and level(8) < 50 and 3 < level(200) < 5
    assert usual.level(False, .5, V.FIRST_LEVEL) == pytest.approx(12 ** .5 ** .5)
    usual._low, usual._moves = .8, True                        # somebody was there all the time
    assert usual.level(False, 0.0, V.FIRST_LEVEL) == .8
    assert level(0) == 150 and level(208, 1.0) == 1


def test_a_picture_of_one_band_is_never_taken_for_the_other(tmp_path):
    """The same device, kept on the card for each band by itself."""
    from core.radio.motion_lines import Lines
    from core.radio.motion_signals import Signals
    told = {}

    class Worker:
        def __getattr__(self, name):
            return lambda *a, **k: None

        def who(self, news):
            told.update(news)
    s, all_ = Signals(Worker()), Lines(None)
    s._wave = FIVE
    line = all_._new("d", "02:00:00:00:00:03", 0.0)
    s._tell(all_)
    line.band = "5"
    s._tell(all_)
    assert told["d1"] is None and told["D1"]["id"] == "5 02:00:00:00:00:03"
    assert told["D1"]["wave"] == FIVE


# --- who is on which band --------------------------------------------------------------------------
def frame(mac, at=0.0, point=False, dbm=-60):
    return Measured(at, mac, dbm, 11 if point else 16, point, b"\1" * 104)


def lines(*rows):
    out = Lines(ROUTER)
    out.router(0.0, "Router", "192.0.2.1", -50)
    out.who(protocol.Who(tuple(rows)), BOOK, HOME, {}, 0.0)
    return out


def named(all_, name):
    return next(x for x in all_.all.values() if x.name == name)


def test_who_is_heard_on_5_ghz_joins_with_the_name_from_the_address_book():
    all_ = lines()
    rows = [frame(LAMP), frame(POINT_5, point=True), frame(THEIRS, point=True), frame(PI)]
    got = all_.five(rows, BOOK, HOME, {THEIRS: "Next door"}, 1.0)
    lamp = named(all_, "lamp")
    assert lamp.band == "5" and lamp.number is None and lamp.ip == "192.0.2.52"
    assert named(all_, "Next door").kind == "light" and named(all_, "Next door").band == "5"
    assert len(got) == 3 and PI not in [r.mac for _, r in got], "the box itself is no line"
    assert all(THEIRS.lower() not in (x.key, x.ident) for x in all_.all.values())


def test_a_device_goes_to_the_other_band_only_when_it_is_silent_on_the_old_one():
    all_ = lines(protocol.Sender(1, LAMP, 0, True))
    lamp, at = named(all_, "lamp"), 0.0
    key = lamp.key

    def quarter(board, chip):
        nonlocal at
        at += .25
        all_.waves(protocol.Waves((protocol.Wave(1, 5, 5 if board else 0, -60),)), at)
        return all_.five([frame(LAMP, at, dbm=-70)] * chip, BOOK, HOME, {}, at)
    for _ in range(20):
        assert quarter(True, 1) == [], "it still speaks here: a few frames there are no move"
    assert lamp.band == "2.4"
    moved = [bool(quarter(False, 3)) for _ in range(24)]
    assert lamp.band == "5" and lamp.key == key and moved.index(True) == int(4 * OTHER_S)
    assert lamp.samples > 5
    for _ in range(int(4 * OTHER_S) + 2):
        quarter(True, 0)
    assert lamp.band == "2.4" and lamp.samples > 5


def test_new_numbers_of_the_board_are_no_matter_for_who_is_on_5_ghz():
    all_ = lines(protocol.Sender(1, CAMERA, 0, True))
    for i in range(20):
        all_.five([frame(LAMP, i / 4), frame(THEIRS, i / 4, True)], BOOK, HOME, {}, i / 4)
    before = {k for k, x in all_.all.items() if x.band == "5"}
    all_.numbers_anew()
    assert len(before) == 2 and before <= set(all_.all)
    assert named(all_, "lamp").samples > 0


def test_a_thousand_strangers_are_no_flood():
    all_ = lines()
    for i in range(3 * SENDERS):
        all_.five([frame(f"02:00:00:00:{i // 256:02X}:{i % 256:02X}")], BOOK, HOME, {}, i / 4)
        all_.leave(i / 4)
    assert len(all_._by_mac) <= 7 * SENDERS and AGAIN_S < 60


# --- names in the process --------------------------------------------------------------------------
def test_a_line_of_5_ghz_has_a_name_of_its_own_in_the_process_and_nowhere_else():
    assert (_name("d12", "2.4"), _name("d12", "5"), _name("router", "5")) == ("d12", "D12", "ROUTER")
    said = {"lines": {"d1": line(), "D12": line(80, .99)}, "prints": {"D12": "abc"},
            "still": [{"rate": 15.0, "sure": .9, "lines": ["D12", "d1"], "swing": []}],
            "movers": {"least": 1, "groups": [["D12"], ["d1"]]},
            "ask": [{"line": "D12", "rate": 90}], "inside": {"line": "D12"}, "least": 1}
    out = _keys(said)
    assert set(out["lines"]) == {"d1", "d12"} and set(out["prints"]) == {"d12"}
    assert out["still"][0]["lines"] == ["d12", "d1"] and out["ask"] == [{"line": "d12", "rate": 90}]
    assert out["movers"]["groups"] == [["d12"], ["d1"]] and out["inside"]["line"] == "d12"
    assert "D12" in said["lines"], "the answer itself is left as it was"
    calm = {"lines": {"d1": line()}}
    assert _keys(calm) is calm and _keys({}) == {}
