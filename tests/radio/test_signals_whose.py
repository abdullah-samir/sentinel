# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Whose receipts are the ones without a name? In rooms made by physics it is known who sent each
one: nobody may get the waves of somebody else, in doubt they are thrown away, and the names are
found by the moments of the answers alone."""
from __future__ import annotations

import math
from collections import Counter

import numpy as np
import pytest

from core.radio.signals import whose as W
from core.radio.signals.mind import Chain
from core.radio.signals.pipe import Row
from core.radio.signals.whose import NAMELESS, PI, Look, Whose
from tests.radio import simwaves

OFF, LAG = 500.0, .009                     # the Pi's clock is ahead; the quickest line takes 9 ms


def room(count, seed):
    """A place with so many devices; the access point is none of them."""
    devices = simwaves.spread(count + 1, seed=seed)
    devices.pop("router", None)
    return simwaves.Place(dict(list(devices.items())[:count]), seed=seed)


class Air:
    """Everybody in ``place`` gets pings at moments of chance and confirms them ``caught`` of the
    time so that the board can read it; besides he talks now and then."""

    def __init__(self, place, seconds, asked=8.0, talk=1.0, caught=.8, only=None, seed=1, pi=True):
        self.random, self.place = np.random.default_rng(seed), place
        self.rows, self.pings, self.who = [], [], {}
        near = simwaves.Device((1.12, 1.0, .8), 0.0)
        for key, device in place.devices.items():
            own = [] if only is not None and key not in only else self._times(asked, seconds)
            heard = [t for t in own if self.random.random() < caught]
            self._send(key, device, heard + self._times(talk, seconds))
            if own:
                self._answers(key, own)
        router = self._times(5, seconds)
        self._answers("router", router)
        if pi:                             # it confirms every answer, close to the board
            self._send(PI, near, [a - OFF - .0002 for _, _, a in self.pings])
        self.rows.sort(key=lambda r: r.t)
        self.pings.sort(key=lambda p: p[2])

    def _times(self, rate, seconds):
        steps = self.random.exponential(1, int(rate * seconds))
        return list(np.cumsum(steps) / rate) if rate else []

    def _answers(self, key, acks):
        for t in acks:
            a = t + OFF + self.random.uniform(.0008, .002)
            self.pings.append((key, a - .006, a))

    def _send(self, key, device, t):
        t = np.sort(np.array([x for x in t if x > .01]))
        if not len(t):
            return
        got = self.place.chip.measure(self.place.wave(device, t), device.sent, self.random)
        for at, iq, dbm, agc, fft in zip(t, *got):
            while float(at) in self.who:
                at += 1e-5
            self.who[float(at)] = key
            self.rows.append(Row(float(at), "router", NAMELESS, int(dbm), int(agc), int(fft), iq))

    def play(self, whose, begin=0.0, end=1e9, told=True):
        """``[(when, row)]`` that got an owner."""
        out, now = [], begin
        while now < min(end, self.rows[-1].t + 1.5):
            now += .5
            if told:
                whose.told([p for p in self.pings if now - .5 < p[2] - OFF <= now], OFF + LAG,
                           now + OFF)
            rows = [r for r in self.rows if now - .55 < r.t <= now - .05]
            out += [(now, r) for r in whose.sort(rows, now)]
        return out

    def wrong(self, out):
        """Waves at somebody else's line; for a key without a name most of its waves say who."""
        by = {}
        for _, r in out:
            by.setdefault(r.line, Counter())[self.who[r.t]] += 1
        return sum(c.total() - (max(c.values()) if k.startswith("x") else c[k])
                   for k, c in by.items())

    def lost(self, out):
        got = {r.t for _, r in out}
        mine = [t for t, k in self.who.items() if k != PI]
        return sum(t not in got for t in mine) / len(mine)


def known(place, point="router"):
    w = Whose()
    w.who = {"router": {"kind": "router", "point": True},
             **{k: {"kind": "fixed", "at": point} for k in place.devices}}
    return w


@pytest.fixture(scope="module")
def home():
    """Six devices in a room, one minute."""
    place = room(6, seed=3)
    air, w = Air(place, 60), known(room(6, seed=3))
    return place, air, w, air.play(w)


def test_everybody_gets_his_name_and_his_own_waves(home):
    place, air, w, out = home
    assert {r.line for _, r in out} == set(place.devices), "all of them, and nobody else"
    first = {k: next(at for at, r in out if r.line == k) for k in place.devices}
    assert max(first.values()) <= 25
    assert air.wrong(out) <= len(out) / 200 and air.lost(out) < .2
    assert all(r.how == "d" for _, r in out)
    assert len({r.t for _, r in out}) == len(out), "each wave once"
    assert w.answer()["kept"] > .8 and w.answer()["others"] == {}


def test_the_box_knows_its_own_receipts_and_does_not_want_them(home):
    _, air, w, out = home
    own = [r.rssi for r in air.rows if air.who[r.t] == PI]
    others = [r.rssi for r in air.rows if air.who[r.t] != PI]
    assert not any(air.who[r.t] == PI for _, r in out)
    assert max(others) < w.loudest < np.quantile(own, .05)


def test_somebody_walks_about_and_nobody_gets_the_waves_of_another():
    walker = simwaves.Walker(way=((1.0, 3.0), (4.2, 2.0)), begin=30, end=60)
    place = room(6, seed=3)
    place.people.append(walker)
    air = Air(place, 60)
    out = air.play(known(place))
    walks = [(at, r) for at, r in out if r.t > 30]
    assert air.wrong(walks) <= len(walks) / 200
    assert len(walks) > .6 * sum(t > 30 for t, k in air.who.items() if k != PI)


def test_without_pings_devices_are_told_apart_but_have_no_name():
    place = room(4, seed=5)
    air, w = Air(place, 60, talk=6, asked=0, pi=False), known(place)
    out = air.play(w, told=False)
    keys = {r.line for _, r in out}
    assert len(keys) >= 3 and all(k.startswith("x") for k in keys)
    assert air.wrong(out) <= len(out) / 100
    assert set(w.answer()["others"]) == keys and w.loudest is None


def test_a_stranger_among_them_stays_without_a_name():
    place = room(5, seed=8)
    air, w = Air(place, 60, only=list(place.devices)[:4], talk=3), known(place)
    stranger = list(place.devices)[4]
    out = air.play(w)
    his = Counter(r.line for _, r in out if air.who[r.t] == stranger).most_common(1)[0]
    assert his[0].startswith("x") and his[1] > 60 and air.wrong(out) <= len(out) / 100


def test_a_phone_is_known_but_is_no_line():
    """It is asked like all others, and the radar does not count it among the lines."""
    place = room(4, 3)
    air, w = Air(place, 40), known(place)
    phone = list(place.devices)[1]
    del w.who[phone]
    out = air.play(w)
    assert not any(air.who[r.t] == phone for at, r in out if at > 15)
    assert phone in w.answer()["named"] and {r.line for _, r in out} == set(w.who) - {"router"}


def test_two_that_look_alike_are_told_apart_by_the_questions_or_not_at_all():
    place = room(3, seed=3)
    a, b, _ = place.devices
    place.devices[b] = place.devices[a]                            # the same place, to the inch
    air = Air(place, 90, talk=.3)
    out = air.play(known(place))
    both = [r for _, r in out if air.who[r.t] in (a, b) and not r.line.startswith("x")]
    assert {a, b} <= {r.line for r in both}
    assert sum(r.line != air.who[r.t] for r in both) <= len(both) / 30


def test_a_name_goes_when_somebody_else_answers_under_it():
    """The address belongs to another device now: the picture that had the name loses it."""
    place = room(4, seed=3)
    a, b = list(place.devices)[:2]
    air = Air(place, 50, only=[a], pi=False, talk=3)
    w = known(place)
    air.play(w)
    assert any(k.key == a for k in w.points["router"].looks)
    later = Air(place, 50, only=[b], pi=False, talk=3, seed=2)
    later.pings = [(a if k == b else k, s, t) for k, s, t in later.pings]
    for r in later.rows:
        later.who[r.t + 60] = later.who[r.t]
    later.rows = [r._replace(t=r.t + 60) for r in later.rows]
    later.pings = [(k, s + 60, t + 60) for k, s, t in later.pings]
    out = [r for at, r in later.play(w, begin=60) if at > 90 and r.line == a]
    assert len(out) > 50 and sum(later.who[r.t] == b for r in out) > .97 * len(out)


def test_the_boards_own_names_count_and_come_in_the_order_of_time():
    place = room(3, seed=3)
    air, a = Air(place, 40), list(place.devices)[0]
    air.rows = [r._replace(line=a, how="d") if air.who[r.t] == a and i % 9 == 0 else r
                for i, r in enumerate(air.rows)]
    out = air.play(known(place))
    named = [r for r in air.rows if r.how == "d"]
    assert len(named) > 20 and set(named) <= {r for _, r in out}
    times = [r.t for _, r in out if r.line == a and r.t > 20]
    assert times == sorted(times)


def test_an_older_board_changes_nothing():
    place = room(2, seed=3)
    rows = place.rows(5) + [Row(5.0, PI, "t", -15, 1, 1, bytes(range(104)))]
    w = known(place)
    w.told([("d1", 1.0, 1.01)], OFF, OFF)
    assert w.sort(rows, 5.0) == rows[:-1] and not w.works(5.0)
    assert "whose" not in Chain().look(rows, 5.0)


def test_without_the_gains_the_strength_in_dbm_has_to_do():
    place = room(4, seed=3)
    air = Air(place, 60)
    air.rows = [r._replace(agc=None, fft=None) for r in air.rows]
    out = air.play(known(place))
    assert {r.line for _, r in out} == set(place.devices)
    assert air.wrong(out) <= len(out) / 100 and air.lost(out) < .3


def test_nonsense_does_no_harm():
    place, random = room(3, seed=3), np.random.default_rng(4)
    air, w = Air(place, 30), known(place)
    odd = [Row(float(random.uniform(0, 30)), "router", NAMELESS,
               None if k % 3 else int(random.integers(-128, 0)), None if k % 5 == 0 else 255, -128,
               bytes(104) if k % 7 == 0 else random.bytes(104)) for k in range(900)]
    air.rows = sorted(air.rows + odd, key=lambda r: r.t)
    for r in odd:
        air.who.setdefault(r.t, "nobody")
    out = air.play(w)
    good = [r for _, r in out if air.who[r.t] != "nobody"]
    assert {r.line for r in good} >= set(place.devices)
    assert sum(air.who[r.t] == "nobody" for _, r in out) <= 3
    assert len(w.points["router"].looks) <= W.MOST
    chain = Chain()
    for bad in ({"asked": 7}, {"asked": [[1]], "lag": 1.0, "to": 2.0},
                {"asked": [], "lag": None, "to": "x"}, {"asked": [["a", "b", "c"]]}):
        chain.pings(bad)
    chain.look(air.rows[:200], 5.0)


def test_a_board_that_begins_anew_is_learned_anew():
    place = room(3, seed=3)
    w = known(place)
    Air(place, 30).play(w)
    again = Air(place, 40, seed=2)
    out = again.play(w)                                            # its clock is at 0 again
    late = [(at, r) for at, r in out if at > 25]
    assert {r.line for _, r in late} >= set(place.devices)
    assert again.wrong(late) <= len(late) / 100


def test_the_whole_chain_sees_a_walk_beside_devices_that_only_send_receipts():
    walker = simwaves.Walker(way=((1.0, 3.0), (4.2, 2.0)), begin=50, end=70)
    place = room(5, seed=3)
    place.people.append(walker)
    air, chain = Air(place, 70), Chain()
    chain.who({"router": {"kind": "router", "point": True}})
    chain.who({k: {"kind": "fixed", "at": "router"} for k in place.devices})
    calm, moves, now = [], [], 0.0
    while now < 70:
        now += .5
        chain.pings({"asked": [list(p) for p in air.pings if now - .5 < p[2] - OFF <= now],
                     "lag": OFF + LAG, "to": now + OFF})
        said = chain.look([r for r in air.rows if now - .55 < r.t <= now - .05], now)
        assert set(said["lines"]) <= set(place.devices) | set(said["whose"]["others"])
        if 30 < now < 49:
            calm.append(said["movers"]["least"])
        if now > 54:
            moves.append(said["movers"]["least"])
    assert set(said["lines"]) >= set(place.devices)
    assert np.mean(np.array(calm) > 0) < .06 and np.mean(np.array(moves) > 0) > .8
    assert max(moves) == 1 and math.isfinite(said["whose"]["kept"])


def test_the_rate_of_a_receipt_makes_another_sender_less_likely_but_proves_nothing(home):
    look = Look("x1", "x1", np.ones(52, np.complex64), .01, 0.0)
    rates = np.array([9, 11, -1])
    assert np.allclose(look.speed(rates)[:2], -np.log(8)) and look.speed(rates)[2] == 0
    for _ in range(100):
        look.add(Row(1.0, "router", NAMELESS, -60, 30, 0, b"", 11), look.still, 0.0, 0.0, None)
    usual, other = look.speed(rates)[1], look.speed(rates)[0]
    assert usual > -.1 and -7 < other < -4
    place, _, _, _ = home                                  # the same place, all rates told
    air = Air(place, 60)
    speed = {k: 9 if i % 2 else 11 for i, k in enumerate([*place.devices, PI])}
    air.rows = [r._replace(rate=speed[air.who[r.t]]) for r in air.rows]
    w = known(place)
    out = air.play(w)
    assert air.wrong(out) <= len(out) / 200 and air.lost(out) < .2
    assert {r.rate for _, r in out} == {9, 11}
