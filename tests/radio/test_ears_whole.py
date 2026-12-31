# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""From the air to the page's lines: two invented ears hear a room that physics makes, send signed
packets over an invented Wi-Fi, ``Outposts`` takes them, the real chain looks at them beside the
waves of the board. No socket, no process, no board, and a clock that the test turns."""
from __future__ import annotations

import random

import pytest

from core.radio import protocol
from core.radio.motion_lines import Line, Lines
from core.radio.motion_rooms import plain
from core.radio.motion_signals import Signals
from core.radio.signals.mind import Chain
from tests.radio import simwaves
from tests.radio.simear import ROUTER, Flat, Way
from tests.radio.simears import Many
from tests.radio.simsignals import SimWorker

START, UP = 1000.0, 600.0                  # the Pi's clock at the beginning, and the board's
BIG = simwaves.Room((9.0, 7.0, 2.6))
KEYS = ["router", "d1", "d2", "d3"]
MAC = {k: ROUTER if k == "router" else f"02:00:00:00:01:0{k[1]}" for k in KEYS}


class OfEar:
    """What one ear asks for: the rows of whole seconds, with the plain keys."""

    def __init__(self, many: Many, letter: str) -> None:
        self.many, self.letter = many, letter

    def rows(self, seconds, start):
        return [r._replace(line=r.line[1:])
                for r in self.many.rows(seconds, start, only=(self.letter,))]


class Home:
    """The dashboard's side, as ``part_motion.py`` does it four times a second."""

    def __init__(self, root, people=(), named=.7, seed=5):
        place = simwaves.Place(simwaves.spread(4, seed=seed, room=BIG, rate=6.0), list(people),
                               (.8, .8, .8), BIG, seed=seed)
        self.many = Many(place, {"b": (8.2, 6.2, .8), "c": (8.0, .6, 1.0)},
                         {"b": named, "c": named})
        self.flat = Flat(root, {"b": "Kitchen", "c": "Office"}, start=START,
                         keys={mac: k for k, mac in MAC.items()},
                         places={e: OfEar(self.many, e) for e in "bc"},
                         way=lambda n: Way(lost=.01, late=.02, twice=.01, seed=n))
        self.random, self.shelf, self.up, self.starts = random.Random(1), None, UP, 0
        self.asked, self.board, self.quarters = [], True, 0
        self.dashboard()

    @property
    def steady(self):
        return self.flat.at

    def dashboard(self):
        """It is started, once more perhaps: only the shelf is left, and the book of the ears."""
        self.worker = SimWorker(self)
        self.worker.chain = Chain()
        if self.shelf is not None:
            self.worker.chain.load(self.shelf)
        self.signals, self.lines = Signals(self.worker), Lines(ROUTER)
        self.signals.begin(None)
        for n, k in enumerate(KEYS):
            self.lines.all[k] = Line(k, f"id-{k}", START, n, point=n == 0, heard=START,
                                     kind="fixed" if n else "router", at="router" if n else "")
            self.lines._by_number[n] = k
        self.flat.receiver()
        self.want()

    def want(self):
        self.flat.outposts.want({n: (MAC[k], n == 0) for n, k in enumerate(KEYS)},
                                self.signals.ear_beams(self.lines))

    def run(self, seconds):
        """The answers of the chain, twice a second."""
        out = []
        for i in range(round(seconds * 4)):
            if self.quarters % 4 == 0:
                self._second(START + self.quarters / 4)
            self.quarters += 1
            self.flat.run(.25)
            self._hears()
            waves = [(self.lines.with_number(x.number).key, x) for x in self.flat.outposts.take()]
            self.signals.hear_ears(waves, {"b": "4711", "c": "4712"}, self.steady)
            told = [p for p in self.asked if p[2] <= self.steady]
            self.asked = [p for p in self.asked if p[2] > self.steady]
            self.signals.answered(told, self.steady)
            self.signals.turn(self.lines, self.steady, True)
            out += [self.signals.said] if i % 2 else []
        return out

    def _second(self, at):
        """All that is in the air until the next one."""
        self._rows = self.many.rows(1.0, at, only=("",))
        for r in self._rows:
            answered = r.t + self.random.uniform(.0008, .002)
            self.asked.append((r.line, answered - .006, answered))
        self.asked.sort(key=lambda p: p[2])

    def _hears(self):
        got = [r for r in self._rows if r.t <= self.steady]
        self._rows = [r for r in self._rows if r.t > self.steady]
        if not got or not self.board:
            return
        up = self.steady - START + self.up
        rows = tuple((round((self.steady - r.t) * 1e4), KEYS.index(r.line), r.how, r.rssi, r.agc,
                      r.fft, 11, r.iq) for r in got)
        self.signals.hear(protocol.Raw(rows, round(up * 1000)), self.lines, self.steady,
                          self.steady + .009, self.starts)


def rates(home):
    return {ear: round(sum(x.get(ear, 0) for x in home.signals.heard_by().values()))
            for ear in ("", "b", "c")}


@pytest.fixture(scope="module")
def lived(tmp_path_factory):
    """Half a minute of calm, then somebody walks near the ear "b"."""
    walker = simwaves.Walker(3, way=((8.4, 4.6), (6.9, 6.4), (8.3, 5.2)), begin=START + 30,
                             end=START + 45)
    home = Home(tmp_path_factory.mktemp("home"), [walker])
    calm = home.run(30)
    return home, calm, home.run(12)


def test_the_waves_of_two_ears_come_to_the_page_as_one_line_for_each_device(lived):
    home, calm, _walk = lived
    s = home.signals
    assert set(calm[-1]["lines"]) == set(KEYS) and set(s.by_ear) == set(KEYS)
    assert all(x > 12 for x in rates(home).values()), "four senders, six waves a second each"
    assert set(s.said["ears"]) == {"b", "c"}
    names = s.levels(home.lines.all)
    assert {x.ear for x in names.values()} == {"box", "b", "c"}
    assert {plain(k) for k in names} == {f"id-{k}" for k in KEYS} and len(names) == 12


def test_receipts_without_a_name_find_their_sender_at_every_ear(lived):
    """A third of them come so, and nothing but the moments of the answers tells whose they are."""
    home, calm, _walk = lived
    assert min(calm[-1]["ears"].values()) > .8, "after half a minute"
    assert home.worker.chain.moments.helped > 40


def test_who_walks_beside_an_ear_is_seen_and_calm_stays_calm(lived):
    _home, calm, walk = lived
    assert not any(s["movers"]["least"] for s in calm[20:])
    assert sum(s["movers"]["least"] for s in walk[6:]) > .8 * len(walk[6:])


def test_an_ear_that_dies_a_board_that_falls_and_a_new_start_of_the_dashboard(tmp_path):
    home = Home(tmp_path)
    home.run(40)
    learned = home.signals.said["lines"]["d1"]["learned"]
    home.flat.ears["b"].die()                                  # its charger was pulled out
    said = home.run(8)
    assert rates(home)["b"] == 0 and rates(home)["c"] > 12 and rates(home)[""] > 12
    assert "b" not in home.signals.by_ear.values(), "nobody listens to one that is silent"
    home.up, home.starts = home.up - 647.0, 1                  # the board has begun again
    said += home.run(6)
    assert rates(home)[""] > 12, "for the chain it was a pause"
    home.board = False                                         # ... and now it is gone
    said += home.run(8)
    assert rates(home) == {"": 0, "b": 0, "c": rates(home)["c"]} and home.signals.raw
    assert set(home.signals.by_ear.values()) == {"c"}
    home.board = True
    home.flat.ears["b"].begin(home.steady)
    said += home.run(8)
    assert min(rates(home).values()) > 12, "all are back"
    assert not any(s["movers"]["least"] for s in said), "nobody was there all the time"
    home.shelf = home.worker.chain.put_by()
    home.dashboard()
    home.run(8)
    assert min(rates(home).values()) > 12
    again = {k: x["learned"] for k, x in home.signals._each["lines"].items()}
    assert learned > .5 and min(again.values()) > .5, "it goes on with what it had learned"
