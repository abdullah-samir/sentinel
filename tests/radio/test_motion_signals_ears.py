# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The waves of extra ears on their way into the signal chain, and its answer on the way back to the
page: one line for each device. The answers are written down here, except in the last test."""
from __future__ import annotations

import pytest

from core.radio.motion_lines import Line, Lines
from core.radio.motion_rooms import BOX, at_ear, plain
from core.radio.motion_signals import Signals
from core.radio.outposts import Heard
from tests.radio.simsignals import SimWorker, answer, line

IQ = b"\5\7" * 52
BOOK = {"b": "4711", "c": "4712"}


class Radar:
    """What ``part_motion.py`` does with it, on a clock of its own. The board says nothing."""

    def __init__(self) -> None:
        self.steady = 100.0
        self.worker = SimWorker(self)
        self.signals = Signals(self.worker)
        self.lines = Lines("02:00:00:00:00:01")
        for n, key in enumerate(("router", "d1", "d2", "p3")):
            kind = {"r": "router", "d": "fixed", "p": "phone"}[key[0]]
            self.lines.all[key] = Line(key, f"id-{key}", 0.0, n, kind=kind, point=n == 0,
                                       at="" if n == 0 else "router")
        self.ears = dict(BOOK)
        self.signals.begin(None)

    def run(self, seconds, *waves):
        """``waves``: (ear, key, how) of each quarter of a second."""
        for _ in range(round(seconds * 4)):
            self.steady += .25
            self.signals.hear_ears([(key, self.wave(ear, how)) for ear, key, how in waves],
                                   self.ears, self.steady)
            self.signals.turn(self.lines, self.steady, True)
        return self

    def wave(self, ear, how="d", **more):
        return Heard(**{**dict(ear=ear, at=self.steady - .1, number=1, how=how, rssi=-60, agc=30,
                               fft=4, rate=11, iq=IQ, router=0), **more})


@pytest.fixture
def radar():
    return Radar()


# --- into the chain ------------------------------------------------------------------------------
def test_the_process_is_told_of_every_line_once_for_each_ear(radar):
    radar.run(3, ("b", "d1", "d"))
    told = radar.worker.told
    assert set(told) == {e + k for e in ("", "b", "c") for k in ("router", "d1", "d2")}, \
        "a phone changes its own waves, at an ear, too"
    assert told["bd1"] == {"kind": "fixed", "point": False, "at": "router", "id": "id-d1/4711",
                           "ear": "4711"}
    assert told["d1"] == {"kind": "fixed", "point": False, "at": "router", "id": "id-d1"}
    assert " " not in told["bd1"]["id"], "whose.py puts two of them beside each other"


def test_the_waves_come_with_the_name_of_the_ear_and_only_of_known_lines(radar):
    radar.run(1)
    radar.run(1, ("b", "d1", "d"), ("c", "router", "r"), ("b", "router", "n"), ("b", "p3", "d"),
              ("d", "d1", "d"), ("b", "d99", "d"))
    assert {(r.line, r.how) for r in radar.worker.rows} == {("bd1", "d"), ("crouter", "r"),
                                                           ("brouter", "n")}
    r = radar.worker.rows[0]
    assert (r.rssi, r.agc, r.fft, r.rate, r.iq) == (-60, 30, 4, 11, IQ)
    later = radar.wave("b", rate=255, at=radar.steady)
    radar.signals.hear_ears([("d1", later)], radar.ears, radar.steady)
    assert radar.worker.rows[-1].rate is None, "an ear says 255 when it does not know"


@pytest.mark.parametrize("ears, most", [("b", 90), ("bc", 17), ("bcd", 12), ("bcdefghi", 11)])
def test_several_ears_bring_no_more_waves_of_a_line_than_are_of_use(radar, ears, most):
    radar.ears = {e: f"47{e}" for e in ears}
    radar.run(1, ("b", "d1", "d"))
    radar.worker.rows.clear()
    at = [200 + n / 90 for n in range(90)]
    for how in "dn":
        radar.signals.hear_ears([("d1" if how == "d" else "router", radar.wave(e, how, at=t))
                                 for t in at for e in ears], radar.ears, 201.0)
    got = {(e, how): [r.t for r in radar.worker.rows if r.line[0] == e and r.how == how]
           for e in ears for how in "dn"}
    assert all(min(9, most) < len(got[e, "d"]) <= most for e in ears)
    assert all(got[e, "d"] == got["b", "d"] for e in ears), "all keep the same receipts"
    assert all(len(got[e, "n"]) == 90 for e in ears), "of whom these are nobody knows yet"


def test_the_radar_runs_with_the_ears_alone(radar):
    """The board is broken, or somebody has pulled it out."""
    radar.worker.says = answer({"bd1": line(60, .99)})
    assert not radar.run(1).signals.raw
    radar.run(2, ("b", "d1", "d"))
    assert radar.signals.raw and radar.signals.moving
    radar.run(20)
    assert not radar.signals.raw, "now nobody hears anything"


def test_the_answers_of_the_devices_are_told_when_an_ear_has_waves_without_a_name(radar):
    ping = ("d1", 100.0, 100.01)
    radar.run(2, ("b", "d1", "d"))
    radar.signals.answered([ping], radar.steady)
    assert not radar.worker.pings
    radar.run(2, ("b", "router", "n"))
    said = []
    radar.worker.answered = lambda *more: said.append(more)
    radar.signals.answered([ping], radar.steady)
    assert said == [([ping], None, radar.steady, 0.0)], "of the board's clock nothing is known"


def test_a_letter_that_is_given_to_another_ear_begins_anew(radar):
    news = []
    who = radar.worker.who
    radar.worker.who = lambda x: (news.append(x), who(x))
    radar.run(3, ("b", "d1", "d"))
    news.clear()
    radar.ears = {"b": "9999", "c": "4712"}
    radar.run(3, ("b", "d1", "d"))
    gone, come = news
    assert gone == {"b" + k: None for k in ("router", "d1", "d2")}
    assert {x["ear"] for x in come.values()} == {"9999"} and set(come) == set(gone)
    radar.ears = {}
    radar.run(3)
    assert set(radar.worker.told) == {"router", "d1", "d2"}, "nobody but the box is left"


def test_who_is_not_watched_is_so_at_every_ear(radar):
    radar.worker.says = answer({"d1": line(), "bd1": line(60, .99), "bd2": line()})
    radar.run(3, ("b", "d1", "d"))
    radar.lines.all["d1"].on = False
    radar.run(3, ("b", "d1", "d"))
    assert radar.worker.out == {"d1", "bd1", "cd1"}
    assert set(radar.signals.said["lines"]) == {"d2"} and set(radar.signals.levels(
        radar.lines.all)) <= {"id-d2"}


# --- and out again --------------------------------------------------------------------------------
def test_the_page_knows_one_line_for_each_device(radar):
    radar.worker.says = {**answer({"d1": line(20, .9, rate=5.0), "bd1": line(70, .99, speed="walk"),
                                   "d2": line(), "bd2": line()}, ask=[("bd1", 90), ("d1", 90)]),
                         "ears": {"b": 1.0}}
    s = radar.run(3, ("b", "d1", "d")).signals
    assert set(s.said["lines"]) == {"d1", "d2"} and s.by_ear == {"d1": "b", "d2": ""}
    assert s.shown()["d1"][0] == 70 and s.speed == "walk"
    assert radar.lines.all["d1"].chain.rate == 28.0
    assert s.heard_by() == {"d1": {"": 5.0, "b": 28.0}, "d2": {"": 28.0, "b": 28.0}}
    assert s.shown_at == ["b", ""] and s.wants == {"d1": 90}
    assert s.beams(radar.lines) == [1] and s.ear_beams(radar.lines) == {"b": ["d1"]}


def test_a_percentage_comes_from_the_board_alone(radar):
    says = answer({"d1": line(), "bd1": line(70, .99)}, still=[(15, "bd2")])
    says["movers"].update(evidence=40.0, board=0.0)
    radar.worker.says = says
    s = radar.run(3, ("b", "d1", "d")).signals
    assert s.moving and not s.shows and s.evidence == 0.0
    assert s.seen_by(radar.lines.all) == [(28.0, 1.0, .8)], "how well the box sees by itself"
    assert [b.ears for b in s.breaths(radar.lines.all)] == [True]


def test_a_room_gets_the_loudness_of_every_ear_by_a_name_that_stays(radar):
    shift = {"now": -30.0, "floor": -40.0, "usual": -33.0, "spread": 3.0}
    radar.worker.says = answer({k: line(60, .99, shift=shift)
                                for k in ("d1", "bd1", "cd1", "brouter", "cd2")})
    got = radar.run(3, ("b", "d1", "d")).signals.levels(radar.lines.all)
    assert {k: x.ear for k, x in got.items()} == {
        "id-d1": BOX, at_ear("4711", "id-d1"): "b", at_ear("4712", "id-d1"): "c",
        at_ear("4711", "id-router"): "b", at_ear("4712", "id-d2"): "c"}
    assert {plain(k) for k in got} == {"id-d1", "id-d2", "id-router"}


def test_somebody_looks_inside_the_line_of_one_ear(radar):
    s = radar.run(3, ("b", "d1", "d")).signals
    s.look_inside("d1", radar.steady, "b")
    assert radar.worker.asked == "bd1"
    radar.worker.says = {**answer({"d1": line(), "bd1": line()}), "inside": {"line": "bd1", "n": 1}}
    radar.run(1, ("b", "d1", "d"))
    assert s.inside == {"line": "d1", "ear": "b", "n": 1}
    s.look_inside("d1", radar.steady)
    assert radar.worker.asked == "d1" and s.inside is None, "that was the ear's"


def test_without_an_ear_nothing_is_said_of_them(radar):
    radar.ears = {}
    says = answer({"d1": line(60, .99)})
    radar.worker.says = says
    radar.signals._came(radar.steady)
    s = radar.run(1).signals
    assert s.said is s._each and s.said["lines"] == says["lines"]
    assert s.by_ear == {"d1": ""} and s.shown_at == [""] and s.ear_beams(radar.lines) == {}
