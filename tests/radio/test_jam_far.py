# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The jamming alarm on 5 GHz: it learns by itself, tells a silence and never its cause, and calls
nothing a disturbance that is none: a stick that is away, a router that moves or waits for a radar."""
from dataclasses import replace

import pytest

from core.radio import files, jam_book, jam_far, protocol
from core.radio.far_ear import Ear
from core.radio.known import Point
from core.radio.part_jam import JamPart
from tests.radio import simboard as sim
from tests.radio.helpers import START, home
from tests.radio.simfar import HIGH
from tests.radio.test_jam_live import Quick, learned_book
from tests.radio.test_proof_far import lab_with_stick

FAR_ROW = {"n": 360, "frames": 60.0, "own": .95, "peak": [0, 0, 0]}
NEXT = "00:00:5E:00:53:77"


def far_book(channel=36, rows=24) -> dict:
    return {"v": 1, "at": START, "spells": [], "places": {
        f"{HIGH}/{channel}": {"at": START, "rows": [FAR_ROW] * rows, "calm": []}}}


class QuickFar(Quick):
    """Beside the board there is a stick on 5 GHz. ``hear5``: (frames a second, share of the
    router's calls, share of a neighbour's calls, share of the time that is reserved)."""

    def __init__(self, book=None, channel=36, learned=True) -> None:
        super().__init__(learned_book())
        self.files[jam_far.NAME] = book
        self.five = Ear("5", True, channel, state="on", stretch=1, learned=learned)
        self.hear5, self.up5 = (80, .96, .9, .02), 0
        here = home()
        self.where = replace(here, points={**here.points, HIGH: Point(
            HIGH, sim.OWN_NAME, channel, "router")})
        self.part.start()

    ears = lambda self: {"5": self.five}                                # noqa: E731

    def run(self, seconds: float, step: float = 2.5) -> "QuickFar":
        for _ in range(round(seconds / step)):
            super().run(step, step)
            self.up5 += round(1000 * step)
            if self.five.on and self.up5 % 5000 == 0:
                self._lines5()
        return self

    def _lines5(self) -> None:
        fps, own, others, reserved = self.hear5
        self.ear = "5"
        nav = round(5000 * reserved)
        self.said = protocol.Count(5000, self.five.channel, mgmt=min(100, 4 * fps),
                                   data=max(0, 4 * fps - 100), ctrl=fps, rts=nav // 20, cts=nav // 20, nav_ms=nav)
        self.part.frame({"t": "far"}, 0)
        if self.up5 % 10_000 == 0:
            self.said = protocol.Beacons(tuple(
                protocol.Beacon(b, rssi=dbm, heard=round(97.6 * share))
                for b, dbm, share in ((HIGH, -55, own), (NEXT, -80, others))),
                self.five.channel, self.up5)
            self.part.frame({"t": "far"}, 0)
        self.said, self.ear = None, "2.4"

    def stick(self, **new) -> "QuickFar":
        self.five = replace(self.five, **new)
        return self

    @property
    def far(self) -> dict:
        return self.view()["far"]


def test_the_quick_box(tmp_path):
    """The invented lines are read as those of the real stick are."""
    box = QuickFar().run(120)
    assert box.far["channel"] == 36 and box.far["state"] == "learning"
    assert [s["key"] for s in box.far["signs"]] == ["heard", "router", "reserved"]


# --------------------------------------------------------------------------- ordinary life
def test_without_a_stick_nothing_is_different():
    box = Quick(learned_book())
    box.part.start()
    box.run(300)
    assert box.view()["far"] is None and set(box.files) == {"jam"}
    assert box.view()["headline"] == "Nothing noticed"


def test_it_learns_anew_and_tells_nothing_before_that():
    box = QuickFar(learned=False).run(1800, 10)
    assert (box.far["headline"], box.far["level"]) == ("Learning: 0 of 6\u00a0h", "none")
    assert box.view()["headline"] == "Nothing noticed" and box.view()["learned_h"] >= 6
    box.hear5 = (0, 0, 0, 0)
    box.run(600)
    assert box.far["verdict"] is None and box.view()["level"] != "warn"


def test_after_six_calm_hours_it_waits_for_the_day_of_the_stick():
    box = QuickFar(learned=False).run(6.2 * 3600, 5)
    assert box.far["learned_h"] == 6 and box.far["headline"] == "Learning: a day"
    kept = jam_book.clean(box.files[jam_far.NAME])
    assert list(kept["places"]) == [f"{HIGH}/36"] and len(kept["places"][f"{HIGH}/36"]["rows"]) == 6
    assert set(jam_book.clean(box.files["jam"])["places"]) == {f"{sim.ROUTER}/6"}     # not mixed
    box.stick(learned=True).run(60)
    assert box.far["headline"] == "Nothing noticed" and box.far["level"] == "none"


# --------------------------------------------------------------------------- a silence
def test_a_silence_is_told_without_a_cause_and_sends_no_message():
    box = QuickFar(far_book()).run(300)
    assert box.far["headline"] == "Nothing noticed"
    box.hear5 = (0, 0, 0, 0)
    box.run(60)
    assert box.far["verdict"] == "unclear" and box.far["level"] == "warn"
    assert "No radio here can measure strong signals on 5 GHz" in " ".join(box.far["todo"])
    assert box.view()["headline"] == "On 5 GHz: Nothing heard, reason unclear"
    assert box.far["headed"]                              # so nobody says it a second time
    assert box.view()["verdict"] in (None, "clear") and box.kinds == []
    began = box.far["since"]
    box.hear5 = (80, .96, .9, .02)
    box.run(120)
    assert box.far["verdict"] is None and box.far["headline"] == "Nothing noticed"
    assert "Nothing was heard on 5 GHz" in box.far["last"] and box.kinds == []
    rows = box.files[jam_far.NAME]["spells"]
    assert len(rows) == 1 and rows[0]["from"] == began and rows[0]["to"] > began


def test_a_router_that_is_off_while_others_are_heard():
    box = QuickFar(far_book()).run(300)
    box.hear5 = (70, 0, .9, .02)
    box.run(60)
    assert box.far["headline"] == "Your router is silent"


def test_reserved_air_is_found_here_too():
    box = QuickFar(far_book()).run(300)
    box.hear5 = (20, .1, 0, .95)
    box.run(90)
    assert box.far["verdict"] == "reserved" and box.kinds == []


# --------------------------------------------------------------------------- none of these is one
def test_the_stick_searches_and_the_silence_counts_on_when_it_is_back():
    box = QuickFar(far_book()).run(300)
    box.hear5 = (0, 0, 0, 0)
    box.run(15)
    box.stick(on=False, state="search", why="It looks for your Wi-Fi.").run(10)
    assert box.far["verdict"] is None and box.far["why"] == "It looks for your Wi-Fi."
    box.stick(on=True, state="on", stretch=2, why="").run(45)
    assert box.far["verdict"] == "unclear"


@pytest.mark.parametrize("state", ["lent", "scan", "busy", "search"])
def test_a_stick_that_is_away_is_no_silence(state):
    box = QuickFar(far_book()).run(300)
    box.stick(on=False, state=state, why="Away.").run(1200)
    assert box.far["verdict"] is None and box.far["level"] == "none"
    box.stick(on=True, state="on", stretch=2).run(120)
    assert box.far["headline"] == "Nothing noticed" and box.files[jam_far.NAME]["spells"] == []


def test_a_router_that_moves_is_followed_and_learned_anew():
    box = QuickFar(far_book()).run(300)
    box.hear5 = (0, 0, 0, 0)
    box.run(15)
    box.where = replace(box.where, points={**box.where.points, HIGH: Point(
        HIGH, sim.OWN_NAME, 149, "router")})
    box.hear5 = (80, .96, .9, .02)
    box.stick(channel=149, stretch=2).run(300)
    assert box.far["state"] == "learning" and box.far["channel"] == 149
    assert box.files[jam_far.NAME]["spells"] == []


def test_a_router_may_wait_for_a_radar():
    box = QuickFar(far_book(100), channel=100).run(300)
    box.hear5 = (0, 0, 0, 0)
    box.run(120)
    assert box.far["verdict"] is None
    box.run(90)
    assert box.far["verdict"] == "unclear"             # but not for ever


def test_a_stick_that_is_pulled_out_in_the_middle_leaves_an_open_end():
    box = QuickFar(far_book()).run(300)
    box.hear5 = (0, 0, 0, 0)
    box.run(60)
    box.stick(on=False, state="none", why="No ear.").run(20)
    assert box.far["headline"] == "Not watched" and box.far["verdict"] is None
    assert box.files[jam_far.NAME]["spells"][0]["cut"] is True


# --------------------------------------------------------------------------- the whole engine
def test_with_the_real_ear(tmp_path):
    lab = lab_with_stick(tmp_path)
    files.write_json(files.folder(lab.config) / f"{jam_far.NAME}.json", far_book(), durable=True)
    lab.engine = lab._engine((JamPart,))
    lab.plug()
    lab.air.radios[NEXT] = sim.Radio(NEXT, -70, 149, ssid="Next door", ap=True)
    lab.run(200)
    far = lab.view("jam")["far"]
    assert far["channel"] == 36 and far["learned_h"] == 24 and far["headline"] == "Nothing noticed"
    assert {s["key"] for s in far["signs"]} >= {"heard", "router"}
    del lab.air.radios[HIGH]                           # its 5 GHz is switched off
    lab.run(150)
    far = lab.view("jam")["far"]
    assert far["verdict"] in ("unclear", "router_off") and far["level"] == "warn"


def test_the_file_is_checked():
    book = jam_book.clean({"v": 1, "at": 1, "spells": [], "places": {
        f"{HIGH}/36": {}, f"{HIGH}/37": {}, "-/165": {}, f"{HIGH}/999": {}, f"{HIGH}/6": {}, "x": {}}})
    assert set(book["places"]) == {f"{HIGH}/36", "-/165", f"{HIGH}/6"}
