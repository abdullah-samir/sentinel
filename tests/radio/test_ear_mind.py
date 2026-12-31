# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An extra ear does what it should: its whole logic, as the chip runs it, with the box, the air and
the clock played by the test (``deploy/ear/test/host/talks.cpp``).
"""
from __future__ import annotations

import hashlib
import importlib
import random
import subprocess
from collections import Counter
from typing import List, Tuple

import pytest

from core.radio import outpost
from core.radio.outpost import GIVE, HELLO, STATE, WAVES
from tests.radio.ear_board import compiled

# Two files of deploy/ear/test, which ear_board.py makes findable: not packages of the project.
invented, desk = importlib.import_module("air"), importlib.import_module("box")
Box, settings = desk.Box, desk.settings
HERE, EVERYBODY = "192.0.2.1:5599", "192.0.2.255:5599"


@pytest.fixture(scope="module")
def program(tmp_path_factory):
    return compiled("talks", tmp_path_factory.mktemp("ear"))


@pytest.fixture(scope="module")
def recording(tmp_path_factory):
    frames = invented.tape.everybody(20, asked=60)
    path = tmp_path_factory.mktemp("tape") / "home.air"
    path.write_bytes(invented.tape.tape(frames))
    return frames, path


class Ear:
    """The program, and the box that it talks with. ``did``: what else it did, with the time."""

    def __init__(self, program) -> None:
        self.p = subprocess.Popen([str(program)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  text=True)
        self.box, self.ms = Box(), 0
        self.did: List[Tuple[int, str]] = []
        self.out: List[Tuple[int, str, bytes]] = []

    def do(self, *words) -> List[str]:
        assert self.p.stdin and self.p.stdout
        self.p.stdin.write(" ".join(str(w) for w in words) + "\n")
        self.p.stdin.flush()
        said = []
        while True:
            line = self.p.stdout.readline()
            assert line, f"the program ended at {words[0]!r}"
            if line[0] == ".":
                self.ms = int(line[2:])
                return said
            said.append(line.strip())
            what, _, rest = said[-1].partition(" ")
            if what == "send":
                to, _, packet = rest.partition(" ")
                self.out.append((self.ms, to, bytes.fromhex(packet)))
            else:
                self.did.append((self.ms, said[-1]))

    def run(self, seconds: float, step: int = 100) -> None:
        """The time is told by the program after each step, so what it says is that much too new."""
        for _ in range(round(seconds * 1000 / step)):
            self.do("run", step)

    def take(self) -> List[Tuple[int, str, bytes]]:
        out, self.out = self.out, []
        return out

    def hear(self, packet: bytes, by: str = HERE) -> None:
        self.do("hear", by, packet.hex())

    def begin(self, reason: int = 0, starts: int = 1, trial: int = 0, last: str = "-") -> None:
        self.do("begin", settings().hex(), last, reason, starts, trial)

    def opened(self):
        """All that it said since the last time, opened by the box."""
        return [self.box.opens(p, ms, to) for ms, to, p in self.take()]

    def talk(self, **rate) -> None:
        """From nothing to waves."""
        self.do("online", 1)
        self.run(.1)
        assert self.opened()[-1].head.kind == HELLO
        self.hear(self.box.welcome())
        for part in self.box.lists(1, invented.LIST):
            self.hear(part)
        self.hear(self.box.rate(**rate))

    def goes_on(self, seconds: float, **rate):
        """The box says every five seconds what it wants."""
        got = []
        for k in range(round(seconds)):
            if not k % 5:
                self.hear(self.box.rate(**rate))
            self.run(1)
            got += self.opened()
        return got

    def counts(self) -> List[int]:
        return [int(n) for n in self.do("counts")[0].split()[1:]]

    def has_done(self) -> List[str]:
        return [what for _, what in self.did]


@pytest.fixture
def ear(program):
    e = Ear(program)
    yield e
    e.p.kill()
    e.p.wait()


# ------------------------------------------------------------------ how a talk begins and ends
def test_it_says_hello_until_the_box_answers(ear):
    ear.begin(reason=1, starts=7)
    ear.run(5)
    assert not ear.take(), "without an address in the network nothing goes out"
    ear.do("online", 1)
    began = ear.ms
    ear.run(120)
    got = ear.opened()
    assert {g.head.kind for g in got} == {HELLO} and len({g.head.its for g in got}) == 1
    at = [(g.ms - began) / 1000 for g in got if g.to == HERE]
    gaps = [b - a for a, b in zip(at, at[1:])]
    assert gaps[:9] == pytest.approx([1] * 9, abs=.11)
    assert gaps[9:19] == pytest.approx([2] * 10, abs=.11)
    assert gaps[19:] == pytest.approx([5] * len(gaps[19:]), abs=.11) and len(gaps) > 35
    everybody = [(g.ms - began) / 1000 for g in got if g.to == EVERYBODY]
    assert 29.9 < everybody[0] < 35 and len(everybody) > 15
    says = got[0].says
    assert (says.program, says.reason, says.starts, says.slot, says.busy, says.warm) == (
        1, 1, 7, 0, 255, -128)


def test_without_the_box_the_wifi_begins_anew_and_in_the_end_the_board(ear):
    ear.do("online", 1)
    ear.begin()
    ear.run(1900, step=1000)
    did = [(round(ms / 60000), what) for ms, what in ear.did]
    assert did == [(10, "wifi_anew"), (20, "wifi_anew"), (30, "restart 4")]


def test_a_welcome_begins_the_talk_and_state_follows(ear):
    ear.begin()
    ear.do("online", 1)
    ear.run(1)
    ear.opened()
    ear.hear(ear.box.welcome(), "192.0.2.7:5599")
    ear.run(16)
    got = ear.opened()
    assert [g.head.kind for g in got] == [STATE] * 4
    assert {g.to for g in got} == {"192.0.2.7:5599"}, "the box is where it spoke from"
    assert ear.has_done() == ["welcomed 192.0.2.7:5599"]


def test_a_second_welcome_counts_until_the_box_has_said_more(ear):
    """Two hellos can be on the way at once, and each gets its answer."""
    ear.begin()
    ear.do("online", 1)
    ear.run(1)
    ear.opened()
    ear.hear(ear.box.welcome())
    ear.hear(ear.box.welcome())
    ear.run(1)
    assert [g.head.kind for g in ear.opened()] == [STATE]
    ear.hear(ear.box.rate(on=False))
    kept = ear.box.ours, ear.box.count
    late = ear.box.welcome()
    ear.box.ours, ear.box.count = kept
    ear.hear(late)
    ear.run(5)
    assert ear.opened(), "still the talk from before"


def test_what_is_not_from_the_box_changes_nothing(ear):
    ear.begin()
    ear.do("online", 1)
    ear.run(1)
    ear.opened()
    old = ear.box.welcome()
    ear.hear(old)
    ear.hear(ear.box.rate(on=False))
    refused = ear.counts()[0]
    right = ear.box.rate()
    stranger = Box(key=bytes(32))
    stranger.its, stranger.ours = ear.box.its, ear.box.ours
    stranger.ear = ear.box.ear
    mirror = outpost.seal(ear.box.key, b"e", outpost.Head(b"R", ear.box.ear, ear.box.its,
                                                          ear.box.ours, 99), b"\1\1\1\1\0")
    wrong = [b"", b"SE", right[:-1], right + b"\0", right[:30] + b"\7" + right[31:], mirror,
             stranger.rate(), old, bytes(1400), bytes(1500)]
    for packet in wrong:
        ear.hear(packet, "192.0.2.66:1")
    assert ear.counts()[0] == refused + len(wrong)
    assert "measure 1" not in ear.has_done()
    ear.hear(right)
    ear.hear(right)                             # the same one again
    assert ear.counts()[0] == refused + len(wrong) + 1
    assert ear.has_done().count("measure 1") == 1


def test_a_box_that_was_started_again_asks_who(ear):
    ear.begin()
    ear.talk()
    ear.run(1)
    ear.opened()
    before = ear.box.its
    ear.hear(ear.box.who())
    ear.run(.1)
    got = ear.opened()
    assert got[0].head.kind == HELLO and got[0].head.its != before
    assert ear.has_done()[-1] == "measure 0"
    ear.hear(ear.box.welcome())
    ear.run(1)
    assert ear.opened()[-1].says.list == 0, "the list has to come again"


def test_a_box_that_falls_silent(ear, recording):
    ear.begin()
    ear.do("tape", recording[1])
    ear.do("air", 1)
    ear.talk()
    ear.run(29)
    assert any(g.head.kind == WAVES for g in ear.opened()[-5:])
    ear.run(2)
    ear.opened()
    ear.run(25)
    assert {g.head.kind for g in ear.opened()} == {STATE}, "nobody asked any more"
    ear.run(5)
    assert ear.opened()[-1].head.kind == HELLO
    ear.run(40)
    assert EVERYBODY in {g.to for g in ear.opened()}


def test_where_the_box_was_and_where_the_settings_say_it_is(ear):
    ear.begin(last="192.0.2.9:5599")
    ear.do("online", 1)
    ear.run(1)
    assert {to for _, to, _ in ear.take()} == {"192.0.2.9:5599", HERE}


# ------------------------------------------------------------------ the waves
def _waves(got):
    return [g for g in got if g.head.kind == WAVES]


def test_every_wave_is_true(ear, recording):
    truth = invented.Air(recording[0])
    ear.begin()
    ear.do("tape", recording[1])
    ear.do("air", 1)
    ear.do("clock", 4290000000)                 # it begins again after five seconds
    ear.talk(most=1000)
    got = _waves(ear.goes_on(20, most=1000))
    wrong = [w for g in got for w in truth.wrong(g.says)]
    assert not wrong[:5]
    waves = [w for g in got for w in g.says.waves]
    assert {g.says.list for g in got} == {1}
    assert Counter(outpost.HOWS[w.how] for w in waves).keys() == set("trdn")
    assert {w.number for w in waves} == {1, 10, 11, 12, 13}
    sent, lost, measured = ear.counts()[1:4]
    assert sent == len(waves) > 1500 and measured > sent
    assert sum(g.says.lost for g in got) == lost == 0
    made = [g.says.made for g in got]
    late = [outpost.before(g.says.made, w.at) for g in got for w in g.says.waves]
    assert min(late) >= 0 and max(late) < 130_000
    assert any(b < a for a, b in zip(made, made[1:])), "the clock began again meanwhile"
    assert all(outpost.before(b, a) > 0 for a, b in zip(made, made[1:]))


def test_the_radio_may_begin_its_clock_anew(ear, recording):
    ear.begin()
    ear.do("tape", recording[1])
    ear.do("air", 1)
    ear.talk()
    ear.goes_on(9)
    ear.do("radio")
    ear.run(.2)
    ear.opened()
    got = _waves(ear.goes_on(10))
    late = [outpost.before(g.says.made, w.at) for g in got for w in g.says.waves]
    assert len(late) > 500 and min(late) >= 0 and max(late) < 130_000


@pytest.mark.parametrize("most", [10, 30, 60])
def test_never_more_than_the_box_allows(ear, recording, most):
    ear.begin()
    ear.do("tape", recording[1])
    ear.do("air", 1)
    ear.talk(most=most)
    first = _waves(ear.goes_on(10, most=most))
    then = _waves(ear.goes_on(20, most=most))
    for got, seconds in (first, 10), (then, 20):
        waves = [w for g in got for w in g.says.waves]
        assert most * (seconds - 1) <= len(waves) <= most * seconds * 1.02 + 2
        nameless = sum(outpost.HOWS[w.how] == "n" for w in waves)
        assert most * seconds * .4 < nameless <= len(waves) * .55
        assert sum(g.says.lost for g in got) > (0 if got is then else 40)
    # In the first ten seconds the ear hears who talks to whom: then nobody pushes out the others.
    each = Counter(w.number for g in first for w in g.says.waves if outpost.HOWS[w.how] != "n")
    assert set(each) == {1, 10, 11, 12, 13} and min(each.values()) >= max(each.values()) * .5


def test_a_step_counts_for_each_line_and_beams_come_first(ear, recording):
    ear.begin()
    ear.do("tape", recording[1])
    ear.do("air", 1)
    want = {"most": 1000, "step": 250, "beams": [11]}
    ear.talk(**want)
    waves = [w for g in _waves(ear.goes_on(10, **want)) for w in g.says.waves]
    at = {}
    for w in sorted(waves, key=lambda w: w.at):
        if outpost.HOWS[w.how] != "n":
            at.setdefault((w.number, w.how != 0), []).append(w.at)
    for (number, _), times in at.items():
        gaps = [b - a for a, b in zip(times, times[1:])]
        assert min(gaps) >= (0 if number == 11 else 240_000), number
    count = Counter(w.number for w in waves if outpost.HOWS[w.how] != "n")
    assert count[11] > 2 * count[10] > 60


def test_the_box_can_stop_it(ear, recording):
    ear.begin()
    ear.do("tape", recording[1])
    ear.do("air", 1)
    ear.talk()
    ear.goes_on(5)
    ear.hear(ear.box.rate(on=False))
    assert ear.has_done()[-1] == "measure 0"
    ear.run(12)
    assert {g.head.kind for g in ear.opened()} == {STATE}


def test_no_list_no_waves(ear, recording):
    ear.begin()
    ear.do("tape", recording[1])
    ear.do("air", 1)
    ear.do("online", 1)
    ear.run(1)
    ear.opened()
    ear.hear(ear.box.welcome())
    ear.hear(ear.box.rate())
    ear.run(10)
    assert {g.head.kind for g in ear.opened()} == {STATE}
    ear.hear(ear.box.lists(5, invented.LIST[:1])[0])
    ear.run(5)
    got = ear.opened()
    assert got[0].head.kind == STATE and got[0].says.list == 5, "the box learns it at once"
    waves = [w for g in _waves(got) for w in g.says.waves]
    assert waves and {w.number for w in waves} == {1}


def test_a_list_counts_when_all_of_it_is_there(ear):
    ear.begin()
    ear.do("online", 1)
    ear.run(1)
    ear.opened()
    ear.hear(ear.box.welcome())
    chance = random.Random(3)
    long = [(k, 2, chance.randbytes(6)) for k in range(390)]
    parts = ear.box.lists(8, long)
    assert len(parts) == 3
    ear.hear(parts[2])
    ear.hear(parts[0])
    ear.run(6)
    assert ear.opened()[-1].says.list == 0
    again = ear.box.lists(8, long)
    ear.hear(again[0])
    ear.hear(again[1])
    ear.run(.1)
    assert ear.opened()[-1].says.list == 8 and "listed 390" in ear.has_done()
    for part in ear.box.lists(9, [(k, 2, chance.randbytes(6)) for k in range(900)]):
        ear.hear(part)
    assert ear.has_done()[-1] == "listed 400", "more have no room"


def test_a_wifi_without_room(ear, recording):
    """What cannot go out waits a moment and is lost then, and the ear says so."""
    ear.begin()
    ear.do("tape", recording[1])
    ear.do("air", 1)
    ear.talk()
    ear.goes_on(5)
    ear.do("full", 1)
    ear.run(3)
    ear.do("full", 0)
    got = ear.goes_on(5)
    assert sum(g.says.lost for g in _waves(got)) > 100
    assert all(outpost.before(g.says.made, w.at) < 700_000
               for g in _waves(got) for w in g.says.waves)


# ------------------------------------------------------------------ a new program, the way back
class _Program:
    def __init__(self, size: int, number: int = 2, piece: int = 1024) -> None:
        self.data = random.Random(size).randbytes(size)
        self.number, self.piece = number, piece

    def update(self) -> outpost.Update:
        return outpost.Update(self.number, len(self.data), self.piece,
                              hashlib.sha256(self.data).digest())

    def pieces(self, give):
        assert give.many <= outpost.GIVE_MAX and give.program == self.number
        for k in range(give.first, give.first + give.many):
            data = self.data[k * self.piece:(k + 1) * self.piece]
            assert data, "a piece that is not there"
            yield outpost.Piece(self.number, k, data)


def _ready(ear) -> None:
    ear.begin()
    ear.do("online", 1)
    ear.run(.1)
    ear.opened()
    ear.hear(ear.box.welcome())
    ear.run(.1)
    ear.opened()


def _give(ear, program, seconds, lose=0.0, enough=10 ** 9, chance=random.Random(4)) -> int:
    """The box gives what is asked for; some of it gets lost, some comes twice, all in disorder."""
    asked = 0
    for _ in range(round(seconds * 50)):
        ear.run(.02, step=20)
        pieces = [p for g in ear.opened() if g.head.kind == GIVE for p in program.pieces(g.says)]
        asked += len(pieces)
        if lose:
            chance.shuffle(pieces)
            pieces += pieces[:1]
        for p in pieces:
            packet = ear.box.says(outpost.PIECE, p)
            if chance.random() >= lose:
                ear.hear(packet)
        if "start_other" in ear.has_done() or asked >= enough:
            break
    return asked


@pytest.mark.parametrize("size,piece", [(100_000, 1024), (81_920, 1024), (1, 1024), (8_193, 100)])
def test_a_new_program(ear, size, piece):
    _ready(ear)
    new = _Program(size, piece=piece)
    ear.hear(ear.box.says(outpost.UPDATE, new.update()))
    _give(ear, new, 20)
    assert "start_other" in ear.has_done()
    assert ear.do("slot", size) == ["slot " + hashlib.sha256(new.data).hexdigest()]


def test_a_new_program_over_a_bad_way(ear):
    _ready(ear)
    new = _Program(60_000)
    ear.hear(ear.box.says(outpost.UPDATE, new.update()))
    asked = _give(ear, new, 60, lose=.3)
    assert "start_other" in ear.has_done() and 59 < asked < 200
    assert ear.do("slot", 60_000) == ["slot " + hashlib.sha256(new.data).hexdigest()]


def test_it_asks_more_patiently_when_nothing_comes(ear):
    """On a slow way an answer may only be late: to ask ever again would make it slower still."""
    _ready(ear)
    new = _Program(60_000)
    ear.hear(ear.box.says(outpost.UPDATE, new.update()))
    ear.run(20, step=20)
    asked = [g.ms for g in ear.opened() if g.head.kind == GIVE]
    waits = [b - a for a, b in zip(asked, asked[1:])]
    assert waits == sorted(waits) and waits[0] <= 320 and 5000 <= waits[-1] <= 5020
    assert len(asked) < 10
    _give(ear, new, 20)
    assert "start_other" in ear.has_done()


@pytest.mark.parametrize("fault", ["rot", "wipe", "write", "other"])
def test_a_damaged_program_never_starts(ear, fault):
    _ready(ear)
    new = _Program(30_000)
    said = new.update()
    if fault == "other":
        new.data = new.data[:-1] + bytes([new.data[-1] ^ 1])
    else:
        ear.do("flash", fault)
    ear.hear(ear.box.says(outpost.UPDATE, said))
    _give(ear, new, 5)
    assert "start_other" not in ear.has_done()
    ear.do("flash", "ok")
    new = _Program(30_000)
    ear.hear(ear.box.says(outpost.UPDATE, new.update()))
    _give(ear, new, 5)
    assert "start_other" in ear.has_done(), "and the next time all is well"


@pytest.mark.parametrize("bad", [dict(size=0), dict(size=0x180001), dict(piece=0),
                                 dict(piece=1025), dict(program=1)])
def test_updates_that_make_no_sense(ear, bad):
    _ready(ear)
    ear.hear(ear.box.says(outpost.UPDATE, _Program(5000).update()._replace(**bad)))
    ear.run(2)
    assert GIVE not in {g.head.kind for g in ear.opened()}


def test_the_box_goes_away_in_the_middle_and_comes_back(ear):
    """What is there already is not asked for again."""
    _ready(ear)
    new = _Program(50_000)
    ear.hear(ear.box.says(outpost.UPDATE, new.update()))
    first = _give(ear, new, 9, enough=20)
    assert 15 < first < 49
    ear.hear(ear.box.who())
    ear.run(.1)
    ear.opened()
    ear.hear(ear.box.welcome())
    ear.hear(ear.box.says(outpost.UPDATE, new.update()))
    asked = _give(ear, new, 20)
    assert "start_other" in ear.has_done() and first + asked <= 49 + 2 * 8


def test_a_new_program_has_to_find_the_box(ear):
    ear.do("online", 1)
    ear.begin(reason=1, trial=1)
    ear.run(299)
    got = ear.opened()
    assert all(g.says.slot & 128 for g in got) and not ear.did
    ear.run(2)
    assert ear.has_done() == ["go_back"]


def test_a_new_program_that_has_found_the_box_stays(ear):
    ear.do("online", 1)
    ear.begin(reason=1, trial=1)
    ear.run(200)
    ear.opened()
    ear.hear(ear.box.welcome())
    assert "keep_this" in ear.has_done()
    ear.run(200)
    assert "go_back" not in ear.has_done()
    assert not [g for g in ear.opened() if g.head.kind == STATE][-1].says.slot & 128


def test_forgetting_is_final(ear, recording):
    ear.begin()
    ear.do("tape", recording[1])
    ear.do("air", 1)
    ear.talk()
    ear.goes_on(3)
    ear.hear(ear.box.says(outpost.FORGET))
    assert ear.has_done()[-1] == "forget"
    ear.hear(ear.box.rate())
    ear.hear(ear.box.who())
    ear.run(120)
    assert not ear.take() and ear.has_done()[-1] == "forget"


# ------------------------------------------------------------------ floods and long times
def test_a_flood_in_its_name_does_not_disturb(ear, recording):
    """Whoever is in the home's Wi-Fi sends it 10,000 packets that look like the box's."""
    ear.begin()
    ear.do("tape", recording[1])
    ear.do("air", 1)
    ear.talk()
    chance = random.Random(5)
    refused = ear.counts()[0]
    for k in range(10_000):
        head = outpost.Head(chance.choice([b"W", b"Q", b"L", b"R", b"U", b"P", b"F"]), ear.box.ear,
                            ear.box.its, ear.box.ours, 2 ** 31 + k)
        ear.p.stdin.write(f"hear 192.0.2.66:9 " + outpost.seal(
            bytes(32), b"b", head, chance.randbytes(chance.randrange(60))).hex() + "\n")
        ear.p.stdin.flush()
        assert ear.p.stdout.readline()[0] == "."
    assert ear.counts()[0] == refused + 10_000
    assert len(_waves(ear.goes_on(3))) > 20


def test_the_clock_begins_again_after_seven_weeks(ear):
    """Half an hour before the clock of milliseconds is 0 again, and half an hour after it."""
    ear.do("now", 2 ** 32 - 1_800_000)
    ear.begin()
    ear.do("online", 1)
    ear.run(.1)
    ear.opened()
    ear.hear(ear.box.welcome())
    for _ in range(180):
        ear.hear(ear.box.rate(on=True))
        ear.do("run", 20_000)
    got = ear.opened()
    assert {g.head.kind for g in got} == {STATE} and len(got) == pytest.approx(720, rel=.01)
    assert [what for what in ear.has_done() if what[0] in "rwg"] == ["welcomed " + HERE]
