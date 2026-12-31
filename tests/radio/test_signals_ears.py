# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Extra ears in the signal chain: each has a front of its own, and all are looked at together. The
waves are made by physics; the ears stand at other places of the same room."""
from __future__ import annotations

from collections import Counter

import pytest

from core.radio.signals import mind as M
from core.radio.signals.ears import Ear, Moments
from core.radio.signals.pipe import EARS, KEY_MAX, Reader, Row, pack, parted
from core.radio.signals.whose import Whose, beside
from tests.radio import simwaves
from tests.radio.simears import NUMBER, Many, looks

IQ = bytes(range(104))
BIG = simwaves.Room((9.0, 7.0, 2.6))


def home(people=(), seed=5, **more) -> Many:
    """The box in one corner, the ear "b" in the one opposite, five devices."""
    place = simwaves.Place(simwaves.spread(5, seed=seed, room=BIG), list(people),
                           (.8, .8, .8), BIG, seed=seed)
    return Many(place, {"b": (8.2, 6.2, .8), "c": (8.0, .6, 1.0)}, **more)


def chain(many: Many, *ears: str) -> M.Chain:
    c = M.Chain()
    c.who(many.who(ears or ("", "b", "c")))
    return c


# --- names ---------------------------------------------------------------------------------
def test_the_name_of_a_line_says_which_ear_hears_it():
    assert parted("bd12") == ("b", "d12") and parted("irouter") == ("i", "router")
    assert [parted(k) for k in ("d12", "D12", "router", "pi", "x3", "n7", "b", "")] == \
        [("", k) for k in ("d12", "D12", "router", "pi", "x3", "n7", "b", "")]
    assert parted("dd1") == ("d", "d1") and parted("dp4") == ("d", "p4") and len(EARS) == 8


def test_the_longest_name_goes_through_the_pipe_whole_and_a_longer_one_not_at_all():
    row = Row(12.5, "brouter7", "r", -50, 20, 3, IQ, 11)
    assert len(row.line) == KEY_MAX
    assert Reader().feed(pack(row)) == [row]
    with pytest.raises(ValueError):
        pack(row._replace(line="brouter77"))


# --- the lines of an ear --------------------------------------------------------------------
@pytest.fixture(scope="module")
def walked():
    """Somebody walks from the 20th second on in the corner of the ear "b"."""
    many = home([simwaves.Walker(3, way=((8.4, 4.6), (6.9, 6.4), (8.3, 5.2)), begin=20, end=40)])
    c = chain(many)
    return many, c, list(looks(c, many.rows(40), 40))


def test_each_ear_has_lines_of_its_own_with_all_that_a_line_says(walked):
    many, c, said = walked
    last = said[-1][1]
    keys = set(many.place.devices)
    assert set(last["lines"]) == {e + k for e in ("", "b", "c") for k in keys}
    assert set(last["lines"]["bd1"]) == set(last["lines"]["d1"])
    assert all(x["rate"] > 5 for x in last["lines"].values())
    assert set(last["prints"]) >= {"d1", "bd1", "cd1"} and set(last["ears"]) == {"b", "c"}


def test_an_ear_beside_him_shows_who_walks_far_from_the_box(walked):
    _many, _c, said = walked
    calm = [s for t, s in said if 12 < t < 20]
    walks = [s for t, s in said if 23 < t < 38]
    assert not any(s["movers"]["least"] for s in calm)
    assert sum(s["movers"]["least"] for s in walks) > .9 * len(walks)
    seen = Counter(parted(k)[0] for s in walks for k, x in s["lines"].items() if x["sure"] > .5)
    assert seen["b"] > 1.2 * seen[""], "that ear is nearer"


def test_what_is_known_in_percent_comes_from_the_lines_of_the_board_alone(walked):
    many, _c, said = walked
    both = [s["movers"] for t, s in said if 23 < t < 38 and s["movers"]["least"]]
    assert all("board" in x for x in both)
    alone = M.Chain()
    alone.who(many.who(("b",)))
    only = [s["movers"] for _t, s in looks(alone, many.rows(40, only=("b",)), 40)
            if s["movers"]["least"]]
    assert only and all(x["board"] == 0 for x in only), "no line of the board, no percentage"


# --- whose is it? -----------------------------------------------------------------------------
def test_one_ear_that_knows_whose_a_receipt_is_tells_all_the_others():
    many = home(named={"b": .8, "c": 0.0})
    c = chain(many)
    got = [[] for _ in "bc"]
    for ear, out in zip("bc", got):
        front = c.ears[ear].front.add
        c.ears[ear].front.add = lambda rows, front=front, out=out: (out.extend(rows), front(rows))
    said = [s for _t, s in looks(c, many.rows(40), 40)]
    assert {k for k in said[-1]["lines"] if k[0] == "c"} == {"c" + k for k in many.place.devices}
    for ear, out in zip("bc", got):
        wrong = sum(many.truth[ear, r.t] != r.line[1:] for r in out)
        assert len(out) > 500 and wrong <= len(out) / 200, "nobody gets the waves of another"
    assert c.moments.helped > 200


def test_a_moment_belongs_to_one_device_or_to_nobody():
    m = Moments()
    m.add(10.0, "d1")
    m.add(10.0, "d1")
    assert m.who(10.00005) == "d1" and m.who(9.99995) == "d1" and m.who(10.0002) == ""
    m.add(10.00004, "d2")
    assert m.who(10.0) == "", "two ears say different things"
    m.add(20.0, "d3")
    assert len(m._at) == 1, "what is old is forgotten"


def test_a_receipt_that_no_ear_can_name_is_no_line():
    many = home(named={"b": 0.0, "c": 0.0})
    c = chain(many)
    last = [s for _t, s in looks(c, many.rows(40), 40)][-1]
    assert {k for k in last["lines"] if parted(k)[0]} == {"brouter", "crouter"}
    assert "others" not in last.get("whose", {}) or not last["whose"]["others"]


# --- ears come and go -------------------------------------------------------------------------
def test_an_ear_that_dies_is_silent_and_the_others_go_on():
    many = home()
    c = chain(many)
    rows = [r for r in many.rows(50) if r.line[0] != "b" or r.t < 25]
    said = dict(looks(c, rows, 50))
    assert said[24.0]["lines"]["bd1"]["rate"] > 5 and said[50.0]["lines"]["bd1"]["rate"] == 0
    assert said[50.0]["lines"]["cd1"]["rate"] > 5 and said[50.0]["lines"]["d1"]["rate"] > 5
    assert not any(s["movers"]["least"] for t, s in said.items() if t > 12), "silence moves nobody"


def test_a_letter_that_goes_to_another_ear_brings_nothing_of_the_old_one():
    many = home()
    c = chain(many, "", "b")
    list(looks(c, many.rows(15, only=("", "b")), 15))
    old = c.ears["b"]
    assert old.front.streams(15.0)
    c.who({"b" + k: None for k in many.place.devices})
    assert not c.ears
    c.who({k: {**x, "id": f"{x['id']}-new", "ear": "999"} for k, x in many.who(("b",)).items()})
    assert c.ears["b"] is not old and not c.ears["b"].front.streams(15.0)


def test_who_is_gone_from_the_page_is_gone_at_every_ear():
    many = home()
    c = chain(many)
    list(looks(c, many.rows(10), 10))
    c.who({"d1": None, "bd1": None, "cd1": None})
    said = c.look([], 10.5)
    assert not {"d1", "bd1", "cd1"} & set(said["lines"]) and "bd2" in said["lines"]


def test_an_ear_goes_on_with_what_it_has_learned_after_a_new_start():
    many = home()
    c = chain(many)
    list(looks(c, many.rows(60), 60))
    c.put_by()
    assert any(NUMBER["b"] in who for who, _what in c.shelf._things), "under its own name"
    again = M.Chain()
    again.load(c.shelf)
    again.who(many.who())
    said = dict(looks(again, many.rows(6, 60), 66, 60))
    fresh = dict(looks(chain(many), many.rows(6, 60), 66, 60))
    assert said[66.0]["lines"]["bd1"]["learned"] > fresh[66.0]["lines"]["bd1"]["learned"]
    assert "bd1" in again.ears["b"].front.knew and again.knew >= 12


def test_an_ear_that_stumbles_hurts_nobody_else(monkeypatch):
    many = home()
    c = chain(many)

    def falls(self, rows, *more):
        if self.letter == "b":
            raise RuntimeError("no")
        return hear(self, rows, *more)
    hear = Ear.hear
    monkeypatch.setattr(Ear, "hear", falls)
    last = [s for _t, s in looks(c, many.rows(10), 10)][-1]
    assert "cd1" in last["lines"] and "d1" in last["lines"] and "bd1" not in last["lines"]


# --- without them -------------------------------------------------------------------------------
def test_without_an_ear_the_answer_has_no_word_of_them():
    many = home()
    c = chain(many, "")
    last = [s for _t, s in looks(c, many.rows(10, only=("",)), 10)][-1]
    assert "ears" not in last and "board" not in last["movers"] and not c.ears


def test_what_is_reckoned_at_once_for_an_ear_is_what_the_box_reckons_wave_by_wave():
    rows = [r for r in home().rows(20, only=("",)) if r.how == "d"]
    whose = Whose(moments=Moments())
    whose.who = {r.line: {"at": "router"} for r in rows}
    y = whose._true(rows, True)
    whose._owners(rows, 20.0, True)
    lies = whose._beside(rows, y)
    assert len(lies) == len(rows) > 200 and len(whose.known) > 3
    for i, r in enumerate(rows):
        rest, _, more = beside(y[i][None], whose.known[r.line].still[None])
        assert lies[i] == pytest.approx((float(rest[0]), float(more[0])), rel=1e-3, abs=1e-5)


def test_an_ear_looks_after_its_names_once_a_second_and_not_all_ears_at_the_same_look(monkeypatch):
    when = []
    monkeypatch.setattr(Whose, "_look_after", lambda self, now: when.append((self, now)))
    ears = [Ear(k, NUMBER[k], lambda key: key, lambda key: .12, Moments()) for k in "bc"]
    for ear in ears:
        ear.whose.works = lambda now: True
        for n in range(8):
            ear.hear([], n / 2, {}, ())
    b, c = ([at for whose, at in when if whose is ear.whose] for ear in ears)
    assert len(b) == len(c) == 4 and not set(b) & set(c)
