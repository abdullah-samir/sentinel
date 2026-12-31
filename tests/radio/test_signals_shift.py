# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How much a line has shifted, what is usual for it, and when a movement is doubted: the arithmetic
against numbers that are known, what is remembered and when it goes, and that nothing of it changes
an answer as long as nobody asks."""
from __future__ import annotations

import json
import math

import numpy as np
import pytest

from core.radio.signals import shift as X
from core.radio.signals.front import Stream
from core.radio.signals.mind import Chain, doubted
from core.radio.signals.pipe import DOUBT, LEARNS, SHIFT
from core.radio.signals.shelf import BOARD, Shelf
from core.radio.signals.shift import Loudest, Now, Shift, Usual, shift
from tests.radio import simwaves
from tests.radio.test_signals_shelf import AGAIN, WHO, feed, named, new, place, taken

STILL = np.exp(1j * np.linspace(0, 5, 52)) * (1 + .3 * np.cos(np.linspace(0, 3, 52)))


def stream(key="a", much=0.0, noise=.02, waves=25, now=10.0, how="d", anew=None, seed=1, **more):
    """A line whose wave swings by ``much`` of itself, once in the window, beside white noise."""
    random = np.random.default_rng(seed)
    t = now - 2.5 + (np.arange(waves) + .5) * 2.5 / waves
    a = STILL * (1 + much * np.exp(2j * np.pi * (t - t[0]) / 2.5))[:, None]
    a = a + noise * (random.normal(size=a.shape) + 1j * random.normal(size=a.shape)) / math.sqrt(2)
    fields = dict(line=key, how=how, now=now, t=t, x=np.zeros((waves, 104)), rate=waves / 2.5,
                  lost=0.0, learned=1.0, seen_db=-50.0, good=1.0, breaks=(), still=STILL,
                  _back=None, _slow=None, a=a, anew=anew)
    return Stream(**{**fields, **more})


def lines(now=10.0, **much):
    """Lines by how much they swing, in dB beside the wave."""
    return {k: stream(k, 10 ** (db / 20), now=now, seed=ord(k[0])) for k, db in much.items()}


WHOLE = float(np.mean(np.abs(STILL) ** 2))


# --- the number ----------------------------------------------------------------------------
@pytest.mark.parametrize("db", [-10, -20, -30])
def test_a_shift_is_all_that_changes_beside_the_whole_wave(db):
    got = shift(stream(much=10 ** (db / 20)))
    assert got.shift == pytest.approx(db, abs=.6) and got.shows
    assert got.floor == pytest.approx(10 * math.log10(.02 ** 2 / WHOLE) - 4, abs=.7)
    assert got.much == got.shift


def test_a_shift_that_is_slow_counts_as_much_as_a_quick_one():
    """That is what ``movers.py`` leaves out: one swing in the whole window, .4 Hz."""
    s = stream(much=.1)
    quick = 1 + .1 * np.exp(2j * np.pi * 3 * (s.t - s.t[0]) / 2.5)[:, None]
    fast = shift(stream(a=STILL * quick + (s.a - STILL * (1 + .1 * np.exp(
        2j * np.pi * (s.t - s.t[0]) / 2.5))[:, None])))
    assert fast.shift == pytest.approx(shift(s).shift, abs=.3)


def test_noise_alone_shows_nothing():
    got = [shift(stream(seed=n)) for n in range(40)]
    assert not any(x.shows for x in got)
    assert max(x.shift for x in got) < got[0].floor + 4 and all(x.much >= x.floor for x in got)


@pytest.mark.parametrize("waves,known", [(4, False), (5, True), (0, False)])
def test_few_waves_say_nothing(waves, known):
    assert (shift(stream(waves=max(1, waves), t=np.zeros(0) if not waves else np.linspace(8, 10, waves),
                         a=np.zeros((0, 52)) if not waves else stream(waves=waves).a))
            is not None) == known


def test_only_the_window_counts_and_no_spoilt_wave():
    s = stream(much=.03, waves=30)
    t = np.concatenate([s.t - 2.5, s.t])
    a = np.concatenate([s.a * 3, s.a])                             # before the window: far louder
    assert shift(stream(t=t, a=a)).shift == pytest.approx(shift(s).shift, abs=.01)
    a = s.a.copy()
    a[7] = STILL * (-1.0) ** np.arange(52) * 2
    assert shift(stream(a=a, t=s.t, most=.5)).shift == pytest.approx(shift(s).shift, abs=.4)
    assert shift(stream(a=a, t=s.t)).floor > shift(s).floor + 10   # one spoilt wave blinds the line


def test_of_a_sender_with_two_pictures_each_counts_around_its_own_middle():
    one, two = stream(waves=8, seed=1), stream(waves=8, seed=2)
    two = stream(waves=8, t=two.t + .01, a=two.a * np.exp(.8j), still=STILL * np.exp(.8j))
    both = stream(waves=8, seed=1, other=two)
    assert shift(both).shift < shift(both).floor + 6               # nothing moves
    mixed = stream(t=np.concatenate([one.t, two.t]), a=np.concatenate([one.a, two.a]))
    assert shift(mixed).shift > -10                                # taken for one it would look so
    few = stream(waves=3, seed=1, other=stream(waves=3, seed=2))
    assert shift(few) is not None                                  # three and three are six


# --- for the place -------------------------------------------------------------------------
def test_what_is_usual_is_the_middle_and_the_spread():
    usual, random = Usual(), np.random.default_rng(1)
    for much in random.normal(-30, 4, 19):
        usual.add(much)
    assert usual.middle is None
    for much in random.normal(-30, 4, 2000):
        usual.add(much)
    assert usual.middle == pytest.approx(-30, abs=.6) and usual.spread == pytest.approx(4, abs=.4)
    usual.add(-500.0)                                              # beyond the steps
    usual.add(500.0)
    assert usual.middle == pytest.approx(-30, abs=.6)


def test_the_old_fades_after_days(monkeypatch):
    monkeypatch.setattr(X, "USUAL_MOST", 300)
    usual = Usual()
    for _ in range(300):
        usual.add(-40)
    for _ in range(150):
        usual.add(-20)
    assert usual.middle == pytest.approx(-40, abs=.5)
    for _ in range(200):
        usual.add(-20)
    assert usual.middle == pytest.approx(-20, abs=.5) and usual.seconds == 300


def test_only_seconds_in_which_some_line_shows_something_count():
    shifts = Shift()
    for now in range(100):
        shifts.look(now, lines(now, a=-90, b=-90), {})
        shifts.look(now + .5, lines(now, a=-90, b=-90), {})
    assert shifts.told("a")["usual"] is None
    for now in range(100, 140):
        shifts.look(now, lines(now, a=-20, b=-90), {})             # b shows nothing, and that counts
        shifts.look(now + .5, lines(now, a=-20, b=-90), {})        # the same second: not twice
    assert shifts._lines["b"].usual.seconds == 40
    assert shifts.told("a")["usual"] == pytest.approx(-20, abs=.6)
    assert shifts.told("b")["usual"] == pytest.approx(shifts.told("b")["floor"], abs=2)


def test_the_newest_is_told_at_every_look_and_who_is_not_there_any_more_is_forgotten_at_once():
    shifts = Shift()
    shifts.look(5.0, lines(5, a=-20, b=-20), {})
    before = shifts.told("a")["now"]
    shifts.look(5.5, lines(5.5, a=-10), {})                        # the same second
    assert set(shifts.now) == {"a"} and shifts.told("a")["now"] > before + 8
    assert shifts._lines["a"].usual.seconds == 1                   # but it teaches once a second


def test_what_is_told_is_quicker_than_what_is_learned():
    """Somebody has left this line two seconds ago."""
    s, shifts = stream(much=.1), Shift()
    calm = s.t > s.now - 1.6
    s.a[calm] += s.still - s.a[calm].mean(axis=0)
    s.a[calm] = s.still + (s.a[calm] - s.still) * 1e-3
    shifts.look(s.now, {"a": s}, {})
    assert shifts.now["a"].shift > -26 and shifts.told("a")["now"] < -40
    few = np.flatnonzero(calm)[:-3]                                # with three waves in it
    s.t, s.a = np.delete(s.t, few), np.delete(s.a, few, axis=0)
    shifts.look(s.now + .5, {"a": s}, {})
    assert shifts.told("a")["now"] == round(shifts.now["a"].shift, 1)


def test_a_machine_teaches_nothing_and_nothing_is_learned_while_it_shall_not():
    shifts = Shift()
    for now in range(30):
        shifts.look(now, lines(now, a=-10, b=-90), {}, machines=["a"])
    for now in range(30, 60):
        shifts.look(now, lines(now, a=-10, b=-10), {}, learns=False)
    assert not shifts._lines["b"].usual.seconds and len(shifts.loudest) == 30
    assert shifts.told("a")["now"] == pytest.approx(-10, abs=2)    # what is now is told all the same


# --- for the doubt -------------------------------------------------------------------------
def loud(shifts, seconds, begin=0, **much):
    for now in range(begin, begin + seconds):
        shifts.look(now, lines(now, **much), {})
    return begin + seconds


def test_it_doubts_what_is_far_below_the_loudest_seconds_on_every_line():
    shifts, quiet = Shift(), dict(a=-30, b=-32, c=-33, d=-33)
    now = loud(shifts, 99, a=-15, b=-20, c=-20, d=-20)
    shifts.look(now, lines(now, **quiet), {}, learns=False)
    assert not shifts.doubts(["a"])                                # not a hundred yet
    now = loud(shifts, 1, now + 1, a=-15, b=-20, c=-20, d=-20)
    now = loud(shifts, 300, now, a=-33, b=-33, c=-33, d=-33)       # quiet days change nothing
    shifts.look(now, lines(now, **quiet), {})
    assert shifts.doubts(["a"]) and shifts.doubts(["a", "b"])
    assert shifts.told("a")["loud"] == pytest.approx(-15, abs=.6)
    shifts.look(now + 1, lines(now + 1, **{**quiet, "b": -23}), {})
    assert not shifts.doubts(["a"])                                # b lies above its usual less 5
    assert shifts.doubts(["a"], machines=["b"])                    # but if that is a fan


def test_two_lines_are_too_few_to_doubt():
    """How loud one line is says how near somebody is to it, not whether there is anybody."""
    shifts = Shift(lambda key: key)
    now = loud(shifts, 100, a=-15, b=-20, c=-20)
    shifts.look(now, lines(now, a=-30, b=-32), {})
    assert shifts.loudest.known and not shifts.doubts(["a"])
    shifts.look(now + 1, lines(now + 1, a=-30, b=-32, c=-32), {})
    assert shifts.doubts(["a"]) and not shifts.doubts(["a"], machines=["c"])


def test_a_line_that_shows_nothing_even_in_the_loudest_seconds_cannot_judge():
    """A device behind a thick wall: now it is as "loud as usual", because that is only its noise."""
    shifts = Shift(lambda key: key)
    now, quiet = loud(shifts, 100, a=-15, b=-20, c=-20, far=-80), dict(a=-30, b=-32, c=-32)
    shifts.look(now, lines(now, **quiet, far=-80), {})
    assert shifts.doubts(["a"])                                    # it does not speak against it
    assert not shifts.doubts(["a", "far"])                         # but what is seen there stays
    shifts.look(now + 1, lines(now + 1, **quiet, far=-25), {})
    assert not shifts.doubts(["a"])                                # now it shows something
    shifts.look(now + 2, lines(now + 2, a=-30, b=-32, far=-80), {})
    assert not shifts.doubts(["a"])                                # two that can judge are too few


def test_a_line_that_is_not_known_is_never_doubted():
    shifts = Shift()
    now, known = loud(shifts, 100, a=-15, b=-15, c=-15), dict(a=-30, b=-30, c=-30)
    shifts.look(now, lines(now, **known, d=-30), {})
    assert not shifts.doubts(["d"])                                # it was seen there
    assert not shifts.doubts(["a"])                                # d shows something itself
    shifts.look(now + 1, lines(now + 1, **known, d=-80), {})
    assert shifts.doubts(["a"]) and not shifts.doubts(["a", "x"])


def test_the_loudest_seconds_go_after_a_week_of_listening(monkeypatch):
    monkeypatch.setattr(X, "LOUD_AGE", 200)
    loudest = Loudest()
    for _ in range(100):
        loudest.add({"a": Now(-10, -40)})
    for _ in range(99):
        loudest.add({"a": Now(-25, -40)})
    assert loudest.usual["a"] == -10
    for _ in range(100):
        loudest.add({"a": Now(-25, -40)})
    assert loudest.usual["a"] == -25 and loudest.known


# --- what is remembered, and when it goes --------------------------------------------------------
def known(**much):
    """A home that is known, and its idents."""
    shifts = Shift(lambda key: f"id-{key}")
    now = loud(shifts, 120, **(much or dict(a=-15, b=-20, c=-20)))
    return shifts, now


def again(shifts, tmp_path=None):
    shifts.put_by()
    shelf = shifts.shelf
    if tmp_path is not None:
        (tmp_path / "x.npz").write_bytes(shelf.packed("net"))
        shelf = Shelf.read(tmp_path / "x.npz", "net")
    out = Shift(lambda key: f"id-{key}")
    out.load(shelf)
    return out


def test_after_a_restart_it_goes_on(tmp_path):
    old, now = known()
    out = again(old, tmp_path)
    out.look(now, lines(now, a=-30, b=-32, c=-32), {})
    assert out.doubts(["a"]) and out.loudest.clock == 121
    assert {k: out.told(k)["loud"] for k in "abc"} == {k: old.told(k)["loud"] for k in "abc"}
    assert out.told("a")["usual"] == pytest.approx(old.told("a")["usual"], abs=.6)


def test_a_line_whose_picture_was_learned_from_nothing_begins_anew():
    shifts, now = known()
    fresh = lines(now, a=-30, b=-32, c=-32)
    fresh["a"] = stream("a", .03, now=now, anew=now - 20.0)
    shifts.look(now, fresh, {})
    fresh = lines(now + 1, a=-30, b=-32, c=-32)
    fresh["a"] = stream("a", .03, now=now + 1, anew=now + .5)      # now for the second time
    shifts.look(now + 1, fresh, {})
    assert shifts.told("a")["usual"] is None and shifts.told("a")["loud"] is None
    assert shifts.told("b")["loud"] is not None and not shifts.doubts(["a"])
    assert shifts.doubts(["b"]) is False                           # a shows something, who knows what
    assert not shifts.shelf.all("shift") or ("id-a", "shift") not in shifts.shelf.all("shift")


def test_when_most_of_the_home_is_new_its_loud_seconds_count_no_more():
    shifts, now = known()
    for key in "ab":
        shifts._forget(key)
    assert not shifts.loudest.known and len(shifts.loudest) == 0
    one, now = known()
    one._forget("a")
    assert one.loudest.known


def test_after_a_restart_with_new_pictures_nothing_old_is_believed(tmp_path):
    old, now = known()
    old.put_by()
    for key in "abc":
        old.shelf.put(f"id-{key}", "line d", {"n": 1})
    out = again(old, tmp_path)
    out.look(now, {k: stream(k, .3, now=now, anew=now - 1) for k in "abc"}, {})
    assert not out.loudest.known and out.told("a")["usual"] is None
    # Without an old picture (it was heard too seldom for one) nothing speaks against what is known.
    old, now = known()
    out = again(old, tmp_path)
    out.look(now, {k: stream(k, .3, now=now, anew=now - 1) for k in "abc"}, {})
    assert out.loudest.known and out.told("a")["usual"] is not None


def test_who_leaves_and_comes_back_is_still_known():
    there = {"a", "b", "c"}
    shifts = Shift(lambda key: f"id-{key}" if key in there else "")
    now = loud(shifts, 120, a=-15, b=-20, c=-20)
    shifts.put_by()
    there.discard("a")
    shifts.look(now, lines(now, b=-32, c=-32), {})
    assert "a" not in shifts._lines and shifts.loudest.known
    there.add("a")
    shifts.look(now + 1, lines(now + 1, a=-30, b=-32, c=-32), {})
    assert shifts.told("a")["loud"] == pytest.approx(-15, abs=.6) and shifts.doubts(["a"])


@pytest.mark.parametrize("harm", ["counts", "seconds", "loud"])
def test_what_makes_no_sense_on_the_shelf_is_left(harm):
    old, now = known()
    old.put_by()
    shelf = old.shelf
    if harm == "counts":
        shelf.put("id-a", "shift", {"counts": np.zeros(3)})
    elif harm == "seconds":
        shelf.put(BOARD, "loud", {"clock": 3, "at": np.zeros(500), "loud": np.zeros(2)})
    else:
        shelf.put("id-a", "loud", {"at": "x"})
    out = Shift(lambda key: f"id-{key}")
    out.load(shelf)
    out.look(now, lines(now, a=-30, b=-32, c=-32), {})
    told = out.told("a")
    if harm == "counts":                                           # the other memory is sound
        assert told["usual"] is None and told["loud"] is not None
    else:
        assert told["usual"] is not None and told["loud"] is None and not out.doubts(["a"])


def test_phones_have_no_memory_and_strangers_none_that_lasts():
    shifts = Shift(lambda key: "" if key == "b" else f"id-{key}")
    who = {"a": {"kind": "fixed"}, "b": {"kind": "fixed"}, "p": {"kind": "phone"}}
    for now in range(130):
        shifts.look(now, lines(now, a=-15, b=-15, p=-5), who)
    assert "p" not in shifts.now and shifts.told("p") is None
    shifts.put_by()
    assert {k[0] for k in shifts.shelf.all("")} == {BOARD, "id-a"}


# --- in the chain --------------------------------------------------------------------------
WALK = simwaves.Walker(way=((1.0, 1.0), (4.2, 2.6)), begin=290, end=400)


@pytest.fixture(scope="module")
def learned(tmp_path_factory):
    """What is kept after a calm minute; taken anew from the file by everybody who wants it."""
    chain, folder = Chain(), tmp_path_factory.mktemp("place")
    chain.who(WHO_ALL)
    feed(chain, place().rows(60), 0, 60)
    chain.put_by()
    return lambda: taken(chain.shelf, folder)


WHO_ALL = {k: {"kind": "router" if k == "router" else "fixed", "point": k == "router", "at": "router",
               "id": ident} for k, ident in WHO.items()}


@pytest.fixture(scope="module")
def walked(learned):
    """The same walk three times: nobody asks, somebody asks, and all of it is doubted."""
    rows = named(place(WALK).rows(20, 300), AGAIN)
    out = {}
    for name, more in (("plain", ()), ("asked", (SHIFT, LEARNS)), ("doubt", (SHIFT, DOUBT))):
        chain = new(learned())
        chain.more = frozenset(more)
        if name == "doubt":
            chain.shift.doubts = lambda on, machines=(): bool(list(on))
        out[name] = [s for _, s in feed(chain, rows, 300, 320)], chain
    return out


def test_who_does_not_ask_gets_the_same_answers_and_who_asks_gets_only_more(walked):
    plain, asked = walked["plain"][0], walked["asked"][0]
    assert not any("doubt" in s or any("shift" in x for x in s["lines"].values()) for s in plain)
    for a, b in zip(plain, asked):
        b = {k: v for k, v in b.items() if k != "doubt"}
        b["lines"] = {k: {n: v for n, v in x.items() if n != "shift"}
                      for k, x in b["lines"].items()}
        assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_a_walk_makes_the_lines_shift_and_is_learned(walked):
    said, chain = walked["asked"]
    shows = [any(x["shift"] and x["shift"]["now"] > x["shift"]["floor"] + 8
                 for x in s["lines"].values()) for s in said[6:]]
    assert sum(shows) > .6 * len(shows)                            # in 1.5 seconds
    assert 12 <= chain.shift._lines["d1"].usual.seconds <= 21 and said[-1]["doubt"]["loud"] == 21
    assert not any(s["doubt"]["now"] for s in said)                # it does not know enough
    chain.put_by()
    assert chain.shelf.of(BOARD, "loud") and not walked["plain"][1].put_by().of(BOARD, "loud")


def test_a_movement_that_is_doubted_is_none(walked):
    plain, doubt = walked["plain"][0], walked["doubt"][0]
    assert sum(bool(s["movers"]["least"]) for s in plain) > 25
    for a, b in zip(plain, doubt):
        assert not b["movers"]["least"] and b["least"] == len(b["still"])
        assert all(x["move"] == 0 and x["sure"] <= .5 for x in b["lines"].values())
        assert b["doubt"]["now"] == bool(a["movers"]["least"]) and b["doubt"]["on"]
    assert doubted(plain[-1])["still"] == plain[-1]["still"]


def test_who_keeps_still_stays_when_the_movement_beside_him_is_doubted():
    said = {"still": [{"lines": ["a"]}], "least": 2, "why": "move+still", "wide": 0,
            "movers": {"least": 1, "sure": .9, "groups": [["b"]], "evidence": 9.0, "board": 8.0},
            "lines": {"b": {"move": 40, "sure": .99, "speed": "walk", "rate": 9.0}}}
    out = doubted(said)
    assert out["least"] == 1 and out["why"] == "still" and out["still"] == said["still"]
    assert out["movers"]["board"] == 0 == out["movers"]["least"]
    assert out["lines"]["b"] == {"move": 0, "sure": .5, "speed": None, "rate": 9.0}


def test_it_lies_in_the_file_of_the_place(walked, tmp_path):
    shelf = taken(walked["asked"][1].put_by(), tmp_path)
    assert len(shelf.of(BOARD, "loud")["at"]) == 21 and shelf.of(WHO["d2"], "loud")
