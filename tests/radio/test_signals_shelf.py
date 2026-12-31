# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the signal chain has learned outlasts the run: put on the card, taken from there by who a device
is, looked at before it is believed, and nothing of strangers among it."""
from __future__ import annotations

import io
import json
import logging
import os
import signal
import subprocess
import sys

import numpy as np
import pytest

from core.radio.signals import shelf as S
from core.radio.signals.mind import Chain
from core.radio.signals.pipe import Row, pack, pack_say
from core.radio.signals.shelf import BOARD, Keeper, Shelf
from tests.radio import simwaves
from tests.radio.test_signals_whose import Air, room

NET = "00:00:5e:00:53:01"
WHO = {"router": NET, "d1": "00:00:5e:00:53:11", "d2": "00:00:5e:00:53:12"}
AGAIN = {"router": "router", "d1": "d2", "d2": "d1"}               # the keys of the next run


def place(*people, moved=0.0):
    """Two devices and the router; ``moved``: metres by which everything stands elsewhere now."""
    d = simwaves.Device
    return simwaves.Place({"router": d((4.5 - moved, 3.4, 1.2), 9.0, how="r"),
                           "d1": d((4.0, .8 + moved, 1.0), 8.0),
                           "d2": d((.6 + moved, 3.5, 1.5), 8.0)}, list(people), seed=5)


def who(names=None, **more):
    """What the radar tells the process: as in ``motion_signals.py``."""
    names = names or {k: k for k in WHO}
    return {names[k]: {"kind": "router" if k == "router" else "fixed", "point": k == "router",
                       "at": "router", "id": ident} for k, ident in {**WHO, **more}.items()}


def feed(chain, rows, begin, end):
    out, i = [], 0
    for now in np.arange(begin + .5, end + .1, .5):
        j = i
        while j < len(rows) and rows[j].t < now:
            j += 1
        out.append((float(now), chain.look(rows[i:j], float(now))))
        i = j
    return out


def named(rows, names):
    return [r._replace(line=names[r.line]) for r in rows]


def taken(shelf, tmp_path, net=NET):
    """Through the file, as after a restart."""
    path = tmp_path / "place.npz"
    path.write_bytes(shelf.packed(NET))
    return Shelf.read(path, net)


@pytest.fixture(scope="module")
def learned():
    """A calm minute, and what was put on the shelf after it."""
    chain = Chain()
    chain.who(who())
    said = feed(chain, place().rows(60), 0, 60)[-1][1]
    assert all(x["learned"] >= .9 for x in said["lines"].values()) and chain.knew == 0
    return chain.put_by()


def new(shelf=None, names=AGAIN):
    chain = Chain()
    chain.who(who(names))
    if shelf is not None:
        chain.load(shelf)
    return chain


# --- the file ------------------------------------------------------------------------------
def test_everything_comes_back_from_the_file_as_it_was(learned, tmp_path):
    got = taken(learned, tmp_path)
    assert len(got) == len(learned) > 6 and set(got.all("")) == set(learned.all(""))
    for key in learned.all(""):
        for name, value in learned.of(*key).items():
            back = got.of(*key)[name]
            assert np.array_equal(back, value) if isinstance(value, np.ndarray) else back == value
    assert (BOARD, "gains") in got.all("") and got.of(WHO["d1"], "line d")
    assert len(learned.packed(NET)) < 400_000


@pytest.mark.parametrize("harm", ["other net", "torn", "empty", "words", "pickled", "too big",
                                  "missing", "other version", "a folder"])
def test_a_file_that_makes_no_sense_is_as_if_there_was_none(learned, tmp_path, monkeypatch, harm):
    path, raw = tmp_path / "x.npz", learned.packed(NET)
    if harm == "torn":
        raw = raw[:len(raw) // 2]
    elif harm in ("empty", "words"):
        raw = b"" if harm == "empty" else b"nothing of the kind"
    elif harm == "pickled":
        out = io.BytesIO()
        np.savez(out, index=np.array([{"v": 1}], dtype=object))
        raw = out.getvalue()
    elif harm == "too big":
        monkeypatch.setattr(S, "FILE_MAX", len(raw) - 1)
    elif harm == "other version":
        monkeypatch.setattr(S, "VERSION", 99)
    if harm == "a folder":
        path.mkdir()
    elif harm != "missing":
        path.write_bytes(raw)
    got = Shelf.read(path, "00:00:5e:00:53:99" if harm == "other net" else NET)
    assert len(got) == 0


def test_a_thing_that_is_not_what_its_name_says_harms_nobody(learned, tmp_path, caplog):
    """The numbers of one device are of another size, and there is a letter among those of
    another: both begin anew, the third goes on."""
    odd = Shelf()
    for key in learned.all(""):
        thing = dict(learned.of(*key))
        if key[0] == WHO["d1"]:
            thing = {k: v[:3] if isinstance(v, np.ndarray) else "x" for k, v in thing.items()}
        elif key[0] == WHO["d2"]:
            thing = {"what": 1}
        odd.put(*key, thing)
    chain = new(taken(odd, tmp_path))
    with caplog.at_level(logging.WARNING):
        said = feed(chain, named(place().rows(20, 300), AGAIN), 300, 320)
    assert chain.front.knew == {"router"} and not caplog.records
    assert said[-1][1]["lines"].keys() == set(WHO) and not said[-1][1]["movers"]["least"]


def test_what_nobody_has_asked_for_in_many_runs_goes(tmp_path):
    shelf = Shelf()
    shelf.put("a", "watch", {"n": 1})
    for _ in range(S.OLD_MAX):
        shelf.put("b", "watch", {"n": 2})
        shelf = taken(shelf, tmp_path)
        assert shelf.of("a", "watch") and shelf.of("b", "watch")
    assert taken(shelf, tmp_path).all("watch") == [("b", "watch")]


def test_when_there_is_too_much_the_oldest_things_go_first(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "THINGS_MAX", 3)
    shelf = Shelf()
    shelf.put("old", "watch", {"n": 0})
    shelf = taken(shelf, tmp_path)
    for n in range(3):
        shelf.put(f"new{n}", "watch", {"n": n})
    assert {ident for ident, _ in taken(shelf, tmp_path).all("")} == {"new0", "new1", "new2"}


# --- the chain -----------------------------------------------------------------------------
def test_who_was_known_is_known_at_once_and_nothing_seems_to_move(learned, tmp_path):
    rows = named(place().rows(15, 300), AGAIN)
    chain = new(taken(learned, tmp_path))
    said = feed(chain, rows, 300, 315)
    assert all(x["learned"] >= .9 for x in said[1][1]["lines"].values()) and chain.knew == 3
    assert not any(x["movers"]["least"] for _, x in said)
    without = feed(new(), rows, 300, 315)
    assert max(x["learned"] for _, s in without for x in s["lines"].values()) < .9


def test_somebody_who_walks_is_seen_at_once(learned, tmp_path):
    walker = simwaves.Walker(way=((1.0, 1.0), (4.2, 2.6)), begin=290, end=400)
    said = feed(new(taken(learned, tmp_path)), named(place(walker).rows(12, 300), AGAIN), 300, 312)
    seen = [now - 300 for now, x in said if x["movers"]["least"]]
    assert seen and seen[0] <= 3 and len(seen) > 15


@pytest.mark.parametrize("moved", [.02, .6])
def test_a_box_that_was_moved_meanwhile_sees_no_movement_in_that_and_still_who_walks(learned,
                                                                                     tmp_path, moved):
    walker = simwaves.Walker(way=((1.0, 1.0), (4.2, 2.6)), begin=310, end=400)
    chain = new(taken(learned, tmp_path))
    said = feed(chain, named(place(walker, moved=moved).rows(16, 300), AGAIN), 300, 316)
    seen = [now - 300 for now, x in said if x["movers"]["least"]]
    assert seen and 10 < seen[0] <= 12 and len(seen) > 6


def test_a_picture_that_fits_nothing_any_more_is_not_taken_up(learned, tmp_path):
    """The first waves look quite different: that device begins anew, and nothing seems to move."""
    other, random = Shelf(), np.random.default_rng(1)
    for key in learned.all(""):
        thing = dict(learned.of(*key))
        if key[0] == WHO["d1"] and "still" in thing:
            thing["still"] = np.abs(thing["still"]) * np.exp(2j * np.pi * random.random(52))
        other.put(*key, thing)
    chain = new(taken(other, tmp_path))
    said = feed(chain, named(place().rows(25, 300), AGAIN), 300, 325)
    assert chain.front.knew == {"router", "d1"}                    # d2 is "d1" now
    assert said[3][1]["lines"]["d2"]["learned"] < .3 <= .9 <= said[-1][1]["lines"]["d2"]["learned"]
    assert not any(x["movers"]["least"] for _, x in said)


def test_strangers_are_never_on_the_shelf_and_nothing_of_a_person(tmp_path):
    """Somebody walks and somebody breathes while it learns, and one line is of another network."""
    people = simwaves.Walker(way=((1.0, 1.0), (4.2, 2.6)), begin=45, end=55), \
        simwaves.Sitter(at=(2.6, 2.2))
    chain = Chain()
    chain.who(who(d2=""))
    feed(chain, place(*people).rows(60), 0, 60)
    raw = chain.put_by().packed(NET)
    things = json.loads(bytes(np.load(io.BytesIO(raw))["index"]))["things"]
    assert {ident for ident, *_ in things} == {BOARD, WHO["router"], WHO["d1"]}
    assert {what.split()[0] for _, what, *_ in things} <= {"gains", "line", "usual", "watch"}
    assert b"rate" not in raw and b"least" not in raw and b"breath" not in raw


def test_who_goes_away_and_comes_back_under_another_key_is_known_again():
    """Also what is usual for him goes on the shelf as long as it is known who he is."""
    chain, rows = Chain(), place().rows(80)
    chain.who(who())
    feed(chain, [r for r in rows if r.t < 45], 0, 45)
    chain.who({"d1": None})
    chain.who({"d7": who()["d1"]})
    late = named([r for r in rows if r.t >= 60], {"router": "router", "d1": "d7", "d2": "d2"})
    said = feed(chain, late, 60, 63)
    assert "d7" in chain.front.knew and said[2][1]["lines"]["d7"]["learned"] >= .9
    assert (WHO["d1"], "usual d") in chain.shelf.all("usual")


# --- receipts without a name -----------------------------------------------------------------
IDENT = {f"d{n}": f"00:00:5e:00:53:2{n}" for n in range(1, 9)}


def of_names(place_):
    return {"router": {"kind": "router", "point": True, "id": NET},
            **{k: {"kind": "fixed", "at": "router", "id": IDENT[k]} for k in place_.devices}}


@pytest.fixture(scope="module")
def names(tmp_path_factory):
    """Half a minute in which the names of four devices are found by their answers."""
    air, chain = Air(room(4, seed=3), 30), Chain()
    chain.who(of_names(air.place))
    chain.whose.who = chain.lines
    air.play(chain.whose)
    return taken(chain.put_by(), tmp_path_factory.mktemp("names"))


def test_receipts_have_their_names_again_at_once(names):
    air = Air(room(4, seed=3), 6, seed=2)
    first = {}
    for what, shelf in (("shelf", names), ("nothing", Shelf())):
        chain = Chain()
        chain.who(of_names(air.place))
        chain.load(shelf)
        chain.whose.who = chain.lines
        out = air.play(chain.whose)
        assert air.wrong([(at, r) for at, r in out if not r.line.startswith("x")]) <= len(out) / 100
        first[what] = {k: min((at for at, r in out if r.line == k), default=99) for k in IDENT
                       if k in air.place.devices}
    assert max(first["shelf"].values()) <= 2 < min(first["nothing"].values())
    assert any(what == "look" or who_ == "pi" for who_, what in names.all("look"))


def test_a_name_that_is_wrong_now_is_taken_back(names):
    """Two devices have changed places since then, which no picture tells."""
    change = {**{k: k for k in IDENT}, "d1": "d2", "d2": "d1"}
    air, chain = Air(room(4, seed=3), 40, seed=2), Chain()
    told = of_names(air.place)
    chain.who({**told, "d1": told["d2"], "d2": told["d1"]})        # who has which key now
    chain.load(names)
    chain.whose.who = chain.lines
    out = air.play(chain.whose)
    late = [(at, r) for at, r in out if at > 30 and r.line in ("d1", "d2")]
    wrong = sum(air.who[r.t] != r.line for _, r in late)
    assert wrong <= len(late) / 20, change


# --- the file of the place ---------------------------------------------------------------------
class Learner:
    """A chain that has something to keep."""

    def __init__(self):
        self.knew, self.loaded, self.n = 0, [], 0

    def load(self, shelf):
        self.loaded.append(sorted(k[0] for k in shelf.all("")))

    def put_by(self):
        shelf = Shelf()
        self.n += 1
        shelf.put(f"d{self.n}", "watch", {"n": self.n})
        return shelf


def on(tmp_path, net=NET, **more):
    return {"file": str(tmp_path / f"{net[-2:]}.npz"), "net": net, **more}


def test_it_is_written_after_two_minutes_then_seldom_and_at_the_end(tmp_path):
    chain = Learner()
    keeper, path = Keeper(chain), tmp_path / "01.npz"
    keeper.turn(1e9)
    assert chain.n == 0 and keeper.shown() == {"knew": 0, "here": False, "saved": None}
    keeper.enter(on(tmp_path), 0)
    keeper.enter(on(tmp_path), 50)                         # told again: nothing changes
    assert chain.loaded == [[]] and keeper.shown()["here"]
    keeper.turn(S.FIRST_S - 1)
    assert chain.n == 0
    for now in np.arange(S.FIRST_S, S.FIRST_S + 2 * S.EVERY_S, 30):
        keeper.turn(now)
    assert chain.n == 2
    keeper.end()
    assert chain.n == 3 and keeper.shown()["saved"] in (0, 1)
    assert Shelf.read(path, NET).all("") == [("d3", "watch")]
    assert path.stat().st_mode & 0o777 == 0o600 and [p.name for p in tmp_path.iterdir()] == [path.name]


def test_another_network_has_another_file_and_a_fresh_begin_deletes_its_own(tmp_path):
    chain, other = Learner(), "00:00:5e:00:53:02"
    keeper = Keeper(chain)
    keeper.enter(on(tmp_path), 0)
    keeper.enter(on(tmp_path, other), 10)
    keeper.end()
    assert Shelf.read(tmp_path / "01.npz", NET).all("") == [("d1", "watch")]
    assert Shelf.read(tmp_path / "02.npz", other).all("") == [("d2", "watch")]
    keeper = Keeper(chain)
    keeper.enter(on(tmp_path, fresh=True), 0)
    assert chain.loaded == [[], [], []] and not (tmp_path / "01.npz").exists()
    assert (tmp_path / "02.npz").exists()
    keeper.enter(None, 20)
    keeper.turn(1e6)
    keeper.end()
    assert chain.n == 3 and not keeper.shown()["here"]     # once more when it left the network


def test_only_the_last_networks_stay_and_no_half_file(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "NETS_MAX", 2)
    (tmp_path / ".03.npz.77.abc.tmp").write_bytes(b"half")
    for n in range(4):
        keeper = Keeper(Learner())
        keeper.enter(on(tmp_path, f"00:00:5e:00:53:0{n}"), 0)
        keeper.end()
        os.utime(tmp_path / f"0{n}.npz", (1000 + n, 1000 + n))
    assert sorted(p.name for p in tmp_path.iterdir()) == ["02.npz", "03.npz"]


def test_a_card_that_is_full_ends_nothing(tmp_path, caplog):
    (tmp_path / "file").write_text("no folder")
    keeper = Keeper(Learner())
    with caplog.at_level(logging.WARNING, "sentinel.radio"):
        keeper.enter({"file": str(tmp_path / "file" / "x.npz"), "net": NET}, 0)
        keeper.end()
    assert keeper.shown()["saved"] is None and "cannot be written" in caplog.text


@pytest.mark.parametrize("place_", [None, 5, {}, {"file": 3, "net": NET}, {"file": "x"},
                                    {"file": "x", "net": ""}])
def test_without_a_network_nothing_is_kept(place_):
    chain = Learner()
    keeper = Keeper(chain)
    keeper.enter(place_, 0)
    keeper.turn(1e9)
    keeper.end()
    assert chain.n == 0 and not chain.loaded


# --- the process ------------------------------------------------------------------------------
@pytest.mark.parametrize("how", ["its pipe is closed", "the service ends"])
def test_the_process_writes_it_down_before_it_ends(tmp_path, how):
    program = subprocess.Popen([sys.executable, "-m", "core.radio.signals"], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    rows = place().rows(26)
    try:
        program.stdin.write(pack_say({"who": who(), "keep": on(tmp_path)}))
        for begin in range(0, 26, 2):                      # one piece for each look
            program.stdin.write(b"".join(pack(r) for r in rows if begin <= r.t < begin + 2))
            program.stdin.flush()
            said = json.loads(program.stdout.readline())
            assert said["kept"] == {"knew": 0, "here": True, "saved": None}
        while sum(x["heard"] for x in said["lines"].values()) < len(rows):
            said = json.loads(program.stdout.readline())   # a busy computer reads the last ones late
        if how == "its pipe is closed":
            program.stdin.close()
        else:
            program.send_signal(signal.SIGTERM)
        assert program.wait(30) == 0
    finally:
        program.kill()
        program.wait()
    kept = Shelf.read(tmp_path / "01.npz", NET)
    assert {WHO["router"], WHO["d1"], WHO["d2"]} <= {ident for ident, _ in kept.all("line")}


def test_a_row_of_nobody_knows_what_is_no_reason_to_stumble():
    chain = Chain()
    chain.who({"d1": {"kind": "fixed", "id": 7}, "d2": "?", "d3": {}})
    chain.look([Row(1.0, "d1", "d", -60, 20, 0, bytes(104))], 1.5)
    assert [chain.ident(k) for k in ("d1", "d2", "d3", "d9")] == [""] * 4
    assert {ident for ident, _ in chain.put_by().all("")} <= {BOARD}
