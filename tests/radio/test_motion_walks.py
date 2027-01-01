# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The files of the walks: whole or not at all, each in its order, no more than there is room for, and the walk of the
older program once. And the desk on which all of that is done, beside the engine."""
import json
import random
import threading
import types

import pytest

from core.radio import files, motion_walks as walks, room_book
from core.radio.motion_rooms import Rooms
from core.radio.motion_stands import Stands
from core.radio.motion_walks import AGAIN_S, DRAFT, MOST, OLD, Desk, Head, Walks, too_many

HOME, OFFICE = "02:00:00:00:00:01", "02:00:00:00:00:09"
KITCHEN, LAB = "r000001", "r000002"


def walk(id_="w000001", net=HOME, looks=4, **more):
    """As small as a walk can be."""
    rng = random.Random(id_)
    return {"v": 2, "id": id_, "net": net, "at": 1767186000.0, "by": "", "box": KITCHEN, "stood": {"a": -52, "b": -60},
            "names": {KITCHEN: "Kitchen \"x\", \"rooms\":{", LAB: "معمل"}, "stand": "s000001", "added": [],
            "spent": [[1, KITCHEN, 45, 38]], "ears": {}, "lost": False, **more,
            "rooms": {"homes": {"a": KITCHEN}, "hears": {}, "ears": {}, "when": 1.0, "looks": [
                [1 + i // 4, 1 + i // 2, (KITCHEN, LAB)[i // 2 % 2], {k: round(rng.gauss(-30, 3), 1) for k in "ab"}]
                for i in range(looks)]}}


@pytest.fixture
def config(tmp_path):
    return types.SimpleNamespace(root=tmp_path)


def path(config, name):
    return files.folder(config) / "walks" / f"{name}.json"


# --------------------------------------------------------------------------- one file
def test_a_file_is_the_same_json_although_it_is_written_and_read_look_by_look():
    said = walk(looks=30)
    raw = walks.text(said)
    assert json.loads(raw) == said == walks.said_by(raw)
    assert raw.endswith(b"]]}}") or raw.endswith(b"}]]}}"), "the looks are its end"
    empty = walk(looks=0)
    assert json.loads(walks.text(empty)) == empty == walks.said_by(walks.text(empty))
    assert walks.said_by(json.dumps(said, indent=2).encode()) == said, "somebody else has written it"
    odd = walks.text({**said, "names": {KITCHEN: ',"looks":[', LAB: '],"rooms":{'}})
    assert walks.said_by(odd) == json.loads(odd)


@pytest.mark.parametrize("cut", [0, 1, 40, -1, -2, -3, -9, -60])
def test_half_a_file_is_none(config, cut):
    raw = walks.text(walk(looks=30))
    path(config, "w000001").parent.mkdir(parents=True)
    path(config, "w000001").write_bytes(raw[:cut])
    assert Walks(config).read("w000001") is None
    # The head of it may still be whole; then only whoever wants to use the walk finds out.
    assert Walks(config).heads()["w000001"].sound is (cut in (-1, -2, -3, -9, -60))


@pytest.mark.parametrize("said", [[], 5, "x", None, {"v": 3}, {"v": "2", "rooms": 5}])
def test_a_file_of_another_kind_or_of_a_later_program_is_not_used_and_not_lost(config, said):
    path(config, "w000001").parent.mkdir(parents=True)
    path(config, "w000001").write_text(json.dumps(said))
    all_ = Walks(config)
    assert not all_.heads()["w000001"].sound or said == {"v": "2", "rooms": 5}
    before = path(config, "w000001").read_bytes()
    assert all_.write("w000001", walk(), 1) and all_.read("w000001") == walk()
    kept = [p for p in path(config, "w000001").parent.iterdir() if p.suffix != ".json"]
    assert [p.read_bytes() for p in kept] == ([before] if said != {"v": "2", "rooms": 5} else [])


def test_the_heads_of_all_walks_are_read_without_their_looks(config, monkeypatch):
    all_ = Walks(config)
    all_.write("w000001", walk(added=["w0000aa", "x"]), 1)
    all_.write("w000002", walk("w000002", OFFICE, box="", old=True), 2)
    all_.write(DRAFT, walk("w000003"), 3)
    path(config, "nobody").write_text("{}")
    half = path(config, "x").with_name(".w000001.json.77.abcdef.tmp")
    half.write_text("half a wa")                               # the power went while it was written
    monkeypatch.setattr(files, "read_json", lambda *a, **k: pytest.fail("the whole file was read"))
    heads = Walks(config).heads()
    assert set(heads) == {"w000001", "w000002"}
    assert heads["w000001"] == Head("w000001", HOME, 1767186000.0, KITCHEN, {"a": -52, "b": -60}, ("w0000aa",),
                                    stand="s000001")
    assert heads["w000002"].old and heads["w000002"].net == OFFICE and not half.exists()


def test_what_was_decided_later_is_never_undone_by_work_that_comes_late(config):
    all_ = Walks(config)
    all_.write(DRAFT, walk("w000005"), 5)
    all_.write(DRAFT, walk("w000004"), 4)                      # a thread that was slow
    assert all_.read(DRAFT)["id"] == "w000005"
    all_.delete(DRAFT, 6)
    all_.write(DRAFT, walk("w000005"), 5)
    assert all_.read(DRAFT) is None
    all_.delete(DRAFT, 6)                                      # twice does no harm


def test_after_a_power_cut_there_is_the_old_walk_or_the_new_one(config, monkeypatch):
    all_ = Walks(config)
    all_.write("w000001", walk(looks=4), 1)

    def cut(*_a):
        raise OSError("the power is gone")
    monkeypatch.setattr(files.os, "replace", cut)
    with pytest.raises(OSError):
        all_.write("w000001", walk(looks=8), 2)
    assert Walks(config).read("w000001") == walk(looks=4)
    monkeypatch.undo()
    assert all_.write("w000001", walk(looks=8), 2) and len(Walks(config).read("w000001")["rooms"]["looks"]) == 8


# --------------------------------------------------------------------------- how many
def heads(*nets):
    return {f"w{i:06x}": Head(f"w{i:06x}", net, float(i)) for i, net in enumerate(nets)}


def test_twelve_walks_stay_and_first_goes_what_no_place_names():
    all_ = heads(*[HOME] * (MOST + 3))
    order = list(all_)
    used = order[3:]                                           # the first three have no place
    assert too_many(all_, used, str) == order[:3]
    assert too_many({k: all_[k] for k in order[:MOST]}, used, str) == []
    assert too_many(all_, order, str) == order[:3], "else the one that was not used for longest"
    assert too_many(all_, order, str, keep=order[0]) == order[1:4]


def test_the_last_walk_of_a_home_never_goes():
    all_ = heads("one", *[HOME] * MOST, "two")
    gone = too_many(all_, list(all_), str)
    assert len(gone) == 2 and all(all_[x].net == HOME for x in gone)
    homes = heads(*[f"home {i}" for i in range(MOST + 5)])
    assert too_many(homes, list(homes), str) == [], "rather more than twelve"
    assert too_many(heads(*["a"] * (MOST + 1)), [], lambda net: "one home") == ["w000000"]


# --------------------------------------------------------------------------- the walk of an older program
def old_walk(clear=9.0, net=HOME, ears=None):
    """As the program before the list of rooms wrote it: rooms are words."""
    rng, rooms = random.Random(4), ("Kitchen", "Lab")
    looks = [[turn, 2 * turn + i, room, {k: round(rng.gauss(-30, 1) + clear * (at == room), 1)
                                         for k, at in (("a", "Kitchen"), ("b", "Lab"), ("c", "Lab"))}]
             for turn in (1, 2, 3) for i, room in enumerate(rooms) for _ in range(9)]
    return {"net": net, "by": "1 2", "strengths": {"a": -52, "b": -60, "c": 7},
            "rooms": {"looks": looks, "homes": {"a": "Kitchen", "b": "Attic"}, "hears": {}, "ears": {"box": "lab"},
                      "when": 1767186000.0}, **({"ears": ears, "lost": True} if ears else {})}


@pytest.fixture
def old(config):
    files.write_json(files.folder(config) / f"{OLD}.json", old_walk(), durable=True)
    return config


def test_the_walk_of_an_older_program_is_taken_over_once_and_says_the_same(old):
    room_book.take(old, [(HOME, "Kitchen")])
    kitchen = room_book.load(old).named("Kitchen", room_book.load(old).home_of(HOME).id).id
    found = Walks(old).take_over(5.0)
    said = Walks(old).read(found.id)
    book = room_book.load(old)
    by_word = {book.name(r.id): r.id for r in book.rooms}
    assert set(by_word) == {"Kitchen", "Lab", "Attic"} and by_word["Kitchen"] == kitchen, "one word, one room"
    assert found.old and (found.net, found.at, found.box) == (HOME, 1767186000.0, by_word["Lab"])
    assert said["stood"] == {"a": -52, "b": -60} and said["by"] == "1 2" and said["names"][kitchen] == "Kitchen"
    before, after = Rooms(old_walk()["rooms"]).proof, Rooms(said["rooms"]).proof
    assert (before.right, before.of, before.limit) == (after.right, after.of, after.limit)
    assert {by_word[k]: v for k, v in before.by_room.items()} == after.by_room
    for _ in range(10):                                        # ten starts: one walk
        assert Walks(old).take_over(6.0) is None
    assert list(Walks(old).heads()) == [found.id] and book.took == (found.id,)
    assert json.loads((files.folder(old) / f"{OLD}.json").read_text()) == json.loads(json.dumps(old_walk())), "for a way back"


def test_a_walk_that_was_forgotten_does_not_come_back_and_neither_does_it_in_the_older_program(old):
    all_ = Walks(old)
    id_ = all_.take_over(5.0).id
    all_.delete(id_, 1)
    all_.forget_old("w0000ff")                                 # another one: the file stays
    assert files.read_json(files.folder(old) / f"{OLD}.json")["rooms"]
    all_.forget_old(id_)
    assert files.read_json(files.folder(old) / f"{OLD}.json") == {}
    assert Walks(old).take_over(6.0) is None and Walks(old).heads() == {}


def test_what_the_older_program_has_walked_meanwhile_is_another_walk(old):
    first = Walks(old).take_over(5.0)
    files.write_json(files.folder(old) / f"{OLD}.json", old_walk(clear=5.0), durable=True)
    second = Walks(old).take_over(6.0)
    assert second and second.id != first.id and set(Walks(old).heads()) == {first.id, second.id}


def test_the_ears_of_an_old_walk_come_along_with_their_rooms(config):
    files.write_json(files.folder(config) / f"{OLD}.json", old_walk(ears={"b": ["47aa", "Attic"], "c": 5}), durable=True)
    said = Walks(config).read(Walks(config).take_over(5.0).id)
    attic = next(r.id for r in room_book.load(config).rooms if r.name == "Attic")
    assert said["ears"] == {"b": ["47aa", attic]} and said["lost"] is True


@pytest.mark.parametrize("said", [None, {}, [], {"rooms": 5}, {"rooms": {"looks": []}}, {"rooms": {"looks": "x"}},
                                  {"net": HOME, "rooms": {"looks": [["x"], 5, [1, 1, 7, {}]]}},
                                  {"net": 5, "rooms": {"looks": [[1, 1, "Lab", {"a": 1, "b": 2}]]}}])
def test_an_old_file_in_which_nothing_makes_sense_is_no_walk(config, said):
    files.write_json(files.folder(config) / f"{OLD}.json", said, durable=True)
    assert Walks(config).take_over(5.0) is None and Walks(config).heads() == {}


def test_an_old_walk_that_cannot_be_saved_is_tried_again(old, monkeypatch):
    real = files.write_raw
    monkeypatch.setattr(files, "write_raw", lambda *a, **k: (_ for _ in ()).throw(OSError("full")))
    with pytest.raises(OSError):
        Walks(old).take_over(5.0)
    monkeypatch.setattr(files, "write_raw", real)
    assert Walks(old).take_over(5.0).old and len(room_book.load(old).rooms) == 3


# --------------------------------------------------------------------------- the desk
class Engine:
    """``box.job`` for a desk. ``busy``: it refuses; ``held``: the work waits until :meth:`go`."""

    def __init__(self):
        self.at, self.busy, self.held, self.names = 100.0, False, [], []

    def job(self, name, work, done):
        if self.busy:
            return False
        self.held.append((work, done))
        return True

    def go(self):
        work, done = self.held.pop(0)
        try:
            made, error = work(), None
        except Exception as e:  # noqa: BLE001 - as the engine does it
            made, error = None, e
        done(made, error)

    def all(self):
        while self.held:
            self.go()


@pytest.fixture
def engine():
    return Engine()


def desk(engine):
    return Desk(engine.job, lambda: engine.at)


def test_one_piece_of_work_after_the_other_and_the_newest_of_a_kind(engine):
    d, done = desk(engine), []
    for name, value in (("a", 1), ("b", 2), ("b", 3), ("c", 4), ("a", 5)):
        d.ask(name, lambda value=value: value, done.append)
    assert len(engine.held) == 1 and "a" in d and "b" in d and "z" not in d
    engine.all()
    assert done == [1, 3, 4, 5], "the first a had begun already"
    assert "a" not in d


def test_what_the_engine_refuses_is_asked_again_in_its_order(engine):
    d, done, engine.busy = desk(engine), [], True
    for value in (1, 2):
        d.ask(str(value), lambda value=value: value, done.append)
    d.turn()
    assert not engine.held
    engine.busy = False
    d.turn()
    engine.all()
    assert done == [1, 2]


def test_what_the_card_refuses_is_tried_again_and_does_not_hold_up_the_others(engine):
    d, done, full = desk(engine), [], [True]

    def write():
        if full[0]:
            raise OSError("full")
        return "written"
    d.ask("keep", write, done.append, keeps=True)
    d.ask("look", lambda: "seen", done.append)
    engine.all()
    assert done == ["seen"] and d.failed == {"keep"} and "keep" in d
    d.turn()
    assert not engine.held, "not at once"
    engine.at += AGAIN_S
    d.turn()
    engine.all()
    assert d.failed == {"keep"} and done == ["seen"]
    full[0] = False
    d.hurry()                                                  # somebody has pressed "Try again"
    engine.all()
    assert done == ["seen", "written"] and not d.failed and "keep" not in d


def test_work_that_goes_wrong_is_told_and_done_without_a_result(engine, caplog):
    d, done = desk(engine), []
    d.ask("a", lambda: 1 / 0, done.append)
    d.ask("b", lambda: 2, done.append)
    engine.all()
    assert done == [None, 2] and "went wrong" in caplog.text


def test_at_the_end_of_the_program_all_that_belongs_on_the_card_is_done_at_once(engine):
    """Also what is just being done in another thread, and what follows from it."""
    d, wrote = desk(engine), []
    d.ask("walk", lambda: wrote.append("walk") or 1, lambda made: d.ask(
        "name", lambda: wrote.append("name"), keeps=True), keeps=True)
    d.ask("draft", lambda: wrote.append("draft"), keeps=True)
    d.ask("examine", lambda: wrote.append("nobody needs this any more"))
    d.ask("broken", lambda: 1 / 0, keeps=True)
    d.ask("last", lambda: wrote.append("last"), keeps=True)
    assert len(engine.held) == 1 and not wrote
    d.end()
    assert wrote == ["walk", "draft", "last", "name"]


def test_a_thread_and_the_end_of_the_program_write_one_after_the_other(config):
    """Whoever comes second finds that it is there already."""
    all_, begun, goes, wrote = Walks(config), threading.Event(), threading.Event(), []
    real = files.keep

    def slow(*args):
        begun.set()
        goes.wait(5)
        wrote.append(args[1]["id"])
        real(*args)
    files.keep, thread = slow, threading.Thread(target=all_.write, args=(DRAFT, walk("w000001"), 1))
    try:
        thread.start()
        assert begun.wait(5)
        other = threading.Thread(target=all_.write, args=(DRAFT, walk("w000001"), 1))
        newer = threading.Thread(target=all_.write, args=(DRAFT, walk("w000002"), 2))
        other.start(), newer.start(), goes.set()
        for x in (thread, other, newer):
            x.join(5)
    finally:
        files.keep = real
    assert wrote[-1] == "w000002" and wrote.count("w000001") == 1 and all_.read(DRAFT)["id"] == "w000002"


# --------------------------------------------------------------------------- the place of a walk that is not over
def test_a_place_where_a_walk_was_begun_is_kept_and_the_mark_goes_where_the_place_goes():
    stands = Stands(None)
    study = stands.use(stands.new(), HOME)
    stands.use(stands.new(), OFFICE)
    assert stands.of(study.id) is None, "nobody has said or done anything there"
    study = stands.use(stands.new(begun="w000001"), HOME)
    new = stands.use(stands.new(), HOME)
    assert stands.list[0] is study
    assert Stands(json.loads(json.dumps(stands.written()))).of(study.id).begun == "w000001", "also after a start"
    new.begun = "w000002"
    study.takes(new)                                           # it was the same place all the time
    assert stands.use(study, HOME, instead=new).begun == "w000002" and stands.list == [study]
    stands.use(stands.along(study, OFFICE), OFFICE)            # there is a new router
    twin = stands.of(study.twin)
    assert twin.begun == "w000002" and study.since(twin)["begun"] == ""
    study.begun = "w000003"
    assert study.since(twin)["begun"] == "w000003", "begun behind the new one: it goes along when that is another home"
