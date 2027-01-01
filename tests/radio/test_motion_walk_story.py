# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What becomes of a walk through the rooms when the board restarts, the radar is switched off, the power goes, the
box comes into another network or is carried away; in which order all of it goes onto the card; and that nothing of it
holds up the engine. By the whole radar with the simulated board, in an invented home (``simstands.py``). In his room
the lines are simply louder (``simrooms.py``)."""
import json
import shutil

import pytest

from core.radio import files, motion_do_walk, motion_math, motion_rooms, motion_stand_words as stand_words, \
    motion_walk_words as walk_words, motion_words as words, places, room_book
from core.radio.motion_run import RANKS
from core.radio.motion_stands import FILE as STANDS
from core.radio.motion_walk import YOUNG_S
from tests.radio.simrooms import ROOMS, Home
from tests.radio.simstands import HOME, HOME_2, LATE, MINUTE, OFFICE, SOON, Carried, NoWaves, quick
from tests.radio.test_motion_carried import MOVED, joins

KNOWN = MINUTE + 14                        # by then the box has found out that it stands at a place that it knows


class Says(NoWaves):
    """No raw waves come here either, which saves most of the time. It says all the same that somebody moves."""

    def turn(self):
        self._said = self.says(self.lab) if self.says and self.state != "off" else None

    def answer(self):
        return self._said


class Walker(Carried):
    """A home with three rooms and four lamps, and somebody who walks through them."""
    worker = Says

    def __init__(self, root, stands=None, **how):
        self.louder = stands if stands is not None else {}     # device -> the room in which it is loud
        super().__init__(root, **how)
        for name in ROOMS:
            self.room(name)
        self.listens()

    def listens(self):
        """After every start of the program."""
        self.home = Home(self.lab)
        self.home._of = self.louder
        signals = self.part.signals
        signals.state = lambda at: {"state": "on", "breath_in": None, "learned": 100}
        turn = signals.turn

        def turns(lines, at, *a, **k):
            signals._first = signals._last = at                # as if raw waves came all the time
            turn(lines, at, *a, **k)
        signals.turn = turns
        return self

    def run(self, seconds, step=.5):
        """Two turns a second: every piece of work beside the engine takes one of them."""
        return super().run(seconds, step)

    def restart(self, power=False, run=2.0):
        super().restart(power, .5)
        self.listens()
        return self.run(run)

    def begins(self, *rooms):
        assert self.ask("walk", rooms=[self.room(r) for r in rooms or ROOMS]).ok
        return self

    def goes(self, *rooms, seconds=8):
        for room in rooms:
            assert self.ask("walk_in", room=self.room(room)).ok
            self.home.he(room)
            self.run(seconds)
        return self

    def walks(self, rounds=2):
        self.begins().goes(*ROOMS * rounds)
        assert self.ask("walk_done").ok
        self.home.he("")
        return self.run(3)

    @property
    def walk(self):
        return self.view["rooms"]

    @property
    def files(self):
        folder = files.folder(self.lab.config) / "walks"
        return sorted(p.name for p in folder.iterdir() if not p.name.startswith(".")) if folder.is_dir() else []

    def names(self, room):
        """He walks about in this room: is it named?"""
        self.home.he(room)
        self.run(12)
        now = self.walk["now"]
        self.home.he("")
        self.run(4)
        return bool(now) and now["room"] == room


@pytest.fixture(scope="module")
def walked_home(tmp_path_factory):
    """Made once: somebody has walked, and the program has ended."""
    root = tmp_path_factory.mktemp("home")
    with pytest.MonkeyPatch.context() as patch:
        quick(patch)
        box = Walker(root)
        assert box.ask("box_room", id=box.room("Hall")).ok
        box.walks()
        assert box.files == [f"{box.stand.walk}.json"] and box.names("Kitchen")
        box.lab.engine.close()
    return root, box.louder, box.walk["proof"], box.stand.walk


@pytest.fixture
def make(tmp_path, monkeypatch):
    quick(monkeypatch)
    return lambda **how: Walker(tmp_path / "new", **how)


@pytest.fixture
def box(walked_home, tmp_path, monkeypatch):
    """The program has started again in that home."""
    quick(monkeypatch)
    root, louder, proof, id_ = walked_home
    shutil.copytree(root, tmp_path / "home")
    box = Walker(tmp_path / "home", dict(louder))
    box.proof, box.id = proof, id_
    return box


def asked(box):
    """What the walk would like to ask now."""
    return {x[1].id: x[1] for x in box.part._question_walk(box.part.run)}


def counts(box):
    """The walk is there and counts, on the card there is just this one, and the place names it."""
    kept = {s["id"]: s["walk"] for s in box.card(STANDS)["list"]}[box.stand.id]
    return box.walk["proof"] == box.proof and box.files == [f"{box.id}.json"] and kept == box.stand.walk == box.id \
        and box.part.walk.here and not box.walk["busy"] and box.walk["draft"] is None and box.walk["say"] == ""


# --------------------------------------------------------------------------- a finished walk
def board(box):
    box.lab.board.restart()
    box.run(4)


def off_and_on(box):
    assert box.ask("off").ok
    assert box.walk["proof"] == box.proof, "it is shown while the radar is off, too"
    assert box.ask("on").ok
    box.run(1)


def another_network(box):
    box.run(MINUTE).behind(OFFICE)
    assert box.walk["proof"] is None and box.walk["say"] == "" and not box.part.walk.here
    box.behind(HOME)
    assert box.walk["say"] == "", "it may still find its place, so nobody says that it stands elsewhere"
    box.run(KNOWN)


def carried_away(box):
    box.run(MINUTE).to("Kitchen").run(MOVED + SOON)
    assert box.walk["proof"] is None and box.walk["say"] == walk_words.WAITS and box.files == [f"{box.id}.json"]
    box.to("Study").run(MOVED + KNOWN)


def new_router(box):
    box.behind(HOME_2)
    joins(box)
    box.run(2)


@pytest.mark.parametrize("happens", [
    board, off_and_on, lambda box: box.restart(), lambda box: box.restart(power=True), another_network, carried_away,
    lambda box: box.ask("anew").ok and box.run(2), new_router],
    ids=["the board restarts", "off and on", "the program restarts", "the power goes", "another network", "carried away",
         "begin anew", "a new router"])
def test_a_finished_walk_is_there_afterwards_and_names_the_room(box, happens):
    assert counts(box)
    happens(box)
    assert counts(box) and box.names("Lab")


def test_a_wrong_no_does_not_cost_the_walk_when_the_box_is_back(box):
    """It is carried into another room, he says that it was not, and the place has the strengths of that room from then on.
    Back where it stood nothing seems to be known. But the walk has its own strengths, and they fit."""
    study = box.stand
    box.leaves("Attic").run(1)
    assert box.answer("moved", False).ok and box.stand is study
    box.until(lambda: box.walk["say"] == walk_words.CHANGED)
    assert box.walk["proof"] and not box.part.walk.here, "here it does not hold"
    box.leaves("Study").run(MOVED + LATE)
    assert box.stand is not study and box.stand.walk == "", "as long as he is asked nothing is taken from there"
    assert box.answer("moved", True).ok
    box.until(lambda: box.walk["proof"], 90)
    assert counts(box) and box.names("Lab") and study.walk == ""


def test_until_somebody_has_looked_at_the_card_nobody_is_asked_to_walk_again(box):
    """On a slow card that takes some seconds after each start."""
    box.lab.hold.add("walk")
    box.restart().run(4)
    assert box.part._heads is None and box.walk["busy"] is True and box.walk["proof"] is None and box.walk["say"] == ""
    assert asked(box) == {} and "One moment." in {r["say"] for r in box.walk["list"]}
    box.lab.hold.clear()
    box.lab.finish("walk")
    box.until(lambda: box.walk["proof"], 10)
    assert counts(box) and asked(box) == {}
    assert box.ask("walk_forget").ok and asked(box.run(1)).keys() == {"walk"}, "without one he is"


def test_the_first_second_after_a_start_knows_the_walk(walked_home, tmp_path, monkeypatch):
    """SPEC 5.3: in the same network the last place counts from the first second. The examination takes a moment, then a
    room is named, although hardly a device has been compared."""
    quick(monkeypatch)
    root, louder, proof, id_ = walked_home
    shutil.copytree(root, tmp_path / "home")
    with monkeypatch.context() as patch:                       # without the two minutes of a first start
        patch.setattr(Walker, "run", lambda self, seconds, step=.5: self if seconds > 5 else (
            self.lab.run(seconds, step), self)[1])
        box = Walker(tmp_path / "home", dict(louder))
    assert box.walk["proof"] == proof and box.part.walk.here and not box.part.walk.certain
    assert box.names("Kitchen")


# --------------------------------------------------------------------------- a walk that goes on
def test_a_restart_of_the_board_only_ends_the_visit(make):
    box = make()
    box.begins().goes("Kitchen", "Lab", "Hall")
    board(box)
    assert box.walk["walk"]["in"] == "" and [x["n"] for x in box.walk["walk"]["rooms"]] == [1, 1, 1]
    box.goes("Kitchen", "Lab", "Hall")
    assert box.ask("walk_done").ok
    box.run(3)
    assert box.walk["proof"] and [x["of"] for x in box.walk["proof"]["rooms"]] and box.files == [f"{box.stand.walk}.json"]


@pytest.mark.parametrize("happens", ["off", "restart", "power", "network", "carried", "router"])
def test_a_walk_that_is_interrupted_waits_and_can_go_on(make, happens):
    """The visit that was going on is missing, nothing else (SPEC 5.2)."""
    box = make().run(MINUTE)
    place = box.stand.id
    box.begins().goes("Kitchen", "Lab", "Hall", "Kitchen", "Lab", seconds=6)
    if happens == "off":
        box.ask("off")
        assert not box.walk["draft"]["on"] and "draft" not in asked(box), "what cannot be answered now is not asked"
        box.ask("on")
    elif happens in ("restart", "power"):
        box.restart(power=happens == "power")
    elif happens == "network":
        box.behind(OFFICE)
        assert not box.walk["draft"]["on"] and walk_words.ELSEWHERE in box.walk["draft"]["say"]
        box.behind(HOME)
        assert walk_words.SOON in box.walk["draft"]["say"]
        box.run(KNOWN)
    elif happens == "carried":
        box.to("Kitchen").run(MOVED + SOON)
        assert walk_words.ELSEWHERE in box.walk["draft"]["say"] and box.question["id"] == "moved"
        assert box.answer("moved", False).ok, "it was not carried"
    elif happens == "router":
        new_router(box)
    box.run(2 * MINUTE)                                        # its lines are heard again
    id_ = {r: box.room(r) for r in ROOMS}
    assert box.stand.id == place and box.walk["walk"] is None and box.files == ["draft.json"]
    assert box.walk["draft"] == {"say": "Your walk was interrupted. You have been in 1 room twice.", "on": True, "rooms": [
        {"id": id_["Kitchen"], "name": "Kitchen", "n": 2}, {"id": id_["Lab"], "name": "Lab", "n": 1},
        {"id": id_["Hall"], "name": "Hall", "n": 1}]}
    assert not box.ask("walk", rooms=list(ROOMS)).ok
    assert box.ask("walk", rooms=list(ROOMS)).data == {"ask": box.walk["draft"]["say"], "on": True}
    box.listens()
    assert "draft" in asked(box) and box.ask("walk_more", do="on").ok
    assert [x["n"] for x in box.walk["walk"]["rooms"]] == [2, 1, 1] and box.walk["draft"] is None
    box.goes("Lab", "Hall")
    assert box.ask("walk_done").ok
    box.home.he("")
    box.run(3)
    assert box.walk["proof"] and len(box.walk["proof"]["rooms"]) == 3 and box.files == [f"{box.stand.walk}.json"]
    assert box.names("Hall")


def test_what_an_interrupted_walk_can_become(make):
    box = make()
    box.begins().goes(*ROOMS, *ROOMS, "Kitchen", seconds=6)
    box.restart()
    draft = json.loads((files.folder(box.lab.config) / "walks" / "draft.json").read_text())
    assert draft["asked"] == [box.room(r) for r in ROOMS] and draft["stand"] == box.stand.id and draft["adds"] == ""
    box.run(MINUTE)
    assert box.question == {"id": "draft", "say": "Your walk was interrupted. You have been in 3 rooms twice.",
                            "yes": "Go on", "no": "Finish with what there is", "opens": ""}
    assert not box.ask("walk_more", do="dance").ok and not box.ask("walk_more").ok
    box.ask("off")
    assert not box.ask("walk_more", do="on").ok
    assert box.ask("walk_more", do="finish").ok, "also while the radar is off"
    box.run(3)
    assert box.walk["proof"]["ok"] and box.files == [f"{box.stand.walk}.json"] and box.walk["draft"] is None
    assert not box.ask("walk_more", do="finish").ok and box.ask("walk_more", do="drop").words == walk_words.NO_DRAFT


def test_a_walk_can_be_dropped_and_nothing_of_it_comes_back(make):
    box = make()
    box.begins().goes("Kitchen", "Lab", "Kitchen", seconds=6)
    box.ask("off")
    box.run(1)
    assert box.files == ["draft.json"] and box.ask("walk_more", do="finish").words == walk_words.TOO_LITTLE
    assert box.walk["draft"], "nothing is lost by the attempt"
    assert box.ask("walk_more", do="drop").ok
    box.run(1)
    assert box.files == [] and box.walk["draft"] is None
    box.restart()
    assert box.walk["draft"] is None


def test_what_is_older_than_half_an_hour_can_only_be_finished_or_dropped(make):
    box = make()
    box.begins().goes(*ROOMS, *ROOMS, "Kitchen", seconds=6)
    box.ask("off")
    box.lab.time += YOUNG_S
    box.ask("on")
    box.run(MINUTE)
    assert box.question == {"id": "draft", "say": f"Your walk was interrupted. {walk_words.OLD}",
                            "yes": "Finish with what there is", "no": "Drop it", "opens": ""}
    assert not box.ask("walk_more", do="on").ok
    assert box.answer("draft", False).ok
    box.run(1)
    assert box.files == [] and box.walk["draft"] is None


def test_the_second_button_never_means_drop_it_for_whoever_saw_finish(make):
    """The buttons change while somebody's finger is on its way."""
    box = make()
    box.begins().goes(*ROOMS, *ROOMS, "Kitchen", seconds=6)
    box.ask("off")
    box.ask("on")
    box.run(MINUTE)
    assert box.question["no"] == "Finish with what there is"
    box.lab.time += YOUNG_S
    assert box.ask("answer", id="draft", yes=False).ok
    box.run(3)
    assert box.walk["proof"] and box.files == [f"{box.stand.walk}.json"]


def test_later_puts_this_walk_away_and_not_the_next_one(make):
    """"Later" in the dialogue of the walk. The box asks no more about it, also after a restart, and it goes on waiting
    under "Set up"; whoever interrupts another walk some days later is asked about that one."""
    box = make()

    def interrupted():
        box.begins().goes(*ROOMS, *ROOMS, "Kitchen")
        box.ask("off")
        box.ask("on")
        assert box.until(lambda: box.walk["draft"]["on"]).question["id"] == "draft"
    interrupted()
    assert box.answer("draft", "later").ok
    box.run(1)
    assert "draft" not in str(box.question) and box.walk["draft"]["on"] is True
    box.restart()
    box.until(lambda: box.walk["draft"]["on"])
    assert "draft" not in str(box.question) and box.walk["draft"]["on"] is True
    assert box.ask("walk_more", do="drop").ok
    box.run(1).listens()
    interrupted()


def test_before_the_clock_is_set_nobody_knows_how_old_it_is(make):
    """This Pi begins in the past (SPEC 5.3)."""
    box = make()
    box.begins().goes(*ROOMS, *ROOMS, "Kitchen", seconds=6)
    box.restart(power=True, run=0)
    box.lab.engine.clock_set, box.lab.engine._clock_ok = box.lab.config.root / "none", False
    box.run(3 * MINUTE)
    assert box.walk["draft"]["on"] is False and not asked(box)
    box.lab.set_clock(120)
    box.run(1)
    assert box.walk["draft"]["on"] is True and asked(box)["draft"].yes == "Go on"


def test_with_other_lines_a_walk_waits_until_the_same_ones_are_watched(make):
    box = make()
    box.begins().goes(*ROOMS, *ROOMS, "Kitchen", seconds=6)
    assert box.ask("watch", only=["d1", "d2"]).ok
    box.run(1)
    assert box.walk["walk"] is None and walk_words.OTHER_LINES in box.walk["draft"]["say"] and not box.walk["draft"]["on"]
    assert box.ask("watch", only=[]).ok
    box.run(1)
    assert box.walk["draft"]["on"]


def test_a_draft_belongs_to_the_place_where_it_was_made(make):
    """It is finished while the box stands elsewhere: it counts there, and not here."""
    box = make()
    assert box.ask("box_room", id=box.room("Hall")).ok
    study = box.stand
    box.begins().goes(*ROOMS, *ROOMS, "Kitchen", seconds=6)
    box.to("Kitchen").run(MOVED + SOON)
    assert box.stand is not study and box.answer("moved").ok
    assert box.ask("walk_more", do="finish").ok
    box.run(3)
    assert study.walk and box.files == [f"{study.walk}.json"] and box.stand.walk == ""
    assert box.walk["proof"] is None and box.walk["say"] == walk_words.WAITS
    box.to("Study").run(MOVED + KNOWN)
    assert box.stand is study and box.walk["proof"]["ok"] and box.names("Lab")


def test_the_walk_of_a_place_whose_room_nobody_has_said_is_found_when_somebody_says_it(make):
    """He has walked, but never said in which room the box stands. Later he brings it back and says it."""
    box = make()
    box.walks()
    walk = box.stand.walk
    box.leaves("Kitchen")
    assert box.stand.walk == "" and not box.stand.room
    box.to("Study")
    assert box.ask("box_room", id=box.room("Hall"), carried=True).ok
    box.run(MOVED + KNOWN)
    assert (box.stand.walk, box.stand.room) == (walk, "Hall") and box.walk["proof"] and box.names("Lab")


def test_a_place_that_was_only_taken_for_another_one_gives_its_draft_away(box):
    """The box is back in the Study, but nobody knows it yet, and somebody begins a walk at once."""
    study = box.stand
    box.to("Kitchen").run(MOVED)
    assert box.answer("moved").ok
    box.to("Study")
    box.run(MINUTE)
    assert box.stand is not study
    box.begins().goes(*ROOMS, *ROOMS, "Kitchen", seconds=6)
    box.ask("off")
    box.ask("on")
    box.run(LATE)
    assert box.stand is study and box.walk["draft"]["on"] and box.walk["proof"] == box.proof
    assert box.ask("walk_more", do="finish").ok
    box.run(3)
    assert box.stand.walk == box.id, "it is added to the one that this place has"
    assert box.walk["proof"]["of"] > box.proof["of"] and box.files == [f"{box.id}.json"]


# --------------------------------------------------------------------------- one walk after the other
def test_another_walk_is_added_and_one_with_other_lines_replaces_it(box):
    box.walks(2)
    assert box.stand.walk == box.id and box.files == [f"{box.id}.json"]
    assert box.walk["proof"]["of"] == 2 * box.proof["of"]
    assert box.ask("watch", only=["d1", "d2", "d3"]).ok
    box.run(1)
    assert box.walk["say"] == words.WALK_OTHER_LINES and not box.part.walk.speaks(box.part._walk_by(box.part.run))
    box.walks(2)
    assert box.stand.walk != box.id and box.files == [f"{box.stand.walk}.json"], "the one of before is replaced"


def test_who_walks_again_because_the_box_says_so_does_not_lose_the_walk_of_the_place_where_it_was(box):
    """"It is still in the Hall", he says, but it was carried. So the walk does not fit, and he walks once more. Back at the
    old place the old walk counts again, and "Forget" means both."""
    box.to("Kitchen").run(MOVED + SOON)
    assert box.answer("moved", False).ok
    box.run(KNOWN)
    assert box.walk["say"] == walk_words.CHANGED
    box.walks()
    new = box.stand.walk
    assert new != box.id and box.files == sorted([f"{box.id}.json", f"{new}.json"]) and box.walk["say"] == ""
    hall = box.leaves("Study").stand
    box.run(motion_do_walk.OWNERS_S + 2 * MINUTE)
    assert box.stand.walk == box.id and box.walk["proof"] == box.proof and box.names("Lab")
    box.to("Kitchen").until(lambda: box.stand.walk == new)
    assert box.stand.walk == new and box.stand is not hall
    assert box.ask("walk_forget").ok
    box.run(1)
    assert box.files == [f"{box.id}.json"], "it has a place of its own now"


def test_forget_the_walk_is_the_only_thing_that_deletes_it(box):
    box.begins().goes(*ROOMS, seconds=6)
    box.ask("off")
    box.run(1)
    assert len(box.files) == 2
    assert box.ask("walk_forget").ok
    box.run(1)
    assert box.files == [] and box.stand.walk == "" and box.walk["proof"] is None and box.walk["draft"] is None
    box.restart()
    assert box.files == [] and box.walk["proof"] is None and box.part._walks_free() == []


def test_a_home_that_is_forgotten_takes_its_walks_along(box):
    """With all that is in it (SPEC 7), also one that waits. The walk of the home of now stays."""
    box.begins().goes(*ROOMS, "Kitchen", seconds=6)
    box.behind(OFFICE)
    assert len(box.files) == 2 and box.walk["draft"]
    assert box.ask("home_new").ok
    for name in ROOMS:
        assert box.ask("room_add", name=name).ok
    assert box.ask("home_gone", sure=True).ok
    box.run(1)
    assert box.files == [] and box.walk["draft"] is None and not box.part._heads
    assert not any(s["walk"] for s in box.card(STANDS)["list"])
    box.walks()
    box.restart()
    assert box.files == [f"{box.stand.walk}.json"] and box.walk["proof"]


def test_what_cannot_be_saved_is_not_forgotten(box, monkeypatch):
    monkeypatch.setattr(files, "write_raw", lambda *a, **k: (_ for _ in ()).throw(OSError("full")))
    said = box.ask("walk_forget")
    assert not said.ok and "could not be saved" in said.words
    monkeypatch.undo()
    assert counts(box)


def full(patch):
    """The card takes no walk any more."""
    real = files.write_raw

    def writes(path, *a, **k):
        if "walks" in str(path):
            raise OSError("full")
        real(path, *a, **k)
    patch.setattr(files, "write_raw", writes)


def test_a_walk_that_cannot_be_written_counts_all_the_same_and_the_owner_is_told(make, monkeypatch):
    box = make()
    assert box.ask("box_room", id=box.room("Hall")).ok
    box.begins().goes(*ROOMS, *ROOMS, seconds=6)
    real = files.write_raw
    full(monkeypatch)
    assert box.ask("walk_done").ok
    box.home.he("")
    box.run(4)
    assert box.walk["proof"]["ok"] and box.stand.walk == "" and box.names("Kitchen")
    assert box.question == {"id": "unsaved", "say": stand_words.UNSAVED, "yes": "Try again", "no": "", "opens": ""}
    assert box.ask("walk", rooms=list(ROOMS)).words == walk_words.UNSAVED
    said = box.answer("unsaved")
    assert said.ok and said.words == stand_words.TRIES, "it is done beside the engine, so nobody knows yet"
    box.run(1)
    assert box.question["id"] == "unsaved", "it is still full"
    monkeypatch.setattr(files, "write_raw", real)
    assert box.answer("unsaved").ok
    box.run(1)
    assert box.files == [f"{box.stand.walk}.json"] and (box.question or {}).get("id") != "unsaved"
    proof = box.walk["proof"]
    box.restart()
    assert box.walk["proof"] == proof


def test_an_interrupted_walk_that_the_card_refuses_is_told_and_saved_as_soon_as_there_is_room(make, monkeypatch):
    """Until then it is only in memory, and would be lost with the next power cut."""
    box = make()
    box.begins().goes(*ROOMS, seconds=6)
    with monkeypatch.context() as patch:
        full(patch)
        box.goes("Kitchen", "Lab", seconds=6)
        assert "unsaved" not in str(box.question), "while he walks nobody disturbs him: it is tried again, and there is a later visit"
        box.ask("off")
        box.run(2)
        assert box.question["id"] == "unsaved" and box.walk["draft"]
    box.run(12)
    assert box.part.unsaved == {} and "unsaved" not in str(box.question) and box.files == ["draft.json"]


@pytest.mark.parametrize("after", range(5))
def test_whenever_the_power_goes_the_walk_or_its_draft_is_there(make, monkeypatch, after):
    """Of all that is done on the card from "Done" on only the first ``after`` things happen: the walk, the two files of
    the places, and only then the draft goes."""
    box = make()
    assert box.ask("box_room", id=box.room("Hall")).ok
    box.begins().goes(*ROOMS, *ROOMS, "Kitchen", seconds=6)
    did, real_write, real_unlink = [], files.write_raw, files.unlink

    def once(real, counts):
        def do(path, *a, **k):
            did.extend([path.name] * counts(k))
            return real(path, *a, **k) if len(did) <= after else True
        return do
    monkeypatch.setattr(files, "write_raw", once(real_write, lambda k: k.get("durable", False)))
    monkeypatch.setattr(files, "unlink", once(real_unlink, lambda k: True))
    assert box.ask("walk_done").ok
    box.home.he("")
    box.run(4)
    monkeypatch.setattr(files, "write_raw", real_write)
    monkeypatch.setattr(files, "unlink", real_unlink)
    assert [x if x[0] != "w" else "the walk" for x in did[:4]] == ["the walk", "motion-stands.json", "motion-place.json", "draft.json"]
    box.restart(power=True, run=4)
    if box.walk["draft"]:
        assert box.walk["proof"] is None and [x["n"] for x in box.walk["draft"]["rooms"]] == [2, 2, 2]
        assert box.ask("walk_more", do="finish").ok
        box.run(3)
    assert box.walk["proof"]["ok"] and box.files == [f"{box.stand.walk}.json"] and box.walk["draft"] is None


# --------------------------------------------------------------------------- the list of rooms
def test_nothing_is_examined_anew_when_a_room_gets_another_name_is_deleted_or_joined(box, monkeypatch):
    """SPEC 5.1, D16: the walk keeps the ids under which it was made."""
    config, id_ = box.lab.config, {r: box.room(r) for r in ROOMS}
    lamp = box.macs[0].lower()
    places.set_room(config, lamp, id_["Lab"])
    box.run(3)
    assert box.ask("box_room", id=id_["Lab"]).ok
    box.run(3)
    monkeypatch.setattr(motion_rooms, "examine", lambda *a: pytest.fail("examined anew"))
    monkeypatch.setattr(motion_rooms, "learn", lambda *a: pytest.fail("learned anew"))
    room_book.rename(config, id_["Lab"], "Workshop")
    assert box.names("Lab") is False and box.run(1).walk["proof"]["rooms"]
    assert "Workshop" in [x["name"] for x in box.walk["proof"]["rooms"]]
    room_book.delete(config, id_["Lab"])
    box.names("Lab")
    assert [x["name"] for x in box.walk["proof"]["rooms"]] == ["Kitchen", "Hall"]
    room_book.back(config, id_["Lab"])
    room_book.join(config, id_["Lab"], id_["Hall"])
    box.home.he("Lab")
    box.run(12)
    assert box.walk["now"]["room"] == "Hall" and set(box.part.walk.facts()) == {id_["Kitchen"], id_["Hall"]}
    room_book.back(config, id_["Lab"])
    room_book.rename(config, id_["Lab"], "Lab")
    box.run(12)
    assert box.walk["now"]["room"] == "Lab"


def test_another_room_of_a_device_is_examined_once_and_meanwhile_the_page_says_one_moment(box, monkeypatch):
    made, real = [], motion_rooms.examine
    monkeypatch.setattr(motion_rooms, "examine", lambda *a: made.append(1) or real(*a))
    box.home.he("Kitchen")
    box.run(12)
    assert box.walk["now"]["room"] == "Kitchen"
    box.lab.hold.add("walk")
    places.set_room(box.lab.config, box.macs[0].lower(), box.room("Kitchen"))
    box.run(3)
    assert box.walk["busy"] and box.walk["now"] is None and not made and box.view["now"] == "moving"
    box.lab.hold.discard("walk")
    box.lab.finish("walk")
    box.run(3)
    assert not box.walk["busy"] and box.walk["now"]["room"] == "Kitchen" and made == [1]
    box.run(20)
    assert made == [1]


def test_nothing_that_takes_long_is_done_on_the_thread_of_the_engine(walked_home, tmp_path, monkeypatch):
    """D11: reading the file, the model, the examination, T and writing, whoever causes it."""
    quick(monkeypatch)
    root, louder, proof, _ = walked_home
    shutil.copytree(root, tmp_path / "home")
    beside = [False]

    def only_beside(module, name):
        real = getattr(module, name)

        def do(*a, **k):
            assert beside[0] or a == (None,), f"{name} on the thread of the engine"                # None: of nothing
            return real(*a, **k)
        monkeypatch.setattr(module, name, do)
    from tests.radio.helpers import LabEngine
    real = LabEngine.job

    def job(self, name, work, done):
        def do():
            beside[0] = True
            try:
                return work()
            finally:
                beside[0] = False
        return real(self, name, do, done)
    monkeypatch.setattr(LabEngine, "job", job)
    for module, name in ((motion_rooms, "examine"), (motion_rooms, "prove"), (motion_rooms, "temper"),
                         (motion_do_walk, "read"), (motion_do_walk, "finished"), (motion_rooms, "_read")):
        only_beside(module, name)
    for name in ("read", "write", "heads", "take_over"):
        only_beside(motion_do_walk.Walks, name)
    learn = motion_rooms.learn
    monkeypatch.setattr(motion_rooms, "learn", lambda looks, *a, **k: learn(looks, *a, **k) if beside[0] or not looks
                        else pytest.fail("the model on the thread of the engine"))
    box = Walker(tmp_path / "home", dict(louder))
    assert box.walk["proof"] == proof and box.names("Hall")
    places.set_room(box.lab.config, box.macs[0].lower(), box.room("Kitchen"))
    box.run(3).begins().goes(*ROOMS, *ROOMS, seconds=6)
    board(box)
    assert box.ask("walk_done").ok
    box.run(4)
    assert box.walk["proof"]["of"] > proof["of"] and not box.walk["busy"]


# --------------------------------------------------------------------------- a walk that no place names
def test_the_walks_find_their_places_again_when_the_list_of_places_is_lost(box):
    folder = files.folder(box.lab.config)
    box.run(2 * MINUTE)
    box.lab.engine.close()
    (folder / f"{STANDS}.json").unlink()
    (folder / "motion-place.json").unlink()
    box.lab.engine = box.lab._engine((type(box.part),))
    box.run(.5).listens()
    assert box.walk["proof"] is None and box.stand.walk == ""
    box.ask("on")
    box.run(motion_do_walk.OWNERS_S + 2 * MINUTE)
    assert box.stand.walk == box.id and box.walk["proof"] == box.proof and box.names("Kitchen")


@pytest.mark.parametrize("on", [True, False], ids=["radar on", "radar off"])
def test_the_walk_of_the_older_program_counts_from_the_first_start_on(box, on):
    """SPEC 3.10: once, with the radar on or off."""
    folder, book = files.folder(box.lab.config), room_book.load(box.lab.config)
    said = json.loads((folder / "walks" / f"{box.id}.json").read_text())
    word = {k: book.name(k) for k in book.ids} if hasattr(book, "ids") else {r.id: r.name for r in book.rooms}
    rooms = said["rooms"]
    old = {"net": said["net"], "by": said["by"], "strengths": said["stood"], "rooms": {
        **rooms, "looks": [[a, b, word[c], d] for a, b, c, d in rooms["looks"]], "homes": {}, "ears": {"box": "Hall"}}}
    if not on:
        box.ask("off")
    box.lab.engine.close()
    for name in (f"walks/{box.id}.json", f"{STANDS}.json"):
        (folder / name).unlink()
    files.write_json(folder / "motion-rooms.json", old, durable=True)
    box.lab.engine = box.lab._engine((type(box.part),))
    box.run(3).listens()
    assert (box.part.run is not None) is on
    proof, id_ = box.walk["proof"], box.stand.walk
    assert id_ not in ("", box.id) and (proof["right"], proof["of"]) == (box.proof["right"], box.proof["of"])
    assert [x["name"] for x in proof["rooms"]] == [x["name"] for x in box.proof["rooms"]]
    if on:
        assert box.names("Lab")
    box.restart()
    assert box.walk["proof"] == proof and box.files == [f"{id_}.json"], "it is taken over once"
    assert box.ask("walk_forget").ok
    box.restart()
    assert box.files == [] and box.walk["proof"] is None and files.read_json(folder / "motion-rooms.json") == {}


# --------------------------------------------------------------------------- what is asked
def test_the_question_for_a_walk_rests_when_it_is_put_away_and_goes_when_somebody_has_walked(make):
    box = make()
    assert box.ask("box_room", id=box.room("Hall")).ok
    box.run(MINUTE)
    asked = {x[1].id: x[0] for x in box.part._question_walk(box.part.run)}
    assert asked == {"walk": RANKS["walk"]}
    box.walks()
    assert box.part._question_walk(box.part.run) == []


def test_when_the_radio_has_changed_since_the_walk_the_owner_is_told_and_nothing_is_lost(box):
    """The place has got used to it step by step, but the walk keeps the strengths of its day (SPEC 5.2)."""
    def slowly(*steps):
        for db in steps:
            box.to("Study", beside=db).run(3)
            for x in box.part.run.lines.all.values():          # as if five minutes had passed: what is usual is what is there
                x.fit = motion_math.Fit()
            box.run(KNOWN)
            box.part._stands_so(box.part.run)                  # as every half hour
            box.part._keep_stand()
    slowly(4, 8, 12)
    box.restart()
    box.run(2 * MINUTE)
    assert box.stand.walk == box.id and not box.part.walk.here and box.walk["say"] == walk_words.CHANGED
    assert box.files == [f"{box.id}.json"] and box.walk["now"] is None
    (_, question), = box.part._question_walk(box.part.run)
    assert question.id == "walk" and question.say == walk_words.CHANGED
    slowly(8, 4, 0)
    assert box.part.walk.here and box.walk["say"] == "" and box.names("Lab"), "it counts again by itself"
