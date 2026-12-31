# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""``motion-more.json``: whom the radar asks more often, which rooms are watched, and which questions wait."""
import pytest

from core.radio import files, motion_kept, room_book
from core.radio.motion_do_plan import PlanOrders
from core.radio.motion_kept import LATER_S, Kept, Watched
from core.radio.motion_run import LATER, RANKS, Question
from core.radio.motion_watch import Watch
from core.radio.part_motion import MotionPart
from core.radio.parts import Answer
from tests.radio.helpers import START, Lab

NET, NEW, A, B = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:0a", "02:00:00:00:00:0b"
HOME, R1, R2 = "h1a2b3c", "r0c4d1e", "r5b2c3d"


class Box:
    def __init__(self, said=None):
        self.said, self.time, self.full, self.right = said, START, False, True

    def load(self, name):
        assert name == motion_kept.FILE
        return self.said

    def store(self, name, value):
        self.said = self.said if self.full else value
        return not self.full

    def now(self):
        return self.time

    def clock_ok(self):
        return self.right


def test_everything_is_there_after_a_restart():
    box = Box()
    kept = Kept(box)
    assert kept.ask_more(NET, [B, A.upper()], True) and kept.ask_more(NEW, [A], True)
    assert kept.watch(HOME, [R1, R2, R1], True) and kept.put_away("walk")
    assert box.said == {"v": 1, "nets": {NET: {"more": [A, B]}, NEW: {"more": [A]}},
                        "homes": {HOME: {"rooms": [R1, R2], "likely": True}}, "later": {"walk": START}}
    again = Kept(box)
    assert again.more(NET) == {A, B} and again.watched(HOME) == Watched((R1, R2), True) and again.rests("walk")
    assert again.ask_more(NET, [A, B], False) and again.watch(HOME, (), False)
    assert again.more(NET) == frozenset() and again.watched(HOME) == Watched() == again.watched("h000000")
    assert box.said["nets"] == {NEW: {"more": [A]}} and box.said["homes"] == {}


def test_nothing_counts_that_is_not_on_the_card():
    box = Box()
    kept = Kept(box)
    kept.ask_more(NET, [A], True)
    box.full = True
    assert not kept.ask_more(NET, [B], True) and not kept.watch(HOME, [R1], False) and not kept.put_away("plan")
    assert kept.more(NET) == {A} and kept.watched(HOME) == Watched() and not kept.rests("plan")
    assert kept.ask_more(NET, [A], True)                   # that is on the card already


def test_a_question_comes_again_after_thirty_days():
    box = Box()
    kept = Kept(box)
    kept.put_away("walk")
    box.time += LATER_S - 60
    assert kept.rests("walk") and not kept.rests("plan")
    box.time += 120
    assert not kept.rests("walk")
    box.time = START - 5 * 3600                            # a start without a network: this Pi begins in the past
    box.right = False
    assert kept.rests("walk")
    box.right = True
    assert not kept.rests("walk")                          # it is of tomorrow: nobody knows when that was
    box.time = START + 5
    kept.put_away("plan")
    assert set(box.said["later"]) == {"walk", "plan"}
    box.time += 2 * LATER_S
    kept.put_away("look")
    assert set(box.said["later"]) == {"look"}


def test_a_new_router_at_home_begins_with_the_choice_of_the_old_one():
    box = Box()
    kept = Kept(box)
    kept.ask_more(NET, [A], True)
    assert kept.copy(NET, NEW) and kept.more(NEW) == {A}
    kept.ask_more(NEW, [B], True)
    assert kept.copy(NET, NEW) and kept.more(NEW) == {A, B} and kept.copy("nobody", "else")
    watch = Watch({"nets": {NET: {"rings": [1], "only": False, "chosen": [], "off": [A]}}})
    watch.enter(NEW)
    watch.copy(NET, NEW)
    assert watch.now.rings == {1} and watch.now.off == {A}
    watch.now.off.add(B)
    watch.copy(NET, NEW)
    said = watch.written()["nets"]
    assert said[NEW]["off"] == [A, B] and said[NET]["off"] == [A]


@pytest.mark.parametrize("said", [
    None, [], 5, {"v": 2, "nets": {NET: {"more": [A]}}}, {"nets": 5, "homes": [], "later": "x"},
    {"nets": {"": {"more": [A]}, NET: {"more": "x"}, NEW: 7}, "homes": {"../x": {"rooms": [R1]}, HOME: {"rooms": ["../y", 7]}},
     "later": {"walk": "soon", "": 5, "plan": True}}])
def test_whatever_the_file_holds_it_can_be_read(said):
    kept = Kept(Box(said))
    assert kept._said == motion_kept.Said({}, {}, {})


# --------------------------------------------------------------------------- the question on the page
@pytest.fixture
def lab(tmp_path, monkeypatch):
    lab = Lab(tmp_path, MotionPart, addition=True)
    lab.board._listen = lambda passed: None
    lab.asked, lab.answers = ["plan", "same"], []

    def ask(self, run):
        words = {"plan": ("Edit", LATER, "plan"), "same": ("Yes", "No", "")}
        return [(RANKS[k], Question(k, f"{k}?", *words[k], lambda yes, k=k: lab.answers.append((k, yes)) or Answer(True)))
                for k in lab.asked]
    monkeypatch.setattr(PlanOrders, "_question_plan", ask)
    return lab.run(2)


def question(lab):
    lab.run(1)
    q = lab.view("motion")["question"]
    return q and q["id"]


def test_one_question_after_the_other(lab):
    assert question(lab) == "same"
    assert not lab.ask("motion", "answer", id="plan", yes=True).ok     # that one is not asked now
    for odd in ({}, {"id": "same"}, {"id": "same", "yes": "later"}, {"id": "same", "yes": 1}, {"id": 7, "yes": True}):
        assert not lab.ask("motion", "answer", **odd).ok
    assert not lab.answers
    assert lab.ask("motion", "answer", id="same", yes=False).ok and lab.answers == [("same", False)]
    lab.asked.remove("same")
    assert question(lab) == "plan"
    assert lab.ask("motion", "answer", id="same", yes=True).words == "That question is gone."
    assert lab.ask("motion", "answer", id="plan", yes=False).ok        # "Not now" is no answer: it only waits
    assert question(lab) is None and lab.answers == [("same", False)]
    lab.restart_engine()
    assert question(lab) is None                           # the box remembers it, not the browser
    lab.set_clock(LATER_S + 60)
    assert question(lab) == "plan"
    assert lab.ask("motion", "answer", id="plan", yes=True).ok and lab.answers[-1] == ("plan", True)


def test_a_question_that_cannot_be_put_away_says_so(lab, monkeypatch):
    lab.asked = ["plan"]
    lab.run(1)
    monkeypatch.setattr(files, "write_json", lambda *a, **k: (_ for _ in ()).throw(OSError("full")))
    answer = lab.ask("motion", "answer", id="plan", yes="later")
    assert not answer.ok and answer.words == "That could not be saved." and room_book.NO_NET
    monkeypatch.undo()


def test_the_switch_stays_where_it_is_also_while_no_room_is_watched():
    box = Box()
    assert Kept(box).watch(HOME, [], True) and Kept(box).watched(HOME) == Watched((), True)
    assert Kept(box).watch(HOME, [], False) and box.said["homes"] == {}
