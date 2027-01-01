# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The movement radar in several files: each subject has its orders and its hooks in one class, no two of them
have a function of the same name, and ``part_motion`` calls every hook at its place, in one order."""
import inspect
import logging

import pytest

from core.radio import (motion_do_more, motion_do_one, motion_do_plan, motion_do_rooms, motion_do_stands,
                        motion_do_walk, motion_run)
from core.radio.motion_run import HOOKS, RANKS, SUBJECTS, Orders, Question, join
from core.radio.part_motion import MotionPart
from core.radio.parts import Answer, Part
from tests.radio.helpers import Lab, sim

CLASSES = {"one": motion_do_one.OneOrders, "stands": motion_do_stands.StandOrders, "walk": motion_do_walk.WalkOrders,
           "plan": motion_do_plan.PlanOrders, "rooms": motion_do_rooms.RoomOrders, "more": motion_do_more.MoreOrders}


# --------------------------------------------------------------------------- how the classes are made
def test_every_subject_has_every_hook_and_no_other():
    assert tuple(CLASSES) == SUBJECTS
    for subject, cls in CLASSES.items():
        for hook, wants in HOOKS.items():
            made = vars(cls)[f"_{hook}_{subject}"]
            assert tuple(inspect.signature(made).parameters) == ("self", *wants), (subject, hook)
        for other in set(SUBJECTS) - {subject}:
            assert not [f"_{hook}_{other}" for hook in HOOKS if f"_{hook}_{other}" in vars(cls)]


def test_no_function_is_there_twice():
    """With two of one name Python would call the first, and nobody would notice."""
    had = {}
    for cls in (*CLASSES.values(), MotionPart):
        assert cls is MotionPart or issubclass(cls, Orders)
        for name, what in vars(cls).items():
            if inspect.isfunction(what) or isinstance(what, (staticmethod, property)):
                assert name not in had, f"{name}: in {had[name]} and in {cls.__name__}"
                had[name] = cls.__name__
    assert not [n for cls in CLASSES.values() for n in vars(cls) if n in vars(Part) and not n.startswith("__")]


def test_every_order_from_outside_takes_what_came_and_nothing_else():
    """``act`` finds ``_do_<verb>`` by its name, so no helper may be called so."""
    for cls in MotionPart.__mro__:
        for name, what in vars(cls).items():
            if name.startswith("_do_"):
                assert [p.lstrip("_") for p in inspect.signature(what).parameters] == ["self", "args"], name


# --------------------------------------------------------------------------- when they are called
class Told(MotionPart):
    """Writes down every call, with the state of that moment. (``self.told`` is what is told of the rooms.)"""

    def _each(self, hook, *args):
        if not hasattr(self, "calls"):
            self.calls = []
        self.calls.append((hook, *args))
        self.order = []
        return super()._each(hook, *args)


for _subject in SUBJECTS:
    for _hook in HOOKS:
        def _call(self, *args, _name=f"_{_hook}_{_subject}", _subject=_subject, _hook=_hook):
            self.order.append(_subject)
            if _hook == "point" and _subject == "plan":        # once for each entry, and not by `_each`
                self.entries = getattr(self, "entries", []) + [args]
            return getattr(super(Told, self), _name)(*args)
        setattr(Told, f"_{_hook}_{_subject}", _call)


@pytest.fixture
def lab(tmp_path):
    lab = Lab(tmp_path, Told, addition=True)
    lab.board._listen = lambda passed: None
    return lab


def called(lab, since=0):
    return [x[0] for x in lab.engine.parts["motion"].calls[since:]]


def test_the_hooks_are_called_at_their_places(lab):
    lab.run(3)
    part = lab.engine.parts["motion"]
    assert called(lab)[0] == "start" and part.order == list(SUBJECTS)
    assert [x[1] for x in part.calls if x[0] == "tick"] == [None] * called(lab).count("tick")   # the radar is off
    assert called(lab).count("tick") in (3, 4) and "second" not in called(lab)
    seen = len(part.calls)
    assert lab.ask("motion", "on").ok
    lab.run(20)
    run, now = part.run, part.calls[seen:]
    assert [x for x in now if x[0] == "enter"] == [("enter", run, sim.ROUTER)] or ("enter", None, sim.ROUTER) in part.calls
    seconds = [x for x in now if x[0] == "second"]
    assert 19 <= len(seconds) <= 21 and all(x[1] is run and x[2] in (True, False) for x in seconds)
    assert all(x[1] is run for x in now if x[0] == "tick") and 19 <= called(lab, seen).count("tick") <= 21
    assert 1 <= called(lab, seen).count("lines") <= 12     # when somebody came, not at every turn
    rows = [args for args in part.entries if args[0] is run]
    assert {row.key for _, row in rows} <= set(run.lines.all) and len({row.key for _, row in rows}) > 4
    seen = len(part.calls)
    lab.board.restart()
    lab.run(5)
    assert called(lab, seen).count("fell") == 1
    part._box_moved(run)
    assert part.calls[-1] == ("moved", run)
    seen = len(part.calls)
    assert lab.ask("motion", "off").ok
    assert part.calls[seen] == ("end", run) and part.run is None
    lab.engine.close()
    assert called(lab, seen).count("end") == 1             # it was off by then


def test_nothing_that_one_file_keeps_has_the_name_of_a_function_of_another(tmp_path):
    """Then every call of that function would fail, and only from that moment on. Two parts that were built side by side
    had one: a table of names, and "has it a name"."""
    lab = Lab(tmp_path, MotionPart, addition=True)
    given = set(vars(lab.engine.parts["motion"]))          # the laboratory puts its own makers there
    lab.run(2)
    assert lab.ask("motion", "on").ok
    lab.run(5)
    part = lab.engine.parts["motion"]
    assert len(vars(part)) > 60 and not [n for n in vars(part).keys() - given if callable(getattr(MotionPart, n, None))]


def test_a_second_is_told_before_it_is_noted(lab, monkeypatch):
    """Which rooms were lit in a second has to be known when the card gets it."""
    order = []
    monkeypatch.setattr(Told, "_second_plan", lambda self, run, moves: order.append(("lit", int(run.at))))
    monkeypatch.setattr(Told, "_remember", lambda self, run: order.append(("noted", int(run.at))))
    lab.run(2)
    lab.ask("motion", "on")
    lab.run(5)
    for at in {at for what, at in order if what == "lit"}:
        assert order.index(("lit", at)) < order.index(("noted", at))


# --------------------------------------------------------------------------- what they give
def test_the_rooms_of_all_of_them_come_together():
    view = {"now": "still", "rooms": {"proof": None}}
    join(view, [{"rooms": {"list": []}}, {}, {"plan": {"rev": 1}, "rooms": {"draft": None}}])
    assert view == {"now": "still", "rooms": {"proof": None, "list": [], "draft": None}, "plan": {"rev": 1}}
    assert not motion_run.twice


def test_a_field_that_is_given_twice_is_found(lab, monkeypatch, caplog):
    """Who came first keeps it. Every test of the radar ends with a look at ``motion_run.twice`` (conftest.py)."""
    monkeypatch.setattr(Told, "_view_walk", lambda self, run: {"rooms": {"list": [1]}, "where": "here"})
    monkeypatch.setattr(Told, "_view_rooms", lambda self, run: {"rooms": {"list": [2]}})
    monkeypatch.setattr(Told, "_pulse_plan", lambda self, run: {"beam": 1})
    monkeypatch.setattr(Told, "_point_one", lambda self, run, row: {"room": row.key})
    with caplog.at_level(logging.ERROR):
        lab.run(2)
        assert lab.view("motion")["rooms"]["list"] == [1] and lab.view("motion")["where"] == ""
        lab.ask("motion", "on")
        lab.watch("motion", 5)
    assert motion_run.twice == {"rooms.list", "where", "beam", "room"}
    assert len([r for r in caplog.records if "give the field rooms.list" in r.message]) == 1
    motion_run.twice.clear()


def test_one_thing_is_asked_at_a_time_and_the_first_by_its_rank(lab, monkeypatch):
    def ask(name, **more):
        return [(RANKS[name], Question(name, f"{name}?", "Yes", **more))]
    monkeypatch.setattr(Told, "_question_plan", lambda self, run: [])          # else one is invited to draw a plan
    lab.run(2)
    assert lab.view("motion")["question"] is None
    monkeypatch.setattr(Told, "_question_plan", lambda self, run: ask("plan", no="Not now", opens="plan"))
    monkeypatch.setattr(Told, "_question_more", lambda self, run: ask("look") if run else [])
    monkeypatch.setattr(Told, "_question_rooms", lambda self, run: ask("home", no="No") if run else [])
    lab.run(2)
    assert lab.view("motion")["question"] == {"id": "plan", "say": "plan?", "yes": "Yes", "no": "Not now", "opens": "plan"}
    lab.ask("motion", "on")
    lab.run(2)
    assert lab.view("motion")["question"]["id"] == "home"
    assert list(RANKS)[:3] == ["unsaved", "home", "moved"] and RANKS["look"] == 12
    assert Question("a", "b", "c").answer(True) == Answer(True)
