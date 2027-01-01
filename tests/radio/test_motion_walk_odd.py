# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Whatever somebody does with a walk through the rooms, in whatever order, while the box is carried about, the card is
full and the power goes: nothing that he has walked is lost, but what he has thrown away himself. Many short stories, each
made by lot. The radar around the walk is a stand-in, so that a story takes a moment; the files, the desk, the arithmetic
and the places of the box are the real ones. The walk in the whole radar is in ``test_motion_walk_story.py``."""
import random
import types
from pathlib import Path

import pytest

from core.radio import files, motion_walks, room_book
from core.radio.motion_do_walk import WalkOrders
from core.radio.motion_rooms import Level
from core.radio.motion_stands import FILE as STANDS, Stands
from core.radio.motion_walk import YOUNG_S
from core.radio.motion_walks import DRAFT, Walks

NET, ROOMS = "02:00:00:00:00:01", ("Kitchen", "Lab", "Hall")
LAMPS = {"a": "Kitchen", "b": "Lab", "c": "Hall", "d": ""}


class Gone(BaseException):
    """The power."""


class Card:
    """Every change on the card goes by here. ``left``: after so many more the power goes; ``full``: nothing can be
    written."""

    def __init__(self, monkeypatch):
        self.left, self.full = None, False
        for name in ("write_raw", "unlink"):
            monkeypatch.setattr(files, name, self._guard(getattr(files, name), name == "write_raw"))

    def _guard(self, real, writes):
        def do(path, *a, **k):
            if self.left is not None:
                if self.left == 0:
                    raise Gone
                self.left -= 1
            if writes and self.full:
                raise OSError("full")
            return real(path, *a, **k)
        return do


class Box:
    def __init__(self, config, world):
        self.config, self.world, self.jobs = config, world, []

    def now(self):
        return self.world.time

    def mono(self):
        return self.world.steady

    def clock_ok(self):
        return True

    def job(self, name, work, done):
        if self.jobs or self.world.rng.random() < .1:          # seven others run already
            return False
        self.jobs.append((work, done))
        return True

    def step(self):
        """A job comes to its end."""
        if self.jobs:
            work, done = self.jobs[0]
            made, error = None, None
            try:
                made = work()
            except Exception as e:  # noqa: BLE001 - as the engine does it
                made, error = None, e
            self.jobs.pop(0)
            done(made, error)


class Radar(WalkOrders):
    """What the walk uses of the radar, and nothing else."""

    def __init__(self, world):
        self.box, self.world = Box(world.config, world), world
        self.places = types.SimpleNamespace(net=NET)
        self.stands = Stands(files.read_json(files.folder(world.config) / f"{STANDS}.json"))
        self.now = self.stands.last(NET) or self.stands.use(self.stands.new(), NET)
        self.things = types.SimpleNamespace(stamp=0, look=lambda: None, lead=str, written=lambda i: self._written(i))
        self.extra = types.SimpleNamespace(book={})
        self.signals = types.SimpleNamespace(levels=lambda lines: world.levels(), state=lambda at: {"state": "on"})
        self.teacher, self.trial = types.SimpleNamespace(lesson=None), types.SimpleNamespace(stop=lambda: None)
        self.wish, self.run, self._since = types.SimpleNamespace(on=True), None, world.steady
        self.unkept, self.unsaved = False, {}
        self._start_walk()
        self._enter_walk(None, NET)

    stand = property(lambda self: self.now)
    _book = lambda self: room_book.load(self.world.config)     # noqa: E731
    _home = lambda self, net: getattr(self._book().home_of(net), "id", "")                 # noqa: E731
    _pause = _by = lambda self: ""                             # noqa: E731
    _turning = _soon = lambda self, run: False                 # noqa: E731
    _can_walk = lambda self, run: True                         # noqa: E731
    _known_here = lambda self, here: []                        # noqa: E731
    _strengths = lambda self, run: self.world.strengths()      # noqa: E731

    def _written(self, ident):
        room = self._book().named(LAMPS[ident])
        return room.id if room else ""

    def _keep_stand(self):
        try:
            files.keep(files.folder(self.world.config) / f"{STANDS}.json", self.stands.written())
            return True
        except OSError:
            return False

    def on(self, yes):
        if yes and self.run is None:
            line = lambda i: types.SimpleNamespace(ident=i, kind="fixed")                  # noqa: E731
            self.run = types.SimpleNamespace(at=self.world.steady, bands="both", lines=types.SimpleNamespace(
                all={i: line(i) for i in LAMPS}))
        elif not yes and self.run is not None:
            self._end_walk(self.run)
            self.run = None

    def goes(self, stand, instead=None):
        """The box stands somewhere else now. ``instead``: no, it turns out that this was ``stand`` all the time."""
        self.now = self.stands.use(stand, NET, instead)
        self.unkept = not self._keep_stand()
        self._moved_walk(self.run)

    def second(self):
        self.unkept = self.unkept and not self._keep_stand()
        self._tick_walk(self.run)
        if self.run:
            self.run.at = self.world.steady
            self._in_rooms(self.run, bool(self.world.he))


class World:
    """One story."""

    def __init__(self, root: Path, card: Card, seed: int):
        self.config, self.card, self.rng = types.SimpleNamespace(root=root), card, random.Random(seed)
        self.time, self.steady, self.he, self.spot = 1.8e9, 100.0, "", 0
        room_book.enter(self.config, NET)
        self.ids = [room_book.typed(self.config, r)[0].id for r in ROOMS]
        self.told, self.began = [], {}     # what happened; in which spot a walk was begun
        self.radar = Radar(self)
        self.spots = {0: self.radar.now}

    def levels(self):
        return {i: Level(-40 + 12 * (room == self.he and bool(room)) + self.rng.gauss(0, 1), -60.0, -36.0, 4.0)
                for i, room in LAMPS.items()}

    def strengths(self):
        return {i: -50 - 5 * n - 30 * ((n + self.spot) % 2) for n, i in enumerate(LAMPS)}

    def run(self, seconds):
        for _ in range(seconds):
            self.time, self.steady = self.time + 1, self.steady + 1
            if self.rng.random() < .7:
                self.radar.box.step()
            self.radar.second()

    def ask(self, verb, **args):
        said = getattr(self.radar, f"_do_{verb}")(args)
        self.told.append((verb, args, said.ok, said.words))
        return said

    # --- what may happen ------------------------------------------------------------------------
    def begins(self):
        if self.ask("walk", rooms=self.ids).ok:
            self.began[self.radar.walk.going.about.id] = self.spot

    def visits(self):
        room = self.rng.randrange(3)
        if self.ask("walk_in", room=self.ids[room], ago=self.rng.choice((0, 0, 3))).ok:
            self.he = ROOMS[room]
        self.run(self.rng.randint(5, 14))
        self.he = ""

    def whole_round(self):
        for room in (0, 1, 2):
            if self.ask("walk_in", room=self.ids[room]).ok:
                self.he = ROOMS[room]
                self.run(9)
        self.he = ""

    def walks(self):
        self.begins()
        self.whole_round()
        self.whole_round()
        self.done()
        self.run(self.rng.randint(0, 12))

    def pauses(self):
        self.ask("walk_pause")

    def takes_back(self):
        self.ask("walk_back")

    def done(self):
        self.ask("walk_done")

    def more(self):
        self.ask("walk_more", do=self.rng.choice(("on", "on", "finish", "nonsense")))

    def answers(self):
        asked = self.radar._question_walk(self.radar.run)
        if asked and asked[0][1].yes != "Finish with what there is":           # its other button is "Drop it"
            asked[0][1].answer(self.rng.random() < .5)

    def on_or_off(self):
        self.radar.on(self.radar.run is None)

    def carried(self):
        """Into one of three spots. Now and then the box does not know at once that it has been there."""
        self.spot = self.rng.randrange(3)
        known = self.spots.get(self.spot)
        if known in self.radar.stands.list and self.rng.random() < .6:
            self.radar.goes(known)
            return
        new = self.radar.stands.new()
        if known not in self.radar.stands.list:
            self.spots[self.spot] = new
        self.radar.goes(new)

    def finds_out(self):
        """It has stood there before. What was made here in the meantime belongs to that place."""
        here, known = self.radar.now, self.spots.get(self.spot)
        if known is not here and known in self.radar.stands.list and not here.walk and not self.radar.walk.walking:
            known.takes(here)
            self.radar.goes(known, here)

    def later(self):
        self.time += self.rng.choice((60, YOUNG_S))

    def card_full(self):
        self.card.full = not self.card.full

    def starts_again(self, power=False):
        if not power:
            self.radar.on(False)
            self.radar._stop_walk()
        self.radar = Radar(self)
        at = {s.id: s for s in self.radar.stands.list}
        self.spots = {spot: at[s.id] for spot, s in self.spots.items() if s.id in at}
        self.spot = next((spot for spot, s in self.spots.items() if s is self.radar.now), self.spot)
        self.spots.setdefault(self.spot, self.radar.now)
        self.radar.on(True)

    def shown(self):
        view = self.radar._view_walk(self.radar.run)["rooms"]
        assert set(view) == {"busy", "say", "gave_up", "walk", "proof", "draft"}
        assert not (view["walk"] and view["draft"]) and not (view["busy"] and view["walk"])
        self.radar._question_walk(self.radar.run)
        going, draft = self.radar.walk.going, self.radar.walk.draft
        assert going is None or self.began[going.about.id] == self.spot, "a walk goes on where it was begun, nowhere else"
        if draft and "card_full" not in [x[0] for x in self.told]:
            assert self.radar.stands.of(draft.about.stand).begun == draft.about.id, "its place is kept"

    # --- what is on the card -----------------------------------------------------------------------
    def looks(self):
        """Everything that somebody has taught, wherever it lies."""
        walks = Walks(self.config)
        kept = {id_: walks.read(id_) for id_ in walks.heads()}
        assert all(kept.values()), "half a walk"
        return kept, walks.read(DRAFT)


ACTS = {World.begins: 3, World.visits: 5, World.whole_round: 4, World.walks: 5, World.pauses: 1, World.takes_back: 1,
        World.done: 4, World.more: 3, World.answers: 2, World.on_or_off: 2, World.carried: 3, World.finds_out: 3,
        World.later: 1, World.card_full: 1, World.starts_again: 1}


def number(said):
    return len(said["rooms"]["looks"]) if said else 0


@pytest.mark.parametrize("seed", range(18))
def test_nothing_that_somebody_has_walked_is_lost(tmp_path, monkeypatch, caplog, seed):
    card = Card(monkeypatch)
    world = World(tmp_path, card, seed)
    rng = random.Random(1000 + seed)
    world.radar.on(True)
    world.run(3)
    for _ in range(45):
        before, draft = world.looks()
        named = {s.walk for s in Stands(files.read_json(files.folder(world.config) / f"{STANDS}.json")).list} - {""}
        assert named <= set(before), "a place names a walk that is not there"
        cuts = rng.random() < .12
        card.left = rng.randrange(6) if cuts else None
        act = rng.choices(list(ACTS), ACTS.values())[0]
        world.told.append((act.__name__, "the power goes" if cuts else ""))
        try:
            act(world)
            world.run(rng.randint(1, 4))
        except Gone:
            pass
        card.left = None
        if cuts:
            card.full = False
            world.he = ""
            world.starts_again(power=True)
            world.run(4)
        world.shown()
        after, now = world.looks()
        added = {x for said in after.values() for x in (said["id"], *said["added"])}
        for id_, said in before.items():
            assert id_ in after or any(x[0] == "walk_done" or x[0] in ("walk_more", "answers") for x in world.told[-6:]), \
                world.told[-6:]
            assert number(after.get(id_)) >= number(said) or id_ not in after
        # The draft of before is there, has grown, or was added to a walk; a walk that begins anew may take its place only
        # when it was too short to be finished.
        if draft and draft["id"] not in added and (now is None or now["id"] != draft["id"]):
            visits = {}
            for turn in draft["rooms"]["looks"]:
                visits.setdefault(turn[2], set()).add(turn[1])
            assert sum(len(v) >= 2 for v in visits.values()) < 2, world.told[-8:]
    card.full = False
    world.he = ""
    world.radar.on(True)
    world.run(40)
    assert not world.radar.walk.busy and world.radar._over is None, "it comes to its end"
    assert not [r for r in caplog.records if "went wrong" in r.message], caplog.text
    assert len(world.looks()[0]) <= motion_walks.MOST
