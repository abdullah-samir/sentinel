# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: the walk through the rooms, as a person asks for it, and each second of it.

What lies between the walk and the arithmetic is in ``motion_walk.py``, the arithmetic in ``motion_rooms.py``, the
files in ``motion_walks.py``. Here all of them come together with the place where the box stands (``self.stand``,
``motion_do_stands.py``), which names its walk:

* **Which walk counts** is looked at once a second (:meth:`WalkOrders._whose_walk`): that of the place of now, whatever
  has become of it. So nobody has to say that the box was carried, found again or came into another network.
* **A walk that goes on belongs to the place in which it was begun.** When the box is another one's guest, it waits
  as a draft.
* **Whatever takes long or touches the card is done beside the engine** (``Desk``), one piece after the other. In
  between the page says "One moment."
* **A walk that no place names** is not lost either (:meth:`WalkOrders._nobodys_walk`)."""
from __future__ import annotations

import logging
from dataclasses import dataclass, replace
from functools import partial
from typing import Any, Callable, Collection, Dict, List, Optional, Tuple

from core.radio import motion_walk_words as walk_words, motion_words as words, room_book
from core.radio.motion_one import Row
from core.radio.motion_rooms import BOX, FEW_ROOMS, MANY_ROOMS, ROOMS_MAX, ROOMS_MIN, plain
from core.radio.motion_run import LATER, RANKS, Orders, Question, Run
from core.radio.motion_stands import Stand, carried, which
from core.radio.motion_walk import YOUNG_S, About, Going, RoomWalk, finished, read, seconds_ago
from core.radio.motion_walks import AGAIN_S, DRAFT, Desk, Head, Walks, head, new_id, too_many
from core.radio.parts import Answer
from core.radio.room_book import same_room

log = logging.getLogger("sentinel.radio")

OWNERS_S = 60.0                            # between two looks whether a walk without a place belongs here
JUST_S = 5.0                               # who answers so soon after the buttons were others means the ones before


@dataclass
class Over:
    """A walk that is over, until the place of the box names it and nothing is left to be cleared away."""
    going: Going
    id: str
    replaces: str = ""                     # the walk of this place, with other lines, that goes for it
    said: Optional[Dict[str, Any]] = None  # its file, as soon as it is made
    kept: bool = False                     # it is on the card


class WalkOrders(Orders):
    # --- hooks: when each is called stands in ``motion_run.py`` ---------------------------
    def _start_walk(self) -> None:
        self._walks, self._desk = Walks(self.box.config), Desk(self.box.job, self.box.mono)
        self.walk = RoomWalk(run=self._desk.ask)
        self._heads: Optional[Dict[str, Head]] = None  # all finished walks; None: nobody has looked yet
        self._over: Optional[Over] = None
        self._drafted: Any = None          # what the card has of the walk that goes on, or gets just now
        self._turns = 0                    # decisions about files so far
        self._marked: Any = None           # the place that is kept for a walk that is not over, and which one
        self._heeded: Any = None           # what was said of the rooms and the ears when it was looked at last
        self._again_due = self._owners_due = 0.0
        self._draft_could = -1e9           # when the walk that waits could go on for the last time
        now = self.box.now()
        self._desk.ask("old", partial(self._walks.take_over, now), self._walk_of_before, keeps=True)
        self._desk.ask("look", self._look_at_walks, self._walks_are)

    def _enter_walk(self, run: Optional[Run], net: str) -> None:
        self._whose_walk()

    def _tick_walk(self, run: Optional[Run]) -> None:
        """Also in every second of a day in which nobody uses the radar. So nothing here looks at a file, and what is as it
        was a second ago costs one comparison."""
        self._desk.turn()
        if self._not_kept():
            self.unsaved["walk"] = self._keep_again        # the owner hears of it (``motion_do_stands.py``)
        else:
            self.unsaved.pop("walk", None)
        self._heed_rooms()
        self._whose_walk()
        mono = self.box.mono()
        if self._over and self._over.kept and mono >= self._again_due:
            self._name_walk()
        elif mono >= self._owners_due:
            self._nobodys_walk(run)
        self.walk.look()
        self._mark_place()
        if self.walk.going or self.walk.draft:
            self._keep_draft(run)
            if self.walk.draft and self._can_go_on(run)[0]:
                self._draft_could = mono

    def _second_walk(self, run: Run, moves: bool) -> None:
        pass

    def _moved_walk(self, run: Optional[Run]) -> None:
        """A walk that is not over goes along with its place, whatever that has turned out to be: the mark of the place
        says where it is now (:meth:`_mark_place`)."""
        for x in filter(None, (self.walk.draft, self._over and self._over.going)):
            there = self.stands.of(x.about.stand)
            if there is None or there.begun != x.about.id:
                there = next((s for s in self.stands.list if s.begun == x.about.id), None)
                if there:
                    x.about = replace(x.about, stand=there.id)
                    if x is self.walk.draft:
                        self._write_draft(x)
        self._whose_walk()
        self._mark_place()

    def _mark_place(self) -> bool:
        """The place where somebody has begun a walk is kept as long as the walk is not over, also when he has said
        nothing else there. True: another one is marked now."""
        going = self.walk.going or self.walk.draft or self._over and self._over.going
        mark = (going.about.stand, going.about.id) if going else ("", "")
        if mark == self._marked or self._heads is None:        # nobody has looked yet whether one waits
            return False
        self._marked = mark
        for s in self.stands.list:
            s.begun = mark[1] if s.id == mark[0] else ""
        return True

    def _fell_walk(self, run: Run) -> None:
        pass

    def _lines_walk(self, run: Run) -> None:
        pass

    def _view_walk(self, run: Optional[Run]) -> Dict[str, Any]:
        self._heed_rooms()
        shown = self.walk.shown(self._walk_by(run) if run else None, bool(run and self._pause()))
        return {"rooms": {**shown, "say": shown["say"] or self._no_walk_here(run), "draft": self._draft_shown(run)}}

    def _pulse_walk(self, run: Run) -> Dict[str, Any]:
        return {}

    def _point_walk(self, run: Run, row: Row) -> Dict[str, Any]:
        return {}

    def _question_walk(self, run: Optional[Run]) -> List[Tuple[int, Question]]:
        if self.walk.draft and not self.walk.busy:
            return self._ask_draft(run)
        if run and self._wants_walk(run):
            say = walk_words.INVITE if self.walk.fits else walk_words.CHANGED
            return [(RANKS["walk"], Question("walk", say, walk_words.BEGIN, LATER, opens="walk"))]
        return []

    def _end_walk(self, run: Run) -> None:
        self._interrupt()

    def _stop_walk(self) -> None:
        """The program ends: what is not on the card yet is written here and now."""
        self._desk.end()

    # --- which walk counts ----------------------------------------------------------------
    def _whose_walk(self) -> None:
        """What was learned at the place where the box stands counts, and nothing else. Costs nothing as long as that
        is the same."""
        stand, walk = self.stand, self.walk
        if walk.going is None and self._over is None and stand.walk == walk.id and not walk.loads:
            return
        if walk.going and walk.going.about.stand != stand.id:
            self._interrupt()
        if walk.walking:
            return
        if self._heads is None:            # the card has not been looked at yet, so nobody knows whether it can be read
            walk.loads = stand.walk
            return
        over = self._over if self._over and self._is_here(self._over) else None
        id_ = over.id if over else stand.walk if stand.walk in self._heads and self._heads[stand.walk].sound else ""
        if id_ == (walk.loads or walk.id):
            return
        self._desk.drop("load")
        walk.take(About())
        walk.loads = id_
        if over and over.said:
            self._walk_came(id_, over.said)
        elif id_ and (over is None or over.kept):              # else it is just being made
            self._desk.ask("load", partial(self._walks.read, id_), partial(self._walk_came, id_))

    def _walk_came(self, id_: str, said: Optional[Dict[str, Any]]) -> None:
        """From the card, or from the walk that is just over. It learned in which rooms the devices stood then; where they
        stand now is known here, so nothing has to be made twice."""
        if id_ != self.walk.loads:
            return                         # another one belongs here by now
        if said is None:
            log.warning("movement radar: a walk through the rooms cannot be read")
            self._heads[id_] = Head(id_, sound=False)
            self.walk.take(About())
            return
        rooms = said["rooms"] if isinstance(said.get("rooms"), dict) else {}
        homes, ears = (rooms[k] if isinstance(rooms.get(k), dict) else {} for k in ("homes", "ears"))
        rooms = {**rooms, "homes": {k: self.things.written(plain(k)) for k in homes},
                 "ears": {**ears, BOX: self.stand.in_}}
        self._desk.ask("load", partial(read, {**said, "rooms": rooms}, id_), partial(self._walk_is_read, id_))

    def _walk_is_read(self, id_: str, made: Any) -> None:
        if id_ == self.walk.loads:
            self.walk.take(*(made or (About(id_),)))

    def _heed_rooms(self) -> None:
        """Is the list of rooms another one, or has an extra ear come, gone, or been put into another room?"""
        now = self._book(), self.extra.book
        if self._heeded is None or now[0] is not self._heeded[0] or now[1] is not self._heeded[1]:
            self._heeded = now
            self.walk.heed(now[0])
            self.walk.follow({k: (str(e.id), e.room_id) for k, e in now[1].items()})

    def _finds_its_place(self, run: Optional[Run]) -> bool:
        """In the first two minutes the box may still find out that it stands at a place that it knows. Until then nobody is
        told that it stands somewhere else, nor asked for another walk."""
        return self._soon(run) and bool(self._known_here(self.stand))

    def _no_walk_here(self, run: Optional[Run]) -> str:
        """Why nothing is known of the rooms, although somebody has walked."""
        if self.walk.taught or self.walk.walking or self.walk.busy or not self._heads or self._finds_its_place(run):
            return ""
        if self.stand.walk in self._heads:
            return walk_words.UNREAD
        nets = {s.net for s in self.stands.list if s.walk in self._heads}
        home = self._home_of_walk(self.stand.net) if nets else ""
        return walk_words.WAITS if any(self._home_of_walk(net) == home for net in nets) else ""

    # --- the files --------------------------------------------------------------------------
    def _look_at_walks(self) -> Tuple[Dict[str, Head], Optional[Going]]:
        """At a start, beside the engine: which walks are there, and has one been interrupted?"""
        return self._walks.heads(), Going.read(self._walks.read(DRAFT))

    def _walks_are(self, found: Optional[Tuple[Dict[str, Head], Optional[Going]]]) -> None:
        self._heads, draft = found or ({}, None)
        self.walk.loads = ""
        if draft:
            self._drafted = draft.about.id, draft.rooms.ended
            done = next((x.id for x in self._heads.values() if draft.about.id in (x.id, *x.added)), "")
            if done:                       # it was finished, and then the power went before all was cleared away
                self._over = Over(draft, done, kept=True)
            else:
                self.walk.draft = draft
        self._whose_walk()
        self._mark_place()

    def _walk_of_before(self, found: Optional[Head]) -> None:
        """The walk of the older program is one of ours now."""
        if found and self._heads is not None:
            self._heads[found.id] = found
            self._owners_due = 0.0

    def _turn_of(self) -> int:
        self._turns += 1
        return self._turns

    def _keep_draft(self, run: Optional[Run]) -> None:
        """What there is of a walk is on the card as soon as a visit has ended."""
        going = self.walk.going or self.walk.draft
        if going is None or self._drafted == (going.about.id, going.rooms.ended) \
                or not any(going.rooms.visits.values()):
            return
        self._drafted = going.about.id, going.rooms.ended
        going.about = replace(going.about, at=self.box.now(), stood={
            **going.about.stood, **(self._strengths(run) if run else {})})
        self._write_draft(going)

    def _write_draft(self, going: Going) -> None:
        copy, name = going.copy(), self._book().name
        self._write("draft", DRAFT, lambda: copy.written(name))

    def _write(self, what: str, name: str, said: Callable[[], Dict[str, Any]],
               done: Callable[[Any], None] = lambda made: None) -> None:
        turn = self._turn_of()
        self._desk.ask(what, lambda: self._walks.write(name, said(), turn), done, keeps=True)

    def _clear_draft(self, id_: str) -> None:
        """This walk is over or not wanted any more, so nothing of it waits. A newer one stays."""
        if self._drafted and self._drafted[0] != id_:
            return
        self._drafted = None
        self._desk.ask("draft", partial(self._walks.delete, DRAFT, self._turn_of()), keeps=True)

    def _delete_walk(self, id_: str) -> None:
        self._heads.pop(id_, None)
        self._desk.ask(f"delete {id_}", partial(self._walks.delete, id_, self._turn_of()), keeps=True)

    def _forget_walk(self, id_: str) -> None:
        """Deleted for good, also where an older program has kept it."""
        self._delete_walk(id_)
        self._desk.ask(f"forget {id_}", partial(self._walks.forget_old, id_), keeps=True)

    def _walks_gone(self, nets: Collection[str]) -> None:
        """The home behind these routers was forgotten with all that is in it, so with every walk through it, also one
        that waits."""
        draft = self.walk.draft
        if draft and draft.about.net in nets:
            self.walk.draft = None
            self._clear_draft(draft.about.id)
        for id_ in [x.id for x in (self._heads or {}).values() if x.net in nets]:
            self._forget_walk(id_)

    def _interrupt(self, gave_up: bool = False) -> None:
        """The walk ends in the middle, and what there is of it waits."""
        self.walk.stop(gave_up)
        self._keep_draft(None)

    # --- a walk that is over ------------------------------------------------------------------
    def _walked(self, run: Run) -> str:
        """The walk is over: it is examined and kept. Else what is still missing."""
        why = self.walk.missing(run.at)
        if not why:
            self._finish(self.walk.ended(run.at, self.box.now(), self._strengths(run)))
        return why

    def _finish(self, going: Going) -> None:
        """Beside the engine it joins what was learned there before. Then it is written, and only when it is on the card the
        place of the box names it, and what it replaces goes: a walk with other lines. One that does not fit the strengths
        of now stays without a place. Perhaps the box was carried and nobody has noticed; then it is found again there."""
        self.walk.draft = None
        here = going.about.stand == self.stand.id
        adds = self.walk.adds_to(going.about.by) if here else going.adds
        adds = adds if adds in self._heads else ""
        self._over = over = Over(replace(going, adds=adds), adds or going.about.id,
                                 self.stand.walk if here and self.walk.fits else "")
        older, book = self.walk.older(over.going), self._book()
        if here:
            self.walk.loads = over.id

        def work() -> Optional[Dict[str, Any]]:                # may be done twice, when the program ends meanwhile
            before = (older[0], older[1].copy()) if older else read(self._walks.read(adds), adds) if adds else None
            return finished(over.going, before, book.name, lambda id_: book.now(id_) or id_)
        self._desk.ask("finish", work, partial(self._is_over, over), keeps=True)

    def _is_here(self, over: Over) -> bool:
        return over.going.about.stand == self.stand.id

    def _is_over(self, over: Over, said: Optional[Dict[str, Any]]) -> None:
        if said is None:
            self._not_over(over)
            return
        over.said = said
        self._write("keep", over.id, lambda: said, partial(self._walk_is_kept, over))
        if self._is_here(over):
            self.walk.loads = over.id
            self._walk_came(over.id, said)

    def _not_over(self, over: Over) -> None:
        """Too little is left of it, because what was carried about does not count. Or something went wrong. Then it
        waits as before."""
        self._over, self.walk.draft = None, over.going
        if self.walk.loads == over.id:
            self.walk.loads = ""

    def _walk_is_kept(self, over: Over, done: Any) -> None:
        if not done:
            self._not_over(over)
            return
        over.kept, self._heads[over.id] = True, head(over.id, over.said)
        self._name_walk()

    def _name_walk(self) -> None:
        """The walk is on the card. From now on its place names it, and then what it replaces can go."""
        over = self._over
        stand = self.stand if self._is_here(over) else self.stands.of(over.going.about.stand)
        before = stand.walk if stand else ""
        if stand and before != over.id:
            stand.walk = over.id
            if not self._keep_stand():
                stand.walk, self._again_due = before, self.box.mono() + AGAIN_S
                return
        self._over = None
        if over.replaces and over.replaces != over.id and not self._has_a_place(over.replaces):
            self._delete_walk(over.replaces)
        self._clear_draft(over.going.about.id)
        self._no_more_than_enough(over.id)

    def _has_a_place(self, id_: str) -> bool:
        return any(s.walk == id_ for s in self.stands.list)

    def _no_more_than_enough(self, keep: str) -> None:
        """The card gets no more walks than ``MOST``. First the list that names them, then the files."""
        for id_ in too_many(self._heads, [s.walk for s in self.stands.list if s.walk], self._home_of_walk, keep):
            those = [s for s in self.stands.list if s.walk == id_]
            for s in those:
                s.walk = ""
            if those and not self._keep_stand():
                for s in those:
                    s.walk = id_
                return
            self._delete_walk(id_)

    def _home_of_walk(self, net: str) -> str:
        """A network that has no home is one by itself."""
        return self._home(net) or net

    def _walks_free(self) -> List[Head]:
        """Those that no place names."""
        return [x for x in (self._heads or {}).values() if x.sound and not self._has_a_place(x.id)]

    def _walks_misplaced(self) -> List[Head]:
        """Those of a place where everybody arrives quite differently by now than on that day. They count for nothing
        there: somebody has said that the box was not carried, and it was."""
        others, lead = [s for s in self.stands.list if s is not self.stand], self.things.lead
        return [x for x in (self._heads or {}).values() if x.sound
                and any(s.walk == x.id and carried(x.stood, s.stood, lead) for s in others)]

    def _nobodys_walk(self, run: Optional[Run]) -> None:
        """A walk that no place names: an older program has made it, the list of places was lost, or a place was given up
        before its walk was finished. It belongs to the place where everybody arrives as strong as on that day; that of the
        older program to the one in which the box is, because that program knows only one. One that hangs at a wrong
        place comes here, too, but not while the owner is asked whether the box was carried: his "No" brings all back."""
        stand = self.stand
        if self._heads is None or not stand.id or self._over or self.walk.walking:
            return
        self._owners_due = self.box.mono() + OWNERS_S
        free, has = self._walks_free(), self._heads.get(stand.walk)
        misplaced = [] if stand.moved or has else self._walks_misplaced()
        found = max((x for x in free if x.old and x.net == stand.net and (has is None or has.at < x.at)),
                    key=lambda x: x.at, default=None)
        if found is None and has is None and run:
            home = self._home_of_walk(stand.net)
            found, _how = which([Stand(x.id, stood=dict(x.stood)) for x in (*free, *misplaced)
                                 if self._home_of_walk(x.net) == home], self._strengths(run), 0.0, self.things.lead)
        if found is None:
            return
        before = {s: s.walk for s in (stand, *self.stands.list) if s is stand or s.walk == found.id}
        for s in before:
            s.walk = found.id if s is stand else ""
        if not self._keep_stand():
            for s, walk in before.items():
                s.walk = walk
        self._whose_walk()

    def _not_kept(self) -> bool:
        """Is there a walk that the card has refused: one that is over, or one that waits?"""
        failed = self._desk.failed
        return bool(failed) and (self._over is not None and "keep" in failed
                                 or self.walk.draft is not None and "draft" in failed)

    def _keep_again(self) -> Optional[bool]:
        """Somebody wants it to be tried once more. It is done beside the engine, so nobody knows yet whether it goes."""
        if not self._not_kept():
            return True
        self._desk.hurry()
        return None

    # --- a walk that was interrupted -------------------------------------------------------------
    def _can_go_on(self, run: Optional[Run]) -> Tuple[bool, str]:
        """Can the walk that waits go on, and if not, why?"""
        if self.walk.draft is None or not self.stand.id or not self.box.clock_ok():
            return False, walk_words.SOON  # nothing from the card has an age before the clock is set
        about = self.walk.draft.about
        if about.stand != self.stand.id:
            return False, walk_words.SOON if self._finds_its_place(run) else walk_words.ELSEWHERE
        why = walk_words.OLD if not 0 <= self.box.now() - about.at < YOUNG_S else \
            (walk_words.SOON if self.wish.on else walk_words.IS_OFF) if run is None else \
            walk_words.OTHER_LINES if about.by != self._walk_by(run) else \
            walk_words.SOON if self.walk.busy or self._why_not_walk() else ""
        return not why, why

    def _hopeless(self, why: str) -> bool:
        """The walk that waits is too short to be finished and will not go on either. It waits without a word until the next
        one takes its place."""
        return why not in ("", walk_words.SOON, walk_words.IS_OFF) and self.walk.draft.twice < ROOMS_MIN

    def _draft_shown(self, run: Optional[Run]) -> Optional[Dict[str, Any]]:
        draft = self.walk.draft
        if draft is None or self.walk.walking:
            return None
        on, why = self._can_go_on(run)
        return {"say": walk_words.interrupted(draft.twice, why), "on": on, "rooms": self.walk.visits(draft)}

    def _ask_draft(self, run: Optional[Run]) -> List[Tuple[int, Question]]:
        """Only what can be answered now, and what is worth it."""
        (on, why), draft = self._can_go_on(run), self.walk.draft
        if why in (walk_words.SOON, walk_words.IS_OFF) or self._hopeless(why):
            return []
        yes, no = (walk_words.GO_ON, walk_words.FINISH) if on else (walk_words.FINISH, walk_words.DROP)

        def answer(yes_: bool) -> Answer:
            # A moment ago the second button may have been "Finish": nobody drops a walk because of that.
            before = on or self.box.mono() - self._draft_could < JUST_S
            return self._do_walk_more({"do": ("on" if yes_ else "finish") if before else "finish" if yes_ else "drop"})
        return [(RANKS["draft"], Question("draft", walk_words.interrupted(draft.twice, why), yes, no, answer=answer,
                                          later=f"draft {draft.about.id}"))]

    def _do_walk_more(self, args: dict) -> Answer:
        """What becomes of the walk that was interrupted: ``do`` "on", "finish" or "drop"."""
        do, draft, run = args.get("do"), self.walk.draft, self.run
        if do not in ("on", "finish", "drop"):
            return Answer(False, walk_words.WHAT)
        if draft is None or self.walk.walking:
            return Answer(False, walk_words.NO_DRAFT)
        if do == "drop":
            self.walk.drop()
            self._clear_draft(draft.about.id)
            return Answer(True, "")
        if self._just_made():
            return Answer(False, self._just_made())
        if do == "finish":
            if draft.twice < ROOMS_MIN:
                return Answer(False, walk_words.TOO_LITTLE)
            self._finish(draft)
            return Answer(True, "")
        on, why = self._can_go_on(run)
        if not on:
            return Answer(False, why)
        self.walk.go_on(run.at)
        self._only_the_walk()
        return Answer(True, "")

    # --- asked by a person ----------------------------------------------------------------------
    def _wants_walk(self, run: Run) -> bool:
        """Is it worth asking for a walk? Only in a home with several rooms, and as long as none counts here."""
        result = self.walk.result if self.walk.here else None
        if result is not None and len(result.by_room) >= ROOMS_MIN or self.walk.walking or self.walk.busy or self._over \
                or self._heads is None:                # there may be one
            return False
        return not self._pause() and self._can_walk(run) and len(self._book().shown()) >= ROOMS_MIN \
            and not self._finds_its_place(run)

    def _why_not_walk(self) -> str:
        run = self.run
        if run is None or self._pause() or self._turning(run):
            return words.FIRST_ON
        return "" if self._can_walk(run) else words.WALK_NO_LINES

    def _just_made(self) -> str:
        """What was learned here before is just being fetched or made, or could not be saved: until then nothing else begins."""
        if self._over and "keep" in self._desk.failed:
            return walk_words.UNSAVED
        return walk_words.ONE_MOMENT if self.walk.busy or self._over or self._heads is None else ""

    def _only_the_walk(self) -> None:
        self.teacher.lesson = None
        self.trial.stop()

    def _do_walk(self, args: dict) -> Answer:
        """The walk through these ``rooms`` begins; each by its id, or by a word that somebody has typed."""
        why = self._why_not_walk() or (words.WALK_FIRST if self.walk.walking else "") or (
            "" if self.places.net and self.stand.id else room_book.NO_NET) or (
            self._just_made())
        if why:
            return Answer(False, why)
        run, draft = self.run, self._draft_shown(self.run)
        if draft and not self._hopeless(self._can_go_on(run)[1]):
            return Answer(False, draft["say"], {"ask": draft["say"], "on": draft["on"]})
        try:
            rooms = self._rooms_meant(args.get("rooms"))
        except room_book.NotDone as no:
            return Answer(False, str(no))
        stand = self.stand
        why = self.walk.begin(rooms, run.at, self._walk_by(run), About(
            new_id(self._heads or ()), stand.net, self.box.now(), box=self.stand.in_, stood=self._strengths(run),
            stand=stand.id))
        if not why:
            self.things.look()             # the walk may have made some of its rooms
            self._heed_rooms()
            self._only_the_walk()
            if self._mark_place() and not stand.walk:          # one with a walk is kept anyway
                self._keep_stand()
        return Answer(not why, why)

    def _rooms_meant(self, said: Any) -> List[str]:
        """The ids of these rooms. A word that the home does not know becomes a room; but none is made for a walk that
        cannot begin."""
        config, book = self.box.config, room_book.load(self.box.config)
        said = [x for x in said if isinstance(x, str) and room_book.name_of(x)] if isinstance(said, list) else []
        many = len({book.now(x) if room_book.is_id(x) else same_room(room_book.name_of(x)) for x in said})
        if not ROOMS_MIN <= many <= ROOMS_MAX:
            raise room_book.NotDone(FEW_ROOMS if many < ROOMS_MIN else MANY_ROOMS)
        there, spots = {r.id for r in book.shown()}, set(map(same_room, room_book.SPOTS))
        if any(room_book.is_id(x) and book.now(x) not in there for x in said):
            raise room_book.NotDone(room_book.NOT_THERE)
        if any(same_room(room_book.name_of(x)) in spots for x in said):
            raise room_book.NotDone(room_book.A_SPOT)
        return list(dict.fromkeys(book.now(x) if room_book.is_id(x) else
                                  room_book.typed(config, x, net=self.places.net)[0].id for x in said))

    def _asked_room(self, said: Any) -> str:
        """Which room of the walk that goes on is meant, by its id or its name; "" for none."""
        book = self._book()
        if not isinstance(said, str) or not self.walk.going:
            return ""
        word = same_room(room_book.name_of(said))
        return next((id_ for id_ in self.walk.rooms.asked if said in (id_, book.now(id_))
                     or word and same_room(book.name(id_)) == word), "")

    def _do_walk_in(self, args: dict) -> Answer:
        """He goes into this ``room``, or did ``ago`` seconds ago: the phone's Wi-Fi may be weak."""
        run = self.run
        if run is None or not self.walk.walking:
            return Answer(False, words.NO_WALK)
        if self._pause():
            return Answer(False, words.WAIT_PAUSED)
        good = self.walk.enter(self._asked_room(args.get("room")), run.at, seconds_ago(args.get("ago")))
        return Answer(good, "" if good else words.NO_SUCH_ROOM)

    def _do_walk_back(self, _args: dict) -> Answer:
        good = self.run is not None and self.walk.back(self.run.at)
        return Answer(good, "" if good else words.NOT_BACK)

    def _do_walk_pause(self, _args: dict) -> Answer:
        if self.run is not None:
            self.walk.pause(self.run.at)
        return Answer(True, "")

    def _do_walk_done(self, _args: dict) -> Answer:
        why = words.NO_WALK if self.run is None or not self.walk.walking else \
            self._walked(self.run)
        return Answer(not why, why)

    def _do_walk_stop(self, _args: dict) -> Answer:
        """Nothing of it is wanted, neither of the one that goes on nor of the one that waits."""
        going = self.walk.going or self.walk.draft
        self.walk.drop()
        if going:
            self._clear_draft(going.about.id)
        return Answer(True, "")

    def _do_walk_forget(self, _args: dict) -> Answer:
        """What the walks at this place have taught is deleted, for good."""
        stand, id_ = self.stand, self.stand.walk
        if self._over or self._heads is None or not stand.id:
            return Answer(False, self._just_made() if stand.id else room_book.NO_NET)
        if id_:
            stand.walk = ""
            if not self._keep_stand():
                stand.walk = id_
                return Answer(False, words.NOT_SAVED)
        self._do_walk_stop({})
        for x in list(self._heads.values()):
            if (x.id == id_ or x.stand == stand.id) and not self._has_a_place(x.id):
                self._forget_walk(x.id)
        self._whose_walk()
        return Answer(True, words.WALK_FORGOTTEN)

    # --- once a second ---------------------------------------------------------------------------
    def _walk_by(self, run: Run) -> str:
        """The lines that count now, in one word: also a band that is left out changes them."""
        return " ".join(filter(None, (self._by(), "" if run.bands == "both" else
                                      f"{run.bands} GHz")))

    def _in_rooms(self, run: Run, moves: bool) -> None:
        """One more second for "which room", and for the walk."""
        if not self.walk.walking and not self.walk.taught:
            return                         # nobody has walked, so there is nothing to compare with
        if not self.walk.certain:
            self.walk.check(self._strengths(run), self.things.lead)
        lines = [x for x in run.lines.all.values() if x.ident]
        stands = {x.ident for x in lines if x.kind in ("router", "fixed")} | self.walk.devices
        self.walk.second(run.at, moves, self.signals.levels(run.lines.all),
                         {ident: self.things.written(ident) for ident in stands},
                         self.stand.in_, [x.ident for x in lines if x.kind == "phone"])


__all__ = ["WalkOrders"]
