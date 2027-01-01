# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: where the box stands and stood, and what a person can ask about that.

The places themselves, and how one is known again, are in ``motion_stands.py``; turning round with the box in
``motion_round.py``. Here is when the box looks for its place, what it asks, and what goes along when it changes:

* **In the same network the place of the last time counts from the first second on.** Only when half of the devices
  arrive quite differently the box was put somewhere else ("moved"). A restart of the board compares nothing.
* **After "moved", after "I carried it" and in another network** a new and empty place begins, and the old one rests
  with all that was learned there. Then the box looks whether it stands at one that it knows: every ten seconds in
  the first ten minutes, once a minute as long as nobody has said or learned anything here.
* **What the owner says counts.** "No, it is still in Study" brings all of it back with one tap, and once he has said
  in which room the box stands nobody tells him another one.

``self.stand`` is the place of now. Whenever it is another one, every ``_moved_*`` is called."""
from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.radio import motion_math as maths, motion_stand_words as say, motion_words as words, room_book
from core.radio.motion_lines import ROUTER
from core.radio.motion_one import Row
from core.radio.motion_people import Teacher
from core.radio.motion_round import LookRound
from core.radio.motion_run import AGAIN_S, LATER, RANKS, TAUGHT, Orders, Question, Run
from core.radio.motion_stands import ASK, LATE_S, SAME, SAME_DB, SOON_S, Stand, apart, carried, there, which
from core.radio.parts import Answer

log = logging.getLogger("sentinel.radio")

SOON_EACH, LATE_EACH = 10.0, 60.0          # so often it looks whether it knows the place: at first, later on
COMPARE_EACH = 3.0                         # ... and after a start whether it still stands at that of the last time
UNDO_S = 10.0                              # so long "I carried it" can be taken back


class StandOrders(Orders):
    # --- hooks: when each is called stands in ``motion_run.py`` ---------------------------
    def _start_stands(self) -> None:
        self._listens_here()
        self._new = ""                                 # the place that has begun since the program started
        self._perhaps = ""                             # the place of which the owner is asked: does it stand there?
        self._in_hand = False                          # does somebody walk about with it ("Find it", Reach test)?
        self._carried_from: Optional[Tuple[float, Stand]] = None       # "I carried it", and when that was
        self._rooms_of: Tuple[int, room_book.Book] = (-1, room_book.Book())        # see _book
        # What could not be written although nobody has asked for it: a name, and what tries it again. True: it is on
        # the card now; None: it is being tried beside the engine. Every part may put something here, and the owner is
        # told that something is not saved.
        self.unsaved: Dict[str, Callable[[], Optional[bool]]] = {}
        self._unsaved_due = 0.0

    def _enter_stands(self, run: Optional[Run], net: str) -> None:
        """Also when the network is the same one and belongs to another home now."""
        self._another_place(run)
        self._another_router(run)

    def _tick_stands(self, run: Optional[Run]) -> None:
        mono = self.box.mono()
        if self.unsaved and mono >= self._unsaved_due:
            self._unsaved_due = mono + AGAIN_S
            self._write_again()
        in_hand, self._in_hand = self._in_hand, run is not None and self._carried()
        if run and in_hand and not self._in_hand:      # he has put it down, and the strengths decide as after a start
            self._strengths_anew(run)
            run.stood = dict(self.stand.stood)
        if run and self._pause():
            self._since, self._asks_from = self._since + 1, self._asks_from + 1        # it hears nothing in a scan
        elif run and mono >= self._place_due and self.places.net and not self._turning(run):
            self._place_due = mono + (SOON_EACH if mono - self._since < LATE_S else LATE_EACH)
            self._measure_here(run)
            self._look_here(run)

    def _second_stands(self, run: Run, moves: bool) -> None:
        pass

    def _moved_stands(self, run: Optional[Run]) -> None:
        pass

    def _fell_stands(self, run: Run) -> None:
        pass

    def _lines_stands(self, run: Run) -> None:
        pass

    def _view_stands(self, run: Optional[Run]) -> Dict[str, Any]:
        return {}

    def _pulse_stands(self, run: Run) -> Dict[str, Any]:
        return {}

    def _point_stands(self, run: Run, row: Row) -> Dict[str, Any]:
        return {}

    def _question_stands(self, run: Optional[Run]) -> List[Tuple[int, Question]]:
        out, here, left, perhaps = [], self.stand, self._left(), self._stands_perhaps(run)

        def ask(id_: str, what: str, yes: str = "Yes", no: str = "No", opens: str = "",
                answer: Callable[[bool], Answer] = lambda yes: Answer(True)) -> None:
            out.append((RANKS[id_], Question(id_, what, yes, no, opens, answer)))
        if self.unsaved:
            ask("unsaved", say.UNSAVED, say.AGAIN, "", answer=self._save_again)
        if not self.places.net:
            return out
        if left:
            room = self._room_of(left)
            ask("moved", say.moved(room), no=say.still_there(room), answer=self._was_carried)
        if perhaps:
            ask("same", say.same(self._room_of(perhaps)), answer=self._is_same)
        looks, book = self._soon(run) and bool(self._known_here(here)), self._book()
        if book.shown() and not book.now(here.in_) and not looks:
            ask("box-room", say.BOX_ROOM, "Choose", LATER, opens="box-room")
        if here.faces:
            ask("faces", say.FACES, answer=self._faces)
        if run and not looks and not here.faces and not self._facing(run) and not self._pause() \
                and not self._turning(run) and not self.walk.walking and self._many(run):
            ask("look", say.LOOK, "Begin", LATER, opens="look")
        return out

    def _end_stands(self, run: Run) -> None:
        pass

    # --- where it stands now --------------------------------------------------------------------------
    @property
    def stand(self) -> Stand:
        """The place where the box stands now. Never None; before the network is known it is an empty one without an
        ``id``."""
        return self.places.now.stand

    def _keep_stand(self) -> bool:
        """The places are on the card with all that is known of them. False: they could not be saved."""
        return self._keep_place()

    def _keep_all(self) -> bool:
        """The places with the lessons that rest there, then the file with those of now, and only then the place of now
        forgets its copy of them: whenever the power goes, they are somewhere."""
        lessons = self._lessons_now()
        if not self._keep_place() or (self.box.load(TAUGHT) or {}) != lessons and not self.box.store(TAUGHT, lessons):
            return False
        if self.stand.taught:
            self.stand.taught = {}
            return self._keep_place()
        return True

    def _keep_or_tell(self) -> None:
        """The box has changed something by itself. What cannot be saved is tried again, and the owner hears of it."""
        if self.places.net and not self._keep_all():
            self.unsaved["stands"] = self._keep_all

    def _keep_soon(self, name: str, said: Callable[[], Any]) -> bool:
        """What counts already, and no answer waits for it: that the radar is wanted, or which lines count since two of them
        are one device. It is written now. When that is not possible it is tried again, and the owner hears of it."""
        def keep() -> bool:
            return self.box.store(name, said())
        self.unsaved.pop(name, None)
        if keep():
            return True
        self.unsaved[name] = keep
        return False

    def _write_again(self) -> Optional[bool]:
        """As each of them says it; of all of them: False when one of them could not be saved, else None when one is
        still being tried."""
        said = {name: again() for name, again in self.unsaved.items()}
        self.unsaved = {name: again for name, again in self.unsaved.items() if not said[name]}
        return False if False in said.values() else None if None in said.values() else True

    def _save_again(self, _yes: bool) -> Answer:
        done = self._write_again()
        return Answer(done is not False, say.SAVED if done else say.TRIES if done is None else words.NOT_SAVED)

    def _many(self, run: Run) -> bool:
        """Are there devices enough beside the router that it would help to know where they stand?"""
        lead = self.things.lead
        return len({lead(x.ident) for x in run.lines.all.values() if x.watched and x.kind == "fixed"}
                   - {lead(self._router_line(run))}) > 1

    def _book(self) -> room_book.Book:
        """The list of rooms. This is asked every second, so its file is only looked at when ``things`` has noticed that
        some file is another one."""
        if self._rooms_of[0] != self.things.stamp:
            self._rooms_of = self.things.stamp, room_book.load(self.box.config)
        return self._rooms_of[1]

    def _home(self, net: str) -> str:
        """The home to which this network belongs, "" when it has none."""
        home = self._book().home_of(net)
        return home.id if home else ""

    def _meant_behind(self, net: str, word: str) -> str:
        """The id of the room that a word of an older program means behind this router, "" when nobody knows it."""
        book = room_book.load(self.box.config)
        home = book.home_of(net)
        room = book.meant(word, home.id) if home else None
        return room.id if room else ""

    def _room_of(self, stand: Stand) -> str:
        """What the room of this place is called now."""
        return self._book().name(stand.in_, stand.room)

    def _go_to(self, run: Optional[Run], stand: Stand, instead: Optional[Stand] = None, must: bool = False) -> bool:
        """The box stands at this place now. What it knows of the one before rests with that one. ``instead``: a place
        that was only taken for another one, so nothing of it stays. ``must``: somebody has asked for it, so it does
        not count before it is on the card; False: it could not be saved, and all is as it was."""
        back, new = self._to_take_back(), stand not in self.stands.list
        self._last_strengths(run)
        self._lessons_rest(self.stand)
        self.places.put(stand, instead)
        self.stands.trim(self._home)
        self._lessons_of(stand)
        if must and not self._keep_place():
            back()
            return False
        self._keep_or_tell()
        self._perhaps, self._carried_from, self._new, self._of_now = "", None, stand.id if new else "", set()
        if run:
            run.stood = {}
            run.dots.forget()
            run.past.moved()
        self._each("moved", run)
        return True

    def _to_take_back(self) -> Callable[[], None]:
        """For an order that cannot be saved: gives what puts everything back as it is now."""
        stands, here, teacher, by = self.stands, self.stand, self.teacher, self._taught_by
        was, list_, now = [(s, dict(vars(s))) for s in (here, *stands.list)], stands.list, stands.now

        def back() -> None:
            for s, fields in was:
                vars(s).update(fields)
            stands.list, stands.now, self.places.now.stand = list_, now, here
            self.teacher, self._taught_by, self.trial.results = teacher, by, here.tests
        return back

    def _measure_here(self, run: Run) -> None:
        """A place without strengths is never known again. So they are written down as soon as they are known, a minute
        after the box was put there; and again and again, because of a device that says little, or that no scan has met
        yet, it takes longer. In that time a move can go unnoticed, as what is usual changes with it: but not here."""
        if run.stood or self._just_now(run):
            return
        if carried(self.stand.stood, self._strengths(run), self.things.lead):
            self._box_moved(run)
            return
        known = len(self.stand.stood)
        self._stands_so(run, anew=False)
        if len(self.stand.stood) > known:              # its battery may be empty in a moment, and it is carried then
            self._keep_place()

    def _last_strengths(self, run: Optional[Run]) -> None:
        """The box leaves, and this is the last moment for a place that has none."""
        if run and not run.stood and not self.stand.stood:
            self._stands_so(run)

    # --- the lessons of "Teach" and the results of "Test it" go with the place ---------------------------
    def _lessons_now(self) -> Dict[str, Any]:
        """Those of this place, as their file has them."""
        by = {"by": self._taught_by} if self._taught_by else {}
        return {**self.teacher.written(), **by} if self.teacher.taught else {}

    def _lessons_rest(self, stand: Optional[Stand]) -> None:
        """The box is carried away from there, or was."""
        self.trial.stop()
        self.teacher.pause()
        if stand and self.teacher.taught:
            stand.taught = {**self.teacher.written(), "by": self._taught_by}
            self.teacher, self._taught_by = Teacher(), ""

    def _lessons_of(self, stand: Stand) -> None:
        """The box is back there. Whether the lessons hold, their own strengths have to say."""
        self.trial.results = stand.tests
        if stand.taught:
            self.teacher, self._taught_by = Teacher(stand.taught), str(stand.taught.get("by") or "")

    def _lessons_of_before(self, last: Stand) -> None:
        """The program has just started, and the file of the lessons belongs to the place of the ``last`` time. Unless they
        rest with another one: then the power went before the file was emptied."""
        now = self.teacher.written()
        if any(now.items() <= s.taught.items() for s in self.stands.list if s is not last and s.id != last.twin):
            self.teacher, self._taught_by = Teacher(), ""

    # --- does it know the place? ---------------------------------------------------------------------------
    def _listens_here(self) -> None:
        """From now on it listens where it stands now. In the first two minutes it may find out by itself what place that
        is, so what else it would like to know has time."""
        self._since = self.box.mono()
        self._of_now = set()                           # of whom it is known since then how strong he arrives here
        self._place_due = 0.0                          # when it looks again whether it knows the place
        self._asks_from = self._since + SOON_S

    def _soon(self, run: Optional[Run]) -> bool:
        """May it still find out by itself where it stands? Only while the radar is on, or goes on in a moment."""
        return (run is not None or self.wish.on) and self.box.mono() < self._asks_from

    def _known_here(self, here: Stand) -> List[Stand]:
        """The places of this home at which the box may stand instead: when the owner has said in which room it is,
        only those in that room, or those of which nobody has said the room (the one that it has left not before ten
        minutes: he may say it and carry it then); and never one of which he has said that it is not there."""
        book, late = self._book(), self.box.mono() - self._since >= LATE_S
        home, room = book.home_of(here.net), book.now(here.in_) or here.room
        return [s for s in self.stands.list if s is not here and s.id not in (*here.no, here.twin)
                and (s.net == here.net or home is not None and book.home_of(s.net) is home)
                and (not room or room == (book.now(s.in_) or s.room) or not s.room and (late or s.id != here.before))]

    def _may_be_one(self, a: Stand, b: Stand) -> bool:
        """Has nobody said that these two places are in different rooms?"""
        one, other = (self._book().now(s.in_) or s.room for s in (a, b))
        return not one or not other or one == other

    def _learned_here(self) -> bool:
        """Is there more than the room of the box and the strengths?"""
        here = self.stand
        return bool(here.shown or here.walk or here.tests or self.teacher.taught)

    def _look_here(self, run: Run) -> None:
        """Does the box stand at a place that it knows? As long as this one is new, or nothing was learned here. But first
        its own strengths have to say whether it still stands where it stood the last time."""
        here, waited = self.stand, self.box.mono() - self._since
        new = here.id == self._new and waited < LATE_S
        if here.walk or self.walk.walking or run.stood or self._learned_here() and not new:
            self._perhaps = ""
            return
        places, now, lead = self._known_here(here), self._strengths(run), self.things.lead
        router = self._router_line(run)
        place, how = which(places, {k: v for k, v in now.items() if k != router}, waited, lead)
        if here.room and how != SAME:                  # he is believed; but from ``before`` it was carried away
            place, how = there([s for s in places if s.room and s.id != here.before], now, waited, lead), SAME
            if place is None:                          # or was it not? Where few devices tell a place only he knows
                place, how = self._never_left(places, now), ASK
        self._perhaps = place.id if place and how == ASK else ""
        if place and how == SAME and not (waited < SOON_S - SOON_EACH and self._some_come(run, place, now)):
            log.info("movement radar: the box is back at a place that it knows")
            self.stands.sure(place)
            self._back(run, place)
            self.news = say.back(self._room_of(place), bool(place.walk)), self.box.mono()

    def _never_left(self, places: List[Stand], now: Dict[str, int]) -> Optional[Stand]:
        """The place from which the box came, when it stands in this room as well and everybody arrives as there: somebody
        said "I carried it" or "Yes" by mistake. Else nothing would ever bring back what was learned there."""
        before = next((s for s in places if s.id == self.stand.before), None)
        off = apart(before.stood, now, self.things.lead) if before else []
        return before if off and sum(off) / len(off) <= SAME_DB else None

    @staticmethod
    def _some_come(run: Run, place: Stand, now: Dict[str, int]) -> bool:
        """Is somebody measured whom this place knows, and it takes some seconds more until it is known how strong he
        arrives? They become known one after the other, and the first few may fit by chance."""
        return any(x.strengths and x.ident in place.stood and x.ident not in now for x in run.lines.all.values())

    def _back(self, run: Optional[Run], place: Stand, faces: bool = False, must: bool = False) -> bool:
        """The box stands at this old place. How strong all arrived there stays as it is known, or those who are heard later
        could not say any more that it is another one. ``faces``: nobody has carried it, so it faces the same way as
        before. ``must``: the owner says so, and the strengths of now count, which may be quite others."""
        here, undo = self.stand, self._to_take_back()
        self._lessons_rest(here)
        if not faces:
            place.turned()
        place.takes(here)
        now = self._strengths(run) if run else {}
        if must:                                       # nobody knows them for a minute after the box was carried, nor
            place.stood = now or here.stood            # while the radar is off: then they are measured when they can be
        place.moved, place.router = False, self._router_line(run) if now else here.router
        if not self._go_to(run, place, None if here.walk else here, must):
            undo()
            return False
        if run:
            run.was_moved = False
        return True

    @staticmethod
    def _router_line(run: Run) -> str:
        return run.lines.all[ROUTER].ident if ROUTER in run.lines.all else ""

    def _another_router(self, run: Optional[Run]) -> None:
        """The network of now belongs to the home in which the box stood just before: there is a new router, and
        nobody has carried the box. So the place goes along, and the strengths decide as after a start. ``before`` is also
        the place from which it was carried. That is not where it stood when the network became another one."""
        here, before, home = self.stand, self.stands.of(self.stand.before), self._home(self.stand.net)
        if before is None or here.moved or here.walk or before.net == here.net or not home \
                or self.stands.last(before.net) is not before or home != self._home(before.net) \
                or not self._may_be_one(here, before):
            return
        self._lessons_rest(here)
        self.stands.along(before, here.net).takes(here)
        self._go_to(run, before, here)
        if run:
            run.stood = dict(before.stood)

    def _another_place(self, run: Optional[Run]) -> None:
        """"This is another place": this network was taken for one of the home, by a wrong tap or because three devices
        were on the journey, too. The place at home is as it was before. Here a new one begins, with what
        somebody has said and made here since."""
        for s in [s for s in self.stands.list if s.twin]:
            twin, home = self.stands.of(s.twin), self._home(s.net)
            if twin is None or not home or self._home(twin.net) in ("", home):
                continue
            made = s.since(twin)
            if s.in_ != twin.in_ and self._book().home(s.in_) == home:
                made.update(room=s.room, in_=s.in_)
            self.stands.as_before(s)
            if s is self.stand:
                self._go_to(run, self.stands.new(self.box.now(), **made), s)
            else:
                self.stands.forget([s])
                self._keep_or_tell()

    def _moved_while_off(self, run: Run) -> bool:
        """The place of the last time counts from the first second on. When most arrive quite differently than
        there, the box was put somewhere else meanwhile."""
        if not run.stood or not run.is_due("stood", self.box.mono(), COMPARE_EACH):
            return False
        says = carried(run.stood, {x.ident: x.fit.rssi for x in run.lines.all.values() if x.ident in run.stood
                                   and x.kind != "phone" and x.fit.rssi is not None}, self.things.lead)
        if says is None or self._just_now(run):        # not enough of them are known yet, or somebody has it in his hand
            return False
        run.stood = {}
        if not says:
            self.stands.sure(self.stand)
        return says

    def _box_moved(self, run: Run) -> None:
        """Many arrive quite differently now. The place rests, and a new one begins. It is only what the strengths
        say, so the owner is asked, and until he has answered he can have all of it back."""
        here, now = self.stand, self.box.now()
        said, _ = self._carried_from or (-1e9, None)
        if self.box.mono() - said < LATE_S and not self._learned_here():
            here.stood = {}                            # he said "I carried it" and does it now: he is not asked again
            self._measure_anew(run)
            return
        log.info("movement radar: the box stands somewhere else now")
        run.was_moved, just_now = run.was_moved or here.shown, self._just_now(run)
        if here.worth or self.teacher.taught:
            left, asks = here.id, True
        else:                                          # nothing is lost with this one; the question is the same as before
            left, asks = here.before if here.moved else "", here.moved
        self._go_to(run, self.stands.new(now, before=left, moved=asks) if self.places.net else Stand())
        if just_now:
            self._measure_anew(run)
        self._look_here(run)

    def _just_now(self, run: Run) -> bool:
        """Was the box carried just now? Then the usual strengths of the last minutes are not those of the last seconds:
        they are still those of the old place. After a start they were measured at the new one."""
        lines = [x for x in run.lines.all.values() if x.kind != "phone" and x.rssi is not None]
        return carried({x.ident: x.fit.rssi for x in lines if x.fit.rssi is not None},
                       {x.ident: x.rssi for x in lines}, self.things.lead) is not False

    def _measure_anew(self, run: Run) -> None:
        """The box stands somewhere else, so the way of every line through the rooms is another one."""
        self._strengths_anew(run)
        for x in run.lines.all.values():
            x.hour = maths.Hour()

    def _strengths_anew(self, run: Run) -> None:
        """What is usual now is not what was usual on the way here."""
        self._listens_here()
        for x in run.lines.all.values():
            x.fit = maths.Fit()
            x.strengths.clear()

    # --- what the owner says ------------------------------------------------------------------------------
    def _left(self) -> Optional[Stand]:
        """The place from which the box was carried, as only the strengths say."""
        return self.stands.of(self.stand.before) if self.stand.moved else None

    def _stands_perhaps(self, run: Optional[Run]) -> Optional[Stand]:
        """The place of which the owner is asked whether the box stands there again. While the radar is off nothing
        can be compared, and it is the one used last; not the one from which it was carried just now."""
        here = self.stand
        if run:
            return self.stands.of(self._perhaps)
        known = [s for s in self._known_here(here) if s.id != here.before] if here.bare and not self._soon(run) else []
        return known[-1] if known else None

    def _was_carried(self, yes: bool) -> Answer:
        """"Was the box carried?" """
        left, here = self._left(), self.stand
        if left is None:
            return Answer(False, words.ANSWERED)
        if not yes:
            done = self._back(self.run, left, faces=True, must=True)
            return Answer(done, say.is_still(self._room_of(left)) if done else words.NOT_SAVED)
        here.moved = False
        if not self._keep_place():
            here.moved = True
            return Answer(False, words.NOT_SAVED)
        self._asks_from = 0.0                          # he is here and answers: in which room does it stand?
        return Answer(True, say.NEW_PLACE)

    def _is_same(self, yes: bool) -> Answer:
        """"Does the box stand in Study again?" """
        place, here = self._stands_perhaps(self.run), self.stand
        if place is None:
            return Answer(False, words.ANSWERED)
        if yes:
            done = self._back(self.run, place, must=True)
            return Answer(done, say.back(self._room_of(place), bool(place.walk)) if done else words.NOT_SAVED)
        here.no = (*here.no, place.id)
        if not self._keep_place():
            here.no = here.no[:-1]
            return Answer(False, words.NOT_SAVED)
        self._perhaps, self._place_due = "", 0.0        # perhaps it is another one
        return Answer(True, say.NEW_PLACE)

    def _faces(self, yes: bool) -> Answer:
        """"Does the box face the same way as before?" """
        if not self.stand.faces:
            return Answer(False, words.ANSWERED)
        back = self._to_take_back()
        self.stand.faces_as_before(yes)
        if not self._keep_place():
            back()
            return Answer(False, words.NOT_SAVED)
        if self.run:
            self.run.was_moved = False
            self.run.past.moved()
        return Answer(True, say.FACES_YES if yes else say.FACES_NO)

    def _do_stand(self, args: dict) -> Answer:
        """The answer to one of two questions: does the box stand at that place again (``same``), and does it face the
        same way as before (``faces``)?"""
        same, faces = args.get("same"), args.get("faces")
        if not self.places.net:
            return Answer(False, room_book.NO_NET)
        if isinstance(same, bool):
            return self._was_carried(not same) if self._left() else self._is_same(same)
        return self._faces(faces) if isinstance(faces, bool) else Answer(False, say.WHICH_ANSWER)

    def _do_box_room(self, args: dict) -> Answer:
        """The box stands in the room ``id``: it was ``carried`` there, or else the room was wrong or nobody had said it
        yet ("" for no room). ``undo``: it was not carried after all."""
        if not self.places.net:
            return Answer(False, room_book.NO_NET)
        if args.get("undo") is True:
            return self._not_carried()
        id_, book, carried_ = args.get("id"), self._book(), args.get("carried") is True
        room = book.room(id_) if isinstance(id_, str) else None
        if room is None and (id_ != "" or carried_) or room and room.home != book.here:
            return Answer(False, room_book.NOT_THERE)
        return self._carry_to(room) if carried_ else self._box_in(room.id if room else "")

    def _box_in(self, id_: str) -> Answer:
        """In this room of the list the box stands, "" for none, and nobody has carried it there: all that it has
        learned here stays."""
        here, room = self.stand, self._book().room(id_)
        if not self.places.net or id_ and room is None:
            return Answer(False, room_book.NOT_THERE if self.places.net else room_book.NO_NET)
        left, before = self._left(), (here.room, here.in_, here.moved)
        here.room, here.in_ = (room.name, room.id) if room else ("", "")
        here.moved = left is not None and self._may_be_one(here, left)     # another room: then it was carried
        if not self._keep_place():
            here.room, here.in_, here.moved = before
            return Answer(False, words.NOT_SAVED)
        self._perhaps, self._place_due = "", 0.0
        return Answer(True, say.stands(room.name) if room else say.NO_ROOM)

    def _carry_to(self, room: room_book.Room) -> Answer:
        """"I carried it": another place begins, and the owner has said in which room."""
        run, here = self.run, self.stand
        learned, left = here.worth or self.teacher.taught, self._room_of(here)
        before = here.before if here.moved and not learned else here.id
        if not self._go_to(run, self.stands.new(self.box.now(), room=room.name, in_=room.id, before=before), must=True):
            return Answer(False, words.NOT_SAVED)
        if run:
            run.was_moved = run.was_moved or here.shown
            self._measure_anew(run)
        self._carried_from = self.box.mono(), here
        return Answer(True, say.stands(room.name, left, bool(learned)))

    def _not_carried(self) -> Answer:
        """Undo, ten seconds long: all is as it was before."""
        at, before = self._carried_from or (-1e9, None)
        if before is None or self.box.mono() - at > UNDO_S:
            return Answer(False, say.TOO_LATE)
        if not self._go_to(self.run, before, self.stand, must=True):
            return Answer(False, words.NOT_SAVED)
        if self.run:
            self.run.was_moved = False
        return Answer(True, say.as_before(self._room_of(before)))

    # --- turning round with it ------------------------------------------------------------------------------
    def _do_round(self, _args: dict) -> Answer:
        """"Look round": somebody turns with the box."""
        run = self.run
        if run is None or self._pause():
            return Answer(False, words.FIRST_ON)
        if self.walk.walking:
            return Answer(False, words.WALK_FIRST)
        run.round = LookRound(run.at)
        self.teacher.lesson = None
        self.trial.stop()
        return Answer(True, run.round.say)

    def _do_round_stop(self, _args: dict) -> Answer:
        if self.run and self.run.round:
            self.run.round.stop(self.run.at)
        return Answer(True, "")


__all__ = ["StandOrders"]
