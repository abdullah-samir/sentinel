# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: to which home the network of now belongs.

The box is portable, and a room belongs to a home. A home is known by its routers, so a new network has no rooms
at first. It may be the old home with a new router, though. So every half minute, whether the radar is on or not,
the box compares who is here with who stands in the rooms of the homes it knows. Is it sure, the two are one home
from then on; is it not, the owner is asked, once: "It is the same home" or "Another place".

Joining is one write into the list of rooms (``room_book.same``). Walks and places of the box name only their
network, and devices the ids of their rooms, so all of that follows by itself.

``RoomOrders`` in ``motion_do_rooms.py`` is made of this class: there are its hooks."""
from __future__ import annotations

import logging
from collections import Counter
from typing import List, Optional, Sequence, Tuple

from core.radio import floor_plan, motion_room_words as words, outpost_book, places, room_book, room_first
from core.radio.motion_run import RANKS, Orders, Question, Run
from core.radio.motion_watch import FILE as CHOSEN
from core.radio.parts import Answer

log = logging.getLogger("sentinel.radio")

COMPARE_S, BEGINS_S = 30.0, 10.0           # so often it is compared; so long after coming here for the first time
LOOKS = 2                                  # so many times before the owner is asked
ENOUGH = 3                                 # so many devices of one home have to be here


class HomeOrders(Orders):
    def _begin_homes(self) -> None:
        self._homes_from = self.box.mono()             # since then the box is behind this router
        self._homes_due, self._homes_looks = self._homes_from + BEGINS_S, 0

    def _ask_home(self) -> List[Tuple[int, Question]]:
        """Where the box knows no other home there is nothing to ask."""
        book = self._rooms_book
        if self._homes_looks < LOOKS or self.walk.walking or not book.new or not book.others():
            return []
        return [(RANKS["home"], Question("home", words.NEW_PLACE, words.SAME_HOME, words.ANOTHER, answer=lambda yes:
                                         self._do_home_same({}) if yes else self._do_home_new({})))]

    def _home_open(self) -> bool:
        """The box is behind this router for the first time, and has not finished looking whether it is one of the homes
        that it knows. Whoever drew his rooms now would draw the old home a second time, and would not be asked any more."""
        book = self._rooms_book
        return self._homes_looks < LOOKS and bool(book.new and book.others())

    # --- is it one of the homes? -----------------------------------------------------------------
    def _compare_homes(self, run: Optional[Run]) -> None:
        """Three devices at least that stand in rooms of one home are here, and they are more than half of all
        that are here and stand anywhere: then it is that home. Not where somebody has made rooms already."""
        book = self._rooms_book
        if not book.others() or not book.new and book.shown() or self.walk.walking or self._no_rooms_now():
            return
        self._homes_looks += 1
        book = self._rooms_book
        home = book.home_of(book.net)
        if home and (home.own or book.shown(home.id)):
            return
        here = self._homes_here(run)
        id_, n = here.most_common(1)[0] if here else ("", 0)
        if n >= ENOUGH and 2 * n > sum(here.values()):
            answer = self._one_home(id_)
            log.info("movement radar: %d devices of a known home are here. %s", n, answer.words)
            if answer.ok:
                self.news = answer.words, self.box.mono()

    def _here_now(self, run: Optional[Run]) -> set:
        """Every device that is here: heard by the radar since the box is behind this router, or found behind it by the
        newest scan that has met it. As in ``places.json``. A line alone says nothing: those of the place where the box
        was before stay for some minutes, and the board still names whom it has heard there."""
        return {d.key for d in self.box.known().devices if d.here} | (
            {x.ident for x in run.lines.all.values() if x.kind != "light" and x.heard > max(x.since, self._homes_from)}
            if run else set())

    def _homes_here(self, run: Optional[Run]) -> Counter:
        """How many of these stand in rooms of each other home. Several entries of one device are one."""
        book, here, of = self._rooms_book, self._here_now(run), {}
        for entry, (id_, _) in places.rooms(self.box.config).items():
            room = book.room(id_)
            if entry in here and room and room.home != book.here:
                of.setdefault(self.things.lead(entry), room.home)
        return Counter(of.values())

    def _do_home_same(self, args: dict) -> Answer:
        """This network belongs to the ``home``; without one to that of which most is here, else to the one where
        the box was last."""
        why, others = self._no_rooms_now(), [h.id for h in self._rooms_book.others()]
        id_ = args.get("home")
        if why or self.walk.walking:
            return Answer(False, why or words.FINISH_FIRST)
        if id_ is None:
            here = self._homes_here(self.run)
            id_ = max(others, key=lambda h: (here[h], others.index(h)), default="")
        return self._one_home(id_) if isinstance(id_, str) else Answer(False, room_book.NO_HOME)

    def _one_home(self, id_: str) -> Answer:
        """The network of now is one of this home. After the first write it is so; the rest are choices that were
        made at one of the two."""
        book = self._rooms_book
        made, nets = book.here, next((h.nets for h in book.homes if h.id == id_), ())
        try:
            room_book.same(self.box.config, id_, self.box.now())
        except room_book.NotDone as why:
            return self._room_refused(why)
        if made and made != id_:                       # which rooms somebody watches here meanwhile
            mine, theirs = self.kept.watched(made), self.kept.watched(id_)
            self.kept.watch(id_, (*theirs.rooms, *mine.rooms), theirs.likely or mine.likely)
            self.kept.watch(made, (), False)
        self._same_choices(nets)
        plan = self._plan_goes(made, id_) if made != id_ else ""
        self._another_home()
        return Answer(True, f"{words.JOINED} {plan or words.ALL_BACK}",
                      {"home": id_, "rooms": [r.name for r in self._rooms_book.shown()]})

    def _same_choices(self, nets: Sequence[str]) -> None:
        """Which lines count and whom the radar asks more often is chosen for each network. A new one of the home
        begins with what was chosen in that of these ``nets`` in which the box was last."""
        net = self.places.net
        last = next((n for n in reversed(list(self.places.written()["nets"])) if n in nets and n != net), "")
        if not last:
            return
        before = self.watch.now
        self.kept.copy(last, net)
        self.watch.copy(last, net)
        self._keep_soon(CHOSEN, self.watch.written)
        if self.run and self.watch.now is not before:
            self.run.lines.choose(self.watch.now.takes, self.watch.now.off)
            self._other_lines(self.run)

    # --- another place -------------------------------------------------------------------------------
    def _do_home_new(self, _args: dict) -> Answer:
        """This network is another place, and gets a home of its own. When it was taken for one of a known home, that
        one keeps what is its own (:meth:`_home_apart`)."""
        why, home, net = self._no_rooms_now(), self._rooms_book.home_of(self.places.net), self.places.net
        if why or self.walk.walking:
            return Answer(False, why or words.FINISH_FIRST)
        said = words.OF_ITS_OWN
        try:
            if home is None or set(home.nets) <= {net}:
                said = words.HAS_ITS_OWN if home and not home.new else said
                room_book.home_for(self.box.config, own=True, now=self.box.now())
            else:
                self._home_apart(home)
        except room_book.NotDone as why:
            return self._room_refused(why)
        except OSError:
            return Answer(False, room_book.NOT_SAVED)
        self._another_home()
        return Answer(True, said)

    def _home_apart(self, home: room_book.Home) -> None:
        """The network of now leaves this home, and each of the two places has again what was made there: its rooms,
        and whatever somebody has put into a room there. Was that a room of the other place, then both have one of
        this name from now on. Who may be around here, and who has a key on the page, says nothing."""
        config, book, net = self.box.config, self._rooms_book, self.places.net
        ears = {e.mac.lower(): e.network for e in self.extra.book.values()}
        # What stands in a room of this home, with that room as it was written down: does it belong to this place?
        devices = {k: (ears.get(k, behind) == net, id_) for k, (id_, behind) in places.came_by(config).items()
                   if book.home(id_) == home.id}
        # The box, too. A place that has only come along (``twin``) goes home by itself: ``_another_place`` in
        # ``motion_do_stands.py``. But not when somebody has said another room here.
        boxes = {x.id: (x.net == net, x.in_) for x in self.stands.list if book.home(x.in_) == home.id
                 and not any(twin.id == x.twin and twin.in_ == x.in_ for twin in self.stands.list)}
        here, there = ({book.end(id_) for ours, id_ in (*devices.values(), *boxes.values()) if ours is which}
                       for which in (True, False))
        instead = room_book.apart(config, here, there, self.box.now())
        after = room_book.load(config)

        def then(ours: bool, id_: str) -> str:
            """Which room this id means at the place to which its thing belongs."""
            if after.home(id_) == (after.here if ours else home.id):
                return id_
            return instead[0 if ours else 1].get(book.end(id_), book.end(id_))
        places.give_ids(config, {k: to for k, was in devices.items() if (to := then(*was)) != was[1]})
        for x in self.stands.list:
            if x.id in boxes:
                x.in_ = then(*boxes[x.id])
        self._keep_stand()
        chosen = self.kept.watched(home.id)
        for of in (after.here, home.id):
            self.kept.watch(of, [r for r in chosen.rooms if after.home(r) == of], chosen.likely)
        try:                                           # and the plan that somebody has drawn of them
            floor_plan.home_apart(config, home.id, after.here)
        except OSError as why:
            log.warning("movement radar: the plan of a home could not be moved: %s", why)

    # --- one is forgotten ----------------------------------------------------------------------------------
    def _do_home_gone(self, args: dict) -> Answer:
        """The home used longest ago is forgotten, with all that is in it. This is the only thing about rooms that
        cannot be taken back. ``home``: the one that was named when he was asked. Another page, or a second tap, may
        have forgotten it meanwhile; then it is done, and the next one, of which nobody has asked him, stays."""
        why, book, named = self._no_rooms_now(), self._rooms_book, args.get("home")
        old = next((h for h in book.homes if h.id != book.here), None)
        if not why and room_book.is_home_id(named) and named not in {h.id for h in book.homes}:
            return Answer(True, words.FORGOTTEN)
        if why or old is None:
            return Answer(False, why or words.NO_OTHER)
        rooms = {r.id for r in book.rooms if r.home == old.id}
        ears = self._ears_in_rooms(rooms)
        if ears:                                       # each of them has the password of the Wi-Fi there
            return Answer(False, words.ear_of([self.extra.book[k].room for k in ears]))
        if args.get("sure") is not True or "home" in args and named != old.id:
            ask = words.ask_forget([r.name for r in book.shown(old.id)])
            return Answer(False, ask, {"ask": ask, "home": old.id})
        # First whoever points to its rooms, the list last: what speaks of a room that the list does not know
        # makes it anew at the next start (``room_first.py``).
        try:
            places.set_rooms(self.box.config, {k: "" for k, (id_, _) in places.rooms(self.box.config).items()
                                               if id_ in rooms})
            self.places.forget_rooms(old.nets)
            if not self._keep_place() or not self.kept.watch(old.id, (), False):
                return Answer(False, room_book.NOT_SAVED)
            floor_plan.home_gone(self.box.config, old.id)
            room_book.forget_home(self.box.config, old.id)
        except room_book.NotDone as why:
            return self._room_refused(why)
        except OSError:
            return Answer(False, room_book.NOT_SAVED)
        self._walks_gone(old.nets)
        self._rooms_changed()
        return Answer(True, words.FORGOTTEN)

    # --- both ----------------------------------------------------------------------------------------------
    def _plan_goes(self, old: str, new: str) -> str:
        """The plan that was drawn in the home ``old`` goes to ``new``. "", or what the page has to say about it."""
        try:
            return floor_plan.home_moved(self.box.config, old, new) if old else ""
        except OSError as why:
            log.warning("movement radar: the plan of a home could not be moved: %s", why)
            return words.PLAN_STAYS

    def _another_home(self) -> None:
        """The network is the same, but another home is behind it now: everybody enters it."""
        self._rooms_changed()
        self._each("enter", self.run, self.places.net)

    def _take_words(self, run: Optional[Run]) -> None:
        """Devices whose room is still only a word, because nobody knew to which home they belong
        (``room_first.py``): who was found behind this router, or is heard here, belongs to its home. A
        network without a home gets one by that only when the box knows no other: else it may be the known
        home with a new router, and that has to be found out first."""
        net, book = self.places.net, room_book.load(self.box.config)
        if book.homes and not book.home_of(net):
            return
        here = self._here_now(run)
        if self.things.waits & here:
            try:
                room_first.take_over(self.box.config, net, here)
            except (OSError, room_book.NotDone, outpost_book.NotDone) as why:
                log.warning("movement radar: the rooms of some devices are still words: %s", why)


__all__ = ["HomeOrders"]
