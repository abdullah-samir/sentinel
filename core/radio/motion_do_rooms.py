# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what a person can ask about the rooms, which of them are watched, and what the page gets of all
that.

The list of rooms is ``room_book.py``, in which room a device stands ``places.py``, an extra ear
``outpost_book.py``, and to which home a network belongs ``motion_do_homes.py``. How the box stands to a room is
``motion_room_state.py``, what is told while only some rooms are watched ``motion_told.py``, and every sentence
is in ``motion_room_words.py``.

**What is not on the card does not count.** Each order writes first and answers then. A room that is deleted or
joined only gets a mark in the list, so all of this can be taken back, and nothing that was learned is lost."""
# While the house view is built this file belongs to part R.
from __future__ import annotations

import logging
from typing import Any, Callable, Collection, Dict, List, Mapping, NamedTuple, Optional, Tuple

from core import device_names
from core.radio import (motion_room_state as states, motion_room_words as words, motion_words, outpost_book,
                        places, room_book)
from core.radio.motion_do_homes import COMPARE_S, HomeOrders
from core.radio.motion_kept import Watched
from core.radio.motion_lit import Lit
from core.radio.motion_one import Row
from core.radio.motion_room_state import Walked
from core.radio.motion_run import AGAIN_S, Question, Run
from core.radio.motion_things import BOX
from core.radio.motion_told import ALL, Told
from core.radio.motion_words import NOT_NOW
from core.radio.parts import Answer

log = logging.getLogger("sentinel.radio")

TAKES_BACK_S = 600.0                       # so long "no room" can be taken back with all that it took away
NEWS_S = 600.0                             # so long the page hears what the box has done by itself
NOTHING = ("", "", 0.0, {})                # ... nobody's room was taken away


class Stands(NamedTuple):
    """A device in a room."""
    line: bool                             # is it heard now?
    ring: Optional[int]                    # how near its nearest line is, 1 to 3
    ear: str                               # the letter of an extra ear, "" for anything else


class RoomOrders(HomeOrders):
    lit = Lit()                            # the rooms that are lit in this second (``motion_do_plan.py``)

    # --- hooks: when each is called stands in ``motion_run.py`` ---------------------------
    def _start_rooms(self) -> None:
        self.told = Told()                             # what is told while only some rooms are watched
        self.news = ("", 0.0)                          # what the box has done by itself, and when
        self._words_due = 0.0                          # the next look at rooms that are only words
        self._rooms_book = room_book.load(self.box.config)     # the list as it is now ...
        self._rooms_seen, self._rooms_again = -1, 0.0          # ... since this ``Things.stamp``; to be tried again then
        self._rooms_chosen: Any = None                         # of which list and which choice ``told`` was made
        # What was worked out last, each behind what it was made of:
        self._rooms_stood: Tuple[Any, Dict[str, List[Stands]]] = (None, {})        # what stands in which room
        self._rooms_listed: Tuple[Any, List[dict]] = (None, [])                    # ``rooms.list`` of it
        self._rooms_noted: Tuple[Any, Any, str] = (None, None, "")                 # the figures of the walk
        self._room_taken: Tuple[str, str, float, dict] = NOTHING   # whose room was taken away last, which one,
        #                                                          when, and what was written there
        self._begin_homes()

    def _enter_rooms(self, run: Optional[Run], net: str) -> None:
        self._begin_homes()
        if self.box.mono() - self.news[1] > 1:         # that was at another place
            self.news = ("", 0.0)
        self._rooms_changed()

    def _tick_rooms(self, run: Optional[Run]) -> None:
        mono = self.box.mono()
        if self.things.waits and self.places.net and mono >= self._words_due:
            self._words_due = mono + AGAIN_S
            self._take_words(run)
        self._look_at_rooms()
        if self.places.net and mono >= self._homes_due:
            self._homes_due = mono + COMPARE_S
            self._compare_homes(run)

    def _second_rooms(self, run: Run, moves: bool) -> None:
        self.told.second(run.at, moves, self.lit.named, self.lit.also, self._tells_apart(run))

    def _moved_rooms(self, run: Run) -> None:
        pass

    def _fell_rooms(self, run: Run) -> None:
        pass

    def _lines_rooms(self, run: Run) -> None:
        pass

    def _view_rooms(self, run: Optional[Run]) -> Dict[str, Any]:
        book, lit = self._rooms_book, self.lit if run and run.now == "moving" else Lit()
        box, tells = self._room_of_box(), self.told.state if run and self.told.rooms else ""
        return {"rooms": {
            "home": {"id": book.here, "new": book.new}, "list": self._list_of_rooms(run),
            "gone": [{"id": r.id, "name": r.name, "at": r.gone, "into": book.name(r.into) if r.into else ""}
                     for r in book.deleted()],
            "ready": places.ready(r.name for r in book.shown()),
            "watched": list(self.told.rooms), "likely": self.kept.watched(book.here).likely, "tells": tells,
            "tells_say": self._tells_say(lit), "box": book.name(box) if box else "", "box_id": box,
            "now": {"room": book.name(lit.named), "id": lit.named,
                    "second": book.name(lit.also[0]) if lit.also else "", "keys": self._keys_in_room(run, lit.named)}
            if lit.named else None,
            "unsure": bool(run) and run.now == "moving" and not lit.named and self._tells_apart(run),
            "given": sum(map(len, self._what_stands(run).values()))}}

    def _pulse_rooms(self, run: Run) -> Dict[str, Any]:
        return {}

    def _point_rooms(self, run: Run, row: Row) -> Dict[str, Any]:
        return {}

    def _question_rooms(self, run: Optional[Run]) -> List[Tuple[int, Question]]:
        return self._ask_home()

    def _end_rooms(self, run: Run) -> None:
        self.told = Told(self.told.rooms, self.told.likely)

    # --- once a second: has somebody changed something? ----------------------------------------------
    def _look_at_rooms(self) -> None:
        """Rooms, places and ears may be changed on every page of Sentinel. An extra ear follows its place, and the
        watched rooms are what has become of them."""
        mono = self.box.mono()
        if self.things.stamp != self._rooms_seen or self._rooms_again and mono >= self._rooms_again:
            self._rooms_again = 0.0
            if self.extra.there:
                try:
                    outpost_book.follow(self.box.config)
                except outpost_book.NotDone as why:
                    self._rooms_again = mono + AGAIN_S
                    log.warning("movement radar: the list of ears does not know yet where one stands: %s", why)
                self.things.look()
            self._rooms_seen, self._rooms_book = self.things.stamp, room_book.load(self.box.config)
        book = self._rooms_book
        chosen = self.kept.watched(book.here) if book.here else Watched()
        if (book, chosen) == self._rooms_chosen:
            return
        self._rooms_chosen = book, chosen
        rooms = tuple(dict.fromkeys(r for x in chosen.rooms if (r := book.now(x)) and book.home(r) == book.here))
        if (rooms, chosen.likely) != (self.told.rooms, self.told.likely):
            self.told = Told(rooms, chosen.likely, self.told)

    def _rooms_changed(self) -> None:
        """Before an order and after it: what counts is what the files say now."""
        self.things.look()
        self._look_at_rooms()

    # --- rooms -----------------------------------------------------------------------------------------
    def _no_rooms_now(self) -> str:
        """Why nothing can be written into a home now, "" when it can. The list has to be that of the network
        of now, or a room would come into the home where the box was before."""
        if not self.places.net:
            return room_book.NO_NET
        if room_book.load(self.box.config).net != self.places.net:
            self._enter_home()
            if room_book.load(self.box.config).net != self.places.net:
                return room_book.NOT_SAVED
        self._rooms_changed()
        return ""

    def _write_rooms(self, change: Callable[..., Any], *what: Any) -> Tuple[Any, Optional[Answer]]:
        """One change of the list of rooms: what it gives, or the answer when it was refused."""
        try:
            done = change(self.box.config, *what)
        except room_book.NotDone as why:
            return None, self._room_refused(why)
        self._rooms_changed()
        return done, None

    @staticmethod
    def _room_refused(why: room_book.NotDone) -> Answer:
        return Answer(False, str(why), {"join": why.join} if why.join else
                      {"full": True} if str(why) == room_book.HOMES_FULL else {})

    def _room_asked(self, args: Mapping[str, Any], name: str = "id") -> Optional[room_book.Room]:
        """The room of this home that is meant by its id. None: there is none, or it was deleted meanwhile."""
        return next((r for r in self._rooms_book.shown() if r.id == args.get(name)), None)

    def _room_gone(self, args: Mapping[str, Any]) -> Optional[room_book.Room]:
        """A deleted one, or one that was joined to another."""
        return next((r for r in self._rooms_book.deleted() if r.id == args.get("id")), None)

    def _do_room_add(self, args: dict) -> Answer:
        why, name = self._no_rooms_now(), args.get("name")
        there = self._rooms_book.named(name) if isinstance(name, str) else None
        if why or not isinstance(name, str) or there:
            return Answer(False, why or (room_book.there_is(there.name) if there else room_book.NO_NAME))
        made, refused = self._write_rooms(room_book.typed, name, "", self.places.net)
        if refused:
            return refused
        room, how = made
        return Answer(True, room_book.is_back(room.name) if how == room_book.BACK else words.added(room.name),
                      {"id": room.id})

    def _do_room_name(self, args: dict) -> Answer:
        why, name, was, room = self._no_rooms_now(), args.get("name"), args.get("was"), self._room_asked(args)
        if why or room is None or not isinstance(name, str):
            return Answer(False, why or (room_book.NOT_THERE if room is None else room_book.NO_NAME))
        room, refused = self._write_rooms(room_book.rename, room.id, name, None if was is None else str(was))
        return refused or Answer(True, words.renamed(room.name))

    def _do_room_gone(self, args: dict) -> Answer:
        """Delete it. Whoever stands in it stays, and stands in no room; an extra ear needs one."""
        why, room = self._no_rooms_now(), self._room_asked(args)
        if why or room is None or self.walk.walking:
            return Answer(False, why or (room_book.NOT_THERE if room is None else words.FINISH_FIRST))
        if self._ears_in_rooms({room.id}):
            return Answer(False, words.ear_there(room.name))
        devices, box = self._what_stands(self.run).get(room.id, ()), self._room_of_box() == room.id
        if (devices or box) and args.get("sure") is not True:
            ask = words.ask_delete(room.name, box, len(devices))
            return Answer(False, ask, {"ask": ask})
        alone = self.told.rooms == (room.id,)
        _, refused = self._write_rooms(room_book.delete, room.id, self.box.now())
        return refused or Answer(True, words.deleted(room.name, alone))

    def _do_room_join(self, args: dict) -> Answer:
        """``id`` is a part of ``into`` from now on. Also a deleted one: that is how it comes back when its name is
        taken."""
        why, into = self._no_rooms_now(), self._room_asked(args, "into")
        room = self._room_asked(args) or self._room_gone(args)
        if why or room is None or into is None or self.walk.walking:
            return Answer(False, why or (words.FINISH_FIRST if room and into else room_book.NOT_THERE))
        if room.id != into.id and args.get("sure") is not True:
            ask = words.ask_join(room.name, into.name)
            return Answer(False, ask, {"ask": ask})
        _, refused = self._write_rooms(room_book.join, room.id, into.id, self.box.now())
        return refused or Answer(True, words.joined(room.name, into.name))

    def _do_room_back(self, args: dict) -> Answer:
        """A deleted room is there again, or one that was joined is a room of its own."""
        why, before, room = self._no_rooms_now(), self.told.rooms, self._room_gone(args)
        if why or room is None:
            return Answer(False, why or room_book.NOT_THERE)
        room, refused = self._write_rooms(room_book.back, room.id)
        if refused:
            return refused
        said = room_book.is_back(room.name)
        if self.told.rooms != before:                  # it was watched when it was deleted, and is again
            said += " " + words.only([self._rooms_book.name(r) for r in self.told.rooms])
        return Answer(True, said)

    def _do_room_order(self, args: dict) -> Answer:
        why, ids = self._no_rooms_now(), args.get("ids")
        if why or not isinstance(ids, list):
            return Answer(False, why or room_book.NOT_THERE)
        _, refused = self._write_rooms(room_book.order, [x for x in ids if isinstance(x, str)])
        return refused or Answer(True, "")

    # --- which rooms are watched ---------------------------------------------------------------------------
    def _do_watch_rooms(self, args: dict) -> Answer:
        """Only movement in these rooms is told, ``ids`` []: in the whole home."""
        why, ids, likely = self._no_rooms_now(), args.get("ids"), args.get("likely")
        book, walked = self._rooms_book, self._walked_rooms()
        shown = {r.id for r in book.shown()}
        if why or not isinstance(ids, list) or not all(isinstance(x, str) and x in shown for x in ids):
            return Answer(False, why or room_book.NOT_THERE)
        if ids and (len(shown) < 2 or walked and not all(x in walked and walked[x].apart for x in ids)):
            return Answer(False, words.ONE_ROOM if len(shown) < 2 else words.WALK_IT)
        likely = likely if isinstance(likely, bool) else self.told.likely
        if book.here and not self.kept.watch(book.here, ids, likely):
            return Answer(False, room_book.NOT_SAVED)
        self._rooms_changed()
        return Answer(True, words.only([book.name(r) for r in self.told.rooms]))

    def _tells_apart(self, run: Run) -> bool:
        """May the radar name rooms here, now, with the lines that count?"""
        return self.walk.speaks(self._walk_by(run)) and not getattr(self.walk, "busy", False)          # J: walk.busy

    def _tells_say(self, lit: Lit) -> Dict[str, str]:
        told, name = self.told, self._rooms_book.name
        if not told.rooms:
            return {"word": "", "small": "", "note": ""}
        word, small = words.told(told.state, name(told.room), [name(r) for r in told.maybe],
                                 name(lit.named), [name(r) for r in lit.also], told.likely)
        return {"word": word, "small": small, "note": self._note_of_walk()}

    def _note_of_walk(self) -> str:
        """How often the watched rooms were named on the walk of this home. Counted once for each change."""
        proof, into = self.walk.rooms.proof, self.walk.rooms.into
        if proof is None or not self._walked_rooms():
            return ""
        of = self.told.rooms, self._rooms_seen, tuple(into.items())
        if proof is not self._rooms_noted[0] or of != self._rooms_noted[1]:
            rooms = {*proof.by_room, *(proof.looks[0][1] if proof.looks else ())}
            into = {r: into.get(r, self._room_now(r)) for r in rooms}
            found = states.on_walk(proof.looks, proof.limit, into, {into[r] for r in proof.by_room}, self.told.rooms)
            self._rooms_noted = proof, of, words.on_the_walk(*found) if found else ""
        return self._rooms_noted[2]

    def _as_told(self, view: Dict[str, Any]) -> Dict[str, Any]:
        """While rooms are watched, the large word is about them. But only where it would be "Movement now" or
        "Quiet now": whatever else the radar has to say (paused, disturbed, quiet on some lines) goes first, and
        then that is the word."""
        rooms, plain = view["rooms"], motion_words.RUNNING.get(view["now"], ("", ""))[1]
        if not rooms["watched"]:
            return view
        if view["now"] not in ("still", "moving") or view["headline"] != plain:
            rooms.update(tells="", tells_say={**rooms["tells_say"], "word": view["headline"], "small": ""})
        elif rooms["tells"] == ALL:
            rooms["tells_say"]["word"] = view["headline"]
        else:
            view["headline"] = rooms["tells_say"]["word"]
            view["level"] = view["level"] if self.told.aloud else "none"
        return view

    def _news_now(self) -> str:
        """What the box has done by itself, for ten minutes; the page says it once."""
        said, at = self.news
        return said if said and self.box.mono() - at < NEWS_S else ""

    # --- in which room something stands ----------------------------------------------------------------------
    def _do_room(self, args: dict) -> Answer:
        """In which room a device stands, the box itself (``key`` "box") or an extra ear: the ``id`` of a room, or
        ``room`` in the words of a person; "" for none. ``was``: only if it still stands there, for whoever
        takes it back."""
        key, id_, word = args.get("key"), args.get("id"), args.get("room")
        entry = self.things.of(key) if isinstance(key, str) else ""
        if not entry or not isinstance(id_ if id_ is not None else word, str):
            return Answer(False, NOT_NOW)
        why, now = self._no_rooms_now(), self._room_of_box() if entry == BOX else self.things.shown(entry)
        if why or not self._may_have_room(key, entry):
            return Answer(False, why or motion_words.NO_ROOM_THERE)
        if "was" in args and args["was"] not in (now, self._rooms_book.name(now) if now else ""):
            return Answer(False, room_book.CHANGED)
        room, how, word = self._room_asked(args), "", device_names.clean(word if id_ is None else "")
        if id_ and room is None or not id_ and not word and args.get("room"):
            return Answer(False, room_book.NOT_THERE if id_ else room_book.NO_NAME)
        if word:                                       # "Kitchen, On a shelf" is in the kitchen
            made, refused = self._write_rooms(room_book.typed, places.room_of(word) or word, "", self.places.net)
            if refused:
                return refused
            room, how = made
        if entry == BOX:
            done = self._room_was_wrong(room)
        elif self.extra.letter_of(entry):
            done = self._ear_stands(entry, room)
        else:
            done = self._device_stands(entry, key, room, now)
        self._rooms_changed()
        if done.ok and how == room_book.BACK:
            return Answer(True, f"{done.words} {room_book.is_back(room.name)}")
        return done

    def _may_have_room(self, key: str, entry: str) -> bool:
        """Nobody who is carried about stands in a room, but where its owner has said so."""
        line = self.run.lines.all.get(key) if self.run else None
        if entry == BOX or line is not None:
            return entry == BOX or line.kind in ("router", "fixed")
        d = self.box.known().by_key(entry)
        return d is None or d.kind != "phone" or bool(self.things.word(entry))

    def _device_stands(self, entry: str, key: str, room: Optional[room_book.Room], now: str) -> Answer:
        """A device stands in this room, or in none. Taken back within ten minutes, each of its entries has the room
        again that it had."""
        name, id_, lead, taken = self._name_to_say(key, entry), room.id if room else "", self.things.lead(entry), \
            self._room_taken
        try:
            if room and not now and (lead, id_) == taken[:2] and self.box.mono() - taken[2] < TAKES_BACK_S:
                places.put_back(self.box.config, taken[3])
                self._room_taken = NOTHING
            elif id_ != now:
                before = self.things.put_in(entry, id_)
                self._room_taken = NOTHING if room else (lead, now, self.box.mono(), before)
        except (OSError, ValueError):
            return Answer(False, room_book.NOT_SAVED)
        return Answer(True, words.stands(name, room.name if room else ""))

    def _ear_stands(self, entry: str, room: Optional[room_book.Room]) -> Answer:
        """An extra ear stands in this room now. What the walk has learned with it counts only in its own."""
        why = self.extra.stands(self.extra.letter_of(entry), room.id) if room else outpost_book.NEEDS_ROOM
        return Answer(not why, why or words.stands("The ear", room.name))

    def _name_to_say(self, key: str, entry: str) -> str:
        line = self.run.lines.all.get(key) if self.run else None
        device = self.box.known().by_key(entry)
        return self.things.name(entry) or (line.name if line else device.name if device else "It")

    def _room_was_wrong(self, room: Optional[room_book.Room]) -> Answer:
        """The box stood in this room all the time: the room was wrong, and nothing was carried."""
        if hasattr(self, "_do_box_room"):              # J: part S has it, and all below goes
            return self._do_box_room({"id": room.id if room else "", "carried": False})
        before = self.place.room, self.place.room_id
        self.place.room, self.place.room_id = (room.name, room.id) if room else ("", "")
        if not self._keep_place():                     # what is not on the card does not count
            self.place.room, self.place.room_id = before
            return Answer(False, room_book.NOT_SAVED)
        return Answer(True, words.stands("The box", room.name if room else ""))

    def _room_now(self, room: str) -> str:
        """The id under which this room is shown now, "" for a deleted one. Also for a word: a walk of before knew
        its rooms by their names."""
        return self._rooms_book.now(room) if room_book.is_id(room) else self._room_meant(room) if room else ""

    def _room_of_box(self) -> str:
        """The id of the room of the box, "" when nobody has said one, or it was deleted."""
        stand = getattr(self, "stand", None)           # J: part S has it; until then the place does
        room = self._rooms_book.room(stand.in_ if stand else self.place.room_id)
        return room.id if room and room.home == self._rooms_book.here else ""

    def _ears_in_rooms(self, rooms: Collection[str]) -> List[str]:
        """The letters of the extra ears that stand in one of these rooms."""
        return [k for k, e in self.extra.book.items() if self._rooms_book.now(e.room_id) in rooms]

    def _room_meant(self, word: str) -> str:
        """The id of the room that this word of an older file means here, "" when the list does not know it."""
        book = room_book.load(self.box.config)
        home = book.home_of(self.places.net)
        room = book.meant(word, home.id) if home else None
        return room.id if room else ""

    # --- how the box stands to each of them --------------------------------------------------------------------
    def _what_stands(self, run: Optional[Run]) -> Dict[str, List[Stands]]:
        """What stands in which room, with a line and without one; several entries of one device are one. Worked
        out when somebody comes, goes or is put somewhere."""
        lines = [x for x in run.lines.all.values() if x.kind != "light"] if run else []
        of = self.things.stamp, tuple((x.ident, x.kind, x.ring) for x in lines), tuple(self.extra.book)
        if of != self._rooms_stood[0]:
            things, out, one = self.things, {}, {}
            for x in lines:
                if x.kind in ("router", "fixed"):
                    one.setdefault(things.lead(x.ident), []).append(x)
            for same in one.values():
                near = min((x.ring for x in same if x.ring), default=None)
                ear = next(filter(None, (self.extra.letter_of(x.ident) for x in same)), "")
                out.setdefault(things.shown(same[0].ident), []).append(Stands(True, near, ear))
            for x in things.without_line([x.ident for x in lines]):
                out.setdefault(things.shown(x.entry), []).append(Stands(False, None, self.extra.letter_of(x.entry)))
            out.pop("", None)
            self._rooms_stood = of, out
        return self._rooms_stood[1]

    def _keys_in_room(self, run: Run, room: str) -> List[str]:
        """The devices of this room that are heard now, as the page calls them."""
        rows = getattr(self, "rows", None)             # J: part O has it
        here = [x.key for x in run.lines.all.values() if x.kind in ("router", "fixed")
                and self.things.shown(x.ident) == room]
        return list(dict.fromkeys(map(rows.row_of, here) if rows else here))

    def _walked_rooms(self) -> Dict[str, Walked]:
        """What the walk that counts here has shown of each of its rooms, {} without one."""
        facts = self.walk.facts() if hasattr(self.walk, "facts") else {}       # J: part W has it
        return {now: Walked(f.seen, f.apart, getattr(f, "told", None)) for r, f in facts.items()
                if (now := self._room_now(r))}

    def _list_of_rooms(self, run: Optional[Run]) -> List[dict]:
        """``rooms.list``, in the owner's order. Made anew only when something in it is another one."""
        there, walked, box, book = self._what_stands(run), self._walked_rooms(), self._room_of_box(), self._rooms_book
        ears = {book.now(e.room_id): k for k, e in reversed(self.extra.book.items())}
        proof, other = self.walk.rooms.proof, self.walk.moved
        visits = proof.visits if proof else 0
        of = self._rooms_stood[0], walked, box, tuple(ears.items()), other, visits, self._rooms_seen
        if of != self._rooms_listed[0]:
            shown, out = book.shown(), []
            for r in shown:
                stand = there.get(r.id, [])
                near = min((x.ring for x in stand if x.ring), default=None)
                state = states.single(r.id == box) if len(shown) < 2 else states.state(
                    r.name, r.id == box, len(stand), r.id in ears, near, walked.get(r.id), bool(walked), other, visits)
                out.append({"id": r.id, "name": r.name, "things": len(stand), "lines": sum(x.line for x in stand),
                            "box": r.id == box, "ear": ears.get(r.id, ""), "near": near,
                            **states.shown(state, walked.get(r.id) if len(shown) > 1 else None)})
            self._rooms_listed = of, out
        return self._rooms_listed[1]


__all__ = ["RoomOrders", "Stands"]
