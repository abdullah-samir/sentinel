# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar, "which room": the walk with the taps, as the page and the panel use it.

The arithmetic is in ``motion_rooms.py``, the files are in ``motion_walks.py``. Here is what lies between them
and a person who walks through the rooms with a phone in one hand: a tap may reach the box some seconds late, a
tap by mistake is taken back, a scan or a restart of the board only ends the visit, and who has put the phone
away does not go on teaching for hours.

**A walk that does not come to its end is not lost.** The program is started again, the radar is switched off,
the box comes into another network or is carried away: then the walk waits as a *draft* (:class:`Going`), and only
the visit that was going on is missing. Somebody can go on, or finish with what there is.

**What a walk has taught counts for the place of the box in which it was made** (``motion_stands.py`` says which one
that is), for the lines that were watched then, and for as long as the devices arrive as strong as they did on that
day (:meth:`RoomWalk.check`). When one of these is not so, it rests. So does what an extra ear has heard which stands
in another room now, and with it nothing of the others. Only "Forget the walk" deletes anything.

Rooms are meant by their ids (``room_book.py``), as they were written down on the walk. What they are called now, and
which were deleted or joined, says the list (:meth:`RoomWalk.heed`), and nothing is ever examined anew because of it.

Nobody needs any of this: without a walk no room is ever named, and the radar says what it always said.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from core.radio import motion_ear_words as ear_words, motion_walk_words as walk_words, motion_words as words, places
from core.radio.files import number
from core.radio.motion_rooms import (BOX, ROOMS_MIN, SHORT_S, VISITS_MIN, Guess, Level, Proof, Rooms, Spent,
                                     missing)
from core.radio.motion_stands import apart, carried
from core.radio.motion_walks import VERSION, is_id, strengths
from core.radio.places import same_room

LATE_S = 15.0                              # a tap may reach the box so late, and still counts from
#                                            the moment of the touch
QUIET_S, FORGOTTEN_S = 300.0, 1800.0       # no tap for so long: the visit ends, the walk ends
STAYS_S = 120.0                            # ... and of that visit only so much counts
YOUNG_S = 1800.0                           # an interrupted walk that is older cannot go on
OFFER = 30                                 # names that are offered
Ears = Dict[str, Tuple[str, str]]          # letter -> (id, room), as ``motion_ears.Ears.rooms``


class Facts(NamedTuple):
    """What the walk says of one room."""
    seen: Optional[Tuple[int, int]] = None         # seconds in which movement was told, of so many in it
    apart: Optional[Tuple[int, int]] = None        # looks there in which it was the likeliest room, of so many.
    #                                                None: too little was noticed there to learn from
    told: Optional[Tuple[int, int]] = None         # it was the likeliest and that was right, of so many times
    elsewhere: int = 0                     # looks of the walk in other rooms


# --------------------------------------------------------------------------- #
# what is kept of a walk
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class About:
    """Where and with what a walk was made; all but what it has taught."""
    id: str = ""
    net: str = ""
    at: float = 0.0                        # when somebody walked, epoch
    by: str = ""                           # the choice of lines
    box: str = ""                          # the room of the box
    stood: Mapping[str, int] = field(default_factory=dict)         # how strong everybody arrived
    ears: Ears = field(default_factory=dict)                       # the extra ears that took part
    stand: str = ""                        # the place of the box (``motion_stands.py``)
    added: Tuple[str, ...] = ()            # the walks that were added to it
    lost: bool = False                     # an older program has thrown away what one of the ears had heard

    def written(self, rooms: Mapping[str, Any], spent: Sequence[Spent], name: Callable[[str], str]) -> Dict[str, Any]:
        """The file. ``rooms``: as :meth:`Rooms.written` has it."""
        ids = {x[2] for x in rooms["looks"]} | {*rooms["homes"].values(), *rooms["ears"].values(), self.box} | {
            x.room for x in spent}
        return {"v": VERSION, "id": self.id, "net": self.net, "at": round(self.at, 1), "by": self.by, "box": self.box,
                "stood": dict(self.stood), "names": {k: word for k in sorted(filter(None, ids)) if (word := name(k))},
                "stand": self.stand, "added": list(self.added), "spent": [list(x) for x in spent],
                "ears": {k: list(v) for k, v in self.ears.items()}, "lost": self.lost, "rooms": dict(rooms)}

    @classmethod
    def read(cls, said: Mapping[str, Any], id_: str = "") -> "About":
        def word(key: str) -> str:
            return said[key] if isinstance(said.get(key), str) else ""
        added = said.get("added")
        return cls(id_ or word("id"), word("net"), number(said.get("at"), 0.0), word("by"), word("box"),
                   strengths(said.get("stood")), _ears(said.get("ears")), word("stand"),
                   tuple(filter(is_id, added)) if isinstance(added, list) else (), said.get("lost") is True)


@dataclass
class Going:
    """A walk that is not finished: it goes on now, or it waits."""
    about: About
    rooms: Rooms                           # with the walk in it; nothing was learned from it yet
    adds: str = ""                         # the older walk to which it will be added, "" when it begins anew

    def written(self, name: Callable[[str], str]) -> Dict[str, Any]:
        """The file of the draft. Takes its time, so of a copy and beside the engine."""
        rooms, spent, carried = self.rooms.written_walk()
        said = self.about.written(rooms, spent, name)
        names = {**{k: word for k in self.rooms.asked if (word := name(k))}, **said["names"]}
        return {**said, "names": names, "asked": self.rooms.asked, "adds": self.adds, "carried": carried}

    @classmethod
    def read(cls, said: Any) -> Optional["Going"]:
        """None: there is none, or nothing can be made of it."""
        said = said if isinstance(said, dict) else {}
        asked = [x for x in said["asked"] if isinstance(x, str) and x] if isinstance(said.get("asked"), list) else []
        about = About.read(said)
        if not asked or not is_id(about.id):
            return None
        carried = said.get("carried")
        rooms = Rooms.interrupted(said.get("rooms"), asked, _spent(said.get("spent")), [
            x for x in carried if isinstance(x, str)] if isinstance(carried, list) else [])
        return cls(about, rooms, said["adds"] if is_id(said.get("adds")) else "") if any(rooms.visits.values()) else None

    def copy(self, at: Optional[float] = None) -> "Going":
        """For work beside the engine. ``at``: the visit that goes on now ends then; else it is left out."""
        return Going(replace(self.about, ears=dict(self.about.ears)), self.rooms.copy(at), self.adds)

    @property
    def twice(self) -> int:
        """Rooms in which he was often enough."""
        return sum(n >= VISITS_MIN for n in self.rooms.visits.values())


def read(said: Any, id_: str = "") -> Tuple[About, Rooms]:
    """A finished walk from its file, examined. Beside the engine: that takes some tenths of a second."""
    said = said if isinstance(said, dict) else {}
    rooms = Rooms(said.get("rooms"))
    rooms.spent = _spent(said.get("spent"))
    return (About.read(said, id_) if rooms.taught else About(id_)), rooms


def finished(going: Going, older: Optional[Tuple[About, Rooms]], name: Callable[[str], str] = str,
             now: Callable[[str], str] = str) -> Optional[Dict[str, Any]]:
    """The file of a walk that is over: what it has taught joins what an ``older`` one had (a copy of it). It takes
    what there is; None when that is too little. Beside the engine, too. ``now``: what became of a room."""
    before, rooms = older or (About(), Rooms())
    ears = going.about.ears
    rooms.rest |= {k for k, (id_, room) in before.ears.items()
                   if k in ears and (ears[k][0], now(ears[k][1])) != (id_, now(room))}
    gone = rooms.rest
    rooms.join(going.rooms)
    if rooms.end(0.0, going.about.at, whatever=True):
        return None
    about = replace(going.about, id=before.id or going.about.id, stood={**before.stood, **going.about.stood},
                    ears={**{k: v for k, v in before.ears.items() if k not in gone}, **ears},
                    added=(*before.added, going.about.id) if before.id else ())
    return about.written(rooms.written(), rooms.spent, name)


# --------------------------------------------------------------------------- #
# the walk of the place where the box stands, and the one that goes on
# --------------------------------------------------------------------------- #
class Words:
    """Rooms that are meant by their words, as long as nobody has given a list."""
    here = ""

    def home(self, id_: str) -> str:
        return ""

    def home_of(self, net: str) -> None:
        return None

    def now(self, id_: str) -> str:
        return id_

    def name(self, id_: str, then: str = "") -> str:
        return id_ or then

    def shown(self) -> list:
        return []


class RoomWalk:
    """The rooms of one place, and the walk through them. Times are steady seconds. ``stored``: the file of a finished
    walk. ``run``: see :class:`Rooms`."""

    def __init__(self, stored: Any = None, run: Any = None) -> None:
        self._run = run
        self.about, self._learned = About(), Rooms()
        self.going: Optional[Going] = None
        self.draft: Optional[Going] = None             # a walk that was interrupted
        self.loads = ""                    # the walk that belongs here is being fetched, by its id
        self.missed = ""                   # the room of the last visit in which too little moved
        self.gave_up = False               # the last walk ended by itself, without a result
        self._fits: Optional[bool] = None  # do all arrive as strong as on the walk? None: not known yet
        self._sure = False                 # ... and most of them were heard
        self._now: Ears = {}               # the extra ears that there are now
        self.list: Any = Words()           # ``room_book.Book``, as it was heeded last
        self._heeded: Any = None           # the rooms of the model for which it was asked
        self._done = False                 # all is made that what was learned needs
        self._tapped = 0.0                 # when something was tapped last
        self._waits = False                # paused since then
        self._made: Dict[str, Tuple[Any, Any]] = {}            # what is shown, and what it was made of
        self.take(*read(stored))

    # --- what belongs here ------------------------------------------------------------------
    def take(self, about: About, rooms: Optional[Rooms] = None) -> None:
        """This walk belongs to the place where the box stands. Without ``rooms`` there is none."""
        self.about, self._learned, self.loads = about, rooms or Rooms(), ""
        self._learned.run, self._fits, self._sure = self._run, None, False
        self.heed(self.list)
        self.follow(self._now)

    @property
    def id(self) -> str:
        return self.about.id

    @property
    def rooms(self) -> Rooms:
        """Of the walk that goes on, else what was learned here."""
        return self.going.rooms if self.going else self._learned

    @property
    def by(self) -> str:
        return (self.going or self).about.by

    @property
    def devices(self) -> FrozenSet[str]:
        """Those whose lines have taught something here, by ``Line.ident``, whether they are heard now or not."""
        return self._learned.devices

    @property
    def taught(self) -> bool:
        return self._learned.taught

    @property
    def walking(self) -> bool:
        return self.going is not None

    @property
    def busy(self) -> bool:
        """Is that being fetched or made anew on which every answer depends? "One moment.\""""
        return not self.walking and (bool(self.loads) or self._learned.busy)

    @property
    def here(self) -> bool:
        """Does what was learned count now? From the first second on, until the strengths say something else."""
        return self.taught and self._fits is not False and not self.busy

    @property
    def fits(self) -> bool:
        return self._fits is not False

    @property
    def certain(self) -> bool:
        """Were most of them heard, and as strong as on the walk? Then nobody has to compare any more."""
        return self._sure

    @property
    def temper(self) -> float:
        """T of the examination that counts in this second (``motion_lit.py``)."""
        return self._learned.temper

    def heed(self, list_: Any) -> None:
        """The list of rooms. When it is another one, only what is said changes."""
        rooms = self._learned.rooms
        if list_ is self.list and rooms is self._heeded:
            return
        self.list, self._heeded, self._done = list_, rooms, False
        into = {id_: self._today(id_) for id_ in rooms}
        if into != self._learned.into:
            self._learned.into = into

    def _today(self, room: str) -> str:
        """Which room of the home of now this is, "" when it was deleted. Rooms of another home are never shown."""
        now = self.list.now(room)
        return now if self.list.home(now) == self.list.here else ""

    def check(self, now: Mapping[str, int], lead: Callable[[str], str] = str) -> None:
        """Every second, until it is certain: does everybody arrive (``now``) as strong as on the walk? What does not
        fit may fit later, when more of them are heard or somebody has put something back. ``lead``: the first entry of
        a device, because several entries of one are one witness."""
        stood = self.about.stood
        elsewhere = None if self._sure else carried(stood, now, lead)
        if elsewhere is not None:
            self._fits = not elsewhere
            self._sure = self._fits and 2 * len(apart(stood, now, lead)) >= len(set(map(lead, stood)))

    def follow(self, now: Ears) -> None:
        """Which extra ears there are now. An ear is itself only in the room of the walk: elsewhere what it has heard
        there rests, and so it does when the ear is gone."""
        self._now, self._done = now, False
        self._learned.rest = frozenset(self._moved(self.about.ears))
        for letter in self._moved(self.going.about.ears) if self.going else ():
            del self.going.about.ears[letter]          # it begins anew where it stands now
            self.going.rooms.ear_moved(letter)

    def _moved(self, ears: Ears) -> List[str]:
        return [k for k, (id_, room) in ears.items() if k not in self._now or self._now[k][0] != id_
                or self._same(self._now[k][1]) != self._same(room)]

    def _same(self, room: str) -> str:
        return same_room(self.list.now(room))

    def _name(self, room: str) -> str:
        return self.list.name(room)

    # --- once a second --------------------------------------------------------------------
    def second(self, at: float, moves: bool, lines: Mapping[str, Level], rooms: Mapping[str, str],
               box: str, carried: Sequence[str] = ()) -> None:
        """``rooms``: line -> room of its device; ``box``: the room of the box, both as they were written down;
        ``carried``: who is carried about now, by ``Line.ident``."""
        now = {**({BOX: box} if box else {}), **{k: room for k, (_, room) in self._now.items()}}
        if self.going:
            self.going.about.ears.update({x.ear: self._now[x.ear] for x in lines.values() if x.ear in self._now})
            if not self._waits and at - self._tapped > QUIET_S:
                self.pause(self._tapped + STAYS_S)
            self.rooms.ears = now
            self.rooms.carry(carried)
            self.rooms.second(at, moves, lines, rooms)
        elif self.taught and self.fits:
            self._learned.ears = {**now, **{k: room for k, (_, room) in self.about.ears.items()}}
            self._learned.second(at, moves, lines, rooms)
            self._done = False

    def look(self) -> None:
        """Once a second, on or off: is there still something to be made? Costs nothing as long as there is not."""
        if self._done or self.going:
            return
        self.heed(self.list)               # the model may have other rooms than a second ago
        self._done = not self.taught or self._learned.look()

    def left_alone(self, at: float) -> bool:
        """Has nobody tapped anything for so long that the walk is over?"""
        return self.walking and at - self._tapped > FORGOTTEN_S

    def guess(self, by: str) -> Optional[Guess]:
        """The room, when it may be named. ``by``: the lines that are watched now."""
        return self._learned.now if self.speaks(by) else None

    def speaks(self, by: str) -> bool:
        """Has a walk shown that rooms can be told apart here, with these lines?"""
        proof = self.result
        return self.here and not self.walking and by == self.about.by and proof is not None \
            and proof.limit is not None

    # --- the walk --------------------------------------------------------------------------
    def begin(self, names: Sequence[Any], at: float, by: str, about: About = About()) -> str:
        """"", or why not. What was learned before stays and is added to, when it counts here. ``by``: the lines that are
        watched now."""
        rooms = Rooms()
        why = rooms.walk([n for n in names if isinstance(n, str)], at)
        if why:
            return why
        self._goes(Going(replace(about, by=by), rooms, self.adds_to(by)), at)
        return ""

    def adds_to(self, by: str) -> str:
        """The walk to which another one that is made here with these lines will be added, "" when it begins anew."""
        return self.id if self.taught and self.fits and by == self.about.by else ""

    def go_on(self, at: float) -> bool:
        """The walk that was interrupted goes on. False: there is none."""
        if self.draft is None or self.walking:
            return False
        self._goes(self.draft, at)
        return True

    def _goes(self, going: Going, at: float) -> None:
        going.about = replace(going.about, ears=dict(going.about.ears))
        self.going, self.draft = going, None
        self._tapped, self._waits = at, False
        self.missed, self.gave_up = "", False

    def enter(self, room: Any, at: float, late: float = 0.0) -> bool:
        """He goes into this room. ``late``: so many seconds ago he has tapped it."""
        if not self.going or not isinstance(room, str):
            return False
        rooms = self.rooms
        left, before = rooms.room, rooms.visits
        when = max(at - min(LATE_S, max(0.0, late)), self._tapped)
        if not rooms.enter(room, when):
            return False
        if left and left != rooms.room:
            same = rooms.visits.get(left) == before.get(left)
            self.missed = left if same and when - self._tapped >= SHORT_S else ""
        self._tapped, self._waits = when, False
        return True

    def back(self, at: float) -> bool:
        """The last tap was a mistake."""
        if not self.going or not self.rooms.take_back(at):
            return False
        self._tapped, self._waits, self.missed = at, False, ""
        return True

    def pause(self, at: float) -> None:
        """The visit ends here; a tap goes on. Also said again and again, while a scan runs."""
        if self.going and self.rooms.room:
            self.rooms.pause(at)
            self._waits = True

    def missing(self, at: float) -> str:
        """What the walk still needs before it can be examined, "" for nothing."""
        return missing(self.rooms.copy(at).visits, self._name) if self.going else words.NO_WALK

    def ended(self, at: float, when: float, stood: Mapping[str, int]) -> Going:
        """The walk is over, and here it is for :func:`finished`. ``when``: the time of day; ``stood``: how strong all
        arrive."""
        going, self.going = self.going.copy(at), None
        going.about = replace(going.about, at=when, stood={**going.about.stood, **stood})
        self.missed, self.gave_up = "", False
        return going

    def finish(self, at: float, when: float, stood: Mapping[str, int]) -> str:
        """All of it at once, for whoever has no files: "" when the walk is over and examined, else what is missing."""
        why = self.missing(at)
        if not why:
            going = self.ended(at, when, stood)
            self.take(*read(finished(going, self.older(going), self._name)))
        return why

    def older(self, going: Going) -> Optional[Tuple[About, Rooms]]:
        """A copy of what was learned here, when this walk adds to it."""
        return (self.about, self._learned.copy()) if going.adds and going.adds == self.id and self.taught else None

    def stop(self, gave_up: bool = False) -> None:
        """The walk ends in the middle. What there is of it waits, without the visit that was going on."""
        if not self.going:
            return
        going, self.going = self.going.copy(), None
        self.draft = going if any(going.rooms.visits.values()) else None
        self.missed, self.gave_up = "", gave_up

    def drop(self) -> None:
        """Somebody wants nothing of it."""
        self.going = self.draft = None
        self.missed, self.gave_up = "", False

    @property
    def enough(self) -> bool:
        """Is there something to examine? The visit that goes on now is not counted yet."""
        many = [n for n in self.rooms.visits.values() if n] if self.going else []
        return sum(n >= VISITS_MIN for n in many) >= ROOMS_MIN and min(many) >= VISITS_MIN

    # --- what it has shown -----------------------------------------------------------------
    def _once(self, what: str, of: Tuple[Any, ...], make: Callable[[], Any]) -> Any:
        """What is shown is made once for each change, not every second."""
        had = self._made.get(what)
        if had is None or len(had[0]) != len(of) or any(a is not b for a, b in zip(had[0], of)):
            had = self._made[what] = of, make()
        return had[1]

    @property
    def result(self) -> Optional[Proof]:
        """The examination for the rooms as they are now: without the deleted ones, joined ones as one."""
        proof, into = self._learned.proof, self._learned.into
        return None if proof is None else self._once("result", (proof, into), lambda: proof.said_as(into))

    def facts(self) -> Dict[str, Facts]:
        """What the walk that counts here says of each room, by its id of now. {}: there is none."""
        if not self.here:
            return {}
        return self._once("facts", (self.result, self._learned.into, self._learned.spent), self._facts)

    def _facts(self) -> Dict[str, Facts]:
        into, seen = self._learned.into, {}
        for x in self._learned.spent:
            room = into.get(x.room, x.room)
            told, of = seen.get(room, (0, 0))
            seen[room] = told + x.told, of + x.seconds
        proof = self.result
        by_room, told = (proof.by_room, proof.told) if proof else ({}, {})
        return {room: Facts(seen.get(room), by_room.get(room), told.get(room, (0, 0))[::-1] if room in by_room else None,
                            proof.of - by_room.get(room, (0, 0))[1] if proof else 0)
                for room in sorted({*seen, *by_room}) if room}

    def shown(self, by: str = "", paused: bool = False) -> Dict[str, Any]:
        """The walk's own fields of ``rooms`` in the view, but for the draft. ``by``: the lines that are watched now, None:
        the radar is off."""
        return {"busy": self.busy, "say": self._say(by), "gave_up": self.gave_up, "walk": self._walk(paused),
                "proof": None if self.walking else self._once(
                    "proof", (self.result, self.about, self.list), self._proof)}

    def _say(self, by: Optional[str]) -> str:
        """Why no room is named although somebody has walked here, or that an ear does not take part."""
        if self.walking or not self.taught or self.busy:
            return ""
        if not self.fits:
            return walk_words.CHANGED
        if by is not None and by != self.about.by:
            return words.WALK_OTHER_LINES
        gone = self._moved(self.about.ears)
        away = [self._name(self.about.ears[k][1]) for k in gone if k in self._now
                and self._now[k][0] == self.about.ears[k][0]]
        new = [self._name(room) for k, (_, room) in self._now.items() if k not in self.about.ears or k in gone and
               self._now[k][0] != self.about.ears[k][0]]
        return ear_words.EAR_GONE if self.about.lost else walk_words.ear_away(away) if away else \
            walk_words.EAR_FORGOTTEN if gone and not new else ear_words.new_since_walk(new) if new else ""

    def visits(self, going: Going) -> List[Dict[str, Any]]:
        """Every room of a walk and how often he was there; a deleted one is not shown."""
        out: Dict[str, int] = {}
        for id_, n in going.rooms.visits.items():
            if now := self._today(id_):
                out[now] = out.get(now, 0) + n
        return [{"id": id_, "name": self._name(id_), "n": n} for id_, n in out.items()]

    def _walk(self, paused: bool) -> Optional[Dict[str, Any]]:
        if not self.going:
            return None
        here = self.list.now(self.rooms.room) if self.rooms.room else ""
        return {"rooms": self.visits(self.going), "in": here, "back": bool(here), "done": self.enough,
                "say": words.walk(self._name(here) if here else "", self._waits, paused, self.enough,
                                  self._name(self.missed) if self.missed else "")}

    def _proof(self) -> Optional[Dict[str, Any]]:
        proof = self.result
        if proof is None or len(proof.by_room) < ROOMS_MIN:
            return None
        order = {r.id: n for n, r in enumerate(self.list.shown())}
        always, alone = self._name(proof.always_room), proof.alone
        said, follows = words.proved(replace(proof, always_room=always))
        if alone is not None:              # ears took part: were they worth it?
            said += " " + ear_words.without(alone.right, alone.of, proof.right)
            follows = follows if proof.limit is not None else ear_words.NOT_WITH_THEM
        return {"ok": proof.limit is not None, "say": said, "then": follows, "sure": words.when_sure(proof),
                "short": words.proved_short(proof) + (
                    "" if alone is None else ear_words.short_without(alone.right, alone.of)),
                "right": proof.right, "of": proof.of, "at": self.about.at,
                "always": {"id": proof.always_room, "name": always, "right": proof.always},
                "rooms": [{"id": room, "name": self._name(room), "right": right, "of": of} for room, (right, of) in
                          sorted(proof.by_room.items(), key=lambda x: order.get(x[0], len(order)))]}

    # --- as long as part R is not joined: its fields, as they were -------------------------------------
    def rest(self, _net: str) -> Dict[str, Any]:
        return {}

    def view(self, box: str, stand: Mapping[str, str], used: Sequence[str], by: str, moves: bool, _paused: bool,
             _can: bool, _net: str = "") -> Dict[str, Any]:
        """``stand``: key of a line -> room, for each device that stands somewhere; ``used``: rooms
        that the owner has named anywhere."""
        guess = self.guess(by) if moves else None
        room = self._name(guess.room) if guess else ""
        shown = replace(guess, room=room, second=self._name(guess.second) if guess.second else "") if guess else None
        proof = self.result
        return {"box": box, "offer": offered(stand, box, [*(map(self._name, proof.by_room) if proof else ()), *used]),
                "given": sum(map(bool, stand.values())),
                "now": {"room": room, "second": words.close(shown),
                        "keys": [k for k, r in stand.items() if same_room(r) == same_room(room)]}
                if guess else None,
                "unsure": moves and guess is None and self.speaks(by)}


def offered(stand: Mapping[str, str], box: str, used: Sequence[str]) -> List[str]:
    """Names of rooms for somebody who chooses: those with devices first, the ones with most of them
    in front, then the owner's other ones, then the ready words."""
    rooms = [r for r in stand.values() if r]
    most = sorted(dict.fromkeys(rooms), key=lambda r: -rooms.count(r))
    out: Dict[str, str] = {}
    for name in (*most, box, *used, *places.ROOMS):
        if name:
            out.setdefault(same_room(name), name)
    return list(out.values())[:OFFER]


def _ears(said: Any) -> Ears:
    return {str(k): (str(v[0]), str(v[1])) for k, v in said.items()
            if isinstance(v, list) and len(v) == 2} if isinstance(said, dict) else {}


def _spent(said: Any) -> List[Spent]:
    """[[1, "r0c4d1e", 45, 38]]: whatever the file held."""
    return [Spent(*x) for x in said if isinstance(x, list) and len(x) == 4 and isinstance(x[1], str) and x[1]
            and all(type(n) is int and 0 <= n < 1_000_000 for n in (x[0], x[2], x[3])) and x[3] <= x[2]] \
        if isinstance(said, list) else []


def seconds_ago(value: Any) -> float:
    """What a page says of how long ago it was touched; 0 when that makes no sense."""
    return min(LATE_S, max(0.0, number(value, 0.0)))


__all__ = ["About", "Facts", "Going", "RoomWalk", "YOUNG_S", "finished", "offered", "read", "seconds_ago"]
