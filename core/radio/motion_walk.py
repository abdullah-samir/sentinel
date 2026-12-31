# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar, "which room": the walk with the taps, as the page and the panel use it.

The arithmetic is in ``motion_rooms.py``. Here is what lies between it and a person who walks through
the rooms with a phone in one hand: a tap may reach the box some seconds late, a tap by mistake is
taken back, a scan or a restart of the board only ends the visit, and who has put the phone away does
not go on teaching for hours.

It also keeps what a walk was worth. The examples count for the place in which they were made, and
for the lines that were watched then. After a new start they wait until the devices arrive as strong
as they did on the walk; when they do not, the box was moved, and the examples go. In another network
nobody uses them. A walk that is given up leaves everything as it was before. An extra ear that was
moved or forgotten since then takes only its own examples along; one that came later waits for the
next walk.

Nobody needs any of this: without a walk no room is ever named, and the radar says what it always said.
"""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from core.radio import motion_ear_words as ear_words, motion_words as words, places
from core.radio.files import number
from core.radio.motion_map import MOVED_DB
from core.radio.motion_rooms import BOX, VISITS_MIN, Guess, Level, Proof, Rooms
from core.radio.places import same_room

FILE = "motion-rooms"                      # for box.load and box.store
LATE_S = 15.0                              # a tap may reach the box so late, and still counts from
#                                            the moment of the touch
QUIET_S, FORGOTTEN_S = 300.0, 1800.0       # no tap for so long: the visit ends, the walk ends
STAYS_S = 120.0                            # ... and of that visit only so much counts
SHORT_S = 8.0                              # who was so long in a room expects that it counted
OFFER = 30                                 # names that are offered
Ears = Dict[str, Tuple[str, str]]          # letter -> (id, room), as ``motion_ears.Ears.rooms``


class RoomWalk:
    """The rooms of one place, and the walk through them. Times are steady seconds."""

    def __init__(self, stored: Any = None) -> None:
        said = stored if isinstance(stored, dict) else {}
        self.rooms = Rooms(said.get("rooms"))
        self.net = said["net"] if isinstance(said.get("net"), str) else ""
        self.by = said["by"] if isinstance(said.get("by"), str) else ""      # the choice of lines
        table = said.get("strengths")
        self.strengths: Dict[str, int] = {
            k: v for k, v in table.items() if type(v) is int and -127 <= v < 0} \
            if isinstance(table, dict) else {}
        self._net = ""                     # where the box is now, as far as anybody has said
        self.here: Optional[bool] = None   # does the box stand where it stood? None: not known yet
        self.moved = False                 # it does not, and nobody has walked since
        self.missed = ""                   # the room of the last visit in which too little moved
        self.gave_up = False               # the last walk ended by itself, without a result
        self.ears = _ears(said.get("ears"))            # the extra ears that took part
        self.lost = said.get("lost") is True           # one of them is gone, or stands elsewhere
        self._now: Ears = {}                           # those that there are now
        self._before: Optional[tuple] = None           # what a new walk replaces
        self._tapped = 0.0                 # when something was tapped last
        self._waits = False                # paused since then

    def written(self) -> Dict[str, Any]:
        said = self.rooms.written()
        ears = {"ears": {k: list(v) for k, v in self.ears.items()}, "lost": self.lost} \
            if self.ears or self.lost else {}
        return {"net": self.net, "by": self.by, "strengths": self.strengths, "rooms": said, **ears} \
            if said else {}

    # --- does it still count here? ------------------------------------------------------
    @property
    def taught(self) -> bool:
        return self.rooms.taught

    @property
    def walking(self) -> bool:
        return self.rooms.walking

    @property
    def box_room(self) -> str:
        """Where the box stood on the walk."""
        return self.rooms.ears.get(BOX, "")

    def elsewhere(self) -> None:
        """The box may stand somewhere else: nothing is said until :meth:`check` knows better. A walk
        goes on: the Wi-Fi of the box may only have fallen for a moment."""
        self.here = None

    def check(self, net: str, strengths: Mapping[str, int]) -> str:
        """Once a second. "same" or "moved" when that has just turned out, else ""."""
        self._net = net or self._net
        if self.here is not None or not self.taught or self.walking or self._other(net):
            return ""
        both = [abs(v - strengths[k]) for k, v in self.strengths.items() if k in strengths]
        if len(both) < min(2, max(1, len(self.strengths))):
            return ""                      # not enough of them are heard yet
        if 2 * sum(d >= MOVED_DB for d in both) >= len(both):
            self.forget(moved=True)
            return "moved"
        self.here = True
        return "same"

    def _other(self, net: str) -> bool:
        """Was the walk made in another network?"""
        return bool(net and self.net) and net != self.net

    def box_moved(self) -> bool:
        """The box stands somewhere else now. What was learned here goes, that of another network
        stays. Was there something?"""
        walked = self.walking
        self.stop()
        if self.taught and self._other(self._net):
            self.moved = walked
            return False
        there = self.taught
        self.forget()
        self.moved = there or walked
        return there

    def forget(self, moved: bool = False) -> None:
        """``moved``: the box stands somewhere else now; else somebody wants it."""
        self.moved = moved and (self.taught or self.walking)
        self._before = None
        self.rooms.forget()
        self.strengths, self.here = {}, None
        self.ears, self.lost = {}, False
        self.missed, self.gave_up = "", False

    def follow(self, now: Ears) -> bool:
        """Which extra ears there are now. An ear is itself only in the room of the walk: when it
        is gone or was moved, its examples count no more. True when that has just turned out."""
        self._now = now
        gone = [k for k, (id_, room) in self.ears.items() if k not in now or now[k][0] != id_
                or same_room(now[k][1]) != same_room(room)]
        for letter in gone:
            del self.ears[letter]
            self.rooms.ear_moved(letter)
        self.lost = self.lost or bool(gone)
        return bool(gone)

    # --- once a second --------------------------------------------------------------------
    def second(self, at: float, moves: bool, lines: Mapping[str, Level], rooms: Mapping[str, str],
               box: str, carried: Sequence[str] = ()) -> None:
        """``rooms``: line -> room of its device; ``box``: the room of the box; ``carried``: who is
        carried about now, by ``Line.ident``."""
        if self.taught and not self.walking and not self.here:
            return                         # what it knows is of another place, perhaps
        self.rooms.ears = {**({BOX: box} if box else {}), **{k: r for k, (_, r) in self._now.items()}}
        if self.walking:
            self.ears.update({x.ear: self._now[x.ear] for x in lines.values() if x.ear in self._now})
        if self.walking and not self._waits and at - self._tapped > QUIET_S:
            self.pause(self._tapped + STAYS_S)
        self.rooms.carry(carried)
        self.rooms.second(at, moves, lines, rooms)

    def left_alone(self, at: float) -> bool:
        """Has nobody tapped anything for so long that the walk is over?"""
        return self.walking and at - self._tapped > FORGOTTEN_S

    def guess(self, by: str) -> Optional[Guess]:
        """The room, when it may be named. ``by``: the lines that are watched now."""
        return self.rooms.now if self.speaks(by) else None

    def speaks(self, by: str) -> bool:
        """Has a walk shown that rooms can be told apart here, with these lines?"""
        proof = self.rooms.proof
        return bool(self.here) and not self.walking and by == self.by \
            and proof is not None and proof.limit is not None

    # --- the walk --------------------------------------------------------------------------
    def begin(self, names: Sequence[Any], at: float, by: str) -> str:
        """"", or why not. What was learned before stays and is added to, when it counts here."""
        self.stop()
        rooms = self.rooms
        if self.taught and not (self.here and by == self.by):
            rooms = Rooms()
        why = rooms.walk([n for n in names if isinstance(n, str)], at)
        if why:
            return why
        self._before = self.rooms, self.by, self.strengths, dict(self.ears), self.lost
        if rooms is not self.rooms:
            self.ears = {}
        self.rooms, self.by, self.lost = rooms, by, False
        self._tapped, self._waits = at, False
        self.missed, self.gave_up = "", False
        return ""

    def enter(self, room: Any, at: float, late: float = 0.0) -> bool:
        """He goes into this room. ``late``: so many seconds ago he has tapped it."""
        left, before = self.rooms.room, self.rooms.visits
        when = max(at - min(LATE_S, max(0.0, late)), self._tapped)
        if not isinstance(room, str) or not self.rooms.enter(room, when):
            return False
        if left and left != self.rooms.room:
            same = self.rooms.visits.get(left) == before.get(left)
            self.missed = left if same and when - self._tapped >= SHORT_S else ""
        self._tapped, self._waits = when, False
        return True

    def back(self, at: float) -> bool:
        """The last tap was a mistake."""
        if not self.rooms.take_back(at):
            return False
        self._tapped, self._waits, self.missed = at, False, ""
        return True

    def pause(self, at: float) -> None:
        """The visit ends here; a tap goes on. Also said again and again, while a scan runs."""
        if self.walking and self.rooms.room:
            self.rooms.pause(at)
            self._waits = True

    def finish(self, at: float, when: float, net: str, strengths: Mapping[str, int]) -> str:
        """"" when the walk is over and examined, else what is missing."""
        why = self.rooms.finish(at, when)
        if not why:
            self._before, self.net, self.strengths = None, net, dict(strengths)
            self.here, self.moved, self.missed = True, False, ""
        return why

    def stop(self, gave_up: bool = False) -> None:
        """Given up: all is as it was before the walk."""
        if not self.walking:
            return
        self.rooms.cancel()
        if self._before is not None:
            self.rooms, self.by, self.strengths, self.ears, self.lost = self._before
        self._before, self.missed, self.gave_up = None, "", gave_up

    @property
    def enough(self) -> bool:
        """Is there something to examine? The visit that goes on now is not counted yet."""
        many = [n for room, n in self.rooms.visits.items() if n]
        return sum(n >= VISITS_MIN for n in many) >= 2 and min(many) >= VISITS_MIN

    # --- shown -----------------------------------------------------------------------------
    def rest(self, net: str) -> Dict[str, Any]:
        """While the radar is off: only what the walk has shown."""
        return {"proof": None if self.walking or not self.taught or self._other(net) else
                _proof(self.rooms.proof)}

    def view(self, box: str, stand: Mapping[str, str], used: Sequence[str], by: str, moves: bool,
             paused: bool, can: bool, net: str = "") -> Dict[str, Any]:
        """``stand``: key of a line -> room, for each device that stands somewhere; ``used``: rooms
        that the owner has named anywhere; ``can``: are there enough lines for a walk at all?"""
        guess = self.guess(by) if moves else None
        room = guess.room if guess else ""
        return {"box": box, "offer": offered(stand, box, [*self._walked(), *used]),
                "given": sum(map(bool, stand.values())),
                "say": self._say(by, can, net), **self.rest(net),
                "now": {"room": room, "second": words.close(guess),
                        "keys": [k for k, r in stand.items() if same_room(r) == same_room(room)]}
                if guess else None,
                "unsure": moves and guess is None and self.speaks(by),
                "gave_up": self.gave_up, "walk": self._walk(paused)}

    def _walked(self) -> List[str]:
        """The rooms of the walks so far."""
        return list(self.rooms.proof.by_room) if self.rooms.proof else []

    def _say(self, by: str, can: bool, net: str) -> str:
        """The one line about it: an invitation, or why no room is named although somebody walked."""
        if self.walking:
            return ""
        if self.taught and self.here:
            return words.WALK_OTHER_LINES if by != self.by else self._say_ears()
        if self.taught and not self._other(net):
            return ""                      # it finds out by itself whether the box stands there
        return words.WALK_MOVED if self.moved else words.WALK_INVITE if can else ""

    def _say_ears(self) -> str:
        new = [room for k, (_, room) in self._now.items() if k not in self.ears]
        return ear_words.EAR_GONE if self.lost else ear_words.new_since_walk(new) if new else ""

    def _walk(self, paused: bool) -> Optional[Dict[str, Any]]:
        if not self.walking:
            return None
        visits, here = self.rooms.visits, self.rooms.room
        return {"rooms": [[r, visits.get(r, 0)] for r in self.rooms.asked], "in": here,
                "back": bool(here), "done": self.enough,
                "say": words.walk(here, self._waits, paused, self.enough, self.missed)}


def _proof(proof: Optional[Proof]) -> Optional[Dict[str, Any]]:
    if proof is None:
        return None
    said, follows = words.proved(proof)
    alone = proof.alone
    if alone is not None:                  # ears took part: were they worth it?
        said += " " + ear_words.without(alone.right, alone.of, proof.right)
        follows = follows if proof.limit is not None else ear_words.NOT_WITH_THEM
    return {"ok": proof.limit is not None, "say": said, "then": follows,
            "sure": words.when_sure(proof), "short": words.proved_short(proof) + (
                "" if alone is None else ear_words.short_without(alone.right, alone.of)),
            "rooms": [[room, right, of] for room, (right, of) in proof.by_room.items()]}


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


def seconds_ago(value: Any) -> float:
    """What a page says of how long ago it was touched; 0 when that makes no sense."""
    return min(LATE_S, max(0.0, number(value, 0.0)))


class Homes:
    """In which room each device stands. It is the place that is written down on Assets, in "Find
    it" or here, so all of them say the same."""

    def __init__(self, box: Any) -> None:
        self._box, self._stamp, self._said = box, None, {}
        self._rooms: Dict[str, str] = {}               # device key -> room

    def look(self) -> None:
        """Every few seconds: somebody may have written another place meanwhile."""
        try:
            said = places.path(self._box.config).stat()
            stamp = said.st_mtime_ns, said.st_size, said.st_ino
        except OSError:
            stamp = ()
        if stamp != self._stamp:
            self._stamp, self._said = stamp, places.places(self._box.config)
            spelt: Dict[str, str] = {}     # one spelling for each room, the newest
            for v in sorted(self._said.values(), key=lambda v: -v["at"]):
                spelt.setdefault(same_room(places.room_of(v["place"])), places.room_of(v["place"]))
            self._rooms = {k: spelt[same_room(places.room_of(v["place"]))]
                           for k, v in self._said.items()}

    def _key(self, ident: str) -> str:
        """Under which key the list of places has this ``Line.ident``. An access point has an address
        for each band, and only one of them is in the scans."""
        book = self._box.known()
        d = book.by_key(ident) or book.by_mac(ident)
        return d.key if d else ident.lower()

    def of(self, ident: str) -> str:
        return self._rooms.get(self._key(ident)) or self._rooms.get(ident.lower(), "")

    def put(self, ident: str, room: str) -> None:
        """"" forgets it. The spot ("on a shelf") stays while the room does. OSError and ValueError as
        in ``places.set_place``."""
        if places.room_of(room) and same_room(self.of(ident)) == same_room(places.room_of(room)):
            return
        key = self._key(ident)
        if key != ident.lower() and ident.lower() in self._said:       # from before it was scanned
            places.set_place(self._box.config, ident, "")
        places.set_place(self._box.config, key, room, self._box.now())
        self._stamp = None
        self.look()

    def used(self) -> List[str]:
        """The owner's own words, the newest first."""
        return list(dict.fromkeys(filter(None, map(places.room_of,
                                                   places.used(self._said, OFFER)))))


__all__ = ["FILE", "Homes", "RoomWalk", "offered", "seconds_ago"]
