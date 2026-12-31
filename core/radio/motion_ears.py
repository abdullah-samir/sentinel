# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: its extra ears, small boards of the owner in other rooms.

``outposts.py`` talks to them, ``outpost_kit.py`` sets one up. Here is decided what the radar does
with them: whom they listen to, when they rest, whose line a wave belongs to, and what the page says.

They listen to devices of the own network that stand somewhere, to its access points and to each
other. Never to a phone and never to a stranger. They rest whenever the radar is off, or paused for
a scan or because somebody carries the box. When only the box's own board is missing they go on, and
the radar with them.

The owner of no ear notices nothing: there is no thread, no port, and nothing below is asked.
"""
from __future__ import annotations

from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

from core import device_names
from core.oui import mac_key
from core.radio import motion_ear_words as words, outpost_book as book_
from core.radio.known import Device
from core.radio.motion_lines import EDGE, Line, Lines
from core.radio.motion_sure import NO_FIVE, NO_LINE, NO_PERCENT
from core.radio.motion_walk import offered
from core.radio.outpost_kit import SOCKET, Kit, Updates, judged
from core.radio.outposts import Ear, Heard, Outposts
from core.radio.parts import Answer
from core.radio.places import room_of

WHO_S = 1.0                                # between two looks at the book and at who is around
LATELY_S = 5.0                             # ears that brought nothing for so long do not hear
JUDGE_S = 60.0                             # so long they listen before a place is called good or not
HERE_S = 10.0                              # a device that was heard so lately is there
HEARS = 1 / 6                              # waves a second: a device that an ear hears at all
MOST = 400                                 # on their list; the numbers go on, up to 65,535
QUIET = ("off", "there", "failed")         # steps in which no board is being set up

Told = Dict[int, Tuple[str, bool]]         # number -> (address, is it an access point?)


class Ears:
    """One for the whole life of the radar, also while it is off. ``out`` and ``path`` (the way to the
    helper that writes a board) are for tests."""

    def __init__(self, box: Any, out: Optional[Outposts] = None, path: str = SOCKET) -> None:
        self._box = box
        self.out = out or Outposts(box.config, box.mono, box.now)
        self.kit = Kit(box.config, self.out, mono=box.mono, path=path)
        self._updates = Updates(self.out, mono=box.mono)
        box.tap(self.kit.sensor_said)
        self._mark: Any = ()                                   # of the book as it was read
        self.book: Dict[str, book_.Ear] = {}                   # by letter
        self.names: Dict[str, str] = {}                        # hardware address -> what it is called
        self._numbers: Dict[str, int] = {}                     # address -> its number, for good
        self._who: Optional[Told] = None                       # what the ears were told
        self._beams: Dict[str, List[int]] = {}
        self._next = self._chosen = self._heard = -1e9
        self._since = 0.0                                      # they listen since then
        self._now, self._alone = "", []                        # the rooms of those that alone tell
        #                                                        what is said now
        self.look()

    # --- which ears there are -----------------------------------------------------------------
    def look(self) -> None:
        """Once a second: somebody may have added one, moved it or forgotten it."""
        mono = self._box.mono()
        if mono < self._next:
            return
        self._next, mark = mono + WHO_S, book_.mark(self._box.config)
        if mark == self._mark:
            return
        self._mark = mark
        self.book = {e.letter: e for e in book_.load(self._box.config).ears}
        given = device_names.load(self._box.config) if self.book else {}
        self.names.clear()                                     # the lines have the same dictionary
        self.names.update({e.mac: given.get(e.mac.lower()) or book_.called(e.room)
                           for e in self.book.values() if e.mac})

    def _changed(self) -> None:
        self._next = -1e9
        self.look()

    @property
    def there(self) -> bool:
        return bool(self.book)

    @property
    def ids(self) -> Dict[str, str]:
        """letter -> what this ear is called on the card; its letter is given away again."""
        return {k: str(e.id) for k, e in self.book.items()}

    @property
    def rooms(self) -> Dict[str, Tuple[str, str]]:
        """letter -> (id, room)."""
        return {k: (str(e.id), e.room) for k, e in self.book.items()}

    @property
    def hears(self) -> bool:
        return self._box.mono() - self._heard < LATELY_S

    @property
    def possible(self) -> bool:
        """Could the radar begin with them alone?"""
        return self.there and any(e.state == "on" for e in self.out.ears())

    def letter_of(self, ident: str) -> str:
        """Is this device an ear? "" if not."""
        mac = mac_key(ident)
        return next((k for k, e in self.book.items() if mac and e.mac == mac), "")

    # --- whom they listen to --------------------------------------------------------------------
    def turn(self, lines: Lines, near: Collection[str], names: Mapping[str, str], at: float,
             listens: bool, close: Mapping[str, str]) -> List[Tuple[str, Heard]]:
        """What they have heard since the last time, each wave with the key of its line. ``near``: who
        has answered the box on its network; ``close``: lines of which one ear should send as many
        waves as there are."""
        if not listens:
            self.rest()
            return []
        mono = self._box.mono()
        if self._who is None or mono - self._chosen >= WHO_S:
            self._chosen = mono
            self._tell(self._whom(lines, near), self._closely(lines, close))
        rows = [r for r in self.out.take() if self._who and r.number in self._who]
        if not rows:
            return []
        self._heard = mono
        # A receipt has no sender: it is put to the access point that it went to.
        heard = dict(self._who[r.number] for r in rows if r.how != "n")
        key_of = lines.ears(heard, self._box.known(), names, at)
        return [(key, r) for r in rows if (key := key_of.get(self._who[r.number][0]))]

    def rest(self) -> None:
        if self._who is not None:
            self._who, self._beams, self._heard = None, {}, -1e9
            self.out.want(None)

    def _tell(self, macs: Mapping[str, bool], beams: Dict[str, List[int]]) -> None:
        who = {self._numbers.setdefault(mac, len(self._numbers)): (mac, point)
               for mac, point in macs.items()}
        if (who, beams) == (self._who, self._beams):
            return
        if self._who is None:
            self._since = self._box.mono()
        self._who, self._beams = who, beams
        self.out.want(who, beams)

    def _whom(self, lines: Lines, near: Collection[str]) -> Dict[str, bool]:
        """address -> is it an access point? Whoever matters most comes first: the list has an end.
        They hear 2.4 GHz only."""
        home, book = self._box.home(), self._box.known()
        out = {p.bssid: True for p in home.points_on("2.4")}
        not_these = set(home.own)
        for x in lines.all.values():
            mac = "" if x.kind == "light" else self._address(x)
            if x.kind == "phone" or not (x.watched or x.waits) or x.point and x.band == "5":
                not_these.add(mac)
            elif mac:
                out.setdefault(mac, x.point)
        out.update({e.mac: False for e in self.book.values()})
        around = [(d.mac, d) for d in book.devices if d.in_last_run and d.here is not False]
        for mac, d in (*around, *((mac_key(m), book.exact(m)) for m in sorted(near))):
            if mac and self._stands(mac, d) and not lines.off & {mac.lower(), d.key if d else ""}:
                out.setdefault(mac, False)
        return {mac: point for mac, point in list(out.items())[:MOST]
                if mac and mac not in not_these}

    @staticmethod
    def _stands(mac: str, d: Optional[Device]) -> bool:
        return not Lines._carried(d, mac, None)

    def _address(self, x: Line) -> str:
        """The hardware address of a line: some devices are kept under their network address."""
        d = self._box.known().by_key(x.ident)
        return mac_key(x.ident) or (d.mac if d else "")

    def _closely(self, lines: Lines, close: Mapping[str, str]) -> Dict[str, List[int]]:
        out: Dict[str, List[int]] = {}
        for key, letter in close.items():
            line = lines.all.get(key)
            number = self._numbers.get(self._address(line)) if line else None
            if number is not None and letter in self.book:
                out.setdefault(letter, []).append(number)
        return out

    # --- once a second -----------------------------------------------------------------------
    def second(self, well: bool) -> None:
        """``well``: the radar runs, and nothing else is going on. Only then an ear may get a new
        program: it is away for some seconds."""
        if self.there:
            self._updates.turn(well and self.kit.state().step in QUIET)

    def stop(self) -> None:
        """The dashboard ends."""
        self.kit.stop()
        self.out.stop()

    # --- asked by a person ---------------------------------------------------------------------
    def act(self, verb: str, args: Mapping[str, Any]) -> Answer:
        do = getattr(self, f"_do_{verb}", None)
        if do is None:
            return Answer(False, words.NO_EAR)
        return do({k: v for k, v in args.items() if isinstance(v, str)})

    def _do_ears_add(self, _args: Mapping[str, str]) -> Answer:
        why = self.kit.begin()
        return Answer(not why, why)

    def _do_ears_write(self, args: Mapping[str, str]) -> Answer:
        """The board that was found becomes the ear of this ``room``, in this ``network``."""
        why = self.kit.write(_room(args), args.get("network", ""))
        return Answer(not why, why)

    def _do_ears_stop(self, _args: Mapping[str, str]) -> Answer:
        self.kit.stop()
        return Answer(True, "")

    def _do_ears_place(self, args: Mapping[str, str]) -> Answer:
        room = _room(args)
        why = self.out.place(args.get("letter", ""), room) if room else words.NO_ROOM
        self._changed()
        return Answer(not why, why or f"The ear: {room}.")

    def _do_ears_forget(self, args: Mapping[str, str]) -> Answer:
        ear = self.book.get(args.get("letter", ""))
        why = self.out.forget(ear.letter) if ear else words.NO_EAR
        self._changed()
        return Answer(not why, why or words.forgotten(ear.room))

    # --- shown ----------------------------------------------------------------------------------
    def view(self, box_room: str, used: Sequence[str], lines: Optional[Lines] = None,
             heard_by: Mapping[str, Mapping[str, float]] = {}) -> Dict[str, Any]:
        """For the card *Ears*. ``used``: rooms that the owner has named anywhere; ``lines``: of the
        radar while it runs; ``heard_by``: line -> ear -> waves a second, "" is the box."""
        told = {e.letter: e for e in self.out.ears()} if self.there else {}
        standing = self._standing(lines)
        rows = [self._row(e, told.get(e.letter), standing) for e in self.book.values()]
        own = [n for by in heard_by.values() if (n := by.get("", 0.0)) >= HEARS]
        return {"can": self.kit.installed, "full": len(self.book) >= book_.MOST, "all": rows,
                "box": {"room": box_room, "devices": len(own), "waves": round(sum(own))}
                if rows and heard_by else None,
                "offer": offered({}, box_room, used) if rows or self.kit.installed else [],
                "leaving": [words.leaving(e.room) for e in self.out.leaving()],
                "set": self._setting_up(rows)}

    def _standing(self, lines: Optional[Lines]) -> List[Line]:
        """The devices that keep their place and are heard now, by whichever ear."""
        mono = self._box.mono()
        if lines is None or self._who is None or mono - self._since < JUDGE_S:
            return []
        return [x for x in lines.all.values() if x.counts and x.kind in ("router", "fixed")
                and x.band == "2.4" and mono - x.heard < HERE_S]

    def _row(self, e: book_.Ear, told: Optional[Ear], standing: List[Line]) -> Dict[str, Any]:
        row = {"letter": e.letter, "room": e.room, "state": "silent", "say": words.NOT_HERE,
               "since": None, "devices": 0, "waves": 0, "well": 0, "of": 0, "place": "",
               "good": None}
        if told is None:
            return row
        numbers = [n for x in standing if (mac := self._address(x)) != e.mac
                   and (n := self._numbers.get(mac)) is not None]
        well, of, place = judged(told, numbers)
        since = None if told.since is None else max(0, round(self._box.mono() - told.since))
        return {**row, "state": told.state, "say": told.say, "since": since,
                "devices": sum(n >= HEARS for n in told.counts.values()),
                "waves": told.a_second, "well": well, "of": of, "place": place,
                "good": 2 * well >= of if place else None}

    def _setting_up(self, rows: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """The step of the set-up, None while there is none."""
        s = self.kit.state()
        if s.step == "off":
            return None
        row = next((r for r in rows if r["letter"] == s.letter), None)
        place = ""
        if s.step == "there" and row:
            place = row["place"] or (words.IN_A_MINUTE if self._who is not None else
                                     words.SWITCH_ON)
        return {**s._asdict(), "others": [list(x) for x in s.others], "place": place,
                "good": row["good"] if row else None}

    @property
    def helping(self) -> List[str]:
        """The rooms from which waves come now."""
        return [e.room for e in self.out.ears() if e.state in ("on", "updates") and e.a_second] \
            if self.hears else []

    def pulse(self, by_ear: Mapping[str, str], heard_by: Mapping[str, Mapping[str, float]]
              ) -> Dict[str, Any]:
        """Twice a second, for "How it calculates": which ear is surest of a line now, and who else
        hears it, with its waves a second."""
        return {"by_ear": {k: letter for k, letter in by_ear.items() if letter},
                "heard_by": {k: {letter: round(n, 1) for letter, n in by.items()}
                             for k, by in heard_by.items()}}

    def only(self, say: str, now: str, unseen: bool, lines: Mapping[str, Line],
             by_ear: Mapping[str, str]) -> str:
        """What stands beside "movement" or "no movement": ``say``, or that only extra ears tell it.
        ``unseen``: something moves, and the box's own lines do not show it. Nobody has measured how
        often an ear is right alone, so it gets no percentage."""
        if now != self._now:
            self._now, self._alone = now, []
        if now == "moving" and unseen:
            self._alone = self._whose(lines, by_ear, EDGE) or self._alone
        elif now == "still":
            self._alone = self._whose(lines, by_ear, -1.0)
        if not self._alone:
            return say
        mine = words.alone(self._alone) if now == "moving" else words.ONLY_EARS
        for sentence in (NO_PERCENT, NO_FIVE, NO_LINE):
            say = say.replace(sentence, mine)
        return say

    def _whose(self, lines: Mapping[str, Line], by_ear: Mapping[str, str], above: float
               ) -> List[str]:
        """The rooms of the ears that stand for all lines ``above`` this share; [] when the box's own
        board is among them."""
        loud = {by_ear.get(k, "") for k, x in lines.items() if x.counts and x.band == "2.4"
                and x.share is not None and x.share > above}
        return [] if "" in loud else [self.book[k].room for k in sorted(loud) if k in self.book]


def _room(args: Mapping[str, str]) -> str:
    return room_of(device_names.clean(args.get("room", "")))


__all__ = ["Ears"]
