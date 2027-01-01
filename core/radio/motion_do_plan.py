# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: the plan of the home as a person draws it, which rooms are lit in each second, and what the
card is told of the devices and gives back when the radar goes on. What a plan is, is in ``floor_plan.py``; which
rooms are lit, ``motion_lit.py`` decides.

The plan can be looked at and changed while the radar is off, too. The page speaks of devices by their keys, and
here these become the entries under which the plan has them. The whole plan goes to the page only when it asks;
once a second it hears ``rev`` and ``stamp``, and when one of them is not the one that it has, it asks again.

Nobody has to draw a plan. As soon as there are two rooms the box lays them out: a guess that is shown and not
saved. The first change makes it the owner's.
"""
# While the house view is built this file belongs to part L.
from __future__ import annotations

import math
import secrets
from collections import Counter
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple

from core.radio import files, floor_plan, motion_words as words, outpost_book, places, room_book
from core.radio.floor_plan import BOX, FEW, SITTING_S, Plan, Plans, Rect, laid_out, size_of
from core.radio.motion_lines import ROUTER
from core.radio.motion_lit import USUAL, Lit, lit
from core.radio.motion_map import Spot
from core.radio.motion_one import Row
from core.radio.motion_run import LATER, RANKS, SCENE, Orders, Question, Run
from core.radio.motion_things import Thing
from core.radio.parts import Answer
from core.radio.room_book import NotDone

HOUR = 3600                                # seconds: "2 min ago" stands in a room for so long
PLACED_MAX, LOOSE_MAX = 200, 60            # things without a line that the page is told: those that stand in a
#                                            room, and those of the newest scan that stand in none
FEW_S = 30.0                               # between two looks for rooms through which few lines pass

CHANGED = "It was changed somewhere else meanwhile."
NO_OLDER, NOT_BACK = "There is no older plan.", "There is nothing to take back."
GUESSED = "The order of the rooms is a guess. Move them to where they lie."
DRAW = "Draw your place from its rooms. A rough sketch is enough."
NAMELESS = "A room"                        # when nobody knows any more what it was called


class Another(NotDone):
    """Something else stands there than the page has thought: with this it gets the whole plan."""


class PlanOrders(Orders):
    # --- hooks: when each is called stands in ``motion_run.py`` ---------------------------
    def _start_plan(self) -> None:
        self.lit = Lit()                               # the rooms of this second. The page, the words, the watching
        #                                                and the card have them from here, so all say the same
        self._lit_at: Dict[str, float] = {}            # room -> the steady second in which it was named last ...
        self._lit_card: Dict[str, float] = {}          # ... and the same as the card knows it from before
        self._card_waits = False                       # has something on the card still to be read?
        # What was made of the files stays until one of them is another one (``_plan_look``). Their paths as text and
        # only once: a Path costs more than the look.
        self._plan_paths = [str(of(self.box.config)) for of in (room_book.path, room_book.last_path, floor_plan.path)]
        self._plan_files: Any = None
        self._plan_book: Optional[room_book.Book] = None               # the list of rooms ...
        self._plan_here: Dict[str, room_book.Room] = {}                # ... those of the home of now, in its order ...
        self._plan_ids: Dict[str, str] = {}                            # ... and which one each room is now
        self._plan_now: Optional[Plan] = None                          # the owner's plan of this home as it is shown.
        #                                                                None: nobody has drawn one
        self._plan_laid: Tuple[str, Dict[str, tuple]] = ("", {})
        self._plan_sat: Dict[str, float] = {}          # home -> when its plan was changed last. Empty after a start:
        #                                                what was read from the card is of another sitting
        # For the stamp. Its first piece is new at each start: a page that was open all the time could take a
        # number for the one that it has.
        self._plan_born, self._plan_came = secrets.token_hex(2), 0
        self._plan_who: FrozenSet[str] = frozenset()
        self._lit_few: List[str] = []
        self._lit_few_of: Any = None
        self._plan_look()

    def _enter_plan(self, run: Optional[Run], net: str) -> None:
        pass                                           # the list of rooms says to which home this belongs

    def _tick_plan(self, run: Optional[Run]) -> None:
        if run is None:
            return                                     # a day in which nobody uses the radar costs nothing
        self._plan_look()
        # As long as nobody knows the time of day nothing on the card has an age.
        if self._card_waits and self.box.clock_ok() and not self.records.at_work:
            self._card_recall(run)
        if run.is_due("few", self.box.mono(), FEW_S):
            self._lit_look_for_few(run)

    def _second_plan(self, run: Run, moves: bool) -> None:
        self.lit = self._lit_now(run) if moves else Lit()
        if self.lit.named:
            self._lit_at[self.lit.named] = run.at

    def _moved_plan(self, run: Run) -> None:
        self.lit = Lit()

    def _fell_plan(self, run: Run) -> None:
        pass

    def _lines_plan(self, run: Run) -> None:
        who = frozenset(x.ident for x in run.lines.all.values() if x.kind != "light")
        if who != self._plan_who:                      # the plan names who has no line
            self._plan_who, self._plan_came = who, self._plan_came + 1

    def _view_plan(self, run: Optional[Run]) -> Dict[str, Any]:
        self._plan_look()
        here, plan = self._plan_here, self._plan_now
        guess = plan is None and len(here) > 1
        now = self.lit if run and run.now == "moving" else Lit()
        # Whatever changes the answer of ``plan`` and not ``rev``. Older plans, too: who has just changed something
        # knows his ``rev``, but not whether there is something to go back to now.
        stamp = (self._plan_born, self.things.stamp, self._plan_came, self._plan_box(),
                 *((len(plan.before), len(plan.after)) if plan else ()))
        return {"plan": {"rev": plan.rev if plan else 0, "guess": guess,
                         "rooms": len(plan.rooms) if plan else len(here) if guess else 0,
                         "stamp": ".".join(map(str, stamp))},
                "lit": {"named": now.named, "also": list(now.also)},
                "ago": self._lit_ago(run, now.named) if run else {},
                "few": [r for r in self._lit_few if r in here] if run and not self._lit_walked() else []}

    def _pulse_plan(self, run: Run) -> Dict[str, Any]:
        return {}

    def _point_plan(self, run: Run, row: Row) -> Dict[str, Any]:
        return {}

    def _question_plan(self, run: Optional[Run]) -> List[Tuple[int, Question]]:
        self._plan_look()
        if not self.places.net or self.walk.walking or self._plan_now is not None:
            return []
        say, yes = (GUESSED, "Edit") if len(self._plan_here) > 1 else (DRAW, "Begin")
        return [(RANKS["plan"], Question("plan", say, yes, LATER, opens="plan"))]

    def _end_plan(self, run: Run) -> None:
        self.lit = Lit()
        self._plan_who, self._plan_came = frozenset(), self._plan_came + 1     # from now on nobody has a line

    # --- the rooms and the plan as they are now --------------------------------------------------
    def _plan_look(self) -> None:
        """Has somebody written another list of rooms, or another plan? Once a second, and before anything is told
        or changed."""
        now = [files.stamp(path) for path in self._plan_paths]
        if now == self._plan_files:
            return
        self._plan_files = now
        self._plan_book = book = room_book.load(self.box.config)
        self._plan_here, self._plan_ids = {r.id: r for r in book.shown()}, {}
        plan = floor_plan.load(self.box.config).of(book.here)
        self._plan_now = plan and plan.joined(book.now).only(self._plan_here)

    def _plan_room(self, room: str) -> str:
        """Which room this one is now, by its id; "" when it was deleted or is one of another home. An older walk
        knows the rooms by their words, and these are understood, too."""
        if room not in self._plan_ids:
            id_ = self._plan_book.now(room if room_book.is_id(room) else self._room_meant(room))
            self._plan_ids[room] = id_ if id_ in self._plan_here else ""
        return self._plan_ids[room]

    def _plan_box(self) -> str:
        """In which room the box stands."""
        stand = getattr(self, "stand", None)           # J: part S has it; until then the place does
        return self._plan_room(stand.in_ if stand else self.place.room_id)

    def _plan_in(self, entry: str) -> str:
        """In which room a device or the box stands."""
        return self._plan_box() if entry == BOX else self._plan_room(self.things.written(entry))

    # --- which rooms are lit ------------------------------------------------------------------
    def _lit_walked(self) -> bool:
        """Is there a walk that counts where the box stands?"""
        return bool(self.walk.here and self.walk.taught)

    def _lit_now(self, run: Run) -> Lit:
        """None, as long as no walk has shown that the rooms can be told apart here, with these lines."""
        walk, by = self.walk, self._walk_by(run)
        if not walk.speaks(by):
            return Lit()
        chances, guess = walk.rooms.all_chances, walk.guess(by)
        into = {room: self._plan_room(room) for room in chances}
        return lit(chances, getattr(walk, "temper", USUAL), into, {*into.values()} - {""},      # J: walk.temper
                   self._plan_room(guess.room) if guess else "")

    def _lit_ago(self, run: Run, now: str) -> Dict[str, int]:
        """How many seconds ago each room was named last, but for the one that is named now."""
        out: Dict[str, int] = {}
        for room, at in (*self._lit_card.items(), *self._lit_at.items()):
            id_, ago = self._plan_room(room), int(run.at - at)
            if id_ and id_ != now and 0 <= ago <= HOUR:
                out[id_] = min(ago, out.get(id_, HOUR))
        return out

    def _lit_look_for_few(self, run: Run) -> None:
        """Through which rooms do few lines pass? Told as long as no walk has shown how each room is seen, and only
        when it can be known: on a plan that somebody has drawn, with the box and most of the devices in their
        rooms. In a job, and only when the plan, the rooms or the lines are others than the last time."""
        plan, box = self._plan_now, self._plan_box()
        lines = [(x, self._plan_in(x.ident)) for x in run.lines.all.values()
                 if x.counts and x.kind in ("router", "fixed")]
        placed = [(x, room) for x, room in lines if room]
        if plan is None or not box or 2 * len(placed) < len(lines) or self._lit_walked():
            self._lit_few, self._lit_few_of = [], None
            return
        # letter -> under which key and in which room each ear stands; "" is the box
        ears = {"": (BOX, box)}
        for letter, e in self.extra.book.items():
            room = self._plan_in(e.mac.lower()) if e.mac else ""
            if room:
                ears[letter] = self._plan_key(plan, e.mac.lower(), room), room
        heard = self.signals.heard_by() if len(ears) > 1 else {}
        ways = sorted((self._plan_key(plan, x.ident, room), room, *ears[letter]) for x, room in placed
                      for letter in heard.get(x.key, ("",)) if letter in ears)
        of = plan.rooms, plan.things, ways
        if of == self._lit_few_of:
            return

        def came(few: Optional[List[str]], error: Optional[Exception]) -> None:
            self._lit_few = few if error is None else []
        if self.box.job("plan-few", lambda: [r for r, n in plan.passing(ways).items() if n < FEW], came):
            self._lit_few_of = of

    # --- the plan ---------------------------------------------------------------------------------
    def _plan_guess(self) -> Plan:
        """Two rooms or more, and nobody has drawn a plan: as the box lays them out."""
        if len(self._plan_here) < 2:
            return Plan()
        floor = Plan().floors[0][0]
        return Plan(rooms={k: Rect(floor, *r) for k, r in self._plan_lay(list(self._plan_here)).items()})

    def _plan_lay(self, rooms: Sequence[str]) -> Dict[str, tuple]:
        """These rooms side by side. Those between which somebody went on the walk lie close together."""
        many = Counter(self._plan_room(id_) for id_, _ in places.rooms(self.box.config).values() if id_)
        proof = self.walk.rooms.proof
        way = [self._plan_room(room) for room, _ in proof.looks] if proof else []
        there = set(rooms)
        ways = sorted(p for p in set(zip(way, way[1:])) if p[0] != p[1] and there.issuperset(p))
        sizes = {k: size_of(self._plan_here[k].name, many[k]) for k in rooms}
        of = repr((sizes, ways))                       # also another one when only the order is
        if of != self._plan_laid[0]:
            self._plan_laid = of, laid_out(sizes, ways)
        return self._plan_laid[1]

    def _plan_entries(self, entry: str) -> Tuple[str, ...]:
        """Under which entries something may stand about this device, the first one that counts: the same as for its
        name and its room, so an access point and the router beside whose address its own is have one place."""
        entries = getattr(self.things, "entries", None) or self.things._entries                # J: part O
        return (BOX,) if entry == BOX else entries(entry)

    def _plan_key(self, plan: Plan, entry: str, room: str) -> str:
        """Under which of its entries this device has a place in this room: the first that has one."""
        of = self._plan_entries(entry)
        return next((k for k in of if plan.spot(k, room)), of[0])

    def _plan_left(self) -> List[Thing]:
        """What has no line now and may stand on the plan."""
        return self.things.without_line(self._plan_who)

    def _plan_things(self, plan: Plan, left: Iterable[Thing]) -> Dict[str, floor_plan.Spot]:
        """What has a place of its own, by its key on the page: the box, the devices that have a line and those that
        have none. A place counts only in the room for which it was given: a device that stands in another one now
        is somewhere in that one."""
        lines = [x for x in self.run.lines.all.values() if x.kind in ("router", "fixed")] if self.run else []
        out: Dict[str, floor_plan.Spot] = {}
        for key, entry in ((BOX, BOX), *((self._card_row(x.key), x.ident) for x in lines),
                           *((self.things.key(x.entry), x.entry) for x in left)):
            room = self._plan_in(entry)
            spot = plan.spot(self._plan_key(plan, entry, room), room) if room else None
            if spot:
                out[key] = spot
        return out

    def _plan_others(self, plan: Plan, left: Iterable[Thing]) -> Tuple[List[Dict[str, Any]], int]:
        """Of the things without a line all that stand in a room or on the plan, and those of the newest scan that
        somebody may want to put there. And how many there are beside these. An extra ear in another home is
        none of them."""
        ears = {e.mac.lower(): e for e in outpost_book.load(self.box.config).ears if e.mac}
        home = self._plan_book.home_of(self.places.net)
        nets = {self.places.net, *(home.nets if home else ())}
        placed, loose = [], []
        for x in left:
            of = self._plan_entries(x.entry)
            room, ear = self._plan_in(x.entry), next((ears[k] for k in of if k in ears), None)
            said = {"key": self.things.key(x.entry), "name": x.name or "A device", "kind": x.kind, "in": room,
                    **({"ear": ear.letter} if ear and x.kind == "ear" else {})}
            if room or any(k in plan.things for k in of):
                placed.append(said)
            elif x.last and (ear is None or ear.network in nets):
                loose.append((not x.named, said))
        told = [*placed[:PLACED_MAX], *(said for _, said in sorted(loose, key=lambda t: t[0])[:LOOSE_MAX])]
        return told, len(placed) + len(loose) - len(told)

    def _plan_told(self) -> Dict[str, Any]:
        """The answer of the order ``plan``."""
        self._plan_look()
        plan, left = self._plan_now or self._plan_guess(), self._plan_left()
        others, more = self._plan_others(plan, left)
        return {**plan.shown(), "guess": self._plan_now is None and len(self._plan_here) > 1,
                "things": {k: list(spot) for k, spot in self._plan_things(plan, left).items()},
                "others": others, "more": more, "back": len(plan.before), "after": bool(plan.after)}

    # --- the orders ---------------------------------------------------------------------------------
    def _do_plan(self, _args: dict) -> Answer:
        return Answer(True, "", self._plan_told())

    def _do_plan_put(self, args: dict) -> Answer:
        """A change of the plan, all of it or nothing. It is done on the newest plan, also when the page knew
        only an older one: then it gets the whole."""
        mono, now, behind = self.box.mono(), self.box.now(), False

        def how(home: str, plans: Plans) -> Optional[Plan]:
            nonlocal behind
            plan = (plans.of(home) or Plan()).joined(self._plan_book.now)
            behind = args.get("rev") != plan.rev
            if plans.of(home) is None and not self._plan_whole(args):
                raise Another(CHANGED if "floors" in args else floor_plan.NOT_SO)
            if not self._plan_same(args.get("was")):
                raise Another(CHANGED)
            new, why = plan.changed({**{k: args[k] for k in ("floors", "rooms") if k in args},
                                     "things": self._plan_meant(args.get("things"))}, self._plan_here, now,
                                    anew=mono - self._plan_sat.get(home, -math.inf) > SITTING_S)
            if why:
                raise NotDone(why)
            return new if new is not plan else None
        answer = self._plan_change(how)
        if not answer.ok:
            return answer
        self._plan_look()
        self._plan_sat[self._plan_book.here] = mono
        plan = self._plan_now or Plan()
        return Answer(True, "", {**self._plan_told(), "other": True} if behind else {"rev": plan.rev})

    def _do_plan_lay(self, args: dict) -> Answer:
        """The rooms that lie on no floor, side by side on this ``floor``; with ``all`` those that lie on it are laid
        out anew with them. Only proposed: the page puts it."""
        self._plan_look()
        plan = self._plan_now or self._plan_guess()
        floor, all_ = args.get("floor"), args.get("all") is True
        if floor not in [f for f, _ in plan.floors]:
            return Answer(False, floor_plan.NOT_SO)
        on = [r for r in plan.rooms.values() if r.floor == floor and not all_]
        put = self._plan_lay([k for k in self._plan_here
                              if k not in plan.rooms or all_ and plan.rooms[k].floor == floor])
        right, top = max((r.x + r.w for r in on), default=0), min((r.y for r in on), default=0)
        return Answer(True, "", {"rooms": {
            k: [floor, min(floor_plan.FAR, x + right), min(floor_plan.FAR, y + top), w, h]
            for k, (x, y, w, h) in put.items()}})

    def _do_plan_back(self, args: dict) -> Answer:
        """"As it was before": the plan before the last sitting. With ``forth`` that is taken back."""
        forth, now = args.get("forth") is True, self.box.now()

        def how(home: str, plans: Plans) -> Plan:
            plan = plans.of(home) or Plan()
            if args.get("rev") != plan.rev:
                raise Another(CHANGED)
            new = plan.forth(now) if forth else plan.back(now)
            if new is plan:
                raise Another(NOT_BACK if forth else NO_OLDER)
            return new
        answer = self._plan_change(how)
        return Answer(True, "", self._plan_told()) if answer.ok else answer

    def _plan_change(self, how: Any) -> Answer:
        """The one way to change it: ``how(home, plans)`` gives the new plan of the home of now, or None when nothing
        is to be written. It is on the card before this says yes."""
        try:
            home = self._plan_home()

            def change(plans: Plans) -> Plans:
                new = how(home, plans)
                return plans if new is None else plans.put(home, new, {h.id for h in self._plan_book.homes})
            floor_plan.change(self.box.config, change)
        except Another as why:
            return Answer(False, str(why), {**self._plan_told(), "other": True})
        except NotDone as why:
            return Answer(False, str(why))
        except OSError:
            return Answer(False, words.NOT_SAVED)
        return Answer(True, "")

    def _plan_home(self) -> str:
        """The home of now. A network of which nobody has said anything gets one: now something is kept in it."""
        if not self.places.net:
            raise NotDone(room_book.NO_NET)
        self._plan_look()
        if not self._plan_book.here:
            room_book.home_for(self.box.config, self.places.net, now=self.box.now())
            self._plan_look()
        return self._plan_book.here

    def _plan_meant(self, things: Any) -> Dict[str, Any]:
        """The devices of a change by their entries. A place is given to the first entry of a device, and taken
        from all of them: else an old one of another entry would come up."""
        out: Dict[str, Any] = {}
        for key, spot in things.items() if isinstance(things, dict) else ():
            entry = self.things.of(key)
            if not entry:
                raise NotDone(floor_plan.NOT_SO)
            of = self._plan_entries(entry)
            out.update(dict.fromkeys(of) if spot is None else {of[0]: spot})
        return out

    def _plan_whole(self, args: Mapping[str, Any]) -> bool:
        """The first change of a guess carries all floors and rooms. Else it would not be saved what the page shows:
        its guess may be another one, because somebody has made a room meanwhile."""
        rooms = args.get("rooms")
        return len(self._plan_here) < 2 or "floors" in args and isinstance(rooms, dict) \
            and self._plan_here.keys() <= rooms.keys()

    def _plan_same(self, was: Any) -> bool:
        """"Undo" says what the page had put there. Does it stand there still? Yes, when putting it there once more
        changes nothing."""
        plan = self._plan_now or self._plan_guess()
        seen = Plan(plan.floors, plan.rooms, self._plan_things(plan, self._plan_left()) if was else {})
        return seen.changed(was, self._plan_here, 0.0) == (seen, "")

    # --- what the card is told of the devices, and what it still knows --------------------------------
    def _card_row(self, key: str) -> str:
        """The key of the row under which the page shows this line."""
        row_of = getattr(getattr(self, "rows", None), "row_of", str)           # J: part O has them; until then
        return row_of(key)                                                     # each line is a row of its own

    def _card_rows(self, run: Run) -> List[str]:
        """The keys of all rows, in the order of the page."""
        rows = getattr(getattr(self, "rows", None), "rows", None)              # J
        return [r.key for r in rows(run.lines)] if rows is not None else run.lines.order()

    def _card_bound(self, keys: Iterable[str]) -> Dict[str, str]:
        """Those of these lines that the page has under another one."""
        return {k: row for k in keys if (row := self._card_row(k)) != k}

    def _card_past(self, run: Run, events: bool = False) -> Dict[str, Any]:
        """The answer of the order ``past``: rows for devices, not for lines, by what is one device now, and rooms
        by their ids of today. ``names``: what every room in it is called, also one that was deleted since."""
        self._plan_look()
        book = self._plan_book

        def now(room: str) -> str:
            return book.now(room) or room
        out = {"events": run.past.events(self._card_row), "in": []} if events else \
            run.past.shown(self._card_rows(run), self._card_row, now)
        names = {r: book.name(r) or NAMELESS for r in out["in"]}
        for e in out["events"]:                        # one of before the list of rooms may have only a word
            room, e["in"] = e["in"], now(e["in"]) if room_book.is_id(e["in"]) else ""
            e["room"] = names.setdefault(e["in"], book.name(room) or NAMELESS) if e["in"] else room
        return {**out, "names": names}

    def _card_scene(self, run: Run) -> List[Dict[str, Any]]:
        """The devices as the card gets them: an entry for each LINE, also when it is one device with others, so
        that all of it is still there when somebody takes that apart. A line without a point on the picture has
        that of its row, and all lines of a device have its name."""
        called = getattr(self, "_called", None) or (lambda key: run.lines.all[key].name)       # J: part O
        out = []
        for key in run.lines.order():
            x = run.lines.all[key]
            s = run.spots.get(key) or run.spots.get(self._card_row(key)) or Spot(0.0, 1.0, False)
            if x.kind != "light":
                out.append({**dict(zip(SCENE, (key, called(key), x.kind, s.x, s.y, s.known, x.ring or 3, x.band))),
                            "id": x.ident})
        return out

    def _card_recall(self, run: Run) -> None:
        """What the card still knows of the last ten minutes, for who opens the page now, and which rooms were named
        in the last hour."""
        net, now = self.watch.net or "", self.box.now()

        def bring(got: Optional[dict], error: Optional[Exception]) -> None:
            if error or self.run is not run:
                return
            got = got or {"keys": [], "ids": {}, "rows": [], "events": []}     # nothing: what came back before that, by
            #                                                                    a wrong clock, goes
            key_of = {k: ROUTER if k == ROUTER else run.lines.keep(ident, k[:1], k)
                      for k in got["keys"] if (ident := got["ids"].get(k)) or k == ROUTER}
            to = self.box.mono() - self.box.now()
            rows = [(math.floor(at + to), [*row[:4], *([[key_of[k] for k in row[4] if k in key_of], *row[5:]]
                                                       if len(row) > 4 else [])]) for at, row in got["rows"]]
            events = [{**e, "at": math.floor(e["at"] + to), "lines": [key_of[k] for k in e["lines"] if k in key_of]}
                      for e in got["events"]]
            run.past.restore([key_of.get(k, "") for k in got["keys"]], rows, events)
            named = sorted([*((e["at"] + e["lasts"] - 1, e["in"]) for e in events),
                            *((at, row[5][0]) for at, row in rows if len(row) > 5)])
            self._lit_card = {room: at for at, room in named if room}              # the last time counts
        self._card_waits = not self.box.job("motion-past", lambda: self.records.recent(net, now), bring)


__all__ = ["PlanOrders"]
