# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar, an experiment: does something move around the box, and in which direction?

A moving body changes the shape of the radio waves that arrive from the devices around. The addition
on the board measures that shape for everybody on its channel and says four times a second how much
each one changed. The files ``motion_*`` make something of it: ``motion_lines`` who is around,
``motion_math`` quiet or movement, ``motion_map`` where the devices stand, ``motion_cloud`` over
which of them something moves, ``motion_plan`` and ``motion_ask`` the pings that make them speak.
What makes it better: ``motion_shape`` the waves themselves, ``motion_round`` directions,
``motion_move`` phones that are carried, ``motion_help`` the other radios of the box,
``motion_signals`` what a process of its own hears in the raw waves (who keeps still and breathes,
how quickly somebody goes, what is only a fan), ``motion_people`` how many people move, where that
was taught and examined, and ``motion_rooms`` in which room, after somebody has walked through them
once (``motion_walk``). ``motion_ears`` are small boards in other rooms, where somebody has set some
up. With ``motion_test`` a person can try how often all this is right,
and with ``motion_watch`` he chooses which lines count. ``motion_things`` knows the devices, also those
without a line, and in which room each stands; ``motion_one`` which lines are one device. Which rooms are
said, drawn and noted in each second ``motion_lit`` decides alone, and the plan that somebody draws of his home
(``floor_plan``) takes no part in any judgement.

What a person can ask of it, and what belongs to one subject (the rooms, the places of the box, the walk,
the plan, one device, asking more), stands in the files ``motion_do_*``. ``motion_run`` says what these share
and when each of them has its say.

It needs no preparation and no certain network: a person switches it on, and whatever can be heard
joins by itself. What would give more is said in one sentence, the ``hint``. It stays on until it is
switched off. A scan or a walk with the box only pauses it, and so does a restart of the board (the
chip's own Wi-Fi falls now and then while waves are measured): some seconds later it goes on with
all that it knew. After a restart of the program or of the box it goes on by itself, too.

What stays on the card: what happened (``motion_record``: the days, for as long as somebody wants,
and nothing of the devices of other networks), who had which key (``motion_place``), the places where
the box stands and stood with all that was learned there (``motion_stands``), what the waves of each
device look like (``signals/shelf``), the rooms (``room_book``) and the plan, which lines
somebody has chosen (``motion_watch``), whom it asks more often, which rooms he watches and which questions wait
(``motion_kept``), and the examples of "Teach" and of the walks through the rooms (``motion_walks``), as numbers
without a time. A person's breath is never written down, and no event is raised.
"""
from __future__ import annotations

import hashlib
import json
import logging
from typing import Any, Dict, Iterable, List, Optional, Tuple

from core.bands import BANDS
from core.device_kinds import same_device
from core.oui import mac_key, maker_for
from core.radio import (files, motion_math as maths, motion_plan as plan, protocol, room_book, room_first,
                        settings)
from core.radio.files import number
from core.radio.known import Device
from core.radio.measure import Measurer
from core.radio.motion_ask import Asker
from core.radio.motion_cloud import Ray
from core.radio.motion_do_more import MoreOrders
from core.radio.motion_do_one import OneOrders
from core.radio.motion_do_plan import PlanOrders
from core.radio.motion_do_rooms import RoomOrders
from core.radio.motion_do_stands import StandOrders
from core.radio.motion_do_walk import WalkOrders
from core.radio.motion_ears import Ears
from core.radio.motion_five import FiveEar
from core.radio.motion_help import EAR_REST_S, PASSES, SecondEar
from core.radio.motion_kept import Kept
from core.radio.motion_lines import EDGE, ROUTER, TOP as TOP_SHARE, Line, Lines
from core.radio.motion_map import MOVED_DB, Spot, angle_of, places, point
from core.radio.motion_more import More
from core.radio.motion_one import as_one
from core.radio.motion_past import MUCH, STATES
from core.radio.motion_people import AWAY, MINUTE, Second, Teacher
from core.radio.motion_place import LASTED_S, PLACE, WISH, Place, Places, Wish
from core.radio.motion_record import Records
from core.radio.motion_rooms import likeliest, merged
from core.radio.motion_round import SHOWN_S
from core.radio.motion_run import (AGAIN_S, BEAM_S, BEGINS_S, BOARD, BROKEN_S, FIND_S, FIVE_S, LEASE_S, LEFT_S, LINES_S,
                                   MISSED, MISSED_OF, MISSED_TIMES, NAMES_S, PLACE_S, PLAN_S, RATE,
                                   REPAIR_S, ROUTER_S, SHORT_S, SKIPS, SLOWLY_S, SURELY, TAUGHT, TOP,
                                   TRIES, TURN_RATE, CALLED, LATER, Question, Run, join)
from core.radio.motion_signals import Signals
from core.radio.motion_stands import ENOUGH, FILE as STANDS, LATE_S, Stands, carried
from core.radio.motion_test import STEPS, Said, Trial
from core.radio.motion_things import Things
from core.radio.motion_walk import RoomWalk
from core.radio.motion_watch import FILE as CHOSEN, Choice, Watch
from core.radio import motion_room_words as room_words, motion_stand_words as stand_words, motion_words as words
from core.radio.motion_words import HINTS, NOT_NOW, PAUSED, RUNNING
from core.radio.parts import Answer, Part, part
from core.radio.signals.worker import Worker

log = logging.getLogger("sentinel.radio")


@part
class MotionPart(RoomOrders, StandOrders, WalkOrders, PlanOrders, OneOrders, MoreOrders, Part):
    key, title, order = "motion", "Movement radar", 100

    make_asker = staticmethod(Asker)
    make_worker = staticmethod(Worker)
    make_measurer = staticmethod(Measurer)
    make_ears = staticmethod(Ears)
    neighbours = staticmethod(plan.neighbours)
    reached = staticmethod(plan.reached)

    def start(self) -> None:
        room_first.begin(self.box.config)              # words of before are rooms of the list from now on
        self.run: Optional[Run] = None
        self.broken = False                            # did it end because something went wrong?
        self._asked = ""                               # whose waves the board was told to measure
        self._asked_at, self._repaired = self.box.mono(), False
        self._waves_on = False                         # ... and everybody's
        self.asker = self.make_asker(self.box.mono)
        self.signals = Signals(self.make_worker(mono=self.box.mono))
        self.five = FiveEar(self.box, self.make_measurer)
        self.extra = self.make_ears(self.box)           # they outlive "off", too
        self._with_ears = False                        # does the signal chain know of any?
        self.trial = Trial()
        kept = {name: self.box.load(name) for name in (STANDS, PLACE)}
        self.stands = Stands(kept[STANDS])             # they outlive "off": the box still stands
        self.places = Places(kept[PLACE], self.stands, self._meant_behind)
        self._written = {name: (json.dumps(said), "") for name, said in kept.items()}      # see _keep_place
        self._router_at = self._home_due = self.box.mono()     # when a router was there last; see _follow_net
        self.wish = Wish(self.box.load(WISH))
        self._again_at = self.box.mono() + self.wish.wait
        self._makers: Dict[str, str] = {}
        self.watch = Watch(self.box.load(CHOSEN))
        self.kept = Kept(self.box)
        self.more = More()                             # who is asked more often now
        taught = self.box.load(TAUGHT)
        self.teacher = Teacher(taught)
        self._taught_by = taught.get("by", "") if isinstance(taught, dict) else ""     # see _by
        self.walk = RoomWalk()                         # what a walk has taught is fetched beside: motion_do_walk
        self.things = Things(self.box, lambda: self.place.keys, lambda: self.place.rows)
        self._router = ""                              # of the network that the box was on last
        self._seen_at: Dict[str, str] = {}             # address -> who had it, by the kernel
        self._unable = ""                              # why the kernel cannot be told of the lost
        self.records = Records(self.box)               # what it notes on the card
        self.records.start()
        self._second_due = self._look_due = 0.0        # the next _tick_*, the next look at the files
        self._each("start")

    @property
    def place(self) -> Place:
        return self.places.now

    def _each(self, hook: str, *args: Any) -> List[Any]:
        """One hook of all subjects, always in the same order (``motion_run.py``)."""
        return [getattr(self, name)(*args) for name in CALLED[hook]]

    # --- asked by a person ----------------------------------------------------
    def act(self, verb: str, args: dict, by: str) -> Answer:
        if verb.startswith("record_"):
            return self.records.act(verb, args, by)
        if verb.startswith("ears_"):
            answer = self.extra.act(verb, args)
            self._rooms_changed()                      # one may stand in another room now
            return answer
        do = getattr(self, f"_do_{verb}", None)
        if do is None:
            return super().act(verb, args, by)
        self._rooms_changed()                          # who asks may have written something a moment ago
        return do(args)

    def _do_off(self, _args: dict) -> Answer:
        self._want(False)
        self._end("off")
        return Answer(True, words.OFF_NOTED if self.records.view(self.box.now())["days"] else
                      words.OFF)

    def _do_on(self, _args: dict) -> Answer:
        if self.run is not None:
            return Answer(True, words.ALREADY)
        way = self._in_the_way()
        if way:
            return Answer(False, way["why"])
        self._want(True)
        return self._begin()

    def _want(self, on: bool, tries: int = 0) -> None:
        """That somebody wants it on outlasts a restart."""
        if (on, tries) != (self.wish.on, self.wish.tries):
            self.wish.on, self.wish.tries = on, tries
            self._keep_soon(WISH, self.wish.written)

    def _again(self, mono: float) -> None:
        """Somebody had switched it on. Then the power went, the program was started again, or
        something went wrong: it goes on."""
        router = self.box.home().router[1]
        if mono < self._again_at or self.box.scanning() or self._in_the_way() \
                or not router and mono - self._again_at < ROUTER_S:
            return
        self._want(True, self.wish.tries + 1)
        self._begin()
        log.info("movement radar: it was on, so it goes on by itself")

    def _do_anew(self, _args: dict) -> Answer:
        """"Begin anew": what is usual on each line is learned again, because a fan runs that is part of the place, for
        example. All else stays; whether the box still stands there the strengths say, as after a start."""
        run = self.run
        if run is None or self._pause():
            return Answer(False, words.FIRST_ON)
        if self.walk.walking:
            return Answer(False, words.WALK_FIRST)
        run.ear_wanted = False
        self.teacher.elsewhere()
        self.trial.stop()
        self.signals.end()
        return self._begin(fresh=True)

    def _begin(self, fresh: bool = False) -> Answer:
        """``fresh``: what was learned of the waves counts no more either."""
        board, mono = self.box.board, self.box.mono()
        self._follow_net(None, mono)
        self._listens_here()
        self.place.directions = self.place.directions.without_strangers()
        lines = Lines("", self._maker, self.place.keys)
        lines.simple, lines.named = self.box.settings.radar_simple, self.extra.names
        lines.bonds = lambda: self.things.bonds
        self.watch.now.without_strangers()
        lines.choose(self.watch.now.takes, self.watch.now.off)
        self.run = Run(mono, board.restarts, board.addition, at=mono, since=mono, listens=mono,
                        lines=lines, ear=SecondEar(self.box.mono), stood=dict(self.place.stood),
                        bands=self.box.settings.radar_bands, caught=board.caught)
        self._follow_link(self.run)
        self.signals.begin(self._learned(), fresh)
        self._note(self.run)
        self.box.need_addition(self.key, True)
        return Answer(True, words.STARTED + " " + (words.SCAN if self.box.scanning() else
                                                   RUNNING["begins"][2]))

    def _do_device(self, args: dict) -> Answer:
        """Leave a device out with all its lines, or take it back."""
        line, on, choice = self._line(args), args.get("on"), self.watch.now
        if line is None or not isinstance(on, bool):
            return Answer(False, NOT_NOW)
        if line.kind == "light":                       # somebody else the next time: for this run only
            line.on = on
        else:
            before = choice.copy()
            choice.leave_out(self.things.bonds.of(line.ident), not on)
            if not self._keep_choice(before):
                return Answer(False, words.NOT_SAVED)
        self._other_lines(self.run)
        return Answer(True, f"{self._called(line.key)} {'helps again' if on else 'is left out'}.")

    def _keep_choice(self, before: Choice) -> bool:
        """Which lines count was changed: is it on the card? If not, all is as it was."""
        kept = self.box.store(CHOSEN, self.watch.written())
        if not kept:
            self.watch.now.put_back(before)
        self.run.lines.choose(self.watch.now.takes, self.watch.now.off)
        return kept

    def _do_simple(self, args: dict) -> Answer:
        """May the board's simple score help out where the signal processing cannot judge?"""
        on = args.get("on")
        if not isinstance(on, bool):
            return Answer(False, NOT_NOW)
        try:
            settings.save(self.box.config, radar_simple=on)
        except OSError:
            return Answer(False, words.NOT_SAVED)
        return Answer(True, words.SIMPLE_ON if on else words.SIMPLE_OFF)

    def _do_bands(self, args: dict) -> Answer:
        """Which bands count: ``of`` "both", "2.4" or "5"; or ``next``, for the panel's one row."""
        of, all_ = args.get("of"), list(words.BANDS)
        if args.get("next") is True:
            of = all_[(all_.index(self.box.settings.radar_bands) + 1) % len(all_)]
        if not isinstance(of, str) or of not in words.BANDS:
            return Answer(False, words.NO_BAND)
        try:
            settings.save(self.box.config, radar_bands=of)
        except OSError:
            return Answer(False, words.NOT_SAVED)
        return Answer(True, words.BANDS[of])

    def _as_set(self, run: Run) -> None:
        """The owner may have changed it, here or in the settings."""
        now = self.box.settings
        if (run.lines.simple, run.bands) == (now.radar_simple, now.radar_bands):
            return
        if run.bands != now.radar_bands:
            run.bands = now.radar_bands
            run.lines.only(run.bands)
            self.signals.chosen(run.lines)
        if run.lines.simple != now.radar_simple:               # it was seen by another measure
            run.moved = None
        run.lines.simple = now.radar_simple
        run.lines.follow()
        run.judge, run.listens = maths.Judge(), self.box.mono()

    def _do_watch(self, args: dict) -> Answer:
        """Which lines count: ``rings`` [1, 2, 3], ``only`` these keys ([]: the rings again),
        ``hand`` []: also those that were left out by hand; or ``next``, for the panel's one row."""
        run, choice = self.run, self.watch.now
        if run is None:
            return Answer(False, words.FIRST_ON)
        before = choice.copy()
        if not choice.ask(args, run.lines.all, self.things.bonds.of):
            return Answer(False, NOT_NOW if args.get("only") else words.NO_CHOICE)
        if not self._keep_choice(before):
            return Answer(False, words.NOT_SAVED)
        for x in run.lines.all.values():
            x.on = x.on or args.get("hand") == []      # also the lights, which nobody writes down
        self._other_lines(run)
        w = self._watched(run)
        return Answer(True, words.chosen(w["on"], w["of"], w["hand"], w["none"]))

    def _other_lines(self, run: Run) -> None:
        """What is said from now on is as if these lines had been the only ones all the time: the
        answer, the curve of the last minute and the last movement. Nobody has to wait for them,
        and nothing stays of a line that does not count any more. The hour is what it was."""
        self.rows.rows(run.lines)
        telling = self._witnesses((x.key, x.values) for x in run.lines.all.values() if x.counts)
        judge, run.moved = maths.Judge(), None
        for ago in range(len(run.curve) - 1, -1, -1):
            rows = [x[:len(x) - ago] for x in telling if len(x) > ago]
            rows = [r for r in rows if r[-1] is not None]
            level = maths.together(rows) if run.curve[-1 - ago] is not None else None
            moving = judge.second(level, 1.0, at_once=len(rows) < 3)
            run.curve[-1 - ago] = None if level is None else round(min(1.0, level / TOP), 2)
            if moving and level is not None and level > 1:
                run.moved = run.at - ago
        run.judge = judge
        if judge.moving is None and any(x.stands and (x.watched or x.waits)
                                        for x in run.lines.all.values()):
            run.listens = self.box.mono()              # these were not measured yet
        self.teacher.lesson = None
        if self.walk.by != self._walk_by(run):
            self.walk.stop()
        self.trial.forget()
        run.past.cut()
        self.records.cut()
        self.signals.chosen(run.lines)
        for what in ("plan", "lines", "beam"):
            run.due.pop(what, None)
        self._show(run, self.box.mono(), self._pause())

    def _witnesses(self, seconds: Iterable[Tuple[str, Iterable[Optional[float]]]]) -> List[List[Optional[float]]]:
        """The last seconds of each device, from those of its lines. For whatever asks how MANY are restless: all
        lines of one device are one witness."""
        if not self.rows.bound:
            return [list(values) for _, values in seconds]
        of: Dict[str, List[list]] = {}
        for key, values in seconds:
            of.setdefault(self.rows.row_of(key), []).append(list(values))
        return [x[0] if len(x) == 1 else as_one(x) for x in of.values()]

    def _watched(self, run: Run) -> dict:
        """The choice, as it is shown, in devices. ``none``: what to do when none is left, else ""."""
        lines, choice, rows = run.lines.all, self.watch.now, self.rows.rows(run.lines)
        watched = [r for r in rows if lines[r.key].watched]    # all lines of a device are, or none
        there = len(self._devices(k for k, x in lines.items() if x.ident in choice.chosen)) if choice.chosen else 0
        waits = run.at - run.listens < BEGINS_S and any(
            x.on and x.waits and x.stands for x in lines.values())
        none = "" if waits or any(x.stands and x.watched for x in lines.values()) or not lines else \
            words.NOT_HEARD if choice.only and not there else \
            words.ONLY_PHONES if watched else words.CHOOSE_ONE
        part_ = len(watched) < len(rows)
        measured = len(self._devices(k for k, x in lines.items() if x.watched and x.stands and x.lately))
        return {"rings": sorted(choice.rings), "only": choice.only, "every": choice.every,
                "chosen": there, "on": len(watched), "of": len(rows),
                "hand": sum(not lines[r.key].on for r in rows), "none": none,
                "say": words.watching(len(watched), len(rows)),
                "quiet": words.quiet_on(measured, len(watched)) if part_ and watched else ""}

    def _do_put(self, args: dict) -> Answer:
        """Somebody drags a device to where it really stands."""
        line, where = self._line(args), point(args.get("x"), args.get("y"))
        if line is None or where is None:
            return Answer(False, NOT_NOW)
        kept = line.kind != "light"                    # nobody can find a light again: it is for this run only
        if kept and not self.places.net:
            return Answer(False, room_book.NO_NET)
        hand = self.place.directions.hand
        before = dict(hand)
        hand[self.things.lead(line.ident) if kept else line.ident] = where
        if kept and not self._keep_place():            # what is not on the card does not count
            self.place.directions.hand = before
            return Answer(False, words.NOT_SAVED)
        self.run.past.moved()
        return Answer(True, f"{self._called(line.key)} stands there now.")

    def _do_teach(self, args: dict) -> Answer:
        run = self.run
        if run is None or self._pause() or self._turning(run):
            return Answer(False, words.FIRST_ON)
        if self.walk.walking:
            return Answer(False, words.WALK_FIRST)
        if self.teacher.taught and self._taught_by != self._by():
            return Answer(False, words.OTHER_LINES)
        lesson = self.teacher.begin("people", args.get("n"), run.at)
        if lesson is None:
            return Answer(False, words.NO_LESSON)
        self.trial.stop()
        self._taught_by = self._by()
        return Answer(True, words.lesson(lesson))

    def _by(self) -> str:
        """The choice of lines in one word. Examples say something only of the lines they were
        made with."""
        choice = self.watch.now
        return " ".join(sorted(choice.chosen) if choice.only else
                        [] if choice.every else [str(r) for r in sorted(choice.rings)] or ["none"])

    def _do_teach_stop(self, _args: dict) -> Answer:
        self.teacher.lesson = None
        return Answer(True, "")

    def _do_teach_forget(self, _args: dict) -> Answer:
        if not self.box.store(TAUGHT, {}):
            return Answer(False, words.NOT_SAVED)
        self.teacher.forget()
        return Answer(True, words.FORGOTTEN)

    # --- the walk and the test --------------------------------------------------------
    def _can_walk(self, run: Run) -> bool:
        """Two lines at least that stand somewhere, and the signal chain, which measures them."""
        return sum(x.counts and x.kind in ("router", "fixed") for x in run.lines.all.values()) > 1 \
            and self.signals.state(run.at)["state"] in ("learns", "on")

    @staticmethod
    def _strengths(run: Run) -> Dict[str, int]:
        """How strong everybody arrives who stands somewhere: by that a place is known again."""
        return {x.ident: x.fit.rssi for x in run.lines.all.values()
                if x.kind in ("router", "fixed") and x.fit.rssi is not None}

    def _do_test(self, args: dict) -> Answer:
        """"Test it": the next step, or the one that is named."""
        run = self.run
        if run is None or self._pause() or self._turning(run):
            return Answer(False, words.FIRST_ON)
        if self.walk.walking:
            return Answer(False, words.WALK_FIRST)
        what = args.get("what") or self._steps_left()
        if what not in self._steps() or not self.trial.begin(what, run.at):
            return Answer(False, words.NO_TEST)
        self.teacher.lesson = None
        return Answer(True, words.test(self.trial))

    def _do_test_stop(self, _args: dict) -> Answer:
        self.trial.stop()
        return Answer(True, "")

    def _do_test_forget(self, _args: dict) -> Answer:
        self.trial.stop()
        had = dict(self.trial.results)
        self.trial.forget()
        if self.places.net and not self._keep_place():
            self.trial.results.update(had)
            return Answer(False, words.NOT_SAVED)
        return Answer(True, "")

    def _steps(self) -> List[str]:
        """Without the signal chain nobody is found who keeps still."""
        return [s for s in STEPS if s in ("alone", "walk") or
                self.signals.state(self.run.at)["state"] in ("learns", "on")]

    def _steps_left(self) -> str:
        """The first step without a result, else the first one."""
        steps = self._steps()
        return next((s for s in steps if s not in self.trial.results), steps[0])

    def _do_inside(self, args: dict) -> Answer:
        """Somebody looks at how it calculates on this line; asked again every few seconds."""
        line = self._line(args)
        if line is None or not line.watched:
            return Answer(False, NOT_NOW)
        ear = args.get("ear")
        if self.extra.there and isinstance(ear, str) and ear in self.extra.book:
            self.signals.look_inside(line.key, self.run.at, ear)
        else:
            self.signals.look_inside(line.key, self.run.at)
        return Answer(True, "")

    def _do_past(self, args: dict) -> Answer:
        """The last ten minutes, for a page that was opened just now; with ``events`` only the list
        of what happened."""
        return Answer(True, "", self._card_past(self.run, bool(args.get("events"))) if self.run else {})

    def _do_heading(self, args: dict) -> Answer:
        """A phone with the page open says which way it goes. ``ip`` is what the server saw, never
        what the phone wrote."""
        run, deg, steps = self.run, number(args.get("deg")), number(args.get("steps"), 0)
        if run is None or deg is None or not 0 <= steps <= 1000:
            return Answer(False, NOT_NOW)
        ip = args.get("ip")
        if self._turning(run):
            run.round.compass(deg, run.at, str(ip or args.get("key"))[:40])
            return Answer(True, "")
        line = self._line(args) or next((x for x in run.lines.all.values()
                                         if ip and x.ip == ip), None)
        if line is None or line.kind != "phone":
            return Answer(False, NOT_NOW)
        row = self.rows.of(line.key)                   # it may have two addresses, and it is one dot
        run.dots.step(run.lines.all[row.stands] if row else line, deg, int(steps), self.place.north, run.at)
        return Answer(True, "")

    @staticmethod
    def _turning(run: Run) -> bool:
        return run.round is not None and run.round.turning

    def _line(self, args: dict) -> Optional[Line]:
        key = args.get("key")
        return self.run.lines.all.get(key) if self.run and isinstance(key, str) else None

    # --- can it be switched on? ---------------------------------------------------
    def _in_the_way(self) -> Optional[dict]:
        """A view that says why it cannot be switched on now, None when it can. The place and the
        network are never in the way: they only decide how much can be heard."""
        board, bands = self.box.board, self.box.settings.radar_bands
        alone = bands != "2.4" and self.five.possible or bands != "5" and self.extra.possible
        missing = self.missing(addition=True)
        if missing and not alone:
            return missing
        if not self._ready() or board.addition and board.addition.trial:
            return self.short("waiting", "The box has just started. Try it again in a minute.",
                              "Waiting", "none")
        if not alone and not board.addition.csi and not self._fallen():
            return self.short("unavailable", "The radar needs a radio addition that can measure "
                              "waves.", "No wave data", "none")
        return None

    def _fallen(self) -> bool:
        """Does the addition refuse waves now, only because the board has fallen? Then the engine
        starts the board again, and it can."""
        said = self.box.board.addition
        return said is not None and said.fallen

    def _ready(self) -> bool:
        return self.box.home().ready and self.box.known().ready

    def _hint(self) -> str:
        """The one thing that would give more, "" when nothing is missing."""
        box, link, on, run = self.box, self.box.home().link, self.box.board.channel, self.run
        waits = self.stand.moved or self.stand.faces   # the owner is asked: then "Look round" may not be needed
        name = "none" if link is None else "cable" if not link.uplink else \
            "five" if link.high and not self.five.hears else \
            "channel" if on and link.low and link.low != on else \
            "scope" if not box.scanning() and not box.may_ask(box.home().router[0])[0] else ""
        if on is None:
            return ""                                  # the board has not said where it listens
        if not name and run:
            here = [run.lines.all[ROUTER if ROUTER in r.lines else r.stands] for r in self.rows.rows(run.lines)]
            helping = [x for x in here if x.counts and x.key != ROUTER]
            alone = not any(x.stands and x.key != ROUTER for x in here)
            name = "pings" if self.asker.broken else \
                "old" if run.asked >= TRIES and not run.lines.many else \
                "moved" if run.was_moved else \
                "ears" if self._hears_badly() else \
                "alone" if alone and run.at - run.began > 60 else \
                "round" if len(helping) > 1 and not waits and not self._facing(run) \
                    and not self.kept.rests("look") else ""        # the question says the same, and "Not now" was the answer
        if name == "moved" and waits:
            return stand_words.SEEMS_MOVED
        return HINTS[name].format(on=on, own=link.channel if link else "") if name else ""

    @staticmethod
    def _facing(run: Run) -> bool:
        """Is the direction of anything known that is here now? Directions of another place say
        nothing, and a phone has its own from a cloud."""
        return any(s.known and k in run.lines.all and run.lines.all[k].kind != "phone"
                   for k, s in run.spots.items())

    def _hears_badly(self) -> bool:
        """What the Ear check says of the sensor board."""
        ears = self.box.view_of("ears").get("ears")
        return any(isinstance(e, dict) and e.get("key") == "board" and e.get("level") in (
            "warn", "bad") for e in (ears if isinstance(ears, list) else ()))

    def _carried(self) -> bool:
        return bool(self.box.view_of("find").get("active")
                    or self.box.view_of("reach").get("running"))

    def _pause(self) -> str:
        """Why it cannot listen now, a key of PAUSED, "" when it can."""
        if self.box.scanning():
            return "scan"
        back, board = self.run is not None and self.run.back, self.box.board
        if self._others_hear or self.run is not None and self.run.bands == "5":
            return "carried" if self._carried() else ""        # it does not need the board
        if self.missing(addition=True) or self._fallen() or back and not board.addition.on:
            return "restart" if back and board.talking else "board"
        return "carried" if self._carried() else ""

    @property
    def _others_hear(self) -> bool:
        """Does somebody else hear now, so that the radar does not need the board?"""
        return self.five.hears or self.extra.hears

    # --- while it runs ----------------------------------------------------------
    def frame(self, f: dict, at: float) -> None:
        said, run = self.box.said, self.run
        if run is None or self.box.scanning() or run.bands == "5":
            return
        if f.get("t") == "scan_result" and self.box.board.resting is not False:
            run.air.frame(f, self.box.board.channel, run.at)       # else it hears itself
        if isinstance(said, protocol.Who):
            self._time(run, at)
            self._lines_gone(run, run.lines.who(said, self.box.known(), self.box.home(), self._names(), run.at))
        elif isinstance(said, protocol.Waves):
            self._time(run, at)
            run.lines_at, run.asked = run.at, 0
            run.lines.waves(said, run.at)
            if self._turning(run):
                self._hear_round(run, said)
        elif isinstance(said, protocol.Shapes):
            if said.raw is not None:
                self.signals.hear(said.raw, run.lines, run.at, self.box.mono(),
                                  self.box.board.restarts)
            for ago, number_, how, _rssi, raw in said.rows:
                line = run.lines.with_number(number_)
                if line is not None:
                    run.shapes.add(line.key, how, run.at - ago / 1000, raw)
        elif isinstance(said, protocol.Motion) and said.bssid == run.link[0]:
            self._time(run, at)
            run.lines.router_only(said, run.at)
            if self._turning(run) and not run.lines.many and said.samples:
                run.round.hear(ROUTER, said.rssi, run.at)

    @staticmethod
    def _hear_round(run: Run, said: protocol.Waves) -> None:
        for wave in said.rows:
            line = run.lines.with_number(wave.number)
            if line is not None and wave.samples and line.kind != "phone" and line.on:
                run.round.hear(line.key, wave.rssi, run.at)

    def tick(self, now: float) -> None:
        run, mono = self.run, self.box.mono()
        self.extra.look()
        self._follow_net(run, mono)
        if mono >= self._second_due:
            self._second_due = mono + 1.0
            if run or mono >= self._look_due or self.box.watched(self.key):
                self._look_due = mono + AGAIN_S        # while nobody uses it, a day has to cost nothing
                self.things.look()
            self._each("tick", run)
            if run is None and self.things.gave:       # else it is written with the place, every few minutes
                self.things.gave = False
                self._keep_place(slowly=True)
        if run:
            self._time(run, now)
            self._hear_five(run, mono)
            self._hear_ears(run, mono)
            run.lines.until(run.at)
            self._look_at_board(run)
            self._go_on(run, mono)
        else:
            self.signals.worker.turn()                 # until its process has gone
            if self.wish.on:
                self._again(mono)
        self._measure(mono)
        self.records.tick(now)

    def _hear_five(self, run: Run, mono: float) -> None:
        """What the ear for 5 GHz has measured since the last turn. A scan gets the chip back; while
        the box is carried it only keeps quiet, because the chip needs seconds to begin."""
        if not run.is_due("five", mono, FIVE_S):
            return
        rows = self.five.turn(run.bands != "2.4" and not self.box.scanning())
        if self._carried():
            rows = []
        if rows and run.is_due("names", mono, NAMES_S):
            run.names = self._names()
        heard = run.lines.five(rows, self.box.known(), self.box.home(), run.names, run.at,
                               self._seen_at.values())
        self.signals.hear_five(heard, self.five.channel, run.at)
        if self._turning(run):
            for key, row in heard:
                line = run.lines.all[key]
                if line.kind != "phone" and line.on:
                    run.round.hear(key, row.dbm, run.at)

    def _hear_ears(self, run: Run, mono: float) -> None:
        """What the extra ears in other rooms have heard since the last turn."""
        if not (self.extra.there or self._with_ears) or not run.is_due("ears", mono, FIVE_S):
            return
        self._with_ears = self.extra.there              # once more when the last one is forgotten
        listens = self.extra.there and run.bands != "5" and self._pause() in ("", *BOARD)
        if listens and run.is_due("names", mono, NAMES_S):
            run.names = self._names()
        heard = self.extra.turn(run.lines, self._seen_at.values(), run.names, run.at, listens,
                                self.signals.ear_beams(run.lines))
        self.signals.hear_ears(heard, self.extra.ids, run.at)

    def _go_on(self, run: Run, mono: float) -> None:
        paused = self._pause()
        self._follow_link(run)
        self._as_set(run)
        run.lines.follow()
        if run.is_due("leave", mono, 10):
            self._lines_gone(run, run.lines.leave(run.at))
        who = tuple((x.key, x.ident, x.kind) for x in run.lines.all.values())
        if who != run.who:
            run.who = who
            self._each("lines", run)
        if run.round is not None:
            self._look_round(run, paused)
        if paused:
            self.teacher.pause()
            self.trial.stop()
            self.walk.pause(run.at)
        if self.walk.left_alone(run.at) and self._walked(run):
            self._interrupt(gave_up=True)
        self.signals.answered(self.asker.told(), mono)
        self.signals.turn(run.lines, run.at, not paused and not self._turning(run),
                          learns=not self._disturbed(run))
        another = int(run.at) > run.second             # one more second has ended
        if another:
            run.second = int(run.at)
            run.heard.append(not paused)
            if paused:                                 # a hole, not "no movement"
                run.hour.second(None)
                run.curve.append(None)
            else:
                self._second(run)
            self.extra.second(not paused and not self.walk.walking and not self.trial.now)
        if self.signals.moving and not self._disturbed(run):
            run.judge.sees()                           # before the second is over
        self._picture(run)
        self._show(run, mono, paused)
        self._how_sure(run)
        if another:
            self._each("second", run, run.now == "moving")
        self._remember(run)
        self._ask(run, mono, paused)
        self._ask_beam(run, mono)
        self._ask_helpers(run, mono, paused)
        if run.is_due("place", mono, PLACE_S):
            slowly = not run.is_due("slowly", mono, SLOWLY_S)
            if not run.stood and not (slowly and self.place.stood):
                self._stands_so(run)                   # a power cut does not wait for the end
                slowly = False
            self._keep_place(slowly)
        if self.wish.tries and mono - run.began > LASTED_S:
            self._want(True)                           # this time it lasts

    @staticmethod
    def _lines_gone(run: Run, keys: Iterable[str]) -> None:
        for key in keys:
            run.shapes.forget(key)                     # with his place he may come back

    def _look_round(self, run: Run, paused: str) -> None:
        turn = run.round
        if paused:
            turn.stop(run.at)
        if turn.go(run.at) and turn.sure:
            all_ = run.lines.all
            self.stand.looked({all_[k].ident: a for k, a in turn.sure.items() if k in all_}, turn.north)
            run.was_moved = False
            self._keep_or_tell()
            run.dots.forget()
            run.past.moved()
            log.info("movement radar: %d of %d directions are sure", len(turn.sure), turn.of)
        elif turn.ended is not None and run.at - turn.ended > SHOWN_S:
            run.round = None

    def _time(self, run: Run, at: float) -> None:
        """Go on to ``at``, a time of day, on the steady clock. A line counts for the second in
        which it came: when the engine is late for once, that must not look like a silence.
        Never backwards, also when somebody sets the clock meanwhile."""
        late = max(0.0, self.box.now() - at)
        run.at = max(run.at, self.box.mono() - late)

    def _follow_net(self, run: Optional[Run], mono: float) -> None:
        """In which network is the box? Its place there and its home count as soon as the router is known, or
        is another one, whether the radar is on or not. Where there is no router for a minute (the hotspot of
        the box, no network at all) the network counts that was used last."""
        net = self.box.home().router[1]
        if net:
            self._router_at = mono
        elif not self.places.net and mono - self._router_at >= ROUTER_S:
            net = room_book.load(self.box.config).net or self.places.last
        if net and net != self.places.net:
            self._enter(run, net)
        elif self.places.net and mono >= self._home_due:
            self._enter_home()

    def _enter_home(self) -> None:
        """The list of rooms shows those of the home behind this router. Said again now and then: somebody may
        have put back an older list. And soon, when it could not be written."""
        self._home_due = self.box.mono() + PLACE_S
        try:
            room_book.enter(self.box.config, self.places.net)
        except room_book.NotDone as why:
            self._home_due = self.box.mono() + AGAIN_S
            log.warning("movement radar: the network of now is not in the list of rooms: %s", why)

    def _follow_link(self, run: Run) -> None:
        """The box may be carried to another network while the radar is on: then the router is
        another one, and everything else goes on."""
        home, five = self.box.home(), self.five.channel
        link = home.link
        low = link is not None and link.low and run.bands != "5" \
            and self.box.board.channel in (None, link.low)
        high = link is not None and link.high and link.channel == five is not None
        here = (link.bssid, link.channel) if low or high else ("", None)
        if here != run.router:
            run.router = here
            run.lines.moved_on(here[0])
            self.teacher.elsewhere()                   # perhaps: the strengths will tell
        run.link = here if low else ("", None)
        run.asks = bool(here[0]) or link is not None and self._others_hear
        self._choice_of(run, self.places.net or here[0])
        if here[0] and home.router[1] and home.router[1] != self._router:
            if self._router:                           # another network, so another place
                self._other_place(run)
            self._router = home.router[1]
        if here[0]:
            run.lines.router(run.at, "Router" if self._to() == "your router" else "Access point",
                             home.router[0], link.signal)

    def _choice_of(self, run: Run, net: str) -> None:
        """Which lines count was chosen for each network."""
        if self.watch.net is None or net and net != self.watch.net:
            self.watch.enter(net)
            run.lines.choose(self.watch.now.takes, self.watch.now.off)

    def _enter(self, run: Optional[Run], net: str) -> None:
        """What is known of the home in this network, and where the box stands there: at the place of the last time when it
        is the network of the last time, else at a new one until it has found out more."""
        if self.places.net:
            self._last_strengths(run)
            self._keep_place()
        left = self.stand if self.places.net else self.stands.last(self.places.before(net))
        if left and not self.places.net:
            self._lessons_of_before(left)
        self._lessons_rest(left)
        if run:
            # A line stays for ten silent minutes. But whoever was left behind is not here: he gets no key, and says nothing
            # of what home this is.
            self._lines_gone(run, run.lines.leave(run.at, LEFT_S))
            self._lines_gone(run, run.lines.leave_for(self.places.keys(net)))
        place = self.places.enter(net, self._home, {
            x.ident: x.key for x in run.lines.all.values() if x.kind != "light" and x.key != ROUTER} if run else {})
        self.stands.trim(self._home)
        self._enter_home()
        place.room_id = place.room_id or self._room_meant(place.room)
        self.stand.at = self.stand.at or self.box.now()
        self._lessons_of(self.stand)
        if self.stand.worth or left and left.worth or self.teacher.taught:     # else nothing can be lost yet
            self._keep_or_tell()
        self._perhaps, self._carried_from = "", None
        self._new = "" if self.stand is left else self.stand.id
        self._listens_here()
        if run:
            run.lines.keys, run.stood = place.keys, dict(place.stood)
            if self.stand is not left:
                self._measure_anew(run)
            self._choice_of(run, net)
        self._each("enter", run, net)
        self._each("moved", run)
        if run and self.signals.worker.state != "off":         # else begin() tells it
            self.signals.enter(self._learned())
            self._note(run)

    def _learned(self) -> Optional[Dict[str, str]]:
        """Where the signal chain keeps what it learns of this place, None: nowhere, because
        nobody knows which one it is."""
        net = self.places.net
        name = hashlib.sha256(net.encode()).hexdigest()[:16]
        return {"file": str(files.folder(self.box.config) / "learned" / f"{name}.npz"),
                "net": net} if net else None

    def _note(self, run: Run) -> None:
        """From now on it is noted on the card what happens here; and what the card still knows of
        the last ten minutes comes back (``_card_recall``), for who opens the page now."""
        link = self.box.home().link
        self.records.begin(self.watch.net or "", link.ssid if link else "")
        self._card_waits = True

    def _keep_place(self, slowly: bool = False) -> bool:
        """The places of the box and the networks with the keys onto the card, as far as they are not there yet.
        First the places: the other file names one of them. ``slowly``: only when somebody has come or was
        put somewhere. How strong all arrive changes all the time, and that can wait. True: it is there.
        False: nobody knows yet of which network this is the place, or it could not be saved."""
        if not self.places.net:
            return False
        for name, said in ((STANDS, self.stands.written()), (PLACE, self.places.written())):
            rows = said["list"] if name == STANDS else said["nets"].values()
            lasts = json.dumps([*said.get("now", said.get("nets", ())),
                                *({k: v for k, v in row.items() if k not in ("stood", "beside")} for row in rows)])
            if slowly and lasts == self._written[name][1]:
                continue
            all_ = json.dumps(said)
            if all_ != self._written[name][0] and not self.box.store(name, said):
                return False
            self._written[name] = all_, lasts
        return True

    def _other_place(self, run: Run) -> None:
        """No address that a device had in the old network holds any more: here somebody else has
        it. The pings begin gently again."""
        self.asker.end()
        run.dots.forget()
        run.past.elsewhere()
        for x in run.lines.all.values():
            x.hour = maths.Hour()
            if x.key != ROUTER:
                x.ip = ""

    def _second(self, run: Run) -> None:
        """One second of all lines has ended."""
        every, row_of = list(run.lines.all.values()), self.rows.row_of
        self.rows.rows(run.lines)
        run.ear.second(run.at)
        for x in every:
            x.gain = run.shapes.second(x.key, x.judge.moving, run.at)
        run.shapes.choose(ROUTER, {x.key for x in every if x.watched})
        telling = [x for x in every if x.counts and x.level is not None]
        levels = [x.level * run.ear.says(x.ident) for x in telling]
        witnesses = self._witnesses((x.key, (*list(x.values)[:-1], v)) for x, v in zip(telling, levels))
        run.air.second(levels, run.at)
        # When 2.4 GHz is disturbed, 5 GHz is not: then those lines go on without the others.
        low = bool(self._low_disturbed(run))
        run.lines.deafen(low and any(x.band == "5" and x.watched and x.stands and x.lately
                                     for x in every))
        # Who turns round with the box makes every line restless himself.
        if self._turning(run) or self._disturbed(run):
            level = None
        else:
            level = maths.together(witnesses)
            if self.signals.moving:
                level = max(level or 0.0, SURELY)
        moving = run.judge.second(level, 1.0, at_once=len(witnesses) < 3)
        run.told = run.told if level is None else run.at
        # "Movement" stays for some calm seconds: the hour counts only those above the limit.
        moves = moving and level is not None and level > 1
        run.hour.second(None if level is None or moving is None else moves)
        run.curve.append(None if level is None else round(min(1.0, level / TOP), 2))
        if moves:
            run.moved = run.at
            self.place.beside.second(list(dict.fromkeys(row_of(x.key) for x, v in zip(telling, levels) if v > 1)))
        phones = [x for x in every if x.kind == "phone" and x.watched and self.rows.of(x.key).stands == x.key]
        run.dots.second(phones, run.sky.now, self._facing(run), run.at)
        self._teach(run, telling)
        self._in_rooms(run, bool(moving) and level is not None)
        if self.trial.now:
            self._try_out(run)
        if not self._turning(run) and (run.carried_off.second(every, row_of) or self._moved_while_off(run)):
            self._box_moved(run)

    def _teach(self, run: Run, telling: List[Line]) -> None:
        if self._taught_by != self._by():
            return
        strengths = {x.ident: x.fit.rssi for x in telling
                     if x.kind != "light" and x.fit.rssi is not None}
        shares: Dict[str, float] = {}                  # of each device, not of each line
        for x in telling:
            lead = self.things.lead(x.ident)
            shares[lead] = max(shares.get(lead, 0.0), min(1.0, x.level / TOP_SHARE))
        now = Second(shares, self._phones(run) or 0)
        if self.teacher.second(now, strengths, run.at) == "learned":
            self._keep_soon(TAUGHT, self._lessons_now)
        else:
            self.teacher.check(strengths)

    def _try_out(self, run: Run) -> None:
        """One more second of "Test it"."""
        said = None if run.judge.moving is None else Said(
            run.judge.moving, len(self.signals.breaths(run.lines.all)), self._least(run))
        if self.trial.second(said, run.at):
            self._keep_or_tell()                       # a result belongs to the place where the box stands

    def _disturbed(self, run: Run) -> str:
        """Why the waves say nothing now, in a sentence, "" when they do."""
        deaf = any(x.deaf for x in run.lines.all.values())
        return "" if deaf or run.bands == "5" else self._low_disturbed(run)

    def _low_disturbed(self, run: Run) -> str:
        """The same for 2.4 GHz alone: the two small radios hear nothing else."""
        if self.box.view_of("jam").get("verdict") in ("strong", "reserved"):
            return words.JAMMED
        return words.DISTURBED if run.air.disturbed(run.at) else ""

    def _look_at_board(self, run: Run) -> None:
        """Nothing about the board ends the radar. When it has begun again, all goes on with what is
        known of the lines; when it cannot keep up, there are fewer pings."""
        board = self.box.board
        if board.restarts != run.restarts:
            lived = self.box.mono() - run.listens
            run.restarts, run.back = board.restarts, True
            run.falls.append(run.at)
            self._each("fell", run)
            run.asked = run.missed = 0
            run.due.pop("waves", None)
            run.lines.numbers_anew()
            if self._others_hear:
                pass                                   # these have heard no pause
            elif run.at - run.told <= SHORT_S:
                run.judge.again()
            else:
                run.judge = maths.Judge()
            self.place.directions = self.place.directions.without_strangers()
            self._asked, self._waves_on = "", False
            log.warning("movement radar: the sensor board restarted after %.0f s, the radar goes on",
                        lived)
        if self.missing(addition=True):
            return
        if self._fallen():
            run.back = True
            self.box.wake_board()
            return
        if run.back and self._waves_on:
            run.back = False
        if self._misses(run) >= MISSED_TIMES:
            run.skips = True

    def _misses(self, run: Run) -> int:
        """In how many reports on end has the addition missed too many frames?"""
        said, before = self.box.board.addition, run.said
        if said is None or before is None:             # it began without the board
            run.said = said
            return 0
        lost = said.lost - before.lost
        seen = said.seen - before.seen + lost
        if said is not before and seen >= MISSED_OF:
            run.said, run.skips = said, lost > SKIPS * seen
            run.missed = run.missed + 1 if lost > MISSED * seen else 0
        elif seen < 0:                                 # it counts from the beginning again
            run.said = said
        return run.missed

    def _picture(self, run: Run) -> None:
        """Where every device stands now, and over whom something moves. One point and one ray for each: that
        of the line that speaks for it."""
        lines, all_ = run.lines, run.lines.all
        self.rows.rows(lines)
        rows = self.rows.speak(all_, self.signals.said.get("lines") or {})
        whole, speaks = {r.key: self._whole(run, r) for r in self.rows.bound}, {r.stands: r.key for r in rows}
        lines.note(run.at, speaks)
        run.spots = places([whole.get(r.key) or all_[r.key] for r in rows], self.place.directions,
                           self.place.beside, run.at)
        telling = {speaks[x.key]: x for x in lines.telling() if x.key in speaks}
        shares = {k: x.loud for k, x in telling.items()}
        if self.signals.moving and not any(v > EDGE for v in shares.values() if v is not None):
            shares = {k: x.share for k, x in telling.items()}      # only the signal chain has noticed it
        rays = [Ray(k, *run.spots[k][:2], v, run.spots[k].known)
                for k, v in shares.items() if v is not None]
        run.sky.turn(rays, bool(run.judge.moving), run.at)
        run.spots = run.dots.spots(run.spots, self.rows.row_of)

    def _show(self, run: Run, mono: float, paused: str) -> None:
        if paused:
            now, run.listens = "paused", mono
            if paused not in ("restart", "board") or \
                    run.now == now and mono - run.since > SHORT_S:
                run.judge = maths.Judge()              # after so long it must find out anew
        else:
            now = {True: "moving", False: "still", None: "unsure"}[run.judge.moving]
            if now == "unsure" and mono - run.listens < BEGINS_S:
                now = "begins"
        if now != run.now:
            run.now, run.since = now, mono

    def _how_sure(self, run: Run) -> None:
        """In percent, for what it says now. Without the signal chain nothing is known of that."""
        signals, sure = self.signals, run.sure
        now, all_ = "" if self._turning(run) or self._disturbed(run) or not signals.said \
            else run.now, run.lines.all
        sure.hear(signals.evidence if signals.said else None, signals.shows)
        if run.is_due("sure", self.box.mono(), 1.0) or now != sure.now:    # never beside another word
            low = [b for b in signals.breaths(all_)
                   if not b.ears and any(all_[k].band == "2.4" for k in b.keys)]
            count = {x.band for x in all_.values() if x.counts and x.share is not None}
            five = signals.moving and not signals.shows if now == "moving" else count == {"5"}
            sure.second(now, signals.seen_by(all_, self.rows.row_of), len(low), self._least(run),
                        self.trial.results, five, self.extra.instead(
                            now, signals.shown_at, all_, signals.by_ear) if self.extra.there else "")

    def _remember(self, run: Run) -> None:
        """This second, for who looks back: ten minutes in memory, days on the card. There nothing is
        noted of the devices of other networks."""
        if int(run.at) <= run.noted:
            return
        run.noted = int(run.at)
        lines, moves = run.lines.all, run.now == "moving"
        still = self.signals.breaths(lines) if run.now in ("moving", "still") else []
        shares = {k: x.share for k, x in lines.items() if x.counts}
        clouds = [c.shown() for c in run.sky.now] if moves else []
        speed, kept = self.signals.speed if moves else None, [b.keys[0] for b in still]
        rooms = (self.lit.named, *self.lit.also)
        run.past.second(run.noted, run.now, run.judge.much, shares, clouds, speed, kept, rooms)
        ours = {k for k, x in lines.items() if x.kind != "light"}
        self.records.second(self.box.now() - (self.box.mono() - run.noted),
                            MUCH if moves and run.judge.much else STATES[run.now],
                            {k: v for k, v in shares.items() if k in ours}, clouds, speed,
                            [k for k in kept if k in ours], rooms, self._card_bound(ours))
        if run.is_due("scene", self.box.mono(), LINES_S):
            self.records.scene(self._card_scene(run))

    def _stands_so(self, run: Run, anew: bool = True) -> None:
        """How strong all arrive where the box stands now. When most arrive quite differently than is known of this place
        it is another one, and that is found out in a moment or after the next start: nothing is written over. They become
        known one after the other, so what is known from before of a single one who does stays as well. And what is known
        of who has not said enough yet stays for ten minutes, then until it is written down ``anew`` with enough of them
        to tell the place by, or most of those who were known here."""
        now, before, late = self._strengths(run), self.stand.stood, self.box.mono() - self._since >= LATE_S
        if not now or carried(before, now, self.things.lead):
            return
        if anew and late and (len(now) > ENOUGH or 2 * len(now.keys() & before.keys()) > len(before)):
            self._of_now = set(now)
        else:
            now = {k: dbm for k, dbm in now.items()
                   if late and k in self._of_now or abs(dbm - before.get(k, dbm)) < MOVED_DB}
            self._of_now.update(now)
            now = {**before, **now}
        self.stand.stood, self.stand.router = now, self._router_line(run)

    def _end(self, why: str) -> None:
        """``why``, for the card: "off", "broken", or "stop" when the program ends."""
        if self.run:
            self._each("end", self.run)
            self.run.ear_wanted = False                # the adapter goes back within a second
            if not self.run.stood:                     # else nobody has found out yet whether it is that place
                self._stands_so(self.run)
            self._keep_place()
        self.records.end(why)
        self.run, self.broken = None, why == "broken"
        self.teacher.pause()
        self.trial.stop()
        self.signals.end()
        self.box.quick(self.key, False)
        self.box.need_addition(self.key, False)
        self.asker.end()
        self.box.ping(self.key, "")
        self.five.turn(False)                          # the chip goes back
        self.extra.rest()
        self._measure(self.box.mono())

    # --- the pings ------------------------------------------------------------------
    def _may(self, ip: str) -> bool:
        """May this address get a ping? Everybody in the network that the box is on, but not who
        is to be left alone: by the settings, or because the house hangs on it."""
        d = self.box.known().by_ip(ip)
        return ip not in self.box.settings.leave_alone and not self._alone(d) \
            and not self._is_alone(self._seen_at.get(ip, "")) and self.box.may_ask(ip)[0]

    def _alone(self, d: Optional[Device]) -> bool:
        alone = self.box.settings.leave_alone
        return d is not None and (d.kind == "hub" or d.mac in alone or d.ip in alone)

    def _is_alone(self, ident: str) -> bool:
        """The same by the hardware address: also when it has got another address since the last
        scan, or no scan has ever seen it."""
        book, mac = self.box.known(), mac_key(ident)
        return bool(mac) and (mac in self.box.settings.leave_alone or self._alone(book.exact(mac))
                              ) or self._alone(book.by_key(ident))

    def _hides(self) -> bool:
        """Is somebody to be left alone of whom nobody knows where he is? Then no address can be
        tried: it might be his."""
        book, seen = self.box.known(), set(self._seen_at.values())
        return any(mac and mac not in seen and not ((d := book.exact(mac)) and d.ip)
                   for mac in map(mac_key, self.box.settings.leave_alone))

    def _ask(self, run: Run, mono: float, paused: str) -> None:
        lines, asker = run.lines, self.asker
        if paused or not run.asks:
            if asker.busy:
                asker.end()
            self.box.ping(self.key, "")
            return
        if run.is_due("find", mono, FIND_S):
            self._find(run, mono)
        if not run.is_due("plan", mono, PLAN_S):
            return
        if asker.broken:                               # then the router alone, by the program ping
            ip = lines.all[ROUTER].ip if ROUTER in lines.all else ""
            self.box.ping(self.key, ip if self._may(ip) else "", RATE)
            return
        angles = {k: angle_of(s.x, s.y) for r in self.rows.rows(lines) if (s := run.spots.get(r.key)) is not None
                  for k in r.lines}
        lost, run.lost = run.lost, self.box.board.dropped
        harm = "the addition skips frames" if run.skips else \
            "the board loses frames" if None not in (lost, run.lost) and run.lost > lost else ""
        run.skips = False
        more = self._more(run, mono)
        asker.plan(run.turns.share_out({k: x for k, x in lines.all.items()
                                        if not self._is_alone(x.ident)},
                                       self._may, asker.pace.now, angles, mono,
                                       TURN_RATE if self._turning(run) else plan.FULL,
                                       self.signals.wants, bool(self.signals.said),
                                       self.extra.hears, more), harm)

    def _ask_beam(self, run: Run, mono: float) -> None:
        """The board thins every line out to 33 waves a second. Not those that the signal chain
        wants to see closely."""
        numbers = self.signals.beams(run.lines)
        if numbers and run.is_due("beam", mono, BEAM_S):
            self.box.board.send(protocol.command("beam", ",".join(map(str, numbers))))

    def _ask_helpers(self, run: Run, mono: float, paused: str) -> None:
        """The USB adapter only while somebody looks, the two small radios now and then. The quick
        cable all the time: raw waves come over no other, and a breath takes a minute to find."""
        looks = not paused and self.box.watched(self.key)
        self.box.quick(self.key, not paused and (looks or self.signals.worker.state != "cannot"))
        run.ear_wanted = looks
        if looks and run.is_due("ear", mono, EAR_REST_S):
            ours = sorted((x for x in run.lines.all.values() if x.kind != "light" and x.watched),
                          key=lambda x: -(x.rssi or -99))
            macs = [m for x in ours if (m := mac_key(x.ident))]
            if macs:
                self.box.adapter(self.key, run.ear.listen(
                    macs, lambda: self.box.stopping() or not run.ear_wanted),
                    lambda result, error: None, self.box.board.channel)
        if not paused and run.air.wants(mono) and self.box.config.esp_active_sweep:
            if self.box.board.resting is not False and self.box.sweep(
                    PASSES, lambda frame, why: None, self.key):
                run.air.asked(mono)
            else:
                run.air.refused(mono)

    def _find(self, run: Run, mono: float) -> None:
        """Devices that are heard but were never scanned have no address yet."""
        seen = self.neighbours()
        self._seen_at.update(seen)
        self.asker.keep(self._may)                     # whoever is to be left alone since then
        self._remind(run, mono)
        missing = [x for x in plan.nameless_of(run.lines.all) if not self._is_alone(x.ident)]
        if not missing:
            return
        table = {mac: ip for ip, mac in reversed(seen.items())}
        for x in missing:
            x.ip = table.get(mac_key(x.ident), "")
        if any(x.watched and not x.ip for x in missing) and mono - run.found > plan.AGAIN_S \
                and not self._hides():
            run.found = mono
            known = set(seen)
            self.asker.look([ip for ip in plan.addresses(self.box.home().router[0])
                             if ip not in known and self._may(ip)])

    def _remind(self, run: Run, mono: float) -> None:
        """Devices that are heard but that the kernel has lost are asked directly."""
        reached = self.reached()
        adapter = reached.get(self.box.home().router[0], "")
        pairs = run.turns.lost({k: x for k, x in run.lines.all.items() if not self._is_alone(x.ident)},
                               reached, self._may, mono) if adapter else []
        if pairs:
            self.box.job("remind", lambda: plan.remind(adapter, pairs), self._reminded)

    def _reminded(self, why: Optional[str], error: Optional[Exception]) -> None:
        why = why if error is None else str(error) or type(error).__name__
        if why and why != self._unable:
            log.info("movement radar: lost devices cannot be asked directly: %s", why)
        self._unable = why or ""

    # --- what it needs of the board, only while it is used -----------------------------
    def _measure(self, mono: float) -> None:
        """Have the board measure the waves, or not any longer: the router's, which every
        addition can, and everybody's, which only the newer one can."""
        said, run = self.box.board.addition, self.run
        measures = run is not None and run.bands != "5" and not self._pause()
        whose = run.link[0] if measures else ""
        if said is None or not said.on:                # it measures nothing; the engine will
            if not measures:                           # switch it on if that is wanted
                self._asked = ""
            self._waves_on = False
            return
        self._everybody(measures, said, mono)
        if whose == self._asked:
            # Lost on the way, left over from before a restart, or the addition was off for a
            # moment: say it once more, but never in a loop to a board that does not obey.
            if said.motion == bool(whose):
                self._repaired = False
                return
            if self._repaired or mono - self._asked_at < REPAIR_S:
                return
            self._repaired = True
        else:
            self._repaired = False
        self._asked, self._asked_at = whose, mono
        self.box.board.send(protocol.command("motion", "on", whose) if whose else
                            protocol.command("motion", "off"))

    def _everybody(self, wanted: bool, said: protocol.Status, mono: float) -> None:
        """The lines of everybody are lent for 20 seconds at a time. An older addition answers
        such a command with its status and nothing else: after some tries it is left alone. One that
        has given them before only hears nobody now."""
        run = self.run
        if not wanted:
            if self._waves_on:
                self._waves_on = False
                self.box.board.send(protocol.command("waves", "off"))
            return
        if (run.asked < TRIES or run.lines.many) and run.is_due("waves", mono, LEASE_S):
            self._waves_on = True
            run.asked += 1
            limit = self.signals.loudest                       # above it there is only the box
            self.box.board.send(protocol.command("waves", "on", "" if limit is None else
                                                 str(limit)))

    def calm(self) -> None:
        self._end("broken")
        self._again_at = self.box.mono() + max(BROKEN_S, self.wish.wait)

    def stop(self) -> None:
        self._end("stop")
        self._stop_walk()
        self.extra.stop()

    def clock_moved(self, seconds: float) -> None:
        self.records.clock_moved(seconds)
        self._card_waits = True                        # what came back from the card is of another time than it seemed

    # --- names ------------------------------------------------------------------------
    def _names(self) -> Dict[str, str]:
        """What the networks around are called, by the address of their access point."""
        home = self.box.home()
        names = {s.mac: s.ssid for s in self.box.presence.points(self.box.mono()) if s.ssid}
        names.update({b: p.ssid for b, p in home.points.items() if p.ssid})
        return names

    def _maker(self, mac: str) -> str:
        if mac not in self._makers:
            self._makers[mac] = maker_for(mac, self.box.config)
        return self._makers[mac]

    def _to(self) -> str:
        """What the box is connected to, in words: many homes have more than the router."""
        home = self.box.home()
        bssid = home.link.bssid if home.link else ""
        other = bssid and home.router[1] and not same_device(bssid, home.router[1], router=True)
        return "your access point" if other else "your router"

    # --- shown --------------------------------------------------------------------
    def view(self, now: float) -> dict:
        return self._as_told(self._view(now))          # the word is about the rooms that somebody watches

    def _view(self, now: float) -> dict:
        run, to = self.run, self._to()
        own = {"now": "off", "can": False, "ended": False, "to": to, "hour": [], "place": "",
               "returns": not run and self.wish.on,       # it goes on by itself
               "pinging": False, "fitted": False, "hint": "", "disturbed": "",
               "map": {"points": []}, "looked": False, "beside": False, "lines": [], "found": 0,
               "using": 0, "waits": 0, "helping": [], "where": "", "places": None, "least": None,
               "people": None, "carried": None, "round": None, "teach": None, "exam": None,
               "many": "", "still": [], "still_say": "", "turning": [], "turning_say": "",
               "speed": None, "signals": None, "test": None, "watch": None,
               "rooms": {},
               "sure": None, "sure_say": "",
               "simple": self.box.settings.radar_simple, "bands": self._bands(run),
               "records": self.records.view(now), "ears": self._ears(),
               "kept": {"say": ""}, "falls": {"n": 0, "last": None, "measured": None, "caught": 0, "say": ""}}
        if run:
            return self._running(run, own, to)
        self._joined(own, None)
        way = self._in_the_way()
        if way:
            own["hint"] = self._hint() if way["state"] == "not_installed" and self._ready() else ""
            return {**way, **own, "ended": True}
        own.update(can=True, ended=self.wish.on, hint=self._hint())
        if self.wish.on:
            left = max(0.0, self._again_at - self.box.mono())
            return self.short("waiting", words.goes_on_in(left, self.broken), words.GOES_ON, "none",
                              **own)
        headline, why = words.IS_OFF
        return self.short("off", why, headline, "none", **own)

    def _running(self, run: Run, own: dict, to: str) -> dict:
        disturbed, watch = self._disturbed(run), self._watched(run)
        state, headline, why, level = self._words(run, disturbed, watch)
        own.update(self._shown(run, disturbed, watch))
        return self.short(state, why.format(to=to), headline, level, **self._joined(own, run))

    def _joined(self, own: dict, run: Optional[Run]) -> dict:
        """The view with what all subjects have for it, and the one question of now."""
        question = self._question(run)
        own["question"] = question.shown() if question else None
        own["unread"] = " ".join(filter(None, (words.unread(files.unread(self.box.config)), self._news_now())))
        return join(own, self._each("view", run))

    def _question(self, run: Optional[Run]) -> Optional[Question]:
        """Many things could be asked at once. The box asks one: the first by its rank that nobody has put
        away."""
        asked = [x for each in self._each("question", run) for x in each if not self.kept.rests(x[1].rests_as)]
        return min(asked, key=lambda x: x[0])[1] if asked else None

    def _do_answer(self, args: dict) -> Answer:
        """The answer to that question: its ``id`` and ``yes`` true, false or "later". Another page may have
        answered it meanwhile, and then something else is asked."""
        question, yes = self._question(self.run), args.get("yes")
        if question is None or question.id != args.get("id"):
            return Answer(False, words.ANSWERED)
        if question.no == LATER and yes in (False, "later") or question.later and yes == "later":
            kept = self.kept.put_away(question.rests_as)
            return Answer(kept, "" if kept else words.NOT_SAVED)
        if yes is True and question.yes or yes is False and question.no:
            return question.answer(yes)
        return Answer(False, words.NO_ANSWER)

    def _words(self, run: Run, disturbed: str, watch: dict) -> Tuple[str, str, str, str]:
        """What is said in large letters, and why: state, headline, why, level."""
        state, headline, why, level = RUNNING[run.now]
        if run.now == "paused":
            headline, why = PAUSED[self._pause() or "scan"]
        elif self._turning(run):
            headline, why = words.TURNS, run.round.say
        elif disturbed:
            headline, why, level = words.DISTURBED_WORD, disturbed, "note"
        if watch["none"] and run.now in ("begins", "still", "unsure") and not disturbed:
            state, headline, why, level = "waiting", words.NOTHING_LEFT, watch["none"], "note"
        elif run.now == "still" and watch["quiet"] and not self._turning(run):
            headline = watch["quiet"]
        elif not run.lines.simple and run.now in ("begins", "unsure") and not self._turning(run) \
                and not disturbed:
            headline, why, level = self._not_yet(run, headline, why, level)
        return state, headline, why, level

    def _shown(self, run: Run, disturbed: str, watch: dict) -> dict:
        """All other fields of the view while it runs."""
        lines, mono = run.lines, self.box.mono()
        places_ = run.sky.places if run.now in ("moving", "still") and not disturbed \
            and not self._turning(run) else None
        phones = self._phones(run)
        telling, rows = lines.telling(), self.rows.rows(lines)
        breaths, turning = [], []
        if run.now in ("moving", "still") and not disturbed:
            breaths, turning = self.signals.breaths(lines.all), self._devices(self.signals.turning(lines.all))
        speed = self.signals.speed if run.now == "moving" else None
        chain = self.signals.state(run.at)
        least = None if places_ is None else self._least(run)
        if run.is_due("lines", mono, LINES_S):
            run.shown = [self._row(r.key, lines.all[r.stands]) for r in rows if lines.all[r.key].watched]
        pinging = self.asker.busy or bool(self.box.pinging(self.key))
        out = dict(
            now=run.now, hour=_hour(run.hour), pinging=pinging, hint=self._hint(),
            fitted=any(x.fit.known for x in telling),
            map={"points": self._points(run), "n": run.past.map},
            looked=self._facing(run), lines=run.shown,
            beside=not self._facing(run) and self.place.beside.told,
            found=len(rows), using=len(self._devices(x.key for x in telling)),
            waits=self._waiting(run) if pinging else 0,
            helping=self._helping(run, pinging), where=self._where(run),
            disturbed=disturbed, places=places_, carried=phones,
            least=least, many="" if least is None else words.many(
                least, run.now == "moving", len(breaths), phones or 0, speed),
            still=[{"key": keys[0], "keys": keys, "rate": round(b.rate),
                    "near": words.named(self._device(run, keys[0]))} for b in breaths if (keys := self._devices(b.keys))],
            still_say=self._still_say(run, breaths, chain),
            turning=turning, turning_say=words.turns([self._device(run, k) for k in turning]),
            speed=speed, watch=watch, signals={**chain, "say": words.signals(
                chain["state"], chain["breath_in"])}, test=self._test(run),
            people=self._people(run), round=run.round.view() if run.round else None,
            teach=self._lessons(run, phones), exam=self._exam(), sure=dict(run.sure.said),
            sure_say=run.sure.say, falls=self._falls(run),
            kept={"say": words.kept(**self.signals.kept)})
        if self.extra.there:
            out["ears"] = self._ears(lines, self.signals.heard_by())
        return out

    def _ears(self, *more) -> dict:
        book = room_book.load(self.box.config)
        return self.extra.view(book, book.name(self._room_of_box()), *more)

    def _bands(self, run: Optional[Run]) -> dict:
        """Which bands count, how many lines each has, and how the ear for 5 GHz is."""
        of = self.box.settings.radar_bands
        out = {"of": of, "say": "", "five": self.five.view(run is not None and of != "2.4"),
               "lines": {}, "measured": {}}
        if run is not None:
            watched = [x for x in run.lines.all.values() if x.watched]
            out["lines"] = {b: sum(x.band == b for x in watched) for b in BANDS}
            out["measured"] = {b: sum(x.band == b and x.lately for x in watched) for b in BANDS}
            if any(x.deaf for x in watched):
                out["say"] = words.LOW_DISTURBED
        return out

    def _falls(self, run: Run) -> dict:
        """The restarts of the board in the last hour, how much of it the radar listened, and how many restarts
        the board has spared it since it was switched on."""
        last = [at for at in run.falls if run.at - at < 3600]
        share = round(100 * sum(run.heard) / len(run.heard)) if run.heard else None
        at = self.box.now() - (run.at - last[-1]) if last else None
        caught = self.box.board.caught - run.caught
        say = [words.falls(len(last), share)] if last and share is not None else []
        return {"n": len(last), "last": at, "measured": share, "caught": caught,
                "say": " ".join(say + [words.caught(caught)] * (caught > 0))}

    def _not_yet(self, run: Run, headline: str, why: str, level: str) -> Tuple[str, str, str]:
        """Only the signal chain decides, and it says nothing. Is it not there, or does it learn?"""
        chain = self.signals.state(run.at)
        state = chain["state"]
        if state == "cannot" or run.now == "unsure" and state in words.NO_CHAIN:
            return (*words.NO_CHAIN[state], "warn")
        learned = self.signals.learns(run.lines.all)
        if state in ("learns", "on") and learned is not None:
            return words.LEARNING[0].format(n=learned), words.LEARNING[1], "none"
        return headline, why, level

    def _least(self, run: Run) -> int:
        """So many people at least. Not by the clouds: one person who walks is two of them now and
        then, because walls send his waves to lines on the other side."""
        return max(int(run.now == "moving"), self._phones(run) or 0, self.signals.least,
                   len(self.signals.breaths(run.lines.all)))

    def _still_say(self, run: Run, breaths: list, chain: dict) -> str:
        """Who keeps still, or why nobody is said to. "" where nobody can be found by breath."""
        if breaths:
            return " ".join(words.keeps_still(b.rate, self._device(run, b.keys[0])) for b in breaths)
        none = words.NO_BREATH if self.watch.now.every else words.NO_BREATH_WATCHED
        return none if chain["state"] == "on" and run.now == "still" else ""

    def _test(self, run: Run) -> Optional[dict]:
        trial = self.trial
        if not trial.now and not trial.results:
            return None
        step = "choose" if not trial.now else "run" if trial.counts(run.at) else "ready"
        return {"step": step, "what": trial.now.what if trial.now else "",
                "next": self._steps_left(), "steps": self._steps(), "say": words.test(trial),
                "done": [[what, right, of] for what, (right, of) in trial.results.items()],
                "total": list(trial.total) if trial.total else None}

    def _points(self, run: Run) -> List[dict]:
        """One entry for each device. What is measured is that of the line that speaks for it."""
        out, all_, wished = [], run.lines.all, self._wished()
        more = [getattr(self, name) for name in CALLED["point"]]
        chosen, asked, ears = self.watch.now.chosen, run.turns.asked, self.extra.there
        usual, rates = self.asker.usual(), self.asker.rates()
        if run.is_due("more", self.box.mono(), LINES_S):
            self._more_anew()
        for row in self.rows.rows(run.lines):
            x, s = all_[row.stands], run.spots.get(row.key)
            if s is None:                              # it came a moment ago
                s = Spot(0.0, 1.0, False)
            device = self._whole(run, row)
            stands = device.kind in ("router", "fixed")
            out.append({"key": row.key, "name": device.name, "kind": device.kind, "band": x.band,
                        "x": s.x, "y": s.y,
                        "known": s.known, "ring": device.ring or 3, "on": x.on, "watched": x.watched,
                        "picked": bool(chosen) and any(all_[k].ident in chosen for k in row.lines),
                        "used": x.watched and (x.share is not None or row.key in asked or any(
                            all_[k].share is not None or k in asked for k in row.lines[1:])),
                        "more": self._asked_more(run, row, usual, rates, wished),
                        "carried": x.carried() if device.kind == "phone" else None, "near": device.room,
                        "room": self.things.word(x.ident) if stands else None,
                        "in": self.things.shown(x.ident) if stands else None})
            if ears and (letter := "".join(self.extra.letter_of(all_[k].ident) for k in row.lines)[:1]):
                out[-1]["ear"] = letter                # it has a sign of its own
            for fields in more:                        # mostly nobody has anything to add
                if given := fields(run, row):
                    join(out[-1], (given,))
        return out

    @staticmethod
    def _row(key: str, x: Line) -> dict:
        """The device ``key`` in numbers: those of the line that speaks for it."""
        return {"key": key, "share": None if x.share is None else round(x.share, 2),
                "samples": round(x.measured), "limit": round(x.fit.limit), "fitted": x.fit.known,
                "hour": _hour(x.hour)}

    def _helping(self, run: Run, pinging: bool) -> List[str]:
        """Who helps now, in words that can stand on the page."""
        book, low = self.box.known(), run.bands != "5"             # these two hear 2.4 GHz only
        return [name for name, helps in (
            ("Sensor board", low and not self.missing(addition=True)),
            ("Pi's Wi-Fi", pinging),
            ("Built-in Wi-Fi on 5 GHz", self.five.hears),
            *((f"Ear in {room}", True) for room in self.extra.helping),
            ("USB adapter", run.ear.helps),
            ("Two small radios", low and run.at - run.air.looked < 90),
            ("Address book", any(book.by_key(x.ident) for x in run.lines.all.values())),
            ("Phone compass", run.dots.helps(run.at))) if helps]

    def _people(self, run: Run) -> Optional[dict]:
        """How many people move. Only from a model that has passed its examination here."""
        school = self.teacher.schools["people"]
        n = school.now if run.now == "moving" and self._knows() else None
        if not n or school.exam is None or not school.exam.ok:     # 0: who sits still is not seen
            return None
        most = max(school.rounds[1])
        return {"n": n, "say": words.people(n, n == most), "right": school.exam.words}

    def _knows(self) -> bool:
        """Do the examples say something about what is watched here?"""
        return bool(self.teacher.here) and self._taught_by == self._by()

    def _lessons(self, run: Run, phones: Optional[int]) -> Optional[dict]:
        teacher = self.teacher
        lesson, school = teacher.lesson, teacher.schools[teacher.last]
        if lesson is None and not school.rounds[0] and not teacher.short:
            return None
        step = ("rest" if lesson.label == 0 else "walk") if lesson else \
            "result" if school.exam and not (school.rounds[0].keys() - school.rounds[1].keys()) \
            else "choose"
        return {"step": step,
                "n": lesson.label if lesson else None,
                "turn": lesson.turn if lesson else None, "proposed": phones, "done": school.done(),
                "say": words.lesson(lesson) if lesson else words.SHORT if teacher.short else
                words.next_lesson(school)}

    def _exam(self) -> Optional[dict]:
        school = self.teacher.schools[self.teacher.last]
        if school.exam is None:
            return None
        return {"ok": school.model is not None, "say": words.exam(school),
                "right": school.exam.right, "of": school.exam.of}

    def _phones(self, run: Run) -> Optional[int]:
        """How many phones are being carried now. None: there is none that could tell. One with two addresses is
        one phone."""
        told: Dict[str, bool] = {}
        for x in run.lines.all.values():
            if x.kind == "phone" and x.watched and not x.laptop and (t := x.carried()) is not None:
                key = self.rows.row_of(x.key)
                told[key] = told.get(key, False) or t
        return sum(told.values()) if told else None

    def _where(self, run: Run) -> str:
        """In which rooms, as far as they are lit; else on which side. That it is not sure is only said where the
        walk has shown that rooms can be told apart, and not when it is likely in one that was deleted."""
        if run.now != "moving":
            return ""
        name, rooms = self._rooms_book.name, self.walk.rooms
        said = room_words.where(name(self.lit.named), [name(r) for r in self.lit.also])
        if said:
            return said
        nowhere = likeliest(merged(rooms.all_chances, rooms.into))[0] == ""
        unsure = self._tells_apart(run) and not nowhere
        return " ".join(filter(None, (room_words.NOT_SURE if unsure else "", self._side(run))))

    def _side(self, run: Run) -> str:
        if not run.sky.now:
            return ""
        fixed = {r.key: (self._whole(run, r), run.spots[r.key]) for r in self.rows.rows(run.lines)
                 if r.key in run.spots and run.lines.all[r.stands].kind in ("router", "fixed")}
        return words.direction(run.sky.now, fixed)

    def pulse(self, now: float) -> Optional[dict]:
        run = self.run
        if run is None:
            return None
        mono = self.box.mono()

        def ago(at: Optional[float]) -> Optional[int]:     # no older than the curve of the hour
            return None if at is None else min(3600, max(0, int(mono - at)))
        clouds, rows = [c.shown() for c in run.sky.now], self.rows.rows(run.lines)
        own = {"now": run.now, "lasts": ago(run.since), "much": run.judge.much,
               "moved": ago(run.moved),
               "series": [None] * (60 - len(run.curve)) + list(run.curve),
               "waves": run.lines.rows.shown([r.key for r in rows]),
               "beam": self.rows.row_of(self.asker.beam) or None,
               "cloud": clouds[0] if clouds else None, "clouds": clouds,
               "trail": run.sky.trail(run.at), "moves": self._dots(run),
               "shape": run.shapes.shown(run.at),
               "round": self._turns_round(run),
               "teach": {"left": self.teacher.left(run.at), "of": AWAY + MINUTE}
               if self.teacher.lesson else None,
               **self._chain(run)}
        return join(own, self._each("pulse", run))

    def _chain(self, run: Run) -> dict:
        """What the signal chain hears, twice a second."""
        signals, sure = self.signals, run.sure
        left = self.trial.left(run.at) if self.trial.now else None
        return {"still": [{"key": keys[0], "keys": keys, "rate": b.rate, "sure": b.sure,
                           "swing": b.swing} for b in signals.breaths(run.lines.all) if (keys := self._devices(b.keys))]
                if run.now in ("moving", "still") else [],
                "speed": signals.speed if run.now == "moving" else None,
                "chain": self._by_device(signals.shown()), "asks": self._by_device(signals.wants, max),
                "inside": signals.inside,
                "prints": self._by_device(signals.prints), "whose": signals.owners, "rooms": self._heard_in(run),
                "doubt": signals.doubt,
                "sure": dict(sure.said), "sure_say": sure.say, "evidence": sure.evidence,
                "test": {"left": left[0], "of": left[1]} if left else None,
                **(self.extra.pulse(signals.by_ear, signals.heard_by()) if self.extra.there else {})}

    def _heard_in(self, run: Run) -> dict:
        """How loud every line is beside what is usual on it, in dB, and what follows for the rooms: the chances
        of the model as they are, for "How it calculates". Which rooms are lit is ``self.lit``."""
        rooms, chances = self.walk.rooms, {}
        for room, p in rooms.all_chances.items() if run.now == "moving" and self._lit_walked() \
                and not self.walk.walking else ():
            id_ = self._plan_room(room)
            if id_:
                chances[id_] = chances.get(id_, 0.0) + p
        return {"in": self._plan_room(rooms.room) or None if self.walk.walking else None,
                "lines": {k: [_tenth(x["now"]), _tenth(x["usual"])]
                          for k, x in self.signals.shifts().items()},
                "chances": {room: round(p, 2) for room, p in sorted(chances.items(), key=lambda x: -x[1])}}


def _tenth(value: Optional[float]) -> Optional[float]:
    return None if value is None else round(value, 1)


def _hour(hour: maths.Hour) -> List[Optional[int]]:
    minutes = [None if m is None else round(100 * m) for m in hour.minutes()]
    minutes = (minutes + [round(100 * hour.running())] if hour.running() else minutes)[-60:]
    return [None] * (60 - len(minutes)) + minutes
