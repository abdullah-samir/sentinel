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
and with ``motion_watch`` he chooses which lines count.

It needs no preparation and no certain network: a person switches it on, and whatever can be heard
joins by itself. What would give more is said in one sentence, the ``hint``. It stays on until it is
switched off. A scan or a walk with the box only pauses it, and so does a restart of the board (the
chip's own Wi-Fi falls now and then while waves are measured): some seconds later it goes on with
all that it knew. After a restart of the program or of the box it goes on by itself, too.

What stays on the card: what happened (``motion_record``: the days, for as long as somebody wants,
and nothing of the devices of other networks), who had which key and where he stands
(``motion_place``), what the waves of each device look like (``signals/shelf``), which lines
somebody has chosen (``motion_watch``) and the examples of "Teach" and of the walk through the rooms,
as numbers without a time. A person's breath is never written down, and no event is raised.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import time
from collections import deque
from dataclasses import dataclass, field, replace
from typing import Deque, Dict, List, Optional, Tuple

from core import device_names
from core.bands import BANDS
from core.device_kinds import same_device
from core.oui import mac_key, maker_for
from core.radio import files, motion_math as maths, motion_plan as plan, protocol, settings
from core.radio.files import number
from core.radio.known import Device
from core.radio.measure import Measurer
from core.radio.motion_ask import Asker
from core.radio.motion_cloud import Ray, Sky
from core.radio.motion_ears import Ears
from core.radio.motion_five import FiveEar
from core.radio.motion_help import EAR_REST_S, PASSES, Disturber, SecondEar
from core.radio.motion_lines import EDGE, ROUTER, TOP as TOP_SHARE, Line, Lines
from core.radio.motion_map import MOVED_DB, Directions, Moved, Spot, angle_of, places, point
from core.radio.motion_more import ASLEEP_MS, MOST, OF_PHONE, More, Seen
from core.radio.motion_move import Dots
from core.radio.motion_past import MUCH, STATES, Past
from core.radio.motion_people import AWAY, MINUTE, Second, Teacher
from core.radio.motion_place import LASTED_S, PLACE, WISH, Place, Places, Wish
from core.radio.motion_record import Records
from core.radio.motion_rooms import Guess
from core.radio.motion_round import SHOWN_S, LookRound
from core.radio.motion_shape import Shapes
from core.radio.motion_signals import Signals
from core.radio.motion_sure import Sure
from core.radio.motion_test import STEPS, Said, Trial
from core.radio.motion_walk import FILE as WALK, Homes, RoomWalk, seconds_ago
from core.radio.motion_watch import FILE as CHOSEN, Watch
from core.radio import motion_words as words
from core.radio.motion_words import HINTS, NOT_NOW, PAUSED, RUNNING
from core.radio.parts import Answer, Part, part
from core.radio.places import room_of
from core.radio.signals.worker import Worker

log = logging.getLogger("sentinel.radio")

BEGINS_S = 10                              # so long it may listen before it says "cannot tell"
RATE = 20                                  # pings a second to the router when it is asked alone
# The addition skips frames that come in one bunch, which costs nobody anything: on the real board
# one of 900. At this share the pings become fewer. Only when it misses the second one, in two
# reports (a minute) on end, it cannot keep up.
SKIPS, MISSED, MISSED_OF, MISSED_TIMES = .05, .10, 200, 2
REPAIR_S = 8.0                             # the board answers a command within 3 s
LEASE_S = 7.0                              # its lines about everybody end after 20 s
TRIES = 4                                  # so often it is asked for them in vain
TOP = 2.5                                  # the curve's upper edge, in limits: limit = 0.4
PLAN_S, LINES_S = 1.0, 5.0                 # the pings are planned, the lines of the view renewed
FIND_S = 5.0                               # between two looks into the kernel's table
TURN_RATE = 1.5                            # pings a second for each while somebody turns round
SURELY = 1.05                              # limits: movement, but nobody knows how much
BEAM_S = 4.0                               # the board holds a beam for 5 s
TAUGHT = "motion-teach"                    # the file of the examples
SCENE = ("key", "name", "kind", "x", "y", "known", "ring", "band")   # what the card has of a device
SHORT_S = 20.0                             # a restart that took no longer changes no answer
PLACE_S, SLOWLY_S = 300.0, 1800.0          # the place is written: when somebody new has come, else
ROUTER_S = 60.0                            # so long after a start it waits for the router's address
BROKEN_S = 60.0                            # it goes on so long after something went wrong
FIVE_S = .2                                # what the ear for 5 GHz has is fetched at every turn
NAMES_S = 5.0                              # ... and what the networks are called is looked up
ROOM_FOR = .8                              # less of what it is to get, and the page says so
MORE_MOST = 5                              # so many devices can be asked more often
BOARD = ("board", "restart")               # pauses in which only the board is missing


@dataclass
class _Run:
    """From "on" to "off". Times are steady seconds."""
    began: float
    restarts: int                                      # of the board, as far as it has seen them
    said: protocol.Status                              # the addition's report that was judged last
    at: float                                          # of the newest line or turn
    since: float                                       # when ``now`` became so
    listens: float                                     # when it began, or went on after a pause
    lines: Lines
    link: Tuple[str, Optional[int]] = ("", None)       # the access point and channel of the box, if
    #                                                    the board hears it ...
    router: Tuple[str, Optional[int]] = ("", None)     # ... or if one of the two ears does
    asks: bool = False                                 # may there be pings: does somebody hear?
    now: str = "begins"
    second: int = -1                                   # the last one that was judged as a whole
    noted: int = -1                                    # ... and that was noted for who looks back
    judge: maths.Judge = field(default_factory=maths.Judge)
    hour: maths.Hour = field(default_factory=maths.Hour)
    curve: Deque[Optional[float]] = field(default_factory=lambda: deque(maxlen=60))
    moved: Optional[float] = None                      # the last second with movement
    told: float = -1e9                                 # ... and the last one that was measured
    past: Past = field(default_factory=Past)
    sure: Sure = field(default_factory=Sure)
    sky: Sky = field(default_factory=Sky)
    carried_off: Moved = field(default_factory=Moved)
    turns: plan.Turns = field(default_factory=plan.Turns)
    spots: Dict[str, Spot] = field(default_factory=dict)
    reported: Optional[protocol.Status] = None         # the addition's last report, for _frames
    missed: int = 0                                    # reports on end with too many frames missed
    skips: bool = False                                # ... or with so many that pings must go
    lost: Optional[int] = None                         # frames of the board at the last plan
    asked: int = 0                                     # for the lines of everybody, in vain
    lines_at: float = -1e9                             # when a line about everybody came last
    shapes: Shapes = field(default_factory=Shapes)
    dots: Dots = field(default_factory=Dots)
    ear: SecondEar = field(default_factory=SecondEar)
    ear_wanted: bool = False                           # may the USB adapter go on listening?
    air: Disturber = field(default_factory=Disturber)
    round: Optional[LookRound] = None
    was_moved: bool = False                            # the box, and nobody has turned since
    found: float = -1e9                                # when the network was last asked through
    shown: List[dict] = field(default_factory=list)    # the view's lines
    due: Dict[str, float] = field(default_factory=dict)
    back: bool = False                                 # the board has begun again and measures nothing yet
    stood: Dict[str, int] = field(default_factory=dict)            # ``Place.stood``, until compared
    falls: Deque[float] = field(default_factory=lambda: deque(maxlen=1000))        # restarts of it
    bands: str = "both"                                # as in settings.radar_bands
    names: Dict[str, str] = field(default_factory=dict)            # of the networks around
    heard: Deque[bool] = field(default_factory=lambda: deque(maxlen=3600))         # each second: did
    #                                                    it listen, or was it paused?

    def is_due(self, what: str, mono: float, every: float) -> bool:
        if mono < self.due.get(what, 0.0):
            return False
        self.due[what] = mono + every
        return True


@part
class MotionPart(Part):
    key, title, order = "motion", "Movement radar", 100

    make_asker = staticmethod(Asker)
    make_worker = staticmethod(Worker)
    make_measurer = staticmethod(Measurer)
    make_ears = staticmethod(Ears)
    neighbours = staticmethod(plan.neighbours)
    reached = staticmethod(plan.reached)

    def start(self) -> None:
        self.run: Optional[_Run] = None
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
        self.places = Places(self.box.load(PLACE))     # they outlive "off": the box still stands
        self._written = ""                             # what the card has of them
        self.wish = Wish(self.box.load(WISH))
        self._again_at = self.box.mono() + self.wish.wait
        self._makers: Dict[str, str] = {}
        self.watch = Watch(self.box.load(CHOSEN))
        self.more = More()                             # who is asked more often now
        taught = self.box.load(TAUGHT)
        self.teacher = Teacher(taught)
        self._taught_by = taught.get("by", "") if isinstance(taught, dict) else ""     # see _by
        self.walk = RoomWalk(self.box.load(WALK))
        self.homes = Homes(self.box)
        self._router = ""                              # of the network that the box was on last
        self._seen_at: Dict[str, str] = {}             # address -> who had it, by the kernel
        self._unable = ""                              # why the kernel cannot be told of the lost
        self.records = Records(self.box)               # what it notes on the card
        self.records.start()

    @property
    def place(self) -> Place:
        return self.places.now

    # --- asked by a person ----------------------------------------------------
    def act(self, verb: str, args: dict, by: str) -> Answer:
        if verb.startswith("record_"):
            return self.records.act(verb, args, by)
        if verb.startswith("ears_"):
            return self.extra.act(verb, args)
        do = getattr(self, f"_do_{verb}", None)
        return do(args) if do is not None else super().act(verb, args, by)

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
            self.box.store(WISH, self.wish.written())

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
        """"Begin anew": the box stands somewhere else, or a fan runs that is part of the place."""
        run = self.run
        if run is None or self._pause():
            return Answer(False, words.FIRST_ON)
        run.ear_wanted = False
        self.teacher.elsewhere()
        self.walk.stop()
        self.walk.elsewhere()
        self.trial.forget()
        self.place.moved()
        self._keep_place()
        self.signals.end()
        return self._begin(fresh=True)

    def _begin(self, fresh: bool = False) -> Answer:
        """``fresh``: what was learned of the waves counts no more either."""
        board, mono = self.box.board, self.box.mono()
        self.place.directions = self.place.directions.without_strangers()
        lines = Lines("", self._maker, self.place.keys)
        lines.simple, lines.named = self.box.settings.radar_simple, self.extra.names
        self.watch.now.without_strangers()
        lines.choose(self.watch.now.takes, self.watch.now.off)
        self.run = _Run(mono, board.restarts, board.addition, at=mono, since=mono, listens=mono,
                        lines=lines, ear=SecondEar(self.box.mono), stood=self.place.stood,
                        bands=self.box.settings.radar_bands)
        self._follow_link(self.run)
        self.signals.begin(self._learned(), fresh)
        self._note(self.run)
        self.box.need_addition(self.key, True)
        return Answer(True, words.STARTED + " " + (words.SCAN if self.box.scanning() else
                                                   RUNNING["begins"][2]))

    def _do_device(self, args: dict) -> Answer:
        """Leave a device out, or take it back."""
        line, on = self._line(args), args.get("on")
        if line is None or not isinstance(on, bool):
            return Answer(False, NOT_NOW)
        line.on = on
        if line.kind != "light":                       # a light is somebody else the next time
            (self.watch.now.off.discard if on else self.watch.now.off.add)(line.ident)
            self.box.store(CHOSEN, self.watch.written())
        self._other_lines(self.run)
        return Answer(True, f"{line.name} {'helps again' if on else 'is left out'}.")

    def _do_more(self, args: dict) -> Answer:
        """Ask this device more often, or as usual again."""
        line, on = self._line(args), args.get("on")
        if line is None or not isinstance(on, bool) or line.kind == "light":
            return Answer(False, NOT_NOW)
        if on and (why := self._cannot_more(line)):
            return Answer(False, why)
        (self.watch.now.more.add if on else self.watch.now.more.discard)(line.ident)
        self.box.store(CHOSEN, self.watch.written())
        self.more.forget(line.key)
        if self.run:
            self.run.due.pop("plan", None)
        return Answer(True, words.asked_more(line.name, on, line.kind == "phone"))

    def _cannot_more(self, line: Line) -> str:
        if line.kind == "router":
            return words.MORE_ROUTER
        if not line.on or not line.watched:
            return words.MORE_OUT.format(name=line.name)
        if not line.ip:
            return words.MORE_NO_IP.format(name=line.name)
        if self._is_alone(line.ident) or not self._may(line.ip):
            return words.MORE_ALONE.format(name=line.name)
        others = sum(x.ident in self.watch.now.more for x in self.run.lines.all.values()
                     if x is not line)
        return words.MORE_MANY.format(n=MORE_MOST) if others >= MORE_MOST else ""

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

    def _as_set(self, run: _Run) -> None:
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
        if not choice.ask(args, run.lines.all):
            return Answer(False, NOT_NOW if args.get("only") else words.NO_CHOICE)
        run.lines.choose(choice.takes, choice.off)
        for x in run.lines.all.values():
            x.on = x.on or args.get("hand") == []      # also the lights, which nobody writes down
        self.box.store(CHOSEN, self.watch.written())
        self._other_lines(run)
        w = self._watched(run)
        return Answer(True, words.chosen(w["on"], w["of"], w["hand"], w["none"]))

    def _other_lines(self, run: _Run) -> None:
        """What is said from now on is as if these lines had been the only ones all the time: the
        answer, the curve of the last minute and the last movement. Nobody has to wait for them,
        and nothing stays of a line that does not count any more. The hour is what it was."""
        telling = [x for x in run.lines.all.values() if x.counts]
        judge, run.moved = maths.Judge(), None
        for ago in range(len(run.curve) - 1, -1, -1):
            rows = [list(x.values)[:len(x.values) - ago] for x in telling if len(x.values) > ago]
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

    def _watched(self, run: _Run) -> dict:
        """The choice, as it is shown. ``none``: what to do when no line is left, else ""."""
        lines, choice = run.lines.all, self.watch.now
        watched = [x for x in lines.values() if x.watched]
        there = sum(x.ident in choice.chosen for x in lines.values())
        waits = run.at - run.listens < BEGINS_S and any(
            x.on and x.waits and x.stands for x in lines.values())
        none = "" if waits or any(x.stands for x in watched) or not lines else \
            words.NOT_HEARD if choice.only and not there else \
            words.ONLY_PHONES if watched else words.CHOOSE_ONE
        part_ = len(watched) < len(lines)
        measured = sum(x.stands and x.lately for x in watched)
        return {"rings": sorted(choice.rings), "only": choice.only, "every": choice.every,
                "chosen": there, "on": len(watched), "of": len(lines),
                "hand": sum(not x.on for x in lines.values()), "none": none,
                "say": words.watching(len(watched), len(lines)),
                "quiet": words.quiet_on(measured, len(watched)) if part_ and watched else ""}

    def _do_put(self, args: dict) -> Answer:
        """Somebody drags a device to where it really stands."""
        line, where = self._line(args), point(args.get("x"), args.get("y"))
        if line is None or where is None:
            return Answer(False, NOT_NOW)
        self.place.directions.hand[line.ident] = where
        self._keep_place()
        self.run.past.moved()
        return Answer(True, f"{line.name} stands there now.")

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
        self.teacher.forget()
        self.box.store(TAUGHT, {})
        return Answer(True, words.FORGOTTEN)

    # --- the rooms --------------------------------------------------------------------
    def _do_room(self, args: dict) -> Answer:
        """In which room a device stands, or the box itself (``key`` "box"). "" forgets it."""
        run, room = self.run, args.get("room")
        if run is None or not isinstance(room, str):
            return Answer(False, words.FIRST_ON if run is None else NOT_NOW)
        room = room_of(device_names.clean(room))
        if args.get("key") == "box":
            self.place.room = room
            self._keep_place()
            return Answer(True, words.stands_in("The box", room))
        line = self._line(args)
        if line is None or line.kind not in ("router", "fixed"):
            return Answer(False, NOT_NOW if line is None else words.NO_ROOM_THERE)
        try:
            self.homes.put(line.ident, room)
        except (OSError, ValueError):
            return Answer(False, words.NOT_SAVED)
        return Answer(True, words.stands_in(line.name, room))

    def _do_walk(self, args: dict) -> Answer:
        """The walk through these ``rooms`` begins."""
        run, rooms = self.run, args.get("rooms")
        if run is None or self._pause() or self._turning(run):
            return Answer(False, words.FIRST_ON)
        if not self._can_walk(run):
            return Answer(False, words.WALK_NO_LINES)
        why = self.walk.begin(rooms if isinstance(rooms, list) else [], run.at, self._walk_by(run))
        if not why:
            self.teacher.lesson = None
            self.trial.stop()
        return Answer(not why, why)

    def _do_walk_in(self, args: dict) -> Answer:
        """He goes into this ``room``, or did ``ago`` seconds ago: the phone's Wi-Fi may be weak."""
        run = self.run
        if run is None or not self.walk.walking:
            return Answer(False, words.NO_WALK)
        if self._pause():
            return Answer(False, words.WAIT_PAUSED)
        good = self.walk.enter(args.get("room"), run.at, seconds_ago(args.get("ago")))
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
        self.walk.stop()
        return Answer(True, "")

    def _do_walk_forget(self, _args: dict) -> Answer:
        self.walk.forget()
        self.box.store(WALK, {})
        return Answer(True, words.WALK_FORGOTTEN)

    def _walked(self, run: _Run) -> str:
        """The walk is over: it is examined and kept. Else what is still missing."""
        why = self.walk.finish(run.at, self.box.now(), self.places.net, self._strengths(run))
        if not why:
            self.box.store(WALK, self.walk.written())
        return why

    def _walk_by(self, run: _Run) -> str:
        """The lines that count now, in one word: also a band that is left out changes them."""
        return " ".join(filter(None, (self._by(), "" if run.bands == "both" else
                                      f"{run.bands} GHz")))

    def _can_walk(self, run: _Run) -> bool:
        """Two lines at least that stand somewhere, and the signal chain, which measures them."""
        return sum(x.counts and x.kind in ("router", "fixed") for x in run.lines.all.values()) > 1 \
            and self.signals.state(run.at)["state"] in ("learns", "on")

    @staticmethod
    def _strengths(run: _Run) -> Dict[str, int]:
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
        self.trial.forget()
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
        run = self.run
        return Answer(True, "", {} if run is None else {"events": run.past.events()}
                      if args.get("events") else run.past.shown(run.lines.order()))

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
        run.dots.step(line, deg, int(steps), self.place.north, run.at)
        return Answer(True, "")

    @staticmethod
    def _turning(run: _Run) -> bool:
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
        name = "none" if link is None else "cable" if not link.uplink else \
            "five" if link.high and not self.five.hears else \
            "channel" if on and link.low and link.low != on else \
            "scope" if not box.scanning() and not box.may_ask(box.home().router[0])[0] else ""
        if on is None:
            return ""                                  # the board has not said where it listens
        if not name and run:
            here = run.lines.all.values()
            helping = [x for x in here if x.counts and x.key != ROUTER]
            alone = not any(x.stands and x.key != ROUTER for x in here)
            name = "pings" if self.asker.broken else \
                "old" if run.asked >= TRIES and not run.lines.many else \
                "moved" if run.was_moved else \
                "ears" if self._hears_badly() else \
                "alone" if alone and run.at - run.began > 60 else \
                "round" if len(helping) > 1 and not self._facing(run) else ""
        return HINTS[name].format(on=on, own=link.channel if link else "") if name else ""

    @staticmethod
    def _facing(run: _Run) -> bool:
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
            run.lines.who(said, self.box.known(), self.box.home(), self._names(), run.at)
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
    def _hear_round(run: _Run, said: protocol.Waves) -> None:
        for wave in said.rows:
            line = run.lines.with_number(wave.number)
            if line is not None and wave.samples and line.kind != "phone" and line.on:
                run.round.hear(line.key, wave.rssi, run.at)

    def tick(self, now: float) -> None:
        run, mono = self.run, self.box.mono()
        self.extra.look()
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

    def _hear_five(self, run: _Run, mono: float) -> None:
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

    def _hear_ears(self, run: _Run, mono: float) -> None:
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

    def _go_on(self, run: _Run, mono: float) -> None:
        paused = self._pause()
        self._follow_link(run)
        self._as_set(run)
        run.lines.follow()
        if run.is_due("leave", mono, 10):
            for key in run.lines.leave(run.at):
                run.shapes.forget(key)                 # with his place he may come back
        if run.round is not None:
            self._look_round(run, paused)
        if paused:
            self.teacher.pause()
            self.trial.stop()
            self.walk.pause(run.at)
        if self.walk.left_alone(run.at) and self._walked(run):
            self.walk.stop(gave_up=True)
        self.signals.answered(self.asker.told(), mono)
        self.signals.turn(run.lines, run.at, not paused and not self._turning(run),
                          learns=not self._disturbed(run))
        if int(run.at) > run.second:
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

    def _look_round(self, run: _Run, paused: str) -> None:
        turn = run.round
        if paused:
            turn.stop(run.at)
        if turn.go(run.at) and turn.sure:
            all_ = run.lines.all
            stood = self.place.stood
            self.place.moved()
            self.place.directions = Directions({all_[k].ident: a for k, a in turn.sure.items()
                                                if k in all_}, looked=True)
            self.place.north, self.place.stood, run.was_moved = turn.north, stood, False
            self._keep_place()
            run.dots.forget()
            run.past.moved()
            log.info("movement radar: %d of %d directions are sure", len(turn.sure), turn.of)
        elif turn.ended is not None and run.at - turn.ended > SHOWN_S:
            run.round = None

    def _time(self, run: _Run, at: float) -> None:
        """Go on to ``at``, a time of day, on the steady clock. A line counts for the second in
        which it came: when the engine is late for once, that must not look like a silence.
        Never backwards, also when somebody sets the clock meanwhile."""
        late = max(0.0, self.box.now() - at)
        run.at = max(run.at, self.box.mono() - late)

    def _follow_link(self, run: _Run) -> None:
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
            self.walk.elsewhere()
        run.link = here if low else ("", None)
        run.asks = bool(here[0]) or link is not None and self._others_hear
        net = home.router[1] or here[0]
        if self.watch.net is None or net and net != self.watch.net:
            self.watch.enter(net)
            run.lines.choose(self.watch.now.takes, self.watch.now.off)
        if home.router[1] and home.router[1] != self.places.net:
            self._enter(run, home.router[1])
        if here[0] and home.router[1] and home.router[1] != self._router:
            if self._router:                           # another network, so another place
                self._other_place(run)
            self._router = home.router[1]
        if here[0]:
            run.lines.router(run.at, "Router" if self._to() == "your router" else "Access point",
                             home.router[0], link.signal)

    def _enter(self, run: _Run, router: str) -> None:
        """What is known of the place in this network."""
        if self.places.net:
            self._keep_place()
            self.walk.stop()
            self.walk.elsewhere()
        run.lines.keys, run.stood = self.places.enter(router).keys, self.place.stood
        for x in run.lines.all.values():               # who is there already keeps his key
            if x.kind != "light" and x.key != ROUTER:
                run.lines.keys[x.ident] = x.key
        if self.signals.worker.state != "off":         # else begin() tells it
            self.signals.enter(self._learned())
            self._note(run)

    def _learned(self) -> Optional[Dict[str, str]]:
        """Where the signal chain keeps what it learns of this place, None: nowhere, because
        nobody knows which one it is."""
        net = self.places.net
        name = hashlib.sha256(net.encode()).hexdigest()[:16]
        return {"file": str(files.folder(self.box.config) / "learned" / f"{name}.npz"),
                "net": net} if net else None

    def _note(self, run: _Run) -> None:
        """From now on it is noted on the card what happens here; and what the card still knows of
        the last ten minutes comes back, for who opens the page now."""
        net, link, now = self.watch.net or "", self.box.home().link, self.box.now()
        self.records.begin(net, link.ssid if link else "")

        def bring(got: Optional[dict], error: Optional[Exception]) -> None:
            if error or not got or self.run is not run:
                return
            key_of = {k: ROUTER if k == ROUTER else run.lines.keep(ident, k[:1], k)
                      for k in got["keys"] if (ident := got["ids"].get(k)) or k == ROUTER}
            keys = [key_of.get(k, "") for k in got["keys"]]
            to = self.box.mono() - self.box.now()
            run.past.restore(keys, [(math.floor(at + to), [*row[:4], *(
                [[key_of[k] for k in row[4] if k in key_of]] if len(row) > 4 else [])])
                for at, row in got["rows"]], [{**e, "at": math.floor(e["at"] + to), "lines": [
                    key_of[k] for k in e["lines"] if k in key_of]} for e in got["events"]])
        self.box.job("motion-past", lambda: self.records.recent(net, now), bring)

    def _keep_place(self, slowly: bool = False) -> None:
        """Onto the card, if it is not there yet. ``slowly``: only when somebody has come or was
        put somewhere. How strong all arrive changes all the time, and that can wait."""
        if not self.places.net:
            return
        now = self.places.written()
        mark = json.dumps([[p[k] for k in ("keys", "north", "angles", "hand", "room")]
                           for p in now["nets"].values()], sort_keys=True)
        if slowly and mark == self._written:
            return
        if self.box.store(PLACE, now):
            self._written = mark

    def _other_place(self, run: _Run) -> None:
        """No address that a device had in the old network holds any more: here somebody else has
        it. The pings begin gently again."""
        self.asker.end()
        run.dots.forget()
        run.past.elsewhere()
        for x in run.lines.all.values():
            x.hour = maths.Hour()
            if x.key != ROUTER:
                x.ip = ""

    def _second(self, run: _Run) -> None:
        """One second of all lines has ended."""
        every = list(run.lines.all.values())
        run.ear.second(run.at)
        for x in every:
            x.gain = run.shapes.second(x.key, x.judge.moving, run.at)
        run.shapes.choose(ROUTER, {x.key for x in every if x.watched})
        telling = [x for x in every if x.counts and x.level is not None]
        levels = [x.level * run.ear.says(x.ident) for x in telling]
        run.air.second(levels, run.at)
        # When 2.4 GHz is disturbed, 5 GHz is not: then those lines go on without the others.
        low = bool(self._low_disturbed(run))
        run.lines.deafen(low and any(x.band == "5" and x.watched and x.stands and x.lately
                                     for x in every))
        # Who turns round with the box makes every line restless himself.
        if self._turning(run) or self._disturbed(run):
            level = None
        else:
            level = maths.together([[*list(x.values)[:-1], v] for x, v in zip(telling, levels)])
            if self.signals.moving:
                level = max(level or 0.0, SURELY)
        moving = run.judge.second(level, 1.0, at_once=len(telling) < 3)
        run.told = run.told if level is None else run.at
        # "Movement" stays for some calm seconds: the hour counts only those above the limit.
        moves = moving and level is not None and level > 1
        run.hour.second(None if level is None or moving is None else moves)
        run.curve.append(None if level is None else round(min(1.0, level / TOP), 2))
        if moves:
            run.moved = run.at
            self.place.beside.second([x.key for x, v in zip(telling, levels) if v > 1])
        phones = [x for x in every if x.kind == "phone" and x.watched]
        run.dots.second(phones, run.sky.now, self._facing(run), run.at)
        self._teach(run, telling)
        self._in_rooms(run, bool(moving) and level is not None)
        if self.trial.now:
            self._try_out(run)
        if not self._turning(run) and (run.carried_off.second(every) or self._moved_while_off(run)):
            self._box_moved(run)

    def _moved_while_off(self, run: _Run) -> bool:
        """Directions outlive "off", and so does the room of the box. When most arrive quite
        differently now than before it, the box was put somewhere else meanwhile."""
        stood = run.stood
        both = [abs(x.fit.rssi - stood[x.ident]) for x in run.lines.all.values()
                if x.ident in stood and x.kind != "phone" and x.fit.rssi is not None]
        if not both or len(both) < min(2, len(stood)):
            return False                               # not enough of them are known yet
        run.stood = {}
        return (self.place.directions.any or bool(self.place.room)) \
            and 2 * sum(d >= MOVED_DB for d in both) >= len(both)

    def _teach(self, run: _Run, telling: List[Line]) -> None:
        if self._taught_by != self._by():
            return
        strengths = {x.ident: x.fit.rssi for x in telling
                     if x.kind != "light" and x.fit.rssi is not None}
        now = Second({x.ident: min(1.0, x.level / TOP_SHARE) for x in telling},
                     self._phones(run) or 0)
        if self.teacher.second(now, strengths, run.at) == "learned" or \
                self.teacher.check(strengths):
            by = {"by": self._taught_by} if self._taught_by else {}
            self.box.store(TAUGHT, {**self.teacher.written(), **by})

    def _in_rooms(self, run: _Run, moves: bool) -> None:
        """One more second for "which room", and for the walk."""
        if run.is_due("homes", self.box.mono(), LINES_S):
            self.homes.look()
        found = self.walk.check(self.places.net, self._strengths(run))
        if found == "same":
            self.place.room = self.place.room or self.walk.box_room
        elif found:
            self.box.store(WALK, {})
        if self.walk.follow(self.extra.rooms) and self.walk.taught and not self.walk.walking:
            self.box.store(WALK, self.walk.written())
        levels = self.signals.levels(run.lines.all)
        self.walk.second(run.at, moves, levels,
                         {x.ident: self.homes.of(x.ident) for x in run.lines.all.values()
                          if x.kind in ("router", "fixed")},
                         self.place.room, [x.ident for x in run.lines.all.values()
                                           if x.kind == "phone" and x.ident])

    def _room(self, run: _Run) -> Optional[Guess]:
        """Where something moves now, when that may be said."""
        return self.walk.guess(self._walk_by(run)) if run.now == "moving" else None

    def _try_out(self, run: _Run) -> None:
        """One more second of "Test it"."""
        said = None if run.judge.moving is None else Said(
            run.judge.moving, len(self.signals.breaths(run.lines.all)), self._least(run))
        self.trial.second(said, run.at)

    def _box_moved(self, run: _Run) -> None:
        log.info("movement radar: the box stands somewhere else now")
        run.was_moved = run.was_moved or self.place.directions.any
        self.place.moved()
        self._keep_place()
        run.dots.forget()
        run.past.moved()
        self.trial.forget()
        for x in run.lines.all.values():
            x.fit, x.hour = maths.Fit(), maths.Hour()  # its way through the room is another one
            x.strengths.clear()
        if self.teacher.taught:
            self.teacher.forget()
            self.box.store(TAUGHT, {})
        if self.walk.box_moved():
            self.box.store(WALK, {})

    def _disturbed(self, run: _Run) -> str:
        """Why the waves say nothing now, in a sentence, "" when they do."""
        deaf = any(x.deaf for x in run.lines.all.values())
        return "" if deaf or run.bands == "5" else self._low_disturbed(run)

    def _low_disturbed(self, run: _Run) -> str:
        """The same for 2.4 GHz alone: the two small radios hear nothing else."""
        if self.box.view_of("jam").get("verdict") in ("strong", "reserved"):
            return words.JAMMED
        return words.DISTURBED if run.air.disturbed(run.at) else ""

    def _look_at_board(self, run: _Run) -> None:
        """Nothing about the board ends the radar. When it has begun again, all goes on with what is
        known of the lines; when it cannot keep up, there are fewer pings."""
        board = self.box.board
        if board.restarts != run.restarts:
            lived = self.box.mono() - run.listens
            run.restarts, run.back = board.restarts, True
            run.falls.append(run.at)
            self.more.fell(self.box.mono())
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

    def _misses(self, run: _Run) -> int:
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

    def _picture(self, run: _Run) -> None:
        """Where everybody stands now, and over whom something moves."""
        lines = run.lines
        lines.note(run.at)
        run.spots = places([lines.all[k] for k in lines.order()], self.place.directions,
                           self.place.beside, run.at)
        telling = lines.telling()
        shares = {x.key: x.loud for x in telling}
        if self.signals.moving and not any(v > EDGE for v in shares.values() if v is not None):
            shares = {x.key: x.share for x in telling}     # only the signal chain has noticed it
        rays = [Ray(k, *run.spots[k][:2], v, run.spots[k].known)
                for k, v in shares.items() if v is not None]
        run.sky.turn(rays, bool(run.judge.moving), run.at)
        run.spots = run.dots.spots(run.spots)

    def _show(self, run: _Run, mono: float, paused: str) -> None:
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

    def _how_sure(self, run: _Run) -> None:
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
            sure.second(now, signals.seen_by(all_), len(low), self._least(run),
                        self.trial.results, five, self.extra.instead(
                            now, signals.shown_at, all_, signals.by_ear) if self.extra.there else "")

    def _remember(self, run: _Run) -> None:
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
        guess = self._room(run)
        room = guess.room if guess else ""
        run.past.second(run.noted, run.now, run.judge.much, shares, clouds, speed, kept, room)
        ours = {k for k, x in lines.items() if x.kind != "light"}
        self.records.second(self.box.now() - (self.box.mono() - run.noted),
                            MUCH if moves and run.judge.much else STATES[run.now],
                            {k: v for k, v in shares.items() if k in ours}, clouds, speed,
                            [k for k in kept if k in ours], room)
        if run.is_due("scene", self.box.mono(), LINES_S):
            self.records.scene([{**{n: p[n] for n in SCENE}, "id": lines[p["key"]].ident}
                                for p in self._points(run) if p["key"] in ours])

    def _stands_so(self, run: _Run) -> None:
        """How strong all arrive where the box stands now."""
        self.place.stood = self._strengths(run) or self.place.stood

    def _end(self, why: str) -> None:
        """``why``, for the card: "off", "broken", or "stop" when the program ends."""
        if self.run:
            self.run.ear_wanted = False                # the adapter goes back within a second
            self._stands_so(self.run)
            self._keep_place()
        self.records.end(why)
        self.run, self.broken = None, why == "broken"
        self.teacher.pause()
        self.walk.stop()
        self.walk.elsewhere()
        self.trial.forget()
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

    def _ask(self, run: _Run, mono: float, paused: str) -> None:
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
        angles = {k: angle_of(s.x, s.y) for k, s in run.spots.items()}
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

    def _frames(self, run: _Run) -> Optional[float]:
        """Frames a second between the addition's last two reports. None: no new one."""
        said, before = self.box.board.addition, run.reported
        run.reported = said
        if said is None or before is None or said.uptime_ms <= before.uptime_ms \
                or said.seen < before.seen:
            return None
        return 1000 * (said.seen - before.seen) / (said.uptime_ms - before.uptime_ms)

    def _more(self, run: _Run, mono: float) -> Dict[str, float]:
        """The devices that the owner wants to hear more often: key -> pings a second now."""
        mine = {k: x for k, x in run.lines.all.items() if x.ident in self.watch.now.more
                and x.watched and x.ip}
        self.more.air(self._frames(run), mono, self.asker.suffers(mine))
        if not mine:
            return self.more.turn(mono, {}, {}, 0.0)
        rates = self.asker.rates()
        usual = sorted(r for k, r in rates.items() if k != ROUTER and k not in mine)
        seen = {k: replace(s, waves=mine[k].measured) for k, s in self.asker.seen().items()
                if k in mine}
        extra = self.more.turn(mono, {k: OF_PHONE if x.kind == "phone" else MOST
                                     for k, x in mine.items()}, seen,
                              usual[len(usual) // 2] if usual else plan.FULL)
        return {k: extra.get(k, 0.0) for k in mine}    # who rests does not have to wait either

    def _ask_beam(self, run: _Run, mono: float) -> None:
        """The board thins every line out to 33 waves a second. Not those that the signal chain
        wants to see closely."""
        numbers = self.signals.beams(run.lines)
        if numbers and run.is_due("beam", mono, BEAM_S):
            self.box.board.send(protocol.command("beam", ",".join(map(str, numbers))))

    def _ask_helpers(self, run: _Run, mono: float, paused: str) -> None:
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

    def _find(self, run: _Run, mono: float) -> None:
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

    def _remind(self, run: _Run, mono: float) -> None:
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
        such a command with its status and nothing else: after some tries it is left alone."""
        run = self.run
        if not wanted:
            if self._waves_on:
                self._waves_on = False
                self.box.board.send(protocol.command("waves", "off"))
            return
        if run.asked < TRIES and run.is_due("waves", mono, LEASE_S):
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
        self.extra.stop()

    def clock_moved(self, seconds: float) -> None:
        self.records.clock_moved(seconds)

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
        run, to = self.run, self._to()
        own = {"now": "off", "can": False, "ended": False, "to": to, "hour": [], "place": "",
               "returns": not run and self.wish.on,       # it goes on by itself
               "pinging": False, "fitted": False, "hint": "", "disturbed": "",
               "map": {"points": []}, "looked": False, "beside": False, "lines": [], "found": 0,
               "using": 0, "waits": 0, "helping": [], "where": "", "places": None, "least": None,
               "people": None, "carried": None, "round": None, "teach": None, "exam": None,
               "many": "", "still": [], "still_say": "", "turning": [], "turning_say": "",
               "speed": None, "signals": None, "test": None, "watch": None,
               "rooms": self.walk.rest(self.places.net),
               "sure": None, "sure_say": "",
               "simple": self.box.settings.radar_simple, "bands": self._bands(run),
               "records": self.records.view(now), "ears": self._ears(),
               "kept": {"say": ""}, "falls": {"n": 0, "last": None, "measured": None, "say": ""}}
        if run:
            return self._running(run, own, to)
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

    def _running(self, run: _Run, own: dict, to: str) -> dict:
        state, headline, why, level = RUNNING[run.now]
        lines, mono = run.lines, self.box.mono()
        disturbed, places_ = self._disturbed(run), None
        if run.now == "paused":
            headline, why = PAUSED[self._pause() or "scan"]
        elif self._turning(run):
            headline, why = words.TURNS, run.round.say
        elif disturbed:
            headline, why, level = words.DISTURBED_WORD, disturbed, "note"
        elif run.now in ("moving", "still"):
            places_ = run.sky.places
        watch = self._watched(run)
        if watch["none"] and run.now in ("begins", "still", "unsure") and not disturbed:
            state, headline, why, level = "waiting", words.NOTHING_LEFT, watch["none"], "note"
        elif run.now == "still" and watch["quiet"] and not self._turning(run):
            headline = watch["quiet"]
        elif not lines.simple and run.now in ("begins", "unsure") and not self._turning(run) \
                and not disturbed:
            headline, why, level = self._not_yet(run, headline, why, level)
        phones = self._phones(run)
        telling = lines.telling()
        breaths, turning = [], []
        if run.now in ("moving", "still") and not disturbed:
            breaths, turning = self.signals.breaths(lines.all), self.signals.turning(lines.all)
        speed = self.signals.speed if run.now == "moving" else None
        chain = self.signals.state(run.at)
        least = None if places_ is None else self._least(run)
        if run.is_due("lines", mono, LINES_S):
            run.shown = [self._row(lines.all[k]) for k in lines.order() if lines.all[k].watched]
        pinging = self.asker.busy or bool(self.box.pinging(self.key))
        own.update(
            now=run.now, hour=_hour(run.hour), pinging=pinging, hint=self._hint(),
            fitted=any(x.fit.known for x in telling),
            map={"points": self._points(run), "n": run.past.map},
            looked=self._facing(run), lines=run.shown,
            beside=not self._facing(run) and self.place.beside.told,
            found=len(lines.all), using=len(telling), waits=run.turns.waits if pinging else 0,
            helping=self._helping(run, pinging), where=self._where(run),
            disturbed=disturbed, places=places_, carried=phones,
            least=least, many="" if least is None else words.many(
                least, run.now == "moving", len(breaths), phones or 0, speed),
            still=[{"key": b.keys[0], "keys": b.keys, "rate": round(b.rate),
                    "near": words.named(lines.all[b.keys[0]])} for b in breaths],
            still_say=self._still_say(run, breaths, chain, lines),
            turning=turning, turning_say=words.turns([lines.all[k] for k in turning]),
            speed=speed, watch=watch, signals={**chain, "say": words.signals(
                chain["state"], chain["breath_in"])}, test=self._test(run),
            people=self._people(run), round=run.round.view() if run.round else None,
            teach=self._lessons(run, phones), exam=self._exam(), sure=dict(run.sure.said),
            sure_say=run.sure.say, falls=self._falls(run), rooms=self._rooms(run),
            kept={"say": words.kept(**self.signals.kept)})
        if self.extra.there:
            own["ears"] = self._ears(lines, self.signals.heard_by())
        return self.short(state, why.format(to=to), headline, level, **own)

    def _ears(self, *more) -> dict:
        def used() -> list:
            self.homes.look()
            return self.homes.used()
        return self.extra.view(self.place.room, used, *more)

    def _bands(self, run: Optional[_Run]) -> dict:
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

    def _falls(self, run: _Run) -> dict:
        """The restarts of the board in the last hour, and how much of it the radar listened."""
        last = [at for at in run.falls if run.at - at < 3600]
        share = round(100 * sum(run.heard) / len(run.heard)) if run.heard else None
        at = self.box.now() - (run.at - last[-1]) if last else None
        return {"n": len(last), "last": at, "measured": share,
                "say": words.falls(len(last), share) if last and share is not None else ""}

    def _not_yet(self, run: _Run, headline: str, why: str, level: str) -> Tuple[str, str, str]:
        """Only the signal chain decides, and it says nothing. Is it not there, or does it learn?"""
        chain = self.signals.state(run.at)
        state = chain["state"]
        if state == "cannot" or run.now == "unsure" and state in words.NO_CHAIN:
            return (*words.NO_CHAIN[state], "warn")
        learned = self.signals.learns(run.lines.all)
        if state in ("learns", "on") and learned is not None:
            return words.LEARNING[0].format(n=learned), words.LEARNING[1], "none"
        return headline, why, level

    def _least(self, run: _Run) -> int:
        """So many people at least. Not by the clouds: one person who walks is two of them now and
        then, because walls send his waves to lines on the other side."""
        return max(int(run.now == "moving"), self._phones(run) or 0, self.signals.least,
                   len(self.signals.breaths(run.lines.all)))

    def _still_say(self, run: _Run, breaths: list, chain: dict, lines: Lines) -> str:
        """Who keeps still, or why nobody is said to. "" where nobody can be found by breath."""
        if breaths:
            return " ".join(words.keeps_still(b.rate, lines.all[b.keys[0]]) for b in breaths)
        none = words.NO_BREATH if self.watch.now.every else words.NO_BREATH_WATCHED
        return none if chain["state"] == "on" and run.now == "still" else ""

    def _test(self, run: _Run) -> Optional[dict]:
        trial = self.trial
        if not trial.now and not trial.results:
            return None
        step = "choose" if not trial.now else "run" if trial.counts(run.at) else "ready"
        return {"step": step, "what": trial.now.what if trial.now else "",
                "next": self._steps_left(), "steps": self._steps(), "say": words.test(trial),
                "done": [[what, right, of] for what, (right, of) in trial.results.items()],
                "total": list(trial.total) if trial.total else None}

    def _points(self, run: _Run) -> List[dict]:
        out, how = [], self.asker.seen()
        for key in run.lines.order():
            x, s = run.lines.all[key], run.spots.get(key)
            if s is None:                              # it came a moment ago
                s = Spot(0.0, 1.0, False)
            out.append({"key": key, "name": x.name, "kind": x.kind, "band": x.band,
                        "x": s.x, "y": s.y,
                        "known": s.known, "ring": x.ring or 3, "on": x.on, "watched": x.watched,
                        "picked": x.ident in self.watch.now.chosen,
                        "used": x.watched and (x.share is not None or key in run.turns.asked),
                        "more": self._asked_more(x, run, how),
                        "carried": x.carried() if x.kind == "phone" else None, "near": x.room,
                        "room": self.homes.of(x.ident) if x.kind in ("router", "fixed") else None})
            letter = self.extra.letter_of(x.ident)
            if letter:
                out[-1]["ear"] = letter                # it has a sign of its own
        return out

    def _asked_more(self, x: Line, run: _Run, how: Dict[str, Seen]) -> Optional[dict]:
        """How often it is asked and heard now, and what became of the owner's wish. ``warn``: what
        the owner is told before it is switched on. None: a light, which nobody can ask."""
        if x.kind == "light":
            return None
        on, usual = x.ident in self.watch.now.more, how.get(x.key, Seen()).usual
        s = self.more.state(x.key, self.box.mono()) if on else {"is": "off", "why": "", "left": 0}
        if s["is"] == "more" and run.turns.fewer < ROOM_FOR:
            s["is"] = "fewer"                          # the others need the rest
        got = round(x.measured)
        warn = "phone" if x.kind == "phone" else "sleeps" if (usual or 0) > ASLEEP_MS else ""
        return {**s, "on": on, "heard": got, "asked": round(self.asker.rates().get(x.key, 0.0)),
                "say": words.more_now(s["is"], s["why"], s["left"], got),
                "warn": words.MORE_WARN.get(warn, ""), "cannot": self._cannot_more(x)}

    def _rooms(self, run: _Run) -> dict:
        """Where the devices stand, what the walk has shown, and the walk itself."""
        stand = {x.key: self.homes.of(x.ident) for x in run.lines.all.values()
                 if x.kind in ("router", "fixed")}
        return self.walk.view(self.place.room, stand, self.homes.used(), self._walk_by(run),
                              run.now == "moving", bool(self._pause()), self._can_walk(run),
                              self.places.net)

    @staticmethod
    def _row(x: Line) -> dict:
        return {"key": x.key, "share": None if x.share is None else round(x.share, 2),
                "samples": round(x.measured), "limit": round(x.fit.limit), "fitted": x.fit.known,
                "hour": _hour(x.hour)}

    def _helping(self, run: _Run, pinging: bool) -> List[str]:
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

    def _people(self, run: _Run) -> Optional[dict]:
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

    def _lessons(self, run: _Run, phones: Optional[int]) -> Optional[dict]:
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

    @staticmethod
    def _phones(run: _Run) -> Optional[int]:
        """How many phones are being carried now. None: there is none that could tell."""
        told = [x.carried() for x in run.lines.all.values()
                if x.kind == "phone" and x.watched and not x.laptop]
        told = [t for t in told if t is not None]
        return sum(told) if told else None

    def _where(self, run: _Run) -> str:
        """In which room, when a walk has shown that this can be told here; else on which side."""
        guess = self._room(run)
        if guess:
            return words.likely(guess)
        if run.now != "moving":
            return ""
        side = self._side(run)
        return f"{words.UNSURE} {side}".strip() if self.walk.speaks(self._walk_by(run)) else side

    @staticmethod
    def _side(run: _Run) -> str:
        if not run.sky.now:
            return ""
        fixed = {k: (run.lines.all[k], s) for k, s in run.spots.items()
                 if k in run.lines.all and run.lines.all[k].kind in ("router", "fixed")}
        return words.direction(run.sky.now, fixed)

    def pulse(self, now: float) -> Optional[dict]:
        run = self.run
        if run is None:
            return None
        mono = self.box.mono()

        def ago(at: Optional[float]) -> Optional[int]:     # no older than the curve of the hour
            return None if at is None else min(3600, max(0, int(mono - at)))
        clouds = [c.shown() for c in run.sky.now]
        return {"now": run.now, "lasts": ago(run.since), "much": run.judge.much,
                "moved": ago(run.moved),
                "series": [None] * (60 - len(run.curve)) + list(run.curve),
                "waves": run.lines.rows.shown(run.lines.order()),
                "beam": self.asker.beam or None,
                "cloud": clouds[0] if clouds else None, "clouds": clouds,
                "trail": run.sky.trail(run.at), "moves": [list(m) for m in run.dots.moving()],
                "shape": run.shapes.shown(run.at),
                "round": run.round.pulse(run.at) if run.round else None,
                "teach": {"left": self.teacher.left(run.at), "of": AWAY + MINUTE}
                if self.teacher.lesson else None,
                **self._chain(run)}

    def _chain(self, run: _Run) -> dict:
        """What the signal chain hears, twice a second."""
        signals, sure = self.signals, run.sure
        left = self.trial.left(run.at) if self.trial.now else None
        return {"still": [{"key": b.keys[0], "keys": b.keys, "rate": b.rate, "sure": b.sure,
                           "swing": b.swing} for b in signals.breaths(run.lines.all)]
                if run.now in ("moving", "still") else [],
                "speed": signals.speed if run.now == "moving" else None,
                "chain": signals.shown(), "asks": signals.wants, "inside": signals.inside,
                "prints": signals.prints, "whose": signals.owners, "rooms": self._heard_in(run),
                "doubt": signals.doubt,
                "sure": dict(sure.said), "sure_say": sure.say, "evidence": sure.evidence,
                "test": {"left": left[0], "of": left[1]} if left else None,
                **(self.extra.pulse(signals.by_ear, signals.heard_by()) if self.extra.there else {})}

    def _heard_in(self, run: _Run) -> dict:
        """How loud every line is beside what is usual on it, in dB, and what follows for the rooms."""
        rooms = self.walk.rooms
        return {"in": rooms.room if self.walk.walking else None,
                "lines": {k: [_tenth(x["now"]), _tenth(x["usual"])]
                          for k, x in self.signals.shifts().items()},
                "chances": {room: round(p, 2) for room, p in rooms.chances.items()}
                if run.now == "moving" and self.walk.here and not self.walk.walking else {}}


def _tenth(value: Optional[float]) -> Optional[float]:
    return None if value is None else round(value, 1)


def _hour(hour: maths.Hour) -> List[Optional[int]]:
    minutes = [None if m is None else round(100 * m) for m in hour.minutes()]
    return [None] * (60 - len(minutes)) + minutes
