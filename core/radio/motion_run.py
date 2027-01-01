# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what the files of its orders share. One run of it, from "on" to "off", and the numbers it
goes by.

``part_motion.py`` holds the radar together. What a person can ask of it stands by subject in files of
their own, each with one class:

  ``motion_do_rooms``   the rooms, the homes, and which rooms are watched
  ``motion_do_stands``  where the box stands and stood
  ``motion_do_walk``    the walk through the rooms
  ``motion_do_plan``    the plan of the home
  ``motion_do_one``     several entries that are one device
  ``motion_do_more``    devices that are asked more often

``MotionPart`` is all of them together, so each uses what the others have with ``self``. None of them
imports ``part_motion``: it imports them.

**Hooks.** Each class has the same twelve, and each of them ends in the subject of its class: ``_tick_rooms``.
``part_motion`` calls a hook at one place, for all subjects in the order of ``SUBJECTS``. Where ``run`` is None the
radar is off.

  ``_start_*()``                   at the end of ``start``: read what was stored
  ``_enter_*(run, net)``           the network is known now, or it is another one
  ``_tick_*(run)``                 once a second, always
  ``_second_*(run, moves)``        one more second has been judged, and nothing of it is noted yet
  ``_moved_*(run)``                ``self.stand`` is another place now: the box was carried, is back, or was never
                                   away, or it is in another network. Also while the radar is off
  ``_fell_*(run)``                 the board fell and has begun again
  ``_lines_*(run)``                a line came or went, or it is somebody else now
  ``_view_*(run) -> dict``         fields for the view
  ``_pulse_*(run) -> dict``        ... for the pulse
  ``_point_*(run, row) -> dict``   ... for one entry of ``map.points`` (``row``: ``motion_one.Row``)
  ``_question_*(run) -> list``     what this subject would like to ask now: ``[(RANKS["walk"], Question(...))]``
  ``_end_*(run)``                  the run ends; it is still there

What a hook gives for the view or the pulse is joined to the rest by :func:`join`.
"""
from __future__ import annotations

import logging
from collections import deque
from dataclasses import dataclass, field
from typing import (TYPE_CHECKING, Any, Callable, Deque, Dict, Iterable, List, Mapping, NamedTuple, Optional,
                    Set, Tuple)

from core.radio import motion_math as maths, motion_plan as plan, protocol
from core.radio.motion_cloud import Sky
from core.radio.motion_help import Disturber, SecondEar
from core.radio.motion_lines import Lines
from core.radio.motion_map import Moved, Spot
from core.radio.motion_move import Dots
from core.radio.motion_past import Past
from core.radio.motion_round import LookRound
from core.radio.motion_shape import Shapes
from core.radio.motion_sure import Sure
from core.radio.parts import Answer

if TYPE_CHECKING:
    from core.radio.engine import Box
    from core.radio.motion_ask import Asker
    from core.radio.motion_ears import Ears
    from core.radio.motion_five import FiveEar
    from core.radio.motion_kept import Kept
    from core.radio.motion_more import More
    from core.radio.motion_one import Rows
    from core.radio.motion_people import Teacher
    from core.radio.motion_place import Place, Places, Wish
    from core.radio.motion_record import Records
    from core.radio.motion_signals import Signals
    from core.radio.motion_stands import Stand, Stands
    from core.radio.motion_test import Trial
    from core.radio.motion_things import Things
    from core.radio.motion_walk import RoomWalk
    from core.radio.motion_watch import Watch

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
LEFT_S = 30.0                              # who is silent for so long when the box comes into another network was left
#                                            behind in the one before
TURN_RATE = 1.5                            # pings a second for each while somebody turns round
SURELY = 1.05                              # limits: movement, but nobody knows how much
BEAM_S = 4.0                               # the board holds a beam for 5 s
TAUGHT = "motion-teach"                    # the file of the examples
SCENE = ("key", "name", "kind", "x", "y", "known", "ring", "band")   # what the card has of a device
SHORT_S = 20.0                             # a restart that took no longer changes no answer
PLACE_S, SLOWLY_S = 300.0, 1800.0          # the place is written: when somebody new has come, else
ROUTER_S = 60.0                            # so long after a start it waits for the router's address
BROKEN_S = 60.0                            # it goes on so long after something went wrong
AGAIN_S = 10.0                             # what could not be written is tried again
FIVE_S = .2                                # what the ear for 5 GHz has is fetched at every turn
NAMES_S = 5.0                              # ... and what the networks are called is looked up
ROOM_FOR = .8                              # less of what it is to get, and the page says so
MORE_MOST = 5                              # so many devices can be asked more often
BOARD = ("board", "restart")               # pauses in which only the board is missing


@dataclass
class Run:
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
    caught: int = 0                                    # what would have brought it down, before this run
    bands: str = "both"                                # as in settings.radar_bands
    names: Dict[str, str] = field(default_factory=dict)            # of the networks around
    heard: Deque[bool] = field(default_factory=lambda: deque(maxlen=3600))         # each second: did
    #                                                    it listen, or was it paused?
    who: Optional[tuple] = None                        # who had which line at the last turn, for _lines_*
    # What a subject keeps for one run stands behind its name (SUBJECTS).
    # one
    # stands
    # walk
    # rooms
    # plan
    # more

    def is_due(self, what: str, mono: float, every: float) -> bool:
        if mono < self.due.get(what, 0.0):
            return False
        self.due[what] = mono + every
        return True


class Orders:
    """What every class of orders finds in ``self``. ``MotionPart.start`` fills it; all of it outlives
    "off", but for ``run``."""
    box: "Box"                             # what the engine lends: clock, files, jobs, address book
    run: Optional[Run]                     # None: the radar is off
    signals: "Signals"                     # the signal chain, which says whether something moves
    asker: "Asker"                         # the pings
    five: "FiveEar"                        # the Pi's own chip as an ear for 5 GHz
    extra: "Ears"                          # the small boards in other rooms
    places: "Places"                       # the networks that the box has been in ...
    place: "Place"                         # ... and the one of now: who has which key there
    stands: "Stands"                       # the places where the box stands and stood ...
    stand: "Stand"                         # ... and the one of now, never None
    unsaved: Dict[str, Callable[[], Optional[bool]]]   # what could not be written, and what tries it again
    things: "Things"                       # the devices of the home: who is who, and in which room each stands
    rows: "Rows"                           # ... and which of the lines of now belong to one of them
    walk: "RoomWalk"                       # the walk, and what it has taught
    watch: "Watch"                         # which lines count
    kept: "Kept"                           # whom it asks more often, watched rooms, questions that were put away
    more: "More"                           # who is asked more often now, and how that goes
    teacher: "Teacher"                     # how many people
    trial: "Trial"                         # "Test it"
    wish: "Wish"                           # does somebody want it to be on?
    records: "Records"                     # what it notes on the card


# --------------------------------------------------------------------------- #
# the hooks
# --------------------------------------------------------------------------- #
# Called in this order, always: which rooms are lit (plan) is known before it is decided what is told (rooms).
SUBJECTS = ("one", "stands", "walk", "plan", "rooms", "more")
HOOKS: Dict[str, Tuple[str, ...]] = {      # what each one gets
    "start": (), "enter": ("run", "net"), "tick": ("run",), "second": ("run", "moves"), "moved": ("run",),
    "fell": ("run",), "lines": ("run",), "view": ("run",), "pulse": ("run",), "point": ("run", "row"),
    "question": ("run",), "end": ("run",)}

CALLED = {hook: tuple(f"_{hook}_{subject}" for subject in SUBJECTS) for hook in HOOKS}

twice: Set[str] = set()                    # fields that two of them gave. Always a mistake of ours: after each
#                                            test of the radar conftest.py looks whether this is empty


def join(into: Dict[str, Any], more: Iterable[Mapping[str, Any]]) -> Dict[str, Any]:
    """Several subjects give fields of one view. What stands below "rooms" is joined one level deeper, because
    the walk, the rooms and the watching all have something there. Who came first keeps a field."""
    for fields in more:
        for name, value in fields.items():
            if name == "rooms" and isinstance(into.get(name), dict) and isinstance(value, dict):
                for key, x in value.items():
                    _put(into[name], key, x, f"rooms.{key}")
            else:
                _put(into, name, value, name)
    return into


def _put(into: Dict[str, Any], key: str, value: Any, called: str) -> None:
    if key not in into:
        into[key] = value
        return
    if called not in twice:
        log.error("movement radar: two parts of it give the field %s", called)
    twice.add(called)


class Question(NamedTuple):
    """Something that only the owner knows. The box asks one thing at a time (``part_motion._question``)."""
    id: str                                # a name of RANKS, or "one:a7" where there are several of a kind
    say: str
    yes: str                               # the words on the buttons
    no: str = ""                           # "": there is only one. ``LATER`` puts the question away
    opens: str = ""                        # what the page opens after "yes"; "": it sends the answer, and is done
    answer: Callable[[bool], Answer] = lambda yes: Answer(True)            # what follows, when nothing opens
    later: str = ""                        # the name under which it may be put away, although "no" means something
    #                                        else: that of the one walk, so that the next one is asked about

    def shown(self) -> Dict[str, str]:
        return {"id": self.id, "say": self.say, "yes": self.yes, "no": self.no, "opens": self.opens}

    @property
    def rests_as(self) -> str:
        return self.later or self.id


LATER = "Not now"                          # as the word for "no": the question comes again after thirty days
# The first of them that applies is asked.
RANKS = {name: rank for rank, name in enumerate((
    "unsaved", "home", "moved", "same", "draft", "box-room", "faces", "walk", "plan", "one", "two", "look"), 1)}


__all__ = ["AGAIN_S", "BEAM_S", "BEGINS_S", "BOARD", "BROKEN_S", "CALLED", "FIND_S", "FIVE_S", "HOOKS", "LATER",
           "LEASE_S", "LEFT_S", "LINES_S", "MISSED", "MISSED_OF", "MISSED_TIMES", "MORE_MOST", "NAMES_S", "Orders",
           "PLACE_S", "PLAN_S", "Question", "RANKS", "RATE", "REPAIR_S", "ROOM_FOR", "ROUTER_S", "Run", "SCENE",
           "SHORT_S", "SKIPS", "SLOWLY_S", "SUBJECTS", "SURELY", "TAUGHT", "TOP", "TRIES", "TURN_RATE", "join",
           "twice"]
