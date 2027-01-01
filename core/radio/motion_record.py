# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what it notes on the card, so that a restart loses nothing and somebody can look
back at days, and the stretches of time that somebody saves (the writer; ``motion_book.py`` has the
files).

A second is some letters. A minute of them becomes one line, and a line is written when it is full
or when a movement has just begun or ended, at most every ten seconds: so a power cut costs seconds
where something happened and at most a minute where nothing did. Writing a line takes a
millisecond; that it is really on the card is waited for on a worker (``box.job``), as is
everything else that may take long.

What cannot be written stays in memory for an hour and is tried again. The same happens when the
owner wants nothing to be kept by itself: then the last hour is there for "save the last ten
minutes" and is gone with the program.

Nothing of devices of other networks is noted. The radar leaves them out before it calls; here only
who stands on the picture that it gave is noted, and nobody whom it calls a "light". The breath of
somebody who keeps still is not noted either, only that he kept still near a line.

Every line of a device is noted by itself, also when the page shows several of them as one: whoever
takes that apart finds all that was. Which rooms were lit is noted by their ids, second for second;
where they lie on the plan of the home is not.
"""
from __future__ import annotations

import errno
import functools
import logging
import math
import secrets
from collections import deque
from typing import Any, Callable, Deque, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from core.radio import motion_book as book, protocol, room_book
from core.radio.files import number
from core.radio.motion_past import HOLE, JOINED_S, LETTERS, LINES, MUCH, TREMBLES, Events
from core.radio.parts import Answer
from core.radio.protocol import whole

log = logging.getLogger("sentinel.radio")

FILE = "motion-records"
VERSION = 1
KEEPS, KEEP = (0, 1, 7, 30), 7             # days
BLOCK = 60                                 # seconds of one line
WRITE_S, LEAST_S = 60.0, 10.0              # between two writes: usually, and at least
STOP_S = 3.0                               # at the end of the program somebody may be writing
SURE_S, AGAIN_S = 2, 60                    # when an event is written first, and how often again
MEMORY_S = 3600                            # what was not written waits so long
TIDY_S, AFTER_CLOCK_S = 6 * 3600.0, 3600.0
CLOCK_STEP = 5.0                           # the engine says nothing of smaller steps of the clock
MOVED = .05                                # less is not moved
MAP_S, MANY_S, MANY = 600, 60, 1 / 3       # a map for places alone, so seldom; sooner when so many
#                                            stand elsewhere, as after "Look round"
PLAN = (60, book.LONGEST)                  # seconds
WAITING = 3                                # so many saves at once
STEP, CALM_STEP = 3, 7                     # letters, see _noted

DAMAGED = "That request was damaged."
SAVING = "It is being saved."
NOTHING = "Nothing was measured in that time, so there is nothing to save."
BACKWARDS = "The end must come after the beginning."
TOO_LONG = "One record holds 24 hours at most."
TOO_MANY = f"There are {book.MOST} saved records already, and that is the limit. Delete one first."
BUSY = "Other records are still being saved. Try again in a moment."
PLANNED_ALREADY = "A record is running already. Stop it first."
PLANNED = "It is saved by itself at the end, also when the box was restarted meanwhile."
PLANNED_OFF = PLANNED + " The radar is switched off now: only what it measures is saved."
NO_PLAN = "No record is running."
STOPPED = "Stopped. Nothing was saved."
STOPPED_EMPTY = "Stopped. Nothing was measured, so nothing was saved."
NOT_THERE = "There is no such record."
NOT_WRITTEN = "The card cannot be written now. Try again."
FORGOTTEN = "All of it is deleted. The saved records are still there."
KEPT_NOT = "From now on nothing is kept by itself, and what was kept is deleted. The saved " \
           "records are still there."
FULL_NOW = "The card is full, so the radar cannot keep anything at the moment."
BROKEN_NOW = "The card cannot be written, so the radar cannot keep anything at the moment."
NOT_SAVED = {errno.ENOSPC: "The record was not saved: the card is full.",
             errno.EFBIG: "The record was not saved: it is too big. Choose a shorter time."}
NOT_SAVED_NOW = "The record was not saved: the card cannot be written."


def _kept(days: int) -> str:
    return f"From now on it is kept for {days} day{'s' if days != 1 else ''}."


def _quietly(fn: Callable) -> Callable:
    """The radar must not stop because of what is noted about it."""
    @functools.wraps(fn)
    def quiet(self: "Records", *args: Any, **more: Any) -> Any:
        try:
            return fn(self, *args, **more)
        except Exception:  # noqa: BLE001
            if fn.__name__ not in self.stumbled:       # once: this runs every second
                self.stumbled.add(fn.__name__)
                log.exception("movement radar: its notes failed in %s", fn.__name__)
            return None
    return quiet


def _noted(share: float) -> str:
    """How disturbed a line was, in steps of 5 %, and where it does not even tremble in steps of 11:
    that is only noise, and noise takes most of the room on the card."""
    top = len(LETTERS) - 1
    n = top * min(1.0, max(0.0, share))
    calm = CALM_STEP * round(n / CALM_STEP)
    return LETTERS[calm if share <= TREMBLES else max(22, top - STEP * round((top - n) / STEP))]


class Records:
    """On the engine's thread. Nothing here raises, and nothing is slow."""

    def __init__(self, box) -> None:
        self.box = box
        self.stumbled: Set[str] = set()
        self._days = KEEP
        self._plan: Optional[Dict[str, Any]] = None
        self._plan_ours = False                        # made by the clock that is shown now
        # --- the run that is on
        self._run = ""                                 # "" while the radar is off
        self._net = self._wifi = ""
        self._by: List[int] = []                       # steps of the clock since it began
        self._on_card = False                          # is something of it there?
        self._offset = 0.0                             # time of day minus steady clock
        self._last: Optional[Tuple[int, float]] = None     # the newest second, and its exact time
        self._points: List[Dict[str, Any]] = []
        self._ours: Set[str] = set()                   # their keys
        self._mapped = 0                               # when they were noted last
        self._at, self._rows = 0, []                   # the seconds that are no line yet: state, letters, what
        #                                                else there was, and the rooms that were lit
        self._events = Events(JOINED_S, 1)
        self._told: Optional[Tuple[int, int, bool]] = None     # of the event: began, lasts, over
        self._headed: Set[str] = set()                 # days that know this run already
        # --- on its way to the card
        self._lines: List[Dict[str, Any]] = []
        self._wrote, self._next = -math.inf, math.inf  # steady seconds
        self._unsynced: set = set()
        self._deleting = False                         # a worker takes the days away
        self._unmoved = False                          # the lines still have a wrong time
        self._tidy_at = math.inf
        self._jobs: Deque[Tuple[Callable, Callable]] = deque()
        self._working = False
        # --- for the view
        self._saving = 0
        self._saved: List[Dict[str, Any]] = []
        self._since: Optional[float] = None
        self._bytes = 0
        self._full = self._failed = ""                 # why nothing is kept; why one was not saved

    # --- what the radar tells ----------------------------------------------------
    @_quietly
    def start(self) -> None:
        """The dashboard has started."""
        got = self.box.load(FILE)
        got = got if isinstance(got, dict) and got.get("v") == VERSION else {}
        if type(got.get("days")) is int and got["days"] in KEEPS:
            self._days = got["days"]
        plan = got.get("plan") if isinstance(got.get("plan"), dict) else {}
        start, end = (whole(plan.get(k), 0, 4 * 10 ** 9) for k in ("from", "to"))
        if None not in (start, end) and 0 < end - start <= PLAN[1]:
            self._plan = {"from": start, "to": end, "name": _name(plan.get("name"))}
        self._tidy(first=True)

    @_quietly
    def begin(self, net: str, wifi: str) -> None:
        """The radar was switched on, or goes on after a restart."""
        if self._run:                                  # nobody said that it was over
            self._close()
        self._run, self._net, self._wifi = secrets.token_hex(3), net or "", wifi or ""
        self._by, self._on_card, self._last = [], False, None
        self._points, self._ours, self._mapped = [], set(), 0
        self._events, self._told, self._headed = Events(JOINED_S, 1), None, set()
        now, mono = self.box.now(), self.box.mono()
        self._offset = now - mono
        self._next = mono + WRITE_S + LEAST_S          # a full line comes before that
        self._put(self._on(round(now, 1)))

    @_quietly
    def second(self, at: float, state: str, shares: Mapping[str, Optional[float]],
               clouds: Sequence[Mapping[str, float]] = (), speed: Optional[str] = None,
               still: Sequence[str] = (), rooms: Sequence[str] = ("",), of: Mapping[str, str] = {}) -> None:
        """What was shown in this second. ``rooms``: the ids of those that were lit, the named one first, "" for
        none. ``of``: lines that are one device with others, and the line under which the page has that device: an
        event names three devices, not three lines of one."""
        sec = self._second(at) if self._run else None
        if sec is None:
            return
        if self._rows:
            missing = sec - self._at - len(self._rows)
            if missing > book.GAP or len(self._rows) + missing >= BLOCK \
                    or book.day_of(sec) != book.day_of(self._at):
                self._pack()
            else:
                self._rows += [(HOLE, {}, (), ())] * missing
        if not self._rows:
            self._at = sec
        self._end_event(sec)
        ours = {k: v for k, v in shares.items() if v is not None and k in self._ours}
        kept = [k for k in still if k in self._ours]
        spots = [[round(c["x"], 2), round(c["y"], 2), round(c["rx"], 2), round(c["ry"], 2),
                  round(c["turn"]), round(c["heat"], 1)] for c in clouds]
        self._rows.append((state if state in book.STATES else HOLE,
                           {k: _noted(v) for k, v in ours.items()},
                           (spots, speed, kept) if spots or speed or kept else (),
                           tuple(rooms) if state in ("m", MUCH) else ()))
        if state in ("m", MUCH):
            for k in of.keys() & ours.keys():
                ours[of[k]] = max(ours.pop(k), ours.get(of[k], 0.0))
            self._events.second(sec, state == MUCH, ours, speed, rooms[0])
            self._tell_event()
        if len(self._rows) >= BLOCK:
            self._pack()
            self._soon()

    @_quietly
    def scene(self, points: Sequence[Mapping[str, Any]]) -> None:
        """The devices on the picture as they stand now."""
        if not self._run:
            return
        new = [{"key": p["key"], "id": p["id"], "name": protocol.text(p["name"], 60),
                "kind": p["kind"], "x": round(p["x"], 2), "y": round(p["y"], 2),
                "known": bool(p["known"]), "ring": p["ring"], "band": p["band"]}
               for p in points if p["kind"] != "light"]
        at = self._last[0] if self._last else int(self.box.now() - self._untold())
        if not self._differs(new, at):
            return
        ours = {p["key"] for p in new}
        if self._points:
            at += 1                                    # this second was of the picture before
            if ours != self._ours:
                self._pack()
        self._points, self._ours, self._mapped = new, ours, at
        self._put({"k": "map", "at": at, "run": self._run, "points": new})

    def _differs(self, new: List[Dict[str, Any]], at: int) -> bool:
        """Is it worth a line? Who is there and what he is called, always; where he stands and
        whether he is carried only now and then: on some days that changes all the time."""
        old = self._points

        def who(points: List[Dict[str, Any]]) -> list:
            return [(p["key"], p["id"], p["name"], p["band"]) for p in points]
        if who(new) != who(old):
            return True
        moved = sum(any(a[k] != b[k] for k in ("known", "ring", "kind"))
                    or max(abs(a["x"] - b["x"]), abs(a["y"] - b["y"])) >= MOVED
                    for a, b in zip(new, old))
        return moved > 0 and at - self._mapped >= (MANY_S if moved >= MANY * len(new) else MAP_S)

    @_quietly
    def cut(self) -> None:
        """Somebody chose other lines."""
        self._events.cut()
        self._end_event()

    @_quietly
    def end(self, why: str) -> None:
        """"off", "broken" or "stop"."""
        if self._run:
            self._close()
            last = self._last[0] if self._last else 0
            self._put({"k": "off", "at": max(last, round(self.box.now() - self._untold(), 1)),
                       "run": self._run, "why": why})
            self._run = ""
        if self._keeping:
            self._write(last=why == "stop")

    def _close(self) -> None:
        self._events.cut()
        self._end_event()
        self._pack()

    @_quietly
    def tick(self, now: float) -> None:
        """Four times a second, also while the radar is off."""
        mono = self.box.mono()
        self._work()
        if mono >= self._next and self._keeping:
            self._write()
        elif mono >= self._next:
            self._next = mono + WRITE_S
            self._shorten()
        elif self._unsynced:
            self._sync()
        if self._plan and not self._plan.get("over") and now > self._plan["to"]:
            self._plan["over"] = True                  # it stays written down until it is saved
            self._save(self._plan["from"], self._plan["to"], self._plan["name"], plan=True)
        if mono >= self._tidy_at:
            self._tidy()

    # --- the time -------------------------------------------------------------------
    def _untold(self) -> float:
        """The time of day may have been set a moment ago, and :meth:`clock_moved` comes only at the
        engine's next turn: until then everything is still told by the time of before."""
        offset = self.box.now() - self.box.mono()
        if abs(offset - self._offset) > CLOCK_STEP:
            return offset - self._offset
        self._offset = offset
        return 0.0

    def _second(self, at: float) -> Optional[int]:
        """The whole second to which this belongs; None when that one was already there. The times
        come one second after the other, but not exactly: near a full second, cutting off would
        make a hole now and twice the same second then."""
        at -= self._untold()
        sec = int(at)
        if self._last:
            due = self._last[0] + round(at - self._last[1])
            sec = due if -.5 <= at - due < 1.5 else sec
            if sec <= self._last[0]:
                return None
        self._last = (sec, at)
        return sec

    @_quietly
    def clock_moved(self, seconds: float) -> None:
        """The time of day was set: everything of this run gets the time that is right."""
        by = round(seconds)
        self._offset = self.box.now() - self.box.mono()
        self._tidy_at = max(self._tidy_at, self.box.mono() + AFTER_CLOCK_S)    # it may be set again
        if self._plan and self._plan_ours and not self._plan.get("over"):
            self._plan.update({"from": self._plan["from"] + by, "to": self._plan["to"] + by})
            self._store()
        if not self._run or not by:
            return
        self._by.append(by)
        self._at, self._mapped = self._at + by, self._mapped + by
        if self._last:
            self._last = (self._last[0] + by, self._last[1] + seconds)
        event = self._events.newest
        if event:
            event.began, event.last = event.began + by, event.last + by
        if self._told:
            self._told = (self._told[0] + by, *self._told[1:])
        for line in self._lines:
            if line["run"] == self._run:
                line.update(at=line["at"] + by, g=len(self._by))
        self._headed = set()
        if self._on_card:
            self._put_right()

    def _put_right(self) -> None:
        """What is on the card already is written again."""
        self._unmoved = False
        config, run, by = self.box.config, self._run, list(self._by)

        def work() -> Dict[str, Any]:
            book.shift(config, run, by)
            return book.kept(config)

        def done(kept: Any, error: Optional[Exception]) -> None:
            self._unmoved = error is not None
            if error:
                log.warning("movement radar: its notes keep a wrong time for now: %s", error)
            else:
                self._since, self._bytes = kept["since"], kept["bytes"]
        self._do(work, done)

    # --- lines ------------------------------------------------------------------------
    def _on(self, at: float, more: bool = False) -> Dict[str, Any]:
        return {"k": "on", "at": at, "run": self._run, "net": self._net, "wifi": self._wifi,
                **({"more": True} if more else {})}

    def _put(self, line: Dict[str, Any]) -> None:
        """The first line of a day says first which run this is and who is there: the file of the
        day before may be gone when somebody reads it."""
        day = book.day_of(line["at"])
        head: List[Dict[str, Any]] = []
        if day not in self._headed:
            self._headed.add(day)
            if line["k"] != "on":
                head.append(self._on(line["at"], more=True))
                if line["k"] != "map" and self._points:
                    head.append({"k": "map", "at": line["at"], "run": self._run,
                                 "points": self._points})
        for x in (*head, line):
            self._lines.append({**x, "g": len(self._by)} if self._by else dict(x))

    def _pack(self) -> None:
        """The seconds so far become a line."""
        rows, self._rows = self._rows, []
        if not rows:
            return
        keys = [p["key"] for p in self._points]
        out = []
        for state, letters, more, _ in rows:
            told = "".join(letters.get(k, HOLE) for k in keys).rstrip(HOLE)
            out.append([state, told, *more])
        self._put(book.rows_line(self._at, self._run, keys, out, [rooms for *_, rooms in rows]))

    def _end_event(self, now: Optional[int] = None) -> None:
        """Is the last movement over? ``now``: before this second is told."""
        event = self._events.newest
        if event and (event.over or now is not None and now - event.last > JOINED_S):
            self._tell_event(over=True)

    def _tell_event(self, over: bool = False) -> None:
        event = self._events.newest
        lasts = event.last - event.began + 1
        same = self._told is not None and self._told[0] == event.began
        if same and (self._told[2] or not over and lasts - self._told[1] < AGAIN_S) \
                or not same and not over and lasts < SURE_S:
            return
        self._told = (event.began, lasts, over)
        # The word beside the id: for a program from before the list of rooms, and for the day when the list has
        # forgotten this room. Who went through several of them has only the words.
        rooms = room_book.load(self.box.config)
        room = rooms.name(event.room) if event.room else rooms.names(event.through)
        self._put({"k": "event", "at": event.began, "run": self._run, "lasts": lasts,
                   "much": event.much,
                   "speed": event.speeds.most_common(1)[0][0] if event.speeds else None,
                   "lines": [k for k, _ in event.lines.most_common(LINES)], "on": not over,
                   **({"room": room} if room or event.room else {}), **({"in": event.room} if event.room else {})})
        if over or not same:
            self._soon()

    # --- onto the card --------------------------------------------------------------------
    @property
    def _keeping(self) -> bool:
        return self._days > 0 or self._plan is not None

    def _soon(self) -> None:
        self._next = min(self._next, max(self.box.mono(), self._wrote + LEAST_S))

    def _write(self, last: bool = False) -> None:
        """Everything that is in memory. What cannot be written now stays there. ``last``: the
        program ends, and no worker comes back any more."""
        mono = self.box.mono()
        self._next = mono + WRITE_S + LEAST_S
        if self._run:
            self._pack()
        if not self._lines:
            return
        if self._deleting:
            self._next = mono + 1
            return
        try:
            paths = book.append(self.box.config, self._lines, STOP_S if last else 0.0)
            if paths and last:
                book.sync(paths)
                return
        except OSError as e:
            self._full = FULL_NOW if e.errno in (errno.ENOSPC, errno.EDQUOT) else BROKEN_NOW
            log.warning("movement radar: its notes could not be written: %s", e)
            self._next = mono + WRITE_S
            self._shorten()
            return
        if paths is None:                              # the files are being put right
            self._next = mono + 1
            return
        self._wrote, self._full = mono, ""
        self._on_card = self._on_card or any(x["run"] == self._run for x in self._lines)
        if self._since is None:
            self._since = min((x["at"] for x in self._lines if x["k"] == "rows"), default=None)
        if self._keeping:
            self._lines = []                           # else they are needed again: see _save
        self._unsynced |= paths
        self._sync()
        if self._unmoved and self._run:
            self._put_right()

    def _sync(self) -> None:
        config, paths = self.box.config, self._unsynced

        def work() -> int:
            book.sync(paths)
            return sum(size for *_, size in book.days(config))

        def done(size: Any, error: Optional[Exception]) -> None:
            if error:
                self._full = BROKEN_NOW
                log.warning("movement radar: its notes may not be on the card: %s", error)
            else:
                self._bytes = size
        if self.box.job("motion-notes", work, done):
            self._unsynced = set()

    def _shorten(self) -> None:
        """What nobody could or should write is only for the last hour; and who is there."""
        until = self.box.now() - self._untold() - MEMORY_S
        old = [x for x in self._lines if x["at"] + x.get("n", x.get("lasts", 0)) <= until]
        needed = [next((x for x in reversed(old) if x["k"] == kind and x["run"] == self._run), None)
                  for kind in ("on", "map")]
        gone = {id(x) for x in old} - {id(x) for x in needed}
        self._lines = [x for x in self._lines if id(x) not in gone]

    # --- work that takes long: one after the other ----------------------------------------
    def _do(self, work: Callable[[], Any], done: Callable[[Any, Optional[Exception]], None],
            first: Callable[[], Any] = lambda: None) -> None:
        """``work`` on a worker, then ``done`` here. ``first``: here, just before it begins."""
        self._jobs.append((first, work, done))
        self._work()

    def _work(self) -> None:
        if self._working or not self._jobs:
            return
        first, work, done = self._jobs[0]
        first()

        def came(result: Any, error: Optional[Exception]) -> None:
            self._working = False
            self._jobs.popleft()
            done(result, error)
            self._work()
        self._working = self.box.job("motion-records", work, came)

    def _tidy(self, first: bool = False) -> None:
        """Old days go. ``first``: at the start also what a power cut has left behind."""
        self._tidy_at = self.box.mono() + TIDY_S
        config, days, now = self.box.config, self._days, self.box.now()
        since = self._plan["from"] if self._plan else None
        whole_days = not days and since is None        # also the one of today

        def work() -> tuple:
            if first:
                try:
                    book.mend(config)
                except OSError as e:
                    log.warning("movement radar: its notes keep a wrong time: %s", e)
            book.tidy(config, days, now, since)
            return book.saved(config), book.kept(config)

        def done(result: Any, error: Optional[Exception]) -> None:
            if whole_days:
                self._gone()
            if error:
                log.warning("movement radar: its old notes could not be looked through: %s", error)
                return
            self._saved, kept = result
            self._since, self._bytes = kept["since"], kept["bytes"]
        self._do(work, done, first=self._wait_for_it if whole_days else lambda: None)

    def _wait_for_it(self) -> None:
        self._deleting = True                          # nothing is written meanwhile

    def _gone(self) -> None:
        """The days were deleted: whoever writes next must say again which run this is."""
        self._deleting = self._on_card = False
        self._headed, self._since, self._bytes = set(), None, 0

    # --- what a person asks for -------------------------------------------------------------
    def act(self, verb: str, args: dict, by: str) -> Answer:
        do = getattr(self, f"_do_{verb.removeprefix('record_')}", None)
        if do is None:
            return Answer(False, "There is no such button.")
        try:
            return do(args if isinstance(args, dict) else {})
        except Exception:  # noqa: BLE001
            log.exception("movement radar: %s failed", verb)
            return Answer(False, "That did not work.")

    def _do_save(self, args: dict) -> Answer:
        self._failed = ""
        start, end = number(args.get("from")), number(args.get("to"))
        if start is None or end is None or start < 0:
            return Answer(False, DAMAGED)
        start, end = int(start), min(math.ceil(end), math.ceil(self.box.now()))
        why = BACKWARDS if start >= end else TOO_LONG if end - start > book.LONGEST else \
            self._no_room() or ("" if self._measured(start, end) else NOTHING)
        if why:
            return Answer(False, why)
        return Answer(True, SAVING, {"id": self._save(start, end, _name(args.get("name")))})

    def _no_room(self) -> str:
        coming = self._saving + (self._plan is not None and not self._plan.get("over"))
        return TOO_MANY if len(self._saved) + coming >= book.MOST else \
            BUSY if self._saving >= WAITING else ""

    def _measured(self, start: int, end: int) -> bool:
        """Is there anything in this time, in memory or on the card?"""
        judged = ("s", "m", MUCH)
        return any(row[0] in judged for at, row in enumerate(self._rows, self._at)
                   if start <= at < end) \
            or any(any(x["sum"][s] for s in judged) for x in self._lines
                   if x["k"] == "rows" and x["at"] < end and x["at"] + x["n"] > start) \
            or book.noted(self.box.config, start, end)

    def _save(self, start: int, end: int, name: str, plan: bool = False) -> str:
        """As a job. What is in memory is written out first, also when nothing is kept by itself:
        then the days go again after it, and memory still has the last hour."""
        config, made = self.box.config, round(self.box.now(), 1)
        id_ = book.new_id(made)
        self._saving += 1

        def work() -> Optional[dict]:
            contents = book.collect(config, start, end)
            if not contents["sum"]["measured"]:
                return None
            book.save(config, id_, {**contents, "name": name, "made": made})
            return book.shown(config, id_)

        def done(line: Any, error: Optional[Exception]) -> None:
            self._saving -= 1
            if line:
                self._saved = sorted([line, *self._saved], key=lambda x: x["id"], reverse=True)
            if error or not line:
                self._failed = NOTHING if not error else \
                    NOT_SAVED.get(getattr(error, "errno", None), NOT_SAVED_NOW)
                log.warning("movement radar: a record was not saved: %s", error or "it is empty")
            if plan:
                self._plan = None
                self._store()
            if not self._keeping and not self._saving:
                self._tidy()
        self._do(work, done, first=self._write)
        return id_

    def _do_plan(self, args: dict) -> Answer:
        self._failed = ""
        seconds = whole(args.get("seconds"), *PLAN)
        why = DAMAGED if seconds is None else PLANNED_ALREADY if self._plan else self._no_room()
        if why:
            return Answer(False, why)
        now = int(self.box.now())
        self._plan = {"from": now, "to": now + seconds, "name": _name(args.get("name"))}
        self._plan_ours = True
        if not self._store():
            self._plan = None
            return Answer(False, NOT_WRITTEN)
        return Answer(True, PLANNED if self._run else PLANNED_OFF)

    def _do_cancel(self, args: dict) -> Answer:
        self._failed, plan = "", self._plan
        if plan is None or plan.get("over"):
            return Answer(False, NO_PLAN)
        now = min(math.ceil(self.box.now()), plan["to"])
        if args.get("save") is True and now > plan["from"] and self._measured(plan["from"], now):
            plan["over"] = True
            return Answer(True, SAVING, {"id": self._save(plan["from"], now, plan["name"],
                                                          plan=True)})
        self._plan = None
        self._store()
        if not self._keeping and not self._saving:
            self._tidy()
        return Answer(True, STOPPED_EMPTY if args.get("save") is True else STOPPED)

    def _do_rename(self, args: dict) -> Answer:
        id_, name = args.get("id"), _name(args.get("name"))
        try:
            if not book.rename(self.box.config, id_, name):
                return Answer(False, NOT_THERE)
        except OSError as e:
            log.warning("movement radar: a record keeps its old name: %s", e)
            return Answer(False, NOT_WRITTEN)
        self._saved = [{**x, "name": name} if x["id"] == id_ else x for x in self._saved]
        return Answer(True, f"It is called {name} now." if name else "It has no name now.")

    def _do_delete(self, args: dict) -> Answer:
        if not book.delete(self.box.config, args.get("id")):
            return Answer(False, NOT_THERE)
        self._saved = [x for x in self._saved if x["id"] != args["id"]]
        return Answer(True, "Deleted.")

    def _do_keep(self, args: dict) -> Answer:
        days = args.get("days")
        if type(days) is not int or days not in KEEPS:
            return Answer(False, DAMAGED)
        before, self._days = self._days, days
        if not self._store():
            self._days = before
            return Answer(False, NOT_WRITTEN)
        if days < before:
            self._tidy()
        return Answer(True, _kept(days) if days else KEPT_NOT)

    def _do_forget(self, _args: dict) -> Answer:
        config = self.box.config
        self._lines, self._rows, self._events, self._told = [], [], Events(JOINED_S, 1), None

        def done(_result: Any, error: Optional[Exception]) -> None:
            self._gone()
            if error:
                log.warning("movement radar: its notes could not be deleted: %s", error)
        self._do(lambda: book.forget(config), done, first=self._wait_for_it)
        return Answer(True, FORGOTTEN)

    def _do_flush(self, _args: dict) -> Answer:
        """A page is about to read. Not for every reader anew: short lines take more room."""
        if self._keeping and self.box.mono() - self._wrote >= LEAST_S:
            self._write()
        return Answer(True)

    def _store(self) -> bool:
        plan = self._plan and {k: self._plan[k] for k in ("from", "to", "name")}
        return self.box.store(FILE, {"v": VERSION, "days": self._days, "plan": plan})

    # --- what others ask for ------------------------------------------------------------------
    @property
    def at_work(self) -> bool:
        """Is something done with the files just now? Old days go, or lines get the time that is right: whoever wants
        to read them waits for that."""
        return self._working or bool(self._jobs)

    @_quietly
    def _recent(self, net: str, now: float) -> Dict[str, Any]:
        return book.recent(self.box.config, net, now)

    def recent(self, net: str, now: float) -> Dict[str, Any]:
        """The last ten minutes and what happened in the last day, {} when nothing is there. Also
        ``ids``: which device a key belongs to, for the keys were given out by the run before."""
        return self._recent(net, now) or {}

    def view(self, now: float) -> Dict[str, Any]:
        """From memory: it is asked for once a second."""
        plan = self._plan if self._plan and not self._plan.get("over") else None
        return {"days": self._days, "since": self._since, "bytes": self._bytes,
                "plan": dict(plan) if plan else None, "busy": self._saving > 0,
                "failed": self._failed or self._full, "saved": list(self._saved)}


def _name(value: Any) -> str:
    return protocol.text(value, book.NAME_MAX)


__all__ = ["Records"]
