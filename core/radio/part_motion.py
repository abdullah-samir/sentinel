# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar, an experiment: does something move between the box and its router?

A moving body changes the shape of the router's radio waves. The addition on the board measures
that shape on the router's answers to the box's pings and says four times a second how much it
changed; ``motion_math`` makes "yes", "no" or "cannot tell" of it.

A person switches it on, steps away, and it learns in one calm minute how calm looks here. Whoever
is still about only makes it wait: it takes the first calm minute that comes. Everything
of one such run is in one object, in memory only, and is gone when the run ends: after two
hours, or as soon as what was learned no longer holds. Nothing is ever written down, no event is
raised, and it never starts by itself: a board that crashes because of it must not be made to
crash again, and nobody should be watched by a switch that was forgotten.
"""
from __future__ import annotations

import logging
import math
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, List, Optional, Tuple

from core.device_kinds import same_device
from core.radio import motion_math as maths, protocol
from core.radio.parts import Answer, Part, part

log = logging.getLogger("sentinel.radio")

AWAY_S = 20                                # to step away before it learns
LEARN_MOST = 600                           # seconds that it waits for a calm minute
RUN_S = 2 * 3600.0                         # then it ends by itself
RATE = 20                                  # pings a second: one answer is one sample
NEVER_S = 30.0                             # not one good second since the start: give up
LOST_S = 120.0                             # ... or since the last one
MOVED_DB, MOVED_S = 10, 20                 # so far from the learned strength, for so long
HARM = 10                                  # frames that the board's own program lost meanwhile
# The addition skips frames that come in one bunch, which costs nobody anything: on the real board
# one of 900. Only when it misses this share, in two reports (a minute) on end, it cannot keep up.
MISSED, MISSED_OF, MISSED_TIMES = .10, 200, 2
CRASHES, REST_S = 2, 12 * 3600.0           # restarts of the board, then no more for half a day
REPAIR_S = 8.0                             # the board answers a command within 3 s
TOP = 2.5                                  # the curve's upper edge, in limits: limit = 0.4
PING_AGAIN = 5.0                           # the pings are asked for again so often

SCAN = "A scan is running. Try it again when it has ended."
LEARNS = "It learns how the waves look while nothing moves."
# While it learns, after something has moved: headline, why.
ANEW = ("Waiting for calm", "Something moved. It waits for one calm minute.")
# Why it is off: headline, why. "{to}" is "your router" or "your access point".
ENDED = {
    "off": ("Switched off", "It is off until you switch it on."),
    "ended": ("Switched off", "It switched itself off after 2 hours."),
    "restarted": ("Switched off", "The sensor board was silent or restarted, so the radar is "
                  "off."),
    "overload": ("Switched off", "The sensor board could not keep up. Try it again later."),
    "broken": ("Switched off", "Something went wrong, so the radar is off."),
    "lost": ("Switched off", "Too little was heard. Put the box nearer to {to}."),
    "unread": ("No waves read", "The sensor board cannot read the answers of {to} here."),
    "unasked": ("Switched off", "Too few pings to {to} were answered. Try it again later."),
    "thin": ("Not learned", "Too little was heard. Put the box nearer to {to}."),
    "restless": ("Not learned", "There was no calm minute in ten. A fan or a pet is enough for "
                 "that."),
    "cut": ("Not learned", "A scan interrupted it. Let it learn again."),
    "moved": ("Learn again", "The box, the router or the way between them has changed."),
}
# What is shown while it runs: state, headline, why, level.
RUNNING = {
    "away": ("learning", "Step away", LEARNS, "none"),
    "learning": ("learning", "Learning", LEARNS, "none"),
    "still": ("ok", "No movement noticed", "", "none"),
    "moving": ("ok", "Movement now", "", "note"),
    "unsure": ("waiting", "Cannot tell now",
               "Too little was heard, or it is not clear yet. It goes on by itself.", "none"),
    "paused": ("waiting", "Paused by a scan",
               "The radar goes on by itself when the scan has ended.", "none"),
}


@dataclass
class _Run:
    """From "on" to its end. Times are steady seconds."""
    bssid: str                                         # whose waves
    channel: int
    began: float
    restarts: int                                      # of the board, when it began ...
    dropped: Optional[int]                             # ... and what it had lost by then, None:
    #                                                    it has not said yet
    said: protocol.Status                              # the addition's report that was judged last
    at: float                                          # of the newest line or turn
    since: float                                       # when ``now`` became so
    now: str = "away"
    heard: Optional[float] = None                      # the last second with enough samples
    seconds: maths.Seconds = field(default_factory=maths.Seconds)
    anew: Optional[float] = None                       # when the calm minute began
    calm: Deque[Tuple[Optional[float], Optional[int]]] = field(
        default_factory=lambda: deque(maxlen=maths.LEARN_S))
    level: Optional[maths.Level] = None                # what it has learned
    judge: Optional[maths.Judge] = None
    hour: maths.Hour = field(default_factory=maths.Hour)
    curve: Deque[Optional[float]] = field(default_factory=lambda: deque(maxlen=60))
    strange: int = 0                                   # seconds with another strength
    missed: int = 0                                    # reports on end with too many frames missed


@part
class MotionPart(Part):
    key, title, order = "motion", "Movement radar", 100

    def start(self) -> None:
        self.run: Optional[_Run] = None
        self.reason = "off"                            # a key of ENDED
        self.crashes: Deque[float] = deque(maxlen=CRASHES)
        self._asked = ""                               # whose waves the board was told to measure
        self._asked_at, self._repaired = self.box.mono(), False
        self._pinged = -PING_AGAIN                     # when the pings were last asked for

    # --- asked by a person ----------------------------------------------------
    def act(self, verb: str, args: dict, by: str) -> Answer:
        if verb == "off":
            self._end("off")
            return Answer(True, "Switched off. The curve is deleted.")
        if verb != "on":
            return super().act(verb, args, by)
        if self.run and self.run.level is None:
            return Answer(False, f"It is learning already: {self._left(self.run, True)} s left.")
        way = self._in_the_way()
        if way:
            return Answer(False, way["why"])
        home, board, mono = self.box.home(), self.box.board, self.box.mono()
        link = home.link
        if not self.box.ping(self.key, home.router[0], RATE)[0]:
            return Answer(False, ENDED["unasked"][1].format(to=self._to()))
        self.run = _Run(link.bssid, link.channel, mono, board.restarts, board.dropped,
                        board.addition, at=mono, since=mono)
        self.box.need_addition(self.key, True)
        return Answer(True, f"Step away now. In {AWAY_S} seconds it begins to learn.")

    # --- can it be switched on? ---------------------------------------------------
    def _in_the_way(self) -> Optional[dict]:
        """A view that says why it cannot be switched on now, None when it can."""
        board, mono = self.box.board, self.box.mono()
        missing = self.missing(addition=True)
        if missing:
            return missing
        if board.addition.trial or not self._ready():
            return self.short("waiting", "The box has just started. Try it again in a minute.",
                              "Waiting", "none")
        if not board.addition.csi:
            return self.short("unavailable", "The radar needs a radio addition that can measure "
                              "waves.", "No wave data", "none")
        if len(self.crashes) == CRASHES and mono - self.crashes[-1] < REST_S \
                and self.crashes[-1] - self.crashes[0] < REST_S:
            return self.short("unavailable", "The sensor board restarted twice while the radar "
                              "was on. Try it again tomorrow.", "Not today", "none")
        if self.box.scanning():
            return self.short("waiting", SCAN, "Switched off", "none")
        if self._carried():
            return self.short("waiting", "Find it or Reach test is running, so the box is being "
                              "carried. Put it down first.", "Box is carried", "none")
        return self._bad_place()

    def _ready(self) -> bool:
        return self.box.home().ready and self.box.known().ready

    def _bad_place(self) -> Optional[dict]:
        """The same for the place alone, which can be told without the addition, too."""
        box, home = self.box, self.box.home()
        link, on = home.link, box.board.channel
        if link is None:
            return self.short("unavailable", "The box is not on your Wi-Fi. Connect it first.",
                              "No Wi-Fi", "none")
        if not link.uplink:
            return self.short("unavailable", "The box reaches your router by cable. The radar "
                              "needs Wi-Fi between the two.", "On a cable", "none")
        if link.channel is None:
            return self.short("unavailable", "The sensor board hears only 2.4 GHz. Connect the "
                              "box to your Wi-Fi on 2.4 GHz.", "Wi-Fi on 5 GHz", "none")
        if on and link.channel != on:
            return self.short("unavailable", f"Your Wi-Fi is on channel {link.channel}, the "
                              f"sensor board on {on}. Set the router to channel {on}.",
                              "Wrong channel", "none")
        # The router of another place may have the same address as the one at home.
        router = box.known().exact(home.router[1]) or box.known().by_ip(home.router[0])
        if router is None or router.here is False:
            return self.short("waiting", "The box pings only devices that a scan has found. Run "
                              "a quick scan first.", "Scan first", "none")
        if not box.scanning() and not box.may_ask(home.router[0])[0]:    # no cable, no scan: scope
            return self.short("unavailable", "Your router is outside the lab scope, so the box "
                              "may not ping it.", "Out of scope", "none")
        return None

    def _carried(self) -> bool:
        return bool(self.box.view_of("find").get("active")
                    or self.box.view_of("reach").get("running"))

    # --- while it runs ----------------------------------------------------------
    def frame(self, f: dict, at: float) -> None:
        said, run = self.box.said, self.run
        if run and isinstance(said, protocol.Motion) and said.bssid == run.bssid \
                and not self.box.scanning():
            self._time(run, at)
            self._take(run, run.seconds.line(run.at, said.score, said.samples, said.rssi))

    def tick(self, now: float) -> None:
        run, mono = self.run, self.box.mono()
        if run:
            self._time(run, now)
            self._take(run, run.seconds.until(run.at))
        if self.run:
            why = self._over(self.run, mono)
            if why:
                self._end(why)
            else:
                self._show(self.run, mono)
        self._ping(mono)
        self._measure(mono)

    def _time(self, run: _Run, at: float) -> None:
        """Go on to ``at``, a time of day, on the steady clock. A line counts for the second in
        which it came: when the engine is late for once, that must not look like a silence.
        Never backwards, also when somebody sets the clock meanwhile."""
        late = max(0.0, self.box.now() - at)
        run.at = max(run.at, self.box.mono() - late)

    def _take(self, run: _Run, seconds: list) -> None:
        for at, value, rssi in seconds:
            if self.run is run:                        # a bad minute of learning ends it
                self._second(run, at, value, rssi)

    def _second(self, run: _Run, at: int, value: Optional[float], rssi: Optional[int]) -> None:
        """One second has ended; ``value`` None: too little was measured in it."""
        if value is not None:
            run.heard = float(at + 1)
        if run.level is None:
            if at >= run.began + AWAY_S:
                run.calm.append((value, rssi))
                left = maths.to_go([v for v, _ in run.calm])
                run.anew = at + 1 - (maths.LEARN_S - left)
                if len(run.calm) == maths.LEARN_S:
                    self._learned(run, at)
            return
        moving = run.judge.second(value)
        # The answer waits for ten calm seconds: those are no movement, so the hour counts only
        # the seconds above the limit. While there is no answer it counts nothing.
        run.hour.second(None if value is None or moving is None else
                        moving and value > run.level.limit)
        run.curve.append(None if value is None else
                         round(min(1.0, value / run.level.limit / TOP), 2))
        if rssi is not None and run.level.rssi is not None:
            far = abs(rssi - run.level.rssi) >= MOVED_DB
            run.strange = run.strange + 1 if far else 0

    def _learned(self, run: _Run, at: int) -> None:
        """Was the last minute a calm one? If something moved, the next second may end one."""
        level = maths.learn([v for v, _ in run.calm], [r for _, r in run.calm])
        if level == "restless" and at < run.began + AWAY_S + LEARN_MOST:
            return
        if isinstance(level, str):
            log.info("movement radar: not learned (%s), the last seconds were %s", level,
                     " ".join("-" if v is None else f"{v:.0f}" for v, _ in run.calm))
            self._end("unasked" if level == "thin" and not self.box.pinging(self.key) else level)
            return
        log.info("movement radar: learned after %d s, calm is %d, movement from %d on",
                 at + 1 - run.began, level.usual, level.limit)
        run.level, run.judge = level, maths.Judge(level.limit)
        for value, _ in list(run.calm)[-maths.NO_S:]:
            run.judge.second(value)                    # they were calm: it can tell at once

    def _over(self, run: _Run, mono: float) -> str:
        """The key of the reason why this run has to end now, "" while it may go on."""
        board, link = self.box.board, self.box.home().link
        if board.restarts != run.restarts:
            self.crashes.append(mono)
            return "restarted"
        if self.missing(addition=True):
            return "restarted"                         # unplugged, silent, or blamed
        if run.dropped is None:
            run.dropped = board.dropped                # what was lost before is not our doing
        dropped = 0 if run.dropped is None else board.dropped - run.dropped
        if dropped >= HARM or self._misses(run) >= MISSED_TIMES:
            return "overload"
        if mono - run.began >= RUN_S:
            return "ended"
        if link and (link.bssid, link.channel) != (run.bssid, run.channel) \
                or board.channel not in (None, run.channel) \
                or run.strange >= MOVED_S or self._carried():
            return "moved"
        if self.box.scanning():
            if run.level is None:
                return "cut"
            run.heard = mono                           # a pause is no silence
        elif run.heard is None and mono - run.began >= NEVER_S:
            return "unread" if self.box.pinging(self.key) else "unasked"
        elif run.level is not None and mono - run.heard >= LOST_S:
            return "lost" if self.box.pinging(self.key) else "unasked"
        return ""

    def _misses(self, run: _Run) -> int:
        """In how many reports on end has the addition missed too many frames?"""
        said, before = self.box.board.addition, run.said
        seen = said.seen - before.seen + said.lost - before.lost
        if said is not before and seen >= MISSED_OF:
            run.said = said
            run.missed = run.missed + 1 if said.lost - before.lost > MISSED * seen else 0
        elif seen < 0:                                 # it counts from the beginning again
            run.said = said
        return run.missed

    def _show(self, run: _Run, mono: float) -> None:
        if run.level is None:
            now = "learning" if mono - run.began >= AWAY_S else "away"
        elif self.box.scanning():
            now = "paused"
        else:
            now = {True: "moving", False: "still", None: "unsure"}[run.judge.moving]
        if now != run.now:
            run.now, run.since = now, mono

    def _end(self, reason: str) -> None:
        self.run, self.reason = None, reason
        self.box.need_addition(self.key, False)
        mono = self.box.mono()
        self._ping(mono)
        self._measure(mono)

    # --- what it needs of others, only while it is used -----------------------------
    def _ping(self, mono: float) -> None:
        home, asked = self.box.home(), self.box.pinging(self.key)
        wifi = home.link is not None and home.link.uplink
        router = home.router[0] if self.run and wifi and not self.box.scanning() else ""
        if not router:
            if asked:
                self.box.ping(self.key, "")
        elif mono - self._pinged >= PING_AGAIN:
            self._pinged = mono
            self.box.ping(self.key, router, RATE)

    def _measure(self, mono: float) -> None:
        """Have the board measure the waves, or not any longer."""
        said = self.box.board.addition
        whose = self.run.bssid if self.run and not self.box.scanning() else ""
        if said is None or not said.on:                # it measures nothing; the engine will
            if not whose:                              # switch it on if that is wanted
                self._asked = ""
            return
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

    def calm(self) -> None:
        self._end("broken")

    def stop(self) -> None:
        self._end("off")

    # --- shown --------------------------------------------------------------------
    def _to(self) -> str:
        """What the box is connected to, in words: many homes have more than the router."""
        home = self.box.home()
        bssid = self.run.bssid if self.run else home.link.bssid if home.link else ""
        other = bssid and home.router[1] and not same_device(bssid, home.router[1], router=True)
        return "your access point" if other else "your router"

    def _left(self, run: _Run, all_of_it: bool = False) -> int:
        """Seconds until it has learned, if nothing moves; at first only those to step away."""
        mono, learns = self.box.mono(), run.began + AWAY_S
        if mono < learns and not all_of_it:
            return math.ceil(learns - mono)
        return max(0, math.ceil((run.anew or learns) + maths.LEARN_S - mono))

    def view(self, now: float) -> dict:
        run, to = self.run, self._to()
        own = {"now": "off", "can": False, "ended": False, "to": to, "hour": [], "place": "",
               "pinging": bool(self.box.pinging(self.key)), "anew": False}
        if run:
            state, headline, why, level = RUNNING[run.now]
            own["now"] = run.now
            if run.now == "learning" and run.anew and run.anew > run.began + AWAY_S + 1:
                own["anew"], (headline, why) = True, ANEW
            if run.level:
                minutes = [None if m is None else round(100 * m) for m in run.hour.minutes()]
                own["hour"] = [None] * (60 - len(minutes)) + minutes
            return self.short(state, why.format(to=to), headline, level, **own)
        way = self._in_the_way()
        if way:
            if way["state"] == "not_installed" and self._ready():
                bad = self._bad_place()
                own["place"] = f"Also in the way: {bad['why']}" if bad else \
                    "Nothing else is in the way, as far as the box can tell without it."
            return {**way, **own, "ended": True}
        headline, why = ENDED[self.reason]
        own.update(can=True, ended=self.reason != "off")
        return self.short("off", why.format(to=to), headline,
                          "none" if self.reason in ("off", "ended") else "warn", **own)

    def pulse(self, now: float) -> Optional[dict]:
        run = self.run
        if run is None:
            return None
        lasts = min(3600, int(self.box.mono() - run.since))       # no older than the curve
        if run.level is None:
            return {"now": run.now, "lasts": lasts, "left": self._left(run), "series": []}
        return {"now": run.now, "lasts": lasts, "left": None,
                "series": [None] * (60 - len(run.curve)) + list(run.curve)}
