# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar, an experiment: does something move between the box and its router?

A moving body changes the shape of the router's radio waves. The addition on the board measures
that shape on the router's answers to the Pi's pings and says four times a second how much it
changed; ``motion_math`` makes "yes", "no" or "cannot tell" of it.

A person switches it on, steps away, and it learns for a minute how calm looks here. Everything
of one such run is in one object, in memory only, and is gone when the run ends: after two
hours, or as soon as what was learned no longer holds. Nothing is ever written down, no event is
raised, and it never starts by itself: a board that crashes because of it must not be made to
crash again, and nobody should be watched by a switch that was forgotten.
"""
from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, List, Optional, Tuple

from core.device_kinds import same_device
from core.radio import motion_math as maths, protocol
from core.radio.parts import Answer, Part, part

AWAY_S = 20                                # to step away before it learns
RUN_S = 2 * 3600.0                         # then it ends by itself
RATE = 20                                  # pings a second: one answer is one sample
NEVER_S = 30.0                             # not one good second since the start: give up
LOST_S = 120.0                             # ... or since the last one
MOVED_DB, MOVED_S = 10, 20                 # so far from the learned strength, for so long
HARM = 10                                  # frames that the board lost while it runs
CRASHES, REST_S = 2, 12 * 3600.0           # restarts of the board, then no more for half a day
REPAIR_S = 35.0                            # the board reports itself every 30 s
TOP = 2.5                                  # the curve's upper edge, in limits: limit = 0.4

SCAN = "A scan is running. Try it again when it has ended."
LEARNS = "It learns how the waves look while nothing moves."
# Why it is off: headline, why. "{to}" is "your router" or "your access point".
ENDED = {
    "off": ("Switched off", "It is off until you switch it on."),
    "ended": ("Switched off", "It switched itself off after 2 hours."),
    "restarted": ("Switched off", "The sensor board restarted, so the radar is off."),
    "overload": ("Switched off", "The sensor board could not keep up. Try it again later."),
    "broken": ("Switched off", "Something went wrong, so the radar is off."),
    "lost": ("Switched off", "Too little was heard. Put the box nearer to {to}."),
    "unread": ("No waves read", "The sensor board cannot read the answers of {to} here."),
    "thin": ("Not learned", "Too little was heard. Put the box nearer to {to}."),
    "restless": ("Not learned", "Something moved while it learned. Pets and fans count too."),
    "cut": ("Not learned", "A scan came in between. Let it learn again."),
    "moved": ("Learn again", "The box was moved, or something large is in the way."),
}
# What is shown while it runs: state, headline, why, level.
RUNNING = {
    "away": ("learning", "Step away", LEARNS, "none"),
    "learning": ("learning", "Learning", LEARNS, "none"),
    "still": ("ok", "No movement noticed", "", "none"),
    "moving": ("ok", "Movement now", "", "note"),
    "unsure": ("waiting", "Cannot tell now",
               "Too little is heard of {to}. It goes on by itself.", "none"),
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
    dropped: int                                       # ... and what it had lost by then
    lost: int
    now: str = "away"
    since: float = 0.0                                 # when ``now`` became so
    heard: Optional[float] = None                      # the last second with enough samples
    seconds: maths.Seconds = field(default_factory=maths.Seconds)
    calm: List[Tuple[Optional[float], Optional[int]]] = field(default_factory=list)
    level: Optional[maths.Level] = None
    judge: Optional[maths.Judge] = None
    hour: maths.Hour = field(default_factory=maths.Hour)
    curve: Deque[Optional[float]] = field(default_factory=lambda: deque(maxlen=60))
    off_level: int = 0                                 # seconds with another strength


@part
class MotionPart(Part):
    key, title, order = "motion", "Movement radar", 100

    def start(self) -> None:
        self.run: Optional[_Run] = None
        self.reason = "off"                            # a key of ENDED
        self.crashes: List[float] = []
        self._asked, self._asked_at, self._repaired = "", self.box.mono(), False

    # --- asked by a person ----------------------------------------------------
    def act(self, verb: str, args: dict, by: str) -> Answer:
        if verb == "off":
            self._end("off")
            return Answer(True, "Switched off. The curve is deleted.")
        if verb != "on":
            return super().act(verb, args, by)
        if self.run and self.run.now in ("away", "learning"):
            return Answer(False, f"It is learning already: {self._left(self.run, True)} s left.")
        way = self._in_the_way()
        if way:
            return Answer(False, way[2])
        link, board = self.box.home().link, self.box.board
        mono = self.box.mono()
        self.run = _Run(link.bssid, link.channel, mono, board.restarts, board.dropped,
                        board.addition.lost, since=mono)
        self.box.need_addition(self.key, True)
        return Answer(True, f"Step away now. In {AWAY_S} seconds it begins to learn.")

    def _in_the_way(self, board: bool = True) -> Optional[Tuple[str, str, str]]:
        """Why it cannot be switched on now: (state, headline, why). ``board`` False: only
        what is wrong with the place, for a board that has no addition yet."""
        box, home = self.box, self.box.home()
        link, on = home.link, box.board.channel
        if board:
            missing = self.missing(addition=True)
            if missing:
                return missing["state"], missing["headline"], missing["why"]
            if box.board.addition.trial or not home.ready or not box.known().ready:
                return "waiting", "Waiting", "The box has just started. Try it again in a minute."
            if not box.board.addition.csi:
                return ("unavailable", "No wave data",
                        "The radar needs a radio addition that can measure waves.")
            if len([t for t in self.crashes if box.mono() - t < REST_S]) >= CRASHES:
                return ("unavailable", "Not today", "The sensor board restarted twice while the "
                        "radar was on. Try it again tomorrow.")
        if link is None:
            return "unavailable", "No Wi-Fi", "The box is not on your Wi-Fi. Connect it first."
        if not link.uplink:
            return ("unavailable", "On a cable", "The box reaches your router by cable. The radar "
                    "needs Wi-Fi between the two.")
        if link.channel is None:
            return ("unavailable", "Wi-Fi on 5 GHz", "The sensor board hears only 2.4 GHz. "
                    "Connect the box to your Wi-Fi on 2.4 GHz.")
        if on and link.channel != on:
            return ("unavailable", "Wrong channel", f"Your Wi-Fi is on channel {link.channel}, "
                    f"the sensor board on {on}. Set the router to channel {on}.")
        if box.scanning():
            return "waiting", "Switched off", SCAN
        if self._carried():
            return ("waiting", "Box is carried", "Find it or Reach test is running, so the box is "
                    "being carried. Put it down first.")
        if box.known().by_ip(home.router[0]) is None:
            return ("waiting", "Scan first", "The box pings only devices that a scan has found. "
                    "Run a quick scan first.")
        if not box.may_ask(home.router[0])[0]:
            return ("unavailable", "Out of scope",
                    "Your router is outside the lab scope, so the box may not ping it.")
        return None

    def _carried(self) -> bool:
        return bool(self.box.view_of("find").get("active")
                    or self.box.view_of("reach").get("running"))

    # --- while it runs ----------------------------------------------------------
    def frame(self, f: dict, at: float) -> None:
        said, run = self.box.said, self.run
        if run and isinstance(said, protocol.Motion) and said.bssid == run.bssid \
                and not self.box.scanning():
            for second in run.seconds.line(self.box.mono(), said.score, said.samples, said.rssi):
                self._second(run, *second)

    def tick(self, now: float) -> None:
        run, mono = self.run, self.box.mono()
        if run:
            for second in run.seconds.until(mono):
                if self.run:
                    self._second(run, *second)
        if self.run:
            why = self._over(run, mono)
            if why:
                self._end(why)
            else:
                self._show(run, mono)
        self._keep_asking(mono)

    def _second(self, run: _Run, at: int, value: Optional[float], rssi: Optional[int]) -> None:
        """One second has ended; ``value`` None: too little was measured in it."""
        if value is not None:
            run.heard = float(at + 1)
        if run.level is None:
            if at >= run.began + AWAY_S:
                run.calm.append((value, rssi))
                if len(run.calm) == maths.LEARN_S:
                    self._learned(run)
            return
        run.hour.second(run.judge.second(value))
        run.curve.append(None if value is None else
                         round(min(1.0, value / run.level.limit / TOP), 2))
        if rssi is not None and run.level.rssi is not None:
            far = abs(rssi - run.level.rssi) >= MOVED_DB
            run.off_level = run.off_level + 1 if far else 0

    def _learned(self, run: _Run) -> None:
        level = maths.learn([v for v, _ in run.calm], [r for _, r in run.calm])
        if isinstance(level, str):
            self._end(level)
            return
        run.level, run.judge = level, maths.Judge(level.limit)
        for value, _ in run.calm[-maths.NO_S:]:
            run.judge.second(value)                    # they were calm: it can tell at once

    def _over(self, run: _Run, mono: float) -> str:
        """The key of the reason why this run has to end now, "" while it may go on."""
        board, link = self.box.board, self.box.home().link
        if board.restarts != run.restarts:
            self.crashes = [*self.crashes[-3:], mono]
            return "restarted"
        if self.missing(addition=True):
            return "restarted"                         # unplugged, silent, or blamed
        if max(board.dropped - run.dropped, board.addition.lost - run.lost) >= HARM:
            return "overload"
        if mono - run.began >= RUN_S:
            return "ended"
        if self._carried() or run.off_level >= MOVED_S or link and (
                link.bssid != run.bssid or link.channel != run.channel) \
                or board.channel != run.channel:
            return "moved"
        if self.box.scanning():
            if run.level is None:
                return "cut"
            run.heard = mono                           # a pause is no silence
        elif run.heard is None:
            return "unread" if mono - run.began >= NEVER_S else ""
        elif run.level is not None and mono - run.heard >= LOST_S:
            return "lost"
        return ""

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
        self._keep_asking(self.box.mono())

    def _keep_asking(self, mono: float) -> None:
        """The pings, and the board's measuring: both only while they are used."""
        run = None if self.box.scanning() else self.run
        if run:
            self.box.ping(self.key, self.box.home().router[0], RATE)
        elif self.box.pinging(self.key):
            self.box.ping(self.key, "")
        said, whose = self.box.board.addition, run.bssid if run else ""
        if said is None or whose and not said.on:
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
        home = self.box.home()
        other = home.link and home.router[1] and not same_device(
            home.link.bssid, home.router[1], router=True)
        return "your access point" if other else "your router"

    def _left(self, run: _Run, all_of_it: bool = False) -> int:
        gone = self.box.mono() - run.began
        if gone < AWAY_S and not all_of_it:
            return math.ceil(AWAY_S - gone)
        return max(0, math.ceil(AWAY_S + maths.LEARN_S - gone))

    def view(self, now: float) -> dict:
        run, to = self.run, self._to()
        more = {"now": "off", "can": False, "ended": False, "to": to,
                "hour": [], "place": "", "pinging": bool(self.box.pinging(self.key))}
        if run:
            state, headline, why, level = RUNNING[run.now]
            minutes = run.hour.minutes()
            more.update(now=run.now, hour=[None] * (60 - len(minutes)) + [
                None if m is None else round(100 * m) for m in minutes] if run.level else [])
            return self.short(state, why.format(to=to), headline, level, **more)
        way = self._in_the_way()
        if way:
            view = self.missing(addition=True) or self.short(way[0], way[2], way[1], "none")
            if view["state"] == "not_installed":
                also = self._in_the_way(board=False)
                more["place"] = f"Also in the way: {also[2]}" if also else \
                    "This place would do for it."
            return {**view, **more, "ended": True}
        headline, why = ENDED[self.reason]
        loud = self.reason not in ("off", "ended")
        return self.short("off", why.format(to=to), headline, "warn" if loud else "none",
                          **{**more, "can": True, "ended": self.reason != "off"})

    def pulse(self, now: float) -> Optional[dict]:
        run = self.run
        if run is None:
            return None
        learning = run.level is None
        lasts = min(3600, int(self.box.mono() - run.since))       # no older than the curve
        return {"now": run.now, "lasts": lasts, "left": self._left(run) if learning else None,
                "series": [] if learning else
                [None] * (60 - len(run.curve)) + list(run.curve)}
