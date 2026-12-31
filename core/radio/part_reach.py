# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Reach test: somebody carries the box through the rooms and presses OK at each spot; this
notes how strong the own Wi-Fi is there.

The ear is the free USB adapter, for the whole walk (``reach_listen``), or, when there is none,
the box's own connection. It is chosen before the first spot has a result and never changes
afterwards: two antennas would make a step that is none. Losing the connection is normal in
a far corner and costs nothing. A scan, or an adapter that is pulled out, costs the spot that
is being measured; the walk goes on.

Beside it 5 GHz is measured, by whatever can do that here (``reach_five``): a second value for
the same spot. Without one the test is what it always was, and says that it only knows 2.4 GHz.

``reach_math`` has the arithmetic, ``reach_words`` every sentence about spots and tests,
``reach_book`` the shape of what is stored. Stored tests and spots are never changed in place,
only replaced: so a thread can write them down while the walk goes on.
"""
from __future__ import annotations

import math
import threading
from collections import deque
from dataclasses import dataclass, field
from statistics import median
from typing import Deque, List, Optional, Sequence, Tuple

from core import bands
from core.radio import places, protocol, reach_five
from core.radio import reach_words as words
from core.radio.adapter import NoAdapter
from core.radio.known import Home, Point
from core.radio.link import Reading
from core.radio.parts import Answer, Part, part
from core.radio.reach_book import NAME, SPOTS_MAX, TESTS_MAX, clean, label
from core.radio.reach_listen import Listener, Order
from core.radio.reach_math import MORE_S, SPOT_S, Ear, Tuner, by_link

ALONE_S = 1800.0                           # without a press; then the box was put down
LATE_S = 8.0                               # an ear that says nothing so long has failed
AGAIN_S, AGAIN_MAX = 5.0, 60.0             # between two tries to get the adapter back
LINK_S, REMARK_S = 1.0, 5.0                # a look at the connection: as the ear, and beside it
SILENT_MS = 1000                           # nothing for so long: the connection is not alive
SAVE_AGAIN_S = 60.0
BIG_LINES = 10                             # of the big antenna: it did listen
WIDE_S = 120.0                             # between two looks at all channels of 5 GHz

NO_TEST = "No test is running."
NO_SUCH_TEST = "This test is not there any more."
NO_WIFI = "Connect the box to your Wi-Fi first. Then it knows which one is yours."


@dataclass
class _Now:
    """The spot that is being measured."""
    id: int                                # of the order: a late result has an old one
    ok: float                              # steady: when it was asked for
    at: float                              # epoch
    label: str = ""
    before: Optional[Tuple[float, int]] = None     # the connection's last contact: how many
    #                                                seconds before that, and its dBm
    lines: int = 0                         # of the big antenna, meanwhile
    big: Deque[int] = field(default_factory=lambda: deque(maxlen=200))
    two: Optional[dict] = None             # the result for 2.4 GHz, one of ``reach_math`` ...
    five: Optional[dict] = None            # ... and that for 5 GHz, when somebody else has it
    before_5: Optional[Tuple[float, int]] = None   # as ``before``, of a connection on 5 GHz


@part
class ReachPart(Part):
    key, title, order = "reach", "Reach test", 90

    def __init__(self, box) -> None:
        super().__init__(box)
        self._next = 1                                 # the id of the next test
        self._test: Optional[dict] = None              # the one that runs
        self._tests: Tuple[dict, ...] = ()             # the finished ones, newest first
        self._last: Optional[dict] = None              # ... ready to be shown
        self._heads: List[dict] = []
        # since this start, see clock_moved()
        self._since = 0.0                              # steady
        self._first, self._old = 1, 0                  # older: tests below this id, so many spots
        # the walk
        self._now: Optional[_Now] = None
        self._orders = 0
        self._pressed = 0.0                            # steady: the last press
        self._silent_end: Optional[float] = None       # ... the end of the last silent spot
        self._offline = False
        self._look = 0.0                               # steady: the next look at the connection
        self._alive: Optional[Tuple[float, int, str]] = None   # its last contact: (steady, dBm,
        #                                                access point)
        # 5 GHz
        self._points_5: Tuple[Point, ...] = ()         # our access points there
        self._lost_5, self._wide_at = False, -WIDE_S   # not heard at the last spot; steady
        self._asking_5 = False                         # a job of it is on its way
        self._alive_5: Optional[Tuple[float, int, str]] = None     # of a connection there
        self._high: Optional[Tuple[Ear, Tuner]] = None             # when one ear has both bands
        # the adapter
        self._ear: Optional[Ear] = None
        self._tuner: Optional[Tuner] = None
        self._listener: Optional[Listener] = None
        self._stuck = ""                               # a key of words.WHY: no ear just now
        self._try, self._again = 0.0, AGAIN_S          # steady: ask for the adapter then; the pause
        # the big antenna
        self._needs_board, self._tracked = False, ""
        # the file
        self._dirty, self._save_at = False, 0.0
        self._turn = self._written = 0
        self._writing = threading.Lock()

    def start(self) -> None:
        book = clean(self.box.load(NAME))
        self._next, self._test = book["next"], book["running"]
        self._set_tests(book["tests"])
        self._since, self._first = self.box.mono(), self._next
        if self._test is not None:
            self._old = len(self._test["spots"])
            ago = max(0.0, self.box.now() - self._test["touched"])     # the clock may be wrong
            self._go(self.box.mono() - ago)
            if ago >= ALONE_S:
                self._end(alone=True)

    # ----------------------------------------------------------------------- #
    # requests
    # ----------------------------------------------------------------------- #
    def act(self, verb: str, args: dict, by: str) -> Answer:
        does = {"begin": self._begin, "spot": self._spot, "undo": self._undo,
                "rename": self._rename, "finish": self._finish, "cancel": self._cancel,
                "delete": self._delete, "show": self._show}.get(verb)
        return does(args) if does else super().act(verb, args, by)

    def _begin(self, args: dict) -> Answer:
        outside, home = args.get("outside", False), self.box.home()
        if not isinstance(outside, bool):
            return Answer(False, "Choose Inside or Outside.")
        why = self._refusal(home)
        if why:
            return Answer(False, why)
        points, now = _own_points(home, home.link.ssid), self.box.now()
        channels = {home.link.low, *(p.low for p in points)}
        self._test = {
            "id": self._next, "outside": outside, "began": now, "end": None, "touched": now,
            "network": home.link.ssid, "router": home.router[1],
            "points": [p.bssid for p in points], "channels": sorted(channels - {None}),
            "high": sorted({p.channel for p in reach_five.on_5(points)}), "five": "",
            "five_why": "", "ear": "adapter", "open": False, "more": 0, "alone": False, "spots": []}
        self._next += 1
        self._dirty = True
        self._go(self.box.mono())
        return Answer(True, "", {"id": self._test["id"]})

    def _refusal(self, home: Home) -> str:
        """Why no new test can begin now, "" when it can."""
        if self._test is not None:
            return f"A test is running already: {self._so_far().lower()}."
        if self.box.scanning():
            return "A scan is running. Walk when it is over."
        if not home.ready:
            return "The box is still finding out which Wi-Fi is yours. One moment."
        if home.link is None:
            return NO_WIFI
        if home.link.bssid not in (p.bssid for p in _own_points(home, home.link.ssid)):
            return "The box is connected to a Wi-Fi that you have marked as not yours."
        if self.box.view_of("find").get("active"):
            return "Find it is running. End it first, then walk."
        if (self.box.view_of("ears").get("compare") or {}).get("running"):
            return "Ear check is running. Walk when it is over, in about a minute."
        return ""

    def _spot(self, args: dict) -> Answer:
        why = self._no_spot(args.get("after"))
        if why:
            return Answer(False, why)
        mono = self.box.mono()
        self._orders += 1
        before, before_5 = (None if a is None else (mono - a[0], a[1])
                            for a in (self._alive, self._alive_5))
        self._now = _Now(self._orders, mono, self.box.now(), before=before, before_5=before_5)
        if self._listener is not None:
            self._listener.order = Order(self._now.id, mono)
        return Answer(True, "", {"n": len(self._test["spots"]) + 1})

    def _no_spot(self, after: object) -> str:
        """Why no spot can be measured now, "" when one can. ``after``: how many spots the page
        shows. A phone in a dead spot gets rid of its press only when it is back in reach, and
        by then it would count for another room."""
        why = self._not_now() or self._blocked()
        if why:
            return why
        there = len(self._test["spots"])
        if after is not None and not _same(after, there):
            return "The list has changed. Press again."
        return "" if there < SPOTS_MAX else \
            f"{SPOTS_MAX} spots are the most. Finish this test, then start a new one."

    def _not_now(self) -> str:
        if self._test is None:
            return NO_TEST
        self._press()                                  # also a refused one: somebody is there
        return "" if self._now is None else \
            f"Still listening at spot {len(self._test['spots']) + 1}. One moment."

    def _blocked(self) -> str:
        """The sentence for the time in which there is no ear."""
        stuck = "scan" if self.box.scanning() else self._stuck
        return words.WHY[stuck][1] if stuck else ""

    def _undo(self, args: dict) -> Answer:
        if self._test is None:
            return Answer(False, NO_TEST)
        self._press()
        spots = self._test["spots"]
        n = len(spots) + (self._now is not None)
        if not n:
            return Answer(False, "There is no spot yet.")
        if self._now is not None:
            self._forget_now()
        else:
            self._keep(spots=spots[:-1])
            self._old = min(self._old, n - 1)
        return Answer(True, f"Spot {n} is removed.")

    def _rename(self, args: dict) -> Answer:
        number, n, text = args.get("id"), args.get("n"), args.get("label")
        runs = self._test is not None and _same(number, self._test["id"])
        test = self._test if runs else self._find(number)
        if test is None:
            return Answer(False, NO_SUCH_TEST)
        spots, measured = test["spots"], runs and self._now is not None
        if not any(_same(n, i) for i in range(1, len(spots) + measured + 1)):
            return Answer(False, "There is no such spot.")
        name = label(text)
        if not isinstance(text, str) or text.strip() and not name:
            return Answer(False, "That is not a name.")
        if n > len(spots):
            self._now.label = name
        else:
            new = [{**s, "label": name} if s["n"] == n else s for s in spots]
            if runs:
                self._keep(spots=new)
            else:
                self._set_tests([{**t, "spots": new} if t is test else t for t in self._tests])
                self._dirty = True
        if runs:
            self._press()
        return Answer(True, f"Spot {n} is now {name}." if name else f"Spot {n} has no name now.")

    def _finish(self, args: dict) -> Answer:
        why = self._not_now()
        if why:
            return Answer(False, why)
        test = self._end()
        if test is None:
            return Answer(False, words.NOTHING)
        return Answer(True, self._last["headline"], {"id": test["id"]})

    def _cancel(self, args: dict) -> Answer:
        if self._test is None:
            return Answer(False, NO_TEST)
        self._close()
        return Answer(True, "Nothing was kept.")

    def _delete(self, args: dict) -> Answer:
        test = self._find(args.get("id"))
        if test is None:
            return Answer(False, NO_SUCH_TEST)
        self._set_tests([t for t in self._tests if t is not test])
        self._dirty = True
        return Answer(True, "The test is deleted.")

    def _show(self, args: dict) -> Answer:
        test = self._find(args.get("id"))
        return Answer(False, NO_SUCH_TEST) if test is None else \
            Answer(True, "", words.finished(test))

    def _find(self, number: object) -> Optional[dict]:
        return next((t for t in self._tests if _same(number, t["id"])), None)

    # ----------------------------------------------------------------------- #
    # the walk
    # ----------------------------------------------------------------------- #
    def _go(self, pressed: float) -> None:
        """Begin to listen for the test that is there: a new one, or after a restart."""
        test, mono = self._test, self.box.mono()
        own, name = frozenset(test["points"]), test["network"]
        self._ear = Ear(own.__contains__, lambda ssid: bool(name) and ssid == name,
                        before=any(s["signal"] is not None for s in test["spots"]))
        self._tuner = Tuner(test["channels"], mono)
        self._pressed, self._stuck, self._try, self._look = pressed, "", mono, mono
        self._alive, self._offline, self._again = None, False, AGAIN_S
        self._silent_end = mono if any(_silent(s) for s in test["spots"]) else None
        self._points_5 = reach_five.on_5(_own_points(self.box.home(), name))
        self._lost_5, self._wide_at = False, mono - WIDE_S
        self._alive_5 = self._high = None

    def _end(self, alone: bool = False) -> Optional[dict]:
        """The walk is over. Returns the finished test, None when nothing was heard at any
        spot: such a test says nothing about the rooms and is not kept."""
        self._see_alive()
        test = self._test
        self._close()
        if not any(words.state(s) == "heard" for s in test["spots"]):
            return None
        test = {**test, "alone": alone, "end": test["touched"] if alone else self.box.now()}
        self._set_tests([test, *self._tests])
        self.box.event(self.key, "done", "note", "Reach test finished", self._last["headline"])
        return test

    def _close(self) -> None:
        self._test, self._dirty = None, True
        self._quiet()
        self._ear = self._tuner = self._high = None

    def _quiet(self) -> None:
        """Give back everything that was borrowed."""
        self._forget_now()
        if self._listener is not None:
            self._listener.ended = True
            self._listener = None
        if self._tracked:
            self.box.track(self.key, "")
        if self._needs_board:
            self.box.need_addition(self.key, False)
        self._tracked, self._needs_board = "", False

    def _press(self) -> None:
        self._pressed = self.box.mono()
        self._test = {**self._test, "touched": self.box.now()}

    def _keep(self, **changes) -> None:
        self._test, self._dirty = {**self._test, **changes}, True

    def _set_tests(self, tests: Sequence[dict]) -> None:
        self._tests = tuple(tests[:TESTS_MAX])
        self._last = words.finished(self._tests[0]) if self._tests else None
        self._heads = [{"id": t["id"], "outside": t["outside"], "at": t["began"],
                        "headline": words.headline(t)} for t in self._tests[1:]]

    def tick(self, now: float) -> None:
        mono = self.box.mono()
        if self._test is not None:
            self._listen(mono)
            if mono - self._pressed >= ALONE_S:
                self._end(alone=True)
        if self._dirty and mono >= self._save_at:
            self._save()

    def _listen(self, mono: float) -> None:
        scan, linked = self.box.scanning(), self._test["ear"] == "link"
        self._take_result()
        if scan:
            self._stuck = "scan"
            self._heard(late=True, why="scan")
        elif self._stuck == "scan":                    # it is over: try again at once
            self._stuck, self._try = "", mono
        elif self._listener is not None and self._listener.since is not None:
            self._stuck = ""
            if mono - self._listener.since > AGAIN_MAX:
                self._again = AGAIN_S
        if not scan:
            if not (self._test["five"] or self._test["five_why"]):
                self._choose_five()
            elif not linked and self._listener is None and mono >= self._try:
                self._borrow()
            if self._test["five"] == "search":
                self._look_at_5(mono)
            if mono >= self._look:
                ear = linked or self._test["five"] == "link"
                self._look_at_link(mono, LINK_S if ear else REMARK_S)
        self._see_alive()
        if self._now is not None and mono - self._now.ok > self._seconds() + MORE_S + LATE_S:
            self._heard(late=True, why="offline" if linked else "gone")
        self._have_board_follow()

    # --- one spot ---------------------------------------------------------------
    def _seconds(self) -> float:
        if self._test["ear"] == "link":
            return SPOT_S
        return self._tuner.seconds() if self._listener is None else self._listener.seconds()

    def _forget_now(self) -> None:
        self._now = None
        if self._listener is not None:
            self._listener.order = None

    def _heard(self, *, late: bool = False, **result) -> None:
        """2.4 GHz has its result for the spot that is being measured, one of those of
        ``reach_math``: the first one counts. ``late``: do not wait for 5 GHz any more."""
        if self._now is not None:
            self._now.two = self._now.two or result
            self._settle(late)

    def _heard_5(self, looked: bool, signal: Optional[int] = None) -> None:
        self._now.five = {"five": signal, "five_on": looked}
        self._settle()

    def _settle(self, late: bool = False) -> None:
        """Write the spot down as soon as both bands have their result."""
        now = self._now
        if now.two is None or now.five is None and not late \
                and self._test["five"] in ("search", "link"):
            return
        self._write_down(**{**now.two, **(now.five or {})})

    def _write_down(self, signal: Optional[int] = None, ap: str = "", why: str = "",
                    more: int = 0, open: bool = False, five: Optional[int] = None,
                    five_on: bool = False) -> None:
        now, test = self._now, self._test
        self._forget_now()
        big_on = now.lines >= BIG_LINES and ap in ("", self._tracked)      # it follows only one
        if big_on and now.big and why in ("router", "unheard"):
            why = ""                       # it is there, and only too weak for the small antenna
        big_on = big_on and not why
        spot = {"n": len(test["spots"]) + 1, "label": now.label, "at": now.at, "signal": signal,
                "ap": ap, "why": "gone" if why == "cut" else why, "sure": False,
                "big": round(median(now.big)) if big_on and now.big else None,
                "big_on": big_on, "five": five, "five_on": five_on}
        if _silent(spot):
            self._silent_end = self.box.mono()
        self._keep(spots=[*test["spots"], spot], open=test["open"] or open,
                   more=max(test["more"], more))

    def _see_alive(self) -> None:
        """One of ours is heard again after a silent spot: router and ear were alive, so the
        silence was that of the spot."""
        if self._test["ear"] == "link":
            heard = None if self._alive is None else self._alive[0]
        else:
            heard = None if self._listener is None else self._listener.heard_at
        if self._silent_end is None or heard is None or heard <= self._silent_end:
            return
        self._silent_end = None
        self._keep(spots=[{**s, "sure": True} if _silent(s) else s
                          for s in self._test["spots"]])

    # --- 5 GHz ----------------------------------------------------------------------
    def _choose_five(self) -> None:
        """Who measures 5 GHz in this walk? Asked once; a moment later the ears begin."""
        test, link = self._test, self.box.home().link

        def chosen(choice: Optional[reach_five.Choice], _error: Optional[Exception]) -> None:
            self._asking_5 = False
            if self._test is not None and self._test["id"] == test["id"]:
                ear, why = choice or ("", "none")
                self._keep(five=ear, five_why=why)
        if not self._asking_5:
            self._asking_5 = self.box.job("reach five", lambda: reach_five.choose(
                self.box.config, test["channels"], test["high"],
                link is not None and link.band == "5"), chosen)

    def _look_at_5(self, mono: float) -> None:
        """Have another adapter look for ours, at a spot. Before the first one, when it is not
        known where they are: at all channels, while the person is still beside the router."""
        now, test = self._now, self._test["id"]
        wide = (self._lost_5 or not self._points_5) and mono - self._wide_at >= WIDE_S
        if self._asking_5 or (not wide if now is None else now.five is not None):
            return
        if now is None and self._points_5:
            return                                     # soon enough at the next spot
        points, name = self._points_5, self._test["network"]

        def stopping() -> bool:
            there = self._test
            return self.box.stopping() or there is None or there["id"] != test \
                or now is not None and self._now is not now

        def looked(look: Optional[reach_five.Look], _error: Optional[Exception]) -> None:
            self._asking_5 = False
            if self._test is None or self._test["id"] != test:
                return
            look = look or reach_five.Look(False)
            if look.points:
                self._points_5 = look.points
                self._keep(high=sorted({p.channel for p in look.points}))
            if now is not None and self._now is now:
                self._lost_5 = look.looked and look.signal is None
                self._heard_5(look.looked, look.signal)
        self._asking_5 = self.box.job("reach look", lambda: reach_five.look(
            self.box.config, points, lambda home: _own_points(home, name), wide, stopping,
            rounds=reach_five.ROUNDS if now else 1), looked)
        if wide and self._asking_5:
            self._wide_at = mono

    def _both(self) -> Optional[Tuple[Ear, Tuner]]:
        """What the ear needs for 5 GHz when it goes back and forth between the bands."""
        test = self._test
        if test["five"] == "adapter" and self._high is None:
            self._high = (Ear(self._ear.own, self._ear.named,
                              before=any(s["five"] is not None for s in test["spots"])),
                          Tuner(test["high"], self.box.mono(), bands.on("5")))
        return self._high

    # --- the ear: the USB adapter -------------------------------------------------
    def _borrow(self) -> None:
        """Ask for the adapter. Refused (its last job is still ending): the next tick asks
        again."""
        high = self._both()                            # then only one that can hear 5 GHz will do
        channel = (self._test["high" if high else "channels"] or [1])[0]
        listener = Listener(self._ear, self._tuner, self.box.mono, self.box.stopping, high)
        if self._now is not None:                      # pressed before the ear was there
            listener.order = Order(self._now.id, self._now.ok)
        if self.box.adapter(self.key, lambda iface: listener.run(iface, channel),
                            lambda _none, error: self._ear_ended(listener, error), channel):
            self._listener = listener

    def _take_result(self) -> None:
        listener = self._listener
        while listener is not None and not listener.said.empty():
            number, result = listener.said.get()
            if self._now is not None and number == self._now.id:
                self._heard(**result)

    def _ear_ended(self, listener: Listener, error: Optional[Exception]) -> None:
        """The adapter is not ours any more, although the walk goes on."""
        if listener is not self._listener:
            return                                     # the walk was over: we ended it
        self._take_result()
        self._listener = None
        scan, why = self.box.scanning(), _why(error)
        # Before the first result the box's own connection can still take its place: when there
        # is no adapter, and when there is one that has failed before it heard anything of ours.
        # One that is in use gets a second try: whoever has just ended still gives it back.
        if error is not None and not scan and all(s["why"] for s in self._test["spots"]) \
                and (isinstance(error, NoAdapter) or not self._ear.ever) \
                and (why != "busy" or self._again > AGAIN_S):
            self._keep(ear="link", five="" if self._test["five"] == "adapter"
                       else self._test["five"])
            self._stuck, self._look = "", self.box.mono()
            return
        self._stuck = "scan" if scan else why
        # Every try with an adapter switches its mode and writes that to the SD card.
        self._try = self.box.mono() + (AGAIN_S if isinstance(error, NoAdapter) else self._again)
        self._again = min(AGAIN_MAX, 2 * self._again)
        self._heard(why=self._stuck)

    # --- the ear: the box's own connection ----------------------------------------
    def _look_at_link(self, mono: float, every: float) -> None:
        test = self._test["id"]
        if self.box.look_at_link(lambda reading: self._see_link(reading, test, mono)):
            self._look = mono + every

    def _see_link(self, reading: Reading, test: int, asked: float) -> None:
        if self._test is None or self._test["id"] != test:
            return
        self._offline = not reading.connected
        ear, five = self._test["ear"] == "link", self._test["five"]
        if not ear and five != "link":
            return
        band, now = self._band_of(reading), self._now
        if reading.signal is not None and (reading.inactive_ms or 0) <= SILENT_MS:
            said = (asked, reading.signal, reading.bssid)
            if band == "5":
                self._alive_5 = said
            elif band == "2.4":
                self._alive = said
        if now is None or asked < now.ok + SPOT_S:
            return
        if ear and band == "5" and not five:
            five = "link"                              # it has changed over on the way
            self._keep(five=five, five_why="")
        if five == "link" and now.five is None:
            r = self._from_link(self._alive_5, now.before_5, reading)
            on = r["signal"] is not None or not r["why"] and band != "2.4"
            self._heard_5(on, r["signal"])
        if ear and self._now is now:
            self._heard(**({"why": "high"} if band in ("5", "6") else
                           self._from_link(self._alive, now.before, reading)))

    def _from_link(self, alive: Optional[Tuple[float, int, str]],
                   before: Optional[Tuple[float, int]], reading: Reading) -> dict:
        """The result for one band. The driver follows a move within six seconds: the newest look
        counts, not the mean. At a weak place it may pause for a second: then the one before, if
        it is of this spot."""
        last = alive if alive and alive[0] >= self._now.ok + SPOT_S / 2 else None
        if last is None and self._test["outside"] and not reading.connected:
            return {"why": "offline"}                  # nobody listened any more
        return by_link(last and (last[2], last[1]), before)

    def _band_of(self, reading: Reading) -> str:
        """On which band is it connected to the network of this test? "" when it is not. On its
        way the box may join a phone's hotspot, or an access point of ours that is new to it."""
        home = self.box.home()
        link, point = home.link, home.points.get(reading.bssid)
        if link is None or link.bssid != reading.bssid:            # it is up to 30 s old
            ours = reading.bssid in self._test["points"]
            band = bands.band(frequency=reading.mhz) or point and point.band
            if band in ("5", "6"):
                return band if ours or point is not None else ""
            return "2.4" if ours else ""
        ours = link.bssid in self._test["points"] or link.ssid == self._test["network"]
        return (link.band or "2.4") if ours else ""

    # --- outside: the big antenna of the board ------------------------------------
    def _have_board_follow(self) -> None:
        if not self._test["outside"] or self._tracked:
            return
        if not self._needs_board:
            self.box.need_addition(self.key, True)
            self._needs_board = True
        # It stays on its channel: following one of ours elsewhere would read as "nothing".
        channel, points = self.box.board.channel, self.box.home().points
        point = next((b for b in self._test["points"]
                      if channel and b in points and points[b].channel == channel), "")
        if point and self.box.track(self.key, point):
            self._tracked = point

    def frame(self, f: dict, at: float) -> None:
        if self._now is None or not self._tracked:
            return
        said = self.box.said
        if isinstance(said, protocol.Track) and said.mac == self._tracked:
            self._now.lines += 1
            if said.frames and said.best is not None:
                self._now.big.append(said.best)

    # ----------------------------------------------------------------------- #
    # showing
    # ----------------------------------------------------------------------- #
    def view(self, now: float) -> dict:
        home, test, last = self.box.home(), self._test, self._last
        why = self._refusal(home)
        out = {"state": "ok", "why": "", "headline": "No test yet", "level": "none", "at": now,
               "start": {"ok": not why, "why": why}, "running": None, "last": last,
               "tests": self._heads}
        if test is not None:
            scan = self.box.scanning()
            spots = test["spots"]
            out.update(state="waiting" if scan else "ok",
                       why=words.WHY["scan"][1] if scan else words.OFFLINE if self._offline
                       else "", headline="Waits for the scan" if scan else self._so_far(),
                       at=spots[-1]["at"] if spots else test["began"], running=self._running())
        elif last is not None:
            out.update(headline=last["headline"], level=last["level"], at=last["end"])
        elif home.ready and home.link is None:
            out.update(state="unavailable", why=NO_WIFI, headline="Your Wi-Fi is not known yet")
        return out

    def _so_far(self) -> str:
        return words.so_far(len(self._test["spots"]))

    def _running(self) -> dict:
        test, now = self._test, self._now
        spots = [words.shown(s, test["outside"], False) for s in test["spots"]]
        if now is not None:
            spots.append(words.listening(len(spots) + 1, now.label))
        before = next((t for t in self._tests if t["outside"] == test["outside"]
                       and t["network"] == test["network"]), {"spots": ()})
        return {"id": test["id"], "outside": test["outside"], "began": test["began"],
                "network": test["network"], "listening": now is not None,
                "note": words.BY_LINK if test["ear"] == "link" else "",
                "five": bool(test["five"]), "no_five": words.not_at_5(test),
                "takes": round(self._seconds()), "offline": self._offline,
                "blocked": self._blocked(), "spots": spots,
                "names": words.names([s["label"] for s in before["spots"]], [s["label"] for s in spots],
                                     test["outside"], [label(r) for r in places.offered(self.box.config)])}

    def pulse(self, now: float) -> Optional[dict]:
        """Also between two spots: when none comes the page knows that the box is out of its
        reach."""
        if self._test is None:
            return None
        if self._now is None:
            return {"left": 0}
        mono, begun = self.box.mono(), self._now.ok
        if self._test["ear"] != "link":
            since = None if self._listener is None else self._listener.since
            begun = mono if since is None else max(begun, since)     # not before it listens
        return {"left": max(0, math.ceil(begun + self._seconds() - mono))}

    # ----------------------------------------------------------------------- #
    # around it
    # ----------------------------------------------------------------------- #
    def clock_moved(self, seconds: float) -> None:
        """A box without a clock of its own starts with the time at which it went off. So what
        was written down since this start moves, and what is older was right."""
        self._set_tests([_moved(t, seconds) if t["id"] >= self._first else t
                         for t in self._tests])
        self._dirty = True
        if self._now is not None:
            self._now.at += seconds
        test = self._test
        if test is None:
            return
        if test["id"] >= self._first:
            self._test = _moved(test, seconds)
            return
        self._test = {**_moved(test, seconds, self._old), "began": test["began"]}
        if self._pressed <= self._since:               # nobody has gone on with it
            self._test["touched"] = test["touched"]
            if self.box.now() - test["touched"] >= ALONE_S:
                self._end(alone=True)

    def calm(self) -> None:
        self._quiet()                                  # the test stays, and goes on afterwards

    def _save(self) -> None:
        """Hand everything to a thread: the card takes its time."""
        turn, book = self._snapshot()

        def saved(ok: Optional[bool], _error: Optional[Exception]) -> None:
            if not ok:
                self._dirty, self._save_at = True, self.box.mono() + SAVE_AGAIN_S
        if self.box.job("reach store", lambda: self._write(turn, book), saved):
            self._dirty = False

    def _snapshot(self) -> Tuple[int, dict]:
        self._turn += 1
        return self._turn, {"next": self._next, "running": self._test, "tests": self._tests}

    def _write(self, turn: int, book: dict) -> bool:
        with self._writing:
            if turn < self._written:
                return True                            # stop() was quicker, with a newer one
            self._written = turn
            return self.box.store(NAME, book)

    def stop(self) -> None:
        self._quiet()
        if self._dirty or self._turn:                  # it waits for a thread that still writes
            self._write(*self._snapshot())


def _own_points(home: Home, name: str) -> List[Point]:
    """The access points that count in a walk through the network ``name``, the one the box is
    connected to first. Not the box's own hotspot, and not that of a phone which it has used once:
    that phone is in the pocket now."""
    ours = [p for p in home.points.values()
            if home.tie(p.bssid) in ("own", "through") and p.bssid not in home.own
            and (p.ssid in ("", name) or p.how in ("marked", "listed"))]
    return sorted(ours, key=lambda p: (not p.linked, p.bssid))


def _same(value: object, number: int) -> bool:
    """Numbers in requests come from outside; True is not 1 there."""
    return isinstance(value, int) and not isinstance(value, bool) and value == number


def _moved(test: dict, seconds: float, old: int = 0) -> dict:
    """The same test with other times, but for its first ``old`` spots."""
    return {**test, **{k: test[k] + seconds for k in ("began", "touched", "end")
                       if test[k] is not None},
            "spots": [{**s, "at": s["at"] + seconds} if s["n"] > old else s
                      for s in test["spots"]]}


def _silent(spot: dict) -> bool:
    """An ear listened and heard nothing of ours."""
    return spot["signal"] is None and not spot["why"]


def _why(error: Optional[Exception]) -> str:
    """Why the adapter is not ours any more: somebody else has it, or it does not work."""
    taken = error is None or isinstance(error, NoAdapter) and "in use" in str(error)
    return "busy" if taken else "gone"
