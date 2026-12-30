# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The process that waits: ``python -m core.tripwire``, as sentinel-tripwire.service.

It always runs. While the Tripwire is switched off it holds no socket at all and looks at its
settings twice a second. Switched on, it finds the home network, opens the false doors on that one
address and listens; when the address changes it moves along. What happens is in ``live.json``
within a tenth of a second, and on the card as soon as it is worth keeping.

It needs no other part of Sentinel, asks nobody anything and sends nothing except the answers of
the false doors.
"""
from __future__ import annotations

import asyncio
import logging
import os
import signal
import time
from collections import OrderedDict
from typing import Any, Callable, Dict, Optional, Tuple

from core.radio import files
from core.state import boot_id, make_folder
from core.this_device import own_macs
from core.tripwire import cases, ears, home as home_, limits, search, settings, shelf
from core.tripwire.doors import OFF, OPEN, Doors
from core.tripwire.home import Home
from core.tripwire.table import BY_PORT

log = logging.getLogger("sentinel.tripwire")

TICK = 0.25                                 # seconds between two turns when nothing happens
SOON = 0.05                                 # ... and after something has happened
BEAT = 5.0                                  # live.json is written at least this often
NETWORK_EVERY = 2.0
AGAIN = 10.0                                # a door or an ear that failed is tried again
NO_STORE = 30.0                             # ... and the card
RECENT = 40                                 # cases in live.json
STEP = 5.0                                  # seconds by which the clock on the wall jumps
OWN_PORTS_EVERY = 10.0
NO_RIGHT = "The service may not listen to the network (its unit gives it that right)."


class Service:
    """``find``, ``steady`` and ``clock`` are for tests."""

    def __init__(self, config, *, find: Callable[[], Tuple[Optional[Home], str]] = home_.find,
                 steady: Callable[[], float] = time.monotonic,
                 clock: Callable[[], float] = time.time) -> None:
        self.config, self._find, self._steady, self._clock = config, find, steady, clock
        self.settings, self._sign = settings.Settings(), ("never read",)
        self.home: Optional[Home] = None
        self.why = ""                                   # why it does not listen although it is on
        self.book = cases.Book()
        self.asks = search.Search(limits.ASKED, limits.ASKED_MOST)
        self.knocks = search.Search(limits.PORTS)
        self.usual = search.Usual(files.read_json(shelf.usual_path(config)))
        self.listened = shelf.Listened(config)
        self.doors = Doors(self._visited, self._testing)
        self._ears: Dict[str, ears.Ear] = {}
        self._ears_at: Any = None                       # (interface, address) they listen at
        self._ear_why = {"ask": "", "knock": ""}
        self._macs: "OrderedDict[str, str]" = OrderedDict()     # address -> hardware address
        self._askers: "OrderedDict[str, float]" = OrderedDict()  # who was heard asking, and when
        self._own_macs, self._own_ports = frozenset(), frozenset()
        self._router: Tuple[Any, str] = None, ""        # (where, its hardware address)
        self._recent: "OrderedDict[str, dict]" = OrderedDict()
        self._kept: Dict[str, Tuple[float, int]] = {}   # case -> when stored, with which level
        self._due: Dict[str, dict] = {}                 # cases that are to be stored
        self.trouble = ""                               # why nothing can be stored ...
        self._no_store = 0.0                            # ... and when it is tried again
        self._offset = clock() - steady()
        self._next = {"network": 0.0, "again": 0.0, "ports": 0.0, "usual": 0.0, "prune": 0.0}
        self._told, self._news = -1e9, True             # when live.json was written; is it old?
        self._mute = False                              # it could not be written
        self._wake, self._end = asyncio.Event(), False
        self._go_on()

    # --- the life of the process ---------------------------------------------
    async def run(self) -> None:
        folder = shelf.live_dir(self.config)
        if folder != shelf.RUN:                         # that one is the unit's
            make_folder(folder)
        try:
            while not self._end:
                await self.turn()
                try:
                    await asyncio.wait_for(self._wake.wait(), TICK)
                    await asyncio.sleep(SOON)           # what belongs together comes together
                except TimeoutError:
                    pass
                self._wake.clear()
        finally:
            await self.close()

    def stop(self) -> None:
        self._end = True
        self._wake.set()

    async def close(self) -> None:
        t, wall = self.now()
        self._hush()
        await self.doors.set(None, ())
        self.listened.end(t, wall, shelf.STOPPED)
        for case in self.book.changed():
            self._due[case["id"]] = case
        self._store(t, all_=True)
        self._save_usual()
        files.unlink(shelf.live_dir(self.config) / "live.json")

    async def turn(self) -> None:
        t, wall = self.now()
        moved = self._read_settings()
        if self.settings.on and t >= self._next["network"] or moved:
            self._next["network"] = t + NETWORK_EVERY
            moved = self._look_around() or moved
        if moved or self.home and t >= self._next["again"]:
            self._next["again"] = t + AGAIN
            await self._set_up()
        if self.home and t >= self._next["ports"]:
            self._next["ports"] = t + OWN_PORTS_EVERY
            self._own_ports = frozenset(home_.open_ports(self.home.ip))
        if self.home:
            self.listened.go_on(t, wall)
        self.book.tick(t)
        for case in self.book.changed():
            self._due[case["id"]] = self._recent[case["id"]] = case
            self._recent.move_to_end(case["id"])
            self._news = True
        while len(self._recent) > RECENT:
            self._recent.popitem(last=False)
        self._store(t)
        if t >= self._next["usual"]:
            self._next["usual"] = t + limits.ALIVE_EVERY
            self._save_usual()
        if t >= self._next["prune"]:
            # Not at once: a Pi has no clock of its own, and may believe in a wrong day at first.
            if self._next["prune"]:
                shelf.prune(self.config, wall)
            self._next["prune"] = t + limits.HOUR
        self._publish(t, wall)

    def now(self) -> Tuple[float, float]:
        """(steady time, time of day). When the clock on the wall was set, what goes on moves
        with it."""
        t, wall = self._steady(), self._clock()
        by = wall - t - self._offset
        if abs(by) > STEP:
            log.info("the clock was set by %.0f s", by)
            self._offset += by
            self.book.shift(by)
            self.listened.shift(by)
            self.usual.shift(by)
        return t, wall

    # --- settings and network -------------------------------------------------
    def _read_settings(self) -> bool:
        try:
            st = os.stat(settings.path(self.config))
            sign: Any = (st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            sign = None
        if sign == self._sign:
            return False
        first, self._sign, was = self._sign == ("never read",), sign, self.settings
        self.settings = settings.load(self.config)
        if was.on and not self.settings.on:
            log.info("switched off")
        elif self.settings.on and not was.on:
            log.info("switched on")
        return first or (was.on, was.doors) != (self.settings.on, self.settings.doors)

    def _look_around(self) -> bool:
        """Has the home network changed?"""
        was, self.home, self.why = self.home, None, ""
        if self.settings.on:
            self.home, self.why = self._find()
            if self.home:
                self._own_macs = frozenset(own_macs())
                near = home_.neighbours(self.home.iface)
                self._macs.update(near)
                where, mac = (self.home.net, self.home.router), near.get(self.home.router, "")
                if mac or where != self._router[0]:     # while it restarts, the kernel has none
                    self._router = where, mac
        if was == self.home:
            return False
        if self.home:
            log.info("listening on %s", self.home.iface)
            self.asks = search.Search(limits.ASKED, limits.ASKED_MOST,
                                      self.home.net.num_addresses - 2)
            self._macs.clear()
            self._askers.clear()
        elif self.why:
            log.warning("not listening: %s", self.why)
        return True

    async def _set_up(self) -> None:
        t, wall = self.now()
        await self.doors.set(self.home, [k for k in self.doors.state if self.settings.door(k)])
        if self.home:
            self.listened.begin(t, wall)
        else:
            self.listened.end(t, wall, shelf.NO_NET if self.settings.on else shelf.OFF)
        at = (self.home.iface, self.home.ip) if self.home else None
        if self._ears_at != at:
            self._hush()
            self._ears_at = at
        if self.home:
            self._listen("ask", lambda gone: ears.ask_ear(at[0], self._asked, gone))
            self._listen("knock", lambda gone: ears.knock_ear(at[0], at[1], self._knocked, gone))
        self._news = True

    def _listen(self, name: str, make: Callable) -> None:
        if name in self._ears:
            return

        def gone(why: str) -> None:
            self._ears.pop(name, None)
            self._ear_why[name] = f"It stopped: {why}."
            self._news = True
        try:
            self._ears[name] = make(gone)
            self._ear_why[name] = ""
        except PermissionError:
            self._ear_why[name] = NO_RIGHT
        except OSError as e:
            self._ear_why[name] = f"It cannot listen: {e.strerror or e}."

    def _hush(self) -> None:
        while self._ears:
            self._ears.popitem()[1].close()

    # --- what is heard --------------------------------------------------------
    def _remember(self, ip: str, mac: str) -> None:
        if mac:
            self._macs[ip] = mac
            self._macs.move_to_end(ip)
            if len(self._macs) > limits.ASKERS:
                self._macs.popitem(last=False)

    def _asked(self, a: ears.Asked) -> None:
        if self.home is None or a.mac in self._own_macs or not self.home.has(a.target):
            return
        t, wall = self.now()
        self._askers[a.mac] = t
        self._askers.move_to_end(a.mac)
        if len(self._askers) > limits.ASKERS:
            self._askers.popitem(last=False)
        # It may say any address. One of another network, or ours, says nothing about it.
        ip = a.ip if self.home.has(a.ip) and a.ip != self.home.ip else ""
        learning, router = self.usual.learning(a.mac, wall), self._router[1]
        found, counts = self.asks.ask(
            a.mac, a.target, t, usual=None if learning else self.usual.of(a.mac),
            router=a.mac == router if router else ip != "" and ip == self.home.router,
            learning=learning)
        self.usual.note(a.mac, counts, wall, learning)
        if found:
            self.book.asked(t, wall, ip, a.mac, found)
            self._wake.set()

    def _knocked(self, k: ears.Knock) -> None:
        if self.home is None or k.mac in self._own_macs or not self.home.has(k.ip) \
                or k.ip == self.home.ip:
            return
        t, wall = self.now()
        self._remember(k.ip, k.mac)
        door = BY_PORT.get(k.port)
        false = door is not None and self.doors.state[door.key] == OPEN
        if not false and k.port in self._own_ports:
            return                                      # a real service of the box
        if false:
            self.book.knock(t, wall, k.ip, k.mac, door.key)
        found, _counts = self.knocks.ask(k.mac or k.ip, k.port, t)
        if found:
            self.book.ports(t, wall, k.ip, k.mac, found)
        if false or found:
            self._wake.set()

    def _visited(self, what: str, ip: str, door: str, test: bool = False, **more: Any) -> None:
        t, wall = self.now()
        mac = "" if test else self._macs.get(ip, "")
        if not mac and not test and self.home:
            mac = home_.neighbours(self.home.iface).get(ip, "")
            self._remember(ip, mac)
        if what == "refused":
            self.book.refused(t, wall, ip, mac, door)
        elif what == "typed":
            self.book.typed(t, wall, ip, mac, door, more["name"], more["password"], test)
        elif what == "spoke":
            self.book.spoke(t, wall, ip, mac, door, more["with_"], test)
        else:
            self.book.opened(t, wall, ip, mac, door, test)
        self._wake.set()

    def _testing(self) -> bool:
        """Has the owner pressed "Test it myself" a moment ago?"""
        said = files.read_json(shelf.live_dir(self.config) / "test.json")
        until = files.number(said.get("until")) if isinstance(said, dict) else None
        return until is not None and 0 <= until - self._steady() <= 60

    # --- what is kept and shown -----------------------------------------------
    def _go_on(self) -> None:
        """After a restart: cases that were not over, and the newest ones for live.json."""
        t, wall = self.now()
        for case in sorted(shelf.stored(self.config, 2), key=lambda c: c["last"])[-RECENT:]:
            self._recent[case["id"]] = case
            if not case["over"]:
                self.book.go_on(case, t, wall, self.listened.same_boot)

    def _store(self, t: float, all_: bool = False) -> None:
        if t < self._no_store and not all_:
            return
        for id_, case in list(self._due.items()):
            at, level = self._kept.get(id_, (-1e9, 0))
            if not (all_ or case["over"] or case["level"] > level
                    or t - at >= limits.KEEP_EVERY):
                continue
            try:
                shelf.add(self.config, case)
            except OSError as e:                        # until then they are in memory only
                if not self.trouble:
                    log.error("a case cannot be stored: %s", e.strerror)
                self._news = self._news or not self.trouble
                self.trouble = f"Cases cannot be stored: {e.strerror or 'the card fails'}."
                self._no_store = t + NO_STORE
                return
            self._news, self.trouble = self._news or bool(self.trouble), ""
            del self._due[id_]
            self._kept[id_] = (t, case["level"])
            if case["over"]:
                del self._kept[id_]

    def _save_usual(self) -> None:
        if self.usual.changed:
            self.usual.changed = False
            try:
                files.write_json(shelf.usual_path(self.config), self.usual.rows, durable=True)
            except OSError:
                self.usual.changed = True

    def _state(self, t: float, wall: float) -> dict:
        hour = [mac for mac, at in self._askers.items() if t - at < limits.HOUR]
        return {
            "on": self.settings.on, "why": self.why,
            "home": {"ip": self.home.ip, "iface": self.home.iface, "net": str(self.home.net),
                     "size": self.home.net.num_addresses - 2, "router": self.home.router}
            if self.home else None,
            "doors": dict(self.doors.state) if self.home else
            {key: OFF for key in self.doors.state},
            "ears": {name: {"on": name in self._ears, "why": self._ear_why[name]}
                     for name in ("ask", "knock")},
            "askers": len(hour), "trouble": self.trouble,
            "since": self.listened.spans[-1][0] if self.listened.on else None,
            "learning": sum(self.usual.learning(mac, wall) for mac in hour),
            "cases": list(self._recent.values())}

    def _publish(self, t: float, wall: float) -> None:
        if not self._news and t - self._told < BEAT:
            return
        self._news, self._told = False, t
        try:
            files.write_json(shelf.live_dir(self.config) / "live.json", {
                "at": wall, "pid": os.getpid(), "boot": boot_id(),
                "root": str(self.config.root), **self._state(t, wall)})
            self._mute = False
        except OSError as e:
            if not self._mute:
                log.error("live.json cannot be written: %s", e.strerror)
            self._mute = True


async def serve(config) -> None:
    service, loop = Service(config), asyncio.get_running_loop()
    for number in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(number, service.stop)
    await service.run()

