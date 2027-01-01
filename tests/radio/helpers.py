# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A laboratory for the radio features: the real engine, a simulated board, an address book
that the test writes, and a clock that it turns. A day passes in seconds::

    lab = Lab(tmp_path, FindPart, addition=True)
    lab.run(60)
    lab.air.scene("attack")
    lab.run(30)
    assert lab.view("proof")["headline"] == "..."
"""
from __future__ import annotations

import json
import math
from dataclasses import replace
from pathlib import Path
from typing import Callable, Dict, List, Optional, Type

from core import airodump, bands, ear
from core.config import Config
from core.radio import known as known_, settings
from core.radio.engine import Engine, NoAdapter
from core.radio.known import Device, Home, Known, Link, Point
from core.radio.link import Reading
from core.radio.motion_ask import Pace
from core.radio.motion_more import Seen
from core.radio.motion_ears import Ears
from core.radio.outposts import Outposts
from core.radio.parts import NO_BOARD, Answer, Part
from tests.radio import simboard as sim
from tests.radio.simfar import HIGH, SimFar
from tests.radio.simfive import SimMeasurer
from tests.radio.simsignals import SimWorker

START = 1_800_000_000.0                    # a moment on a round ten minutes


def devices() -> List[Device]:
    """The own network as the last scan found it. The stranger is not in it."""
    def one(mac: str, ip: str, name: str, kind: str, **more) -> Device:
        return Device(mac.lower(), mac, ip, name, kind, first_seen=START - 30 * 86400,
                      last_seen=START - 3600, in_last_run=True, here=True, **more)
    return [one(sim.ROUTER, "192.0.2.1", "router", "router", vendor="Example"),
            one(sim.PHONE, "192.0.2.20", "Sam's phone", "phone", named=True),
            one(sim.LAMP, "192.0.2.30", "lamp", "smart_device", vendor="Espressif"),
            one(sim.CAMERA, "192.0.2.40", "camera", "camera"),
            one(sim.LAPTOP, "192.0.2.50", "laptop", "computer")]


def home(channel: int = 6, signal: int = -53) -> Home:
    point = Point(sim.ROUTER, sim.OWN_NAME, channel)
    return Home({sim.ROUTER: point}, frozenset({sim.OWN_NAME}), ("192.0.2.1", sim.ROUTER),
                frozenset({sim.PI}),
                Link("wlan9", sim.ROUTER, sim.OWN_NAME, channel, bands.mhz(channel), signal, True),
                True)


class LabEngine(Engine):
    """The engine without threads, whose radios are simulated."""

    lab: "Lab"

    def _facts(self) -> tuple:
        return self.lab.known, self.lab.home

    def _running_scan(self) -> Optional[dict]:
        return self.lab.scan

    def job(self, name: str, work: Callable, done: Callable) -> bool:
        if name in self.lab.hold and name not in self._jobs:
            self._jobs[name] = True
            self.lab.held[name] = (work, done)
            return True
        return super().job(name, work, done)

    def _borrow(self, key: str, work: Callable, channel=None):
        """The work runs at once and hears the simulated air. Only the stick hears 5 GHz."""
        iface = self.lab.stick if bands.band(channel) == "5" else self.lab.adapter
        if not iface:
            raise NoAdapter("There is no second USB Wi-Fi adapter.")
        real, self.lab.tuned = (airodump.listen, ear.tap), channel or self.lab.board.channel
        airodump.listen, ear.tap = self.lab.listen, self.lab.tap
        try:
            return work(iface)
        finally:
            airodump.listen, ear.tap = real

    def _read_link(self, now: Optional[Link]) -> Reading:
        return self.lab.reading if self.lab.home.link else Reading(False)


class _Pinger:
    """The Pi's pings, as the simulated air sees them: who is asked talks more."""

    def __init__(self, lab: "Lab") -> None:
        self.lab, self.asked = lab, {}

    def turn(self, mono: float) -> None:
        pass

    def begin(self, key: str, ip: str, rate: int) -> str:
        self.end(key)
        mac = next((d.mac for d in self.lab.known.devices if d.ip == ip), "")
        self.asked[key] = (ip, mac, rate)
        if mac in self.lab.air.radios:
            self.lab.air.radios[mac].rate += rate
        self.lab.air.pings += rate if mac == sim.ROUTER else 0
        return ""

    def end(self, key: Optional[str] = None) -> None:
        for k in [key] if key else list(self.asked):
            _ip, mac, rate = self.asked.pop(k, ("", "", 0))
            if mac in self.lab.air.radios:
                self.lab.air.radios[mac].rate -= rate
            self.lab.air.pings -= rate if mac == sim.ROUTER else 0

    def target(self, key: str) -> str:
        return self.asked.get(key, ("",))[0]


class SimAsker:
    """The radar's round of pings on the simulated clock: the real plan, but nothing is sent."""

    def __init__(self, lab: "Lab") -> None:
        self.lab, self.broken = lab, ""
        self.pace, self.wishes, self.looked = Pace(), [], []
        self._until = 0.0
        self.how: dict = {}                    # key -> how it answers, when not at once

    def plan(self, wishes, harm: str = "") -> None:
        self.wishes, self._until = list(wishes), self.lab.steady + 3
        if self.wishes:
            self.pace.judge(self.lab.steady, 500, 0, 1.0, harm)
        by_ip = {d.ip: d.mac for d in self.lab.known.devices}
        self.lab.air.asked = {by_ip.get(ip, "") or self.lab.table.get(ip, ""): rate
                              for _, ip, rate in self.wishes}

    def look(self, ips) -> None:
        self.looked += ips

    def keep(self, may_ask) -> None:
        pass

    looking = 0

    def end(self) -> None:
        self.plan(())
        self.pace.again()

    @property
    def busy(self) -> bool:
        return bool(self.wishes) and not self.broken and self.lab.steady < self._until

    @property
    def beam(self) -> str:
        return self.wishes[int(self.lab.steady * 4) % len(self.wishes)][0] if self.busy else ""

    def told(self) -> list:
        """The answers to which the board has heard a receipt without a name."""
        board, keys = self.lab.board, {ip: key for key, ip, _ in self.wishes}
        by_mac = {d.mac: keys.get(d.ip) for d in self.lab.known.devices}
        ahead = self.lab.steady - board.uptime / 1000
        out = [(by_mac[mac], t + ahead - .006, t + ahead) for mac, t in board.answered
               if by_mac.get(mac)]
        board.answered = []
        return out

    def suffers(self, but=()) -> bool:
        return False

    def rates(self) -> dict:
        return {k: rate for k, _, rate in self.wishes}

    def seen(self) -> dict:
        return {k: replace(self.how.get(k, Seen(1.0)), asked=r) for k, _, r in self.wishes}

    def usual(self) -> dict:
        return {k: self.how[k].usual if k in self.how else None for k, _, _ in self.wishes}

    def answers(self, key: str) -> Optional[float]:
        return 1.0 if any(k == key for k, _, _ in self.wishes) else None


class _Bridge:
    """What the engine needs of the dashboard's bridge."""

    def __init__(self, lab: "Lab") -> None:
        self.lab = lab

    def send_guard(self, line: str) -> bool:
        if self.lab.plugged:
            self.lab.board.command(line)
        return self.lab.plugged

    def reset_board(self) -> bool:
        if self.lab.plugged and self.lab.wired:
            self.lab.resets += 1
            self.lab.board.restart()
        return self.lab.plugged

    def silent_for(self) -> float:
        return self.lab.steady - self.lab.heard if self.lab.plugged else 0.0

    def ask(self, command: str, done: Callable) -> bool:
        if not self.lab.plugged or self.lab.board.silent:
            return False
        self.lab.questions.append(
            (self.lab.steady + self.lab.board.takes(command), command, done, None))
        return True

    def port_state(self) -> tuple:
        return self.lab.plugged, "" if self.lab.plugged else self.lab.port_why


class Lab:
    def __init__(self, root: Path, *parts: Type[Part], addition: bool = False, seed: int = 7,
                 config: Optional[Config] = None, simple: bool = True) -> None:
        """``parts``: the features to run, all of them when none is named. ``simple``: may the
        board's simple score help the radar out? Most invented places have no raw waves."""
        self.time = START
        self.steady = self.heard = 100.0       # the clock that nobody sets; when a line came last
        self.config = config or Config(root=root)
        if simple and (not parts or any(p.key == "motion" for p in parts)):
            settings.save(self.config, radar_simple=True)
        self.air = sim.Air(seed)
        self.board = sim.SimBoard(self.air, addition=addition, now=START)
        self.plugged = True                    # is the board connected? ...
        self.port_why = NO_BOARD               # ... and if not, what the bridge says
        self.wired, self.resets = True, 0      # does the cable reach the board's reset? how often used
        self.adapter = "wlan8"                 # the free USB adapter, "" for none
        self.stick = ""                        # that of the ear for 5 GHz: see plug()
        run = {"id": "run-1", "at": START - 3600, "end": START - 3000}
        self.known = Known(tuple(devices()), run, run, ready=True)
        self.home = home()
        self.reading = Reading(True, sim.ROUTER, signal=-53, inactive_ms=20)     # of the link
        self.scan: Optional[dict] = None       # set it while "a scan runs"
        self.questions: List[tuple] = []       # (when it goes on, command, done, answer)
        self.table: Dict[str, str] = {}        # address -> hardware address: the kernel's table
        self.tuned = 6                         # the channel of the borrowed adapter
        self.hold: set = set()                 # jobs that stay open ("adapter find") ...
        self.held: Dict[str, tuple] = {}       # ... until finish() runs them
        self.signals = SimWorker(self)         # the radar's signal chain
        self.five = SimMeasurer(self)          # ... and its ear for 5 GHz, which is not installed
        self.engine = self._engine(parts)

    def _engine(self, parts) -> LabEngine:
        engine = LabEngine(self.config, _Bridge(self), clock=lambda: self.time,
                           mono=lambda: self.steady, threads=False,
                           parts=parts or None)
        engine.lab = self
        engine.pinger = _Pinger(self)
        engine.far = SimFar(self, engine)
        if "motion" in engine.parts:
            engine.parts["motion"].make_asker = lambda _mono: SimAsker(self)
            engine.parts["motion"].make_worker = lambda mono: self.signals
            engine.parts["motion"].make_measurer = lambda mono, chip: self.five
            engine.parts["motion"].neighbours = lambda: dict(self.table)
            engine.parts["motion"].reached = lambda: {ip: "wlan9" for ip in self.table}
            engine.parts["motion"].make_ears = self.make_ears
        engine._allowed = ["192.0.2.0/24"]
        engine.clock_set = self.config.root         # the time of day is right, whatever this machine says
        return engine

    def make_ears(self, box) -> Ears:
        """The extra ears of the radar: none, and no helper that could write a board. Should a test write one into the
        list, nobody listens for it: no thread that outlives the test, no port, and no look at this machine's network."""
        silent = Outposts(box.config, box.mono, box.now, around=lambda: None, thread=False)
        return Ears(box, silent, path=str(self.config.root / "no-kit.sock"))

    def finish(self, name: str) -> None:
        """A job that was held open runs now and comes to its end."""
        work, done = self.held.pop(name)
        try:
            result, error = work(), None
        except Exception as e:  # noqa: BLE001 - as the engine does it
            result, error = None, e
        self.engine._finished.put((name, done, result, error))

    def run(self, seconds: float, step: float = .25) -> "Lab":
        """Let time pass, a quarter of a second at a time (``step=30`` for whole days). As in the
        real engine, what somebody waits for makes a quick turn in between."""
        end = self.steady + seconds
        while self.steady < end - 1e-6:
            turn = min(self.steady + step, end)
            while (at := self._news_at()) < turn - 1e-6:
                self._pass(max(at, self.steady))
                self.engine.glance()
            self._pass(turn)
            self.engine.step()
        return self

    def _news_at(self) -> float:
        """When something comes that wakes the engine: the answer to a sweep, or a quick line."""
        at = min((q[0] for q in self.questions), default=math.inf)
        if self.plugged and not self.board.silent and self.board.on \
                and self.board.now < self.board.quick_until:
            at = min(at, self.steady + .1)
        return at

    def _pass(self, until: float) -> None:
        passed = until - self.steady
        self.time, self.steady = self.time + passed, until
        lines = self.board.until(self.board.now + passed, passed)
        for _at, frame in lines if self.plugged else ():
            self.engine.feed(frame)
            self.heard = until
        due = [q for q in self.questions if q[0] <= until + 1e-9]
        self.questions = [q for q in self.questions if q not in due]
        for at, command, done, frame in due:
            if frame is None and not self.board.silent:        # the board has done it ...
                self.board.command(command)
                frame = next((f for _at, f in self.board.until(self.board.now)), None)
                if frame and command.startswith("scan"):       # ... and now its line travels
                    size = len(json.dumps(frame, separators=(",", ":"))) + self.board.ballast
                    at += .006 + size / sim.LINE               # as measured on the real board
                    self.questions.append((at, command, done, frame))
                    continue
            done(frame is not None, "" if frame else "no answer", frame)       # first who asked
            if frame is not None and self.plugged:
                self.engine.feed(frame)

    def watch(self, key: str, seconds: float, step: float = .25) -> List[dict]:
        """Somebody looks at this feature: the pulses that come meanwhile."""
        out, end = [], self.steady + seconds
        while self.steady < end - 1e-6:
            self.engine.watch(key)
            self.run(step, step)
            if key in self.engine.pulses:
                out.append(self.engine.pulses[key])
        return out

    def ask(self, key: str, verb: str, /, **args) -> Answer:
        answer = self.engine._answer(key, verb, args, "test")
        self.engine._publish(self.time, self.steady)
        return answer

    def view(self, key: str) -> dict:
        return self.engine.views[key]

    # --- the USB adapter's ears, in place of core.airodump ---------------------------
    def listen(self, iface: str, seconds: float, channels, stopping=lambda: False,
               each=None) -> airodump.Table:
        """What airodump-ng would list after so many seconds on these channels."""
        if self.scan is not None:
            raise airodump.Stopped(([], []), 0)
        rows: List[dict] = []
        clients: List[dict] = []
        for channel in channels:
            for r in self.air.heard(channel):
                dbm = str(self.air.strength(r) - 6)          # its antenna is smaller
                if r.ap:
                    clear = max(0.0, min(1.0, (r.rssi - 6 + self.air.box_shift + 95) / 12))
                    n = round(seconds / len(channels) / .1024 * clear * (1 - self.air.deaf))
                    if n:
                        rows.append({"bssid": r.mac, "essid": r.ssid, "channel": str(r.channel),
                                     "encryption": "OPEN" if r.open else "WPA2", "cipher": "",
                                     "auth": "", "signal": dbm, "beacons": n})
                else:
                    clients.append({"mac": r.mac, "bssid": r.bssid or "(not associated)",
                                    "signal": dbm, "packets": round(seconds * r.rate)})
        if each is not None:
            each((rows, clients))
        return rows, clients

    def tap(self, iface: str, each, stopping, *, senders=(), beacons=False,
            turn=lambda: None, **_more) -> None:
        """What core.ear.tap would hand over in the first two seconds, then it returns."""
        for r in self.air.heard(self.tuned):
            if stopping() or (senders and r.mac not in senders) or (beacons and not r.ap):
                continue
            about = ear.Beacon(r.ssid, r.channel, .1024, not r.open, 0, 0) if beacons else None
            for i in range(20 if beacons else min(40, round(2 * r.rate + .5))):
                each(ear.Frame(self.steady - 2 + i / 10, r.mac, r.bssid or sim.EVERYBODY,
                               self.air.strength(r) - 6, about))
        turn()

    def walk(self, *steps) -> None:
        """Somebody carries the box: ``(seconds, dB)`` after each other. All strengths change
        together, and far away the Pi loses its connection."""
        for seconds, shift in steps:
            self.air.box_shift = shift
            signal = sim.OWN_SIGNAL + shift
            self.home = replace(home(signal=max(-99, signal)),
                                **({"link": None} if signal < -88 else {}))
            self.engine.home = self.home
            self.reading = Reading(signal >= -88, sim.ROUTER if signal >= -88 else "",
                                   signal=signal if signal >= -88 else None, inactive_ms=20)
            self.run(seconds)

    def plug(self, channel: int = 36) -> None:
        """The router has a second radio, on 5 GHz, and the box gets a stick that hears it."""
        self.stick, self.engine.far._next = "wlan7", 0.0
        self.air.radios.setdefault(HIGH, sim.Radio(
            HIGH, sim.OWN_SIGNAL - 5, channel, ssid=sim.OWN_NAME, ap=True, clock_from=-9e5))
        self.engine.home = self.home = replace(self.home, points={
            **self.home.points, HIGH: Point(HIGH, sim.OWN_NAME, channel, "router")})

    def unplug(self) -> None:
        self.stick = ""

    def set_clock(self, seconds: float) -> None:
        """Somebody sets the time of day forward (or back)."""
        self.time += seconds

    def restart_engine(self) -> None:
        """The dashboard is started again: only what was stored is still there."""
        parts = tuple(type(p) for p in self.engine.parts.values())
        self.engine.close()
        self.engine = self._engine(parts)

    def forget_device(self, mac: str) -> None:
        self.known = replace(self.known, devices=tuple(
            d for d in self.known.devices if d.mac != mac))
        self.engine._due["facts"] = 0


def stats_store(radio: Optional[Dict[str, dict]] = None, **stats):
    """A store like the one a module gets, for tests of modules."""
    from core.schema import RunResult
    from core.store import Store
    run = RunResult(run_id="2027-01-15_08-00_test_000001", workflow="test",
                    started_at="2027-01-15T08:00:00Z", target="192.0.2.0/24")
    store = Store(run, Path("/nonexistent/run.json"))
    for key, value in {**stats, **({"radio": radio} if radio else {})}.items():
        store.annotate(key, value)
    return store


__all__ = ["Lab", "START", "known_", "sim", "stats_store"]
