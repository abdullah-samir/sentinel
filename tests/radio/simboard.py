# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A sensor board and the air around it, that exist only in the computer.

``Air`` is the world: access points, devices, strong senders, somebody who moves. ``SimBoard``
listens to it and says what the real board would say, line by line, with today's firmware or
with the addition. ``SimPort`` puts the board behind a serial port for the real bridge. All
addresses are invented, chance has a fixed seed, and time is whatever the caller says it is.

The numbers follow what the real board has been seen to send (a heartbeat every 5 seconds,
about 45 alarms a minute in the name of the own router that are none, sweeps of both radios).
What the air does to the strengths is a rough guess, good enough to test logic, not to prove
how well a feature works in a real room.
"""
from __future__ import annotations

import base64
import json
import math
import random
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Deque, Dict, List, Optional, Tuple, Union

from tests.radio.simplace import Person, Place, pacer

# 00:00:5E:00:53:xx is reserved for documentation and belongs to nobody. Phones make their
# address up (the second digit of the first number says so).
ROUTER, ROUTER_2 = "00:00:5E:00:53:01", "00:00:5E:00:53:F1"
NEIGHBOUR, FAR_NEIGHBOUR = "00:00:5E:00:53:A1", "00:00:5E:00:53:B1"
PI, LAMP, LAMP_HOTSPOT = "00:00:5E:00:53:10", "00:00:5E:00:53:34", "00:00:5E:00:53:35"
CAMERA, LAPTOP, TWIN = "00:00:5E:00:53:40", "00:00:5E:00:53:50", "00:00:5E:00:53:C1"
STRANGER, UNINVITED = "00:00:5E:00:53:99", "00:00:5E:00:53:98"
PHONE, GUEST_PHONE = "02:00:00:00:20:01", "02:00:00:00:21:01"
OWN_NAME, NEIGHBOUR_NAME = "Lab-WiFi", "Next door"
OWN_SIGNAL = -53                           # the router's strength where the box usually stands
EVERYBODY = "FF:FF:FF:FF:FF:FF"


@dataclass
class Radio:
    """Something that sends: an access point, or a device on one."""
    mac: str
    rssi: int = -60
    channel: int = 6
    bssid: str = ""                        # a device: its access point
    ssid: str = ""                         # an access point: its name
    ap: bool = False
    open: bool = False
    on: bool = True
    rate: float = 4.0                      # frames a second that can be heard, besides beacons
    clock_from: float = 0.0                # an access point's clock began then
    joined: bool = True                    # a device: False = it only tries, with a wrong password
    number: int = 0                        # of its next frame


def _raw(mac: str) -> bytes:
    return bytes(int(p, 16) for p in mac.split(":"))


class Air:
    """What is going on around the box. The scenes change it."""

    def __init__(self, seed: int = 7) -> None:
        self.random = random.Random(seed)
        self.radios: Dict[str, Radio] = {}
        self.kicks: List[Tuple[str, str, int, float, bool]] = []   # disconnect frames now:
        #                          (in whose name, to whom, strength, a second, forged)
        self.energy: Dict[int, float] = {}       # MHz -> share of time with strong energy
        self.moving = False                      # somebody walks between box and router
        self.pings = 0                           # a second that the Pi asks its router
        self.deaf = 0.0                          # share of frames that something destroys
        self.nav_ms = 60                         # reserved per 5 seconds
        self.box_shift = 0                       # dB, when the box itself is carried around
        self.place = Place({ROUTER: (0.0, 4.5), ROUTER_2: (5.0, 3.0), CAMERA: (3.4, 2.0),
                            LAMP: (3.0, -3.2), LAPTOP: (-2.2, 1.2), PHONE: (-2.0, -2.0),
                            NEIGHBOUR: (-7.0, 3.0)}, seed=seed)
        self.asked: Dict[str, float] = {}        # address -> pings a second of the radar
        for r in (Radio(ROUTER, OWN_SIGNAL, ssid=OWN_NAME, ap=True, rate=40, clock_from=-9e5),
                  Radio(NEIGHBOUR, -78, 6, ssid=NEIGHBOUR_NAME, ap=True, rate=5,
                        clock_from=-3e6),
                  Radio(FAR_NEIGHBOUR, -88, 11, ssid="Upstairs", ap=True, rate=1),
                  Radio(PI, -20, bssid=ROUTER, rate=20), Radio(PHONE, -61, bssid=ROUTER),
                  Radio(LAMP, -72, bssid=ROUTER, rate=.5),
                  Radio(CAMERA, -67, bssid=ROUTER, rate=30),
                  Radio(LAPTOP, -58, bssid=ROUTER, rate=12),
                  Radio("00:00:5E:00:53:D1", -84, bssid=NEIGHBOUR, rate=2)):
            self.radios[r.mac] = r

    def heard(self, channel: int) -> List[Radio]:
        """What a receiver on this channel can hear."""
        return [r for r in self.radios.values() if r.on and r.channel == channel
                and r.rssi + self.box_shift > -96]

    def kicks_on(self, channel: int) -> List[Tuple[str, str, int, float, bool]]:
        """The disconnect frames that are heard there: those in the name of an access point on
        the other band are not."""
        return [k for k in self.kicks if (k[0] in self.radios and self.radios[k[0]].channel > 14)
                == (channel > 14)]

    def strength(self, r: Radio) -> int:
        return max(-99, min(-10, round(r.rssi + self.box_shift + self.random.gauss(0, 2))))

    # --- scenes -------------------------------------------------------------
    def scene(self, name: str, *args) -> None:
        getattr(self, name)(*args)

    def quiet(self) -> None:
        """An ordinary evening."""

    def phone_leaves(self) -> None:
        self.radios[PHONE].on = False

    def stranger(self) -> None:
        """A device nobody has seen before joins the own network."""
        self.radios[STRANGER] = Radio(STRANGER, -66, bssid=ROUTER)

    def guest_phone(self) -> None:
        """A visitor's phone joins, with an address that it makes up."""
        self.radios[GUEST_PHONE] = Radio(GUEST_PHONE, -57, bssid=ROUTER)

    def attack(self) -> None:
        """Somebody sends disconnect frames in the router's name, to everybody."""
        self.kicks.append((ROUTER, EVERYBODY, -75, 20.0, True))

    def router_kicks(self) -> None:
        """The router itself throws a device out, as it does all day."""
        self.kicks.append((ROUTER, PHONE, -53, 3.0, False))

    def router_off(self) -> None:
        for r in self.radios.values():
            if r.mac == ROUTER or r.bssid == ROUTER:
                r.on = False

    def router_back(self, now: float = 0.0) -> None:
        for r in self.radios.values():
            if r.mac == ROUTER or r.bssid == ROUTER:
                r.on = True
        self.radios[ROUTER].clock_from = now

    def twin(self, now: float = 0.0) -> None:
        """A second access point with the own name, which is not ours."""
        self.radios[TWIN] = Radio(TWIN, -45, ssid=OWN_NAME, ap=True, open=True, clock_from=now)

    def jam(self) -> None:
        """Strong energy over the whole band: hardly any frame survives."""
        self.energy = {mhz: .95 for mhz in range(2400, 2484)}
        self.deaf = .97

    def reserve(self) -> None:
        """Somebody reserves the channel all the time, so that nobody else may send."""
        self.nav_ms, self.deaf = 4700, .6

    def lamp_hotspot(self, channel: int = 6) -> None:
        """The lamp has lost the network and opens a hotspot of its own."""
        self.radios[LAMP].on = False
        self.radios[LAMP_HOTSPOT] = Radio(LAMP_HOTSPOT, -70, channel, ssid="lamp fallback",
                                          ap=True, open=True)

    def lamp_back(self) -> None:
        """... and gives the hotspot up again."""
        self.radios[LAMP].on = True
        self.radios.pop(LAMP_HOTSPOT, None)

    def false_door(self) -> None:
        """An open network with the address beside the lamp's, while the lamp is where it
        always was: somebody plays a trick."""
        self.radios[LAMP_HOTSPOT] = Radio(LAMP_HOTSPOT, -50, ssid="lamp fallback", ap=True,
                                          open=True)

    def second_point(self) -> None:
        """The own network has a second access point, with an address of another maker."""
        self.radios[ROUTER_2] = Radio(ROUTER_2, -64, ssid=OWN_NAME, ap=True, rate=15,
                                      clock_from=-4e5)
        self.radios[CAMERA].bssid = ROUTER_2

    def move_channel(self, channel: int = 11) -> None:
        """The router chooses another channel; its devices follow."""
        for r in self.radios.values():
            if r.mac == ROUTER or r.bssid == ROUTER:
                r.channel = channel

    def wrong_password(self) -> None:
        """A stranger tries to join, again and again, and is not let in."""
        self.radios[UNINVITED] = Radio(UNINVITED, -70, bssid=ROUTER, joined=False)

    def crowd(self, many: int = 200) -> None:
        """A lecture hall: many private addresses, most of them on nobody's network."""
        for i in range(many):
            mac = f"DA:00:00:{i >> 16 & 255:02X}:{i >> 8 & 255:02X}:{i & 255:02X}"
            self.radios[mac] = Radio(mac, self.random.randint(-90, -55), rate=.3)

    def bluetooth(self) -> None:
        """Music to a loudspeaker: it hops over the whole band, one channel at a time, so each
        single one is busy for half a per cent."""
        self.energy = {mhz: .005 for mhz in range(2402, 2481)}

    def download(self) -> None:
        """A big download on the own channel."""
        self.energy = {mhz: .7 for mhz in range(2428, 2447)}
        self.radios[LAPTOP].rate = 600

    def microwave(self) -> None:
        self.energy = {mhz: .5 for mhz in range(2445, 2478)}

    # Seen in the real record: none of these is a disturbance of the own Wi-Fi.
    def ghost_energy(self) -> None:
        """Both radios meet energy on all channels in most passes, while the Wi-Fi counter goes
        on as usual. One of eight real sweeps was like this; nobody knows why."""
        self.energy = {mhz: .64 for mhz in range(2400, 2484)}

    def covered(self) -> None:
        """Somebody puts a tin over the big antenna."""
        self.deaf = .97

    def oven(self) -> None:
        """A microwave oven beside the box: strong, half of the band, half of the time."""
        self.microwave()
        self.deaf = .3

    def crowd_leaves(self) -> None:
        for r in self.radios.values():
            r.on = r.on and not r.mac.startswith("DA:")

    def movement(self) -> None:
        """Somebody walks to and fro between the box and its router."""
        self.moving = True
        self.place.people = [p for p in self.place.people if p.phone]
        pacer(self.place, ROUTER)

    def walk_near(self, mac: str = CAMERA, phone: str = "") -> None:
        """One more who walks to and fro across the line of this device, perhaps with a phone."""
        self.moving = True
        pacer(self.place, mac, phone)

    def still(self) -> None:
        self.moving = False
        self.place.people = []


class SimBoard:
    """Call :meth:`until` to let time pass and get the lines the board has sent."""

    def __init__(self, air: Air, *, addition: bool = False, channel: int = 6,
                 now: float = 0.0) -> None:
        self.air, self.channel, self.has_addition = air, channel, addition
        self.now = self.began = now
        self.seen = self.alarms = 0
        self.resting = True
        self.silent = False                    # it hangs: no line comes any more
        self.hangs_until: Optional[float] = None       # ... until its watchdog restarts it
        self.slow = False                      # it needs as long to begin as the real one
        self.begins: Optional[float] = None    # then its own program does
        self.crashes = False                   # it restarts 20 s after the addition goes on
        self.boot, self.falls = "power", 0     # why it began last; falls while the addition was on
        self.rests_until = 0.0                 # so long after a fall it refuses waves
        self.csi = True                        # it can measure the shape of the waves ...
        self.everybody = True                  # ... of everybody: the newer addition
        self.dropped = 0                       # what the heartbeat says of it
        self.skipped = 0                       # frames that the addition did not look at
        self.physics = None                    # (address, times) -> its waves, else invented ones
        self.nameless = False                  # of small devices only their receipts come, unnamed
        self.loudest = 127                     # ... those above so many dBm are not wanted
        self.answered: List[Tuple[str, float]] = []            # (address, its clock): answers
        self.shapes = False                    # it sends the waves themselves also at the slow cable
        self.loses = 0                         # so many parts of the next rosters get lost
        self.ballast = 0                       # bytes by which real air makes an answer longer
        self.channels = 80                     # MHz of one pass; 100 in its setting "full spectrum"
        self.room = 64                         # devices that fit into the addition's table
        self.temp: Optional[int] = 53          # degrees C inside its chip; None: it cannot say
        self.can_be_fast = True                # its addition knows "guard fast"
        self.commands: List[str] = []          # all it was sent
        self._out: List[Tuple[float, dict]] = []
        self._due = {"heartbeat": now + 5, "alarm": now + 1.3, "status": now + 1.0,
                     "count": now + 5, "beacons": now + 10, "roster": now + 30, "track": now,
                     "motion": now, "proof": now, "waves": now, "who": now}
        self._reset_addition()

    def _reset_addition(self) -> None:
        self.on, self.track, self.motion = False, "", ""      # motion: whose waves
        self.waves_until = 0.0                 # so long it measures everybody's
        self.beam: Tuple[int, ...] = ()        # numbers that get more samples ...
        self.beam_until = 0.0                  # ... for so long
        self.numbers: Dict[str, int] = {}      # ... and what it calls them
        self.own: List[str] = []               # access points it was told are ours
        self.frames: Dict[str, int] = {}       # address -> frames since the last roster
        self.was: Dict[str, tuple] = {}                # address -> channel and access point
        self.last: Dict[str, float] = {}
        self.beacons: Dict[str, List[int]] = {}    # BSSID -> [heard, sent]
        self.kicked = 0
        self.proof_id = 0
        self.on_at = 0.0
        self.fast_until: Optional[float] = None    # the line is fast; it goes back then
        self.quick_until = 0.0                 # so long it counts ten times a second ...
        self.live = [0, 0, 0, 0, 0]            # ... management, data, control, bytes, kicks

    # --- the board's side -----------------------------------------------------
    @property
    def uptime(self) -> int:
        return round((self.now - self.began) * 1000)

    def say(self, **frame) -> None:
        if not self.silent and self.hangs_until is None:
            self._out.append((self.now, frame))

    def fall(self) -> None:
        """Its Wi-Fi falls. The addition counts that, as on the real board: it refuses waves for a
        minute, ten minutes, an hour, and after the fourth time everything."""
        falls = self.falls + 1 if self.on else self.falls
        self.restart()
        self.boot, self.falls = "watchdog", falls
        self.rests_until = self.now + (0, 60, 600, 3600)[min(falls, 3)]

    def hang(self, seconds: float = 12.0) -> None:
        """Its Wi-Fi falls, as it really goes: nothing comes any more and nothing is heard, until
        after 9 to 15 seconds its watchdog restarts it."""
        self.hangs_until = self.now + seconds

    def restart(self) -> None:
        """Somebody pressed its button, or the supply dipped."""
        self.hangs_until = None
        self.boot, self.falls, self.rests_until = "power", 0, 0.0
        self.began, self.seen, self.alarms = self.now, 0, 0
        if self.fast_until is not None:
            self._out.append((self.now, {"speed": USUAL}))
        self._reset_addition()
        self.begins = self.now + 3.8 if self.slow else None
        if self.begins is None:
            self.say(t="boot", sensor="simulated")
        self._due["status"] = self.now + (.6 if self.slow else 1)

    def until(self, now: float, step: float = .1) -> List[Tuple[float, dict]]:
        """Let time pass up to ``now``, ``step`` seconds at a time: no kind of line comes more
        often than once a step."""
        while self.now + 1e-9 < now:
            passed = min(step, now - self.now)
            self.now += passed
            self.air.place.go(passed)
            if self.hangs_until is not None:
                if self.now >= self.hangs_until:
                    self.fall()
                continue
            if self.begins is not None and not self._has_begun():
                continue
            self._listen(passed)
            self._talk()
            if self.crashes and self.on and self.now - self.on_at > 20:
                self.restart()
        out, self._out = self._out, []
        return out

    def _has_begun(self) -> bool:
        """Its own program begins 3.8 s after a restart, and hears nothing before. The addition has
        spoken long before that, once."""
        if self.has_addition and self._every("status", 30):
            self._status()
        if self.now < self.begins:
            return False
        self.begins = None
        self.say(t="boot", sensor="simulated")
        return True

    def _chance(self, expected: float) -> int:
        whole = int(expected)
        return whole + (self.air.random.random() < expected - whole)

    def _listen(self, passed: float) -> None:
        air, left = self.air, 1 - self.air.deaf
        for r in air.heard(self.channel):
            clear = left * max(0.0, min(1.0, (r.rssi + air.box_shift + 97) / 12))
            n = self._chance(r.rate * passed * clear)
            self._hear(0, 0, n, n // 2, n * 310)
            if r.ap:
                sent = self._chance(passed / .1024)
                got = sum(air.random.random() < clear * .985 for _ in range(sent))
                self._hear(got, 0, 0, 0, got * 250)
                pair = self.beacons.setdefault(r.mac, [0, 0])
                pair[0], pair[1] = pair[0] + got, pair[1] + sent
                r.number = (r.number + sent + n) % 4096
                n += got
            self.seen += n
            if n:
                if r.mac in self.last or len(self.last) < self.room or r.mac in self.own \
                        or r.bssid in self.own:
                    self.frames[r.mac] = self.frames.get(r.mac, 0) + n
                    self.last[r.mac] = self.now
        for _name, _to, _dbm, rate, _forged in air.kicks_on(self.channel):
            n = self._chance(rate * passed * left)
            self.kicked += n
            self.seen += n
            self._hear(n, n, bytes_=n * 26)

    def _hear(self, mgmt: int, kicks: int, data: int = 0, ctrl: int = 0, bytes_: int = 0) -> None:
        """For the quick lines: what came since the last one."""
        for i, n in enumerate((mgmt, data, ctrl, bytes_, kicks)):
            self.live[i] += n

    def _every(self, what: str, seconds: float) -> bool:
        if self.now < self._due.get(what, 0.0):
            return False
        self._due[what] = self.now + seconds
        return True

    def _talk(self) -> None:
        if self._every("heartbeat", 5):
            self.say(t="heartbeat", mode="sniffer", channel=self.channel, uptime_ms=self.uptime,
                     frames_seen=self.seen, dropped=self.dropped, wifi_connected=False,
                     detections_total=self.alarms)
        router = self.air.radios.get(ROUTER)
        if self._every("alarm", 1.33) and router and router.on and router.channel == self.channel:
            self._alarm("deauth_flood_src", ROUTER, "",
                        "deauth/disassoc from src=10 in 1000ms (thr 10)", "high")
        # What today's firmware really does: every access point that shares a name with
        # another one is called a twin, all day, also when both are the owner's.
        for r in self.air.heard(self.channel):
            same = [o for o in self.air.heard(self.channel) if o.ap and o.ssid == r.ssid]
            if r.ap and len(same) > 1 and self._every(f"twin {r.mac}", 3.07):
                self._alarm("evil_twin", r.mac, r.ssid,
                            f"SSID advertised by {len(same)} BSSIDs (thr 2)", "high")
        if not self.has_addition:
            return
        if self.fast_until is not None and (self.now >= self.fast_until or not self.on):
            self._speed(False)
        if self._every("status", 30):
            self._status()
        if not self.on:
            return
        due = self._due.get("live", 0.0)
        if due - 1e-6 <= self.now < self.quick_until:      # a steady beat, whatever the steps are
            self._due["live"] = max(due, self.now - .1) + .1
            self._live()
        if self._every("count", 5):
            self._count()
        if self._every("beacons", 10):
            self._beacons()
        if self._every("roster", 30):
            self._roster()
        if self.track and self._every("track", .2):
            self._track()
        if self.now < self.waves_until and self._every("waves", .25):
            self._waves()
        if self.motion and self._every("motion", .25):
            r = self.air.radios.get(self.motion)
            pings = self.air.pings + sum(self.air.asked.values())      # each makes it send
            n = round(pings / 4) if r and r in self.air.heard(self.channel) else 0
            wild = (260 if self.air.moving else 18) if n else 0
            self.say(t="guard_motion", b=self.motion, n=n, up=self.uptime,
                     score=max(0, min(1000, round(abs(self.air.random.gauss(wild, wild / 3))))),
                     **({"rssi": self.air.strength(r)} if n else {}))

    def _waves(self) -> None:
        """The newer addition: how much everybody's waves have changed, and who is who."""
        air, place, heard = self.air, self.air.place, self.air.heard(self.channel)
        known = len(self.numbers)
        for r in sorted(heard, key=lambda r: not r.ap):        # access points first
            if len(self.numbers) < 90:
                self.numbers.setdefault(r.mac, len(self.numbers))
        if len(self.numbers) != known or self._every("who", 10):
            rows = []
            for mac, n in self.numbers.items():
                r = air.radios[mac]
                point = r.mac if r.ap else r.bssid
                own = point in self.own or point == ROUTER
                rows.append([n, mac if r.ap or own else "", self.numbers.get(point, n), int(own)])
            for i in range(0, len(rows), 16):
                self.say(t="guard_who", l=rows[i:i + 16])
        lines, raws = [], []
        beam = self.beam if self.now < self.beam_until else ()
        self.answered = self.answered[-500:]
        for r in heard:
            n = self.numbers.get(r.mac)
            if n is None:
                continue
            clear = max(0.0, min(1.0, (r.rssi + air.box_shift + 97) / 12)) * (1 - air.deaf)
            pings = sum(air.asked.values()) + air.pings if r.mac == ROUTER else \
                air.asked.get(r.mac, 0)
            got = self._chance((pings + min(8, r.rate * .3)) / 4 * clear)
            score = place.score(r.mac, self.now, max(1.0, 1 + (-65 - r.rssi) / 25))
            dbm = max(-99, min(-10, round(r.rssi + air.box_shift + place.shift(r.mac)
                                          + air.random.gauss(0, 1))))
            lines.append([n, score if got else 0, got, dbm if got else None])
            if self.nameless and not r.ap and r.mac != PHONE:      # it hears only their receipts,
                point = self.numbers.get(r.bssid)                  # and does not know whose they are
                most = min(got, 8) if point is not None and (dbm <= self.loudest) else 0
                raws += [(i, -1 - point, "n", dbm, 2500 * i // most + 40 * n % 300, r.mac, score)
                         for i in range(most)]
                lines[-1] = [n, 0, 0, None]
                self.answered += [(r.mac, self.uptime / 1000 - row[4] / 10_000 + .0015)
                                  for row in raws[len(raws) - most:]] if most else []
                continue
            most = min(got, 25 if n in beam else 8)
            raws += [(i, n, "r" if r.ap else "d", dbm, 2500 * i // most, r.mac, score)
                     for i in range(most)]
        for i in range(0, len(lines), 24):
            self.say(t="guard_lines", up=self.uptime, l=lines[i:i + 24])
        if self.now < self.quick_until or self.shapes:
            raws.sort(key=lambda row: row[:2])                     # everybody in turn, ...
            first = [row for row in raws if row[1] in beam][:37]   # ... but first the beams
            rows = [[ago, n, how, dbm, 40, 0, 11, wave_of(place.shape(mac, score))]
                    for _i, n, how, dbm, ago, mac, score in
                    (first + [row for row in raws if row[1] not in beam])[:50]] \
                if self.physics is None else self._by_physics(raws[:60])
            for i in range(0, len(rows), 2):
                self.say(t="guard_raw", up=self.uptime, w=rows[i:i + 2])

    def _by_physics(self, raws: List[tuple]) -> List[list]:
        """The oldest first, as the real board sends them."""
        rows, by_mac = [], {}
        for _i, n, how, _dbm, ago, mac, _score in raws:
            by_mac.setdefault((n, how, mac), []).append(ago)
        for (n, how, mac), agos in by_mac.items():
            waves = self.physics(mac, [self.uptime / 1000 - ago / 10_000 for ago in agos])
            rows += [[ago, n, how, dbm, agc, fft, 11, base64.b64encode(iq).decode()]
                     for ago, (iq, dbm, agc, fft) in zip(agos, waves)]
        return sorted(rows, key=lambda row: -row[0])

    def _alarm(self, kind: str, mac: str, ssid: str, evidence: str,
               severity: str = "medium") -> None:
        self.alarms += 1
        self.say(t="detection", type=kind, severity=severity, mac=mac, ssid=ssid,
                 channel=self.channel, uptime_ms=self.uptime, evidence=evidence)

    # --- the addition -----------------------------------------------------------
    def _status(self) -> None:
        self.say(t="guard_status", v=1, on=self.on, ch=self.channel, up=self.uptime,
                 seen=self.seen, lost=self.skipped, track=self.track, motion=bool(self.motion),
                 csi=self.csi and not self.rests, free=151_000, boot=self.boot, **self._warm(),
                 **({"rest": round(self.rests_until - self.now)} if self.rests else {}),
                 **({"why": "crashed"} if self.refuses else {}),
                 **({"waves": self.now < self.waves_until} if self.everybody else {}))

    @property
    def rests(self) -> bool:
        return self.now < self.rests_until

    @property
    def refuses(self) -> bool:
        return self.falls >= 4 and self.rests

    def _speed(self, fast: bool) -> None:
        """``{"speed": ...}`` is no line: from there on the board has this speed, and it is silent
        for a moment first (``SimPort``)."""
        self.fast_until = self.now + 1.5 if fast else None
        self._say_speed(fast)
        self._out.append((self.now, {"speed": FAST if fast else USUAL}))
        self._say_speed(fast)

    def _say_speed(self, fast: bool) -> None:
        self.say(t="guard_line", up=self.uptime, baud=FAST if fast else USUAL)

    def _warm(self) -> Dict[str, int]:
        return {} if self.temp is None else {"temp": self.temp}

    def _live(self) -> None:
        m, d, c, b, k = self.live
        self.live = [0, 0, 0, 0, 0]
        self.say(t="guard_live", up=self.uptime, ms=100, m=m, d=d, c=c, b=b,
                 **({"k": k} if k else {}))

    def _count(self) -> None:
        beacon = sum(b[0] for b in self.beacons.values()) // 2
        data = sum(self.frames.values()) // 6
        cts = max(30, round(self.air.nav_ms / 31))
        self.say(t="guard_count", up=self.uptime, ch=self.channel, ms=5000, mgmt=beacon + 12,
                 data=data, ctrl=data // 2 + cts, bytes=data * 310, beacon=beacon,
                 retry=data // 9, deauth=self.kicked, disassoc=0, auth=0, assoc=0, rts=2,
                 cts=cts, nav_ms=self.air.nav_ms, nav_max=32000 if cts > 100 else 2200,
                 **self._warm())
        if self.kicked > 25:
            self._proof("burst")
        self.kicked = 0

    def _beacons(self) -> None:
        aps = []
        for mac, (heard, sent) in self.beacons.items():
            r = self.air.radios.get(mac)
            if r and (heard or mac in self.last):
                aps.append({"b": mac, "ssid": r.ssid, "rssi": self.air.strength(r), "n": heard,
                            "want": sent, "iv": 100, "seq": r.number, "at": self.uptime,
                            "tsf": str(round((self.now - r.clock_from) * 1e6))})
        # One that was heard before keeps its row for five minutes, with n = 0.
        self.beacons = {mac: [0, 0] for mac, at in self.last.items() if self.now - at < 300
                        and mac in self.air.radios and self.air.radios[mac].ap}
        self.say(t="guard_beacons", up=self.uptime, ch=self.channel, aps=aps[:12],
                 more=max(0, len(aps) - 12))

    def _roster(self) -> None:
        rows = []
        for mac, at in self.last.items():
            r = self.air.radios.get(mac)
            if r is None or self.now - at > 300:
                continue
            if r.channel <= 14:
                self.was[mac] = (r.channel, r.bssid)   # else it has gone to 5 GHz meanwhile
            channel, bssid = self.was.get(mac, (r.channel, r.bssid))
            row = {"mac": mac, "ap": r.ap, "rssi": self.air.strength(r), "channel": channel,
                   "n": self.frames.get(mac, 0), "ago": round(self.now - at)}
            if r.ap:
                row.update(ssid=r.ssid, open=r.open)
            elif bssid:
                row.update(bssid=bssid, d=row["n"] * 9 // 10 if r.joined else 0,
                           to=row["n"] * 2 if r.joined else 6)
            rows.append(row)
        self.frames = {}
        parts = [rows[i:i + 16] for i in range(0, len(rows), 16)] or [[]]
        more = sum(r.on and r.mac not in self.last for r in self.air.heard(self.channel))
        for i, part in enumerate(parts):
            if self.loses:
                self.loses -= 1
                continue
            self.say(t="wifi_roster", uptime_ms=self.uptime, part=i, of=len(parts), more=more,
                     stations=part)

    def _track(self) -> None:
        r = self.air.radios.get(self.track)
        n = self._chance(r.rate * .2) if r and r in self.air.heard(self.channel) else 0
        line = {"t": "guard_track", "m": self.track, "ms": 200, "n": n, "up": self.uptime}
        if n:
            dbm = self.air.strength(r)
            line.update(rssi=dbm, max=min(-1, dbm + 2))
        self.say(**line)

    def _proof(self, why: str) -> None:
        """What the board has kept: the last 32 beacons and the last 32 disconnect frames, of
        all senders, as they came."""
        kept, now = {0x80: [], 0xC0: []}, self.uptime
        for r in self.air.heard(self.channel):
            if r.ap:
                kept[0x80] += [(now - round(i * 102.4) - 9, self.air.strength(r), _frame(
                    0x80, r.mac, EVERYBODY, (r.number - 2 * i) % 4096, 12)) for i in range(32)]
        for name, to, dbm, rate, forged in self.air.kicks_on(self.channel):
            r = self.air.radios.get(name)
            start = self.air.random.randrange(4096) if forged or r is None else r.number - 1
            for i in range(min(32, round(rate * 6))):
                ago = round(i * 1000 / rate) + self.air.random.randrange(9)
                # its own ones stand between its beacons, so their numbers fit in there
                number = start - i if forged else start - 2 * round(ago / 102.4)
                kept[0xC0].append((now - ago, self.air.random.randint(-2, 2) + dbm,
                                   _frame(0xC0, name, to, number % 4096, 2)))
        rows = sorted(row for part in kept.values()
                      for row in sorted(part, reverse=True)[:32] if row[0] >= 0)
        self.proof_id += 1
        parts = [rows[i:i + 16] for i in range(0, len(rows), 16)] or [[]]
        for i, part in enumerate(parts):
            self.say(t="guard_proof", id=self.proof_id, part=i, of=len(parts), why=why,
                     up=self.uptime, frames=[[at, dbm, raw.hex()] for at, dbm, raw in part])

    # --- the console --------------------------------------------------------------
    def takes(self, line: str) -> float:
        """How many seconds the board needs for this command: 0.594 ms for one channel."""
        words = line.split()
        if words[:1] not in (["scan"], ["search"]):
            return 0.0
        passes = int(words[1]) if len(words) > 1 and words[1].isdigit() else 1
        return passes * self.channels * .000594

    def command(self, line: str) -> None:
        self.commands.append(line)
        if self.hangs_until is not None or self.begins is not None:
            return
        words = line.split()
        verb = words[0] if words else ""
        if verb == "guard" and self.has_addition:
            self._guard(words[1:])
        elif verb in ("status", "diag"):
            self.say(t=f"{verb}_result", state="standby" if self.resting else "running",
                     modules=[{"id": i, "name": f"radio {i}", "ok": True, "status": "ok"}
                              for i in (1, 2)])
        elif verb in ("scan", "search"):
            self._sweep(verb, int(words[1]) if len(words) > 1 else 1)
        else:
            self.say(t="cmd_error", cmd=line[:20], msg="unknown command")

    def _guard(self, words: List[str]) -> None:
        what, arg, mac = (words + ["", "", ""])[:3]
        if what in ("on", "off"):
            self.on, self.on_at = what == "on" and not self.refuses, self.now
            if not self.on:
                self.track, self.motion, self.quick_until, self.waves_until = "", "", 0.0, 0.0
        elif what == "quick" and self.on:
            if self.now >= self.quick_until:
                self.live = [0, 0, 0, 0, 0]
            self.quick_until = self.now + 20
        elif what in ("fast", "slow") and self.can_be_fast:
            fast = self.fast_until is not None
            if (what == "fast" and self.on) != fast:
                self._speed(not fast)
                return
            if fast:
                self.fast_until = self.now + 10
            self._say_speed(fast)
            return
        elif what == "own":
            self.own = [*self.own, arg][-4:]
        elif what == "track" and self.on:
            self.track = "" if arg == "off" else arg
        elif what in ("motion", "waves") and self.rests:
            pass
        elif what == "motion" and self.on:
            self.motion = (mac or ROUTER) if arg == "on" else ""
        elif what == "waves" and self.on and self.everybody:
            self.loudest = int(mac) if mac else 127
            self.waves_until = self.now + 20 if arg == "on" else 0.0
        elif what == "beam" and self.now < self.waves_until:
            self.beam, self.beam_until = tuple(map(int, arg.split(","))), self.now + 5
        elif what == "proof" and self.on:
            self._proof("asked")
            return
        self._status()

    def _sweep(self, verb: str, passes: int) -> None:
        # The real board covers 2401 to 2480 MHz. An ordinary evening: hardly anything but
        # the three places where Bluetooth devices announce themselves.
        busy = {mhz: .02 if mhz in (*range(2401, 2405), *range(2424, 2429),
                                    *range(2478, 2481)) else .001 for mhz in range(2401, 2481)}
        for r in self.air.radios.values():
            if r.on and r.rssi + self.air.box_shift > -62:
                middle = 2407 + 5 * r.channel
                for mhz in set(range(middle - 9, middle + 10)) & set(busy):
                    busy[mhz] = min(1.0, busy[mhz] + min(.3, r.rate / 1200))
        for mhz in set(self.air.energy) & set(busy):
            busy[mhz] = max(busy[mhz], self.air.energy[mhz])
        modules = []
        for i in (1, 2):
            hits = [{"ch": mhz - 2400, "freq": mhz, "hits": n} for mhz, share in busy.items()
                    if (n := sum(self.air.random.random() < share for _ in range(passes)))]
            modules.append({"id": i, "name": f"radio {i}", "ok": True, "status": "ok",
                            "active_count": len(hits), "hits": hits})
        self.say(t=f"{verb}_result", passes=passes, channels_total=80, dwell_us=220, mode="r",
                 mode_name="random bluetooth odd/even", modules=modules)


def wave_of(shape: str) -> str:
    """A raw wave with these strengths, both in base64: 52 pairs of an imaginary and a real number.
    Its phase says nothing here."""
    pairs = (min(127, round(.7 * strength)) for strength in base64.b64decode(shape))
    return base64.b64encode(bytes(n for real in pairs for n in (0, real))).decode()


def _frame(kind: int, sender: str, to: str, number: int, more: int) -> bytes:
    return bytes((kind, 0, 0, 0)) + _raw(to) + _raw(sender) + _raw(sender) \
        + struct.pack("<H", number << 4) + bytes(more)


LINE = 11_520                              # bytes a second that the serial line carries
USUAL, FAST = 115_200, 460_800             # its two speeds ...
SILENCE = .026                             # ... and how long nobody speaks at a change


def misread(data: bytes, sent: int, read: int) -> bytes:
    """What a receiver at one speed makes of bytes that were sent at another one: it waits for a
    beginning, then looks at the line in the middle of each of its own eight bits."""
    if sent == read:
        return data
    level = b"".join(bytes((0, *((b >> i) & 1 for i in range(8)), 1)) for b in data)
    step, at, out = sent / read, 0.0, bytearray()
    while (begins := level.find(b"\0", int(at))) >= 0:
        begins = max(begins, at)
        look = [int(begins + step * (k + 1.5)) for k in range(8)]
        out.append(sum((level[i] if i < len(level) else 1) << k for k, i in enumerate(look)))
        at = begins + step * 9.5
    return bytes(out)


@dataclass
class SimPort:
    """The simulated board behind a serial port, in real time, for ``EspBridge``. It works
    through its commands one after the other, a sweep takes as long as on the real board (47.5
    ms a pass), and what it says needs its time on the line. Both sides have a speed: what one
    says at a speed that the other does not have arrives as rubbish. A test may take single lines
    out of what the board says, or damage them (``spoil``), and make the board late (``late``):
    before it obeys, and between the last byte at one speed and the change to the other."""
    board: SimBoard
    clock: Callable[[], float] = time.time
    speed: float = 1.0                         # the board's seconds per real second
    is_open: bool = True
    speaks: int = USUAL                        # the board's side of the line now
    spoil: Callable[[bytes], bytes] = bytes    # what becomes of each of its lines
    late: Callable[[], float] = float          # seconds
    _baud: int = USUAL                         # this side
    _buffer: bytearray = field(default_factory=bytearray)      # has arrived
    # What is on its way: text; a pause in seconds; a whole number: the board's speed from there on.
    _line: Deque[Union[bytes, float, int]] = field(default_factory=deque)
    _todo: Deque[str] = field(default_factory=deque)           # commands
    _ends: Optional[float] = None              # of the first one
    _typed: bytes = b""
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        self._start = self.clock()
        self._board_start = self._moved = self.board.now

    def _work(self, now: float) -> None:
        """The commands up to ``now``. The answer to a sweep comes when it has ended."""
        while self._todo:
            if self._ends is None:
                self._ends = now + self.board.takes(self._todo[0]) + self.late()
            if now < self._ends:
                return
            self._ends = None
            self.board.command(self._todo.popleft())

    def _pull(self) -> None:
        with self._lock:
            now = self._board_start + (self.clock() - self._start) * self.speed
            now = min(now, self.board.now + 60)
            self._work(now)
            for _at, frame in self.board.until(now):
                self._line.extend((self.late(), frame["speed"], SILENCE) if "speed" in frame
                                  else (self._text(frame),))
            self._carry(now)

    def _text(self, frame: dict) -> bytes:
        text = json.dumps(frame, separators=(",", ":")).encode()
        return self.spoil(text + b" " * (self.board.ballast * (frame["t"] == "scan_result"))
                          + b"\n")

    def _carry(self, now: float) -> None:
        """What can go over the line up to now goes."""
        while self._line and self._moved < now:
            part = self._line.popleft()
            if isinstance(part, int):
                self.speaks = part
                continue
            if isinstance(part, float):
                self._moved += part
                continue
            n = min(len(part), int((now - self._moved) * self.speaks / 10 + 1e-6))
            self._buffer += misread(part[:n], self.speaks, self._baud)
            self._moved += n * 10 / self.speaks
            if n < len(part):
                self._line.appendleft(part[n:])
                break
        if not self._line:
            self._moved = max(self._moved, now)

    @property
    def baudrate(self) -> int:
        return self._baud

    @baudrate.setter
    def baudrate(self, baud: int) -> None:
        self._pull()                           # what is there already came at the old one
        self._baud = baud

    @property
    def in_waiting(self) -> int:
        if not self.is_open:
            raise OSError("the simulated port is closed")
        self._pull()
        return len(self._buffer)

    def read(self, n: int = 1) -> bytes:
        end = time.monotonic() + .5
        while self.is_open and not self._buffer and time.monotonic() < end:
            time.sleep(.005)
            self._pull()
        if not self.is_open:
            raise OSError("the simulated port is closed")
        with self._lock:
            out, self._buffer = bytes(self._buffer[:n]), self._buffer[n:]
        return out

    def write(self, data: bytes) -> int:
        if not self.is_open:
            raise OSError("the simulated port is closed")
        self._pull()
        with self._lock:
            *lines, self._typed = (self._typed + misread(data, self._baud, self.speaks)
                                   ).split(b"\n")
            self._todo.extend(line.decode("utf-8", "replace").strip() for line in lines)
        return len(data)

    def close(self) -> None:
        self.is_open = False


def strength_at(metres: float, at_one: int = -40) -> int:
    """A rough strength for a distance in a flat, for scenes in which somebody walks."""
    return round(at_one - 30 * math.log10(max(.3, metres)))
