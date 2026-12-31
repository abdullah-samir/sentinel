# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Invented extra ears for everybody's tests: the ear's side of ``core/radio/outpost.py``, on a
clock that the test turns, with real signed packets::

    flat = Flat(tmp_path, {"b": "Kitchen", "c": "Office"})     # in the book, plugged in, no socket
    flat.outposts.want({1: (LAMP, False), 0: (ROUTER, True)})
    flat.run(30)
    flat.outposts.take()                                       # the waves of the last 30 seconds
    flat.ears["b"].die(); flat.run(20)                         # its charger was pulled out

An ear hears a ``simwaves.Place`` (``place=``, its devices by ``address -> key``), or, where the
waves do not matter, so many a second of everybody in ``rates``. :class:`Way` is the Wi-Fi in
between: it loses, delays and repeats packets. :class:`Plugged` sends the same over the loopback.

Not invented well: how an ear spreads its packets over the time, and what the chip really hears."""
from __future__ import annotations

import hashlib
import ipaddress
import random
import socket
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from core.config import Config
from core.radio import outpost as o, outpost_book as book_, outposts as posts_

ROUTER, LAMP, PLUG = "02:00:00:00:00:01", "02:00:00:00:00:03", "02:00:00:00:00:04"
LAN = ipaddress.ip_network("192.0.2.0/24")
BOX = ("192.0.2.10", o.PORT)
EVERYBODY = "192.0.2.255"
BEACON_S = .1024
IMAGE = b"\xe9" + bytes(range(256)) * 12                       # an invented program of 3 KB


def key_of(n: int) -> bytes:
    return hashlib.sha256(b"key of a test %d" % n).digest()


class SimEar:
    """A board with settings. ``send(packet, to)`` is the air; :meth:`step` turns its clock."""

    def __init__(self, key: bytes, send: Callable[[bytes, str], None], *, place: Any = None,
                 keys: Optional[Mapping[str, str]] = None, rates: Mapping[str, float] = {},
                 mac: str = "02:00:00:00:0B:01", clock: float = 0.0, drift: float = 0.0,
                 program: int = 1, seed: int = 1, claims: Optional[int] = None) -> None:
        self.key, self.id = key, o.ear_id(key) if claims is None else claims
        self._send, self.place, self.rates = send, place, dict(rates)
        self.key_of = {k.upper(): v for k, v in (keys or {}).items()}      # address -> in place
        self.mac, self._clock0, self.drift = mac, clock, drift
        self.random = random.Random(seed)
        self.program, self.slot, self.starts, self.reason = program, 0, 0, "power"
        self.good = True                   # does a new program work?
        self.alive, self.deaf, self.empty = False, False, False    # deaf: hears nothing of the box
        self.said: List[o.Said] = []       # what the box has told it
        self.at = 0.0

    # --- its life ---------------------------------------------------------------------------
    def begin(self, at: float, reason: str = "power") -> None:
        self.alive, self.at, self.born, self.reason = not self.empty, at, at, reason
        self.starts += 1
        self.list: Dict[int, str] = {}
        self.version, self._parts = 0, {}
        self.rate, self.rate_at = o.Rate(False, 0, 0, []), -1e9
        self.heard = self.sent = self.lost = self._left = 0
        self._waiting: List[Tuple[float, o.Wave]] = []
        self._done: Dict[str, float] = {}
        self._last: Dict[int, float] = {}
        self._fetch: Optional[dict] = None
        self._anew(at)

    def die(self) -> None:
        self.alive = False

    def _anew(self, at: float) -> None:
        """A new talk."""
        self.its, self.ours = self.random.randrange(1, 1 << 32), 0
        self.count = self.last = 0
        self.hello, self.hellos, self.good_at, self.state_at = at, 0, at, -1e9

    def us(self, at: float) -> int:
        """Its clock, which begins again after 71 minutes."""
        return int((self._clock0 + (at - self.born) * (1 + self.drift)) * 1e6) & 0xFFFFFFFF

    # --- packets ------------------------------------------------------------------------------
    def _say(self, kind: bytes, said: o.Said, to: str = BOX[0]) -> bytes:
        self.count += 1
        packet = o.seal(self.key, o.FROM_EAR, o.Head(kind, self.id, self.its, self.ours,
                                                     self.count), o.body(said))
        self._send(packet, to)
        return packet

    def _state(self) -> o.State:
        raw = bytes.fromhex
        return o.State(self.program, o.REASONS.index(self.reason), self.slot,
                       raw(self.mac.replace(":", "")), raw(ROUTER.replace(":", "")), 6, -58,
                       int(self.at - self.born), self.starts, self.heard, self.heard, self.sent,
                       self.lost, 140, self.version, 20, 41)

    def hear(self, packet: bytes, at: float) -> None:
        """Something has come from the box."""
        got = None if self.deaf or not self.alive else o.opened(self.key, o.FROM_BOX, packet)
        if got is None or got[0].its != self.its:
            return
        head, said = got[0], o.read(got[0].kind, got[1])
        if head.kind == o.WHO:
            self._anew(at)
            return
        if head.kind == o.WELCOME and not self.ours:
            self.ours, self.last = head.ours, 0
        if head.ours != self.ours or head.count <= self.last:
            return
        self.last, self.good_at = head.count, at
        self.said.append(said)
        if isinstance(said, o.Rate):
            self.rate, self.rate_at = said, at
        elif isinstance(said, o.Listed):
            self._listed(said)
        elif isinstance(said, o.Update) and said.program != self.program and not self._fetch:
            self._fetch = {"what": said, "pieces": {}, "asked": -1e9}
        elif isinstance(said, o.Piece) and self._fetch:
            self._fetch["pieces"][said.index] = said.data
        elif head.kind == o.FORGET:
            self.alive, self.empty = False, True

    def _listed(self, said: o.Listed) -> None:
        self._parts = {p: x for p, x in self._parts.items() if x.version == said.version}
        self._parts[said.part] = said
        if len(self._parts) == said.parts:
            self.version = said.version
            self.list = {n: mac.hex(":").upper() for x in self._parts.values()
                         for n, _kind, mac in x.entries}

    # --- the time goes on ---------------------------------------------------------------------
    def step(self, at: float) -> None:
        """All that it does until ``at``. Steps of a tenth of a second or less."""
        if not self.alive:
            return
        since, self.at = self.at, at
        if not self.ours:
            wait = 1 if self.hellos < 5 else 2 if self.hellos < 10 else 5
            if at >= self.hello:
                self.hello, self.hellos = at + wait, self.hellos + 1
                self._say(o.HELLO, self._state())
                if at - self.good_at > 30:
                    self._say(o.HELLO, self._state(), EVERYBODY)
            return
        if at - self.good_at > 60:
            self._anew(at)
            return
        if at - self.state_at >= 5:
            self.state_at = at
            self._say(o.STATE, self._state())
        if self.rate.on and at - self.rate_at < 30:
            self._measure(since, at)
        self._update(at)

    def _measure(self, since: float, at: float) -> None:
        for wave in self._heard(since, at):
            self._waiting.append((at, wave))
        while self._waiting and (len(self._waiting) >= 10 or at - self._waiting[0][0] >= .1):
            now, self._waiting = self._waiting[:10], self._waiting[10:]
            call = at - at % BEACON_S
            self.sent += len(now)
            self._say(o.WAVES, o.Waves(self.version, self.by_router(call), self.us(call),
                                       self.us(at), 0, [w for _t, w in now]))

    @staticmethod
    def by_router(at: float) -> int:
        """The access point's clock: the same one for all ears."""
        return int(at * 1e6) + 77_000_000_000

    def _heard(self, since: float, at: float) -> List[o.Wave]:
        out = []
        for number, mac in self.list.items():
            for t, how, rssi, agc, fft, rate, iq in self._of(mac, since, at):
                near = self.rate.step / 1000 if number not in self.rate.beams else 0
                if t - self._last.get(number, -1e9) < near:
                    self.lost += 1
                    continue
                self._last[number], self.heard = t, self.heard + 1
                out.append(o.Wave(self.us(t), number, o.HOWS.index(how), rssi, agc, fft, rate, iq))
        out.sort(key=lambda w: o.before(w.at, self.us(since)))
        most = max(1, round(self.rate.most * (at - since) * 1.5))
        self.lost += len(out[most:])
        return out[:most]

    def _of(self, mac: str, since: float, at: float) -> Sequence[tuple]:
        """What it measures of one device between two moments."""
        if self.place is not None:
            key = self.key_of.get(mac)
            return [(r.t, r.how, r.rssi, r.agc or 0, r.fft or 0, 11 if r.rate is None else r.rate,
                     r.iq) for r in self._rows(since, at) if r.line == key]
        rate = self.rates.get(mac, 0.0)
        done = self._done.setdefault(mac, since + self.random.random() / rate if rate else 1e18)
        out = []
        while done < at:
            out.append((done, "r" if mac == ROUTER else "d", -60, 30, 4, 11, b"\5\7" * 52))
            done += 1 / rate
        self._done[mac] = done
        return out

    def _rows(self, since: float, at: float) -> list:
        """Rows of the place, made for whole seconds and kept while they are needed."""
        seconds = range(int(since), int(at) + 1)
        kept = getattr(self, "_kept", {})
        self._kept = {s: kept[s] if s in kept else self.place.rows(1.0, float(s)) for s in seconds}
        return [r for s in seconds for r in self._kept[s] if since <= r.t < at]

    # --- a new program ------------------------------------------------------------------------
    def _update(self, at: float) -> None:
        f = self._fetch
        if f is None:
            return
        what: o.Update = f["what"]
        many = -(-what.size // what.piece)
        missing = [k for k in range(many) if k not in f["pieces"]]
        if missing:
            block = [k for k in missing if k < missing[0] + o.GIVE_MAX]
            if at - f["asked"] > .5 or not any(k in f.get("block", ()) for k in missing):
                f["asked"], f["block"] = at, block
                self._say(o.GIVE, o.Give(what.program, block[0], block[-1] - block[0] + 1))
            return
        image = b"".join(f["pieces"][k] for k in range(many))
        if hashlib.sha256(image).digest() != what.sha256:
            self._fetch = None
        elif self.good:
            self.program, self.slot = what.program, (1 - (self.slot & 1)) | 128
            self.begin(at + 2, "update")
        else:                              # it falls three times, and the old one comes back
            self.begin(at + 12, "fell")


class Way:
    """The Wi-Fi between an ear and the box. ``lost``, ``twice``: shares of the packets; ``late``:
    seconds that one may need; so a packet can come after the one behind it."""

    def __init__(self, lost: float = 0.0, late: float = 0.0, twice: float = 0.0,
                 seed: int = 1) -> None:
        self.lost, self.late, self.twice = lost, late, twice
        self.random, self._on = random.Random(seed), []

    def put(self, at: float, *what: Any) -> None:
        for _ in range(1 + (self.random.random() < self.twice)):
            if self.random.random() >= self.lost:
                self._on.append((at + .002 + self.random.random() ** 3 * self.late, *what))

    def come(self, at: float) -> List[tuple]:
        """(when it came, ...) of all that has come by now, in this order."""
        out = sorted((x for x in self._on if x[0] <= at), key=lambda x: x[0])
        self._on = [x for x in self._on if x[0] > at]
        return out


class Flat:
    """The box's receiver and some ears, on one clock and without a socket."""

    def __init__(self, root: Any, rooms: Mapping[str, str], *, start: float = 1000.0,
                 way: Callable[[int], Way] = lambda n: Way(seed=n), plugged: bool = True,
                 places: Mapping[str, Any] = {}, keys: Optional[Mapping[str, str]] = None,
                 rates: Optional[Mapping[str, float]] = None, router: str = ROUTER, **more: Any) -> None:
        self.config, self.at = Config(root=root), start
        self.net: Optional[posts_.Net] = posts_.Net(router, "lo", LAN, "")
        self.ears: Dict[str, SimEar] = {}
        self.to_box: Dict[str, Way] = {}
        self.to_ear: Dict[str, Way] = {}
        self.log: List[Tuple[float, str, bytes]] = []          # every packet on its way to the box
        rates = {ROUTER: 10, LAMP: 6, PLUG: 6} if rates is None else rates
        for n, (letter, room) in enumerate(rooms.items(), 1):
            mac = f"02:00:00:00:0B:{n:02X}"
            made = book_.add(self.config, key_of(n), room, mac=mac, network=router,
                             wifi="Example Wi-Fi", now=1_800_000_000.0 + n)
            assert made.letter == letter, "letters are given away from b on"
            self.to_box[letter], self.to_ear[letter] = way(2 * n), way(2 * n + 1)
            self.ears[letter] = SimEar(
                key_of(n), self._sends(letter), place=places.get(letter), keys=keys, rates=rates,
                mac=mac, seed=n, clock=100.0 * n, drift=n * 5e-6, **more)
            if plugged:
                self.ears[letter].begin(start)
        self.outposts = self.receiver()

    def receiver(self) -> posts_.Outposts:
        """The dashboard is started (once more)."""
        self.outposts = posts_.Outposts(
            self.config, lambda: self.at, lambda: 1_800_000_000.0 + self.at,
            around=lambda: self.net, wifi=lambda: "Example Wi-Fi", thread=False)
        self.outposts._send = self._from_box
        return self.outposts

    def address(self, letter: str) -> Tuple[str, int]:
        return f"192.0.2.{100 + 'abcdefghi'.index(letter)}", o.PORT

    def _sends(self, letter: str) -> Callable[[bytes, str], None]:
        def send(packet: bytes, to: str) -> None:
            self.log.append((self.at, letter, packet))
            if to in (BOX[0], EVERYBODY):
                self.to_box[letter].put(self.at, packet)
        return send

    def _from_box(self, packet: bytes, to: Tuple[str, int]) -> None:
        for letter in self.ears:
            if to == self.address(letter):
                self.to_ear[letter].put(self.at, packet)

    def run(self, seconds: float, step: float = .05) -> None:
        for _ in range(round(seconds / step)):
            self.at += step
            for letter, ear in self.ears.items():
                for came, packet in self.to_ear[letter].come(self.at):
                    ear.hear(packet, came)
                ear.step(self.at)
            come = sorted((x[0], letter, x[1]) for letter in self.ears
                          for x in self.to_box[letter].come(self.at))
            for came, letter, packet in come:
                self.outposts.hear(packet, self.address(letter), came)
            self.outposts.tick(self.at)

    def ear(self, letter: str = "b") -> posts_.Ear:
        return next(e for e in self.outposts.ears() if e.letter == letter)


class Plugged:
    """An ear on the loopback, with a socket of its own; the caller turns its clock."""

    def __init__(self, key: bytes, port: int, to: str = "127.0.0.1", **more: Any) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.ear = SimEar(key, lambda packet, _to: self.sock.sendto(packet, (to, port)), **more)

    def step(self, at: float) -> None:
        while True:
            try:
                packet = self.sock.recv(2048)
            except BlockingIOError:
                break
            self.ear.hear(packet, at)
        self.ear.step(at)

    def close(self) -> None:
        self.sock.close()


__all__ = ["BOX", "Flat", "IMAGE", "LAMP", "LAN", "PLUG", "Plugged", "ROUTER", "SimEar", "Way",
           "key_of"]
