# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The extra ears of the radar, on the box's side: small boards in other rooms that send the waves
that they hear (deploy/ear/README.md).

A thread listens on one port, on the box's own connection and nowhere else. It tells each ear whom
to listen to and how much to send, turns what comes into waves on the clock of the pings, and hands
them to the radar. It never raises, and nobody ever waits for it: :meth:`Outposts.want` and
:meth:`Outposts.take` return at once. While no ear is set up there is no thread and no open port.

What arrives is believed only when it is signed with the key of an ear that the owner has set up,
belongs to the talk that goes on, and is newer than what came before (``outpost.py`` says how a
talk goes). All else is dropped and counted. The kernel drops what does not even claim to come from
one of these ears, so a flood of it never reaches Python; of the rest so much is looked at in a
second and no more. And even an ear that is known is not trusted: somebody may have stolen it. It
can say how strong a wave was, but not when, beyond some seconds, and not of whom, beyond the list,
and it cannot say more than it was asked for: too many waves would keep the arithmetic from the
box's own lines.

**Clocks.** An ear stamps its waves with a clock of its own, which begins again after 71 minutes. A
packet says when it was sent on that clock. The quickest way of the last 20 seconds tells how both
clocks stand to each other, as ``motion_signals`` does it with the box's board.
"""
from __future__ import annotations

import ctypes
import errno
import hashlib
import ipaddress
import logging
import os
import secrets
import select
import socket
import struct
import threading
import time
from collections import Counter, OrderedDict, deque
from typing import (Any, Callable, Deque, Dict, List, Mapping, NamedTuple, Optional, Sequence,
                    Tuple)

from core.oui import mac_key
from core.radio import known, outpost_book as book_, protocol
from core.radio import outpost as o
from core.this_device import router
from core.tripwire import home as home_

log = logging.getLogger("sentinel.radio")

MOST, STEP_MS = 120, 30                    # waves a second of one ear, and between two of one line:
#                                            twelve devices that answer six times a second, and the
#                                            calls of the access point
RATE_S, LIST_S, BYE_S = 5.0, 1.0, 1.0      # so often it is told what to do; the list, until it has
#                                            it; to forget everything
KEPT = 4000                                # waves that wait for the radar: some seconds
SILENT_S = 15.0                            # an ear says how it is every five seconds
OVER_S = 60.0                              # without a word for so long the talk is over
STARTS_S = 40.0                            # so long after a start of the box an ear may take
DEAF_S = 30.0                              # it is there, but no wave came for so long
LAG_S, LATE_S = 20.0, 5.0                  # the quickest way is looked for in so many seconds; a
#                                            wave that would be older than this is not believed
MINUTE = 60
LISTS = 4                                  # waves by an older list still have their owner
OFFERS = 8                                 # greetings that wait for their first word
LOOKED_AT = 3000                           # packets a second, all together
FROM_IT, FROM_ANYWHERE = (300.0, 300.0), (20.0, 40.0)      # signatures that are checked for one
#                                            ear: a second, and at once; by where they come from
AROUND_S = 5.0                             # between two looks at the network and the book
AGAIN_S = 30.0                             # the port is taken: tried again so soon
TURN_S = .2
UPDATE_S, GIVEN_UP_S = 5.0, 900.0          # a new program is offered so often, and so long

TALKS_MOST = 10                          # so many talks begin in a minute only when two boards have
#                                            the same key: they take the talk from each other
TWO_BOARDS = "Two boards speak as this ear, so nothing of it counts. Unplug one of them, or " \
             "forget the ear and set it up again."
TAKEN = "Another program uses the port of the ears. It is tried again."


class Heard(NamedTuple):
    """One wave from an extra ear."""
    ear: str                               # its letter
    at: float                              # CLOCK_MONOTONIC of the Pi
    number: int                            # who, as want() was told
    how: str                               # as pipe.Row.how: "t", "r", "d", "n"
    rssi: int
    agc: int
    fft: int
    rate: int
    iq: bytes
    router: int                            # the same moment on the access point's clock,
    #                                        microseconds; 0: the ear has not heard it yet


class Ear(NamedTuple):
    letter: str
    room: str
    state: str                             # "on", "starts", "silent", "updates", "never" (set up,
    #                                        not heard yet)
    say: str                               # the same in a sentence
    since: Optional[float]                 # in this state since then, CLOCK_MONOTONIC
    a_second: int                          # waves
    counts: Dict[int, float]               # number -> its waves a second, over the last minute
    rssi: Optional[int]                    # of its access point, dBm
    program: int                           # its version, 0: not known
    up: int                                # seconds since it began
    starts: int                            # how often it began since it was set up
    lost: int                              # waves that it had to leave out


class Net(NamedTuple):
    """Where the box is."""
    router: str                            # its hardware address, "" while the kernel has none
    iface: str
    lan: ipaddress.IPv4Network
    wifi: str = ""                         # what the Wi-Fi is called, "" over a cable


def around() -> Optional[Net]:
    """The box's own network, None while it is in none. Reads the kernel's files."""
    home, _why = home_.find()
    return Net(router()[1], home.iface, home.net) if home else None


def wifi_name() -> str:
    return next((link.ssid for link in known.links() if link.uplink), "")


class _Clock:
    """The ear's clock on that of the Pi."""

    def __init__(self) -> None:
        self._last: Optional[int] = None
        self._up = 0.0                     # seconds, as if the ear's clock never began again
        self._came = 0.0
        self._lags: Deque[Tuple[float, float]] = deque()

    def sent(self, made: int, at: float) -> None:
        """A packet that was sent at ``made`` has come."""
        on = o.before(made, self._last) / 1e6 if self._last is not None else 0.0
        if self._last is None or on < 0 or abs(at - self._came - on) > LAG_S:
            self._lags.clear()             # it jumps: nothing of before holds any more
        self._up, self._last, self._came = self._up + on, made, at
        lag = at - self._up
        while self._lags and self._lags[-1][1] >= lag:         # the least one stays in front
            self._lags.pop()
        self._lags.append((at, lag))
        while at - self._lags[0][0] > LAG_S:
            self._lags.popleft()

    def of(self, moment: int) -> float:
        """A moment of the ear's clock, near the last packet, on the Pi's."""
        return self._lags[0][1] + self._up + o.before(moment, self._last) / 1e6


class _Bucket:
    """So many a second, and so many at once."""

    def __init__(self, a_second: float, at_once: float) -> None:
        self._each, self._most, self._left, self._at = a_second, at_once, at_once, 0.0

    def take(self, at: float) -> bool:
        self._left = min(self._most, self._left + max(0.0, at - self._at) * self._each)
        self._at = at
        if self._left < 1:
            return False
        self._left -= 1
        return True


class _Offer:
    """A greeting that was answered: with the first word in this pair of numbers a talk begins."""

    def __init__(self, ours: int, state: o.State) -> None:
        self.ours, self.state, self.sent = ours, state, 0


class _Update:
    """A new program on its way to an ear."""

    def __init__(self, program: int, image: bytes, at: float) -> None:
        self.said = o.Update(program, len(image), o.PIECE_BYTES, hashlib.sha256(image).digest())
        self.image, self.began, self.moved = image, at, -1e9   # when it was last offered or asked
        self.given, self.whole = 0, None   # bytes that it has asked for; when it had them all


class _Talk:
    """One ear, and the talk with it."""

    def __init__(self, ear: book_.Ear, at: float) -> None:
        self.ear = ear
        self.offers: "OrderedDict[int, _Offer]" = OrderedDict()    # by the ear's number
        self.its = self.ours = 0
        self.count = self.sent = 0         # of the last packet in, and out
        self.to: Tuple[str, int] = ("", 0)
        self.at = -1e9                     # its last good packet
        self.state: Optional[o.State] = None
        self.clock = _Clock()
        self.waves = -1e9                  # when the last one came
        self.seconds: Deque[Tuple[int, Counter]] = deque()         # of the last minute
        self.due: Dict[str, float] = {}
        self.shown: Tuple[str, float] = ("", at)                   # its state, and since when
        self.began = at
        self.update: Optional[_Update] = None
        self.failed: Dict[int, float] = {}                         # program -> when it did not work
        self.byes = 0
        self.begins: Deque[Tuple[float, Tuple[str, int]]] = deque(maxlen=TALKS_MOST)  # when, whose
        self.room = _Bucket(1.5 * MOST, 3 * MOST)                  # for its waves
        self._from_it, self._from_anywhere = _Bucket(*FROM_IT), _Bucket(*FROM_ANYWHERE)

    @property
    def talks(self) -> bool:
        return self.ours != 0

    def may(self, sender: Tuple[str, int], at: float) -> bool:
        return (self._from_it if sender == self.to else self._from_anywhere).take(at)

    def is_due(self, what: str, at: float, every: float) -> bool:
        if at < self.due.get(what, -1e9):
            return False
        self.due[what] = at + every
        return True

    def twins(self, at: float) -> bool:
        """Do two boards speak with this key? Then the waves of two rooms would be one line.
        A single one that falls again and again has one address."""
        return len(self.begins) == TALKS_MOST and at - self.begins[0][0] < MINUTE and \
            len({whose for _at, whose in self.begins}) > 1

    def begin(self, its: int, offer: _Offer, at: float, sender: Tuple[str, int]) -> None:
        """The first word in a new pair of numbers. The old one is worth nothing from now on."""
        self.begins.append((at, sender))
        self.its, self.ours, self.sent, self.count = its, offer.ours, offer.sent, 0
        self.state, self.clock, self.due, self.byes = offer.state, _Clock(), {}, 0
        self.offers.pop(its, None)

    def end(self) -> None:
        self.its = self.ours = 0
        self.to = ("", 0)

    def count_wave(self, number: int, at: float) -> None:
        second = int(at)
        if not self.seconds or self.seconds[-1][0] != second:
            self.seconds.append((second, Counter()))
        self.seconds[-1][1][number] += 1
        self.waves = at

    def counts(self, at: float) -> Tuple[int, Dict[int, float]]:
        """(waves a second lately, each number's waves a second over the last minute)."""
        while self.seconds and self.seconds[0][0] < at - MINUTE:
            self.seconds.popleft()
        whole = [(s, c) for s, c in self.seconds if s < int(at)]
        lately = sum(sum(c.values()) for s, c in whole if s >= int(at) - 5)
        over = max(1.0, min(MINUTE, int(at) - whole[0][0])) if whole else 1.0
        all_: Counter = Counter()
        for _s, c in whole:
            all_ += c
        return round(lately / min(5.0, over)), {k: round(v / over, 2) for k, v in all_.items()}


class Outposts:
    """Begins by itself as soon as the book knows an ear. ``clock``: the time of day. The last
    three are for tests."""

    def __init__(self, config, mono: Callable[[], float] = time.monotonic,
                 clock: Callable[[], float] = time.time, *,
                 around: Callable[[], Optional[Net]] = around,
                 wifi: Callable[[], str] = wifi_name, port: int = o.PORT,
                 thread: bool = True) -> None:
        self._config, self._mono, self._clock = config, mono, clock
        self._around, self._wifi, self._port, self._threads = around, wifi, port, thread
        self._lock, self._looking = threading.RLock(), threading.RLock()
        self._notes: List[Callable[[], None]] = []             # what the book has to hear of
        self._talks: Dict[int, _Talk] = {}                     # by the ear's id
        self._mark: Any = ()                                   # of the book as it was read
        self._book = book_.Book()
        self._net: Optional[Net] = None
        self._next_look = -1e9
        self._who: Optional[Dict[int, Tuple[str, bool]]] = None
        self._beams: Dict[str, List[int]] = {}
        self._version = secrets.randbelow(1 << 31) + 1         # of the list, new with every one
        self._lists: "OrderedDict[int, Dict[int, str]]" = OrderedDict()   # version -> its numbers
        self._listed: Dict[int, Tuple[str, bool]] = {}         # what the newest one says ...
        self._numbers: Dict[str, int] = {}                     # ... and the other way round
        self._rows: Deque[Heard] = deque(maxlen=KEPT)
        self.dropped: Counter = Counter()                      # why -> packets
        self._second, self._seen = 0, 0                        # packets in this second
        self.trouble = ""                                      # why it cannot listen
        self._send: Callable[[bytes, Tuple[str, int]], None] = lambda *_: None
        self._thread: Optional[threading.Thread] = None
        self._end = False
        self._wake: Optional[Tuple[int, int]] = None
        self.look()

    # --- the radar's side -------------------------------------------------------------------
    @property
    def there(self) -> bool:
        """Is any ear known for this network?"""
        return any(not t.ear.gone for t in self._talks.values())

    def want(self, who: Optional[Mapping[int, Tuple[str, bool]]],
             beams: Mapping[str, Sequence[int]] = {}) -> None:
        """From now on listen to these: number -> (address, is it an own access point?). None:
        rest. ``beams``: for each ear's letter up to three numbers with as many waves as there
        are."""
        who = None if who is None else {
            int(n): (mac_key(mac), bool(point)) for n, (mac, point) in who.items()
            if 0 <= n <= 0xFFFF and mac_key(mac)}
        beams = {k: [int(n) for n in v][:o.BEAMS_MAX] for k, v in beams.items()}
        with self._lock:
            told = False
            if who != self._who:
                if who and who != self._listed:
                    self._version = self._version % 0xFFFFFFFE + 1
                    self._lists[self._version] = {n: x[0] for n, x in who.items()}
                    self._listed = who
                    self._numbers = {mac: n for n, (mac, _point) in who.items()}
                    while len(self._lists) > LISTS:
                        self._lists.popitem(last=False)
                if who is None:
                    self._rows.clear()
                told = bool(who) != bool(self._who)
                self._who = who
            for t in self._talks.values():
                if told or beams.get(t.ear.letter) != self._beams.get(t.ear.letter):
                    t.due.pop("rate", None)
            self._beams = beams
        self._stir()

    def take(self) -> List[Heard]:
        """What has come since the last time."""
        out = []
        while self._rows:
            try:
                out.append(self._rows.popleft())
            except IndexError:                                 # want(None) was quicker
                break
        return out

    def ears(self) -> List[Ear]:
        at = self._mono()
        with self._lock:
            return [self._told(t, at) for t in sorted(self._talks.values(),
                                                      key=lambda t: t.ear.letter)
                    if not t.ear.gone]

    def place(self, letter: str, room: str = "", id_: str = "") -> str:
        """The ear stands in another room now: by its name, or by its id. "" or why that could not be saved."""
        why = book_.place(self._config, letter, room, id_)
        self.look()
        return why

    def forget(self, letter: str) -> str:
        """It is no ear any more. It is told to forget the name and the password of the Wi-Fi, now
        or as soon as it is heard again: :meth:`leaving`."""
        why = book_.forget(self._config, letter, self._clock())
        self.look()
        return why

    def leaving(self) -> List[book_.Ear]:
        """The forgotten ones that were not told yet: these still hold the password."""
        return [e for e in self._book.gone if not e.told]

    # --- updates: outpost_kit.py decides, this only talks -------------------------------------
    def update(self, letter: str, program: int, image: bytes) -> bool:
        """Offer the ear a new program. False: it does not talk now, or has just refused it."""
        at = self._mono()
        with self._lock:
            t = next((t for t in self._talks.values() if t.ear.letter == letter
                      and not t.ear.gone), None)
            if t is None or not t.talks or at - t.at > SILENT_S or t.update is not None \
                    or t.state is None or t.state.program == program:
                return False
            t.update = _Update(program, image, at)
        self._stir()
        return True

    def refused(self, letter: str) -> Dict[int, float]:
        """Programs that did not work there -> when that was, CLOCK_MONOTONIC."""
        with self._lock:
            return next((dict(t.failed) for t in self._talks.values()
                         if t.ear.letter == letter), {})

    # --- the thread's life -------------------------------------------------------------------
    def look(self) -> None:
        """The book or the network may have changed: look at once."""
        self._next_look = -1e9
        self._look(self._mono())
        with self._lock:
            if self._threads and not self._end and self._thread is None and self._someone():
                self._wake = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
                self._thread = threading.Thread(target=self._loop, args=(self._wake,),
                                                name="radio-outposts", daemon=True)
                self._thread.start()
        self._stir()

    def stop(self) -> None:
        self._end = True
        self._stir()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(3)

    def _stir(self) -> None:
        with self._lock:
            try:
                if self._wake is not None:
                    os.write(self._wake[1], b"x")
            except OSError:                                    # full: it wakes anyway
                pass

    def _someone(self) -> bool:
        """Is there an ear anywhere, or one that still has to be told to forget?"""
        return bool(self._book.ears or any(not e.told for e in self._book.gone))

    def _look(self, at: float) -> None:
        """Which ears are here now? Files are read, so nobody waits for this but who asked."""
        with self._looking:
            if at < self._next_look:
                return
            self._next_look = at + AROUND_S
            mark = book_.mark(self._config)
            if mark != self._mark:
                self._mark, self._book = mark, book_.load(self._config)
            net, was = self._around() if self._someone() else None, self._net
            if net is not None and not net.router:             # the kernel forgets it now and then
                net = was if was is not None and was[1:3] == net[1:3] else None
            if net is not None and was is not None and net[:3] == was[:3]:
                net = was                                      # its name was asked for already
            elif net is not None and not any(e.network == net.router for e in self._all()):
                net = net._replace(wifi=self._wifi())          # another router, the same Wi-Fi?
            here = {} if net is None else {
                e.id: e for e in self._all() if e.network == net.router
                or net.wifi and e.wifi == net.wifi}
            with self._lock:
                if net is None or was is None or net[:3] != was[:3]:
                    self._talks.clear()                        # none of them goes on elsewhere
                self._net = net
                for id_ in [i for i in self._talks if i not in here]:
                    del self._talks[id_]
                for id_, ear in here.items():
                    if id_ in self._talks:
                        self._talks[id_].ear = ear
                    else:
                        self._talks[id_] = _Talk(ear, at)

    def _all(self) -> List[book_.Ear]:
        return [*self._book.ears, *self._book.gone]

    # --- the thread ---------------------------------------------------------------------------
    def _over(self, wake: Tuple[int, int]) -> None:
        """This thread ends. Whoever sets up the next ear from now on starts another one."""
        with self._lock:
            if self._wake is wake:
                self._send = lambda *_: None
                self._wake = self._thread = None
                for fd in wake:
                    os.close(fd)

    def _loop(self, wake: Tuple[int, int]) -> None:
        sock: Optional[socket.socket] = None
        bound: Any = None                                      # (interface, the ears) of the port
        again = -1e9
        try:
            while not self._end:
                try:
                    with self._lock:
                        if not self._someone():
                            self._over(wake)
                            break
                        net, ids = self._net, tuple(sorted(self._talks))
                    wanted = (net.iface, net.lan, ids) if net and ids else None
                    if wanted != bound and (wanted is None or self._mono() >= again):
                        sock, bound = self._port_for(sock, bound, wanted), wanted
                        if wanted and sock is None:
                            bound, again = None, self._mono() + AGAIN_S
                    self._turn(sock, wake[0])
                except Exception:                              # noqa: BLE001 - it must go on
                    log.exception("the extra ears of the radar")
                    if sock is not None:
                        sock.close()
                    sock, bound, again = None, None, self._mono() + AGAIN_S
                    time.sleep(TURN_S)
        finally:
            self._over(wake)
            if sock is not None:
                sock.close()

    def _port_for(self, sock: Optional[socket.socket], bound: Any, wanted: Any
                  ) -> Optional[socket.socket]:
        """The open port, None: there is nobody to listen to, or it cannot be opened."""
        if sock is not None and wanted and bound and wanted[:2] == bound[:2]:
            _only(sock, wanted[2])                             # other ears, the same port
            return sock
        if sock is not None:
            sock.close()
        self._send = lambda *_: None
        if not wanted:
            return None
        try:
            sock = listen(wanted[0], self._port, wanted[2])
        except OSError as error:
            self.trouble = TAKEN if error.errno == errno.EADDRINUSE else \
                f"The port of the ears cannot be opened: {error.strerror}."
            log.warning("extra ears: %s", self.trouble)
            return None
        self.trouble = ""

        def send(packet: bytes, to: Tuple[str, int]) -> None:
            try:
                sock.sendto(packet, to)
            except OSError:                                    # no way there just now
                pass
        self._send = send
        return sock

    def _turn(self, sock: Optional[socket.socket], wake: int) -> None:
        """Wait a moment, take what has come, and say what is due."""
        ready = select.select([wake] if sock is None else [sock, wake], [], [], TURN_S)[0]
        if wake in ready:
            try:
                os.read(wake, 4096)
            except OSError:
                pass
        now = self._mono()
        if int(now) != self._second:
            self._second, self._seen = int(now), 0
        while sock is not None and self._seen < LOOKED_AT:
            try:
                packet, sender = sock.recvfrom(o.PACKET_MAX + 1)
            except (BlockingIOError, InterruptedError):
                break
            self._seen += 1
            self.hear(packet, sender, self._mono())
        if self._seen >= LOOKED_AT:                            # the kernel throws the rest away
            time.sleep(TURN_S)
        self.tick(self._mono())

    # --- what an ear says ------------------------------------------------------------------------
    def hear(self, packet: bytes, sender: Tuple[str, int], at: float) -> None:
        with self._lock:
            why = self._hear(packet, sender, at)
            if why:
                self.dropped[why] += 1

    def _hear(self, packet: bytes, sender: Tuple[str, int], at: float) -> str:
        """"" or why it was dropped."""
        head = o.head_of(packet)
        if head is None:
            return "rubbish"
        t = self._talks.get(head.ear)
        if t is None:
            return "unknown"
        if self._net is None or ipaddress.ip_address(sender[0]) not in self._net.lan:
            return "from elsewhere"
        if not t.may(sender, at):
            return "too many"
        got = o.opened(t.ear.key, o.FROM_EAR, packet)
        if got is None:
            return "forged"
        try:
            said = o.read(head.kind, got[1])
        except ValueError:
            return "nonsense"
        if head.kind == o.HELLO:
            return self._hello(t, head, said, sender)
        if not (t.talks and (head.its, head.ours) == (t.its, t.ours)):
            offer = t.offers.get(head.its)
            if offer is None or offer.ours != head.ours or not head.ours:
                if t.is_due("who", at, 1.0):                   # it talks as if we knew each other
                    self._put(t, o.WHO, None, sender, o.Head(o.WHO, t.ear.id, head.its, 0, 1))
                return "old"
            t.begin(head.its, offer, at, sender)
            self._begun(t)
        if head.count <= t.count:
            return "old"
        t.count, t.to, t.at = head.count, sender, at
        if isinstance(said, o.State):
            self._state(t, said, at)
        elif isinstance(said, o.Waves):
            self._waves(t, said, at)
        elif isinstance(said, o.Give):
            self._give(t, said, at)
        else:
            return "nonsense"
        return ""

    def _hello(self, t: _Talk, head: o.Head, said: o.State, sender: Tuple[str, int]) -> str:
        """It wants to talk. That alone changes nothing: anybody can repeat what he has heard."""
        if head.ours:
            return "nonsense"
        offer = t.offers.get(head.its)
        if offer is None:
            offer = t.offers[head.its] = _Offer(secrets.randbelow(0xFFFFFFFF) + 1, said)
            while len(t.offers) > OFFERS:
                t.offers.popitem(last=False)
        offer.state = said
        offer.sent += 1
        self._put(t, o.WELCOME, None, sender,
                  o.Head(o.WELCOME, t.ear.id, head.its, offer.ours, offer.sent))
        return ""

    def _begun(self, t: _Talk) -> None:
        """A talk begins. The book hears of the first one, and of another router."""
        ear, net = t.ear, self._net.router if self._net else ""
        if ear.gone:
            if ear.told:                                       # it was plugged in once more
                self._notes.append(lambda: book_.told(self._config, ear.id, False))
        elif not ear.heard or ear.network != net:
            self._notes.append(lambda: book_.heard(self._config, ear.letter, self._clock(), net))

    def _write(self) -> None:
        """Into the book, on the thread and without holding anybody up."""
        while self._notes:
            try:
                self._notes.pop(0)()
            except book_.NotDone as why:
                log.warning("extra ears: %s", why)
            self._next_look = -1e9

    def _state(self, t: _Talk, said: o.State, at: float) -> None:
        t.state, u = said, t.update
        if u is None:
            return
        if said.program == u.said.program:
            log.info("the ear %s runs the program %d now", t.ear.letter, said.program)
            t.update = None
        elif u.whole is not None and at - said.up > u.whole:   # it has begun again since then
            if said.reason < len(o.REASONS) and o.REASONS[said.reason] == "power":
                u.given, u.whole = 0, None                     # it was unplugged: once more
            else:
                self._did_not_work(t, at)

    def _did_not_work(self, t: _Talk, at: float) -> None:
        program = t.update.said.program
        log.warning("the ear %s does not run the program %d", t.ear.letter, program)
        t.failed[program], t.update = at, None

    def _waves(self, t: _Talk, said: o.Waves, at: float) -> None:
        t.clock.sent(said.made, at)
        if self._who is None or t.ear.gone or t.twins(at):
            return
        by = self._lists.get(said.list, {})
        for w in said.waves:
            # By an older list the same number may have been somebody else's.
            number, when = self._numbers.get(by.get(w.number, "")), t.clock.of(w.at)
            if number not in self._who or not at - LATE_S < when <= at + .05 or not t.room.take(at):
                self.dropped["waves"] += 1
                continue
            self._rows.append(Heard(t.ear.letter, min(when, at), number, o.HOWS[w.how], w.rssi,
                                    w.agc, w.fft, w.rate, w.iq,
                                    o.by_router(said, w) if said.router else 0))
            t.count_wave(number, at)

    def _give(self, t: _Talk, said: o.Give, at: float) -> None:
        u = t.update
        if u is None or said.program != u.said.program:
            return
        u.moved = at
        for index in range(said.first, said.first + said.many):
            data = u.image[index * o.PIECE_BYTES:(index + 1) * o.PIECE_BYTES]
            if not data:
                break
            self._say(t, o.PIECE, o.Piece(said.program, index, data))
            u.given = max(u.given, index * o.PIECE_BYTES + len(data))
        if u.given >= u.said.size:
            u.whole = at

    # --- what an ear is told ----------------------------------------------------------------------
    def tick(self, at: float) -> None:
        self._write()
        self._look(at)
        with self._lock:
            for t in self._talks.values():
                if t.talks and at - t.at > OVER_S:
                    t.end()
                if t.talks:
                    self._tell(t, at)
                self._show(t, at)

    def _tell(self, t: _Talk, at: float) -> None:
        if t.ear.gone:
            self._bye(t, at)
            return
        on = bool(self._who)
        if t.is_due("rate", at, RATE_S):
            beams = [n for n in self._beams.get(t.ear.letter, ()) if n in (self._who or {})]
            self._say(t, o.RATE, o.Rate(on, MOST if on else 0, STEP_MS if on else 0,
                                        beams if on else []))
        if on and t.state is not None and t.state.list != self._version \
                and t.is_due("list", at, LIST_S):
            entries = [(n, o.POINT if point else o.DEVICE, bytes.fromhex(mac.replace(":", "")))
                       for n, (mac, point) in sorted(self._who.items())]
            parts = [entries[k:k + o.ENTRIES_MAX] for k in range(0, len(entries), o.ENTRIES_MAX)]
            for k, part in enumerate(parts):
                self._say(t, o.LIST, o.Listed(self._version, k, len(parts), part))
        u = t.update
        if u is None:
            return
        if at - u.began > GIVEN_UP_S:
            self._did_not_work(t, at)
        elif u.whole is None and at - u.moved > UPDATE_S:
            u.moved = at
            self._say(t, o.UPDATE, u.said)

    def _bye(self, t: _Talk, at: float) -> None:
        """It is told until it says nothing any more, which is all the answer that there is."""
        if at - t.at > SILENT_S:
            if t.byes and not t.ear.told:
                id_ = t.ear.id
                self._notes.append(lambda: book_.told(self._config, id_, True))
            t.end()
        elif t.is_due("bye", at, BYE_S):
            t.byes += 1
            self._say(t, o.FORGET, None)

    def _say(self, t: _Talk, kind: bytes, said: o.Said) -> None:
        t.sent += 1
        self._put(t, kind, said, t.to, o.Head(kind, t.ear.id, t.its, t.ours, t.sent))

    def _put(self, t: _Talk, kind: bytes, said: o.Said, to: Tuple[str, int], head: o.Head) -> None:
        self._send(o.seal(t.ear.key, o.FROM_BOX, head, o.body(said)), to)

    # --- how it is --------------------------------------------------------------------------------
    def _show(self, t: _Talk, at: float) -> str:
        """Its state now, and since when."""
        if t.twins(at):
            state = "silent"
        elif at - t.at <= SILENT_S:
            state = "updates" if t.update is not None and t.update.given else "on"
        elif not t.ear.heard:
            state = "never"
        elif t.shown[0] in ("", "starts") and at - t.began < STARTS_S and not self.trouble:
            state = "starts"
        else:
            state = "silent"
        if state != t.shown[0]:
            # An ear is silent since its last word, not since the moment when that was noticed.
            t.shown = state, t.at if state == "silent" and t.at > 0 else at
        return state

    def _told(self, t: _Talk, at: float) -> Ear:
        state, said = self._show(t, at), t.state
        waves, counts = t.counts(at)
        return Ear(t.ear.letter, t.ear.room, state, self._sentence(t, state, at), t.shown[1],
                   waves, counts, protocol.strength(said.rssi) if said else None,
                   said.program if said else 0, said.up if said else 0,
                   said.starts if said else 0, said.lost if said else 0)

    def _sentence(self, t: _Talk, state: str, at: float) -> str:
        if self.trouble:
            return self.trouble
        if t.twins(at):
            return TWO_BOARDS
        if state == "never":
            return "It is set up, but was not heard yet. Plug it into a charger in its room."
        if state == "starts":
            return "The box waits for its first word."
        if state == "silent":
            when = f"Nothing was heard of it for {lasted(at - t.shown[1])}." if t.at > 0 else \
                "It was not heard since the dashboard started."
            return f"{when} Look whether its charger has power, or put it closer to the router."
        if state == "updates":
            done = 100 * t.update.given // max(1, t.update.said.size)
            return f"It gets a new program, {done} % so far, and goes on measuring."
        if not self._who:
            return "It is connected. It measures while the radar is on."
        if at - max(t.waves, t.shown[1]) > DEAF_S:
            return "It is connected, but hears none of your devices there. Try another place."
        return "It measures."


def lasted(seconds: float) -> str:
    """"40 seconds", "3 minutes", "2 hours", "5 days"."""
    for size, one in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            n = int(seconds // size)
            return f"{n} {one}{'s' * (n != 1)}"
    n = max(1, int(seconds))
    return f"{n} second{'s' * (n != 1)}"


# --- the port -------------------------------------------------------------------------------
_LOAD_B, _LOAD_H, _LOAD_W, _EQUAL, _RETURN = 0x30, 0x28, 0x20, 0x15, 0x06      # classic BPF
_ATTACH_FILTER, _BIND_TO_DEVICE = 26, 25


def keep_filter(ids: Sequence[int]) -> List[Tuple[int, int, int, int]]:
    """Only what claims to come from one of these ears. Counted from the head of UDP, 8 bytes."""
    many = len(ids)
    return [(_LOAD_H, 0, 0, 8), (_EQUAL, 0, many + 3, int.from_bytes(o.MARK, "big")),
            (_LOAD_B, 0, 0, 10), (_EQUAL, 0, many + 1, o.LANGUAGE), (_LOAD_W, 0, 0, 12),
            *((_EQUAL, many - k, 0, struct.unpack(">I", struct.pack("<I", id_))[0])
              for k, id_ in enumerate(ids)),
            (_RETURN, 0, 0, 0), (_RETURN, 0, 0, 0xFFFF)]


def _only(sock: socket.socket, ids: Sequence[int]) -> None:
    program = keep_filter(ids)
    raw = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *x) for x in program))
    sock.setsockopt(socket.SOL_SOCKET, _ATTACH_FILTER,
                    struct.pack("HP", len(program), ctypes.addressof(raw)))


def listen(iface: str, port: int, ids: Sequence[int]) -> socket.socket:
    """The open port. It is bound to the interface, not to the address: so a broadcast arrives as
    well, which is how an ear finds a box that has got another address."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK
                         | socket.SOCK_CLOEXEC)
    try:
        sock.setsockopt(socket.SOL_SOCKET, _BIND_TO_DEVICE, iface.encode() + b"\0")
        _only(sock, ids)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
        sock.bind(("", port))
        return sock
    except BaseException:
        sock.close()
        raise


__all__ = ["Ear", "Heard", "Net", "Outposts", "TAKEN", "around", "keep_filter", "lasted",
           "listen"]
