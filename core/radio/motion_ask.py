# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: one small ping after the other, round all devices.

A device whose waves are to be measured has to send something. A program for each of them, as in
``asking.py``, would be dozens of programs that all fire at the same moment. Here one thread sends
one ping after the other, each to the device whose turn it is, in the order of their directions.
Every quarter of a second the next one is *in the beam* and is asked at that very moment, so the
beam in the picture is true.

It begins with 45 pings a second for all together. :class:`Pace` lets that grow up to 200 while
nobody suffers, and halves it at the first sign that somebody does: answers that come later, answers
that stay away, a board that loses frames. A device that becomes slow or silent gets fewer than
the others.

It ends by itself: a plan that nobody renews is over after three seconds, and the thread ends with
the program. The kernel lets every user send such pings (``net.ipv4.ping_group_range``); where it
does not, ``broken`` says so and the caller asks the router alone with ``asking.py``.
"""
from __future__ import annotations

import logging
import math
import random
import select
import socket
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Collection, Deque, Dict, List, Optional, Sequence, Tuple

from core.radio.motion_more import Seen, is_late

log = logging.getLogger("sentinel.radio")

BEGIN, MOST, LEAST = 45, 200, 10           # pings a second, for everybody together
ONE_MAX = 20                               # ... for one device
BEAM_MAX = 90                              # ... for one that is to be seen closely for a while
EARLY_S = .04                              # so much too early or too late a ping may be, by chance
HOLDS_S = 3.0                              # a plan that nobody renews
BEAM_S = .25                               # so long the beam stays at one device
LATE_S = 1.0                               # no answer after so long: it stays away
LOOKS = 2.0                                # a second, to addresses of which nobody knows a thing
TOLD_MAX = 2000                            # answers that are remembered for :meth:`Asker.told`

# The pace.
EACH_S, MORE, REST_S = 5.0, 15, 30.0       # judged so often; so much more; a rest after a cut
AGAIN_S = 300.0                            # so long it stays below the pace that was too much
SLOWER, SLACK_MS = 1.5, 4.0                # times the usual answer, and so many ms at least
AWAY, SURE = .02, 50                       # share of answers that may stay away, of so many
USUAL_S = 20.0                             # the first seconds say how quick an answer is here
SILENT = .5                                # a device that answers less than that is silent
_ECHO, _REPLY = 8, 0
_STAMP, _TIME = 35, struct.Struct("@ll")   # SO_TIMESTAMPNS: when the kernel got a packet

Wish = Tuple[str, str, float]              # key, address, pings a second
Answer = Tuple[str, float, float]          # key, when it was asked, when its answer came


def packet(number: int) -> bytes:
    """An echo request with 8 bytes. The kernel fills in the checksum and the number of the
    sender."""
    return struct.pack("!BBHHH", _ECHO, 0, 0, 0, number & 0xFFFF) + b"sentinel"


@dataclass
class _Row:
    key: str
    ip: str
    rate: float
    due: float
    late: float = 0.0                      # seconds by which the next one comes off its time
    less: float = 1.0                      # its own part of the rate: a silent one gets less
    judged: float = 0.0
    last: Deque[Optional[float]] = field(default_factory=lambda: deque(maxlen=60))    # ms, None:
    usual: Optional[float] = None          # how quick it is here, ms                   no answer
    since: Optional[float] = None          # the first question after its last answer

    @property
    def away(self) -> float:
        """The share of the last twenty that it has not answered."""
        last = list(self.last)[-20:]
        return sum(ms is None for ms in last) / len(last) if last else 0.0

    def middle(self) -> Optional[float]:
        good = sorted(ms for ms in self.last if ms is not None)
        return good[len(good) // 2] if len(good) >= 5 else None

    def learn(self) -> None:
        """What is usual follows quickly when it answers quicker, and slowly when it answers
        later: a phone that dozes needs a tenth of a second now and then, and nobody suffers."""
        now = self.middle()
        if now is not None:
            old = now if self.usual is None else self.usual
            self.usual = old + (.3 if now < old else .02) * (now - old)

    def lost(self) -> int:
        """So many of its last forty answers stayed away."""
        return sum(ms is None for ms in list(self.last)[-40:])

    def badly(self) -> Optional[bool]:
        """Did it answer its last ten late, or three of them not at all? None: not known yet."""
        last = list(self.last)[-10:]
        good = sorted(ms for ms in last if ms is not None)
        if len(last) < 10 or self.usual is None:
            return None
        if len(good) < 8:
            return True
        now = good[len(good) // 2]
        return now > self.usual + SLACK_MS and is_late(Seen(now / max(1.0, self.usual),
                                                            usual=self.usual))

    def slow(self) -> Optional[float]:
        """How many times slower it answers than usual. None: not known."""
        now = self.middle()
        if now is None or self.usual is None:
            return None
        return 1.0 if now <= self.usual + SLACK_MS else now / max(1.0, self.usual)


class Round:
    """Whose turn is it? No clock and no network of its own, so that it can be tested."""

    def __init__(self, chance: Callable[[], float] = random.random) -> None:
        self._chance = chance
        self.rows: Dict[str, _Row] = {}
        self.until = 0.0
        self.beam = ""                     # who is asked now
        self.sent = self.away = 0
        self._next, self._turned = 0.0, -BEAM_S
        self._all = 1 / BEGIN              # seconds between two pings
        self._open: Dict[int, Tuple[str, float]] = {}      # number -> who, when
        self.told: Deque[Answer] = deque(maxlen=TOLD_MAX)
        self._looks: Deque[str] = deque()
        self._look = 0.0

    def plan(self, wishes: Sequence[Wish], mono: float, pace: float = BEGIN) -> None:
        """From now on these, in this order (round the picture). Who was there keeps his turn."""
        rows: Dict[str, _Row] = {}
        for i, (key, ip, rate) in enumerate(wishes):
            rate = min(rate, BEAM_MAX)
            if rate <= 0:
                continue
            old = self.rows.get(key)
            if old is not None and old.ip == ip:
                old.due, old.rate = min(old.due, mono + 1 / (rate * old.less)), rate
                rows[key] = old
            else:
                rows[key] = _Row(key, ip, rate, mono + i / pace)
        self.rows, self.until, self._all = rows, mono + HOLDS_S, 1 / max(1.0, pace)

    def look(self, ips: Sequence[str]) -> None:
        """Ask these once each, slowly: is anybody there?"""
        self._looks = deque(ips)

    def keep(self, may_ask: Callable[[str], bool]) -> None:
        self._looks = deque(ip for ip in self._looks if may_ask(ip))

    @property
    def looking(self) -> int:
        return len(self._looks)

    def turn(self, mono: float) -> Optional[Tuple[str, str]]:
        """``(key, address)`` of who gets a ping now, None: nobody yet."""
        if mono >= self.until or mono < self._next:
            return None
        self._late(mono)
        if self._looks and mono >= self._look:
            self._look = mono + 1 / LOOKS
            self._sent(mono)
            return "", self._looks.popleft()
        row = self._in_beam(mono)
        if row is None:
            due = [r for r in self.rows.values() if r.due + r.late <= mono]
            if not due:
                return None
            row = min(due, key=lambda r: r.due)
            row.due = max(row.due + 1 / (row.rate * row.less), mono - row.late + .5 / row.rate)
            # A lamp hums with the mains. Asked at even times, that looks like something slow; at
            # uneven ones it is noise. And when two devices were always asked in the same order,
            # the receipts of the second would seem to belong to the first (signals/whose.py).
            row.late = (2 * self._chance() - 1) * min(EARLY_S, .3 / row.rate)
        self._sent(mono)
        return row.key, row.ip

    def _sent(self, mono: float) -> None:
        self._next = max(self._next + self._all, mono + .8 * self._all)

    def _in_beam(self, mono: float) -> Optional[_Row]:
        """The beam goes on to the next one, who is asked at once."""
        if mono < self._turned + BEAM_S or not self.rows:
            return None
        keys = list(self.rows)
        at = keys.index(self.beam) + 1 if self.beam in self.rows else 0
        self.beam, self._turned = keys[at % len(keys)], mono
        row = self.rows[self.beam]
        row.due = max(row.due, mono + .5 / row.rate)
        return row

    def wait(self, mono: float) -> float:
        """Seconds until the next ping, at most a twentieth."""
        due = min((r.due + r.late for r in self.rows.values()), default=mono + 1)
        return max(0.0, min(.05, max(due, self._next) - mono))

    # --- what became of them ---------------------------------------------------------
    def asked(self, number: int, key: str, mono: float) -> None:
        if key:
            self._open[number] = key, mono
            row = self.rows.get(key)
            if row is not None and row.since is None:
                row.since = mono

    def answered(self, number: int, ip: str, mono: float) -> None:
        key, at = self._open.get(number, ("", 0.0))
        row = self.rows.get(key)
        if row is not None and row.ip == ip:
            del self._open[number]
            row.last.append(1000 * (mono - at))
            row.since = None
            self.told.append((key, at, mono))
            self.sent += 1

    def _late(self, mono: float) -> None:
        for number in [n for n, (_, at) in self._open.items() if mono - at > LATE_S]:
            row = self.rows.get(self._open.pop(number)[0])
            if row is None:
                continue
            row.last.append(None)
            # Who is asleep or gone says nothing about whether the air is full.
            if row.away <= SILENT:
                self.sent, self.away = self.sent + 1, self.away + 1

    def spare(self, mono: float) -> None:
        """Who has become slow or silent gets fewer, who is well again as many as the others."""
        for row in self.rows.values():
            if mono - row.judged < EACH_S or len(row.last) < 5:
                continue
            row.judged, slow = mono, row.slow()
            row.learn()
            if row.away > SILENT or slow is not None and slow > 2 * SLOWER:
                row.less = max(.05, row.less / 2)
            elif row.less < 1:
                row.less = min(1.0, row.less * 1.5)

    def seen(self, mono: float) -> Dict[str, Seen]:
        """How each device answers now, for ``motion_more``."""
        return {k: Seen(r.slow(), r.lost(), mono - r.since if r.since is not None else 0.0,
                        0.0, r.usual, r.rate * r.less)
                for k, r in self.rows.items()}

    def suffers(self, but: Collection[str] = ()) -> bool:
        """Does at least every second one answer badly now? Those in ``but`` are not counted: they
        are asked more than others. Who is asleep or gone says nothing."""
        all_ = [b for k, r in self.rows.items() if k not in but and r.away <= SILENT
                and (b := r.badly()) is not None]
        return len(all_) >= 3 and 2 * sum(all_) >= len(all_)

    def slower(self) -> float:
        """How many times slower the one in the middle answers than usual."""
        all_ = sorted(s for s in (r.slow() for r in self.rows.values() if r.away <= SILENT)
                      if s is not None)
        return all_[(len(all_) - 1) // 2] if all_ else 1.0


class Pace:
    """How many pings a second for everybody? More while nobody suffers, half at the first sign.
    No clock of its own."""

    def __init__(self) -> None:
        self.now = float(BEGIN)
        self.why = ""                      # of the last cut
        self._due: Optional[float] = None
        self._ceiling, self._until = float(MOST), 0.0

    def again(self) -> None:
        """After a pause, or in another network: how quick an answer is here has to be learned
        anew, and that only a gentle round can tell. What was too much is still remembered."""
        self.now, self._due = min(self.now, float(BEGIN)), None

    def judge(self, mono: float, sent: int, away: int, slower: float, harm: str = "",
              wanted: float = MOST) -> bool:
        """``sent`` and ``away`` since the last True; ``harm``: what else suffers; ``wanted``: so
        many are really planned, and a pace that nobody has used proves nothing. True when the
        numbers have been used and begin again."""
        if self._due is None:
            self._due = mono + USUAL_S
        chance = 2 * math.sqrt(AWAY * sent)        # so many more can stay away by chance
        why = harm or ("away" if sent >= SURE and away > AWAY * sent + chance else
                       "slow" if slower > SLOWER else "")
        if why and (harm or mono >= self._due - USUAL_S + EACH_S):
            self._ceiling, self._until = max(LEAST, .8 * self.now), mono + AGAIN_S
            self.now, self.why = max(float(LEAST), self.now / 2), why
            self._due = mono + REST_S
            return True
        if mono < self._due:
            return False
        self._due = mono + EACH_S
        if sent < SURE:                    # too few answers to say that nobody suffers
            return False
        top = self._ceiling if mono < self._until else MOST
        most = max(float(BEGIN), wanted + MORE)
        self.now = min(most, max(self.now, min(top, self.now + MORE)))
        return True


class Asker:
    """The round with a thread and a socket. ``plan`` again at least every second."""

    def __init__(self, mono: Callable[[], float] = time.monotonic) -> None:
        self._mono, self._lock = mono, threading.Lock()
        self._round, self.pace = Round(), Pace()
        self._thread: Optional[threading.Thread] = None
        self.broken = ""                   # why no ping can be sent

    def plan(self, wishes: Sequence[Wish], harm: str = "") -> None:
        """``harm``: somebody else suffers from it, in one word."""
        with self._lock:
            now, r = self._mono(), self._round
            if wishes:
                r.spare(now)
                if self.pace.judge(now, r.sent, r.away, r.slower(), harm,
                                   sum(rate for _, _, rate in wishes)):
                    r.sent = r.away = 0
            else:
                self.pace.again()
                r.sent = r.away = 0
            r.plan(wishes, now, self.pace.now)
            run = bool(r.rows) and not self.broken and (
                self._thread is None or not self._thread.is_alive())
            if run:
                self._thread = threading.Thread(target=self._loop, name="radio-round",
                                                daemon=True)
        if run:
            self._thread.start()

    def look(self, ips: Sequence[str]) -> None:
        with self._lock:
            self._round.look(ips)

    def keep(self, may_ask: Callable[[str], bool]) -> None:
        """Of those that are still to be looked for only these."""
        with self._lock:
            self._round.keep(may_ask)

    @property
    def looking(self) -> int:
        with self._lock:
            return self._round.looking

    def end(self) -> None:
        self.look(())
        self.plan(())

    @property
    def busy(self) -> bool:
        with self._lock:
            return not self.broken and bool(self._round.rows) \
                and self._mono() < self._round.until

    @property
    def beam(self) -> str:
        """Who is being asked now."""
        with self._lock:
            return self._round.beam if self._round.rows else ""

    def answers(self, key: str) -> Optional[float]:
        """The share of its last pings that this device has answered. None: not asked."""
        with self._lock:
            row = self._round.rows.get(key)
            return None if row is None or not row.last else 1 - row.away

    def seen(self) -> Dict[str, Seen]:
        with self._lock:
            return self._round.seen(self._mono())

    def suffers(self, but: Collection[str] = ()) -> bool:
        with self._lock:
            return self._round.suffers(but)

    def rates(self) -> Dict[str, float]:
        """Who is asked, and how many times a second."""
        with self._lock:
            return {k: r.rate * r.less for k, r in self._round.rows.items()}

    def usual(self) -> Dict[str, Optional[float]]:
        """After how many milliseconds each of them usually answers; None: not known yet."""
        with self._lock:
            return {k: r.usual for k, r in self._round.rows.items()}

    def told(self) -> List[Answer]:
        """Every answer since the last call. Between the question and the answer the device has
        confirmed the question to its access point: that is how ``signals/whose.py`` finds out
        whose receipts are whose."""
        with self._lock:
            out = list(self._round.told)
            self._round.told.clear()
        return out

    # --- the thread ---------------------------------------------------------------------
    def _loop(self) -> None:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as line:
                line.setblocking(False)
                try:
                    line.setsockopt(socket.SOL_SOCKET, _STAMP, 1)
                except OSError:            # then the moment at which this thread gets it
                    pass
                number = 0
                while self._turn(line, number):
                    number = (number + 1) & 0xFFFF
        except OSError as e:
            self.broken = f"The box cannot send pings: {e.strerror or e}."
            log.warning("movement radar: %s", self.broken)

    def _turn(self, line: socket.socket, number: int) -> bool:
        with self._lock:
            now = self._mono()
            if not self._round.rows or now >= self._round.until:
                return False
            who, wait = self._round.turn(now), self._round.wait(now)
        if who is not None:
            try:
                line.sendto(packet(number), (who[1], 0))
                with self._lock:
                    self._round.asked(number, who[0], now)
            except OSError:                # the network is gone for a moment, or its queue full
                pass
        self._hear(line, wait)
        return True

    def _hear(self, line: socket.socket, wait: float) -> None:
        """Take the answers that come until the next ping."""
        end = self._mono() + wait
        while True:
            left = max(0.0, end - self._mono())
            if not select.select([line], [], [], left)[0]:
                return
            try:
                data, extra, _flags, (ip, _port) = line.recvmsg(256, 64)
            except OSError:
                return
            if len(data) >= 8 and data[0] == _REPLY:
                now = self._mono() - _waited(extra, time.time())
                with self._lock:
                    self._round.answered(struct.unpack_from("!H", data, 6)[0], ip, now)


def _waited(extra: Sequence[Tuple[int, int, bytes]], now: float) -> float:
    """So many seconds ago the kernel got this packet. This thread may have had to wait for the
    others of its program."""
    for level, kind, data in extra:
        if level == socket.SOL_SOCKET and kind == _STAMP and len(data) >= _TIME.size:
            whole, part = _TIME.unpack_from(data)
            late = now - whole - part / 1e9
            return late if 0 < late < LATE_S else 0.0
    return 0.0


__all__ = ["Answer", "Asker", "BEGIN", "MOST", "ONE_MAX", "Pace", "Round", "Wish"]
