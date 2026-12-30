# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the standing ear for 5 GHz hears, in the lines that the parts know from the sensor board.

The board does this counting itself and sends lines over the cable. A USB stick hands over bare
frames, so it is done here, at the board's pace: who is there every 30 s, how often the access
points called every 10 s, how much was sent every 5 s, and the messages themselves when somebody
sends many disconnect messages. The parts get objects of ``core.radio.protocol`` and need no
second way to read them. The number of a line's ``uptime_ms`` is the box's own steady clock.

A stick with one antenna cannot read what a phone and a router send each other over two. It
reads the short messages around that, because those are slow: "may I send?" (RTS) and "I got
it" (block acknowledgement). So these count as signs of life, and a block acknowledgement shows
like encrypted data that the device is really connected.

Anybody can fill the air with invented addresses. The tables are small, what a device sent only
once or twice loses its place first, and the own access points and known devices always have one.
"""
from __future__ import annotations

from collections import OrderedDict, deque
from struct import unpack_from
from typing import Callable, Collection, Deque, Dict, FrozenSet, List, NamedTuple, Optional, Tuple

from core import bands, ear
from core.radio import protocol

ROSTER_S, BEACONS_S, COUNT_S, LIVE_S = 30.0, 10.0, 5.0, 0.1
FIRST_S = 10.0                             # the first list of who is there comes sooner
KEEP_S = 300.0                             # a row stays so long after its last sign of life
ROWS_MAX, YOUNG_MAX, YOUNG = 192, 64, 3    # devices; those with fewer frames than YOUNG are apart
POINTS_MAX, LISTED = 96, 32                # access points in memory, and in one line
READ_S, READ_OWN_S = 1.0, 0.05             # how often the beacon of a stranger is read whole,
#                                            and one of an own access point: it may move away
READS = 60                                 # ... and so many of them in a second at most
SILENT_S = 60.0                            # an access point stays in the line so long at 0
BURST = 10                                 # disconnect messages of one sender in a second
PROOF_S, PROOF_AFTER = 10.0, 1.5           # between two proofs; from the burst until its proof
KICKS_MAX, CALLS_MAX = 64, 60              # frames of a proof
KICKS_QUARTER = 10                         # of them in a quarter of a second
BUDGET = 500                               # frames in a quarter of a second that are read; of
#                                            more than that the rest is only counted
JUMP_US = 500_000                          # the clock of an access point went elsewhere
_BEACON, _ANSWER = 0x80, 0x50
_KICKS = (0xA0, 0xC0)                      # disassociation, deauthentication
_RTS, _ASK, _GOT, _POLL = 0xB4, 0x84, 0x94, 0xA4       # short messages that name their sender
_NOBODY = bytes(6)
_HEAD = 38                                 # of a message that proves something: no contents


def words_of(raw: bytes) -> str:
    return raw.hex(":").upper()


class _Row:
    """One address that sent something, or to which an access point did."""
    __slots__ = ("last", "ap", "dbm", "frames", "data", "to", "probes", "total", "bssid")

    def __init__(self) -> None:
        self.last = 0.0
        self.ap = False
        self.dbm: Optional[float] = None
        self.frames = self.data = self.to = self.probes = self.total = 0
        self.bssid = b""

    def spoke(self, at: float, dbm: Optional[int]) -> None:
        self.last = at
        self.frames += 1
        self.total += 1
        if dbm is not None:
            self.dbm = dbm if self.dbm is None else self.dbm + (dbm - self.dbm) / 8


class _Point:
    """One access point."""
    __slots__ = ("said", "read_at", "last", "heard", "dbm", "number", "clock", "at", "jumps")

    def __init__(self) -> None:
        self.said: Optional[ear.Beacon] = None
        self.read_at = self.last = self.at = -1e9
        self.heard = self.jumps = 0
        self.dbm: Optional[float] = None
        self.number = self.clock = 0


class Move(NamedTuple):
    """An own access point says that it goes to another channel."""
    bssid: str
    channel: int
    at: float


class Lines:
    """``say(line, at)`` gets every line, with the steady time it speaks of. All of it runs on
    the thread that reads the stick."""

    def __init__(self, say: Callable[[protocol.Line, float], None]) -> None:
        self._say = say
        self.own: FrozenSet[bytes] = frozenset()       # the own access points
        self.known: FrozenSet[bytes] = frozenset()     # devices of the address book, and the box
        self.fast = False                              # does somebody watch?
        self.wanted = False                            # somebody asks for a proof
        self.channel: Optional[int] = None
        self.frames = 0                                # since the start, never set back
        self.own_at = -1e9                             # when an own access point was heard last
        self.move: Optional[Move] = None
        self._proofs = 0
        self._taken = self._managed = 0                # in this quarter of a second
        self._taken_at = -1e9
        self._offset: Optional[float] = None           # steady seconds minus the kernel's time
        self.begin(None, 0.0)

    # --- where it listens ---------------------------------------------------------
    def begin(self, channel: Optional[int], at: float) -> None:
        """From now on it is on this channel. Who was heard elsewhere is not here."""
        self.channel, self.move, self.own_at, self._from = channel, None, -1e9, at
        self._rows: Dict[bytes, _Row] = {}
        self._young: "OrderedDict[bytes, _Row]" = OrderedDict()
        self._points: Dict[bytes, _Point] = {}
        self._no_room: set = set()                     # devices, and access points
        self._no_place: set = set()
        self._reads, self._reads_at = 0, at
        self._kicks: Deque[Tuple[float, Optional[int], bytes]] = deque(maxlen=KICKS_MAX)
        self._calls: Deque[Tuple[float, Optional[int], bytes]] = deque(maxlen=CALLS_MAX)
        self._second: Dict[bytes, int] = {}            # sender -> disconnect messages ...
        self._second_at = self._quarter_at = at        # ... since then
        self._quarter = 0
        self._proof_due: Optional[float] = None
        self._proof_at = -1e9
        self._due = {"roster": at + FIRST_S, "beacons": at + BEACONS_S, "count": at + COUNT_S}
        self._zero(at)
        self._live_zero(at)

    def _zero(self, at: float) -> None:
        self._count_at = at
        self._mgmt = self._data = self._ctrl = self._bytes = self._beacons = 0
        self._retry = self._deauth = self._disassoc = self._auth = self._assoc = 0
        self._rts = self._cts = self._nav = self._nav_max = 0

    def _live_zero(self, at: float) -> None:
        self._live_at, self._live = at, [0, 0, 0, 0, 0]     # mgmt, data, ctrl, bytes, kicks

    # --- every frame -----------------------------------------------------------------
    def take(self, packet: bytes, now: float, size: int, stamp: float) -> None:
        """One frame as the stick gave it (``core.ear.tap``, ``raw``)."""
        if now - self._taken_at >= 0.25:
            self._taken, self._managed, self._taken_at = 0, 0, now
        self._taken += 1
        if self._taken > BUDGET and self._only_counted(packet, size):
            return
        seen = ear.glance(packet, size)
        if seen is None:
            return
        start, dbm, octets = seen
        at = self.when(now, stamp)
        if at < self._from:                            # still from the channel before
            return
        kind = packet[start]
        self.frames += 1
        self._bytes += octets
        live = self._live
        live[3] += octets
        if packet[start + 1] & 0x08:
            self._retry += 1
        group = kind & 0x0C
        if group == 0x08:
            self._data += 1
            live[1] += 1
            if len(packet) >= start + 24:
                self._sent_data(packet, start, kind, at, dbm)
        elif group == 0x04:
            self._ctrl += 1
            live[2] += 1
            self._short(packet, start, kind, at, dbm)
        elif not group:
            self._mgmt += 1
            live[0] += 1
            if len(packet) >= start + 24:
                self._managing(packet, start, kind, at, dbm)

    def _only_counted(self, packet: bytes, size: int) -> bool:
        """A big download has tens of thousands of frames a second, and reading them all would take
        a whole core. Who calls or disconnects is still read, unless even that is a flood."""
        start = packet[2] if len(packet) > 2 else 0
        if len(packet) <= start:
            return True
        group = packet[start] & 0x0C
        if not group:
            self._managed += 1
            if self._managed <= BUDGET:
                return False
        self.frames += 1
        self._bytes += size - start
        self._live[3] += size - start
        if group == 0x08:
            self._data += 1
            self._live[1] += 1
        elif group:
            self._ctrl += 1
            self._live[2] += 1
        else:
            self._mgmt += 1
            self._live[0] += 1
        return True

    def when(self, now: float, stamp: float) -> float:
        """The kernel's time of the frame on the steady clock. It arrives here later, never
        earlier, so the smallest difference is the right one. The time of day can be set."""
        off = now - stamp
        if self._offset is None or not -0.2 < off - self._offset < 2.0:
            self._offset = off
        self._offset = min(off, self._offset + 1e-7)
        return stamp + self._offset

    def _row(self, mac: bytes) -> Optional[_Row]:
        """The place of this address, None when there is none for it."""
        row = self._rows.get(mac)
        if row is not None:
            return row
        young = self._young
        row = young.get(mac)
        if row is not None:
            if row.total >= YOUNG and len(self._rows) < ROWS_MAX:
                del young[mac]
                self._rows[mac] = row
            return row
        if mac[0] & 1 or mac == _NOBODY:
            return None
        row = _Row()
        if mac in self.own or mac in self.known:
            self._rows[mac] = row
            return row
        young[mac] = row
        if len(young) > YOUNG_MAX:
            gone, _ = young.popitem(last=False)
            if len(self._no_room) < 1000:
                self._no_room.add(gone)
        return row

    def _spoke(self, mac: bytes, at: float, dbm: Optional[int]) -> Optional[_Row]:
        row = self._row(mac)
        if row is not None:
            row.spoke(at, dbm)
        return row

    def _told(self, mac: bytes, by: bytes, at: float) -> None:
        """An access point sent something to this device."""
        row = self._row(mac)
        if row is not None and not row.ap:
            row.last, row.to, row.total = at, row.to + 1, row.total + 1
            row.bssid = by

    def _sent_data(self, packet: bytes, start: int, kind: int, at: float,
                   dbm: Optional[int]) -> None:
        how = packet[start + 1]
        to, sender = packet[start + 4:start + 10], packet[start + 10:start + 16]
        row = self._spoke(sender, at, dbm)
        if row is None:
            return
        way = how & 3
        if way == 1:                                   # a device to its access point
            row.bssid = to
            if how & 0x40 and not kind & 0x40:         # encrypted, and not an empty one
                row.data += 1
        elif way == 2:                                 # an access point to its device
            row.ap = True
            if not to[0] & 1:
                self._told(to, sender, at)

    def _short(self, packet: bytes, start: int, kind: int, at: float,
               dbm: Optional[int]) -> None:
        lasts = unpack_from("<H", packet, start + 2)[0]
        if kind == 0xC4 or kind == _RTS:
            if kind == _RTS:
                self._rts += 1
            else:
                self._cts += 1
            if lasts < 32768:                          # else it is no time
                self._nav += lasts
                self._nav_max = max(self._nav_max, lasts)
        if kind not in (_RTS, _ASK, _GOT, _POLL) or len(packet) < start + 16:
            return
        to, sender = packet[start + 4:start + 10], packet[start + 10:start + 16]
        if sender[0] & 1:                              # 802.11ac hides the width in this bit
            sender = bytes((sender[0] & 0xFE,)) + sender[1:]
        row = self._spoke(sender, at, dbm)
        if row is None:
            return
        if to in self._points:
            row.bssid = to
            row.data += kind in (_ASK, _GOT)
        elif sender in self._points:
            row.ap = True
            self._told(to, sender, at)

    def _managing(self, packet: bytes, start: int, kind: int, at: float,
                  dbm: Optional[int]) -> None:
        sender = packet[start + 10:start + 16]
        if kind == _BEACON:
            self._beacons += 1
            self._point(sender, packet, start, at, dbm)
            return
        if kind == _ANSWER:                            # to who looks for networks: no guest
            row = self._spoke(sender, at, dbm)
            if row is not None:
                row.ap = True
            return
        to, bssid = packet[start + 4:start + 10], packet[start + 16:start + 22]
        if kind in _KICKS:
            self._kick(sender, packet[start:start + _HEAD], kind, at, dbm)
        elif kind == 0xB0:
            self._auth += 1
        elif kind in (0x00, 0x20):
            self._assoc += 1
        row = self._spoke(sender, at, dbm)
        if row is None:
            return
        if kind == 0x40:
            row.probes += 1
        elif sender == bssid:
            row.ap = True
            if kind not in _KICKS and not to[0] & 1:   # those are for who is gone already
                self._told(to, sender, at)
        elif to == bssid:
            row.bssid = bssid

    # --- access points ------------------------------------------------------------------
    def _point(self, bssid: bytes, packet: bytes, start: int, at: float,
               dbm: Optional[int]) -> None:
        p, own = self._points.get(bssid), bssid in self.own
        if p is None:
            if bssid[0] & 1 or bssid == _NOBODY:
                return
            if not self._place(own, at):
                if len(self._no_place) < 1000:
                    self._no_place.add(bssid)
                return
            p = self._points[bssid] = _Point()
        row = self._spoke(bssid, at, dbm)
        if row is not None:
            row.ap = True
        p.last, p.heard = at, p.heard + 1
        if dbm is not None:
            p.dbm = dbm if p.dbm is None else p.dbm + (dbm - p.dbm) / 8
        if len(packet) >= start + 36:
            number, clock = unpack_from("<HQ", packet, start + 22)
            if p.clock and abs((clock - p.clock) - (at - p.at) * 1e6) > JUMP_US:
                p.jumps += 1
            p.number, p.clock, p.at = number >> 4, clock, at
        if own:
            self.own_at = at
            self._calls.append((at, dbm, packet[start:start + _HEAD]))
        elif bssid in self._second:
            self._calls.append((at, dbm, packet[start:start + _HEAD]))
        if at - p.read_at < (READ_OWN_S if own else READ_S) or not own and not self._may_read(at):
            return
        p.read_at = at
        said = ear.beacon_of(packet, start, self.channel)
        if said is None:
            return
        p.said = said
        if own and said.moves_to and said.moves_to != self.channel:
            self.move = Move(words_of(bssid), said.moves_to, at)

    def _place(self, own: bool, at: float) -> bool:
        """Is there a place for one more? Who was silent for a minute makes room."""
        if own or len(self._points) < POINTS_MAX:
            return True
        if not self._may_read(at):                     # a flood: do not look through all each time
            return False
        gone = [b for b, p in self._points.items() if at - p.last > SILENT_S and b not in self.own]
        for b in gone:
            del self._points[b]
        return bool(gone)

    def _may_read(self, at: float) -> bool:
        if at - self._reads_at >= 1.0:
            self._reads, self._reads_at = 0, at
        self._reads += 1
        return self._reads <= READS

    # --- disconnect messages ----------------------------------------------------------------
    def _kick(self, sender: bytes, head: bytes, kind: int, at: float,
              dbm: Optional[int]) -> None:
        if kind == 0xC0:
            self._deauth += 1
        else:
            self._disassoc += 1
        self._live[4] += 1
        if at - self._second_at >= 1.0:
            self._second, self._second_at = {}, at
        if at - self._quarter_at >= 0.25:
            self._quarter, self._quarter_at = 0, at
        n = self._second.get(sender, 0) + 1
        if n > 1 or len(self._second) < 200:           # each may name another sender
            self._second[sender] = n
        self._quarter += 1
        if self._quarter <= KICKS_QUARTER:
            self._kicks.append((at, dbm, head))
        if (n >= BURST or sum(self._second.values()) >= 2 * BURST) and self._proof_due is None:
            self._proof_due = max(at + PROOF_AFTER, self._proof_at + PROOF_S)

    def _prove(self, at: float) -> None:
        self._proof_due, self._proof_at = None, at
        rows = sorted((*self._calls, *self._kicks), key=lambda r: r[0])
        self._kicks.clear()
        self._proofs += 1
        self._say(protocol.Proof(self._proofs, 0, 1, "burst", int(at * 1000), tuple(
            (when, dbm, protocol.DLT_RAW, head) for when, dbm, head in rows)), at)

    # --- the lines --------------------------------------------------------------------------
    def turn(self, at: float) -> None:
        """Several times a second: say what is due."""
        due = self._due
        if self.fast and at - self._live_at >= LIVE_S:
            ms = max(1, round(1000 * (at - self._live_at)))
            self._say(protocol.Live(ms, *self._live, uptime_ms=int(at * 1000)), at)
            self._live_zero(at)
        elif not self.fast and at - self._live_at >= 1.0:
            self._live_zero(at)
        if at >= due["count"]:
            due["count"] = at + COUNT_S
            self._say(self._counted(at), at)
            self._zero(at)
        if at >= due["beacons"]:
            due["beacons"] = at + BEACONS_S
            self._say(self._called(at), at)
        if at >= due["roster"]:
            due["roster"] = at + ROSTER_S
            self._say(self._who(at), at)
        if self.wanted and at - self._proof_at >= PROOF_S:
            self.wanted, self._proof_due = False, at
        if self._proof_due is not None and at >= self._proof_due:
            self._prove(at)

    def _counted(self, at: float) -> protocol.Count:
        return protocol.Count(
            max(1, round(1000 * (at - self._count_at))), self.channel, self._mgmt, self._data,
            self._ctrl, self._bytes, self._beacons, self._retry, self._deauth, self._disassoc,
            self._auth, self._assoc, self._rts, self._cts, round(self._nav / 1000),
            self._nav_max, int(at * 1000))

    def _called(self, at: float) -> protocol.Beacons:
        rows, listed = [], sorted(
            ((b, p) for b, p in self._points.items() if at - p.last <= SILENT_S),
            key=lambda r: (r[0] not in self.own, -(r[1].dbm or -127)))
        for bssid, p in listed[:LISTED]:
            said = p.said
            rows.append(protocol.Beacon(
                words_of(bssid), said.ssid if said else "", _dbm(p.dbm), p.heard, None,
                round(said.interval_s / 0.001024) if said else 100, p.number, p.clock or None,
                int(p.at * 1000) if p.clock else None, p.jumps))
        for p in self._points.values():
            p.heard = p.jumps = 0
        more, self._no_place = max(0, len(listed) - LISTED) + len(self._no_place), set()
        return protocol.Beacons(tuple(rows), self.channel, int(at * 1000), more)

    def _who(self, at: float) -> protocol.Roster:
        rows: List[protocol.Station] = []
        for table in (self._rows, self._young):
            for mac in [m for m, r in table.items() if at - r.last > KEEP_S]:
                del table[mac]
            for mac, r in table.items():
                p = self._points.get(mac)
                said = p.said if p else None
                rows.append(protocol.Station(
                    words_of(mac), r.ap, _dbm(r.dbm), said.channel or self.channel if said else
                    self.channel, words_of(r.bssid) if r.bssid and not r.ap else "",
                    said.ssid if said else "", not said.protected if said else None, r.frames,
                    r.data, r.to, max(0, int(at - r.last)), r.probes))
                r.frames = r.data = r.to = r.probes = 0
        more = len(self._no_room)
        self._no_room = set()
        return protocol.Roster(tuple(rows), 0, 1, int(at * 1000), more)


def _dbm(value: Optional[float]) -> Optional[int]:
    return None if value is None else round(value)


def raw_macs(macs: Collection[str]) -> FrozenSet[bytes]:
    """Addresses as text -> as they stand in a frame. What is no address is left out."""
    out = set()
    for mac in macs:
        if protocol.address(mac) == mac:
            out.add(bytes.fromhex(mac.replace(":", "")))
    return frozenset(out)


__all__ = ["Lines", "Move", "raw_macs"]
