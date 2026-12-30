# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""From the bare frames of a stick for 5 GHz to the lines that the parts know from the board."""
from __future__ import annotations

import struct

import pytest

from core import deauth
from core.radio import far_lines as fl, protocol
from core.radio.beacons import Meter
from core.radio.presence import Presence
from tests.radio import simboard as sim
from tests.radio.five_frames import ROUTER_5, beacon, data, radio

ELSE = "02:00:00:00:77:01"                 # an access point of somebody else
WALL = 1_800_000_000.0                     # the kernel's clock at the steady second 0


class Heard:
    """An ear on channel 36, a clock that the test turns, and the lines it said."""

    def __init__(self, own=(ROUTER_5,), known=(), channel=36) -> None:
        self.said, self.at = [], 100.0
        self.lines = fl.Lines(lambda line, at: self.said.append(line))
        self.lines.own, self.lines.known = fl.raw_macs(own), fl.raw_macs(known)
        self.lines.begin(channel, self.at)

    def take(self, frame: bytes, dbm: int = -60, late: float = .02, channel: int = 36,
             size: int = 0, **how) -> None:
        packet = radio(channel, dbm, **(how or {"rate": 12})) + frame
        self.lines.take(packet, self.at + late, size or len(packet), WALL + self.at)

    def run(self, seconds: float, *each, step: float = .1024) -> "Heard":
        """Let time pass; ``each()`` before every step."""
        end = self.at + seconds
        while self.at < end - 1e-9:
            for one in each:
                one()
            self.at += step
            self.lines.turn(self.at)
        return self

    def calls(self, bssid=ROUTER_5, dbm=-60, name=b"Lab-WiFi", **more):
        """An access point calls: a beacon with the right number and clock for this moment."""
        n = [0]

        def one() -> None:
            n[0] += 1
            self.take(beacon(bssid, 36, name, number=n[0] % 4096,
                             clock=round(self.at * 1e6), **more), dbm)
        return one

    def last(self, kind):
        return next(line for line in reversed(self.said) if isinstance(line, kind))

    def row(self, mac):
        return next(s for s in self.last(protocol.Roster).stations if s.mac == mac)


def way(frame: bytes, how: int) -> bytes:
    """Set the second byte: 1 to the access point, 2 from it, 0x40 encrypted, 8 once more."""
    return frame[:1] + bytes((how,)) + frame[2:]


def short(kind: int, to: str, sender: str = "", lasts: int = 100, width: bool = False) -> bytes:
    """RTS, CTS and the like: without a third address."""
    raw = sim._raw(sender) if sender else b""
    if width:                              # 802.11ac hides the width in the first bit
        raw = bytes((raw[0] | 1,)) + raw[1:]
    return struct.pack("<BBH", kind, 0, lasts) + sim._raw(to) + raw


# --------------------------------------------------------------------------- who is there
def test_a_device_that_sends_encrypted_data_is_connected():
    h = Heard()
    h.run(12, h.calls(), lambda: h.take(way(data(sim.PHONE), 0x41), -55, ac=(80, 7, 1)))
    phone, router = h.row(sim.PHONE), h.row(ROUTER_5)
    assert (phone.ap, phone.rssi, phone.channel, phone.bssid) == (False, -55, 36, ROUTER_5)
    assert phone.frames > 90 and phone.data == phone.frames and phone.ago == 0
    assert (router.ap, router.ssid, router.open, router.channel, router.bssid) == (
        True, "Lab-WiFi", False, 36, "")
    seen = Presence()
    seen.feed(h.last(protocol.Roster), 112.0)
    assert seen.seen[sim.PHONE].connected and not seen.seen[ROUTER_5].connected


def test_data_that_one_antenna_cannot_read_shows_in_the_short_messages_around_it():
    """The device asks for the channel and acknowledges a block. That is proof enough."""
    h = Heard()
    h.run(12, h.calls(), lambda: h.take(short(0xB4, ROUTER_5, sim.PHONE, width=True), -52))
    assert h.row(sim.PHONE).frames > 90 and h.row(sim.PHONE).data == 0
    assert h.row(sim.PHONE).bssid == ROUTER_5
    h.run(30, h.calls(), lambda: h.take(short(0x94, ROUTER_5, sim.PHONE), -52))
    assert h.row(sim.PHONE).data > 90


def test_who_only_knocks_is_not_connected():
    h = Heard()
    h.run(12, h.calls(), lambda: h.take(sim._frame(0xB0, sim.STRANGER, ROUTER_5, 1, 6)[:16]
                                        + sim._raw(ROUTER_5) + bytes(8)))
    row = h.row(sim.STRANGER)
    assert row.bssid == ROUTER_5 and row.frames and row.data == 0
    count = h.last(protocol.Count)
    assert count.auth > 40 and count.assoc == 0


def test_of_a_quiet_device_the_access_points_side_is_heard():
    h = Heard()
    h.run(12, h.calls(), lambda: h.take(way(data(ROUTER_5, sim.LAMP), 0x42)))
    lamp = h.row(sim.LAMP)
    assert lamp.to > 90 and lamp.frames == 0 and lamp.rssi is None and lamp.bssid == ROUTER_5


def test_a_disconnect_message_or_an_answer_to_a_search_makes_nobody_present():
    h = Heard()
    h.run(12, h.calls(), lambda: h.take(sim._frame(0xC0, ROUTER_5, sim.LAMP, 1, 2)),
          lambda: h.take(b"\x50" + beacon()[1:4] + sim._raw(sim.PHONE) + beacon()[10:]))
    assert not {sim.LAMP, sim.PHONE} & {s.mac for s in h.last(protocol.Roster).stations}


def test_everybody_and_nobody_are_no_devices():
    h = Heard()
    h.run(12, h.calls(), lambda: h.take(way(data(ROUTER_5, sim.EVERYBODY), 0x42)),
          lambda: h.take(way(data("00:00:00:00:00:00"), 0x41)),
          lambda: h.take(way(data("03:00:00:00:00:01"), 0x41)))
    assert {s.mac for s in h.last(protocol.Roster).stations} == {ROUTER_5}


def test_a_row_stays_five_minutes_without_a_sign_of_life():
    h = Heard()
    h.run(1, h.calls(), lambda: h.take(way(data(sim.PHONE), 0x41)))
    h.run(60, h.calls())
    assert h.row(sim.PHONE).frames == 0 and 35 <= h.row(sim.PHONE).ago <= 61
    h.run(300, h.calls())
    assert sim.PHONE not in {s.mac for s in h.last(protocol.Roster).stations}


# --------------------------------------------------------------------------- the calls
def test_the_share_of_the_calls_comes_out_right():
    h, turns, call = Heard(), [0], None
    call = h.calls()

    def three_of_four() -> None:
        turns[0] += 1
        if turns[0] % 4:
            call()
    h.run(41, three_of_four)
    meter, share = Meter(), []
    for line in h.said:
        if isinstance(line, protocol.Beacons):
            share += [t.share for t in meter.feed(line).values()]
    assert len(share) == 3 and all(.72 < s < .78 for s in share)
    point = h.last(protocol.Beacons).points[0]
    assert (point.bssid, point.ssid, point.rssi, point.interval) == (ROUTER_5, "Lab-WiFi", -60, 100)
    assert point.jumps == 0 and abs(point.clock_us / 1e6 - point.at_ms / 1000) < .05


def test_an_access_point_that_falls_silent_stays_in_the_line_for_a_minute():
    h = Heard()
    h.run(11, h.calls())
    h.run(20)
    assert [(p.bssid, p.heard) for p in h.last(protocol.Beacons).points] == [(ROUTER_5, 0)]
    h.run(60)
    assert h.last(protocol.Beacons).points == ()


def test_two_clocks_under_one_address_are_counted():
    h = Heard()
    h.run(11, h.calls(), lambda: h.take(
        beacon(ROUTER_5, number=9, clock=round(h.at * 1e6) + 90_000_000)))
    assert h.last(protocol.Beacons).points[0].jumps > 100


def test_an_own_access_point_that_moves_says_where_to():
    h = Heard()
    h.run(2, h.calls(ELSE, moves_to=149))
    assert h.lines.move is None, "where somebody else goes is not our business"
    h.run(1, h.calls(moves_to=149))
    assert (h.lines.move.bssid, h.lines.move.channel) == (ROUTER_5, 149)


# --------------------------------------------------------------------------- the sums
def test_what_was_sent_is_counted_every_five_seconds():
    h = Heard()
    h.run(5.2, h.calls(), lambda: h.take(way(data(sim.PHONE), 0x49), size=1500),
          lambda: h.take(short(0xB4, ROUTER_5, sim.PHONE, 300)),
          lambda: h.take(short(0xC4, sim.PHONE, lasts=40000)))
    c = h.last(protocol.Count)
    assert 5000 <= c.ms <= 5200 and c.channel == 36
    assert c.beacon == c.mgmt == c.data == c.retry == c.rts == c.cts == c.ctrl / 2
    assert c.nav_max == 300 and c.nav_ms == round(c.rts * .3)
    assert c.bytes > c.data * 1400 and c.temp is None


def test_while_somebody_watches_it_counts_ten_times_a_second():
    h = Heard()
    h.run(3, h.calls())
    assert not any(isinstance(line, protocol.Live) for line in h.said)
    h.lines.fast = True
    h.run(3, h.calls())
    live = [line for line in h.said if isinstance(line, protocol.Live)]
    assert 25 <= len(live) <= 31 and all(100 <= line.ms <= 1100 for line in live)
    assert sum(line.mgmt for line in live) >= 28


# --------------------------------------------------------------------------- disconnect messages
def forged(h, to=sim.EVERYBODY, a_step=2, number=3000):
    n = [number]

    def one() -> None:
        for _ in range(a_step):
            n[0] += 1
            h.take(sim._frame(0xC0, ROUTER_5, to, n[0] % 4096, 2), -80)
    return one


def test_a_burst_brings_the_messages_themselves_and_they_can_be_judged():
    h = Heard()
    h.run(20, h.calls())
    assert not any(isinstance(line, protocol.Proof) for line in h.said)
    h.run(4, h.calls(), forged(h))
    proof = h.last(protocol.Proof)
    assert (proof.part, proof.of, proof.why) == (0, 1, "burst") and len(proof.rows) <= 124
    assert all(dlt == protocol.DLT_RAW and len(raw) <= 38 for _, _, dlt, raw in proof.rows)
    verdict = deauth.judge(proof.rows, {})[ROUTER_5]
    assert verdict.verdict == deauth.FORGED


def test_what_the_access_point_sends_itself_is_its_own():
    h = Heard()
    n = [0]

    def own() -> None:
        for kind, frame in ((0x80, beacon(ROUTER_5, 36, clock=round(h.at * 1e6))),
                            (0xC0, sim._frame(0xC0, ROUTER_5, sim.PHONE, 0, 2)),
                            (0xC0, sim._frame(0xC0, ROUTER_5, sim.PHONE, 0, 2))):
            n[0] += 1
            h.take(frame[:22] + struct.pack("<H", (n[0] % 4096) << 4) + frame[24:])
    h.run(6, own)
    assert deauth.judge(h.last(protocol.Proof).rows, {})[ROUTER_5].verdict == deauth.OWN


def test_a_few_disconnect_messages_are_no_burst_and_a_long_one_is_told_every_ten_seconds():
    h = Heard()
    h.run(20, h.calls(), forged(h, a_step=0))
    h.run(5, lambda: h.at % 1 < .1024 and forged(h, a_step=4)())
    assert not any(isinstance(line, protocol.Proof) for line in h.said)
    h.run(60, h.calls(), forged(h, a_step=20))
    assert 5 <= sum(isinstance(line, protocol.Proof) for line in h.said) <= 7


# --------------------------------------------------------------------------- somebody floods the air
def test_in_a_flood_of_invented_addresses_the_own_ones_keep_their_place():
    h = Heard(known=(sim.LAMP,))
    n = [0]

    def flood() -> None:
        for _ in range(150):
            n[0] += 1
            mac = "02:%02X:%02X:%02X:00:01" % (n[0] >> 16 & 255, n[0] >> 8 & 255, n[0] & 255)
            h.take(way(data(mac), 0x41))
    h.run(5, h.calls(), lambda: h.take(way(data(sim.PHONE), 0x41)))
    h.run(6, h.calls(), flood)
    h.run(30, h.calls(), flood, lambda: h.at > 139 and h.take(way(data(sim.LAMP), 0x41)))
    roster = h.last(protocol.Roster)
    macs = {s.mac for s in roster.stations}
    assert {ROUTER_5, sim.LAMP, sim.PHONE} <= macs
    assert len(macs) <= fl.ROWS_MAX + fl.YOUNG_MAX + 2 and roster.more == 1000


def test_in_a_flood_of_invented_access_points_the_own_one_is_still_counted():
    h = Heard()
    n = [0]

    def flood() -> None:
        for _ in range(60):
            n[0] += 1
            h.take(beacon("02:00:%02X:%02X:00:01" % (n[0] >> 8 & 255, n[0] & 255), 36, b"Lab-WiFi"))
    h.run(21, h.calls(), flood)
    line = h.last(protocol.Beacons)
    assert line.points[0].bssid == ROUTER_5 and line.points[0].heard > 90
    assert len(line.points) == fl.LISTED and line.more > 900


def test_of_a_big_download_most_is_only_counted_and_the_calls_are_still_read():
    h = Heard()
    h.run(.3, h.calls())
    frame = way(data(sim.PHONE), 0x41)
    before = h.lines.frames
    h.run(5.2, h.calls(), lambda: [h.take(frame, size=1500, ac=(80, 9, 1)) for _ in range(1000)])
    assert h.lines.frames - before >= 50_000
    c = h.last(protocol.Count)
    assert c.data >= 45_000 and c.bytes > c.data * 1400 and c.beacon == c.mgmt >= 45


@pytest.mark.parametrize("packet", [
    b"", b"\0\0\x08", bytes(8), b"\0\0\xff\xff" + bytes(4), radio(36), radio(36) + b"\x80",
    radio(36) + b"\x80" * 12, radio(36) + bytes(40)[:24], radio(36) + beacon()[:30],
    radio(36, flags=0x50) + beacon(), b"\x01" * 60, radio(36)[:9] + b"\xff" * 30])
def test_damaged_frames_do_no_harm(packet):
    h = Heard()
    for _ in range(3):
        h.lines.take(packet, 1.0, len(packet), WALL)
        h.lines._taken = h.lines._managed = 10 ** 6
    h.run(31)
    assert {s.mac for s in h.last(protocol.Roster).stations} <= {ROUTER_5}


def test_another_channel_is_a_new_beginning():
    h = Heard()
    h.run(12, h.calls(), lambda: h.take(way(data(sim.PHONE), 0x41)))
    h.lines.begin(149, h.at)
    h.run(12)
    assert h.last(protocol.Roster).stations == () and h.last(protocol.Beacons).points == ()
    assert h.last(protocol.Count).channel == 149


def test_when_the_time_of_day_is_set_the_frames_still_come_now():
    h = Heard()
    h.run(3, h.calls())
    global WALL
    old, WALL = WALL, WALL + 5000
    try:
        h.run(3, h.calls())
        assert abs(h.lines.own_at - h.at) < .5
    finally:
        WALL = old
