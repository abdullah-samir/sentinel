# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An ear on 5 GHz: which channel a beacon names there, how long a quick or a joined frame was on
the air, and how much of a frame is taken over at all. All frames are invented."""
import struct
import subprocess

import pytest

from core import airodump, ear
from tests.radio import simboard as sim
from tests.radio.five_frames import ROUTER_5, beacon, data, radio
from tests.radio.test_air_ear import header
from tests.radio.test_base_pieces import _pcap, _Program


def heard(packet, octets=0, **more):
    return ear.frame(packet, 1.0, octets, nameless=True, **more)


# --------------------------------------------------------------------------- beacons
@pytest.mark.parametrize("channel", [36, 48, 52, 100, 149, 165])
@pytest.mark.parametrize("says", [True, False])
def test_a_beacon_names_its_channel_in_one_field_or_the_other(channel, says):
    f = heard(radio(channel, -71, rate=12) + beacon(channel=channel, says=says))
    assert (f.sender, f.dbm, f.channel, f.width, f.joined) == (ROUTER_5, -71, channel, 20, False)
    b = f.beacon
    assert (b.ssid, b.channel, b.width, b.number, b.clock_us, b.protected, b.moves_to) == (
        "Lab-WiFi", channel, 80, 77, 123_456, True, None)
    assert b.interval_s == pytest.approx(.1024)


def test_what_the_beacon_does_not_say_is_not_known():
    f = heard(radio(40, rate=12) + beacon(channel=40, n=False))
    assert f.beacon.channel is None and f.channel == 40 and f.beacon.width == 20
    assert heard(radio(40, rate=12) + beacon(channel=40)[:60]).beacon.channel is None    # cut off


@pytest.mark.parametrize("width", [20, 40, 80, 160])
def test_how_wide_the_network_is(width):
    assert heard(radio(44, rate=12) + beacon(channel=44, width=width)).beacon.width == width


def test_a_channel_of_the_other_band_is_a_lie():
    assert heard(radio(36, rate=12) + beacon(channel=6, says=True, width=20)).beacon.channel is None
    assert heard(radio(6, rate=2) + beacon(channel=36, says=True)).beacon.channel is None
    assert heard(radio(6, rate=2) + beacon(channel=7, says=True, width=20)).beacon.channel == 7


def test_a_router_that_moves_away_says_where_it_goes():
    assert heard(radio(100, rate=12) + beacon(channel=100, moves_to=36)).beacon.moves_to == 36
    assert heard(radio(100, rate=12) + beacon(channel=100, moves_to=99)).beacon.moves_to is None


def test_the_whole_beacon_fits_into_what_is_taken_over():
    whole = radio(36, rate=12, clock=5) + beacon(name=b"x" * 32, width=160)
    assert 160 < whole.index(b"\x3d\x16") < int(ear._BEACON_WHOLE)
    assert heard(whole[:int(ear._BEACON_WHOLE)]).beacon.channel == 36


def test_the_longest_header_leaves_room_for_the_addresses():
    longest = radio(36, ac=(80, 9, 2), number=1, clock=5)
    assert len(longest) + 26 > 64                      # so much was enough for the old stick
    f = heard((longest + data(sim.LAMP))[:int(ear._BRIEF)], 1500)
    assert (f.sender, f.receiver, f.width, f.joined) == (sim.LAMP, ROUTER_5, 80, True)


# --------------------------------------------------------------------------- what is kept
def test_of_a_frame_only_its_own_header_is_kept():
    secret = data(sim.LAMP, more=100)
    assert heard(radio(36, rate=12) + secret).head == secret[:24]
    whole = beacon()
    assert heard(radio(36, rate=12) + whole).head == whole[:38]
    answer = bytes((0xD4, 0, 0, 0)) + sim._raw(sim.LAMP)
    assert heard(radio(36, rate=48) + answer).head == answer
    assert heard(radio(36, rate=48, flags=0x50) + whole).head == b""       # damaged


# --------------------------------------------------------------------------- time on the air
@pytest.mark.parametrize("octets, speed, us, width", [
    (300, {"rate": 12}, 20 + 4 * -(-2422 // 24), 20),              # 6 Mbit/s
    (1500, {"n": (20, 7)}, 36 + 4 * -(-12022 // 260), 20),         # 65
    (1500, {"n": (40, 15)}, 40 + 4 * -(-12022 // 1080), 40),       # 270
    (1500, {"ac": (20, 8, 1)}, 40 + 4 * -(-12022 // 312), 20),     # 78
    (1500, {"ac": (80, 9, 1)}, 40 + 4 * -(-12022 // 1560), 80),    # 390
    (1500, {"ac": (80, 9, 1), "short": True}, 40 + 3.6 * 8, 80),   # 433
    (1500, {"ac": (80, 9, 2)}, 44 + 4 * -(-12022 // 3120), 80),    # 780
    (1500, {"ac": (160, 0, 1)}, 40 + 4 * -(-12022 // 234), 160),
    (1500, {"ax": (80, 11, 1)}, 36 + 7.2 + 13.6 * -(-12022 // 8166), 80),          # 600
    (1500, {"ax": (20, 0, 2)}, 36 + 2 * 7.2 + 13.6 * -(-12022 // 234), 20)])
def test_speeds_of_five_gigahertz(octets, speed, us, width):
    packet = radio(36, **speed)
    f = heard(packet + data(sim.LAMP), len(packet) + octets)
    assert f.air_us == pytest.approx(us) and f.width == width


def test_what_several_share_or_nobody_can_know_has_no_time():
    shared = bytearray(radio(36, ax=(80, 9, 1)))
    at = shared.index(struct.pack("<HH", 0x4020, 2))
    shared[at] |= 2
    f = heard(bytes(shared) + data(sim.LAMP), 1500)
    assert f.air_us is None and f.width is None and f.joined
    assert heard(radio(36, ac=(80, 9, 0)) + data(sim.LAMP), 1500).air_us is None
    assert heard(radio(36, ac=(80, 13, 1)) + data(sim.LAMP), 1500).air_us is None


def joined(frames, octets=1500):
    """The time of all these (header, sender), told one after the other."""
    joins = ear.Joins()
    return sum(heard(h + data(who), len(h) + octets, joins=joins).air_us for h, who in frames)


ONE = 40 + 4 * -(-12022 // 1560)
MORE = 8 * 1504 / 1560 * 4


def test_joined_frames_have_one_preamble():
    """Ten at 390 Mbit/s: with a preamble each it would be more than twice as much."""
    by_number = [(radio(36, ac=(80, 9, 1), number=7), sim.LAMP)] * 10
    assert joined(by_number) == pytest.approx(ONE + 9 * MORE)
    assert joined(by_number) < 10 * ONE / 1.8
    assert joined([(radio(36, ac=(80, 9, 1), number=n), sim.LAMP) for n in (7, 7, 8, 8)]) \
        == pytest.approx(2 * (ONE + MORE))


def test_without_a_number_the_clock_tells():
    def at(*clocks):
        return [(radio(36, ac=(80, 9, 1), clock=c), sim.LAMP) for c in clocks]
    assert joined(at(1000, 1000, 1000)) == pytest.approx(ONE + 2 * MORE)     # one for them all
    assert joined(at(1000, 1031, 1062)) == pytest.approx(ONE + 2 * MORE)     # one after the other
    assert joined(at(1000, 1130, 1260)) == pytest.approx(3 * ONE)            # an answer between
    assert joined([(h, who) for (h, _), who in zip(at(1000, 1000), (sim.LAMP, sim.CAMERA))]) \
        == pytest.approx(2 * ONE)


def test_without_both_rather_too_little_than_too_much():
    quick = radio(36, ac=(80, 9, 1))
    assert joined([(quick, sim.LAMP)] * 3) == pytest.approx(ONE + 2 * MORE)
    joins = ear.Joins()
    answer = radio(36, rate=48) + bytes((0xD4, 0, 0, 0)) + sim._raw(sim.LAMP) + bytes(4)
    times = [heard(p, len(quick) + 1500, joins=joins).air_us
             for p in (quick + data(sim.LAMP), answer, quick + data(sim.LAMP))]
    assert times[0] == times[2] == pytest.approx(ONE)


def test_the_stick_of_today_counts_as_before():
    """It never says what was joined, so each frame has its own preamble, as it always had."""
    joins, one = ear.Joins(), header(mcs=7) + sim._frame(0x08, sim.LAMP, sim.ROUTER, 5, 0)
    frames = [heard(one, len(header(mcs=7)) + 1536, joins=joins) for _ in range(3)]
    assert [f.air_us for f in frames] == [pytest.approx(36 + 4 * 48)] * 3
    assert not any(f.joined for f in frames) and frames[0].channel == 6


# --------------------------------------------------------------------------- the program
def test_everything_with_whole_beacons(tmp_path):
    file = tmp_path / "out"
    file.write_bytes(_pcap(radio(36, rate=12) + beacon(),
                           *[radio(36, ac=(80, 9, 1), number=3) + data(sim.LAMP)] * 2))
    got, asked = [], []

    def start(args, **more):
        asked.extend(args)
        return subprocess.Popen(["cat", str(file)], **more)
    with pytest.raises(RuntimeError, match="ended by itself"):
        ear.tap("wlan3", got.append, lambda: False, everything=True, beacons=True, start=start)
    assert "-f" not in asked and asked[asked.index("-s") + 1] == "512"
    assert got[0].beacon.channel == 36 and got[1].air_us > got[2].air_us
    assert all(isinstance(f, ear.Frame) and f.channel == 36 for f in got)


def test_airodump_takes_channels_of_both_bands():
    clock = [0.0]
    airodump.listen("wlan3", 2, [6, 36, 149], start=_Program, mono=lambda: clock[0],
                    sleep=lambda s: clock.__setitem__(0, clock[0] + s))
    asked = _Program.last.args
    assert asked[asked.index("-c") + 1] == "6,36,149"
    for wrong in ([], [0], [6, 99], [38], ["36"], [None]):
        with pytest.raises(ValueError):
            airodump.listen("wlan3", 2, wrong, start=_Program)


def test_nothing_that_comes_from_the_air_raises():
    whole = radio(36, ac=(80, 9, 1), number=1, clock=9) + beacon(moves_to=40, width=160)
    for cut in range(len(whole)):
        ear.frame(whole[:cut], 0.0, len(whole), nameless=True, joins=ear.Joins())
    for i in range(8, len(whole)):
        for value in (0, 1, 0x7F, 0xFF):
            odd = bytearray(whole)
            odd[i] = value
            ear.frame(bytes(odd), 0.0, len(whole), nameless=True, joins=ear.Joins())
