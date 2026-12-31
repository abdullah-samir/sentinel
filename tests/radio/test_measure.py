# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The radar's second ear (core/radio/measure.py): what the Pi's own Wi-Fi chip measures becomes the
waves that the signal chain works with. First with frames that a real chip has measured."""
from __future__ import annotations

import json
import socket
import struct
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest

from core.config import Config
from core.radio import measure
from core.radio.measure import Ear, Measurer, fills, middle_of, own_piece, wave
from core.radio.signals import front, rows
from core.state import get_interface_registry
from tests.radio import simmeasure as sim

HERE = Path(__file__).resolve().parents[1] / "fixtures/radio/measure"
CHIP = "02:00:00:00:00:01"


def recorded():
    """The packets of the recording, from the IP header on, with their times."""
    raw, at, out = (HERE / "bcm43455c0-60-frames.pcap").read_bytes(), 24, []
    while at < len(raw):
        s, us, length, _ = struct.unpack_from("<4I", raw, at)
        out.append((s + us / 1e6, raw[at + 30:at + 16 + length]))
        at += 16 + length
    return out


# --- frames of a real chip --------------------------------------------------------------------
def test_the_frames_of_a_real_chip_come_out_as_others_read_them():
    """The helper takes the packet apart, the reader cuts the own channel out of it. What comes out
    has to be what the authors of the recording read (their table of expected values)."""
    m, piece = sim.load(), own_piece(36, 80)
    expected, compared = np.load(HERE / "own-piece.npy"), 0
    for (_, packet), theirs in zip(recorded(), expected):
        dbm, how, first, sender, numbers = m.measurement(packet, 0xe02a, 256)
        assert (dbm in (-58, -59), how, first) == (True, 1, 0x94)
        assert ":".join(f"{x:02x}" for x in sender) == CHIP
        ours = rows.waves([wave(numbers, piece)])[0]
        if not np.any(theirs):
            continue                                   # they leave out the longer packets
        strong = np.max(np.abs(np.r_[theirs.real, theirs.imag]))
        assert np.max(np.abs(ours * strong / 127 - theirs)) <= .71 * strong / 127 + 1e-3
        compared += 1
    assert compared == 52


def test_the_recorded_frames_fit_one_picture_of_a_room():
    """The chain's own first steps on them: once phase and delay are taken out, what is left of
    60 frames in half a second is as small as the noise of an ordinary board, or smaller."""
    m, piece = sim.load(), own_piece(36, 80)
    y = rows.waves([wave(m.measurement(p, 0xe02a, 256)[4], piece) for _, p in recorded()])
    y /= np.sqrt(np.mean(np.abs(y) ** 2, axis=1))[:, None]
    still = front.picture(y, np.ones(len(y)))
    assert np.median(front.misfit(front.fit(y, still), still)) < .004           # 24 dB below it


# --- which carriers -------------------------------------------------------------------------------
@pytest.mark.parametrize("channel, width, middle", [
    (36, 80, 42), (48, 80, 42), (52, 80, 58), (64, 80, 58), (100, 80, 106), (144, 80, 138),
    (149, 80, 155), (161, 80, 155), (36, 40, 38), (40, 40, 38), (44, 40, 46), (161, 40, 159),
    (165, 20, 165), (36, 20, 36)])
def test_the_middle_of_a_wide_channel(channel, width, middle):
    assert middle_of(channel, width) == middle
    helper = sim.load().spec(channel, width)
    assert helper is None or helper & 0xff == middle


@pytest.mark.parametrize("channel, width, first", [
    (36, 80, -122), (40, 80, -58), (44, 80, 6), (48, 80, 70), (36, 40, -58), (40, 40, 6),
    (36, 20, -26)])
def test_the_own_channel_is_cut_out_of_the_wide_one(channel, width, first):
    many = round(width / .3125)
    carriers = [k if k < many // 2 else k - many for k in range(many)]      # the chip's order
    numbers = struct.pack(f"<{2 * many}h", *[x for k in carriers for x in (100 + k + 128, 0)])
    got = rows.waves([wave(numbers, own_piece(channel, width))])[0].real
    want = np.array([100 + k + 128 for k in range(first, first + 53) if k != first + 26])
    assert np.allclose(got, want * 127 / want.max(), atol=.51)


def test_real_and_imaginary_part_are_not_mixed_up():
    numbers = struct.pack("<128h", *[1000, -500] * 64)
    assert np.allclose(rows.waves([wave(numbers, own_piece(36, 20))])[0], 127 - 64j, atol=.6)
    assert wave(bytes(256), own_piece(36, 20)) is None                      # nothing there
    assert wave(b"\0\x80" * 128, own_piece(36, 20)) is not None             # the largest number


# --- how wide -------------------------------------------------------------------------------------
def frame(channel, width, filled, weaker=6, empty=27):
    """A frame that fills so many MHz around the own channel: what else it fills is by some dB weaker
    than the own part. In what is empty there is only what leaks. As much as on the real chip."""
    r, many = np.random.default_rng(channel + filled), round(width / .3125)
    at, own = np.arange(many) - many // 2, (channel - middle_of(channel, width)) * 5 / .3125
    power = np.full(many, 10 ** (-empty / 10))
    for piece in range(width // 20):
        middle = -many // 2 + 32 + 64 * piece
        mine = int(own - (-many // 2 + 32)) // 64
        if piece == mine or filled == 80 or filled == 40 and piece == mine ^ 1:
            power[np.abs(at - middle) <= 26] = 1 if piece == mine else 10 ** (-weaker / 10)
    way = np.sqrt(power / 2) * (r.normal(size=many) + 1j * r.normal(size=many)) * 900
    way = np.fft.ifftshift(way)                                # the chip begins in the middle
    return np.stack([way.real, way.imag], 1).round().astype("<i2").tobytes()


@pytest.mark.parametrize("filled", [20, 40, 80])
@pytest.mark.parametrize("channel, width", [
    (36, 80), (40, 80), (44, 80), (48, 80), (149, 80), (161, 80), (36, 40), (40, 40), (36, 20)])
def test_how_wide_a_frame_was_shows_in_the_frame(channel, width, filled):
    if filled <= width:
        assert fills(frame(channel, width, filled), channel) == filled


def test_the_receipts_of_the_recording_were_40_mhz_wide():
    m = sim.load()
    assert {fills(m.measurement(p, 0xe02a, 256)[4], 36) for _, p in recorded()} == {40}


# --- the conversation -------------------------------------------------------------------------------
class Clock:
    """The real one, which the test can put forward."""

    def __init__(self):
        self.at = 0.0

    def __call__(self):
        return time.monotonic() + self.at


class Helper:
    """Root's helper as the reader sees it: a socket, and what the test makes it say."""

    def __init__(self, tmp_path):
        self.path = str(tmp_path / "s")
        self.door = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.door.bind(self.path)
        self.door.listen(4)
        self.door.settimeout(5)

    def answer(self):
        self.line, _ = self.door.accept()
        self.line.settimeout(5)
        return json.loads(self.line.recv(200))

    def say(self, **what):
        body = json.dumps(what).encode()
        self.line.sendall(struct.pack("<cH", b"J", len(body)) + body)

    def measured(self, sender=sim.LAMP, first=0x88, how=3, dbm=-60, many=256, numbers=None):
        numbers = numbers or struct.pack(f"<{2 * many}h", *range(1, 2 * many + 1))
        body = struct.pack("<dbBB6s", time.monotonic(), dbm, how, first, sender) + numbers
        self.line.sendall(struct.pack("<cH", b"M", len(body)) + body)

    def close(self):
        self.line.close()


@pytest.fixture
def helper(tmp_path):
    h = Helper(tmp_path)
    yield h
    h.door.close()


@pytest.fixture
def ear(helper, monkeypatch):
    monkeypatch.setattr(measure, "AGAIN_S", (.02, .05, 30.0))
    one = Measurer(path=helper.path)
    yield one
    one.want(None)


def until(there, seconds=5.0):
    end = time.monotonic() + seconds
    while not (got := there()) and time.monotonic() < end:
        time.sleep(.005)
    return got


def test_it_measures(helper, ear):
    assert ear.ear == Ear("off")
    ear.want(36)
    assert ear.ear.state == "starts"
    assert helper.answer() == {"channel": 36}
    helper.say(ready=True, channel=36, width=80, took=6.1)
    assert until(lambda: ear.ear.state == "on") and ear.ear.width == 80
    for _ in range(6):
        helper.measured()
    helper.say(seen=6, lost=0)
    assert until(lambda: ear.ear.a_second == 6)
    got = ear.take()
    assert len(got) == 2 and ear.take() == []                  # the first four prove its address
    assert (got[0].mac, got[0].dbm, got[0].rate, got[0].point) == \
        ("02:00:00:00:00:03", -60, measure.NEW_WAY, False)
    assert abs(got[0].at - time.monotonic()) < 5 and len(got[0].iq) == 104
    ear.want(None)
    assert ear.ear == Ear("off")
    helper.line.settimeout(5)
    assert helper.line.recv(1) == b""                          # it has hung up: the chip goes back
    assert ear._thread is not None                             # it waits until it is back
    helper.close()
    assert until(lambda: ear._thread is None)


def test_frames_that_come_while_it_is_switched_off_are_no_fault(helper, ear, caplog):
    """The radar has said "off", and the thread still reads what was on its way."""
    ear.want(36)
    helper.answer()
    helper.say(ready=True, width=80)
    assert until(lambda: ear.ear.state == "on")
    ear._ear = Ear("off")                                      # the first thing that want() does
    for _ in range(8):
        helper.measured()
    assert until(lambda: ear._rows)
    ear.want(None)
    helper.measured()
    helper.close()
    assert until(lambda: ear._thread is None)
    assert not [r for r in caplog.records if r.levelname == "WARNING"]


def test_of_an_access_point_only_its_calls(helper, ear):
    """Its receipts leave it in another way than its calls. Mixed with them they looked like somebody
    who walks, in every third answer of ten minutes in which nobody did (31 December 2026)."""
    ear.want(36)
    helper.answer()
    helper.say(ready=True, width=80)
    for _ in range(8):
        helper.measured(sim.ROUTER, first=0x80, how=1)
        helper.measured(sim.ROUTER, first=0x88, how=3)
        helper.measured(sim.ROUTER, first=0x94, how=1, numbers=frame(36, 80, 80))
        helper.measured(sim.PHONE, first=0x88, how=3)
        helper.measured(sim.PHONE, first=0x94, how=1, numbers=frame(36, 80, 80))
        helper.measured(sim.PHONE, first=0x94, how=1, numbers=frame(36, 80, 20))
    helper.say(seen=48)
    assert until(lambda: ear.ear.a_second)
    got = ear.take()
    assert {(x.mac[-1], x.rate, x.point) for x in got} == \
        {("1", 11, True), ("2", 11, False), ("2", 16, False)}
    assert len([x for x in got if x.point]) <= 8, "a call each time, and nothing else"
    assert {x.wide for x in got if x.rate == 11 and not x.point} == {20, 80}


def test_one_damaged_frame_does_not_make_a_phone_an_access_point():
    """0x88, data, and 0x80, a call, differ in one bit, and the chip does not look for damage."""
    senders, said = measure.Senders(), []
    for n in range(4000):                                      # 40 s, a damaged one every 5 s
        said.append(senders.know(sim.PHONE, 0x80 if n % 500 == 499 else 0x88, n * .01))
    assert True not in said and said[-600:].count(False) > 450
    assert [senders.know(sim.ROUTER, 0x80, 40 + n * .1) for n in range(6)][-2:] == [True, True]
    assert senders.know(sim.ROUTER, 0x88, 50.0) is True        # and it stays one


def test_an_address_that_came_only_once_is_nobody(helper, ear):
    ear.want(36)
    helper.answer()
    helper.say(ready=True, width=80)
    for n in range(3 * measure.SENDERS):                       # damaged frames
        helper.measured(struct.pack(">HI", 0x0200, n))
    for _ in range(9):
        helper.measured(sim.LAMP)
    helper.say(seen=1)
    assert until(lambda: ear.ear.a_second)
    assert {x.mac for x in ear.take()} <= {"02:00:00:00:00:03"}


def test_it_says_why_not_and_comes_back(helper, ear):
    ear.want(36)
    helper.answer()
    helper.say(no="The built-in Wi-Fi carries a connection.")
    helper.close()
    assert until(lambda: ear.ear.state == "waits")
    assert ear.ear.why == "The built-in Wi-Fi carries a connection."
    assert helper.answer() == {"channel": 36}                  # it knocks again
    helper.say(ready=True, width=20)
    assert until(lambda: ear.ear.state == "on") and ear.ear.why == ""
    helper.say(again=1, why="The built-in Wi-Fi went away while it measured.")
    assert until(lambda: ear.ear.state == "starts") and ear.ear.again == 1
    helper.say(ready=True, width=20)
    assert until(lambda: ear.ear.state == "on") and ear.ear.again == 1
    helper.close()                                             # killed
    assert helper.answer() == {"channel": 36}


def test_another_channel_is_another_connection(helper, ear):
    ear.want(36)
    helper.answer()
    helper.say(ready=True, width=80)
    until(lambda: ear.ear.state == "on")
    ear.want(149)
    assert ear.ear == Ear("starts", channel=149)
    helper.close()                                             # the chip is back
    assert helper.answer() == {"channel": 149}
    ear.want(6)                                                # none on 5 GHz: like None
    assert ear.ear == Ear("off")


# --- the chip is lent, not taken ----------------------------------------------------------------------
@pytest.fixture
def pi(tmp_path):
    """A Pi with a stick and the built-in chip, and the list of who has which adapter."""
    for name, driver in (("wlan0", "8188eu"), ("wlan1", "brcmfmac")):
        (tmp_path / "drivers" / driver).mkdir(parents=True)
        (tmp_path / "net" / name / "device").mkdir(parents=True)
        (tmp_path / "net" / name / "device/driver").symlink_to(tmp_path / "drivers" / driver)
    config = Config(root=tmp_path)
    return SimpleNamespace(net=tmp_path / "net", config=config,
                           list=get_interface_registry(config),
                           chip=measure.Chip(config, net=tmp_path / "net"))


@pytest.fixture
def lent(helper, pi, monkeypatch):
    monkeypatch.setattr(measure, "AGAIN_S", (.02, .05, 30.0))
    one = Measurer(path=helper.path, chip=pi.chip)
    yield one
    one.want(None)


def test_the_chip_is_in_the_list_until_the_usual_firmware_is_back(helper, pi, lent):
    lent.want(36)
    helper.answer()
    assert pi.list.holder_label("wlan1") == "Movement radar"
    assert pi.list.holder_label("wlan0") == ""
    helper.say(ready=True, width=80)
    assert until(lambda: lent.ear.state == "on")
    lent.want(None)
    helper.line.settimeout(5)
    assert helper.line.recv(1) == b""                          # hung up ...
    time.sleep(.1)
    assert pi.list.holder_label("wlan1") == "Movement radar"   # ... but the driver still loads
    helper.close()
    assert until(lambda: not pi.list.holder_label("wlan1"))


def test_a_scan_that_wants_the_chip_gets_it(helper, pi, lent, monkeypatch):
    now = Clock()
    lent._mono = now
    lent.want(36)
    helper.answer()
    helper.say(ready=True, width=80)
    assert until(lambda: lent.ear.state == "on")
    assert not pi.list.claim("wlan1", "a-scan")[0]             # not at once, but it is noted
    now.at += 2
    helper.line.settimeout(5)
    assert helper.line.recv(1) == b""
    helper.close()
    assert until(lambda: pi.list.claim("wlan1", "a-scan", label="Wi-Fi scan")[0])
    assert until(lambda: "Wi-Fi scan" in lent.ear.why) and lent.ear.state == "waits"
    pi.list.release("wlan1", "a-scan")
    assert helper.answer() == {"channel": 36}                  # and it goes on afterwards


def test_a_chip_that_somebody_has_is_not_asked_for(helper, pi, lent):
    pi.list.claim("wlan1", "a-hotspot", label="Hotspot")
    lent.want(36)
    assert until(lambda: lent.ear.state == "waits") and "Hotspot" in lent.ear.why
    helper.door.settimeout(.2)
    with pytest.raises(TimeoutError):
        helper.answer()


def test_the_chip_may_have_another_name_afterwards_or_be_gone(pi):
    assert pi.chip.take() == "" and not pi.chip.wanted()
    (pi.net / "wlan1").rename(pi.net / "wlan2")
    assert not pi.chip.wanted()
    assert set(pi.list.reservations()) == {"wlan2"}
    (pi.net / "wlan2/device/driver").unlink()                  # just now it is being loaded
    assert not pi.chip.wanted() and set(pi.list.reservations()) == {"wlan2"}
    pi.chip.give()
    assert pi.chip.take() == measure.NO_CHIP and not pi.list.reservations()


def test_without_the_helper_there_is_one_sentence(tmp_path, monkeypatch):
    monkeypatch.setattr(measure, "AGAIN_S", (30.0,))
    ear = Measurer(path=str(tmp_path / "nothing"))
    ear.want(36)
    assert until(lambda: ear.ear.state == "waits")
    assert ear.ear.why == measure.NOT_THERE
    ear.want(None)
    assert until(lambda: ear._thread is None)                  # nobody waits for the 30 seconds


@pytest.mark.parametrize("nonsense", [
    b"hello, who is there?", b"J\x05\0hello", b"J\x02\0[]", b"J\x04\0null", b"M\x03\0abc",
    b"J\xff\xff", b'J\x21\0{"ready": true, "width": "wide"}  ', b'J\x1a\0{"ready": true, "width": 0}',
    b"J\x10\0" + b"[" * 16, b'J\x0e\0{"seen": "x"} '])
def test_nonsense_ends_the_connection_and_nothing_else(helper, ear, nonsense):
    ear.want(36)
    helper.answer()
    helper.line.sendall(nonsense)
    assert until(lambda: ear.ear.state == "waits" and ear.ear.why)
    helper.close()
    assert helper.answer() == {"channel": 36}


def test_waves_that_make_no_sense_are_left_out(helper, ear):
    ear.want(36)
    helper.answer()
    helper.measured()                                          # before it was ready
    helper.say(ready=True, width=80)
    for _ in range(9):
        helper.measured(numbers=bytes(1024))                   # empty
        helper.measured(numbers=b"\1\0" * 20)                  # too short
        helper.measured(dbm=5)
        helper.measured(how=0)
    helper.say(seen=1)
    assert until(lambda: ear.ear.a_second)
    assert ear.take() == []


# --- both sides together ------------------------------------------------------------------------------
def test_the_reader_and_the_helper_understand_each_other(tmp_path, monkeypatch):
    """The recording goes through a made-up chip, the real helper and the real reader."""
    m = sim.load()
    m.signal = type("S", (), {"signal": staticmethod(lambda *a: None), "SIGTERM": 15, "SIG_IGN": 1})
    m.ADAPTER_BACK, m.APART_S = .05, 0.0
    (tmp_path / "root").mkdir()
    pi = sim.Pi(m, tmp_path / "root").build()
    door = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    door.bind(str(tmp_path / "s"))
    door.listen(1)

    def serve():
        with door.accept()[0] as line:
            m.serve(line)
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    ear = Measurer(path=str(tmp_path / "s"))
    ear.want(36)
    assert until(lambda: ear.ear.state == "on")
    got = []
    for _, packet in recorded():
        until(lambda: _sent(pi.air.chip, packet))
        got += ear.take()
    until(lambda: got.extend(ear.take()) or len(got) >= 56)
    assert [(x.mac, x.rate, x.point) for x in got] == [(CHIP, 11, False)] * 56      # and four before
    piece = own_piece(36, 80)
    assert [x.iq for x in got] == [wave(p[46:46 + 1024], piece) for _, p in recorded()][4:]
    ear.want(None)
    thread.join(10)
    door.close()
    assert not thread.is_alive() and pi.as_before()


def _sent(line, packet):
    try:
        return line.send(packet)
    except BlockingIOError:
        return 0
