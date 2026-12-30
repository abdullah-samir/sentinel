# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The USB adapter beside the live picture: how long a frame was on the air, who of the own devices
sends, and that the adapter is given back. All frames are invented; the header is built as the
source of the WN722N's driver writes it."""
import struct
import subprocess
from dataclasses import replace

import pytest

from core import ear
from core.radio import air_ear, air_study, air_words, part_air
from core.adapters import NO_EAR
from core.radio.adapter import Free
from core.radio.air_ear import Heard
from core.radio.engine import NoAdapter
from core.radio.part_air import AirPart
from tests.radio import simboard as sim
from tests.radio.helpers import Lab
from tests.radio.test_air_record import folder, items, only
from tests.radio.test_base_pieces import _pcap


def header(rate=None, mcs=None, dbm=-55, flags=0x10, wide=False, quick=False, clock=1):
    """The radiotap header of the 8188eu driver: a clock, flags, a rate or a gap, the channel,
    the strength, an antenna, two empty bytes, and with 802.11n three bytes about the speed."""
    present, out = 1 | 1 << 1 | 1 << 3 | 1 << 5 | 1 << 11 | 1 << 14, struct.pack("<Q", clock)
    out += bytes((flags | (0x80 if quick else 0), rate or 0))
    if rate:
        present |= 1 << 2
    out += struct.pack("<HH", 2437, 0x80) + struct.pack("b", dbm) + b"\0" + b"\0\0"
    if mcs is not None:
        present |= 1 << 19
        out += bytes((0x27, (1 if wide else 0) | (4 if quick else 0), mcs))
    return bytes(2) + struct.pack("<HI", 8 + len(out), present) + out


def microseconds(octets, **speed):
    packet = header(**speed) + bytes(min(30, octets))
    return ear.frame(packet, 0.0, len(header(**speed)) + octets, nameless=True).air_us


# --------------------------------------------------------------------------- time on the air
@pytest.mark.parametrize("octets, speed, us", [
    (250, {"rate": 2}, 192 + 2000),                    # a beacon at 1 Mbit/s
    (1536, {"rate": 22}, 192 + 1536 * 8 / 11),
    (1536, {"rate": 22, "flags": 0x12}, 96 + 1536 * 8 / 11),       # ... with a short preamble
    (100, {"rate": 2, "flags": 0x12}, 192 + 800),      # at 1 Mbit/s there is no short one
    (14, {"rate": 48}, 28),                            # an answer at 24 Mbit/s
    (1536, {"rate": 108}, 20 + 4 * 57),                # 54 Mbit/s: 12310 bits, 216 at once
    (1536, {"rate": 93}, 20 + 4 * 65),                 # 48, as this driver writes it
    (1536, {"mcs": 7}, 36 + 4 * 48),                   # 65 Mbit/s
    (1536, {"mcs": 7, "quick": True}, 36 + 3.6 * 48),  # 72
    (1536, {"mcs": 15, "wide": True}, 40 + 4 * 12)])   # 270, two streams
def test_length_and_speed_give_the_time_on_the_air(octets, speed, us):
    assert microseconds(octets, **speed) == pytest.approx(us)


@pytest.mark.parametrize("speed", [{}, {"rate": 7}, {"mcs": 99}])
def test_an_unknown_speed_gives_no_time_instead_of_a_wrong_one(speed):
    assert microseconds(500, **speed) is None


def test_the_header_of_another_driver_is_read_as_well():
    """Without a clock and with two words of fields, as mac80211 writes it. No checksum: four
    bytes are missing in the length."""
    present = 1 << 1 | 1 << 2 | 1 << 3 | 1 << 5 | 1 << 31
    head = struct.pack("<II", present, 1 << 5) + bytes((0, 12)) + struct.pack("<HHb", 2437, 0, -70)
    head = bytes(2) + struct.pack("<H", 4 + len(head)) + head
    f = ear.frame(head + sim._frame(0x08, sim.LAMP, sim.ROUTER, 1, 0), 0.0, len(head) + 96)
    assert (f.sender, f.dbm, f.octets) == (sim.LAMP, -70, 100)
    assert f.air_us == 20 + 4 * -(-(22 + 800) // 24)
    for cut in range(len(head) + 16):
        ear.frame((head + bytes(24))[:cut], 0.0, 100, nameless=True)       # nothing raises


def test_everything_means_also_answers_without_a_sender_and_damaged_frames(tmp_path):
    data = header(mcs=7) + sim._frame(0x08, sim.LAMP, sim.ROUTER, 5, 0)
    answer = header(rate=48) + bytes((0xD4, 0, 0, 0)) + sim._raw(sim.LAMP) + bytes(4)
    broken = header(rate=2, flags=0x50) + sim._frame(0x08, sim.STRANGER, sim.ROUTER, 5, 0)
    file = tmp_path / "out"
    file.write_bytes(_pcap(data, answer, broken))
    for everything in (True, False):
        heard, asked = [], []

        def start(args, **more):
            asked.extend(args)
            return subprocess.Popen(["cat", str(file)], **more)
        with pytest.raises(RuntimeError, match="ended by itself"):
            ear.tap("wlan2", heard.append, lambda: False, everything=everything,
                    senders=() if everything else [sim.LAMP], start=start, mono=lambda: 5.0)
        if everything:
            assert [(f.sender, f.receiver) for f in heard] == [
                (sim.LAMP, sim.ROUTER), ("", sim.LAMP), ("", "")]
            assert "-f" not in asked and asked[asked.index("-s") + 1] == "128"
        else:
            assert [f.sender for f in heard] == [sim.LAMP, sim.STRANGER] and "-f" in asked


# --------------------------------------------------------------------------- the laboratory
class Radio:
    """The adapter's job stays open, and the test says what it hears."""

    def __init__(self, lab, monkeypatch, free=(True, "")):
        self.lab, self.running = lab, None
        self.free = free
        lab.hold = {"adapter air"}
        monkeypatch.setattr(air_ear, "free_adapter", lambda config, key: self.free)
        monkeypatch.setattr(air_study, "run", lambda c, i, s: air_study.write(c, i) or True)

    @property
    def near(self):
        return self.lab.engine.parts["air"].near

    def goes(self, seconds, *frames):
        """Every ``(sender, receiver, a second, bytes, microseconds)`` for so long."""
        for _ in range(round(seconds * 4)):
            heard = self.near._heard
            if heard is not None and "adapter air" in self.lab.held:
                if heard.since is None:
                    heard.since, heard._told = self.lab.steady, int(self.lab.steady * 10)
                at = self.lab.steady
                for sender, to, rate, octets, us in frames:
                    for i in range(rate // 4):
                        stamp = self.lab.time + i / rate
                        heard.take(ear.Frame(at + .3, sender, to, -50, None, octets, us, stamp))
            self.lab.engine.watch("air")
            self.lab.run(.25)

    def ends(self, error=None):
        """The job comes back by itself."""
        work, done = self.lab.held.pop("adapter air")
        self.lab.engine._finished.put(("adapter air", done, None, error))
        self.lab.engine.watch("air")
        self.lab.run(1.25)


@pytest.fixture
def radio(tmp_path, monkeypatch):
    lab = Lab(tmp_path, AirPart, addition=True)
    lab.run(6)
    lab.engine.watch("air")
    r = Radio(lab, monkeypatch)
    r.goes(1.5)
    return r


CAMERA = (sim.CAMERA, sim.ROUTER, 100, 1536, 1000.0)       # a tenth of the time
OTHERS = (sim.STRANGER, sim.NEIGHBOUR, 40, 500, 5000.0)    # a fifth


# --------------------------------------------------------------------------- a closer look
def test_a_closer_look_shows_who_sends_how_long(radio):
    v = radio.lab.view("air")
    assert v["closer"] is None and v["adapter"] == {"free": True, "why": ""}
    assert radio.lab.ask("air", "closer", channel=6).ok
    radio.goes(12, CAMERA, OTHERS)
    c = radio.lab.view("air")["closer"]
    assert (c["channel"], c["listens"], c["note"]) == (6, True, "")
    assert [(x["name"], x["key"]) for x in c["who"]] == [("camera", sim.CAMERA.lower())]
    assert c["who"][0]["share"] == pytest.approx(.1, abs=.005)
    assert c["who"][0]["frames"] == pytest.approx(1000, abs=20)
    assert c["others"] == pytest.approx(.2, abs=.01) and c["free"] == pytest.approx(.7, abs=.01)
    assert 285 <= c["left"] <= 289
    p = radio.lab.engine.pulses["air"]["closer"]
    assert p["ms"] == 100 and abs(p["n"] - radio.lab.steady * 10) <= 6
    rows = [r for r in p["rows"][:80]]
    assert None not in rows
    assert sum(f for f, _ in rows) / 80 == pytest.approx(140, abs=8)
    assert sum(s for _, s in rows) / 80 == pytest.approx(.3, abs=.02)


def test_an_answer_belongs_to_whom_the_frame_before_was_for(radio):
    radio.lab.ask("air", "closer", channel=6)
    heard = radio.near._heard
    heard.take(ear.Frame(1.0, sim.ROUTER, sim.CAMERA, -50, None, 1500, 200.0, 1.0))
    heard.take(ear.Frame(1.0, "", sim.ROUTER, -50, None, 14, 28.0, 1.0))       # the camera's
    heard.take(ear.Frame(1.0, "", sim.STRANGER, -50, None, 14, 28.0, 1.0))
    (slot,), names = heard._slots.values(), [s["name"] for s in heard.senders]
    assert {names[i] if i >= 0 else "others": row[2] for i, row in slot.items()} == {
        "router": 200.0, "camera": 28.0, "others": 28.0}


def test_strangers_are_a_number_and_their_addresses_are_nowhere(radio):
    radio.lab.ask("air", "closer", channel=6)
    heard = radio.near._heard
    about = ear.Beacon("Secret", 6, .1024, True, 0, 0)
    for i in range(5000):                      # somebody invents thousands
        mac = f"02:00:00:99:{i >> 8:02X}:{i & 255:02X}"
        heard.take(ear.Frame(1.0, mac, sim.EVERYBODY, -50, about, 200, 100.0, 1.0))
    assert len(heard.strangers) == air_ear.STRANGERS
    assert heard.senders == [] and "99" not in str(heard.__dict__["_number"])
    assert "02:00:00:99" not in repr(heard._slots) + repr(heard._last[1])


def test_frames_of_unknown_length_are_counted_and_left_out(radio):
    radio.lab.ask("air", "closer", channel=6)
    radio.goes(12, CAMERA, (sim.LAPTOP, sim.ROUTER, 40, 900, None))
    c = radio.lab.view("air")["closer"]
    assert c["who"][-1]["name"] == "laptop" and c["who"][-1]["share"] == 0
    assert c["note"].startswith("Of 4") and "left out" in c["note"] and c["free"] > .88


def test_nothing_at_all_is_not_called_a_free_channel_without_a_word(radio):
    radio.lab.ask("air", "closer", channel=13)
    radio.goes(12)
    c = radio.lab.view("air")["closer"]
    assert c["free"] == 1 and c["note"] == air_words.NEAR["nothing"]


def test_it_ends_after_five_minutes_and_when_nobody_looks(radio):
    lab = radio.lab
    lab.ask("air", "closer", channel=6)
    radio.goes(298, CAMERA)
    assert lab.view("air")["closer"]
    heard = radio.near._heard
    radio.goes(4, CAMERA)
    v = lab.view("air")
    assert v["closer"] is None and v["adapter"]["why"] == air_words.NEAR["long"] and heard.over
    radio.ends()
    assert lab.view("air")["adapter"]["why"] == air_words.NEAR["long"]
    lab.ask("air", "closer", channel=6)
    heard = radio.near._heard
    lab.run(20)                                # nobody looks
    assert heard.over and lab.view("air")["closer"] is None


def test_another_channel_begins_when_the_adapter_is_back(radio):
    lab = radio.lab
    lab.ask("air", "closer", channel=6)
    radio.goes(5, CAMERA)
    first = radio.near._heard
    assert lab.ask("air", "closer", channel=11).ok and first.over
    radio.goes(3, CAMERA)
    assert lab.view("air")["closer"]["who"] == []          # those were heard on channel 6
    radio.ends()
    assert radio.near._heard.channel == 11 and "adapter air" in lab.held
    radio.goes(3, OTHERS)
    assert lab.view("air")["closer"]["others"] > .05


@pytest.mark.parametrize("error, words", [
    (None, air_words.NEAR["wanted"]), (RuntimeError("dumpcap ended"), air_words.NEAR["deaf"]),
    (NoAdapter("There is no second USB Wi-Fi adapter."), "There is no second USB Wi-Fi adapter.")])
def test_when_the_adapter_is_taken_away_it_says_why(radio, error, words):
    radio.lab.ask("air", "closer", channel=6)
    radio.goes(5, CAMERA)
    radio.ends(error)
    v = radio.lab.view("air")
    assert v["closer"] is None and v["adapter"]["why"] == words


def test_a_scan_ends_it(radio):
    radio.lab.ask("air", "closer", channel=6)
    radio.goes(5, CAMERA)
    radio.lab.scan = {"id": "x"}
    radio.lab.run(1)
    assert radio.near.box.stopping()           # so the job ends by itself
    radio.ends()
    v = radio.lab.view("air")
    assert v["closer"] is None and v["adapter"]["why"] == air_words.NEAR["scan"]
    a = radio.lab.ask("air", "closer", channel=6)
    assert not a.ok and a.words == air_words.NEAR["scan"]


@pytest.mark.parametrize("channel", [None, 0, 14, "6", True, 6.0, [6]])
def test_an_odd_channel_is_refused(radio, channel):
    a = radio.lab.ask("air", "closer", channel=channel)
    assert not a.ok and a.words == air_words.NO_SUCH


def test_without_an_adapter_it_is_refused_with_the_reason(tmp_path, monkeypatch):
    lab = Lab(tmp_path, AirPart)
    lab.run(6)
    lab.engine.watch("air")
    why = "The USB Wi-Fi adapter carries the Pi's own connection."
    Radio(lab, monkeypatch, (False, why)).goes(2)
    assert lab.view("air")["adapter"] == {"free": False, "why": why}
    for a in (lab.ask("air", "closer", channel=6),
              lab.ask("air", "record", minutes=1, adapter=True)):
        assert not a.ok and a.words == why


def test_a_loan_that_does_not_come_back_is_told(radio):
    lab = radio.lab
    lab.ask("air", "closer", channel=6)
    lab.ask("air", "closer", channel=11)
    radio.goes(25)
    v = lab.view("air")
    assert v["closer"] is None and v["adapter"]["why"] == air_words.NEAR["back"]


# --------------------------------------------------------------------------- on 5 GHz
@pytest.fixture
def five(tmp_path, monkeypatch):
    """The own router is on 36 as well; ``.can``: what the look for an ear there says."""
    lab = Lab(tmp_path, AirPart, addition=True)
    lab.plug()
    lab.run(6)
    lab.engine.watch("air")
    r = Radio(lab, monkeypatch)
    r.can = Free(True)
    monkeypatch.setattr(air_ear.adapter, "free", lambda config, key, channels=(): (
        r.can if channels == (36,) else pytest.fail(f"asked for {channels}")))
    r.goes(1.5)
    return r


def test_a_closer_look_on_5_ghz(five):
    lab = five.lab
    assert lab.view("air")["far"] == {"channel": 36, "free": True, "why": ""}
    assert lab.ask("air", "closer", channel=36).ok
    five.goes(12, CAMERA, OTHERS)
    c = lab.view("air")["closer"]
    assert (c["channel"], c["listens"], c["others"]) == (36, True, pytest.approx(.2, abs=.01))
    assert [x["name"] for x in c["who"]] == ["camera"]
    assert lab.ask("air", "closer", channel=149).ok, "also where the own network is not"


def test_without_an_ear_there_5_ghz_says_so_and_2_4_ghz_goes_on(five):
    lab = five.lab
    five.can = Free(False, "", NO_EAR["5"])
    five.goes(35)
    v = lab.view("air")
    assert v["far"] == {"channel": 36, "free": False, "why": NO_EAR["5"]}
    assert v["adapter"] == {"free": True, "why": ""}
    a = lab.ask("air", "closer", channel=36)
    assert not a.ok and a.words == NO_EAR["5"]
    assert lab.ask("air", "closer", channel=6).ok


def test_an_adapter_that_is_not_there_for_5_ghz_leaves_2_4_ghz_free(five):
    lab = five.lab
    lab.ask("air", "closer", channel=36)
    five.goes(2, CAMERA)
    five.ends(NoAdapter(NO_EAR["5"], "5"))
    v = lab.view("air")
    assert v["closer"] is None and v["far"]["why"] == NO_EAR["5"] and not v["far"]["free"]
    assert v["adapter"]["free"] and lab.ask("air", "closer", channel=6).ok


def test_a_recording_on_2_4_ghz_and_a_closer_look_on_5_ghz_share_one_adapter(five):
    lab = five.lab
    assert lab.ask("air", "record", minutes=1, adapter=True).ok
    a = lab.ask("air", "closer", channel=36)
    assert not a.ok and a.words == air_words.near_recording(6)
    assert air_words.near_recording(36).endswith("channel 36 (5 GHz) for the recording.")


def test_the_adapter_listens_on_that_channel(tmp_path):
    """That the standing ear lends its stick for it: test_far_ear.py."""
    lab, heard = Lab(tmp_path, AirPart, addition=True), []
    lab.plug()
    lab.run(6)
    lab.engine.watch("air")
    lab.tap = lambda iface, *_a, **_more: heard.append((iface, lab.tuned))
    lab.hold = {"adapter air"}
    assert lab.ask("air", "closer", channel=36).ok
    lab.finish("adapter air")
    assert heard == [(lab.stick, 36)]


# --------------------------------------------------------------------------- beside a recording
def test_a_recording_with_the_adapter_says_second_by_second_who_sent(radio):
    lab = radio.lab
    assert lab.ask("air", "record", minutes=1, adapter=True).ok        # on the own channel
    r = lab.view("air")["recording"]
    assert (r["adapter"], r["channel"]) == (True, 6)
    a = lab.ask("air", "closer", channel=11)
    assert not a.ok and a.words == air_words.near_recording(6)
    radio.goes(62, CAMERA, OTHERS)
    air = only(lab)["air"]
    assert air["channel"] == 6 and air["why"] == "" and air["senders"] == [
        {"key": sim.CAMERA.lower(), "name": "camera"}]
    assert air["from_ms"] < 1500 and 59_000 < air["to_ms"] <= 60_100
    assert len(air["seconds"]) in (59, 60)
    for _, parts in air["seconds"][2:-2]:
        rows = {who: rest for who, *rest in parts}
        assert rows[0] == [pytest.approx(100, abs=25), pytest.approx(153600, rel=.25),
                           pytest.approx(100_000, rel=.25), 0]
        assert rows[-1][2] == pytest.approx(200_000, rel=.3)
    assert items(lab)[0]["adapter"] and radio.near._heard.over


def test_the_recording_shares_the_adapter_with_a_closer_look_on_its_channel(radio):
    lab = radio.lab
    lab.ask("air", "closer", channel=6)
    radio.goes(5, CAMERA)
    heard = radio.near._heard
    assert lab.ask("air", "record", minutes=1, adapter=True, channel=6).ok
    radio.goes(10, CAMERA)
    assert radio.near._heard is heard and not heard.over and lab.view("air")["closer"]
    assert lab.ask("air", "closer_stop").ok
    radio.goes(52, CAMERA)
    air = only(lab)["air"]
    assert len(air["seconds"]) in (59, 60) and max(s for s, _ in air["seconds"]) <= 60


def test_a_recording_takes_the_adapter_from_a_closer_look_at_another_channel(radio):
    lab = radio.lab
    lab.ask("air", "closer", channel=11)
    radio.goes(5, OTHERS)
    assert lab.ask("air", "record", minutes=1, adapter=True, channel=6).ok
    v = lab.view("air")
    assert v["closer"] is None and v["adapter"]["why"] == air_words.near_recording(6)
    radio.goes(1)
    radio.ends()
    radio.goes(60, CAMERA)
    air = only(lab)["air"]
    assert air["channel"] == 6 and [s["name"] for s in air["senders"]] == ["camera"]
    assert all(who == 0 for _, parts in air["seconds"] for who, *_ in parts)


def test_when_the_adapter_goes_the_recording_goes_on_and_says_so(radio):
    lab = radio.lab
    lab.ask("air", "record", minutes=1, adapter=True)
    radio.goes(20, CAMERA)
    radio.ends()                               # the Pi's hotspot needs it
    radio.goes(42)
    got = only(lab)
    assert got["note"] == "" and len(got["rows"]) > 380 and got["seconds"] == 60
    assert got["air"]["why"] == air_words.NEAR["wanted"] and 19_000 < got["air"]["to_ms"] < 21_000


def test_a_mistake_in_the_counting_gives_the_adapter_back_and_keeps_the_recording(
        radio, monkeypatch):
    lab = radio.lab
    lab.ask("air", "record", minutes=1, adapter=True)
    radio.goes(20, CAMERA)
    heard = radio.near._heard

    def broken(*_):
        raise ZeroDivisionError
    monkeypatch.setattr(air_ear.Beside, "add", broken)
    radio.goes(3, CAMERA)
    assert heard.over and radio.near._beside is None
    assert lab.engine.parts["air"].shelf.tape is None
    lab.run(70)                                # a part that has failed is tried again in a minute
    assert len(only(lab)["rows"]) > 100


def test_the_own_channel_must_be_known_or_chosen(radio):
    lab = radio.lab
    lab.home = lab.engine.home = replace(lab.home, points={}, link=None)
    a = lab.ask("air", "record", minutes=1, adapter=True)
    assert not a.ok and a.words == air_words.CHANNEL_UNKNOWN
    assert lab.ask("air", "record", minutes=1, adapter=True, channel=3).ok
    assert lab.view("air")["recording"]["channel"] == 3


def test_the_clock_of_the_frames_may_be_set_and_run_differently(radio):
    heard = Heard(6, radio.lab.engine.known, radio.lab.engine.home)
    for i in range(100):
        when = heard._when(ear.Frame(10 + i / 10 + .05 * (i % 4), "x", "", None,
                                     stamp=1000 + i / 10))
        assert abs(when - (10 + i / 10)) < .06
    when = heard._when(ear.Frame(20.0, "x", "", None, stamp=5000.0))
    assert when == pytest.approx(20.0, abs=.01)


def test_folder_and_constants_are_those_of_the_contract(tmp_path):
    assert part_air.HEARD == air_ear.SHOWN == 300 and air_ear.LONGEST == 300.0
    assert folder(Lab(tmp_path, AirPart)).parts[-4:] == ("state", "radio", "air", "recordings")
