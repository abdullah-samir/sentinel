# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The box's side of the extra ears: talks, clocks, lists, and everything that can go wrong on the
way. The ears are invented (simear.py), their packets are real."""
from __future__ import annotations

import random
import socket
import threading
import time
import types
from pathlib import Path

import pytest

from core.config import Config
from core.radio import outpost as o, outpost_book as book, outposts as posts
from tests.radio.simear import (IMAGE, LAMP, LAN, PLUG, ROUTER, Flat, Plugged, SimEar, Way,
                                key_of)

WHO = {0: (ROUTER, True), 1: (LAMP, False), 2: (PLUG, False)}


@pytest.fixture
def flat(tmp_path):
    flat = Flat(tmp_path, {"b": "Kitchen"})
    flat.outposts.want(WHO)
    return flat


def two(root, **more) -> Flat:
    flat = Flat(root, {"b": "Kitchen", "c": "Office"}, **more)
    flat.outposts.want(WHO)
    return flat


def true(w) -> float:
    """When it was measured: the invented access point's clock is that of the test."""
    return (w.router - 77_000_000_000) / 1e6


# --- it works ---------------------------------------------------------------------------------
def test_an_ear_that_is_plugged_in_measures_within_seconds(flat):
    assert flat.outposts.there and flat.ear().state == "never"
    flat.run(3)
    assert flat.ear().state == "on"
    flat.run(27)
    waves, ear = flat.outposts.take(), flat.ear()
    assert {w.number for w in waves} == {0, 1, 2} and {w.ear for w in waves} == {"b"}
    assert {w.how for w in waves} == {"r", "d"}
    assert (ear.room, ear.say, ear.rssi, ear.program, ear.starts) \
        == ("Kitchen", "It measures.", -58, 1, 1)
    assert 20 <= ear.a_second <= 23 and ear.counts[0] == pytest.approx(10, abs=.7)
    assert ear.counts[1] == pytest.approx(6, abs=.5)


def test_a_wave_has_the_moment_at_which_it_was_measured(flat):
    flat.to_box["b"] = Way(late=.3)                        # some packets need a third of a second
    flat.run(60)
    waves = [w for w in flat.outposts.take() if w.at > 1025]
    assert len(waves) > 600 and all(abs(w.at - true(w)) < .02 for w in waves)


def test_the_same_moment_at_two_ears_is_the_same_on_the_access_points_clock(tmp_path):
    flat = two(tmp_path)
    flat.run(20)
    waves = flat.outposts.take()
    for w in waves:
        # By the ear's clock and by the access point's it is the same moment.
        assert abs(true(w) - w.at) < .02
    assert {w.ear for w in waves} == {"b", "c"}


def test_the_clock_of_the_ear_begins_again_after_71_minutes(tmp_path):
    flat = Flat(tmp_path, {"b": "Kitchen"}, plugged=False)
    flat.outposts.want(WHO)
    flat.ears["b"]._clock0 = 2 ** 32 / 1e6 - 20
    flat.ears["b"].begin(flat.at)
    flat.run(40)
    waves = flat.outposts.take()
    assert flat.ears["b"].us(flat.at) < 30e6 and flat.ears["b"].starts == 1
    assert all(abs(true(w) - w.at) < .02 for w in waves)
    assert max(b.at - a.at for a, b in zip(waves, waves[1:])) < .5


def test_packets_that_are_lost_late_or_come_twice(tmp_path):
    flat = Flat(tmp_path, {"b": "Kitchen"}, way=lambda n: Way(.15, .4, .2, seed=n))
    flat.outposts.want(WHO)
    flat.run(60)
    waves = flat.outposts.take()
    assert flat.ear().state == "on" and flat.outposts.dropped["old"] > 10
    assert len({(w.number, w.at) for w in waves}) == len(waves) > 600       # none of them twice
    assert all(abs(true(w) - w.at) < .05 for w in waves[200:])


# --- who may talk -----------------------------------------------------------------------------
def test_a_recorded_hello_ends_no_talk(flat):
    flat.run(10)
    hello = next(p for _at, _who, p in flat.log if p[3:4] == o.HELLO)
    told, before = [], flat.outposts._send
    flat.outposts._send = lambda p, to: told.append((p, to)) or before(p, to)
    for _ in range(30):
        flat.outposts.hear(hello, ("192.0.2.66", 1234), flat.at)
        flat.run(1)
    ear = flat.ear()
    assert (ear.state, ear.starts) == ("on", 1) and ear.a_second > 15
    assert {p[3:4] for p, to in told if to[0] == "192.0.2.66"} == {o.WELCOME}
    assert flat.outposts._talks[flat.ears["b"].id].to == flat.address("b")


def test_what_somebody_has_recorded_is_worth_nothing_later(flat):
    flat.run(20)
    old = [p for _at, _who, p in flat.log]
    flat.ears["b"].begin(flat.at)                          # it was unplugged and plugged in again
    flat.run(10)
    waves = len(flat.outposts.take())
    assert waves > 0
    flat.ears["b"].die()
    for p in [*old, *old]:
        flat.outposts.hear(p, flat.address("b"), flat.at)
    assert not flat.outposts.take()
    flat.run(20)
    assert flat.ear().state == "silent"


@pytest.mark.parametrize("what, why", [
    ("key", "forged"), ("unknown", "unknown"), ("rubbish", "rubbish"),
    ("elsewhere", "from elsewhere")])
def test_who_is_none_of_ours_is_dropped_and_counted(flat, what, why):
    flat.ears["b"].die()
    sent, to = [], ("192.0.2.66", 5599)
    stranger = SimEar(key_of(77), lambda p, _to: sent.append(p),
                      claims=flat.ears["b"].id if what == "key" else None)
    if what == "elsewhere":
        stranger, to = SimEar(key_of(1), lambda p, _to: sent.append(p)), ("203.0.113.5", 5599)
    stranger.begin(flat.at)
    for _ in range(20):
        flat.at += .5
        stranger.step(flat.at)
    for p in sent:
        flat.outposts.hear(p[1:] if what == "rubbish" else p, to, flat.at)
    assert flat.outposts.dropped[why] == len(sent) > 3
    assert flat.ear().state == "never" and not flat.outposts.take()


def test_an_ear_cannot_say_waves_of_the_past_or_of_whom_it_likes(flat):
    flat.run(5)
    flat.outposts.take()
    ear, us = flat.ears["b"], flat.ears["b"].us
    ear.die()

    def says(at, number, version=ear.version):
        ear.count += 1
        flat.outposts.hear(o.seal(ear.key, o.FROM_EAR, o.Head(
            o.WAVES, ear.id, ear.its, ear.ours, ear.count), o.body(o.Waves(
                version, 1, us(flat.at), us(flat.at), 0,
                [o.Wave(at, number, 2, -50, 1, 1, 11, bytes(104))]))), flat.address("b"), flat.at)
        return len(flat.outposts.take())
    now = us(flat.at)
    assert says(now - 50_000, 1) == 1
    assert says(now - 9_000_000, 1) == says(now + 9_000_000, 1) == 0
    assert says(now, 3) == says(now, 65535) == says(now, 1, version=12) == 0


def test_an_ear_cannot_say_more_waves_than_it_was_asked_for(tmp_path):
    """A stolen one, that would drown the box in waves; the other ear is heard as before."""
    flat = two(tmp_path)
    flat.run(10)
    flat.outposts.take()
    ear, wave = flat.ears["b"], o.Wave(0, 1, 2, -60, 30, 4, 11, b"\5\7" * 52)
    for _ in range(200):
        flat.run(.05)
        for _ in range(14):                                # 280 packets, 3,080 waves a second
            now = ear.us(flat.at)
            ear.count += 1
            flat.outposts.hear(o.seal(ear.key, o.FROM_EAR, o.Head(
                o.WAVES, ear.id, ear.its, ear.ours, ear.count), o.body(o.Waves(
                    ear.version, 0, 0, now, 0, [wave._replace(at=now)] * o.WAVES_MAX))),
                flat.address("b"), flat.at)
    got = [w.ear for w in flat.outposts.take()]
    assert posts.MOST * 10 < got.count("b") <= posts.MOST * (1.5 * 10 + 3) + 1
    assert got.count("c") > 150


def test_two_boards_with_the_same_key_are_told_and_nothing_of_them_counts(flat):
    flat.run(20)
    address = flat.address
    flat.address = lambda k: ("192.0.2.150", o.PORT) if k == "x" else address(k)
    flat.to_box["x"], flat.to_ear["x"] = Way(seed=50), Way(seed=51)
    twin = flat.ears["x"] = SimEar(key_of(1), flat._sends("x"), rates={LAMP: 6}, seed=9)
    twin.begin(flat.at)
    flat.run(10)
    flat.outposts.take()
    flat.run(60)
    ear = flat.ear()
    assert flat.outposts.take() == [] and (ear.state, ear.say) == ("silent", posts.TWO_BOARDS)
    twin.die()
    flat.run(75)
    assert flat.ear().state == "on" and flat.outposts.take()


def test_an_ear_that_falls_again_and_again_is_not_taken_for_two(flat):
    flat.run(20)
    for _ in range(14):
        flat.ears["b"].die()
        flat.run(.5)
        flat.ears["b"].begin(flat.at)
        flat.run(3)
    (talk,) = flat.outposts._talks.values()
    assert len(talk.begins) == posts.TALKS_MOST
    assert flat.ear().state == "on" and flat.ear().say != posts.TWO_BOARDS


def test_a_packet_with_the_kinds_of_the_box_says_nothing(flat):
    flat.run(5)
    ear = flat.ears["b"]
    ear.count += 1
    p = o.seal(ear.key, o.FROM_EAR, o.Head(o.FORGET, ear.id, ear.its, ear.ours, ear.count))
    flat.outposts.hear(p, flat.address("b"), flat.at)
    assert flat.outposts.dropped["nonsense"] == 1 and flat.outposts.there


# --- starts and ends --------------------------------------------------------------------------
def test_a_dashboard_that_starts_again_asks_who_is_there(flat):
    flat.run(20)
    flat.receiver()
    flat.outposts.want(WHO)
    assert flat.ear().state == "starts"
    flat.run(7)                                            # its next word comes within 5 s
    assert flat.ear().state == "on" and flat.outposts.take()
    assert flat.ears["b"].starts == 1


def test_an_ear_that_falls_and_comes_back(flat):
    flat.run(10)
    flat.ears["b"].die()
    flat.run(14)
    assert flat.ear().state == "on"                        # it says how it is every five seconds
    flat.run(6)
    ear = flat.ear()
    assert ear.state == "silent" and ear.a_second == 0
    assert 18 < flat.at - ear.since < 21                   # since its last word
    assert ear.say.startswith("Nothing was heard of it for 20 seconds.") or "19 sec" in ear.say
    flat.run(200)
    assert "Nothing was heard of it for 3 minutes. Look whether its charger" in flat.ear().say
    flat.ears["b"].begin(flat.at, "hung")
    flat.run(5)
    assert (flat.ear().state, flat.ear().starts) == ("on", 2) and flat.outposts.take()


def test_a_box_that_was_away_for_long_is_found_again(flat):
    flat.run(10)
    was, flat.net = flat.net, None                         # the box's connection is gone
    flat.run(100)
    assert not flat.outposts.there and not flat.outposts.ears()
    flat.net = was
    flat.run(12)
    assert flat.ear().state == "on"


def test_an_ear_for_which_the_box_is_silent_goes_on_by_itself(flat):
    flat.run(10)
    flat.ears["b"].deaf = True
    flat.run(70)
    flat.ears["b"].deaf = False
    flat.run(8)
    assert flat.ear().state == "on" and flat.ears["b"].starts == 1


# --- whom it listens to -----------------------------------------------------------------------
def test_a_number_that_somebody_else_has_now_is_not_mixed_up(flat):
    flat.ears["b"].rates = {LAMP: 9, PLUG: 0, ROUTER: 0}
    flat.run(10)
    flat.outposts.take()
    flat.to_ear["b"] = Way(late=1.5)                       # the new list takes its time
    flat.outposts.want({1: (PLUG, False), 5: (LAMP, False)})
    flat.run(10)
    waves = flat.outposts.take()
    assert {w.number for w in waves} == {5} and len(waves) > 80        # only the lamp speaks


def test_a_long_list_comes_in_parts(flat):
    many = {n: (f"02:00:00:00:{n >> 8:02X}:{n & 255:02X}", False) for n in range(1, 400)}
    flat.outposts.want({**many, 0: (ROUTER, True)})
    flat.run(5)
    assert len(flat.ears["b"].list) == 400 and flat.ears["b"].list[399] == many[399][0]


def test_a_list_is_told_until_it_has_arrived(flat):
    flat.to_ear["b"] = Way(lost=.6)
    flat.run(30)
    assert flat.ears["b"].list == {n: mac for n, (mac, _p) in WHO.items()}
    flat.to_ear["b"], n = Way(), len(flat.ears["b"].said)
    flat.run(30)
    assert not any(isinstance(x, o.Listed) for x in flat.ears["b"].said[n + 1:])


def test_it_rests_while_the_radar_is_off(flat):
    flat.run(10)
    flat.outposts.want(None)
    flat.run(1)
    flat.outposts.take()
    sent = flat.ears["b"].sent
    flat.run(20)
    assert flat.ears["b"].sent == sent and not flat.outposts.take()
    assert flat.ear().state == "on"
    assert flat.ear().say == "It is connected. It measures while the radar is on."
    flat.outposts.want(WHO)
    flat.run(2)
    assert flat.outposts.take()


def test_a_beam_brings_more_waves_of_one(flat):
    flat.ears["b"].rates = {LAMP: 80, PLUG: 80, ROUTER: 0}
    flat.outposts.want(WHO, {"b": [1], "c": [2]})
    flat.run(20)
    counts = flat.ear().counts
    assert counts[1] > 60 and 20 < counts[2] < 35
    assert flat.ears["b"].rate == o.Rate(True, posts.MOST, posts.STEP_MS, [1])


def test_an_ear_that_hears_nobody_says_so(flat):
    flat.ears["b"].rates = {}
    flat.run(40)
    assert flat.ear().state == "on" and flat.ear().counts == {}
    assert "hears none of your devices" in flat.ear().say


# --- the network ------------------------------------------------------------------------------
def test_in_another_network_there_is_no_ear(flat):
    flat.run(5)
    flat.net = posts.Net("02:00:00:00:00:99", "lo", LAN, "")
    flat.outposts._wifi = lambda: "Somebody else's"
    flat.run(6)
    assert not flat.outposts.there and flat.outposts.ears() == []
    assert book.load(flat.config).ear("b")                 # it is still in the book


def test_a_router_whose_address_the_kernel_has_forgotten(flat):
    """An entry in the kernel's list of neighbours runs out now and then."""
    flat.run(10)
    flat.net = flat.net._replace(router="")
    flat.run(20)
    assert flat.ear().state == "on" and flat.ears["b"].starts == 1
    flat.receiver()                                        # but nobody guesses at the beginning
    assert not flat.outposts.there


def test_a_router_that_was_replaced_keeps_its_ears(flat):
    """The Wi-Fi has the same name and password, or the ears would not be in it."""
    flat.run(5)
    flat.net = posts.Net("02:00:00:00:00:99", "lo", LAN, "")
    flat.run(10)
    assert flat.outposts.there and flat.ear().state == "on"
    assert book.load(flat.config).ear("b").network == "02:00:00:00:00:99"


# --- to forget --------------------------------------------------------------------------------
def test_an_ear_that_is_forgotten_loses_the_password(tmp_path):
    flat = two(tmp_path)
    flat.run(10)
    assert flat.outposts.forget("b") == ""
    assert [e.letter for e in flat.outposts.ears()] == ["c"]
    flat.run(3)
    assert flat.ears["b"].empty and not flat.ears["b"].alive
    flat.run(20)
    assert flat.outposts.leaving() == [] and flat.ear("c").state == "on"
    assert flat.outposts.forget("b") == book.NOT_THERE


def test_one_that_is_unplugged_is_told_when_it_comes_back(flat):
    flat.run(10)
    flat.ears["b"].die()
    flat.run(20)
    flat.outposts.forget("b")
    flat.run(600)
    assert [e.room for e in flat.outposts.leaving()] == ["Kitchen"] and not flat.outposts.there
    flat.receiver()                                        # months later, after many starts
    flat.ears["b"].begin(flat.at)
    flat.run(25)
    assert flat.ears["b"].empty and flat.outposts.leaving() == []
    assert not flat.outposts.take()


# --- a new program ----------------------------------------------------------------------------
@pytest.mark.parametrize("way", [Way(), Way(lost=.25, seed=5)], ids=["good", "bad"])
def test_a_new_program_goes_to_the_ear_in_pieces(flat, way):
    flat.run(10)
    flat.to_ear["b"], states = way, set()
    assert flat.outposts.update("b", 2, IMAGE)
    assert not flat.outposts.update("b", 2, IMAGE)         # one after the other
    for _ in range(60):
        flat.run(1)
        states.add(flat.ear().state)
        if flat.ear().program == 2 and flat.ear().state == "on":
            break
    assert "silent" not in states and flat.ear().program == 2 and flat.ears["b"].starts == 2
    assert flat.outposts.refused("b") == {}


def test_a_program_that_does_not_work_there_is_not_tried_on(flat):
    flat.run(10)
    flat.ears["b"].good = False
    flat.outposts.update("b", 2, IMAGE)
    flat.run(40)
    assert flat.ear().state == "on" and flat.ear().program == 1
    assert set(flat.outposts.refused("b")) == {2}


def test_one_that_is_unplugged_meanwhile_gets_it_later(flat):
    flat.run(10)
    flat.outposts.update("b", 2, IMAGE * 30)
    flat.run(.3)
    flat.ears["b"].begin(flat.at)
    flat.run(40)
    assert flat.ear().program == 2 and flat.outposts.refused("b") == {}


# --- the thread and the port ------------------------------------------------------------------
def _threads():
    return [t for t in threading.enumerate() if t.name == "radio-outposts"]


def test_without_an_ear_there_is_no_thread_and_no_port(tmp_path, monkeypatch):
    monkeypatch.setattr(posts, "listen", lambda *_: pytest.fail("a port was opened"))
    asked = []
    out = posts.Outposts(Config(root=tmp_path), around=lambda: asked.append(1))
    out.want(WHO)
    out.want(None)
    assert not out.there and out.ears() == [] and out.take() == [] and not _threads()
    assert not asked and not list(tmp_path.rglob("*outposts*"))
    out.stop()


@pytest.fixture
def wire(tmp_path):
    """The receiver as it runs in the dashboard, on the loopback."""
    config = Config(root=tmp_path)
    for n, room in ((1, "Kitchen"), (2, "Office")):
        book.add(config, key_of(n), room, mac=f"02:00:00:00:0B:0{n}", network=ROUTER)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    lan = posts.ipaddress.ip_network("127.0.0.0/8")
    out = posts.Outposts(config, around=lambda: posts.Net(ROUTER, "lo", lan), port=port)
    yield types.SimpleNamespace(out=out, port=port, config=config)
    out.stop()
    assert not _threads()


def _until(true, *ears, limit=20.0):
    end = time.monotonic() + limit
    while time.monotonic() < end:
        for e in ears:
            e.step(time.monotonic())
        if true():
            return True
        time.sleep(.01)
    return False


def _plugged(wire, n=1, to="127.0.0.1", **more):
    ear = Plugged(key_of(n), wire.port, to, rates={ROUTER: 10, LAMP: 20}, **more)
    ear.ear.begin(time.monotonic())
    return ear


@pytest.mark.parametrize("to", ["127.0.0.1", "127.255.255.255"], ids=["address", "broadcast"])
def test_over_a_real_socket(wire, to):
    wire.out.want(WHO)
    ear = _plugged(wire, to=to)
    waves = []
    assert _until(lambda: waves.extend(wire.out.take()) or len(waves) > 20, ear)
    assert all(-.5 < w.at - time.monotonic() + 1 <= 1.5 for w in waves[-3:])
    ear.close()


def test_the_radar_never_waits(wire, monkeypatch):
    monkeypatch.setattr(wire.out, "_around", lambda: time.sleep(1.5))
    wire.out._next_look = -1e9
    time.sleep(.5)                                         # it looks around now, and hangs there
    t = time.monotonic()
    wire.out.want(WHO, {"b": [1]}), wire.out.take(), wire.out.want(None), wire.out.ears()
    assert time.monotonic() - t < .3


def test_a_flood_costs_little_and_the_other_ear_goes_on(wire):
    """20,000 packets a second: rubbish, forged ones of strangers, and forged ones that claim to
    come from an ear that there is."""
    wire.out.want(WHO)
    good = _plugged(wire)
    assert _until(lambda: wire.out.take(), good)
    r = random.Random(3)
    forged = o.HEAD.pack(b"SE", 1, b"w", o.ear_id(key_of(2)), 1, 2, 3) + r.randbytes(400)
    kinds = [r.randbytes(300), b"SE\1w" + r.randbytes(400), forged]
    sent, end, waves, seconds = 0, time.monotonic() + 3, 0, time.monotonic()
    busy = _cpu("radio-outposts")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("127.0.0.1", wire.port))
        while time.monotonic() < end:
            for _ in range(200):
                s.send(kinds[sent % 3])
                sent += 1
            good.step(time.monotonic())
            waves += len(wire.out.take())
            ahead = sent / 20000 - (time.monotonic() - seconds)
            if ahead > 0:
                time.sleep(ahead)
    took = time.monotonic() - seconds
    share = (_cpu("radio-outposts") - busy) / took
    print(f"{sent / took:.0f} packets a second, {share:.0%} of a core, {waves} waves")
    assert waves > 20 and share < .5
    assert wire.out.dropped["rubbish"] == wire.out.dropped["unknown"] == 0     # the kernel's work
    assert _until(lambda: wire.out.take(), good) and wire.out.ears()[0].state == "on"
    good.close()


def _cpu(name: str) -> float:
    """Seconds of a core that a thread of this process has had."""
    task = next(t.native_id for t in threading.enumerate() if t.name == name)
    fields = Path(f"/proc/self/task/{task}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / posts.os.sysconf("SC_CLK_TCK")


def test_a_port_that_is_taken_is_said_and_tried_again(wire, monkeypatch):
    monkeypatch.setattr(posts, "AGAIN_S", .3)
    wire.out.stop()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.bind(("0.0.0.0", wire.port))
        wire.out._end = False
        wire.out.look()
        assert _until(lambda: wire.out.ears()[0].say == posts.TAKEN)
    ear = _plugged(wire)
    wire.out.want(WHO)
    assert _until(lambda: wire.out.take(), ear)
    ear.close()


def test_the_thread_ends_with_the_last_ear_and_begins_with_the_next(wire):
    for letter in "bc":
        book.forget(wire.config, letter)
    for e in book.load(wire.config).gone:
        book.told(wire.config, e.id, True)
    wire.out.look()
    assert _until(lambda: not _threads())
    for n in range(5, 25):                                 # also in the moment in which it ends
        ear = book.add(wire.config, key_of(n), "Hall", mac="02:00:00:00:0C:01", network=ROUTER)
        wire.out.look()
        assert _threads()
        book.drop(wire.config, ear.letter)
        wire.out.look()
    assert _until(lambda: not _threads())
    with pytest.raises(OSError):                           # and no port stays open
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("127.0.0.1", wire.port))
            for _ in range(10):
                s.send(b"x")
                time.sleep(.01)


def test_the_filter_lets_only_our_ears_through():
    a, b = o.ear_id(key_of(1)), o.ear_id(key_of(2))
    s = posts.listen("lo", 0, [a, b])
    try:
        port = s.getsockname()[1]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
            for id_ in (a, 5, b):
                for mark in (b"SE", b"SF"):
                    for language in (1, 2):
                        c.sendto(o.HEAD.pack(mark, language, b"h", id_, 1, 0, 1),
                                 ("127.0.0.1", port))
        time.sleep(.1)
        got = []
        while True:
            try:
                got.append(o.HEAD.unpack(s.recv(100))[3])
            except BlockingIOError:
                break
        assert got == [a, b]
        posts._only(s, [5])
    finally:
        s.close()


def test_how_long():
    assert [posts.lasted(x) for x in (0, 40, 61, 7300, 90000)] \
        == ["1 second", "40 seconds", "1 minute", "2 hours", "1 day"]
