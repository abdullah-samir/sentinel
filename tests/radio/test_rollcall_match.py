# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Roll call: the comparison, what is read out of a run, and the words."""
import random
from dataclasses import asdict, dataclass

import pytest

from core.radio import protocol
from core.radio import rollcall_match as match
from core.radio import rollcall_run as from_run
from core.radio import rollcall_words as words
from core.radio.known import Device, Home, Known, Link, Point
from core.radio.rollcall_match import HERE, LATER, LEFT, UNKNOWN, Heard, Host, OnAir
from core.radio.rollcall_run import Lists

ROUTER, REPEATER, GUEST = "02:AA:00:00:00:10", "02:AA:00:00:00:40", "02:AA:00:00:00:18"
POINTS = {ROUTER, REPEATER, GUEST}
PI = "00:00:5E:00:53:FE"
LAMP, CAMERA, PHONE = "00:00:5E:00:53:08", "00:00:5E:00:53:10", "D2:00:5E:00:53:18"
T = 1_800_000_000.0


@dataclass
class Row:
    """A line of the board's list, as ``protocol.Station``; ``probes`` may come later."""
    mac: str
    bssid: str = ROUTER
    ap: bool = False
    rssi: object = -60
    ssid: str = "Lab-WiFi"
    ago: object = 0
    frames: object = 5
    data: object = None
    to: object = None
    open: object = None
    probes: object = None


def mac(i, start="00:00:5E"):
    return f"{start}:{i >> 16 & 255:02X}:{i >> 8 & 255:02X}:{i & 255:02X}"


def device(address, ip="", name="", **more):
    return Device(address.lower(), address, ip, name or f"device {address[-2:]}", **more)


def book(*devices):
    return Known(devices=devices, ready=True)


def home(link=True):
    return Home(points={ROUTER: Point(ROUTER, "Lab-WiFi", 6, "linked"),
                        REPEATER: Point(REPEATER, "Lab-WiFi", 6, "through"),
                        GUEST: Point(GUEST, "Lab-Guests", 6, "router")},
                router=("192.0.2.1", ROUTER), own=frozenset({PI}), ready=True,
                link=Link("wlan9", ROUTER, "Lab-WiFi", 6) if link else None)


def heard(address, bssid=ROUTER, **more):
    more.setdefault("ssid", "Lab-Guests" if bssid == GUEST else "Lab-WiFi")
    more.setdefault("last", T)
    return Heard(address, bssid, **more)


def call(stations, hosts, **more):
    more = {"main": {ROUTER, "Lab-WiFi"}, "aired": {ROUTER, REPEATER}, "router": ROUTER, **more}
    return match.compare(stations, hosts, bssids=POINTS, **more)


def silent(c):
    return [h.mac for h in c.silent]


# --------------------------------------------------------------------------- #
# the comparison
# --------------------------------------------------------------------------- #
def test_who_is_in_which_group():
    c = call([heard(LAMP), heard(CAMERA), heard(PHONE, then=LATER)],
             [Host(LAMP, "192.0.2.8"), Host("00:00:5E:00:53:90", "192.0.2.9")])
    assert (c.answered, c.heard, len(c.both), len(c.later), len(c.unheard)) == (2, 3, 1, 1, 1)
    assert silent(c) == [CAMERA]


def test_only_spoken_to_is_not_heard():
    c = call([heard(LAMP, itself=False), heard(CAMERA, itself=False)],
             [Host(LAMP, "192.0.2.8"), Host(ROUTER, "192.0.2.1")])
    assert (c.answered, c.heard, len(c.spoken), len(c.hinted), silent(c)) == (2, 1, 1, 1, [])


def test_a_guest_who_is_only_spoken_to_does_not_count_as_heard():
    c = call([heard(CAMERA, GUEST, itself=False), heard(LAMP, GUEST)], [Host(ROUTER, "192.0.2.1")])
    assert c.guests == 1 and [h.mac for h in c.hinted] == [CAMERA] and c.heard == 2


def test_a_host_that_was_only_overheard_did_not_answer():
    c = call([heard(LAMP)], [Host(LAMP, "192.0.2.8", False), Host(CAMERA, "192.0.2.9", False),
                             Host(ROUTER, "192.0.2.1")])
    assert (c.answered, c.overheard, silent(c), c.places) == (
        1, 2, [LAMP], {LAMP: "192.0.2.8"})
    # Its address in the book may be another one's by now: what counts is where it was overheard.
    lamp = device(LAMP, "192.0.2.77")
    reason = match.why(c.silent[0], lamp, {"192.0.2.77": CAMERA}, place=c.places[LAMP])
    assert reason == "overheard"
    assert match.ask_again([(c.silent[0], lamp, reason)], c.places) == [("192.0.2.8", LAMP)]


def test_the_router_counts_as_heard_when_its_beacons_were():
    host = [Host(ROUTER, "192.0.2.1")]
    assert (call([], host).heard, call([], host, aired=()).heard) == (1, 0)
    beacons = Heard(ROUTER, ROUTER, last=T, ears=("board",))             # as a row of the ear
    assert call([beacons], host, aired=()).heard == 1


def test_nobody_misses_the_boxs_own_equipment():
    for own in (REPEATER, "02:AA:00:00:00:12", PI):
        c = call([heard(own)], [], own_radios={PI})
        assert not silent(c) and c.heard == 0


def test_a_guest_network_is_counted_and_not_blamed():
    c = call([heard(CAMERA, GUEST), heard(LAMP)], [Host(LAMP, "192.0.2.8")])
    assert c.guests == 1 and not c.silent


def test_another_name_of_the_same_network_counts_when_the_scan_found_somebody_on_it():
    c = call([heard(CAMERA, REPEATER, ssid="Lab-2"), heard(LAMP, REPEATER, ssid="Lab-2")],
             [Host(LAMP, "192.0.2.8")])
    assert silent(c) == [CAMERA] and c.guests == 0


def test_a_repeater_that_renames_its_devices():
    for renamed in ("02:0F:B5:00:53:08", "00:01:02:00:53:08"):
        c = call([heard(LAMP, REPEATER)], [Host(renamed, "192.0.2.8")])
        assert len(c.both) == 1 and not c.silent and not c.unheard
    c = call([heard(LAMP, ROUTER)], [Host("00:01:02:00:53:08", "192.0.2.8")])
    assert len(c.silent) == 1 and len(c.unheard) == 1              # the router renames nobody
    c = call([heard(LAMP, REPEATER), heard("00:01:02:00:53:08", REPEATER)],
             [Host("02:0F:B5:00:53:08", "192.0.2.8")])
    assert len(c.silent) == 2 and len(c.unheard) == 1              # two like it: no guess


def test_two_lamps_from_one_box_stay_two():
    first, second = "00:00:5E:00:53:20", "00:00:5E:00:53:21"
    c = call([heard(first), heard(second)], [Host(first, "192.0.2.8")])
    assert len(c.both) == 1 and silent(c) == [second]
    known = book(device(first, "192.0.2.8", "lamp"))
    facts = words.facts_of(c, Lists(), known, home(), by="board")
    assert facts["unknown"]["n"] == 1 and not facts["missing"]       # never "lamp"


def test_a_repeater_that_answers_for_several_hides_who_is_who():
    lan = "02:AA:00:00:00:41"                              # numbered beside its radio
    hosts = [Host(lan, f"192.0.2.{n}") for n in (40, 41, 42)]
    c = call([heard(LAMP, REPEATER), heard(CAMERA, REPEATER), heard(mac(7), REPEATER),
              heard(PHONE)], hosts, shared={lan: 3})
    assert c.unclear == 3 and silent(c) == [PHONE]
    assert (c.answered, c.heard) == (3, 4)                 # nobody is counted twice


def test_a_host_without_a_hardware_address_is_found_by_where_it_was():
    c = call([heard(LAMP)], [Host("", "192.0.2.8")], last_ip={LAMP: "192.0.2.8"})
    assert len(c.both) == 1 and not c.silent


def test_who_left_before_the_scan_asked_is_not_missed():
    c = call([heard(PHONE, then=LEFT)], [])
    assert c.heard == 0 and not (c.silent or c.later or c.hinted)


def test_both_sums_hold_whatever_is_mixed():
    rng = random.Random(5)
    for _ in range(500):
        stations, hosts, devices = [], [], []
        for i in range(rng.randrange(40)):
            address = mac(i * 9, rng.choice(("00:00:5E", "D2:00:5E")))
            stations.append(heard(
                address, rng.choice((ROUTER, ROUTER, ROUTER, REPEATER, GUEST)),
                itself=rng.random() < .85, then=rng.choice((HERE, HERE, UNKNOWN, LATER, LEFT))))
            if rng.random() < .8:
                devices.append(device(address, f"192.0.2.{i + 2}", here=rng.choice(
                    (True, True, None, False))))
        for i in rng.sample(range(80), rng.randrange(40)):
            known = i < len(stations) and rng.random() < .9
            hosts.append(Host(stations[i].mac if known else mac(i + 5000),
                              f"192.0.2.{i + 2}", rng.random() < .9))
        shared = {hosts[0].mac: 3} if hosts and rng.random() < .2 else {}
        lists, known = Lists(hosts=hosts, shared=shared, aired={ROUTER}), book(*devices)
        c = from_run.call_of(stations, lists, home(rng.random() < .8), known)
        v = words.finish(words.facts_of(c, lists, known, home(), by="board"), T)
        assert v["answered"] == v["both"] + v["unheard"] == sum(h.answered for h in hosts)
        assert v["answered"] + v["overheard"] == len(hosts)
        assert v["heard"] == sum(v[k] for k in ("both", "missing_n", "since_run", "private",
                                                "behind", "not_asked")) + v["unknown"]["n"]
        assert v["only_spoken"] <= v["unheard"] and len(v["headline"]) <= 34


# --------------------------------------------------------------------------- #
# several ears
# --------------------------------------------------------------------------- #
def test_two_ears_make_one_device():
    [m] = match.merge([heard(LAMP, last=T - 50, rssi=-70, ears=("board",), then=HERE)],
                      [heard(LAMP, last=T, rssi=-80, ears=("kismet",))])
    assert (m.ears, m.rssi, m.then, m.last) == (("board", "kismet"), -70, HERE, T)


def test_its_own_frames_beat_what_others_sent_to_it():
    a = heard(LAMP, last=T, itself=False, ears=("kismet",))
    b = heard(LAMP, last=T - 90, rssi=-80, ears=("adapter",))
    for [m] in (match.merge([a], [b]), match.merge([b], [a])):
        assert m.itself and m.rssi == -80 and m.ears == ("adapter",)


def test_the_board_lost_it_before_the_scan_and_the_adapter_heard_it_afterwards():
    lost = heard(PHONE, last=T - 900, ears=("board",), then=LEFT)
    [m] = match.merge([lost], [heard(PHONE, last=T + 4000, ears=("adapter",))])
    assert m.then == LATER
    assert match.merge([lost], [lost])[0].then == LEFT


# --------------------------------------------------------------------------- #
# where was it when the scan asked?
# --------------------------------------------------------------------------- #
def test_where_it_was_when_the_scan_asked():
    once, twice = [(T, T + 95)], [(T, T + 95), (T + 7000, T + 7040)]
    for stays, asked, then in (
            ([[T - 100, T + 10]], once, HERE),
            ([[T - 900, T - 800], [T + 700, T + 720]], once, HERE),         # asleep in between
            ([[T - 9000, T - 8000], [T + 3000, T + 3100]], once, LATER),    # out, and back
            ([[T + 700, T + 720]], once, LATER),
            ([[T - 900, T - 800]], once, LEFT),
            ([[T + 1500, T + 3000]], twice, LATER),        # came and went between the two
            ([[T + 6000, T + 8000]], twice, HERE),         # there for the second one
            ([[T, T]], [], LATER)):                        # nobody knows when it asked
        assert match.when_asked(stays, asked) == then, stays


def test_when_the_scan_asked():
    steps = [{"module": "blue.passive_intel", "status": "ran", "seconds": 62.0,
              "chain_seconds": 2.0},
             {"module": "red.recon_nmap", "status": "ran", "seconds": 3600.0,
              "chain_seconds": 50.0}]
    recon = from_run.step_time(T, steps, "red.recon_nmap")
    assert recon == (T + 64, T + 3664)
    assert from_run.asked_times(recon, {"discovery": 95.7, "late_check": 35.5}) == [
        (T + 64, T + 64 + 95.7), (T + 3664 - 35.5, T + 3664)]
    assert from_run.asked_times((T, T + 60), {"discovery": "x"}) == [(T, T + 60)]
    assert from_run.step_time(T, [{**steps[1], "status": "skipped"}], "red.recon_nmap") is None
    assert from_run.step_time(T, [{"seconds": "?"}, {}], "red.recon_nmap") is None


# --------------------------------------------------------------------------- #
# the guess, and the second question
# --------------------------------------------------------------------------- #
def test_guesses_say_no_more_than_was_seen():
    lamp, taken = device(LAMP, "192.0.2.8"), {"192.0.2.9": CAMERA}

    def guess(s, known=lamp, **more):
        return match.why(s, known, taken, **more)
    assert guess(heard(LAMP), None) == "new" and guess(heard(PHONE), None) == "new_private"
    assert guess(heard(LAMP), device(LAMP, "192.0.2.9")) == "moved"
    assert guess(heard(LAMP), covers=lambda ip: False) == "not_asked"
    assert guess(heard(LAMP), device(LAMP, "192.0.2.8", here=False)) == "not_asked"
    assert guess(heard(LAMP, quiet=0.8)) == "rare"
    assert guess(heard(LAMP, quiet=0.1, rssi=-88)) == "weak"
    assert guess(heard(LAMP, quiet=0.1, rssi=-60)) == "often"
    assert guess(heard(LAMP, quiet=0.35, rssi=-60)) == guess(heard(LAMP)) == ""


def test_whom_the_scan_may_ask_again():
    lamp = device(LAMP, "192.0.2.8")
    assert match.ask_again([(heard(LAMP), lamp, "rare"),
                            (heard(CAMERA), device(CAMERA, "192.0.2.9"), "moved"),
                            (heard(PHONE), None, "new_private"),
                            (heard(mac(5)), device(mac(5)), "")]) == [("192.0.2.8", LAMP)]
    assert match.ask_again([(heard(LAMP), device(LAMP, "192.0.2.8", here=False), "")]) == []
    two = [(heard(LAMP), lamp, ""), (heard(CAMERA), device(CAMERA, "192.0.2.8"), "")]
    assert match.ask_again(two) == []                      # nobody knows whose address it is
    many = [(heard(mac(i)), device(mac(i), f"192.0.2.{i}"), "") for i in range(40)]
    assert len(match.ask_again(many)) == match.ASK_MAX


def test_after_the_second_question():
    other = mac(77)
    c = call([heard(LAMP, then=HERE), heard(CAMERA), heard(PHONE, then=LATER),
              heard(other, itself=False)], [Host(ROUTER, "192.0.2.1")])
    asked = {LAMP, CAMERA, PHONE, other}
    d = match.settle(c, asked, {CAMERA: "192.0.2.16"}, T + 60)
    assert silent(d) == [LAMP, PHONE] and not d.later      # asked now, here now, silent
    assert [(s.mac, h.ip) for s, h in d.both][-1] == (CAMERA, "192.0.2.16")
    assert d.answered == c.answered + 1 and d.heard == c.heard
    assert [h.mac for h in d.hinted] == [other]            # never heard itself: no claim
    e = match.settle(c, {other}, {other: "192.0.2.32"}, T + 60)
    assert (e.answered, e.heard, len(e.spoken), e.hinted) == (c.answered + 1, c.heard, 1, [])
    f = match.settle(c, set(), {}, T + 60)
    assert (silent(f), [h.mac for h in f.later]) == (silent(c), [PHONE])


def test_who_came_and_left_again_is_not_blamed_for_the_second_question():
    c = call([heard(PHONE, then=LATER, last=T - 4000)], [Host(ROUTER, "192.0.2.1")])
    d = match.settle(c, {PHONE}, {}, T)
    assert not d.silent and [h.mac for h in d.later] == [PHONE]


def test_one_that_was_only_overheard_and_answers_now_is_no_longer_only_overheard():
    c = call([heard(LAMP)], [Host(LAMP, "192.0.2.8", False), Host(ROUTER, "192.0.2.1")])
    d = match.settle(c, {LAMP}, {LAMP: "192.0.2.8"}, T)
    assert (c.answered, c.overheard, d.answered, d.overheard) == (1, 1, 2, 0)


# --------------------------------------------------------------------------- #
# the board's lists
# --------------------------------------------------------------------------- #
def feed(air, rows, n=1, every=30, at=T, known=()):
    for i in range(n):
        air.feed(rows, at + i * every, POINTS, known)
    return at + (n - 1) * every


def on_air(air, now, known=(), asked=(), since=None):
    return air.heard(now, known, asked, now - 3600 if since is None else since)


def test_strangers_and_neighbours():
    air = OnAir()
    end = feed(air, [Row(LAMP), Row(CAMERA, "02:BB:00:00:00:01"), Row(PHONE, data=0)], 5,
               known={LAMP})
    assert [h.mac for h in on_air(air, end, {LAMP})] == [LAMP]
    assert set(air.stations) == {LAMP}          # a neighbour's, and one who never got in


def test_an_unknown_device_needs_encrypted_data():
    air = OnAir()
    end = feed(air, [Row(CAMERA, data=0), Row(mac(3))], 30)
    assert not on_air(air, end)                 # a quarter of an hour, and never got in
    air.feed([Row(CAMERA, data=2)], end + 30, POINTS)
    [camera] = on_air(air, end + 30)
    assert camera.mac == CAMERA and camera.proven


def test_on_an_open_network_patience_is_the_only_sign():
    air = OnAir()
    rows = [Row(ROUTER, ap=True, open=True), Row(CAMERA, data=0)]
    end = feed(air, rows, 2)
    assert [h.mac for h in on_air(air, end)] == [ROUTER]
    end = feed(air, rows, 2, at=end + 30)
    assert [(h.mac, h.proven) for h in on_air(air, end)] == [(ROUTER, False), (CAMERA, False)]


def test_the_same_last_frame_is_not_new():
    air = OnAir()
    for i in range(8):
        air.feed([Row(LAMP, ago=30 * i)], T + 30 * i, POINTS, {LAMP})
    s = air.stations[LAMP]
    assert (s.rosters, s.last, s.silent) == (1, T, 7)


def test_a_device_that_is_only_spoken_to():
    air, known = OnAir(), {LAMP}
    end = feed(air, [Row(LAMP, rssi=None, frames=0, ago=None, to=3)], 4, known=known)
    [one] = on_air(air, end, known)
    assert not one.itself and one.rssi is None and one.last == end - match.ROSTER_S
    air.feed([Row(LAMP, rssi=-82, frames=0, ago=1, to=2)], end + 15, POINTS, known)
    assert not on_air(air, end + 15, known)[0].itself     # "ago" may be the access point's time
    air.feed([Row(LAMP, rssi=-82, frames=1, ago=4)], end + 30, POINTS, known)
    [one] = on_air(air, end + 30, known)
    assert (one.itself, one.rssi, one.last) == (True, -82, end + 26)
    quiet = OnAir()
    quiet.feed([Row(LAMP, rssi=None, frames=0, ago=None, to=0)], T, POINTS, known)
    assert not quiet.stations                              # a row alone means nothing


def test_a_lamp_that_only_looks_for_the_network_is_not_on_it():
    air = OnAir()
    end = feed(air, [Row(LAMP, data=3)], 4, known={LAMP})
    feed(air, [Row(LAMP, frames=2, probes=2, data=0, to=0)], 200, at=end + 30, known={LAMP})
    assert air.stations[LAMP].last == end and not on_air(air, end + 6000, {LAMP})


def test_a_flood_of_invented_addresses_pushes_nobody_out():
    air, known = OnAir(), {LAMP}
    feed(air, [Row(LAMP), Row(CAMERA, data=1)], 3, known=known)
    for i in range(100):                                   # with faked encrypted frames, too
        air.feed([Row(mac(64 * i + j, "0E:00:00"), data=1) for j in range(64)], T + 100 + i,
                 POINTS, known)
    assert len(air.stations) == match.STATIONS_MAX and {LAMP, CAMERA} <= set(air.stations)
    late = mac(9)
    air.feed([Row(late)], T + 300, POINTS, {LAMP, late})
    assert late in air.stations and len(air.stations) == match.STATIONS_MAX


def test_an_access_point_without_a_password_lets_the_newest_strangers_in():
    air = OnAir()
    for i in range(20):
        air.feed([Row(ROUTER, ap=True, open=True),
                  *(Row(mac(20 * i + j, "0E:00:00")) for j in range(20))], T + i, POINTS)
    assert len(air.stations) == match.STATIONS_MAX and mac(399, "0E:00:00") in air.stations


def test_memory_stays_small_for_a_week():
    air = OnAir()
    for i in range(7 * 288):                               # it speaks every five minutes and a bit
        at = T + i * 330
        air.feed([Row(LAMP)], at, POINTS, {LAMP})
        air.forget(at)
    s = air.stations[LAMP]
    assert len(s.stays) <= match.STAYS_MAX and at - s.stays[0][1] <= match.DAY_S
    assert len(air.listened) <= match.STAYS_MAX
    air.forget(at + 2 * match.DAY_S)
    assert not (air.stations or air.listened or air.points)


def test_the_clock_is_set():
    air, known = OnAir(), {LAMP}
    end = feed(air, [Row(ROUTER, ap=True), Row(LAMP)], 20, known=known)
    before = on_air(air, end, known, [(T, T + 90)])
    air.clock_moved(-9e5)
    after = on_air(air, end - 9e5, known, [(T - 9e5, T + 90 - 9e5)])
    assert [(h.mac, h.then, h.last + 9e5) for h in after] == [
        (h.mac, h.then, h.last) for h in before]
    assert air.listened_s(end - 9e5 - 300, end - 9e5) == 300


def test_a_clock_that_was_set_back_unnoticed_does_not_freeze_the_list():
    air = OnAir()
    feed(air, [Row(ROUTER, ap=True), Row(LAMP)], 3, at=T + 90000, known={LAMP})
    air.forget(T)
    assert not air.stations and not air.listened and not air.points
    end = feed(air, [Row(LAMP)], 3, known={LAMP})
    assert len(on_air(air, end, {LAMP})) == 1


def test_the_board_starts_again_in_the_middle_of_the_scan():
    air, known = OnAir(), {LAMP, CAMERA}
    feed(air, [Row(LAMP)], 20, known=known)                # silent for a quarter of an hour ...
    feed(air, [Row(LAMP), Row(CAMERA)], 20, at=T + 1500, known=known)
    by = {h.mac: h.then for h in on_air(air, T + 2070, known, [(T + 800, T + 900)])}
    assert by == {LAMP: HERE, CAMERA: LATER}               # ... in which the scan asked


def test_hostile_lines_are_harmless():
    air = OnAir()
    for junk in ({"mac": 5}, {"mac": "x" * 9000}, {"mac": LAMP, "bssid": ROUTER, "n": -3},
                 {"mac": LAMP, "bssid": ROUTER, "n": 1e99, "ago": 10 ** 30},
                 {"mac": LAMP, "bssid": ROUTER, "ssid": "\x00<b>\u202e" * 40, "n": 2, "ago": 0,
                  "d": True}, {"mac": "FF:FF:FF:FF:FF:FF", "bssid": ROUTER, "n": 5},
                 {"mac": LAMP, "bssid": ROUTER, "n": 1, "ago": 86400}):
        said = protocol.parse({"t": "wifi_roster", "stations": [junk, junk, None, 7]})
        air.feed(said.stations, T, POINTS, {LAMP}, said.part, said.more)
    assert set(air.stations) <= {LAMP}
    assert all(h.last <= T for h in on_air(air, T, {LAMP}))


# --------------------------------------------------------------------------- #
# out of a run
# --------------------------------------------------------------------------- #
def host(ip, address="", confirmed=True, **more):
    extra = {"discovery": {"confirmed": confirmed}, **more.pop("extra", {})}
    return {"ip": ip, "mac": address.lower(), "kind": "host", "alive": True, "extra": extra,
            **more}


def client(address, bssid=ROUTER, signal="-61", by="airodump-ng"):
    return {"ip": address, "mac": address, "kind": "wifi_client", "signal": signal,
            "extra": {"observed_by": by, "bssid": bssid}}


def run(*assets, steps=True, **more):
    """A scan as v5 saves it: it asks from second 60 on, listens at the end."""
    took = [("blue.passive_intel", 60), ("red.recon_nmap", 1000), ("blue.kismet_monitor", 91),
            ("red.wifi_scan", 39)]
    stats = {"network": {"gateway": "192.0.2.1", "scanner_ips": ["192.0.2.2"],
                         "lans": ["192.0.2.0/24"]}}
    if steps:
        stats["steps"] = [{"module": m, "status": "ran", "seconds": s, "chain_seconds": 0}
                          for m, s in took]
        stats["recon"] = {"stages": {"discovery": 90, "late_check": 40}}
    return {"run_id": "2027-01-15_08-00_x_000001", "workflow": "full_spectrum",
            "target": "192.0.2.0/24", "started_at": "2027-01-15T08:00:00Z",
            "finished_at": "2027-01-15T08:20:00Z", "findings": [], "assets": list(assets),
            "stats": stats, **more}


def test_the_two_lists_of_a_run():
    lists = from_run.read_run(run(
        host("192.0.2.2", PI), host("192.0.2.1", ROUTER, extra={"wifi": {
            "role": "access point", "ap": ROUTER, "seen_by": "kismet"}}),
        host("192.0.2.8", LAMP, extra={"wifi": {
            "role": "client", "ap": ROUTER, "ssid": "Lab-WiFi", "signal": "-71",
            "seen_by": "airodump-ng"}}),
        host("192.0.2.9", CAMERA, confirmed=False), client(PHONE, signal="-1", by="kismet")))
    began = 1_800_000_000.0
    assert lists.hosts == [Host(ROUTER, "192.0.2.1"), Host(LAMP, "192.0.2.8"),
                           Host(CAMERA, "192.0.2.9", False)]
    assert lists.asked == [(began + 60, began + 150), (began + 1020, began + 1060)]
    assert [(h.mac, h.rssi, h.itself, h.ears) for h in lists.heard] == [
        (LAMP, -71, True, ("adapter",)), (PHONE, None, False, ("kismet",))]
    assert lists.heard[0].last == began + 1190 and lists.aired == {ROUTER}
    assert from_run.listened(lists) == ({"2.4": 10, "5": 0}, "adapter")               # it hops over 13 channels
    assert lists.covers("192.0.2.77") and not lists.covers("198.51.100.1")
    assert not lists.covers("") and Lists().covers("198.51.100.1")


def test_a_row_without_a_strength_is_nobody_heard():
    """airodump-ng lists a device also when only the access point spoke to it."""
    known = book(device(LAMP, "192.0.2.8"), device(CAMERA, "192.0.2.9"))
    for nothing in ("-1", "", "0", "x"):
        lists = from_run.read_run(run(host("192.0.2.9", CAMERA, extra={"wifi": {
            "role": "client", "ap": ROUTER, "signal": nothing}}), client(LAMP, signal=nothing)))
        c = from_run.call_of(from_run.ours(lists, POINTS), lists, home(), known)
        facts = words.facts_of(c, lists, known, home(), by="adapter")
        assert (facts["only_spoken"], facts["heard"], facts["missing_n"]) == (1, 0, 0)


def test_who_stands_in_no_list():
    """The repeater, the box's own adapter, a neighbour's phone, a stranger, a guest."""
    known = book(device(LAMP, "192.0.2.8"), device(CAMERA, "192.0.2.9"))
    lists = from_run.read_run(run(
        host("192.0.2.1", ROUTER), host("192.0.2.8", LAMP), client(LAMP), client(REPEATER),
        client(PI), client(mac(50), "02:BB:00:00:00:01"), client(mac(51), ""),
        client(CAMERA, GUEST), {**host(GUEST), "kind": "wifi_ap", "mac": GUEST}))
    c = from_run.call_of(from_run.ours(lists, POINTS), lists, home(), known)
    facts = words.facts_of(c, lists, known, home(), by="adapter")
    assert facts["not_asked"] == 1 and facts["both"] == 2          # the lamp, and the router
    assert not facts["missing"] and not facts["unknown"]["n"]


def test_old_and_odd_runs():
    old = run({"ip": "192.0.2.8", "mac": LAMP, "alive": True, "open_ports": [80]},
              {"ip": "192.0.2.9", "alive": True, "discovered_by": ["passive"]},
              {"ip": LAMP, "kind": "wifi_client", "signal": "-60"}, steps=False)
    lists = from_run.read_run(old)
    assert [h.answered for h in lists.hosts] == [True, False]
    assert lists.asked == [] and from_run.listened(lists) == ({"2.4": 0, "5": 0}, "adapter")
    for broken in ({}, {"assets": [None, 5, {}, {"kind": "wifi_client"}, {"kind": "host"}]},
                   {"stats": [], "assets": None, "started_at": 7}, {"stats": {"steps": [3, {}]}},
                   {"stats": {"steps": 5}, "assets": 5, "started_at": "2027-01-15T08:00:00Z"},
                   run(host("192.0.2.8", LAMP, extra={"wifi": "x"}), stats={"recon": 3})):
        lists = from_run.read_run(broken)
        c = from_run.call_of(from_run.ours(lists, POINTS), lists, home(), Known())
        assert c.heard == 0 and from_run.listened(lists)[1] == ""


def test_a_minute_of_the_adapter_on_the_own_channel():
    table = ([{"bssid": ROUTER, "essid": "Lab-WiFi", "signal": "-50", "beacons": 500},
              {"bssid": "02:BB:00:00:00:01", "essid": "Next door", "signal": "-70"},
              {"bssid": GUEST, "essid": "", "signal": "", "beacons": 0}],
             [{"mac": LAMP, "bssid": ROUTER, "signal": "-72", "packets": 9},
              {"mac": CAMERA, "bssid": ROUTER, "signal": "", "packets": 3},
              {"mac": PHONE, "bssid": "(not associated)", "signal": "-60", "packets": 1}])
    rows = from_run.from_table(table, 60, POINTS, at=T)
    assert [(h.mac, h.itself, h.first, h.last) for h in rows] == [
        (ROUTER, True, T - 60, T), (LAMP, True, T - 60, T), (CAMERA, False, T - 60, T)]
    c = from_run.call_of(rows, Lists(hosts=[Host(ROUTER, "192.0.2.1")]), home(), Known())
    assert len(c.both) == 1 and silent(c) == [LAMP]
    assert from_run.from_table(([], []), 60, POINTS) == []


def test_rows_go_through_json_and_back():
    row = heard(LAMP, rssi=-61, first=T - 5, ears=("board",), then=HERE, quiet=.25, proven=True)
    assert from_run.from_rows([{**asdict(row), "ears": ["board"]}, 7, {"mac": "x"}]) == [row]
    assert from_run.from_rows(None) == []
    [odd] = from_run.from_rows([{"mac": LAMP, "rssi": "x", "last": None, "ears": 5}])
    assert (odd.rssi, odd.last, odd.ears, odd.itself, odd.then) == (None, 0, (), False, UNKNOWN)


# --------------------------------------------------------------------------- #
# the words
# --------------------------------------------------------------------------- #
def facts(**more):
    base = words.facts_of(match.Call(), Lists(), Known(), Home(), by="board", seconds=3600)
    return {**base, "answered": 20, "both": 19, "heard": 19, "unheard": 1, **more}


def finish(more=None, age=7200, **how):
    end = T - age
    return words.finish(facts(**(more or {})), T, run={"id": "x", "at": end - 60, "end": end,
                                                       "workflow": "w"},
                        **{"source": "live", **how})


ONE = [{"guess": "", "name": "lamp"}]


def unknown(n, proven=True):
    return {"n": n, "proven": proven, "list": [{"mac": LAMP}]}


@pytest.mark.parametrize("more, how, headline, level", [
    ({"answered": None}, {}, "Nothing to compare", "none"),
    ({"heard": 0, "both": 0}, {}, "No device heard", "none"),
    ({"apart": True, "missing_n": 15}, {}, "Most did not answer", "note"),
    ({"unknown": unknown(1)}, {"age": 9 * 86400}, "1 unknown device heard", "warn"),
    ({"unknown": unknown(1)}, {"age": 9 * 86400, "source": "scan"}, "The scan is 9 days old",
     "note"),
    ({"unmet": 3}, {}, "3 heard, no\u00a0answer", "note"),
    ({"heard": 1, "both": 1, "points": 1}, {}, "Only your router was heard", "none"),
    ({"heard": 2, "both": 2, "points": 2}, {}, "Only your access points were heard", "none"),
    ({"hinted": 1}, {}, "All 19 we heard answered", "none"),
    ({}, {"deaf": "x"}, "All 19 we heard answered", "none"),
    ({"unknown": unknown(2, False), "missing_n": 1}, {}, "2 unknown devices heard", "note"),
    ({"missing_n": 1, "missing": ONE}, {"age": 9.5 * 86400}, "The scan is 9 days old", "note"),
    ({"missing_n": 1, "missing": ONE}, {}, "1 heard, no\u00a0answer", "note"),
    ({"unknown": unknown(1), "missing_n": 3}, {"guarded": True}, "3 heard, no\u00a0answer",
     "note"),
    ({"unknown": unknown(1), "heard": 20}, {"guarded": True}, "19 of 20 we heard answered", "none"),
    ({"since_run": 1, "heard": 20}, {}, "19 of 20 we heard answered", "none"),
    ({}, {}, "All 19 we heard answered", "good"),
    ({"heard": 1, "both": 1}, {}, "The one we heard answered", "good"),
    ({}, {"source": "scan"}, "All 19 we heard answered", "none"),
    ({}, {"age": 2 * 86400}, "All 19 we heard answered", "none"),
    ({}, {"age": -3 * 86400}, "All 19 we heard answered", "none"),
    ({"more": True}, {}, "All 19 we heard answered", "none"),
    ({"listened": {"seconds": 540, "by": "board"}}, {}, "All 19 we heard answered", "none")])
def test_the_headline(more, how, headline, level):
    v = finish(more, **how)
    assert (v["state"], v["headline"], v["level"]) == ("ok", headline, level)


def test_no_headline_is_too_long():
    for n in (0, 1, 2, 10, 99, 100, 999):
        for more in ({"answered": n, "heard": n, "both": n}, {"missing_n": n},
                     {"unknown": unknown(n)}, {"heard": 999, "both": n}):
            for age in (0, 999 * 86400):
                assert len(finish(more, age=age)["headline"]) <= 34


def test_the_notes_say_each_number_that_is_not_nothing():
    assert finish({"unheard": 0})["notes"] == ["This appliance itself is not counted."]
    many = finish({"unheard": 10, "only_spoken": 6, "overheard": 3, "not_asked": 2,
                   "since_run": 3, "private": 2, "behind": 3, "unknown": unknown(2),
                   "more": True, "asked": {"n": 16, "left": 2, "back": []}, "missing_n": 1,
                   "missing": [{"guess": "overheard"}]}, guarded=True)
    assert many["notes"] == [
        "10 answered, but were not heard: on a cable or 5\u00a0GHz, too far away, or quiet. "
        "Your router talks to 6 of them.",
        "2 more were only overheard on the network: they did not answer.",
        "2 were not asked: on another Wi-Fi of yours, or outside this scan.",
        "3 were perhaps not here when the scan asked.",
        "2 use made-up addresses, as phones do.",
        "3 behind your repeater cannot be told apart.",
        "2 unknown devices: see Radio guard.",
        "2 were not asked again: 16 at most in one scan.",
        "There may be more devices than the board can list.",
        "This appliance itself is not counted."]
    assert many["unknown"] == {"n": 2, "proven": True, "list": []}    # the guard shows them
    one = finish({"unheard": 1, "only_spoken": 1, "overheard": 1, "not_asked": 1,
                  "since_run": 1, "private": 1, "behind": 1, "unknown": unknown(1),
                  "asked": {"n": 16, "left": 1, "back": []}}, guarded=True)
    assert len(one["notes"]) == 9 and all(n.startswith("1 ") for n in one["notes"][:-1])
    assert one["notes"][0].endswith("or quiet. Your router talks to it.")


def test_a_run_that_asked_nobody_or_had_no_ear():
    v = finish({"missing": ONE, "missing_n": 1}, nobody_asked=True)
    assert (v["headline"], v["heard"], v["answered"], v["missing"]) == (
        "Nothing to compare", 19, None, [])
    deaf = words.finish(words.facts_of(match.Call(), Lists(hosts=[Host(LAMP)]), Known(), Home()),
                        T)
    assert deaf["headline"] == "Nothing to compare" and deaf["heard"] is None
    assert deaf["notes"] == [] and deaf["listened"] == {"seconds": 0, "by": ""}


def test_one_cause_for_nearly_all_names_nobody():
    names = [device(mac(i), f"192.0.2.{i + 2}") for i in range(20)]
    lists = Lists(hosts=[Host(ROUTER, "192.0.2.1")], aired={ROUTER})
    for n, apart in ((19, True), (3, False)):
        c = call([heard(d.mac) for d in names[:n]], lists.hosts)
        v = words.finish(words.facts_of(c, lists, book(*names), home(), by="board"), T)
        assert (v["apart"], v["missing_n"], bool(v["missing"])) == (apart, n, not apart)
    c = call([heard(d.mac) for d in names], [Host(d.mac, d.ip) for d in names[:12]])
    assert not words.facts_of(c, lists, book(*names), home(), by="board")["apart"]


def test_one_answer_on_the_wifi_proves_that_nobody_is_kept_apart():
    names = [device(mac(i), f"192.0.2.{i + 2}") for i in range(6)]
    router, cable = Host(ROUTER, "192.0.2.1"), Host(mac(77), "192.0.2.77")
    for ear, apart in ((True, False), (False, False)):               # or only spoken to
        rows = [heard(d.mac) for d in names[:5]] + [heard(names[5].mac, itself=ear)]
        c = call(rows, [router, cable, Host(names[5].mac, names[5].ip)])
        v = words.facts_of(c, Lists(aired={ROUTER}), book(*names), home(), by="board")
        assert v["apart"] is apart and v["missing_n"] == len(v["missing"]) == 5
    c = call([heard(d.mac) for d in names], [router, cable])         # a cable proves nothing
    assert words.facts_of(c, Lists(aired={ROUTER}), book(*names), home(), by="board")["apart"]


def test_far_away_is_not_asleep():
    assert match.why(heard(LAMP, rssi=-91, quiet=.7), device(LAMP, "192.0.2.8"), {}) == "weak"


def test_long_lists_are_cut_and_the_numbers_are_not():
    many = [device(mac(i), f"192.0.2.{i + 2}", f"device {i:03}") for i in range(200)]
    hosts = [Host(d.mac, d.ip) for d in many[:130]]
    c = call([heard(d.mac) for d in many], hosts)
    v = words.facts_of(c, Lists(hosts=hosts), book(*many), home(), by="board")
    assert (v["missing_n"], len(v["missing"]), v["missing"][0]["name"]) == (70, 64, "device 130")
    assert (v["both"], len(v["names"]["both"])) == (130, 64)


def test_the_row_of_a_device():
    known = book(device(LAMP, "192.0.2.8", "lamp", kind="smart_device"),
                 device(CAMERA, "192.0.2.9", "Camera", kind="camera", here=None),
                 device(mac(9), "192.0.2.10", "Plug"))
    c = call([heard(LAMP, rssi=-71, quiet=.8), heard(CAMERA), heard(mac(9))],
             [Host(ROUTER, "192.0.2.1"), Host(mac(9), "192.0.2.99", False)])
    lists = Lists(hosts=[], taken={"192.0.2.9": mac(4)})
    camera, lamp, plug = words.facts_of(c, lists, known, home(), by="board", now={LAMP},
                                        asked={LAMP, CAMERA})["missing"]
    assert lamp == {"mac": LAMP, "key": LAMP.lower(), "name": "lamp", "ip": "192.0.2.8",
                    "kind": "Smart-home device", "signal": "fair", "now": True, "guess": "rare",
                    "short": "perhaps asleep", "scan": True, "band": "2.4",
                    "why": "It is heard rarely: it may be asleep. Wake it, then call again."}
    assert (camera["kind"], camera["guess"], camera["scan"], camera["now"]) == (
        "", "moved", False, False)
    assert (plug["ip"], plug["short"]) == ("192.0.2.99", "only overheard")
    [silent_one] = words.facts_of(call([heard(LAMP)], []), Lists(), known, home(), by="adapter",
                                  asked={LAMP})["missing"]
    assert silent_one["short"] == "asked twice, silent"


def test_who_answered_the_second_question_is_named():
    known = book(device(LAMP, "192.0.2.8", "lamp"))
    c = match.settle(call([heard(LAMP)], []), {LAMP}, {LAMP: "192.0.2.8"}, T)
    v = words.facts_of(c, Lists(), known, home(), by="adapter", asked={LAMP}, left=3,
                       back={LAMP: "192.0.2.8"})
    assert v["asked"] == {"n": 1, "left": 3, "back": [
        {"mac": LAMP, "key": LAMP.lower(), "name": "lamp", "ip": "192.0.2.8"}]}
    assert v["names"]["both"] == [{"key": LAMP.lower(), "name": "lamp", "band": "2.4"}]
    assert not v["missing"]


def test_a_stored_record_comes_back_as_it_was():
    known = book(device(LAMP, "192.0.2.8", "lamp"))
    c = call([heard(LAMP), heard(mac(4))], [Host(ROUTER, "192.0.2.1")])
    made = words.finish(words.facts_of(c, Lists(), known, home(), by="adapter", seconds=69,
                                       maker=lambda m: "Example"), T, source="scan")
    again = words.finish(words.facts_in(made), T, source="scan")
    assert again == made
    for nothing in (None, [], {}, {"answered": None}, {"answered": 3}, {"answered": "3"},
                    {"answered": 1, "heard": 1, "both": -1, "unheard": 0}):
        assert words.facts_in(nothing) is None
    odd = words.facts_in({"answered": 1, "heard": 1, "both": 1, "unheard": 0, "missing": [
        5, {"name": ["x"], "why": "\x00a\nb"}], "unknown": 3, "listened": {"by": "ear"},
        "names": {"both": {}}, "missing_n": True})
    assert odd["missing"][0]["why"] == "a b" and odd["missing"][0]["name"] == ""
    assert words.finish(odd, T, source="scan")["state"] == "ok"


def test_no_text_calls_a_device_lost_or_everything_well():
    texts = [t for pair in (*words.GUESS.values(), words.ASKED_TWICE, words.ASKED_AGAIN)
             for t in pair]
    texts += [words.NO_ROUTER, words.NO_DEVICE, words.NOT_LONG]
    texts += [words.NEVER, words.RUNNING, words.APART, words.not_now("x.", True),
              words.not_now("", False), *words.EARS.values()]
    texts += [t for about in (words.READING, words.NOT_CALLED, words.NOT_READABLE,
                              words.SWITCHED_OFF, words.NOT_LISTENING, words.NOT_KNOWN,
                              words.learning(T), words.other_channel(6, 11)) for t in about[1:3]]
    texts += [words.unknown_why(n, p) for n in (1, 2, 21) for p in (True, False)]
    texts += finish({"unheard": 5, "private": 1, "behind": 1, "not_asked": 1, "unmet": 2,
                     "hinted": 2, "later_scan": 2})["notes"]
    for text in texts:
        assert not {"missing", "gone", "safe", "clear"} & set(
            text.lower().replace(".", " ").replace(",", " ").split()), text
        assert "!" not in text


def test_times_in_words():
    assert [words.spell(s) for s in (9, 119, 120, 3599, 3600, 8700)] == [
        "9 s", "119 s", "2 min", "59 min", "1 h", "2 h 25 min"]
    assert words.heard_for({"seconds": 0, "by": "adapter"}) == "not known"
    assert words.heard_for({"seconds": 9, "by": "adapter"}) == "about 9 s"
    assert words.heard_for({"seconds": 7200, "by": "board"}) == "2 h"
    assert "another one" in words.other_channel(6, None)[2]
