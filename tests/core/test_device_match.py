"""Which sightings of many scans are the same device: once per device, never two in one."""
import itertools
import random

import pytest

from core.device_match import (SELF, UNKNOWN_TIME, Sighting, addresses_by_mac, assign, clean_ip,
                               clean_mac, contradict, device_count, same_mac, shared_macs)
from core.schema import moment

DAY = 86400.0
A, B, C = (f"00:00:5e:00:53:0{i}" for i in "abc")


def at(day, ip, mac="", own=False, **asset):
    """One host in the scan of that day (whole number = the scan)."""
    return Sighting(run=int(day), when=day * DAY, ip=ip, mac=mac, own=own, asset=asset)


def named(source, name):
    return {"extra": {"identity": {"names": [{"source": source, "name": name}]}}}


def test_one_device_through_all_its_addresses():
    assert assign([at(3, "192.0.2.8", A), at(2, "192.0.2.5"), at(1, "192.0.2.5", A)]) == [A, A, A]
    # ... and one that never showed a MAC is known by its address
    assert assign([at(2, "192.0.2.6"), at(1, "192.0.2.6")]) == ["192.0.2.6"] * 2


def test_an_address_belongs_to_whoever_held_it_at_that_time():
    was, then, now = at(1, "192.0.2.5", A), at(1.01, "192.0.2.5"), at(60, "192.0.2.5", B)
    assert assign([now, then, was]) == [B, A, A]             # minutes after A, months before B
    assert assign([now, at(59, "192.0.2.5"), was]) == [B, B, A]


def test_a_device_is_at_one_address_per_scan():
    # A moved to .7; whatever is overheard at .5 in the same scan is another device
    assert assign([at(2, "192.0.2.7", A), at(2, "192.0.2.5"), at(1, "192.0.2.5", A)]) \
        == [A, "192.0.2.5", A]
    # a scan without MACs saw both addresses A ever had: only one of them can be A
    keys = assign([at(3, "192.0.2.7", A), at(2, "192.0.2.5"), at(2, "192.0.2.7"),
                   at(1, "192.0.2.5", A)])
    assert sorted(keys[1:3]) == sorted([A, keys[1] if keys[1] != A else keys[2]])
    assert keys.count(A) == 3


def test_what_a_host_says_about_itself_outweighs_its_address():
    lamp, pc = named("mDNS", "hall-lamp"), named("mDNS", "study-pc")
    assert assign([at(2, "192.0.2.5", **pc), at(1, "192.0.2.5", A, **lamp)]) == ["192.0.2.5", A]
    # two sources name one device differently: no contradiction
    assert assign([at(2, "192.0.2.5", **named("router", "ESP-1A2B")),
                   at(1, "192.0.2.5", A, **lamp)]) == [A, A]
    # open ports change; on their own they do not make it another device
    assert assign([at(2, "192.0.2.5", open_ports=[23]),
                   at(1, "192.0.2.5", A, open_ports=[80])]) == [A, A]


def test_a_name_finds_the_device_again_after_a_new_lease():
    lamp = {"hostname": "hall-lamp.lan"}
    moved = [at(2, "192.0.2.9", hostname="Hall-Lamp"), at(1, "192.0.2.5", A, **lamp)]
    assert assign(moved) == [A, A]
    # a name two hosts have in one scan, or that anybody may have, says nothing
    assert assign([*moved, at(2, "192.0.2.10", hostname="hall-lamp")])[0] == "192.0.2.9"
    assert assign([*moved, at(3, "192.0.2.11", B, **lamp)])[0] == "192.0.2.9"
    assert assign([at(2, "192.0.2.9", hostname="localhost"),
                   at(1, "192.0.2.5", A, hostname="localhost")]) == ["192.0.2.9", A]
    # and it is not at two addresses at once
    assert assign([at(1, "192.0.2.9", hostname="hall-lamp"), at(1, "192.0.2.5", A, **lamp)]) \
        == ["192.0.2.9", A]


def test_the_appliance_is_one_device_and_nobody_else_is():
    old, new = at(1, "192.0.2.99", own=True), at(5, "192.0.2.80", own=True)
    assert assign([new, old]) == [SELF, SELF]
    # scan 5 says which address was its own, so .99 has passed to somebody else
    assert assign([new, at(5, "192.0.2.99"), old], own_known={5}) == [SELF, "192.0.2.99", SELF]
    # a scan that did not say so, made while the appliance still had that address
    assert assign([new, at(2, "192.0.2.99"), old]) == [SELF, SELF, SELF]


def test_a_repeater_answers_for_several_devices():
    behind = [at(1, f"192.0.2.{n}", C) for n in (20, 21, 22)]
    assert shared_macs(behind) == {C}
    assert assign([*behind, at(2, "192.0.2.21", C)]) \
        == ["192.0.2.20", "192.0.2.21", "192.0.2.22", "192.0.2.21"]
    two = [at(1, "192.0.2.20", C, open_ports=[80]), at(1, "192.0.2.21", C, open_ports=[22])]
    assert shared_macs(two) == {C}                             # each has what the other lacks
    # one device that got a new address during the scan, or has IPv4 and IPv6
    assert assign([at(1, "192.0.2.20", C, open_ports=[80]), at(1, "192.0.2.21", C)]) == [C, C]
    assert assign([at(1, "192.0.2.20", C), at(1, "2001:db8::20", C), at(1, "2001:db8::21", C)]) \
        == [C, C, C]


def test_contradictions():
    router = {"device_type": "Router / gateway", "device_reasoning": "UPnP device type"}
    assert not contradict({}, {}) and not contradict(router, {})
    assert contradict({"open_ports": [80]}, {"open_ports": [22]})
    assert not contradict({"open_ports": [80, 22]}, {"open_ports": [22]})
    assert not contradict({"open_ports": [22, 40000]}, {"open_ports": [22, 50000]})   # client ends
    assert not contradict({"ports": [{"port": 53, "proto": "udp"}]}, {"open_ports": [22]})
    assert contradict(named("mDNS", "a-lamp"), named("mDNS", "b-lamp"))


def test_scans_without_a_usable_time_count_as_the_oldest():
    odd = Sighting(run=7, when=UNKNOWN_TIME, ip="192.0.2.5")
    assert assign([at(1, "192.0.2.5", A), odd]) == [A, A]
    assert assign([at(9, "192.0.2.5", B), at(1, "192.0.2.5", A), odd])[2] in (A, B)
    assert assign([]) == []


@pytest.mark.parametrize("text, expected", [
    ("2001:DB8:0:0::5", "2001:db8::5"), (" 192.0.2.5 ", "192.0.2.5"), ("Hall", "Hall"),
    (None, ""), (5, "5")])
def test_one_spelling_per_address(text, expected):
    assert clean_ip(text) == expected


@pytest.mark.parametrize("text, expected", [
    ("00-00-5E-00-53-0A", A), ("00:00:5e:00:53:0a", A), ("00:00:00:00:00:00", ""),
    ("ff:ff:ff:ff:ff:ff", ""), ("", ""), (None, ""), ("no mac", ""), ("\udce9" * 6, "")])
def test_one_spelling_per_mac_and_none_for_what_is_no_device(text, expected):
    assert clean_mac(text) == expected


def test_times():
    assert moment("2026-03-01T10:00:00Z") == moment("2026-03-01T12:00:00+02:00") \
        == moment("2026-03-01T10:00:00")
    for odd in (None, "", "yesterday", 5, "2026-99-01", []):
        assert moment(odd) == UNKNOWN_TIME


def test_whatever_the_scans_say_the_rules_hold():
    """Random small networks: the same answer in any order, everybody has a key, a MAC is one
    device, and nobody without one is given to a device seen elsewhere in that scan."""
    rnd = random.Random(5)
    for _ in range(300):
        sightings = []
        for run in range(rnd.randint(1, 5)):
            for last in rnd.sample(range(1, 7), rnd.randint(1, 5)):
                sightings.append(at(run + 1, f"192.0.2.{last}", rnd.choice(["", "", A, B, C]),
                                    own=rnd.random() < .1,
                                    **rnd.choice([{}, {"hostname": "lamp"}, {"hostname": "pc"},
                                                  {"open_ports": [22]}, {"open_ports": [80]}])))
        known = {r for r in range(1, 6) if rnd.random() < .3}
        keys = assign(sightings, known)
        order = rnd.sample(range(len(sightings)), len(sightings))
        assert [keys[i] for i in order] == assign([sightings[i] for i in order], known)
        shared = shared_macs(sightings)
        for s, key in zip(sightings, keys):
            assert key == (SELF if s.own else s.mac if s.mac and s.mac not in shared else key)
            assert key in (SELF, A, B, C, s.ip)
        for (s, k), (t, m) in itertools.combinations(zip(sightings, keys), 2):
            if s.run == t.run and k == m != SELF and s.ip != t.ip:
                assert s.mac and t.mac                       # only its MAC may say that


def seen_at(when=None, mac=A, **asset):
    return {"alive": True, "mac": mac, "kind": "host",
            "extra": {"discovery": {"first_seen_s": when} if when is not None else {}}, **asset}


def test_the_main_address_of_a_device_shows_ports_or_is_the_last_one():
    hosts = {"10.0.0.7": seen_at(15.8), "10.0.0.3": seen_at(7942.7, open_ports=[46888]),
             "10.0.0.2": seen_at(1.0, B), "10.0.0.5": seen_at(9674.2, B),
             "10.0.0.57": seen_at(2.0, C, open_ports=[6053]), "10.0.0.104": seen_at(7942.7, C),
             "10.0.0.9": seen_at(3.0, ""), "10.0.0.8": {"mac": None, "extra": "odd"}}
    assert addresses_by_mac(hosts) == {A: ["10.0.0.3", "10.0.0.7"], B: ["10.0.0.5", "10.0.0.2"],
                                       C: ["10.0.0.57", "10.0.0.104"]}
    assert len(same_mac(hosts)[0]) == 3 and same_mac(hosts)[1] == []


def test_devices_are_counted_once_and_those_behind_a_repeater_each():
    def count(hosts, **more):
        return device_count({"target": "10.0.0.0/24", "assets": [
            {"ip": ip, **a} for ip, a in hosts.items()], **more})
    pair = {"10.0.0.7": seen_at(1.0), "10.0.0.3": seen_at(2.0)}
    assert count(pair) == 1 and count({**pair, "10.0.0.9": seen_at(3.0, "")}) == 2
    assert count({**pair, "10.0.0.4": seen_at(3.0)}) == 3               # three: a repeater
    assert count({"10.0.0.7": seen_at(1.0, open_ports=[22]),
                  "10.0.0.3": seen_at(2.0, open_ports=[80])}) == 2      # each lacks a service
    assert count({**pair, "10.0.0.6": seen_at(3.0, B, alive=False)}) == 1       # never answered
    assert device_count({"stats": {"hosts_up": 5}, "assets": [{"ip": "10.0.0.7"}]}) == 5
    assert device_count({}) == 0
