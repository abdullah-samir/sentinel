# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core/portsets.py — the static port sets and range-list helpers of the tiered
port sweep. Pure data + helpers: nothing here needs nmap."""
from __future__ import annotations

import itertools
import random
import re
import time

import pytest

from core import portsets as ps

# What nmap's -p accepts from us: "22", "1-5", joined by commas. Nothing else.
SPEC_RE = re.compile(r"\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*")
# The ports the tiered sweep exists for: nmap's top-1000 does not contain them.
IOT_MUST = (6053, 8266, 3232, 8123, 1883, 56800)


def _tokens(spec: str):
    """[(lo, hi)] of a range list, asserting each token is well formed."""
    out = []
    for tok in spec.split(","):
        lo, _, hi = tok.partition("-")
        out.append((int(lo), int(hi or lo)))
    return out


def _assert_canonical(spec: str) -> None:
    """A valid -p list in its shortest form: in range, ascending, no two tokens
    that touch or overlap, and never a one-port range."""
    assert SPEC_RE.fullmatch(spec), spec
    prev_hi = -1                                         # so that port 1 may come first
    for tok, (lo, hi) in zip(spec.split(","), _tokens(spec)):
        assert 1 <= lo <= hi <= 65535, tok
        assert ("-" in tok) == (lo != hi), tok           # "5-5" is never written
        assert lo > prev_hi + 1, f"{tok} should have been merged with its neighbour"
        prev_hi = hi


def _reference_expand(spec) -> list:
    """An independent, deliberately naive reading of nmap's -p rules: a missing first
    bound is 1, a missing last one 65535, port 0 may be named (and is never listed),
    and a token nmap refuses (backwards, beyond 65535, not a number) is no port."""
    out = set()
    for tok in str(spec or "").split(","):
        lo, dash, hi = (p.strip() for p in tok.partition("-"))
        lo, hi = (lo or "1", hi or "65535") if dash else (lo, lo)
        if not all(re.fullmatch(r"[0-9]{1,5}", p) for p in (lo, hi)):
            continue
        if int(lo) <= int(hi) <= 65535:
            out.update(range(int(lo), int(hi) + 1))
    return sorted(out - {0})


# --------------------------------------------------------------------------- #
# expand()
# --------------------------------------------------------------------------- #
def test_expand_reads_singles_ranges_duplicates_and_unsorted_input():
    assert ps.expand("22") == [22]
    assert ps.expand("1,3-5") == [1, 3, 4, 5]
    assert ps.expand("443,22,80") == [22, 80, 443]                 # sorted
    assert ps.expand("80,80,79-81,80") == [79, 80, 81]             # unique
    assert ps.expand("1-5,3-9") == list(range(1, 10))              # overlapping ranges
    assert ps.expand("7-7") == [7]
    assert ps.expand(" 1 , 3 - 5 ,, 9 ") == [1, 3, 4, 5, 9]        # spaces + empty tokens
    assert ps.expand("1-65535") == list(range(1, 65536))
    assert ps.expand("65535") == [65535] and ps.expand("1") == [1]


@pytest.mark.parametrize("spec, first, last", [
    ("1-", 1, 65535), ("-", 1, 65535), ("-65535", 1, 65535),        # three ways to say "all"
    ("40000-", 40000, 65535), ("65535-", 65535, 65535),
    ("-5000", 1, 5000), ("-5", 1, 5), ("-1", 1, 1),
    (" 40000 - ", 40000, 65535), ("- 5000", 1, 5000),
    # nmap also takes port 0 as a bound; nothing here can record a service on it
    ("0-65535", 1, 65535), ("0-", 1, 65535), ("0-5", 1, 5),
])
def test_expand_reads_an_open_ended_range_as_nmap_does(spec, first, last):
    # regression: these listed no port at all, although nmap scans every one of them
    want = list(range(first, last + 1))
    assert ps.expand(spec) == want
    assert ps.compress(ps.expand(spec)) == (f"{first}-{last}" if first != last else str(first))
    assert ps.expand(f"{spec},{spec}") == want
    assert set(ps.expand(f"22,{spec},443")) == set(want) | {22, 443}


def test_an_open_ended_spec_is_compared_like_the_same_range_written_out():
    # expand() is how change detection learns what a run looked at. With "ports 1-" read
    # as no ports, a closed and a new service were both called "not checked".
    from core import baseline

    def run(day, ports, spec):
        return {"run_id": f"r{day}", "workflow": "quick_recon", "target": "10.0.0.0/24",
                "started_at": f"2026-12-0{day}T10:00:00Z",
                "finished_at": f"2026-12-0{day}T10:05:00Z", "findings": [],
                "assets": [{"ip": "10.0.0.8", "alive": True, "kind": "host", "open_ports": ports,
                            "ports": [{"port": p, "proto": "tcp", "state": "open", "banner": ""}
                                      for p in ports]}],
                "stats": {"hosts_up": 1, "recon": {"ports": spec, "techniques": ["SYN"],
                                                   "hosts_port_scanned": 1}}}

    for spec in ("ports 1-65535", "ports 1-", "ports -", "ports 0-65535"):
        got = baseline.compute_changes(run(2, [22, 9000], spec), run(1, [22, 8080], spec))
        assert got["new_services"] == [{"host": "10.0.0.8", "port": "9000"}], spec
        assert got["closed_services"] == [{"host": "10.0.0.8", "port": "8080"}], spec


@pytest.mark.parametrize("junk", [
    "abc", "1-2-3", "1.5", "1e3", "0x50", "T:80", "U:53", "http",
    "80/tcp", "80;443", "80\n443", "*", "[80]", "1--5", "--", "- -", "-5-", "5-6-",
    "5-abc", "abc-5", "abc-", "-abc",
    "+5", "1_0", "٣", "１２", "²", "٣-", "8 0",       # what int() alone would let through
    "000080", "9" * 5000, "1-" + "9" * 5000,                        # absurd lengths
])
def test_expand_ignores_junk_tokens(junk):
    assert ps.expand(junk) == [], junk
    # ... and a junk token never costs the valid ones around it
    assert ps.expand(f"22,{junk},443") == [22, 443]
    assert ps.expand(f"{junk},{junk}") == []


@pytest.mark.parametrize("spec", ["0", "0-0", "65536", "70000", "99999", "1-65536", "1-70000",
                                  "65535-65536", "65536-", "-65536", "5-1", "443-80", "-0"])
def test_expand_drops_out_of_range_and_reversed_ranges_whole(spec):
    # nmap refuses a range that ends beyond 65535 or runs backwards: junk, never clamped
    assert ps.expand(spec) == []
    assert ps.expand(f"8080,{spec}") == [8080]


def test_expand_tolerates_non_string_input():
    assert ps.expand(None) == [] and ps.expand("") == [] and ps.expand(0) == []
    assert ps.expand(80) == [80]                       # one port given as a number
    assert ps.expand(b"1,2") == []                     # bytes are not a spec
    assert ps.expand([80, 443]) == []
    assert ps.expand({"a": 1}) == [] and ps.expand(1.5) == []


def test_expand_matches_a_reference_parser_on_random_token_soup():
    rnd = random.Random(20261222)
    vocab = ["80", "443", "1-5", "3-9", "22-22", "65535", "65530-65535", "60000-65535",
             "1", "0", "65536", "0-5", "5-1", "1-70000", "abc", "", " ", "65000-", "-5",
             "-900", " 64000 - ", "65535-", "65536-", "-0", "--", "5--", "1-2-3", "+5", "1_0",
             "٣", "1.5", "1e3", "T:80", " 7 ", "3 - 5", "00080", "000080", "99999"]
    for _ in range(1500):
        spec = ",".join(rnd.choice(vocab) for _ in range(rnd.randint(0, 14)))
        assert ps.expand(spec) == _reference_expand(spec), spec


def test_expand_agrees_with_the_reference_on_every_shape_of_token():
    # all 120 strings of up to four of these characters: "-", "5-", "-50", "50-5", "0-5-"...
    for size in range(1, 5):
        for tok in map("".join, itertools.product("05-", repeat=size)):
            assert ps.expand(tok) == _reference_expand(tok), tok


def test_expand_of_many_overlapping_wide_ranges_stays_cheap():
    # 2000 ranges that each cover most of the port space: merged while expanding,
    # so the work is one pass over 65535 ports, not 2000 of them.
    spec = ",".join(f"{i}-65535" for i in range(1, 2001))
    t0 = time.process_time()
    got = ps.expand(spec)
    assert got == list(range(1, 65536))
    assert time.process_time() - t0 < 3.0


# --------------------------------------------------------------------------- #
# compress() and the round trip
# --------------------------------------------------------------------------- #
def test_compress_writes_the_shortest_range_list():
    assert ps.compress([]) == "" and ps.compress(()) == ""
    assert ps.compress([22]) == "22"
    assert ps.compress([3, 1, 2, 2]) == "1-3"                       # unsorted + duplicate
    assert ps.compress([1, 3, 4, 5, 9]) == "1,3-5,9"
    assert ps.compress([80, 82]) == "80,82"                         # a gap of one is a gap
    assert ps.compress([80, 81]) == "80-81"
    assert ps.compress([65535, 65534, 1]) == "1,65534-65535"
    assert ps.compress(range(1, 65536)) == "1-65535"
    assert ps.compress({443, 80}) == "80,443" and ps.compress(iter([5, 6])) == "5-6"


def test_compress_drops_what_is_not_a_port_and_never_raises():
    assert ps.compress([0, 70000, -1, 65536, 5]) == "5"
    assert ps.compress(["80", " 443 ", 8080.0, b"22"]) == "22,80,443,8080"   # numeric text / whole floats
    junk = [None, "abc", "", 1.9, True, False, float("nan"), float("inf"), -float("inf"),
            [1], {"p": 1}, b"1_0", b"\xff", "1_0", "+5", "٣", "1-5", object()]
    assert ps.compress(junk) == ""
    assert ps.compress(junk + [22]) == "22"
    assert ps.compress(None) == "" and ps.compress(object()) == ""
    # a spec string is a spec — never a sequence of characters ("80" is not port 8)
    assert ps.compress("80") == "80" and ps.compress("3,1-2") == "1-3"
    assert ps.compress(8443) == "8443"


def test_round_trip_expand_compress_over_random_port_sets():
    rnd = random.Random(7)
    for _ in range(400):
        size = rnd.choice([0, 1, 2, 5, 40, 400, 3000])
        ports = set()
        while len(ports) < size:
            start = rnd.randint(1, 65535)
            ports.update(range(start, min(65535, start + rnd.choice([0, 0, 0, 1, 2, 9, 60])) + 1))
        shuffled = list(ports) * rnd.choice([1, 2])                  # unsorted, with duplicates
        rnd.shuffle(shuffled)
        spec = ps.compress(shuffled)
        if ports:
            _assert_canonical(spec)
        else:
            assert spec == ""
        assert ps.expand(spec) == sorted(ports)
        assert ps.compress(ps.expand(spec)) == spec                  # a fixed point


def test_round_trip_normalises_any_spec_to_one_canonical_form():
    rnd = random.Random(11)
    for _ in range(300):
        toks = []
        for _ in range(rnd.randint(1, 12)):
            a = rnd.randint(1, 65535)
            toks.append(str(a) if rnd.random() < 0.5 else f"{a}-{min(65535, a + rnd.randint(0, 300))}")
        messy = ",".join(toks + toks[:2])                            # repeats, overlaps, unsorted
        canon = ps.compress(ps.expand(messy))
        _assert_canonical(canon)
        assert ps.expand(canon) == ps.expand(messy)
        assert ps.compress(ps.expand(canon)) == canon


# --------------------------------------------------------------------------- #
# the nmap top-ports tables
# --------------------------------------------------------------------------- #
def test_top1000_tcp_is_exactly_1000_unique_ports_in_canonical_form():
    ports = ps.expand(ps.TOP1000_TCP)
    assert len(ports) == 1000 == len(set(ports))
    _assert_canonical(ps.TOP1000_TCP)                    # no typo: sorted, merged, in range
    assert ps.compress(ports) == ps.TOP1000_TCP


def test_top1000_tcp_equals_the_frequency_ordered_table():
    freq = ps.TOP_TCP_BY_FREQUENCY
    assert len(freq) == 1000 == len(set(freq))
    assert all(isinstance(p, int) and 1 <= p <= 65535 for p in freq)
    assert set(freq) == set(ps.expand(ps.TOP1000_TCP))
    assert list(freq[:3]) == [80, 23, 443]               # nmap's order: most often open first


def test_top_tcp_is_a_sorted_prefix_of_nmaps_frequency_order():
    assert ps.top_tcp(1) == [80]
    assert ps.top_tcp(10) == [21, 22, 23, 25, 80, 110, 139, 443, 445, 3389]
    assert ps.top_tcp(1000) == ps.expand(ps.TOP1000_TCP)
    prev: set = set()
    for n in (1, 2, 10, 50, 100, 200, 500, 999, 1000):
        got = ps.top_tcp(n)
        assert len(got) == n == len(set(got)), n
        assert got == sorted(got), n
        assert set(got) == set(ps.TOP_TCP_BY_FREQUENCY[:n]), n
        assert prev <= set(got), n                        # top-N always contains top-(N-1)
        prev = set(got)
    assert {8080, 3306, 5900, 53, 135} <= set(ps.top_tcp(100))
    assert ps.top_tcp("10") == ps.top_tcp(10)             # a config value read as text


@pytest.mark.parametrize("n", [0, -1, -1000, 1001, 65535, None, "", "abc", "ten", [10], {},
                               float("nan"), float("inf"), -float("inf")])
def test_top_tcp_outside_1_to_1000_is_empty_so_the_caller_lets_nmap_choose(n):
    assert ps.top_tcp(n) == []


def test_top_tcp_returns_a_fresh_list_each_time():
    a = ps.top_tcp(10)
    a.append(99999)
    assert ps.top_tcp(10) == [21, 22, 23, 25, 80, 110, 139, 443, 445, 3389]


# --------------------------------------------------------------------------- #
# the IoT set + the two sweep builders
# --------------------------------------------------------------------------- #
def test_iot_ports_are_valid_unique_and_cover_what_the_top_1000_misses():
    assert len(ps.IOT_TCP) == len(set(ps.IOT_TCP))
    assert all(isinstance(p, int) and 1 <= p <= 65535 for p in ps.IOT_TCP)
    assert set(IOT_MUST) <= set(ps.IOT_TCP)
    top = set(ps.expand(ps.TOP1000_TCP))
    # the whole point of the list: an "nmap top-1000" sweep shows these devices
    # (ESPHome, Arduino OTA, Home Assistant, MQTT) with zero open ports
    assert not (set(IOT_MUST) & top)
    assert len(set(ps.IOT_TCP) - top) >= 10


def test_with_local_extras_adds_iot_ports_and_the_callers_ports_to_the_base():
    base = ps.top_tcp(100)
    spec = ps.with_local_extras(base, [9999, 31337])
    _assert_canonical(spec)
    got = set(ps.expand(spec))
    assert set(base) <= got and set(ps.IOT_TCP) <= got and {9999, 31337} <= got
    assert got == set(base) | set(ps.IOT_TCP) | {9999, 31337}        # and nothing else
    # with no base at all it is still a usable sweep of the IoT ports
    assert set(ps.expand(ps.with_local_extras([]))) == set(ps.IOT_TCP)
    assert set(ps.expand(ps.with_local_extras([80]))) == {80} | set(ps.IOT_TCP)


def test_with_local_extras_tolerates_bad_extras():
    clean = ps.with_local_extras([80])
    bad = [None, "x", "", 0, 70000, -5, 65536, 1.5, True, float("nan"), float("inf"),
           [22], {"port": 22}, "1_0", "+5", object()]
    assert ps.with_local_extras([80], bad) == clean
    assert ps.with_local_extras([80], None) == clean
    assert ps.with_local_extras([80], ()) == clean
    assert ps.with_local_extras([80], object()) == clean              # not even iterable
    # duplicates, numeric text and whole floats are accepted once
    spec = ps.with_local_extras([80], [443, 443, "8443", 8443, 9000.0, 80] + bad)
    _assert_canonical(spec)
    assert set(ps.expand(spec)) == {80, 443, 8443, 9000} | set(ps.IOT_TCP)
    # a spec STRING is read as a spec, not as the characters "8", "4", "4", "3"
    assert set(ps.expand(ps.with_local_extras([80], "8443"))) == {80, 8443} | set(ps.IOT_TCP)
    assert set(ps.expand(ps.with_local_extras([80], 8443))) == {80, 8443} | set(ps.IOT_TCP)


def test_with_local_extras_tolerates_a_bad_base():
    iot = set(ps.IOT_TCP)
    assert set(ps.expand(ps.with_local_extras(None))) == iot
    assert set(ps.expand(ps.with_local_extras(["x", None, 0, 70000]))) == iot
    assert set(ps.expand(ps.with_local_extras(["x", 22, "23"], [None]))) == iot | {22, 23}


def test_priority_tcp_is_the_top_1000_plus_iot_plus_the_callers_ports():
    top, iot = set(ps.expand(ps.TOP1000_TCP)), set(ps.IOT_TCP)
    spec = ps.priority_tcp()
    _assert_canonical(spec)
    assert set(ps.expand(spec)) == top | iot
    assert len(ps.expand(spec)) == 1000 + len(iot - top)
    for port in IOT_MUST:
        assert port in ps.expand(spec), port
    with_extra = ps.priority_tcp([31999, 44444])
    _assert_canonical(with_extra)
    assert set(ps.expand(with_extra)) == top | iot | {31999, 44444}
    # a port already in the list does not change it
    assert ps.priority_tcp([80, 6053, 80]) == spec


def test_priority_tcp_tolerates_bad_extras():
    spec = ps.priority_tcp()
    bad = [None, "x", "", 0, 70000, -5, 1.5, True, float("nan"), float("inf"), [22],
           "1_0", object()]
    assert ps.priority_tcp(bad) == spec
    assert ps.priority_tcp(None) == spec and ps.priority_tcp(()) == spec
    assert ps.priority_tcp(object()) == spec
    assert 31999 in ps.expand(ps.priority_tcp(bad + ["31999", 31999, 31999]))
    assert 31999 in ps.expand(ps.priority_tcp("31999"))               # spec text, not chars
    assert set(ps.expand(ps.priority_tcp("31999"))) - set(ps.expand(spec)) == {31999}


def test_sweep_builders_are_deterministic_and_order_independent():
    a = ps.priority_tcp([5000, 31999, 7, 31999])
    b = ps.priority_tcp((31999, 7, 5000))
    assert a == b
    assert ps.with_local_extras([443, 22], [9, 8]) == ps.with_local_extras([22, 443, 22], [8, 9, 9])


# --------------------------------------------------------------------------- #
# UDP + the identity pass
# --------------------------------------------------------------------------- #
def test_top100_udp_is_100_unique_ports_in_canonical_form():
    ports = ps.expand(ps.TOP100_UDP)
    assert len(ports) == 100 == len(set(ports))
    _assert_canonical(ps.TOP100_UDP)
    assert {53, 67, 123, 137, 161, 500, 1900, 5353} <= set(ports)


def test_identity_udp_ports_are_the_four_that_name_a_device():
    assert ps.IDENTITY_UDP == (137, 161, 1900, 5353)       # NetBIOS, SNMP, SSDP, mDNS
    assert set(ps.IDENTITY_UDP) <= set(ps.expand(ps.TOP100_UDP))
    # usable verbatim as "-p U:..." (the recon module joins them with commas)
    assert SPEC_RE.fullmatch(",".join(str(p) for p in ps.IDENTITY_UDP))


def test_identity_scripts_are_plain_script_ids_the_identity_module_reads():
    scripts = ps.IDENTITY_SCRIPTS
    assert len(scripts) == len(set(scripts)) >= 4
    for sid in scripts:
        # an explicit id: no wildcard, no category name, nothing a shell or nmap's
        # --script grammar would read as more than one script
        assert re.fullmatch(r"[a-z0-9][a-z0-9-]*", sid), sid
    from core.nse import ALL_NSE_CATEGORIES
    assert not (set(scripts) & ALL_NSE_CATEGORIES) and "all" not in scripts
    # the four answers core.identity turns into a name (NetBIOS, SNMP, UPnP, mDNS)
    assert {"nbstat", "snmp-sysdescr", "upnp-info", "dns-service-discovery"} <= set(scripts)
