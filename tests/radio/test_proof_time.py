# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Wi-Fi alarms over some time: a case that ends, comes back, is cleared or is read from a scan,
and routers that restart quickly or send their beacons at another pace."""
from __future__ import annotations

import random
import struct
from dataclasses import replace

import pytest

from core import deauth
from tests.radio import proof_air as air
from tests.radio import simboard as sim
from tests.radio.test_proof_live import FOUND, LOST, Kept, cases, events, make, part, say, twin

HOUR = 3600.0
KNOWN = {sim.ROUTER: deauth.Usual(True, -53, 0)}


def off(tmp_path):
    """The router has just been switched off."""
    lab = make(tmp_path)
    Kept(lab)
    lab.run(130)
    lab.air.scene("router_off")
    lab.reading = LOST
    return lab


def test_gone_again_is_told_again(tmp_path):
    lab = off(tmp_path)
    lab.run(60)
    lab.air.router_back(lab.board.now)
    lab.reading = FOUND
    lab.run(300)
    lab.air.scene("router_off")
    lab.reading = LOST
    lab.run(300)
    assert cases(lab, "gone")[0]["on"]
    assert [e["kind"] for e in events(lab)] == ["router_gone", "router_back", "router_gone"]


def test_a_scan_hears_that_the_router_has_been_gone_since_before_it(tmp_path):
    lab = off(tmp_path)
    lab.run(120)
    since = lab.time
    lab.run(120)
    said = lab.ask("proof", "during", since=since, until=lab.time).data
    assert [c["kind"] for c in said["cases"]] == ["gone"]


def test_gone_ends_after_a_restart_without_a_board(tmp_path):
    lab = off(tmp_path)
    lab.home = replace(lab.home, link=None)
    lab.run(60)
    lab.plugged = False
    lab.restart_engine()
    lab.run(1200, 5)
    assert lab.view("proof")["can_clear"] and "stopped listening" in cases(lab)[0]["words"]


def test_an_access_point_that_is_gone_for_good_can_be_put_away(tmp_path):
    lab = make(tmp_path, two=True)
    lab.run(130)
    lab.air.radios[sim.ROUTER_2].on = False
    lab.run(60).run(2 * HOUR, 10)
    assert lab.ask("proof", "clear").ok and cases(lab) == []


def record(at, first, last):
    """An attack of ten seconds from ``at`` on, in a longer recording of Kismet."""
    return "run-9", last, {"kismet": {sim.ROUTER: {
        "verdict": "forged", "frames": 300, "compared": 200, "fitting": 180, "odd": 20,
        "broadcast": 20, "weaker": -20, "one_row": True, "first": first, "last": last,
        "signs": ["numbers", "strength", "everybody"], "odd_first": at, "odd_last": at + 10}}}


def test_a_scans_attack_has_its_own_seconds_and_not_the_alarms_of_now(tmp_path):
    lab = make(tmp_path, addition=False)
    lab.run(5)
    at = lab.time - 2 * HOUR
    for _ in range(10):
        say(lab, air.alarm("kick", sim.ROUTER))
        lab.run(20, 1)
    before = lab.view("proof")["router"]["count"]
    part(lab)._have_scan(record(at, at - 40, at + 60), None)
    lab.run(65)
    (c,) = cases(lab)
    assert (round(c["first"] - at), round(c["last"] - at)) == (0, 10)
    assert c["count"] == 0 and lab.view("proof")["router"]["count"] >= before


def test_what_was_cleared_does_not_come_back_with_the_record_of_the_scan(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab)
    lab.run(100)
    at = lab.time
    kept.attack(10)
    lab.run(200)
    assert lab.ask("proof", "clear").ok
    part(lab)._have_scan(record(at, at - 60, at + 180), None)
    lab.run(5)
    assert cases(lab) == []


def test_a_day_later_it_is_no_lasting_neighbour(tmp_path):
    """A minute on Friday and a minute on Saturday are not 24 hours."""
    lab = make(tmp_path)
    lab.run(130)
    twin(lab, sim.TWIN, 60)
    lab.run(120)
    (c,) = part(lab).book.cases
    c.first, c.last, c.ended = c.first - 90_000, c.last - 90_000, c.last - 90_000
    twin(lab, sim.TWIN, 30)
    assert cases(lab)[0]["level"] == "warn"


# --------------------------------------------------------------------------- #
# routers that are not like most
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("to", [air.DEVICES, (sim.EVERYBODY,)], ids=["devices", "everybody"])
@pytest.mark.parametrize("units", [100, 200, 300])
def test_a_router_with_slow_beacons_is_no_attacker(units, to):
    """Its owner may set how often they come; one count for all it sends."""
    rnd, every, rows = random.Random(1), units * 1.024e-3, []
    sent = [(n * every, True) for n in range(int(20 / every))]
    sent += [(18 + rnd.random(), False) for _ in range(14)]
    for number, (t, beacon) in enumerate(sorted(sent)):
        raw = air.frame(air.BEACON, number, clock=9e5 + t) if beacon else \
            air.frame(air.DEAUTH, number, to=rnd.choice(to))
        rows.append((t, -53, air.RAW, raw[:32] + struct.pack("<H", units) + raw[34:]
                     if beacon else raw))
    v = deauth.judge(air.rings(rows), KNOWN)[sim.ROUTER]
    assert v.verdict != deauth.FORGED and not v.odd_one, v.signs


@pytest.mark.parametrize("pause", [1, 2, 3, 4])
@pytest.mark.parametrize("anew", [True, False])
def test_a_router_that_is_back_at_once_is_no_attacker(pause, anew):
    """Goodbye to everybody, a pause, and beacons again: all of it, as Kismet records it."""
    rows = [(n * air.EVERY, -53, air.RAW, air.frame(
        air.BEACON, 1001 + n, clock=9e5 + n * air.EVERY)) for n in range(40)]
    t = 40 * air.EVERY
    rows += [(t + .02 * n, -53, air.RAW, air.frame(air.DEAUTH, 1041 + n)) for n in range(12)]
    t += .24 + pause
    rows += [(t + n * air.EVERY, -53, air.RAW, air.frame(
        air.BEACON, 1 + n if anew else 1053 + n, clock=(.1 if anew else 9e5 + t) + n * air.EVERY))
        for n in range(20)]
    v = deauth.judge(rows, KNOWN)[sim.ROUTER]
    assert v.verdict != deauth.FORGED and not v.odd_one, (v.verdict, v.signs, v.odd)
