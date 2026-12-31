# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Find it says nothing that is not so: no direction while nobody moves, no "wait" when nobody
asks the device, no ear left on the wrong channel. Each of these was wrong once."""
import json
import random
from dataclasses import replace

import pytest

from core import ear
from core.device_kinds import same_device
from core.radio import asking, find_words, settings
from core.radio.find_math import Meter
from core.radio.known import Heard, Point
from core.radio.link import Reading as LinkReading
from tests.radio import simboard as sim, test_find_scan as scan
from tests.radio.test_find_live import (CAMERA, LAMP, ROUTER, ask, change, listen, make,  # noqa: F401
                                        no_adapter, part_of, pi, two_points)
from tests.radio.test_find_scan import config  # noqa: F401


def directions(said):
    return sum(p["say"] in ("Getting warmer", "Getting colder") for p in said) / len(said)


# --- a download is no step away ------------------------------------------------------------
def test_the_adapter_measures_an_access_point_by_its_beacons_only(make, monkeypatch):  # noqa: F811
    lab, asked = make(), []
    monkeypatch.setattr(ear, "tap", lambda *a, **more: asked.append(more["beacons"]))
    for key in (ROUTER, LAMP):
        assert ask(lab, "start", key=key).ok
        part_of(lab)._listen(part_of(lab)._search)("wlan8")
        ask(lab, "stop")
    assert asked == [True, False]


@pytest.mark.parametrize("weaker", [6, 8])
def test_a_download_does_not_move_the_router_at_the_board(make, weaker):  # noqa: F811
    lab, chance, said = make(addition=True), random.Random(1), []
    lab.air.radios[sim.ROUTER].on = False               # its lines come from here
    ask(lab, "start", key=ROUTER)
    lab.run(3)
    for i in range(480):
        rows = [chance.gauss(-52, 2) for _ in range(2)]
        if i / 4 % 10 < 3:
            rows += [chance.gauss(-52 - weaker, 2) for _ in range(40)]
        lab.engine._waiting.append((lab.time, {
            "t": "guard_track", "m": sim.ROUTER, "ms": 200, "n": len(rows),
            "up": lab.board.uptime, "rssi": round(sorted(rows)[len(rows) // 2]),
            "max": round(max(rows))}))
        said += lab.watch("find", .25)
    assert "About the same" in {p["say"] for p in said} and directions(said[24:]) < .02


# --- the right channel, and the right ear --------------------------------------------------
def on_eight(lab):
    two_points(lab, LAMP)
    points = {**lab.home.points, sim.ROUTER_2: Point(sim.ROUTER_2, sim.OWN_NAME, 8, "router")}
    lab.home = lab.engine.home = replace(lab.home, points=points)


def test_it_always_goes_back_to_a_channel_that_was_right(make):  # noqa: F811
    lab = make()
    on_eight(lab)
    ask(lab, "start", key=LAMP)
    for _ in range(3):
        listen(lab, 6, -45, receiver=sim.ROUTER_2)
        listen(lab, 61)
        assert part_of(lab)._search.channel == 6
        listen(lab, .25, -84, receiver=sim.ROUTER_2)     # understood beside its channel
        assert part_of(lab)._search.channel == 8


def test_a_sleeper_is_not_missed_because_the_ear_wanders(make):  # noqa: F811
    lab = make()
    two_points(lab)
    change(lab, LAMP, air=Heard(1.0, sim.ROUTER))
    ask(lab, "start", key=LAMP)
    said = []
    for _ in range(8):
        said += listen(lab, .25, -50, receiver=sim.ROUTER) + listen(lab, 24.75)
        assert part_of(lab)._search.channel == 6
    assert said[-1]["hint"] == "It speaks seldom."


def test_a_walk_out_of_reach_does_not_erase_the_walk(make):  # noqa: F811
    lab = make()
    two_points(lab, LAMP)
    ask(lab, "start", key=LAMP)
    listen(lab, 20, -38, receiver=sim.ROUTER_2)
    listen(lab, 65)
    assert part_of(lab)._search.channel == 6
    assert part_of(lab)._search.meter.strongest(lab.steady)[0] == -38


@pytest.mark.parametrize("noted", [None, sim.ROUTER])
def test_the_board_gives_way_when_the_device_may_be_on_another_channel(make, noted):  # noqa: F811
    lab = make(addition=True)
    two_points(lab)
    if noted:
        change(lab, LAMP, air=Heard(1.0, noted))         # it has moved since
    lab.air.radios[sim.LAMP].channel = 11
    ask(lab, "start", key=LAMP)
    lab.watch("find", 25)
    assert lab.view("find")["source"] == "adapter" and part_of(lab)._search.channel == 11


def test_the_board_goes_on_when_there_is_no_adapter_after_all(make):  # noqa: F811
    lab = make(addition=True, hold=False)
    two_points(lab)
    lab.adapter = ""
    lab.air.radios[sim.LAMP].on = False
    ask(lab, "start", key=LAMP)
    lab.watch("find", 120)
    assert lab.view("find")["active"] and lab.view("find")["source"] == "board"
    lab.air.radios[sim.LAMP].on = True
    assert lab.watch("find", 15)[-1]["step"] is not None


def test_the_adapter_does_not_blame_the_board(make):  # noqa: F811
    lab = make(addition=True)
    lab.board._track = lambda: None
    ask(lab, "start", key=CAMERA)
    lab.watch("find", 2)
    lab.board.restart()
    lab.watch("find", 14)
    listen(lab, 5, -50)
    assert listen(lab, 8)[-1]["say"].startswith("Not heard for")


FIVE = "00:00:5E:00:53:05"


def linked_on_five(lab):
    assert same_device(FIVE, sim.ROUTER, router=True)
    lab.home = lab.engine.home = replace(
        lab.home, link=replace(lab.home.link, bssid=FIVE, channel=36, mhz=5180),
        points={FIVE: Point(FIVE, sim.OWN_NAME, 36, "linked"),
                sim.ROUTER: Point(sim.ROUTER, sim.OWN_NAME, 6, "router")})


def test_the_router_is_followed_where_the_ear_can_hear_it(make):  # noqa: F811
    lab = make(addition=True)
    linked_on_five(lab)
    ask(lab, "start", key=ROUTER)
    assert lab.view("find")["target"]["mac"] == sim.ROUTER


def test_the_link_follows_the_radio_that_it_is_connected_to(make):  # noqa: F811
    lab = make(adapter=False)
    linked_on_five(lab)
    lab.reading = LinkReading(True, FIVE, signal=-53, inactive_ms=20)
    lab.run(2)
    assert lab.view("find")["source"] == "link"
    assert ask(lab, "start", key=ROUTER).ok
    assert listen(lab, 10)[-1]["word"] == "Hot", "-53 dBm is nearer on 5 GHz than on 2.4 GHz"
    assert lab.view("find")["band"] == "5"
    assert lab.view("find")["note"] == find_words.EARS["link"], "it says that it is late"
    first = lab.view("find")["target"]["id"]
    assert ask(lab, "start", key=ROUTER).data == {"id": first}


# --- what the meter says --------------------------------------------------------------------
def test_whoever_stands_still_is_not_sent_back():
    said = n = 0
    for seed in range(10):
        chance = random.Random(seed)
        meter, base = Meter(), -70 + chance.random() * 32
        for k in range(361):
            meter.add(k / 4, [round(base + chance.gauss(0, 4))])
            read = meter.read(k / 4)
            if k >= 80:
                n += 1
                said += find_words.moment(
                    meter, read, k / 4, silent=0, waited=k / 4, link=False, offline=False,
                    restarted=False, asks=True)[3].startswith("Warmest")
    assert said / n < .05


def test_two_values_a_second_have_no_direction():
    ways = 0
    for seed in range(20):
        chance, meter = random.Random(seed), Meter()
        for k in range(240):
            meter.add(k / 2, [round(-58 + chance.gauss(0, 5.5))])
            ways += meter.read(k / 2).way != 0
    assert ways == 0


def test_a_talkative_device_is_not_called_seldom(make):  # noqa: F811
    lab = make()
    ask(lab, "start", key=CAMERA)
    for strength in (-70, None, -70, None):
        listen(lab, 6) if strength is None else listen(lab, 12, strength)
    said = {p["say"] for p in listen(lab, 60, lambda t: -75 + t / 2)[20:]}
    assert "It speaks seldom" not in said


@pytest.mark.parametrize("cause", ["offline", "scan", "pings off"])
def test_when_nobody_asks_the_device_it_does_not_say_wait(make, cause):  # noqa: F811
    lab = make(addition=True)
    lab.air.radios[sim.LAMP].rate = 0
    if cause == "offline":
        lab.home = lab.engine.home = replace(lab.home, link=None)
    elif cause == "pings off":
        path = settings.path(lab.config)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"find_ping": False}))
        lab.run(3)
    ask(lab, "start", key=LAMP)
    if cause == "scan":
        listen(lab, 10)
        lab.scan = {"run_id": "x"}
    last = listen(lab, 40)[-1]
    assert lab.view("find")["note"].startswith("The box only listens now.")
    assert "cannot ask" in last["hint"] and "wait" not in last["hint"]


def test_a_router_that_is_lost_is_not_said_to_be_asked(make):  # noqa: F811
    lab = make(addition=True)
    ask(lab, "start", key=ROUTER)
    lab.watch("find", 8)
    lab.home = lab.engine.home = replace(lab.home, link=None)
    lab.air.radios[sim.ROUTER].on = False
    assert lab.watch("find", 8)[-1]["hint"] == "Go back a little."


def test_not_on_the_boards_channel_is_not_known_instead_of_not_heard(make):  # noqa: F811
    lab = make(addition=True)
    two_points(lab, CAMERA)
    lab.air.second_point()
    lab.air.radios[sim.ROUTER_2].channel = lab.air.radios[sim.CAMERA].channel = 11
    lab.run(1000, 1)
    row = next(r for r in lab.view("find")["candidates"] if r["key"] == CAMERA)
    assert row["heard"] is None


# --- reasons --------------------------------------------------------------------------------
def test_why_the_adapter_heard_nothing_is_kept(make, caplog):  # noqa: F811
    lab = make()
    ask(lab, "start", key=LAMP)
    lab.run(1)
    s = part_of(lab)._search
    part_of(lab)._returned(s, s.turn, None, RuntimeError("no permission to capture"))
    assert "no permission to capture" in caplog.text


def test_a_board_that_has_just_started_is_not_said_to_lack_the_addition(make):  # noqa: F811
    lab = make()
    no_adapter(lab)
    lab.board.restart()
    lab.run(1)
    assert lab.engine.board.fresh
    assert ask(lab, "start", key=LAMP).words.endswith(find_words.BOARD_STARTS)


def test_an_adapter_that_was_plugged_in_meanwhile_is_not_denied(make):  # noqa: F811
    lab = make()
    part_of(lab)._free, part_of(lab)._free_at = (False, ""), lab.steady
    lab.run(2)
    assert lab.view("find")["source"] == "link"
    lab.run(65, step=1)
    assert lab.view("find")["source"] == "adapter"


def test_a_place_of_nothing_visible_does_not_forget_the_saved_one(make):  # noqa: F811
    lab = make()
    assert ask(lab, "place", key=LAMP, text="Kitchen").ok
    assert ask(lab, "place", key=LAMP, text=" \u200b ").words == f"Not saved: {find_words.EMPTY}"
    assert [p["place"] for p in lab.view("find")["places"]] == ["Kitchen"]
    assert ask(lab, "place", key=LAMP, text="").ok and not lab.view("find")["places"]


def test_a_list_of_places_that_is_no_table_is_kept_too(make):  # noqa: F811
    from core.radio import places
    lab = make()
    path = places.path(lab.config)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('["a list"]')
    assert ask(lab, "place", key=LAMP, text="Kitchen").ok
    assert path.with_suffix(".damaged").read_text() == '["a list"]'


def test_the_report_does_not_send_anybody_after_a_cable(config):  # noqa: F811
    scan.stand(config, lamp="Kitchen")
    hosts = [scan.host(34, sim.LAMP), scan.host(50, sim.LAPTOP)]
    note = scan.report(config, scan.scan(*hosts, findings=[scan.problem(50)]))[0]["notes"][0]
    assert "not to one on a cable" in note and f"{scan.NET}50" in note


# --- pings ----------------------------------------------------------------------------------
class Program:
    """``ping`` with a device that never answers: it ends after ``-w`` seconds with code 1."""

    def __init__(self, lab, starts, args):
        self.lab, self.until, self.code = lab, lab.steady + int(args[args.index("-w") + 1]), None
        starts.append(lab.steady)

    def poll(self):
        if self.code is None and self.lab.steady >= self.until:
            self.code = 1
        return self.code

    def terminate(self):
        self.code = -15

    def wait(self, timeout=None):
        return self.code


def test_a_quiet_device_is_asked_during_the_whole_search(make):  # noqa: F811
    """Slower after a while, but never not at all: it may wake up, or come into reach."""
    lab, starts = make(), []
    lab.engine.pinger = asking.Pinger(lambda args, **more: Program(lab, starts, args),
                                      lambda: lab.steady)
    ask(lab, "start", key=LAMP)
    begun = lab.steady
    lab.watch("find", 400)
    assert max(b - a for a, b in zip(starts, starts[1:])) < 14       # the second piece runs 8 s of it
    assert lab.steady - starts[-1] < 6 and starts[-1] - begun > 390
    assert lab.view("find")["note"] == ""
