# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Find it, the part that runs in the dashboard: whom it follows, with which ear, what it says
on the way, and that it always comes to an end and leaves nothing behind."""
import json
import random
import threading
import time
from dataclasses import replace

import pytest

from core import adapters, ear
from core.radio import adapter, find_words, part_find, places, room_book
from core.radio.find_math import NEAR, WORDS, Meter, step_of, usable
from core.radio.known import Heard, Known, Point
from core.radio.link import Reading as LinkReading
from core.radio.parts import HEADLINE_MAX, Part
from core.radio.part_find import FindPart, ip_now, neighbours
from core.state import LOAN, get_interface_registry
from tests.radio import helpers, simboard as sim
from tests.radio.helpers import Lab

LAMP, CAMERA, PHONE, ROUTER = (m.lower() for m in (sim.LAMP, sim.CAMERA, sim.PHONE, sim.ROUTER))
VIEW = {"state", "why", "headline", "level", "at", "active", "target", "by", "since", "source",
        "band", "note", "ended", "candidates", "places", "used"}
PULSE = {"id", "word", "step", "say", "hint", "mood", "rssi", "ago", "series", "still"}


class Pings(helpers._Pinger):
    """Counts what the program would really send: one at once, then one every 1/rate s."""

    def __init__(self, lab):
        super().__init__(lab)
        self.sent, self.to, self._since = 0, [], 0.0

    def begin(self, key, ip, rate):
        if self.asked.get(key, ())[::2] != (ip, rate):
            super().begin(key, ip, rate)
            self._since = self.lab.steady
            self.to.append((ip, rate))
        return ""

    def end(self, key=None):
        for _ip, _mac, rate in self.asked.values():
            self.sent += int((self.lab.steady - self._since) * rate) + 1
        super().end(key)


class Doors(Part):
    key, title, order = "doors", "Side doors", 60
    doors = []

    def view(self, now):
        return {"state": "ok", "doors": self.doors}


@pytest.fixture(autouse=True)
def pi(monkeypatch):
    """Not the adapters and neighbours of the computer that runs the tests."""
    monkeypatch.setattr(adapter, "choose", lambda config, channels=(): (["wlan8"], ""))
    monkeypatch.setattr(adapters, "pick", lambda config, job, *_a, **_m: ([], "None."))
    table = []
    monkeypatch.setattr(part_find, "neighbours", lambda: table)
    return table


@pytest.fixture
def make(tmp_path):
    def make(addition=False, adapter=True, parts=(FindPart,), hold=True):
        lab = Lab(tmp_path, *parts, addition=addition)
        lab.engine.pinger = Pings(lab)
        if hold:
            lab.hold = {"adapter find"}            # an ear that listens for minutes
        if not adapter:
            no_adapter(lab)
        return lab.run(3)
    return make


def no_adapter(lab):
    lab.adapter = ""
    part_of(lab)._free, part_of(lab)._free_at = (False, ""), 1e9


def part_of(lab):
    return lab.engine.parts["find"]


def ask(lab, verb, by="panel", **args):
    answer = lab.engine._answer("find", verb, args, by)
    lab.engine._publish(lab.time, lab.steady)
    return answer


NOTHING = object()


def listen(lab, seconds, strength=NOTHING, every=.25, receiver=""):
    """Time passes, somebody looks, and the ear hears ``strength`` every so often (a number, or
    a function of the seconds; None = a frame without one). Returns the pulses."""
    out = []
    for i in range(round(seconds * 4)):
        if strength is not NOTHING and not i % round(every * 4):
            part_of(lab).hear(strength(i / 4) if callable(strength) else strength, receiver)
        out += lab.watch("find", .25)
    return out


def two_points(lab, *on_second):
    """The own network has a second access point, on channel 11."""
    lab.home = replace(lab.home, points={**lab.home.points, sim.ROUTER_2: Point(
        sim.ROUTER_2, sim.OWN_NAME, 11, "router")})
    lab.known = replace(lab.known, devices=tuple(
        replace(d, air=Heard(1.0, sim.ROUTER_2)) if d.key in on_second else d
        for d in lab.known.devices))
    lab.engine.home, lab.engine.known = lab.home, lab.known


def change(lab, key, **fields):
    lab.known = replace(lab.known, devices=tuple(
        replace(d, **fields) if d.key == key else d for d in lab.known.devices))
    lab.engine.known = lab.known


def nothing_left(lab):
    """After every end: nobody is asked, followed or kept busy."""
    lab.run(3)
    engine = lab.engine
    assert engine.pinger.target("find") == "" and engine._track == ("", "")
    assert "find" not in engine._needs and not lab.view("find").get("active")
    assert lab.board.track == "" and "find" not in engine.pulses
    return True


# --------------------------------------------------------------------------- #
# the meter
# --------------------------------------------------------------------------- #
def test_only_real_strengths_count():
    assert [v for v in (0, -1, -4, 10, 16, -128, None, True, "-40", float("nan"), -5, -60, -100)
            if usable(v)] == [-5, -60, -100]
    meter = Meter()
    for i, dbm in enumerate((-60, 0, -61, 16, -1, -59)):
        meter.add(i / 4, [dbm])
    assert meter.read(1.5).rssi == -60


def test_a_step_is_left_only_clearly_beyond_its_edge():
    near = NEAR["board"]
    assert [step_of(v, near) for v in (-90, -66, -58, -50, -42, -34, -10)] == [0, 1, 2, 3, 4, 5, 5]
    assert step_of(-33, near, 4) == 4 and step_of(-31, near, 4) == 5
    assert step_of(-36, near, 5) == 5 and step_of(-37, near, 5) == 4


def _stand(seed, rate, tremble=4.0, seconds=120):
    r, meter, ways, changes, last, n = random.Random(seed), Meter(), 0, 0, None, 0
    for k in range(seconds * rate):
        meter.add(k / rate, [round(-58 + r.gauss(0, tremble))])
        read = meter.read(k / rate)
        if k / rate >= 10:
            n, ways = n + 1, ways + (read.way != 0)
            changes += last not in (None, read.step)
        last = read.step
    return ways / n, changes


def test_whoever_stands_still_is_told_of_no_direction():
    runs = [_stand(seed, 4) for seed in range(20)]
    assert sum(w for w, _ in runs) / 20 < .02 and sum(c for _, c in runs) / 20 <= 4
    assert all(_stand(seed, 1)[0] == 0 for seed in range(20))       # one a second is chance


def test_whoever_walks_towards_it_hears_warmer_soon_and_the_right_word_at_the_end():
    right = 0
    for seed in range(20):
        r, meter, first = random.Random(seed), Meter(), None
        for k in range(80):
            t = k / 4
            meter.add(t, [round(-67 + 32 * min(1, t / 16) + r.gauss(0, 4))])
            read = meter.read(t)
            first = t if first is None and read.way == 1 else first
        assert first <= 9
        right += abs(read.rssi + 35) <= 4 and read.step >= 4
    assert right >= 19


def test_nothing_changes_for_a_minute_only_when_nobody_walks():
    still, walking = Meter(), Meter()
    for k in range(4 * 90):
        still.add(k / 4, [-60 + k % 3])
        walking.add(k / 4, [-60 + 14 * (k // 40 % 2)])
    assert still.still(89.75) and not walking.still(89.75)
    assert not Meter().still(100)


def test_the_neighbour_table_is_read_and_says_who_has_an_address(tmp_path):
    table = tmp_path / "arp"
    table.write_text(
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        f"192.0.2.30       0x1         0x2         {LAMP}     *        wlan9\n"
        "192.0.2.31       0x1         0x0         00:00:00:00:00:00     *        wlan9\n"
        "broken\n")
    rows = neighbours(str(table))
    assert rows == [{"ip": "192.0.2.30", "mac": sim.LAMP}]
    assert neighbours(str(tmp_path / "none")) == []
    assert ip_now(sim.LAMP, "192.0.2.30", rows) == ("192.0.2.30", "")
    assert ip_now(sim.LAMP, "192.0.2.99", []) == ("192.0.2.99", "")
    assert ip_now(sim.LAMP, "192.0.2.99", [{"ip": "192.0.2.99", "mac": sim.CAMERA}, *rows]) \
        == ("192.0.2.30", "")
    assert ip_now(sim.CAMERA, "192.0.2.30", rows) == ("", find_words.MOVED)
    assert ip_now(sim.CAMERA, "", rows) == ("", find_words.NO_IP)


# --------------------------------------------------------------------------- #
# who may be looked for
# --------------------------------------------------------------------------- #
def test_the_list_holds_own_devices_by_name_and_no_phones(make):
    lab = make(addition=True)
    view = lab.view("find")
    assert set(view) == VIEW and view["state"] == "ok" and view["source"] == "board"
    assert [r["name"] for r in view["candidates"]] == ["camera", "lamp", "laptop", "router"]
    assert view["headline"] == "Choose a device and walk"
    assert view["candidates"][1] == {
        "key": LAMP, "name": "lamp", "what": "Espressif smart-home device", "ip": "192.0.2.30",
        "place": "", "heard": None, "rssi": None, "cable": False}


def test_devices_without_a_name_come_last_by_address(make):
    lab = make(addition=True)
    change(lab, CAMERA, name="Camera")             # what it is called when nobody named it
    change(lab, LAMP, name="Espressif smart-home device")
    lab.run(1)
    rows = lab.view("find")["candidates"]
    assert [(r["name"], r["ip"]) for r in rows] == [
        ("laptop", "192.0.2.50"), ("router", "192.0.2.1"), ("", "192.0.2.30"), ("", "192.0.2.40")]


def test_a_hostile_name_becomes_one_short_line(make):
    lab = make(addition=True)
    change(lab, LAMP, name='"><img src=x onerror=alert(1)>\n\u202eeno\x00' + "z" * 60)
    lab.run(1)
    name = next(r["name"] for r in lab.view("find")["candidates"] if r["key"] == LAMP)
    assert len(name) <= 40 and name.isprintable()
    ask(lab, "start", key=LAMP)
    assert lab.view("find")["headline"].isprintable()


def test_what_was_heard_comes_from_the_rosters_and_grows_old(make):
    lab = make(addition=True).run(60)
    rows = {r["key"]: r for r in lab.view("find")["candidates"]}
    assert rows[CAMERA]["heard"] is True and -76 < rows[CAMERA]["rssi"] < -58
    lab.air.radios[sim.CAMERA].on = False
    lab.run(1000, step=1)
    assert [(r["heard"], r["rssi"]) for r in lab.view("find")["candidates"]
            if r["key"] == CAMERA] == [(False, None)]
    lab.board.silent = True
    lab.run(100, step=1)
    assert {r["heard"] for r in lab.view("find")["candidates"]} == {None}


def test_probably_on_a_cable_needs_a_scan_that_listened(make):
    lab = make()
    assert not any(r["cable"] for r in lab.view("find")["candidates"])
    change(lab, LAMP, air=Heard(1.0, sim.ROUTER, -70))
    lab.run(1)
    assert [r["name"] for r in lab.view("find")["candidates"] if r["cable"]] == ["camera", "laptop"]


def test_a_crowd_does_not_push_the_own_devices_out(make):
    lab = make(addition=True)
    lab.air.crowd(200)
    many = tuple(replace(lab.known.devices[2], key=f"00:00:5e:00:54:{i:02x}", name=f"n{i:03d}",
                         mac=f"00:00:5E:00:54:{i:02X}") for i in range(100))
    lab.known = replace(lab.known, devices=(*lab.known.devices, *many))
    lab.engine.known = lab.known
    lab.run(65, step=1)
    view = lab.view("find")
    assert len(view["candidates"]) == 64
    assert {"camera", "lamp", "laptop", "router"} <= {r["name"] for r in view["candidates"]}
    assert "DA:00:00" not in json.dumps(view).upper()


@pytest.mark.parametrize("args", [
    {}, {"mac": 5}, {"key": ["x"]}, {"key": {"a": 1}}, {"ip": "192.0.2.40"}, {"key": "192.0.2.40"},
    {"key": "x" * 10_000}, {"mac": "x" * 10_000}, {"key": LAMP, "door": "yes"}, {"key": PHONE},
    {"mac": sim.PHONE}, {"mac": sim.GUEST_PHONE}, {"mac": sim.STRANGER}, {"mac": sim.PI},
    {"mac": sim.NEIGHBOUR}, {"mac": "00:00:5E:00:53:36"}, {"key": LAMP, "door": True}])
def test_whom_it_does_not_follow(make, args):
    lab = make(addition=True)
    before = list(lab.board.commands)
    answer = ask(lab, "start", **args)
    assert not answer.ok and answer.words.startswith("Not started: ") and answer.words[-1] == "."
    lab.run(3)
    assert lab.board.commands == before and not lab.held and lab.engine.pinger.sent == 0
    assert not lab.view("find")["active"]


def test_the_box_itself_a_device_elsewhere_and_a_phone_are_refused_with_the_reason(make):
    lab = make(addition=True)
    own = replace(lab.known.devices[2], key=sim.PI.lower(), mac=sim.PI)
    lab.known = replace(lab.known, devices=(*lab.known.devices, own))
    lab.engine.known = lab.known
    assert ask(lab, "start", mac=sim.PI).words == f"Not started: {find_words.NOT_LISTED}"
    change(lab, CAMERA, here=False)
    assert ask(lab, "start", key=CAMERA).words == f"Not started: {find_words.NOT_LISTED}"
    assert "phones" in ask(lab, "start", key=PHONE).words
    change(lab, LAMP, mac="02:00:00:00:00:01")
    assert "made-up address" in ask(lab, "start", key=LAMP).words
    lab.run(1)
    assert [r["name"] for r in lab.view("find")["candidates"]] == ["laptop", "router"]


def test_the_router_is_followed_by_its_radio_not_by_its_cable(make):
    lab = make(addition=True)
    change(lab, ROUTER, mac="00:00:5E:00:53:04")          # its network card
    assert ask(lab, "start", key=ROUTER).ok
    lab.run(2)
    assert lab.board.track == sim.ROUTER
    ask(lab, "stop")
    lab.home = replace(lab.home, points={
        "00:00:5E:00:77:01": Point("00:00:5E:00:77:01", sim.OWN_NAME, 6)})
    lab.engine.home = lab.home
    assert not ask(lab, "start", key=ROUTER).ok           # which radio is the router's?
    change(lab, ROUTER, mac=sim.ROUTER)                   # the only one there is
    assert ask(lab, "start", key=ROUTER).ok
    lab.run(2)
    assert lab.board.track == "00:00:5E:00:77:01"


def test_the_hotspot_of_a_device_only_when_side_doors_is_sure(make):
    lab = make(addition=True, parts=(FindPart, Doors))
    door = {"kind": "hotspot", "sure": False, "bssid": sim.LAMP_HOTSPOT, "channel": 11,
            "device": {"key": LAMP}}
    lab.engine.parts["doors"].doors = [{"kind": "hotspot", "device": None}, door]
    lab.run(1)
    assert ask(lab, "start", key=LAMP, door=True).words == f"Not started: {find_words.NO_DOOR}"
    door["sure"] = True
    lab.run(1)
    assert ask(lab, "start", key=LAMP, door=True).ok
    listen(lab, 60, -50)
    view = lab.view("find")
    assert view["source"] == "adapter" and view["target"]["mac"] == sim.LAMP_HOTSPOT
    assert view["target"]["door"] is True and part_of(lab)._search.channel == 11
    assert lab.engine.pinger.sent == 0 and view["note"] == ""


# --------------------------------------------------------------------------- #
# with which ear
# --------------------------------------------------------------------------- #
def test_with_the_addition_the_board_listens(make):
    lab = make(addition=True)
    answer = ask(lab, "start", key=CAMERA)
    assert answer.ok and answer.words == "" and answer.data == {"id": 1}
    pulses = lab.watch("find", 10)
    view = lab.view("find")
    assert lab.board.track == sim.CAMERA and view["source"] == "board" and view["active"]
    assert view["headline"] == "Looking for camera" and view["level"] == "note"
    assert view["by"] == "panel" and view["since"] == pytest.approx(helpers.START + 3, abs=1)
    assert set(pulses[-1]) == PULSE and pulses[0]["word"] == "Listening"
    assert pulses[-1]["word"] == "Cold" and -72 <= pulses[-1]["rssi"] <= -62
    assert len(pulses[-1]["series"]) == 60 and pulses[-1]["series"][-1] is not None
    assert lab.engine.carried
    ask(lab, "stop")
    assert nothing_left(lab)


def test_the_adapter_goes_to_the_channel_of_the_devices_access_point(make):
    lab = make(addition=True)
    two_points(lab, LAMP)
    assert ask(lab, "start", key=LAMP).ok
    lab.run(1)
    assert lab.view("find")["source"] == "adapter" and part_of(lab)._search.channel == 11
    ask(lab, "stop")
    no_adapter(lab)
    assert ask(lab, "start", key=LAMP).words == (
        "Not started: this device is on channel 11, the sensor board hears channel 6. No USB "
        "Wi-Fi adapter is free.")


def test_a_fresh_roster_knows_the_access_point_better_than_an_old_scan(make):
    lab = make(addition=True)
    two_points(lab, CAMERA)
    lab.run(40)                                    # it is on the router again: heard there
    assert ask(lab, "start", key=CAMERA).ok
    lab.run(1)
    assert lab.view("find")["source"] == "board"


def test_with_neither_only_the_router_by_the_pis_own_link(make):
    lab = make(adapter=False)
    lab.run(50, step=1)                            # the board has had time to report itself
    view = lab.view("find")
    assert (view["state"], view["source"], view["level"]) == ("not_installed", "link", "none")
    assert [r["name"] for r in view["candidates"]] == ["router"]
    assert ask(lab, "start", key=LAMP).words == \
        "Not started: nothing can listen now. The radio addition is not on the sensor board, " \
        "and no USB Wi-Fi adapter is free."
    assert ask(lab, "start", key=ROUTER).ok
    last = listen(lab, 20)[-1]
    assert (last["rssi"], last["word"]) == (-53, "Warm")
    assert last["say"] == "Stand still for 10 s"             # a value every 2 s has no direction
    assert lab.engine.pinger.sent == 0


def test_the_link_measures_only_the_access_point_it_is_connected_to(make):
    lab = make(adapter=False)
    ask(lab, "start", key=ROUTER)
    listen(lab, 6)
    lab.reading = LinkReading(True, sim.ROUTER_2, signal=-30, inactive_ms=20)
    assert listen(lab, 8)[-1]["word"] == "Quiet"
    assert lab.view("find")["note"] == find_words.OTHER_POINT
    lab.reading = LinkReading(True, sim.ROUTER, signal=-53, inactive_ms=9000)     # an old value
    assert listen(lab, 6)[-1]["word"] == "Quiet"
    lab.reading = LinkReading(False)
    last = listen(lab, 3)[-1]
    assert (last["say"], last["hint"]) == ("Box has no Wi-Fi", "Go back a little.")
    lab.reading = LinkReading(True, sim.ROUTER, signal=-53, inactive_ms=20)
    assert listen(lab, 3)[-1]["word"] == "Warm"


@pytest.mark.parametrize("trouble", ["fault", "trial", "no line", "taken"])
def test_when_the_board_cannot_the_adapter_does(make, trouble):
    lab = make(addition=True)
    if trouble == "fault":
        lab.engine.board.fault, lab.engine._due["switch"] = "No room.", lab.steady + 60
    elif trouble == "trial":
        lab.engine.board.addition = replace(lab.engine.board.addition, trial=True)
    elif trouble == "taken":
        assert lab.engine.track("reach", sim.ROUTER)
    else:
        lab.board._track = lambda: None
    assert ask(lab, "start", key=CAMERA).ok
    listen(lab, 14 if trouble == "no line" else 1)
    assert lab.view("find")["source"] == "adapter" and "adapter find" in lab.held
    assert lab.engine._track == (("reach", sim.ROUTER) if trouble == "taken" else ("", ""))
    if trouble == "taken":
        ask(lab, "stop")
        no_adapter(lab)
        assert ask(lab, "start", key=CAMERA).words == f"Not started: {find_words.FOLLOWING}"
        assert lab.engine._track == ("reach", sim.ROUTER)


def test_without_any_known_channel_the_adapter_cannot_begin(make):
    lab = make()
    lab.engine.home = replace(lab.home, points={}, link=None)
    assert ask(lab, "start", key=LAMP).words == f"Not started: {find_words.NO_CHANNEL}"


# --------------------------------------------------------------------------- #
# the adapter
# --------------------------------------------------------------------------- #
def test_frames_beside_the_channel_give_no_word_and_lead_to_the_right_one(make):
    lab = make()
    two_points(lab)
    ask(lab, "start", key=LAMP)
    listen(lab, 1)
    assert part_of(lab)._search.channel == 6
    pulses = listen(lab, .5, -84, receiver=sim.ROUTER_2)
    assert {p["word"] for p in pulses[:1]} == {"Listening"}
    assert part_of(lab)._search.channel == 11
    assert listen(lab, 6, -50, receiver=sim.ROUTER_2)[-1]["word"] == "Warm"


def test_an_outdated_channel_leads_away_only_once(make):
    """The list says that this access point is on 11, but it has moved to 6 long ago."""
    lab = make()
    two_points(lab)
    ask(lab, "start", key=LAMP)
    listen(lab, 1)
    listen(lab, .25, -50, receiver=sim.ROUTER_2)
    assert part_of(lab)._search.channel == 11
    listen(lab, 21)                                # nothing there, so back
    assert part_of(lab)._search.channel == 6
    assert listen(lab, 6, -50, receiver=sim.ROUTER_2)[-1]["word"] == "Warm"


def test_a_silent_minute_goes_round_the_own_channels(make):
    lab = make()
    ask(lab, "start", key=LAMP)
    listen(lab, 50)
    assert part_of(lab)._search.channel == 6       # there is no other one
    two_points(lab)
    seen = []
    for _ in range(3):
        listen(lab, 20.5)
        seen.append(part_of(lab)._search.channel)
    assert set(seen) == {6, 11}


class Tap:
    """In place of ``core.ear.tap``: notes how it was called and does what the test says."""

    def __init__(self, monkeypatch, *steps):
        self.calls, self.steps, self.tuned = [], list(steps), []
        monkeypatch.setattr(ear, "tap", self)
        monkeypatch.setattr(adapter, "tune", lambda iface, c: self.tuned.append((iface, c)) or True)

    def __call__(self, iface, each, stopping, *, senders=(), **more):
        self.calls.append((iface, tuple(senders)))
        assert not stopping()
        self.steps.pop(0)(each)
        assert stopping()


def frame(dbm, to=sim.ROUTER):
    return ear.Frame(0.0, sim.LAMP, to, dbm)


def test_the_listener_stops_for_every_reason_and_drops_what_came_from_the_old_channel(
        make, monkeypatch):
    lab = make()
    two_points(lab)
    ask(lab, "start", key=LAMP)
    lab.run(1)
    s, part = part_of(lab)._search, part_of(lab)

    def moved(each):
        each(frame(-60))
        part._tune(s, 11, lab.steady)
        each(frame(-61))                           # still from channel 6

    def ended(each):
        assert not s.heard
        each(frame(None, sim.ROUTER_2))
        assert list(s.heard) == [None] and s.receiver == sim.ROUTER_2
        ask(lab, "stop")
    tap = Tap(monkeypatch, moved, ended)
    part._listen(s)("wlan8")
    assert tap.calls == [("wlan8", (sim.LAMP,))] * 2 and tap.tuned == [("wlan8", 11)]

    ask(lab, "start", key=LAMP)
    Tap(monkeypatch, lambda each: setattr(lab.engine, "scan", {"id": "run-2"}))
    part._listen(part._search)("wlan8")


def test_the_listener_works_from_another_thread(make, monkeypatch):
    lab = make()
    ask(lab, "start", key=LAMP)
    lab.run(1)

    def tap(iface, each, stopping, *, senders, beacons):
        while not stopping():
            each(frame(-45))
            time.sleep(.001)
    monkeypatch.setattr(ear, "tap", tap)
    thread = threading.Thread(target=part_of(lab)._listen(part_of(lab)._search), args=("wlan8",))
    thread.start()
    for _ in range(20):
        time.sleep(.005)
        lab.watch("find", .25)
    assert lab.engine.pulses["find"]["rssi"] == -45
    ask(lab, "stop")
    thread.join(2)
    assert not thread.is_alive()


def test_what_ends_the_adapters_ear_is_said(make):
    for spoil, words, again in (
            (lambda lab: setattr(lab, "adapter", ""),
             "Not started. There is no second USB Wi-Fi adapter.", True),
            (lambda lab: setattr(lab, "tap", _pulled_out), find_words.DEAF, True),
            (lambda lab: None, find_words.WANTED, True),
            (lambda lab: setattr(lab, "scan", {"id": "run-2"}), find_words.SCAN, False)):
        lab = make()
        ask(lab, "start", key=LAMP)
        listen(lab, 3)
        spoil(lab)
        lab.run(.75)
        lab.finish("adapter find")
        lab.run(1)
        ended = lab.view("find")["ended"]
        assert (ended["why"], ended["again"], ended["by"]) == (words, again, "")
        assert ended["key"] == LAMP and ended["name"] == "lamp" and ended["id"] == 1
        assert "adapter find" not in lab.engine._jobs and nothing_left(lab)
        lab.engine.close()


def _pulled_out(*args, **more):
    raise RuntimeError("dumpcap ended by itself")


def test_a_start_waits_until_the_adapter_is_back(make):
    lab = make()
    ask(lab, "start", key=LAMP)
    lab.run(1)
    ask(lab, "stop")
    assert ask(lab, "start", key=CAMERA).ok        # half a second later, the loan is still out
    listen(lab, 3)
    assert lab.view("find")["active"] and not part_of(lab)._search.lent
    lab.finish("adapter find")
    listen(lab, 1)
    assert part_of(lab)._search.lent and "adapter find" in lab.held

    ask(lab, "stop")
    ask(lab, "start", key=LAMP)
    listen(lab, 16)                                # it does not come back
    assert lab.view("find")["ended"]["why"] == find_words.IN_USE and nothing_left(lab)


def test_a_scan_ends_a_search_by_the_adapter_and_forbids_a_new_one(make):
    lab = make()
    ask(lab, "start", key=LAMP)
    listen(lab, 5, -60)
    lab.scan = {"id": "run-2"}
    lab.run(.75)
    assert lab.engine.parts["find"].box.stopping()
    lab.finish("adapter find")
    lab.run(1)
    assert lab.view("find")["ended"]["again"] is False and nothing_left(lab)
    view = lab.view("find")
    assert (view["state"], view["headline"]) == ("unavailable", "Waits for the scan to end")
    assert ask(lab, "start", key=LAMP).words == \
        "Not started: a scan is using the USB Wi-Fi adapter. Look again when it is over."
    lab.scan = None
    lab.run(1)
    assert lab.view("find")["ended"]["again"] is True, "the scan is over"
    no_adapter(lab)
    lab.run(1)
    assert lab.view("find")["ended"]["again"] is False, "now only the router can be followed"


def test_a_scan_only_ends_the_pings_when_the_board_listens(make):
    lab = make(addition=True)
    ask(lab, "start", key=CAMERA)
    lab.watch("find", 5)
    assert lab.engine.pinger.target("find") == "192.0.2.40"
    lab.scan = {"id": "run-2"}
    last = lab.watch("find", 10)[-1]
    assert last["word"] in WORDS and lab.engine.pinger.target("find") == ""
    assert lab.view("find")["note"] == "The box only listens now. A scan is running."
    lab.scan = None
    lab.watch("find", 2)
    assert lab.engine.pinger.target("find") and lab.view("find")["note"] == ""


def test_whether_an_adapter_is_free_is_asked_only_while_somebody_looks(make, monkeypatch):
    lab = make()
    asked = []
    monkeypatch.setattr(part_find, "_free_adapter", lambda config, *_more: asked.append(1) or (
        False, "Reach test"))
    lab.run(100, step=1)
    assert not asked
    lab.watch("find", 65, step=1)
    assert len(asked) == 3
    view = lab.view("find")
    assert (view["state"], view["headline"], view["source"]) == (
        "unavailable", "Waits for the USB adapter", "")
    assert view["why"] == "The USB Wi-Fi adapter is busy (Reach test). Look again when it is free."
    assert ask(lab, "start", key=LAMP).words == \
        "Not started: the USB Wi-Fi adapter is busy (Reach test). Look again when it is free."
    lab.run(80, step=1)                            # nobody looks: that may be over long ago
    assert lab.view("find")["state"] == "ok" and len(asked) <= 4


def test_who_has_the_adapter(tmp_path, monkeypatch):
    lab = Lab(tmp_path, FindPart)
    registry = get_interface_registry(lab.config)
    assert part_find._free_adapter(lab.config) == (True, "")
    registry.claim("wlan8", f"{LOAN}find", label="Find it")
    assert part_find._free_adapter(lab.config) == (True, "")       # it is on its way back
    registry.release("wlan8")
    registry.claim("wlan8", f"{LOAN}reach", label="Reach test")
    assert part_find._free_adapter(lab.config) == (False, "Reach test")
    monkeypatch.setattr(adapter, "choose", lambda config: (["wlan8", "wlan7"], ""))
    assert part_find._free_adapter(lab.config) == (True, "")
    monkeypatch.setattr(adapter, "choose", lambda config: ([], "There is none."))
    assert part_find._free_adapter(lab.config) == (False, "")


# --------------------------------------------------------------------------- #
# what it says on the way
# --------------------------------------------------------------------------- #
def test_silence_has_no_temperature(make):
    lab = make(addition=True)
    ask(lab, "start", key=CAMERA)
    assert lab.watch("find", 8)[-1]["word"] in WORDS
    lab.air.radios[sim.CAMERA].on = False
    lab.watch("find", 5.25)
    for p in lab.watch("find", 130):
        assert p["word"] == "Quiet" and p["step"] is p["rssi"] is None and p["mood"] == "trouble"
        assert p["say"].startswith("Not heard for ") and "cold" not in json.dumps(p).lower()
    assert p["say"] == "Not heard for 2 min" and p["ago"] == pytest.approx(135, abs=1)
    lab.air.radios[sim.CAMERA].on = True
    assert lab.watch("find", 3)[-1]["word"] in WORDS


def test_never_heard_is_not_far_away(make):
    lab = make(addition=True)
    lab.air.radios[sim.LAMP].on = False
    ask(lab, "start", key=LAMP)
    pulses = lab.watch("find", 25)
    assert pulses[4]["word"] == "Listening" and pulses[-1]["word"] == "Not heard yet"
    assert "5 GHz" in pulses[-1]["hint"] and pulses[-1]["ago"] is None


def test_heard_but_not_measured(make):
    lab = make()
    ask(lab, "start", key=LAMP)
    for strength in (None, 0, -1, 16):
        last = listen(lab, 6, strength)[-1]
        assert (last["word"], last["step"], last["rssi"]) == ("Heard", None, None)
    assert last["ago"] == 0 and not any(last["series"])


def test_getting_warmer_and_past_it(make):
    lab = make()
    ask(lab, "start", key=LAMP)
    pulses = listen(lab, 16, lambda t: -72 + 2.2 * t)
    assert "Getting warmer" in {p["say"] for p in pulses if p["mood"] == "good"}
    there = listen(lab, 6, -36)[-1]
    assert (there["word"], there["step"], there["say"], there["mood"]) == (
        "Very hot", 5, "Look around here", "good")
    away = listen(lab, 10, lambda t: -40 - 3 * t)
    assert "Getting colder" in {p["say"] for p in away}
    stays = listen(lab, 20, -70)[-1]
    assert stays["say"] == "About the same"
    assert stays["hint"].startswith("Warmest ") and stays["hint"].endswith(" s ago")


def test_a_device_that_speaks_seldom(make):
    lab = make()
    ask(lab, "start", key=LAMP)
    pulses = listen(lab, 90, -60, every=20)
    assert all("Getting" not in p["say"] for p in pulses)
    spoken = [p["say"] for p in pulses if p["step"] is not None]
    assert spoken[0] != "It speaks seldom" and spoken[-1] == "It speaks seldom"
    quiet = [p for p in pulses if p["word"] == "Quiet"]
    assert quiet[0]["hint"] == "Stand still and wait." and quiet[-1]["hint"] == "It speaks seldom."


def test_two_senders_with_one_address(make):
    lab = make()
    ask(lab, "start", key=LAMP)
    last = listen(lab, 10, lambda t: -40 if t * 4 % 2 else -78)[-1]
    assert (last["word"], last["step"], last["say"]) == ("Unclear", None, "Two strengths")


def test_nothing_changes_is_told_after_a_minute(make):
    lab = make()
    ask(lab, "start", key=LAMP)
    pulses = listen(lab, 70, lambda t: -60 - t * 4 % 4)
    assert not pulses[100]["still"] and pulses[-1]["still"]


def test_the_board_restarts_in_the_middle(make):
    lab = make(addition=True)
    ask(lab, "start", key=CAMERA)
    lab.watch("find", 8)
    lab.board.restart()
    lab.board._due["status"] = lab.board.now + 20           # its report gets lost, so it is asked
    said = [(p["word"], p["say"]) for p in lab.watch("find", 8)]
    assert ("Quiet", "Board restarted") in said
    assert lab.watch("find", 4)[-1]["word"] in WORDS and lab.board.track == sim.CAMERA


def test_the_pi_loses_its_wifi_on_the_way(make):
    lab = make(addition=True)
    ask(lab, "start", key=CAMERA)
    lab.watch("find", 8)
    lab.home = replace(lab.home, link=None)
    lab.engine.home = lab.home
    lab.watch("find", 2)
    assert lab.view("find")["note"] == \
        "The box only listens now. The Pi is not connected over Wi-Fi."
    assert lab.engine.pinger.target("find") == "" and lab.engine.pulses["find"]["word"] in WORDS
    lab.air.radios[sim.CAMERA].on = False
    assert lab.watch("find", 8)[-1]["say"] == "Box has no Wi-Fi"
    lab.home = helpers.home()
    lab.engine.home, lab.air.radios[sim.CAMERA].on = lab.home, True
    assert lab.watch("find", 4)[-1]["word"] in WORDS and lab.engine.pinger.target("find")


def test_every_word_is_plain_and_promises_nothing(make):
    texts = [v for v in vars(find_words).values() if isinstance(v, str) and " " in v]
    texts += [*WORDS, *find_words.EARS.values(), *find_words.STOPPED.values()]
    for text in texts:
        for never in ("metre", "meter ", "found it", "is here", "you are", "arrow", "!"):
            assert never not in text.lower(), text
    assert not {"Warmer", "Colder"} & set(WORDS)
    lab = make(addition=True)
    change(lab, LAMP, name="n" * 40, named=True)
    assert ask(lab, "start", key=LAMP).ok
    view = lab.view("find")
    assert len(view["headline"]) == HEADLINE_MAX and view["headline"].startswith("Looking for nnn")


# --------------------------------------------------------------------------- #
# pings
# --------------------------------------------------------------------------- #
def test_the_pace_of_the_pings(make):
    lab = make()
    ask(lab, "start", key=LAMP)
    listen(lab, 60)
    assert set(lab.engine.pinger.to) == {("192.0.2.30", 1)}
    listen(lab, 5, -60)                            # it answers: four a second, for a direction
    assert lab.engine.pinger.to[-1] == ("192.0.2.30", 4)
    listen(lab, 8)
    assert lab.engine.pinger.to[-1] == ("192.0.2.30", 1)


def test_a_device_that_never_answers_is_asked_seldom(make):
    lab = make()
    ask(lab, "start", key=LAMP)
    lab.watch("find", 598, step=.5)
    assert lab.view("find")["active"]
    lab.engine.pinger.end()
    assert 120 <= lab.engine.pinger.sent <= 140


def test_nobody_is_asked_when_it_is_switched_off_or_nobody_looks(make):
    lab = make(addition=True)
    ask(lab, "start", key=CAMERA)
    lab.watch("find", 3)
    assert lab.engine.pinger.target("find")
    lab.run(16)                                    # the last look was 15 s ago
    assert lab.engine.pinger.target("find") == "" and lab.view("find")["active"]
    lab.engine.settings = replace(lab.engine.settings, find_ping=False)
    before = lab.engine.pinger.sent
    lab.watch("find", 1.5)
    assert lab.engine.pinger.sent == before
    assert lab.view("find")["note"] == f"The box only listens now. {find_words.PINGS_OFF}"


def test_another_device_has_the_address_now(make, pi):
    lab = make(addition=True)
    ask(lab, "start", key=CAMERA)
    lab.watch("find", .25)
    pi[:] = [{"ip": "192.0.2.40", "mac": sim.LAPTOP}]        # the first ping has shown it
    lab.watch("find", 10)
    assert lab.engine.pinger.sent <= 3
    assert lab.view("find")["note"] == f"The box only listens now. {find_words.MOVED}"
    pi.append({"ip": "192.0.2.41", "mac": sim.CAMERA})
    lab.watch("find", 2)
    assert lab.engine.pinger.target("find") == "192.0.2.41" and lab.view("find")["note"] == ""


def test_an_address_outside_the_scope_is_never_asked(make):
    lab = make(addition=True)
    lab.engine._allowed = ["198.51.100.0/24"]
    ask(lab, "start", key=CAMERA)
    assert lab.watch("find", 10)[-1]["word"] in WORDS
    assert lab.engine.pinger.sent == 0 and "outside" in lab.view("find")["note"]


# --------------------------------------------------------------------------- #
# two people, and the end
# --------------------------------------------------------------------------- #
def test_two_people_and_one_search(make):
    lab = make(addition=True)
    ask(lab, "start", key=LAMP)
    lab.watch("find", 2)
    assert ask(lab, "start", by="dashboard sam", key=CAMERA).words == (
        "Not started: the front panel is looking for another device. Stop that search first.")
    joined = ask(lab, "start", by="dashboard sam", mac=sim.LAMP)
    assert joined.ok and joined.data == {"id": 1} and lab.view("find")["by"] == "panel"
    assert ask(lab, "place", key=CAMERA, text="Kitchen").ok       # not the one that is searched
    assert lab.view("find")["active"]
    assert ask(lab, "stop", by="dashboard sam").ok
    ended = lab.view("find")["ended"]
    assert (ended["why"], ended["by"], ended["again"]) == (
        "Stopped in the dashboard.", "dashboard", True)
    assert "sam" not in json.dumps(lab.engine.live())
    assert ask(lab, "stop").ok and ask(lab, "start", key=CAMERA).data == {"id": 2}
    assert lab.view("find")["ended"] is None
    lab.engine.feed({"t": "guard_track", "m": sim.LAMP, "ms": 200, "n": 4, "rssi": -30})
    assert lab.watch("find", .25)[-1]["rssi"] != -30
    assert ask(lab, "stop", by="").ok and lab.view("find")["ended"]["why"] == "Stopped."


def test_from_the_device_to_its_own_hotspot(make):
    lab = make(addition=True, parts=(FindPart, Doors))
    lab.engine.parts["doors"].doors = [{"kind": "hotspot", "sure": True, "channel": 6,
                                        "bssid": sim.LAMP_HOTSPOT, "device": {"key": LAMP}}]
    ask(lab, "start", key=LAMP)
    lab.watch("find", 2)
    assert ask(lab, "start", key=LAMP, door=True).data == {"id": 2}
    lab.watch("find", 3)
    assert lab.board.track == sim.LAMP_HOTSPOT and lab.view("find")["ended"] is None
    ask(lab, "stop")
    assert lab.view("find")["ended"]["door"] is True       # "Look again" means the hotspot


def test_it_ends_after_ten_minutes_whatever_the_time_of_day_does(make):
    lab = make(addition=True)
    ask(lab, "start", key=CAMERA)
    since = lab.view("find")["since"]
    for jump in (-50, 201, 90 * 86400):
        lab.watch("find", 150, step=1)
        lab.set_clock(jump)
    lab.watch("find", 148, step=1)
    assert lab.view("find")["active"]
    assert lab.view("find")["since"] == pytest.approx(since - 50 + 201 + 90 * 86400, abs=1)
    lab.watch("find", 3)
    ended = lab.view("find")["ended"]
    assert ended["why"] == "Stopped after 10 minutes." and ended["again"] is True
    assert nothing_left(lab)
    lab.run(500, step=5)
    assert lab.view("find")["ended"]
    lab.run(105, step=5)
    assert lab.view("find")["ended"] is None


def test_it_ends_a_minute_after_the_last_look(make):
    lab = make(addition=True)
    ask(lab, "start", key=CAMERA)
    lab.watch("find", 5)
    lab.run(40)                                    # a phone that goes dark for a moment
    assert lab.view("find")["active"]
    lab.watch("find", 1)
    lab.run(58)
    assert lab.view("find")["active"]
    lab.run(4)
    assert lab.view("find")["ended"]["why"] == "Stopped: nobody was looking." and nothing_left(lab)


def test_a_board_that_falls_silent_ends_it(make):
    lab = make(addition=True)
    ask(lab, "start", key=CAMERA)
    lab.watch("find", 5)
    lab.board.silent = True
    lab.watch("find", 20)
    assert lab.view("find")["ended"]["why"] == find_words.SILENT
    lab.board.silent = False
    lab.run(35)
    assert nothing_left(lab)

    ask(lab, "start", key=CAMERA)
    lab.watch("find", 5)
    lab.board._track = lambda: None                # it talks, but not about the device
    lab.watch("find", 46)
    assert lab.view("find")["ended"]["why"] == find_words.SAYS_NOTHING

    ask(lab, "start", key=LAPTOP)
    listen(lab, 3, -50)
    lab.engine.board.fault, lab.engine._due["switch"] = "No room.", lab.steady + 60
    lab.watch("find", 1)
    assert lab.view("find")["ended"]["why"] == find_words.FAULT


LAPTOP = sim.LAPTOP.lower()


def test_a_fault_inside_ends_the_search_and_says_so(make, monkeypatch):
    lab = make(addition=True)
    ask(lab, "start", key=CAMERA)
    lab.watch("find", 3)
    s = part_of(lab)._search
    monkeypatch.setattr(s.meter, "read", lambda now: 1 / 0)
    lab.run(1)
    assert s.over and nothing_left(lab) and lab.view("find")["state"] == "error"
    lab.run(60)
    assert lab.view("find")["ended"]["why"] == find_words.BROKEN
    part_of(lab)._end(s, "again")                  # a second end changes nothing
    assert lab.view("find")["ended"]["why"] == find_words.BROKEN


def test_after_a_restart_of_the_dashboard_nobody_is_followed(make):
    lab = make(addition=True)
    ask(lab, "start", key=CAMERA)
    lab.watch("find", 5)
    s = part_of(lab)._search
    lab.restart_engine()
    assert s.over
    lab.run(40)
    assert lab.board.track == "" and not lab.view("find")["active"]


# --------------------------------------------------------------------------- #
# what is shown when nobody searches
# --------------------------------------------------------------------------- #
def test_what_it_says_when_nobody_searches(make):
    lab = make().run(50, step=1)
    seen = lab.view("find")
    assert (seen["state"], seen["source"], seen["note"]) == (
        "ok", "adapter", find_words.EARS["adapter"])

    def look(**on_engine):
        for name, value in on_engine.items():
            setattr(lab.engine, name, value)
        view = part_of(lab).view(lab.time)
        assert len(view["headline"]) <= HEADLINE_MAX and (view["why"] or view["state"] == "ok")
        return view["state"], view["level"], view["headline"]
    assert look(known=Known()) == ("waiting", "none", "Waiting")
    assert ask(lab, "start", key=LAMP).words == f"Not started: {find_words.NOT_READ}"
    assert look(known=Known(ready=True)) == ("waiting", "none", "Scan the network first")
    phones = Known((lab.known.by_key(PHONE),), ready=True)
    assert look(known=phones) == ("waiting", "none", "Scan the network first")
    assert "Phones" in part_of(lab).view(lab.time)["why"]
    no_adapter(lab)
    assert look(known=lab.known) == ("not_installed", "none", "Only the router for now")
    nothing = ("unavailable", "warn", "Nothing can listen now")
    assert look(home=replace(lab.home, link=None)) == nothing
    assert part_of(lab).view(lab.time)["why"] == find_words.NO_ADDITION
    lab.engine.board.fault, lab.engine._due["switch"] = "No room.", lab.steady + 60
    assert look() == nothing
    assert part_of(lab).view(lab.time)["why"] == find_words.BOARD_FAULT
    lab.engine.board.fault, lab.engine.board.last = "", None
    assert look() == nothing
    assert part_of(lab).view(lab.time)["why"] == find_words.BOARD_SILENT


# --------------------------------------------------------------------------- #
# places
# --------------------------------------------------------------------------- #
def test_a_place_is_written_down_and_shown_at_once(make):
    lab = make(addition=True)
    room_book.enter(lab.config, sim.ROUTER)                # as the movement radar does it; it is not in this lab
    ask(lab, "start", key=LAMP)
    lab.watch("find", 2)
    assert ask(lab, "place", key=LAMP, text="  Kitchen,\n in a cupboard ").data == {
        "place": "Kitchen, in a cupboard"}
    view = lab.view("find")
    assert not view["active"] and view["ended"] is None and nothing_left(lab)
    assert [{k: v for k, v in p.items() if k != "room"} for p in view["places"]] == [
        {"key": LAMP, "name": "lamp", "place": "Kitchen, in a cupboard", "at": lab.time - 3}]
    assert view["places"][0]["room"]                       # the id of the kitchen: another one every time
    assert view["headline"] == "1 device has a place" and view["used"] == [
        "Kitchen", "Kitchen, in a cupboard"]           # the rooms of the home are offered before the places
    assert [r["place"] for r in view["candidates"] if r["key"] == LAMP] == [
        "Kitchen, in a cupboard"]
    part = part_of(lab)
    assert part.view(lab.time) == part.view(lab.time)
    ask(lab, "place", key=PHONE, text="Attic")     # not looked for, but it may have a place
    view = lab.view("find")
    assert view["headline"] == "2 devices have a place"
    assert [p["name"] for p in view["places"]] == ["Sam's phone", "lamp"]
    lab.restart_engine()
    lab.run(2)
    assert len(lab.view("find")["places"]) == 2
    assert ask(lab, "place", key=LAMP, text="").data == {"place": ""}
    assert [p["name"] for p in lab.view("find")["places"]] == ["Sam's phone"]


def test_a_place_only_for_a_known_device_and_one_short_line(make, monkeypatch):
    lab = make()
    for args, why in (({}, find_words.ODD), ({"key": LAMP}, find_words.ODD),
                      ({"key": LAMP, "text": 5}, find_words.ODD),
                      ({"key": "192.0.2.77", "text": "Lab"}, find_words.NO_ADDRESS),
                      ({"key": "self", "text": "Lab"}, find_words.NO_ADDRESS),
                      ({"key": "x" * 5000, "text": "Lab"}, find_words.NO_ADDRESS),
                      ({"key": sim.STRANGER, "text": "Lab"}, find_words.NOT_LISTED),
                      ({"key": sim.STRANGER, "text": ""}, find_words.NOT_LISTED)):
        assert ask(lab, "place", **args).words == f"Not saved: {why}"
    assert places.places(lab.config) == {}
    assert len(ask(lab, "place", key=LAMP, text="a\nb " * 75).data["place"]) <= 40
    places.set_place(lab.config, "192.0.2.77", "Shelf")            # from an older version
    assert ask(lab, "place", key="192.0.2.77", text="").ok
    monkeypatch.setattr(places, "set_place", lambda *a: (_ for _ in ()).throw(OSError("full")))
    assert ask(lab, "place", key=LAMP, text="Lab").words == f"Not saved: {find_words.DISK}"


def test_a_damaged_list_of_places_is_kept(make):
    lab = make()
    places.path(lab.config).parent.mkdir(parents=True, exist_ok=True)
    places.path(lab.config).write_text('{"00:00:5e:00:53:40": {"place": "Att')
    assert ask(lab, "place", key=LAMP, text="Lab").ok
    assert any("Att" in p.read_text() for p in places.path(lab.config).parent.iterdir()
               if p.name.startswith("places") and p != places.path(lab.config))


def test_the_places_used_before_newest_first():
    known = {str(i): {"place": f"Room {i % 10}", "at": float(i)} for i in range(25)}
    assert places.used(known) == [f"Room {i}" for i in (4, 3, 2, 1, 0, 9, 8, 7)]
    assert places.used({}) == [] and places.used(known, 2) == ["Room 4", "Room 3"]
    for ready in (places.ROOMS, places.OUTSIDE, places.SPOTS):
        assert len(set(ready)) == len(ready) and all(len(r) <= 20 for r in ready)
    assert max(len(f"{r}, {s}") for r in places.ROOMS for s in places.SPOTS) <= 40


# --------------------------------------------------------------------------- #
# day and night
# --------------------------------------------------------------------------- #
def test_a_search_leaves_no_trace_of_its_target(make, tmp_path):
    lab = make(addition=True)
    ask(lab, "start", key=CAMERA)
    lab.watch("find", 30)
    ask(lab, "stop")
    lab.run(700, step=5)
    lab.engine.close()
    for path in (tmp_path / "data").rglob("*"):
        text = path.read_bytes().upper() if path.is_file() else b""
        assert sim.CAMERA.encode() not in text and b"CAMERA" not in text, path


def test_a_flood_costs_nothing(make):
    lab = make()
    ask(lab, "start", key=LAMP)
    part, slowest = part_of(lab), []
    for _ in range(240):
        for i in range(750):
            part.hear(-60 - i % 7)
        lab.steady, lab.time = lab.steady + .25, lab.time + .25
        lab.engine.watch("find")
        began = time.thread_time()
        part.tick(lab.time)
        slowest.append(time.thread_time() - began)
    s = part._search
    assert len(s.heard) <= 400 and len(s.meter._rows) <= 320
    assert sorted(slowest)[120] < .005
    assert part.pulse(lab.time)["rssi"] == -63


def test_a_turn_stays_far_below_a_millisecond(make):
    lab = make(addition=True)
    ask(lab, "start", key=CAMERA)
    lab.watch("find", 90)
    part, turns, frames = part_of(lab), [], []
    lab.engine.said = part_find.protocol.parse(
        {"t": "guard_track", "m": sim.CAMERA, "ms": 200, "n": 4, "rssi": -61})
    for _ in range(300):
        lab.steady += .25
        began = time.thread_time()
        part.frame({}, lab.time)
        middle = time.thread_time()
        part.tick(lab.time)
        frames.append(middle - began)
        turns.append(time.thread_time() - middle)
        if part._search is None:
            break
    assert sorted(frames)[len(frames) // 2] < .0002 and sorted(turns)[len(turns) // 2] < .001


def test_odd_lines_of_the_board_are_harmless(make):
    lab = make(addition=True)
    ask(lab, "start", key=CAMERA)
    lab.watch("find", 2)
    for odd in ({"t": "guard_track"}, {"t": "guard_track", "m": 5}, {"t": "guard_track",
                "m": sim.CAMERA, "n": -5, "rssi": "x"}, {"t": "guard_track", "m": sim.CAMERA,
                "n": 1e400, "rssi": [1]}, {"t": None}, {}):
        lab.engine.feed(odd)
    assert lab.watch("find", 2)[-1]["word"] in WORDS and "find" not in lab.engine._failing


def test_a_whole_day_passes_in_a_moment(make):
    lab = make(addition=True)
    began = time.thread_time()
    lab.run(12 * 3600, step=120)
    ask(lab, "start", key=CAMERA)
    lab.watch("find", 20)
    lab.run(12 * 3600, step=120)
    assert time.thread_time() - began < 10
    view = lab.view("find")
    assert view["state"] == "ok" and not view["active"] and view["ended"] is None
    assert part_of(lab)._search is None and nothing_left(lab)
