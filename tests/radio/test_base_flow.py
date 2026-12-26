# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Ten looks a second: what is added up for everybody else, the rows that move, and what of them
travels to a page."""
import json
import random
import threading
import time

import pytest

from core.config import Config
from core.radio import band, client, files, heat, protocol
from core.radio.engine import Engine
from core.radio.flow import Flow, newer
from core.radio.parts import Part
from core.radio.singles import Singles
from dashboard import radio as radio_mod
from tests.radio import simboard as sim
from tests.radio.air_frames import Air, damaged
from tests.radio.helpers import Lab


# --------------------------------------------------------------------------- ten make one
def _ten(frames, every=.1):
    singles, out = Singles(), []
    for i, f in enumerate(frames):
        out.append(singles.add(f, 100 + i * every))
    return [f for f in out if f]


def test_ten_single_sweeps_become_one_of_ten_passes():
    air = Air(3)
    frames = [air.frame(1, download=6) for _ in range(10)]
    total, = _ten(frames)
    assert total["passes"] == total["merged"] == 10 and total["t"] == "scan_result"
    whole = Air(3).frame(10)
    assert set(total) - {"merged"} == set(whole) and total["mode_name"] == whole["mode_name"]
    for i, m in enumerate(total["modules"]):
        assert set(m) == set(whole["modules"][i]) and m["active_count"] == len(m["hits"])
        for h in m["hits"]:
            assert h["hits"] == sum(x["hits"] for f in frames for x in f["modules"][i]["hits"]
                                    if x["ch"] == h["ch"]) and h["freq"] == 2400 + h["ch"]
    assert band.read(total).passes == 10
    assert all(f["passes"] == 1 for f in frames)           # those of the asker stay as they were


def test_what_does_not_belong_together_is_not_added_up():
    air = Air(3)
    nine, dead = [air.frame(1) for _ in range(9)], air.frame(1, one_dead=True)
    assert _ten([*nine, air.frame(1, wide=True)]) == []                # another setting
    assert _ten([*nine, dead]) == []                                   # a radio fell out ...
    assert len(_ten([*nine, *[dead] * 10])) == 1                       # ... and stays away
    assert _ten([*nine, air.frame(1)], every=.6) == []                 # too far apart
    assert _ten([*nine, *damaged(), air.frame(10)]) == []
    assert len(_ten([*nine, *damaged(), air.frame(1)], every=.05)) == 1


def test_everybody_else_sees_a_sweep_of_ten_passes_about_once_a_second(tmp_path):
    class Fast(Part):
        key, title, order = "air", "Fast", 1

        def __init__(self, box):
            super().__init__(box)
            self.mine = []

        def tick(self, now):
            self.box.sweep(1, self.came, "air")

        def came(self, frame, why):
            self.mine.append(frame["passes"])
            self.box.sweep(1, self.came, "air")

        def view(self, now):
            return {"state": "ok"}

    class Other(Part):
        key, title, order = "jam", "Other", 2

        def __init__(self, box):
            super().__init__(box)
            self.seen = []

        def frame(self, f, at):
            if f.get("t") == "scan_result":
                self.seen.append((at, f["passes"], f.get("merged")))

        def view(self, now):
            return {"state": "ok"}
    lab = Lab(tmp_path, Fast, Other).run(30)
    mine, seen = lab.engine.parts["air"].mine, lab.engine.parts["jam"].seen
    assert set(mine) == {1} and 210 <= len(mine) <= 340
    assert {(p, m) for _, p, m in seen} == {(10, 10)} and len(seen) == len(mine) // 10
    assert max(b[0] - a[0] for a, b in zip(seen, seen[1:])) < 1.5


# --------------------------------------------------------------------------- a flow
def _flow(keep=5):
    return Flow(keep, "", max)


def test_a_flow_is_only_added_to_at_the_front():
    flow, chance, told = _flow(40), random.Random(4), {}
    flow.begin(50)
    at = 50.0
    for _ in range(3000):
        at += chance.choice((.01, .05, .09, .1, .13, .3, 1.7))
        if chance.random() < .8:
            flow.add(chance.choice("abcdef"), at, chance.random())
        else:
            flow.skip(at)
        shown = flow.shown()
        assert shown["n"] <= at * 10 + 1e-3 and len(shown["rows"]) <= 40
        for i, row in enumerate(shown["rows"]):
            assert told.setdefault(shown["n"] - i, row) == row
    assert len(told) >= 3000


def test_two_in_one_slot_lose_nothing():
    flow = _flow()
    flow.add("a", 100.05, .05)
    flow.add("c", 100.08, .03)                 # the slot has been told: this one waits
    assert flow.shown()["rows"][0] == "a"
    flow.add("b", 100.15, .07)
    assert flow.shown() == {"n": 1001, "ms": 100, "rows": ["c", "a"]}


def test_a_long_look_fills_its_time_and_not_more():
    flow = _flow(30)
    flow.add("a", 100.05, .01)
    flow.add("b", 102.05, .55)
    assert flow.shown()["rows"] == ["b"] * 7 + [""] * 13 + ["a"]


def test_who_has_seen_a_part_gets_the_rest():
    a = {"n": 100, "ms": 100, "rows": ["a", "b", "c"]}
    b = {"n": 102, "ms": 100, "rows": ["x", "y", "a"], "fine": True}
    assert newer(b, a) == {"n": 102, "ms": 100, "rows": ["x", "y"], "fine": True}
    assert newer(a, a)["rows"] == []
    for had in (None, {}, {"n": 90, "ms": 100, "rows": ["q"]}, {"n": 105, "ms": 100, "rows": []},
                {"n": 101, "ms": 50, "rows": []}, {"n": 101, "ms": 100, "rows": ["q"] * 4}):
        assert newer(b, had) == b


# --------------------------------------------------------------------------- to a page
def _page():
    """What core.js does with the events: put them together."""
    whole = {}

    def take(news):
        for key, new in news.items():
            old = whole.setdefault(key, {})
            for k, v in new.items():
                if v is None and k in old and k != "value":
                    old.pop(k)
                elif isinstance(v, dict) and "rows" in v and k in old \
                        and v["n"] - old[k]["n"] == len(v["rows"]):
                    old[k] = {**v, "rows": (v["rows"] + old[k]["rows"])[:len(old[k]["rows"])
                              if len(old[k]["rows"]) >= 120 else 120]}
                else:
                    old[k] = v
        return whole
    return take


def test_a_page_puts_the_differences_together_again(tmp_path):
    from core.radio.part_air import AirPart
    from tests.radio.air_frames import play
    lab = Lab(tmp_path, AirPart)
    play(lab)
    lab.run(6)
    lab.ask("air", "start")
    lab.watch("air", 14)
    pulses, take, size = radio_mod._Pulses(), _page(), []
    for i in range(200):
        lab.watch("air", .1, step=.1)
        news = pulses.news({"air": lab.engine.pulses["air"]}, i / 10)
        size.append(len(json.dumps(news)))
        got = take(json.loads(json.dumps(news)))["air"]
        now = lab.engine.pulses["air"]
        assert got["flow"] == now["flow"] and got["rows"] == now["rows"]
        assert (got["rate"], got["pace"]) == (now["rate"], now["pace"])
    assert size[0] > 12_000 and sum(size[1:]) / 199 < 1500, sum(size[1:]) / 199


def test_a_page_gets_what_differs_and_a_sign_of_life():
    pulses = radio_mod._Pulses()
    assert pulses.news({"find": {"a": 1, "b": [2]}}, 0) == {"find": {"a": 1, "b": [2]}}
    assert pulses.news({"find": {"a": 1, "b": [2]}}, .3) == {}
    assert pulses.news({"find": {"a": 1, "b": [2]}}, 1) == {"find": {}}
    assert pulses.news({"find": {"a": 3}}, 1.1) == {"find": {"a": 3, "b": None}}
    assert pulses.news({}, 1.2) == {}
    assert pulses.news({"find": {"a": 3}}, 1.3) == {"find": {"a": 3}}      # complete again


# --------------------------------------------------------------------------- quick turns
class Waiting(Part):
    key, title, order = "guard", "Waiting", 1

    def __init__(self, box):
        super().__init__(box)
        self.got, self.ticks, self.pulsed = [], 0, 0

    def frame(self, f, at):
        self.got.append((time.monotonic(), f.get("t"), self.box.said))

    def tick(self, now):
        self.ticks += 1

    def view(self, now):
        return {"state": "ok"}

    def pulse(self, now):
        self.pulsed += 1
        return {"n": len(self.got)}


def test_what_somebody_waits_for_does_not_wait_for_the_next_turn(tmp_path):
    engine = Engine(Config(root=tmp_path), parts=[Waiting])
    part = engine.parts["guard"]
    engine.start()
    try:
        time.sleep(.6)
        engine.watch("guard")
        late = []
        for i in range(12):
            sent = time.monotonic()
            engine.feed({"t": "guard_live", "ms": 100, "m": i})
            while len(part.got) <= i and time.monotonic() < sent + 2:
                time.sleep(.001)
            late.append(part.got[i][0] - sent)
            time.sleep(.09)
        assert sorted(late)[8] < .08                       # a busy Pi may be late now and then
        before, began = part.pulsed, time.monotonic()
        while time.monotonic() < began + 1.5:              # a flood does not make it run hot
            engine.feed({"t": "guard_live", "ms": 100})
            time.sleep(.002)
        assert part.pulsed - before <= 1.7 * 29 + 5
        assert part.ticks <= (time.monotonic() - began + 3) * 4 + 4
    finally:
        engine.stop()
    assert not any(t.name == "radio" for t in threading.enumerate() if t.is_alive())


def test_a_restart_that_a_quick_turn_sees_still_counts_as_the_additions_fault(tmp_path):
    lab = Lab(tmp_path, Waiting, addition=True).run(5)
    for _ in range(3):
        assert lab.board.on
        lab.board.restart()
        for _at, frame in lab.board.until(lab.board.now + .01):
            lab.engine.feed(frame)
        lab.engine.glance()
        lab.run(12)
    assert "restarts" in lab.engine.board.fault and not lab.board.on


def test_a_connection_that_a_quick_turn_sees_first_is_not_forgotten(tmp_path):
    lab = Lab(tmp_path, Waiting, addition=True).run(5)
    lab.plugged = False
    lab.run(1)
    lab.plugged = True
    lab.engine.feed({"t": "guard_status", "v": 1, "on": False, "up": 1000, "temp": 50})
    lab.engine.glance()
    lab.engine.step()
    assert lab.engine.board.addition is not None and lab.engine.board.temp == 50


# --------------------------------------------------------------------------- quick lines
def _quicks(lab):
    return lab.board.commands.count("guard quick")


def test_quick_lines_come_while_a_part_wants_them(tmp_path):
    lab = Lab(tmp_path, Waiting, addition=True).run(5)
    box, got = lab.engine.parts["guard"].box, lab.engine.parts["guard"].got
    assert not _quicks(lab)
    box.quick("guard", True)
    lab.run(30)
    live = [said for _, t, said in got if t == "guard_live"]
    assert _quicks(lab) == 4 and 280 <= len(live) <= 310
    assert all(isinstance(x, protocol.Live) and x.ms == 100 for x in live)
    lab.scan = {"id": "x"}                     # nothing beside a scan
    lab.run(20)
    assert _quicks(lab) == 4
    lab.scan = None
    lab.run(1)
    assert _quicks(lab) == 5
    lab.board.restart()                        # the addition is new: it has to hear it again
    lab.run(3)
    assert _quicks(lab) == 6
    box.quick("guard", False)
    lab.run(40)
    assert _quicks(lab) == 6 and lab.board.now > lab.board.quick_until


def test_the_cable_is_fast_while_a_part_wants_quick_lines_and_no_scan_runs(tmp_path):
    lab, told = Lab(tmp_path, Waiting, addition=True), []
    lab.engine.bridge.want_fast = lambda wanted, starts: told.append((wanted, starts))

    def says(seconds: float = 2) -> tuple:
        del told[:]
        lab.run(seconds)
        assert len(set(told[-4:])) == 1
        return told[-1]
    assert says(5) == (False, 0)
    box = lab.engine.parts["guard"].box
    box.quick("guard", True)
    assert says() == (True, 0)
    lab.scan = {"workflow": "quick_recon"}
    assert says() == (False, 0)
    lab.scan = None
    assert says() == (True, 0)
    lab.board.restart()                                    # the addition is off, then on again
    assert says(.75) == (False, 1)
    assert says(12) == (True, 1)
    box.quick("guard", False)
    assert says() == (False, 1)
    box.quick("guard", True)
    assert says() == (True, 1)
    lab.engine.close()                                     # nobody would say it any more
    assert told[-1] == (False, 1)


def test_without_the_addition_nobody_asks_for_quick_lines(tmp_path):
    lab = Lab(tmp_path, Waiting)
    lab.engine.parts["guard"].box.quick("guard", True)
    assert lab.run(60).board.commands == []


# --------------------------------------------------------------------------- how warm
def test_the_temperature_is_known_as_long_as_the_board_tells_it(tmp_path):
    lab = Lab(tmp_path, Waiting, addition=True).run(2)
    board = lab.engine.board
    assert board.temp == 53
    lab.board.temp = 91
    lab.run(10)
    assert board.temp == 91 and heat.level(board.temp) == "hot"
    live = json.loads((files.live_dir(lab.config) / "live.json").read_text())
    assert live["board"]["temp"] == 91 and live["board"]["frames_s"] == board.frames_s > 0
    assert live["board"]["hot_since"] == pytest.approx(lab.time - 7, abs=1.1)
    lab.board.temp = None                      # its sensor says nothing any more
    lab.run(85)
    assert board.temp == 91
    lab.run(8)
    assert board.temp is None and board.view()["hot_since"] is None
    lab.board.temp = 60
    lab.run(30)
    assert board.temp == 60
    lab.plugged = False
    lab.run(1)
    assert board.temp is None and board.frames_s is None


def test_a_board_around_the_limit_is_hot_since_one_moment(tmp_path):
    lab = Lab(tmp_path, Waiting, addition=True).run(2)
    seen = set()
    for temp in (90, 89, 91, 88, 90, 87):
        lab.board.temp = temp
        seen.add(lab.run(6).engine.board.view()["hot_since"])
    assert len(seen) == 1 and None not in seen
    lab.board.temp = 86
    assert lab.run(6).engine.board.view()["hot_since"] is None


def test_a_board_whose_addition_is_off_is_asked_how_warm_it_is(tmp_path):
    from core.radio import settings
    lab = Lab(tmp_path, Waiting, addition=True)
    settings.save(lab.config, guard=False)
    lab.run(65)
    assert lab.board.commands == [] and lab.engine.board.temp == 53    # it says so by itself
    lab.board._due["status"] = 1e12
    lab.run(200)
    assert 4 <= lab.board.commands.count("guard status") <= 6
    assert set(lab.board.commands) == {"guard status"} and lab.engine.board.temp == 53


def test_a_new_temperature_is_no_news(tmp_path):
    lab = Lab(tmp_path, Waiting, addition=True).run(12)
    turn = lab.engine.turn
    for temp in (54, 55, 56):
        lab.board.temp = temp
        lab.run(5)
    assert lab.engine.turn == turn and lab.engine.live()["board"]["temp"] == 56


def test_frames_a_second_need_no_addition(tmp_path):
    lab = Lab(tmp_path, Waiting).run(4)
    board = lab.engine.board
    assert board.frames_s is None and board.temp is None
    lab.run(5)
    assert board.frames_s is None              # one heartbeat says nothing
    lab.run(5)
    assert 60 <= board.frames_s <= 160
    lab.board.restart()
    lab.run(4)
    assert board.frames_s is None
    lab.run(7)
    assert board.frames_s > 0
    lab.board.silent = True
    lab.run(20)
    assert board.frames_s is None


# --------------------------------------------------------------------------- with real threads
def test_the_real_bridge_the_real_engine_and_a_board_in_real_time(tmp_path, monkeypatch):
    """Reader, engine and stream as in the dashboard; only the port is simulated. A few seconds."""
    from core.radio.part_air import AirPart
    from dashboard.esp_bridge import EspBridge
    from tests.radio.air_frames import play

    class Real(Engine):
        scan_ = None

        def _facts(self):
            return self.known, self.home

        def _running_scan(self):
            return self.scan_

    def until(ready, seconds=20.0):
        end = time.monotonic() + seconds
        while not ready() and time.monotonic() < end:
            time.sleep(.02)
        return ready()
    board = sim.SimBoard(sim.Air(7), addition=True, now=time.time())
    lab = type("Lab", (), {"air": board.air, "board": board})()
    play(lab)
    config = Config(root=tmp_path, esp_serial_port="/dev/simulated", esp_bridge_enabled=True)
    bridge = EspBridge(config, serial_factory=lambda **how: sim.SimPort(board))
    engine = Real(config, bridge, parts=[AirPart])
    bridge.add_tap(engine.feed)
    bridge.start()
    engine.start()
    try:
        assert until(lambda: engine.board.addition is not None and engine.board.addition.on)
        engine.watch("air")
        assert engine.ask("air", "start").ok
        assert until(lambda: ((engine.pulses.get("air") or {}).get("rate") or 0) > 2)
        time.sleep(3)
        air = engine.pulses["air"]
        # the Pi may be busy with other tests: about nine a second when it is not
        assert air["rate"] >= 3 and air["pace"] == "fast" and air["heard"]["fine"]
        assert until(lambda: len(engine.pulses["air"]["rows"]) >= 2) and engine.quick
        assert client.pulses(config)["air"]["flow"]["rows"]            # as the panel reads it
        engine.scan_ = {"id": "x"}
        assert until(lambda: engine.scan is not None)
        time.sleep(.5)
        asked = len(board.commands)
        time.sleep(1.5)
        assert len(board.commands) == asked            # a scan has the board for itself
        assert engine.views["air"]["headline"] == "Paused by a scan"
    finally:
        engine.stop()
        bridge.stop()
    assert engine.views["air"]["active"]
