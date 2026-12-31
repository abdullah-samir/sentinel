# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The jamming alarm in the real engine, beside a simulated board: what it says in ordinary
life (nothing), in a disturbance (one alarm), and what it remembers."""
import json
import random
import re
import time
from dataclasses import replace
from functools import lru_cache
from types import SimpleNamespace

import pytest

from core.config import Config
from core.radio import (client, files, history, jam_book, jam_run, jam_words as W, protocol,
                        settings)
from core.radio.far_ear import Ear as FarEar
from core.radio.link import Reading
from core.radio.part_jam import JamPart
from core.radio.parts import Answer, Part
from reporting.radio import jam as block
from tests.radio import simboard as sim
from tests.radio.helpers import START, Lab, home

HERE = f"{sim.ROUTER}/6"
ROW = {"n": 360, "frames": 45.0, "own": .93, "peak": [0, 0, 0]}


def remember(config, rows=24, calm=.05, spells=(), places=None) -> None:
    """What an engine that has listened here for a day has stored."""
    files.write_json(jam_book.path(config), {
        "v": 1, "at": START, "spells": list(spells), "places": places or {
            HERE: {"at": START, "rows": [ROW] * rows, "calm": [[calm, 0]] * 8}}}, durable=True)


COUNT = protocol.Count(5000, 6, ctrl=900, rts=4, cts=80, nav_ms=60)


@lru_cache
def _points(own: float, others: float) -> tuple:
    return tuple(protocol.Beacon(b, rssi=dbm, heard=round(97.6 * share)) for b, dbm, share in (
        (sim.ROUTER, -53, own), (sim.NEIGHBOUR, -78, others), (sim.TWIN, -80, others)))


class Quick:
    """The part alone, in a box that costs nothing: whole days pass in a second or two. What
    the board says is made here, every ten seconds: frames a second, the shares of the
    beacons (own router, others), the share of time with strong energy."""

    def __init__(self, book=None, addition=True) -> None:
        self.time, self.steady, self.up = START, 1000.0, 0
        self.files, self.events, self.writes, self.sweeps = {"jam": book}, [], 0, 0
        self.fps, self.own, self.others, self.busy = 60, .97, .9, .01
        self.config, self.settings = Config(root="/nonexistent"), settings.Settings()
        self.scan, self.said, self.where, self.motion, self.answers = False, None, home(), {}, []
        self.reading = Reading(True, sim.ROUTER, signal=-53, inactive_ms=20)
        self.walking = False
        self.board = SimpleNamespace(
            open=True, talking=True, why="", channel=6, resting=True, since=self.steady,
            fault="", other_version=False, fresh=False,
            addition=protocol.Status(on=True) if addition else None)
        self.begin()

    def begin(self) -> None:
        self.board.since, self.part = self.steady, JamPart(self)
        self.part.start()

    # --- what the part asks of its box
    ear = "2.4"                                        # whose line it is
    ears = lambda self: {"5": FarEar("5", state="none")}                # noqa: E731
    now = lambda self: self.time                                        # noqa: E731
    mono = lambda self: self.steady                                     # noqa: E731
    home = lambda self: self.where                                      # noqa: E731
    scanning = lambda self: self.scan                                   # noqa: E731
    carried = lambda self: self.walking                                 # noqa: E731
    view_of = lambda self, key: self.motion if key == "motion" else {}  # noqa: E731
    load = lambda self, name, default: self.files.get(name) or default  # noqa: E731
    look_at_link = lambda self, done: done(self.reading)                # noqa: E731

    def store(self, name, value) -> None:
        self.files[name], self.writes = json.loads(json.dumps(value)), self.writes + 1

    def event(self, part, kind, level, title, detail="", **data) -> None:
        self.events.append((kind, data))

    def sweep(self, passes, done, who) -> bool:
        self.sweeps += 1
        self.answers.append(done)
        return True

    def run(self, seconds: float, step: float = 2.5) -> "Quick":
        """Four steps make a look; ``step`` must fit into ten seconds."""
        for i in range(round(seconds / step)):
            self.time, self.steady, self.up = self.time + step, self.steady + step, \
                self.up + round(1000 * step)
            if self.up % 5000 == 0:
                self._lines()
            answers, self.answers = self.answers, []
            for done in answers:
                n = round(12 * self.busy)
                hits = [{"ch": c, "hits": n} for c in range(1, 81)] if n else []
                f = {"t": "scan_result", "passes": 12, "channels_total": 80, "modules": [
                    {"id": 1, "ok": True, "hits": hits}, {"id": 2, "ok": True, "hits": hits}],
                    "mode_name": "random bluetooth odd/even"}
                self.part.frame(f, self.time)
                done(f, "")
            self.part.tick(self.time)
        return self

    def _lines(self) -> None:
        self.seen = getattr(self, "seen", 0) + 5 * self.fps
        self.part.frame({"t": "heartbeat", "uptime_ms": self.up, "frames_seen": self.seen}, 0)
        if self.board.addition is None:
            return
        self.said = COUNT
        self.part.frame({"t": "guard_count"}, 0)
        if self.up % 10_000 == 0:
            self.said = protocol.Beacons(_points(self.own, self.others), 6, self.up)
            self.part.frame({"t": "guard_beacons"}, 0)
        self.said = None

    def disturb(self) -> None:
        self.fps, self.own, self.others, self.busy = 1, .02, .0, .97
        self.reading = Reading(False)

    def calm_again(self) -> None:
        self.fps, self.own, self.others, self.busy = 60, .97, .9, .01
        self.reading = Reading(True, sim.ROUTER, signal=-53, inactive_ms=20)

    def view(self) -> dict:
        return self.part.view(self.time)

    @property
    def kinds(self) -> list:
        return [kind for kind, _data in self.events]


def learned_book(rows=24, calm=.05, place=HERE) -> dict:
    return {"v": 1, "at": START, "spells": [], "places": {
        place: {"at": START, "rows": [ROW] * rows, "calm": [[calm, 0]] * 8}}}


def lab_at(tmp_path, *parts, addition=True, seconds=150, config=None, **more) -> Lab:
    """A box that knows what is usual here, some looks after its start."""
    lab = Lab(tmp_path, JamPart, *parts, addition=addition, config=config)
    remember(lab.config, **more)
    return lab.run(seconds, 1)


def cut_off(lab, silent=9000) -> None:
    """The box's own connection hears nothing of its router any more."""
    lab.reading = Reading(True, sim.ROUTER, signal=-53, inactive_ms=silent)


def calm_again(lab) -> None:
    lab.air.energy, lab.air.deaf, lab.air.nav_ms = {}, 0.0, 60
    for r in lab.air.radios.values():
        r.on = True
    lab.reading = Reading(True, sim.ROUTER, signal=-53, inactive_ms=20)


def disturb(lab) -> None:
    lab.air.scene("jam")
    cut_off(lab)


def events(lab):
    return history.events(lab.config, part="jam")


def kinds(lab):
    return [e["kind"] for e in events(lab)]


def stored(lab) -> dict:
    return files.read_json(jam_book.path(lab.config))


def sign(lab, key):
    return next((s for s in lab.view("jam")["signs"] if s["key"] == key), None)


def scans(lab) -> int:
    return sum(c.startswith("scan") for c in lab.board.commands)


def seconds_until(lab, verdict, limit=120) -> int:
    for second in range(1, limit + 1):
        if lab.run(1, 1).view("jam")["verdict"] == verdict:
            return second
    raise AssertionError(f"no {verdict} in {limit} s, but {lab.view('jam')}")


def tamper(lab, kind, change) -> None:
    """The board's lines of this kind are changed before anybody reads them."""
    say = lab.board.say
    lab.board.say = lambda **f: say(**(change(f) if f["t"] == kind else f))


# --------------------------------------------------------------------------- #
# ordinary life
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("addition", (True, False))
def test_nothing_is_noticed_on_an_ordinary_evening(tmp_path, addition):
    v = lab_at(tmp_path, addition=addition).run(480, 1).view("jam")
    assert (v["state"], v["headline"], v["verdict"]) == ("ok", "Nothing noticed", "clear")
    assert v["level"] == ("good" if addition else "none")
    assert re.fullmatch(r"Channel 6, for a few minutes\. Last look at \d\d:\d\d\.", v["why"])
    assert v["summary"] == ("4 signs, all usual" if addition else "2 signs, all usual")
    assert v["not_measured"] == ("" if addition else W.NO_ADDITION)
    assert v["can_look"] and not v["todo"] and v["since"] is None and v["last_alarm"] is None


def test_only_this_box_has_lost_its_connection(tmp_path):
    lab = lab_at(tmp_path)
    lab.reading, lab.home = Reading(False), replace(lab.home, link=None)
    for mac in (sim.PI, sim.LAPTOP, sim.CAMERA):
        lab.air.radios[mac].on = False                     # the frames fall to a third
    lab.run(460, 1)
    v = lab.view("jam")
    assert v["headline"] == "Nothing noticed" and v["verdict"] == "clear"
    assert v["why"].startswith("Only this box has lost its connection.")
    assert events(lab) == [] and stored(lab)["spells"] == []


def test_strong_energy_alone_is_only_shown(tmp_path):
    lab = lab_at(tmp_path)
    lab.air.scene("ghost_energy")
    assert lab.ask("jam", "check").ok
    lab.run(16, 1)
    strong = sign(lab, "strong")
    assert (strong["word"], strong["bad"], strong["about"]) == ("many", False, W.ALONE)
    assert lab.view("jam")["summary"] == "1 of 4 signs is unusual"
    assert lab.view("jam")["headline"] == "Nothing noticed" and events(lab) == []
    box = Quick(learned_book()).run(300)
    box.busy, levels = .64, set()
    for _ in range(120):
        levels.add(box.run(60).view()["level"])
    assert levels == {"good"} and box.events == []


@pytest.mark.parametrize("scene", ("download", "oven", "bluetooth", "attack", "twin", "nobody",
                                   "hotspot"))
def test_ordinary_things_are_no_disturbance(tmp_path, scene):
    lab = lab_at(tmp_path)
    if scene == "nobody":
        for mac in (sim.PHONE, sim.LAPTOP, sim.CAMERA, sim.LAMP):
            lab.air.radios[mac].on = False
    elif scene == "hotspot":                                # the box's own, beside its ears
        lab.air.energy = {mhz: .95 for mhz in range(2402, 2423)}
    else:
        lab.air.scene(scene)
    for _ in range(30):
        v = lab.run(10, 1).view("jam")
        assert v["verdict"] == "clear" and v["level"] in ("good", "note")
    assert events(lab) == [] and stored(lab)["spells"] == []


def test_half_of_the_calls_lost_is_a_note(tmp_path):
    lab = lab_at(tmp_path)
    lab.air.scene("microwave")
    lab.air.deaf = .55
    v = lab.run(60, 1).view("jam")
    assert (v["headline"], v["level"], v["verdict"]) == ("Partly disturbed", "note", "clear")
    assert sign(lab, "router")["word"] == "half" and events(lab) == []


@pytest.mark.parametrize("addition", (True, False))
def test_a_tin_over_the_antenna_is_the_boards_trouble(tmp_path, addition):
    lab = lab_at(tmp_path, addition=addition)
    lab.air.scene("covered")
    v = lab.run(300, 1).view("jam")
    assert v["headline"] == "The board hears no Wi-Fi" and v["level"] == "warn"
    assert events(lab) == [] and stored(lab)["spells"] == []
    calm_again(lab)
    lab.run(120, 1)
    assert lab.view("jam")["headline"] == "Nothing noticed"
    cut_off(lab)                                            # connected, but it hears nothing
    lab.air.scene("covered")
    assert seconds_until(lab, "unclear") <= 60


# --------------------------------------------------------------------------- #
# something is wrong
# --------------------------------------------------------------------------- #
def test_a_silent_router_beside_others_is_no_disturbance(tmp_path):
    lab = lab_at(tmp_path)
    lab.air.scene("router_off")
    cut_off(lab)
    assert seconds_until(lab, "router_off") <= 40
    v = lab.run(180, 1).view("jam")
    assert v["headline"] == "Your router seems to be off" and v["level"] == "warn"
    assert v["todo"] == list(W.TODO["router_off"])
    calm_again(lab)
    v = lab.run(90, 1).view("jam")
    assert v["headline"] == "Nothing noticed" and v["last_alarm"] is None and events(lab) == []


def test_a_router_that_is_off_when_the_box_starts_is_noticed_too(tmp_path):
    lab = Lab(tmp_path, JamPart, addition=True)
    remember(lab.config)
    lab.air.scene("router_off")
    lab.home = replace(lab.home, link=None)
    lab.reading = Reading(False)
    assert lab.run(200, 1).view("jam")["verdict"] == "router_off"


def test_the_own_wifi_on_another_channel_is_said(tmp_path):
    lab = lab_at(tmp_path)
    lab.air.move_channel(11)
    lab.home = home(channel=11)
    v = lab.run(90, 1).view("jam")
    assert v["headline"] == "Wrong channel: Wi-Fi 11, board 6" and v["verdict"] is None
    assert (v["channel"], v["own_channel"]) == (6, 11) and "channel 6" in v["why"]
    assert events(lab) == []
    assert lab.ask("jam", "check").ok                       # looking is possible all the same
    lab.run(16, 1)
    assert lab.view("jam")["looked_at"] >= lab.time - 16


@pytest.mark.parametrize("what", ("the only network stops", "too weak for the small radios"))
def test_silence_without_a_cause_is_called_so(tmp_path, what):
    lab = Lab(tmp_path, JamPart, addition=True)
    remember(lab.config)
    if what == "the only network stops":
        for mac in (sim.NEIGHBOUR, sim.FAR_NEIGHBOUR, "00:00:5E:00:53:D1"):
            del lab.air.radios[mac]
        lab.run(150, 1).air.scene("router_off")
    else:
        lab.run(150, 1).air.deaf = .97
    cut_off(lab)
    assert seconds_until(lab, "unclear") <= 60
    v = lab.view("jam")
    assert v["headline"] == "Nothing heard, reason unclear" and v["level"] == "warn"
    assert "switched off" in v["todo"][0] and "too weak" in v["todo"][0]
    assert lab.run(60, 1).view("jam")["verdict"] == "unclear" and events(lab) == []


@pytest.mark.parametrize("addition, limit", ((True, 60), (False, 90)))
def test_a_disturbance_makes_one_alarm_with_its_signs(tmp_path, addition, limit):
    lab = lab_at(tmp_path, addition=addition)
    began = lab.time
    disturb(lab)
    assert seconds_until(lab, "strong", limit)
    v = lab.view("jam")
    assert (v["state"], v["level"]) == ("ok", "bad")
    assert v["headline"] == "Strong signals disturb the Wi-Fi"
    assert v["todo"] == list(W.TODO["strong"]) and began <= v["since"] <= began + 60
    lab.run(60, 1)
    event, = events(lab)
    assert (event["kind"], event["level"]) == ("jam", "bad") and event["title"] == v["headline"]
    data = event["data"]
    assert data["verdict"] == "strong" and data["from"] == v["since"] and data["link"] is False
    keys = [s["key"] for s in data["signs"]]
    assert keys == (["heard", "router", "strong", "reserved"] if addition else ["heard", "strong"])
    assert "Strong signals 9" in event["detail"] and "channel 6" in event["detail"]
    calm_again(lab)
    v = lab.run(75, 1).view("jam")
    assert v["headline"].startswith("Was disturbed today ") and v["level"] == "note"
    assert v["why"].startswith("Strong signals, for ") and kinds(lab) == ["jam"]
    lab.run(900, 5)
    assert kinds(lab) == ["jam", "jam_over"]
    over = events(lab)[1]["data"]
    assert over["from"] == data["from"] and over["cut"] is False
    assert 75 <= over["to"] - over["from"] <= 140
    assert "Strong signals" in lab.view("jam")["last_alarm"]["text"]


@pytest.mark.parametrize("low, high, narrow", ((2426, 2448, False), (2435, 2437, True)))
def test_a_sender_in_the_own_channel_only_is_enough(tmp_path, low, high, narrow):
    lab = lab_at(tmp_path)
    lab.air.energy = {mhz: .97 if high - low > 9 else .99 for mhz in range(low, high + 1)}
    lab.air.deaf = .97
    cut_off(lab)
    assert seconds_until(lab, "strong") <= 60
    assert sign(lab, "strong")["value"].endswith("MHz" if narrow else "%")
    assert sign(lab, "strong")["bad"] and kinds(lab) == ["jam"]


def test_a_reserved_channel_is_shown_but_makes_no_event(tmp_path):
    lab = lab_at(tmp_path)
    lab.air.scene("reserve")
    cut_off(lab)
    assert seconds_until(lab, "reserved") <= 60
    v = lab.run(30, 1).view("jam")
    assert v["headline"] == "Something keeps the Wi-Fi waiting" and v["level"] == "warn"
    assert sign(lab, "reserved")["word"] == "much" and events(lab) == []


def test_a_busy_but_honest_channel_is_not_reserved(tmp_path):
    lab = lab_at(tmp_path, seconds=1)
    tamper(lab, "guard_count", lambda f: {**f, "rts": 1600, "cts": 1600, "ctrl": 3400,
                                          "nav_ms": 2400})
    v = lab.run(200, 1).view("jam")
    assert sign(lab, "reserved")["word"] == "usual" and v["verdict"] == "clear"


def test_a_router_restart_beside_a_weaker_neighbour_is_no_silence(tmp_path):
    """Strong energy near the box at the same time is no alarm either: the others go on."""
    lab = lab_at(tmp_path).run(150, 1)
    lab.air.scene("router_off")
    cut_off(lab)
    other = lab.air.radios["00:00:5E:00:53:D1"]
    lab.air.radios[sim.NEIGHBOUR].rssi, other.rssi, other.rate = -90, -80, 60
    lab.air.scene("ghost_energy")
    v = lab.run(120, 1).view("jam")
    assert sign(lab, "heard")["word"] == "usual"
    assert v["verdict"] == "router_off" and events(lab) == []


def test_somewhere_else_the_router_is_not_called_off(tmp_path):
    """The box is portable: without a connection and one call of the router it may be anywhere."""
    lab = Lab(tmp_path, JamPart, addition=True)
    remember(lab.config)
    lab.air.scene("router_off")
    lab.air.radios[sim.TWIN] = sim.Radio(sim.TWIN, -60, ssid="Cafe", ap=True, rate=20)
    lab.reading, lab.home = Reading(False), replace(lab.home, link=None)
    v = lab.run(400, 1).view("jam")
    assert v["headline"] == "Your router is not heard here"
    assert v["todo"][0] == "Either it is off, or the box stands somewhere else."
    v = lab.run(1800, 2.5).view("jam")
    assert v["headline"] == "New place: 0 of 6\u00a0h" and v["level"] == "none"
    calm_again(lab)                                         # it was only off, for long
    v = lab.run(120, 1).view("jam")
    assert v["headline"] != "New place: 0 of 6\u00a0h" and v["learned_h"] == 24


def test_a_silent_start_is_no_new_place_at_once():
    """The dashboard starts anew in a disturbance, long after the Pi: what was learned here
    must count, or there would be no alarm."""
    box = Quick(learned_book())
    box.steady, box.where = 50_000.0, replace(home(), link=None)
    box.disturb()
    box.own = 0.0
    box.begin()
    v = box.run(240).view()
    assert v["learned_h"] == 24 and v["verdict"] == "strong" and box.kinds == ["jam"]


def test_only_this_box_is_not_said_when_the_router_may_be_off(tmp_path):
    lab = lab_at(tmp_path, addition=False)
    lab.air.radios[sim.NEIGHBOUR].rate = 30
    lab.run(60, 1).air.scene("router_off")
    lab.reading, lab.home = Reading(False), replace(lab.home, link=None)
    v = lab.run(200, 1).view("jam")
    assert v["why"].startswith("This box has lost its connection. Whether the router is off")


def test_a_router_heard_badly_beside_ordinary_wifi_is_named():
    box = Quick(learned_book()).run(300)
    box.own = .2                                            # and the box is connected through it
    v = box.run(120, 1).view()
    assert v["headline"] == "The board hardly hears the router" and v["verdict"] is None
    assert box.events == []


def test_two_odd_sweeps_are_no_proof():
    box = Quick(learned_book()).run(300)
    box.fps, box.own, box.others, box.reading = 1, .02, 0, Reading(False)
    for busy in (.97, .97, .01, .97, .97, .01):
        box.busy = busy
        box.run(10)
    assert box.view()["verdict"] == "unclear" and box.events == []
    box.busy = .97
    assert box.run(60).view()["verdict"] == "strong"


# --------------------------------------------------------------------------- #
# while it lasts, and just after it
# --------------------------------------------------------------------------- #
def alarm() -> Quick:
    box = Quick(learned_book()).run(300)
    box.disturb()
    assert box.run(120).view()["verdict"] == "strong"
    return box


def strong_sign(box) -> dict:
    return next(s for s in box.view()["signs"] if s["key"] == "strong")


def test_a_long_alarm_keeps_the_sign_it_is_named_after():
    box = alarm()
    sweeps = box.sweeps
    v = box.run(40 * 60).view()
    assert v["headline"] == W.STATES["strong"][2] and strong_sign(box)["bad"]
    assert box.sweeps - sweeps <= 3 * 3


def test_when_the_strong_signals_are_gone_the_headline_says_so():
    box = alarm()
    box.busy = .01
    assert box.part.act("check", {}, "").ok
    v = box.run(30).view()
    assert strong_sign(box)["word"] == "usual" and v["level"] == "warn"
    assert v["headline"] == "Wi-Fi is still not heard" and "none any more" in v["why"]
    assert v["verdict"] == "strong" and v["todo"] == list(W.TODO["unclear"])


def test_after_the_oven_was_switched_off_wifi_is_heard_again():
    box = alarm()
    box.calm_again()
    v = box.run(30).view()
    assert v["headline"] == "Wi-Fi is heard again" and v["level"] == "warn" and not v["todo"]
    assert v["last_alarm"] is None                          # it is not over yet
    v = box.run(90).view()                                  # no old strong signals beside it
    assert "Nothing noticed since " in v["why"] and strong_sign(box)["word"] == "usual"


def test_nothing_noticed_does_not_count_the_disturbed_time():
    box = Quick(learned_book()).run(7200)
    assert "for 1\u00a0h" in box.view()["why"]
    box.own = .5
    v = box.run(1200).view()
    assert v["headline"] == "Partly disturbed" and v["quiet_since"] is None
    box.own = .97
    v = box.run(60).view()
    assert v["headline"] == "Nothing noticed" and "a few minutes" in v["why"]


@pytest.mark.parametrize("why", ("nobody may look", "always strong"))
def test_a_silence_that_nobody_could_measure_is_not_called_too_weak(why):
    box = Quick(learned_book(calm=.95 if why == "always strong" else .05))
    box.busy = .95 if why == "always strong" else .01
    box.config.esp_active_sweep = why == "always strong"
    if why == "nobody may look":
        box.sweep = lambda *a: False
    box.run(300)
    v = box.view()
    assert v["headline"] == "No alarm possible now" and v["verdict"] is None
    busy = box.busy
    box.disturb()
    box.busy = busy
    v = box.run(90).view()
    assert v["verdict"] == "unclear" and v["todo"] == list(W.UNMEASURED)


# --------------------------------------------------------------------------- #
# odd data
# --------------------------------------------------------------------------- #
def two_a_line(lab, lose=0) -> None:
    """The board's real shape of ``guard_beacons``: two access points a line, ``more`` = those
    that are not in this one. The first line of every ``lose``-th round is lost."""
    say, rounds = lab.board.say, [0]
    for i in range(3):
        mac = f"00:00:5E:00:53:E{i}"
        lab.air.radios[mac] = sim.Radio(mac, -80, 6, ssid=f"n{i}", ap=True, rate=2)

    def out(**f):
        if f["t"] != "guard_beacons":
            return say(**f)
        aps, rounds[0] = f["aps"], rounds[0] + 1
        lines = [aps[i:i + 2] for i in range(0, len(aps), 2)] or [[]]
        for i, some in enumerate(lines):
            if not (lose and i == 0 and rounds[0] % lose == 0):
                say(**{**f, "aps": some, "part": i, "of": len(lines),
                       "more": len(aps) - len(some) + f["more"]})
    lab.board.say = out


@pytest.mark.parametrize("lose", (0, 5))
@pytest.mark.parametrize("scene, verdict", (("jam", "strong"), ("router_off", "router_off")))
def test_a_round_of_beacons_in_several_lines(tmp_path, scene, verdict, lose):
    lab = Lab(tmp_path, JamPart, addition=True)
    remember(lab.config)
    two_a_line(lab, lose)
    lab.run(150, 1)
    before = scans(lab)
    for _ in range(25):
        assert lab.run(10, 1).view("jam")["verdict"] == "clear"
        assert sign(lab, "router") is None or sign(lab, "router")["word"] == "usual"
    assert scans(lab) <= before + 3 * 8                     # calm looks only
    lab.air.scene(scene)
    cut_off(lab)
    assert seconds_until(lab, verdict) <= 60


def test_a_router_off_from_the_start_is_noticed_in_several_lines_too(tmp_path):
    lab = Lab(tmp_path, JamPart, addition=True)
    remember(lab.config)
    two_a_line(lab)
    lab.air.scene("router_off")
    lab.home, lab.reading = replace(lab.home, link=None), Reading(False)
    assert lab.run(300, 1).view("jam")["verdict"] == "router_off"


@pytest.mark.parametrize("late", (0, 13))
def test_a_board_that_does_not_answer_is_not_asked_for_ever(tmp_path, late):
    """It says no at once, or nothing at all until the bridge gives up."""
    lab = Lab(tmp_path, JamPart, addition=True)
    remember(lab.config)
    ask, waiting, sent = lab.engine.bridge.ask, [], []

    def lost(command, done):
        if not command.startswith("scan"):
            return ask(command, done)
        sent.append(command)
        waiting.append((lab.steady + late, done))
        return True
    lab.engine.bridge.ask = lost
    for _ in range(1200):
        lab.run(1, 1)
        for one in [w for w in waiting if w[0] <= lab.steady]:
            waiting.remove(one)
            one[1](False, "no answer", None)
    v = lab.view("jam")
    assert len(sent) <= 12 and v["headline"] == "No alarm possible now" and v["level"] == "warn"


def test_a_partly_disturbed_evening_does_not_use_up_the_looks(tmp_path):
    lab = lab_at(tmp_path)
    lab.air.deaf = .55
    before = scans(lab)
    lab.run(900, 1)
    assert scans(lab) - before <= 3 * 8
    disturb(lab)
    assert seconds_until(lab, "strong") <= 60


def test_what_the_board_does_not_say_is_not_shown(tmp_path):
    lab = lab_at(tmp_path, seconds=1)
    tamper(lab, "guard_count", lambda f: {k: v for k, v in f.items() if k != "nav_ms"})
    v = lab.run(240, 1).view("jam")
    assert [s["key"] for s in v["signs"]] == ["heard", "router", "strong"]
    assert v["verdict"] == "clear" and scans(lab) == 3      # no look on suspicion


@pytest.mark.parametrize("field, value, often", (("want", 5000, 1), ("iv", 20, 4)))
def test_a_forged_beacon_does_not_make_the_router_silent(tmp_path, field, value, often):
    lab, n = lab_at(tmp_path), [0]

    def forge(f):
        n[0] += 1
        aps = [{**a, field: value} if a["b"] == sim.ROUTER and n[0] % often == 0 else a
               for a in f["aps"]]
        return {**f, "aps": aps}
    tamper(lab, "guard_beacons", forge)
    before = scans(lab)
    for _ in range(30):
        assert lab.run(10, 1).view("jam")["verdict"] == "clear"
        assert sign(lab, "router")["word"] == "usual"
    assert scans(lab) == before and events(lab) == []


def test_a_campus_with_more_networks_than_the_list_can_hold():
    place = learned_book(place="-/6")
    box = Quick(place)
    box.where = replace(home(), points={}, names=frozenset(), link=None)
    chance, many = random.Random(3), [f"00:00:5E:00:53:{i:02X}" for i in range(40)]
    frame = box.part.frame

    def crowd(f, at):
        if isinstance(box.said, protocol.Beacons):
            box.said = replace(box.said, more=28, points=tuple(
                protocol.Beacon(b, rssi=-60, heard=90) for b in chance.sample(many, 12)))
        frame(f, at)
    box.part.frame = crowd
    for _ in range(120):
        v = box.run(30).view()
        assert v["verdict"] in (None, "clear")
    assert v["headline"] == "Nothing noticed" and v["level"] == "none" and box.events == []
    assert box.sweeps <= 3 * 5 and v["own_channel"] is None and v["not_measured"] == ""


@pytest.mark.parametrize("case", ("dead", "stuck", "few"))
def test_small_radios_that_cannot_be_believed(tmp_path, case):
    lab = lab_at(tmp_path, seconds=1)

    def change(f):
        one, two = f["modules"]
        if case == "few":
            return {**f, "channels_total": 8, "mode_name": "ble advertising"}
        if case == "dead":
            return {**f, "modules": [one, {**two, "ok": False, "hits": []}]}
        all_ = [{"ch": c, "freq": 2400 + c, "hits": f["passes"]} for c in range(1, 81)]
        return {**f, "modules": [{**one, "hits": all_}, {**two, "hits": []}]}
    tamper(lab, "scan_result", change)
    v = lab.run(200, 1).view("jam")
    expected = {"dead": "broken", "few": "few", "stuck": "nothing"}[case]
    assert v["headline"] == W.STATES[expected][2] and v["state"] == W.STATES[expected][0]
    assert (v["looked_at"] is None) == (case != "stuck")
    lab.air.deaf = .97
    cut_off(lab)
    assert seconds_until(lab, "unclear") <= 60              # the silence is noticed all the same
    lab.run(60, 1)
    assert lab.view("jam")["verdict"] == "unclear" and events(lab) == []


def test_radios_that_somebody_else_uses_are_not_asked(tmp_path):
    lab = Lab(tmp_path, JamPart, addition=True)
    remember(lab.config)
    lab.board.resting = False
    lab.board.command("status")
    lab.run(300, 1)
    v = lab.view("jam")
    assert (v["state"], v["headline"]) == ("unavailable", "No alarm possible now")
    assert "in use on the ESP page" in v["why"] and not v["can_look"] and scans(lab) == 0
    assert lab.ask("jam", "check") == Answer(False, W.ANSWERS["used"])
    lab.board.resting = True
    lab.board.command("status")
    assert lab.run(30, 1).view("jam")["headline"] == "Nothing noticed"


def test_the_boards_own_trouble_is_no_disturbance(tmp_path):
    lab = lab_at(tmp_path)
    lab.board.restart()
    v = lab.run(10, 1).view("jam")
    assert v["state"] == "waiting" and v["headline"] == "Waiting for the first numbers"
    assert v["signs"] == [] and not v["can_look"] and v["not_measured"] == ""
    assert not lab.ask("jam", "check").ok
    lab.run(140, 1)
    assert lab.view("jam")["headline"] == "Nothing noticed"
    stuck = lab.board.seen                                  # its receiver hangs
    tamper(lab, "heartbeat", lambda f: {**f, "frames_seen": stuck})
    lab.board.has_addition = lab.board.on = False
    v = lab.run(300, 1).view("jam")
    assert v["headline"] == "The board hears no Wi-Fi" and events(lab) == []


def test_ten_thousand_odd_lines_do_not_make_it_deaf(tmp_path):
    lab = lab_at(tmp_path)
    chance = random.Random(5)
    odd = [None, True, -1, 10 ** 30, 1e308, float("nan"), "x" * 500, [], [[[]]], {}, {"a": 1},
           "\x00<b>", sim.ROUTER]
    names = {"heartbeat": ("uptime_ms", "frames_seen", "channel", "mode"),
             "guard_count": ("ms", "nav_ms", "rts", "cts", "ctrl", "up", "ch"),
             "guard_beacons": ("aps", "more", "up", "ch"),
             "scan_result": ("passes", "channels_total", "modules", "mode_name")}
    part = lab.engine.parts["jam"]
    for i in range(10_000):
        kind = chance.choice(list(names))
        f = {"t": kind, **{n: chance.choice(odd) for n in names[kind] if chance.random() < .9}}
        if kind == "guard_beacons" and chance.random() < .5:
            f.update(up=chance.randrange(10 ** 6), aps=[
                {k: chance.choice(odd) for k in ("b", "ssid", "rssi", "n", "iv", "at")}
                for _ in range(3)])
        lab.engine._waiting.append((lab.time, f))
        if i % 1000 == 999:
            lab.engine.step()
    assert "jam" not in lab.engine._failing and part.view(lab.time)["state"]
    lab.run(150, 1)                                         # for the engine the board restarted
    disturb(lab)
    seconds_until(lab, "strong", 60)
    assert lab.engine._failing == {}


def test_no_name_and_no_address_of_anybody_is_kept_or_shown(tmp_path):
    lab = lab_at(tmp_path)
    lab.air.radios[sim.NEIGHBOUR].ssid = "<b>x</b>\n'\""
    lab.air.scene("twin")
    lab.run(60, 1)
    disturb(lab)
    lab.run(120, 1)
    lab.engine.parts["jam"].stop()
    kept = json.dumps([lab.view("jam"), events(lab)]) + "".join(
        p.read_text() for p in files.folder(lab.config).glob("*.json*"))
    assert "<b>" not in kept and "Lab-WiFi" not in json.dumps(lab.view("jam"))
    for mac in (sim.NEIGHBOUR, sim.TWIN, sim.PHONE, sim.LAPTOP, sim.CAMERA):
        assert mac not in kept
    assert sim.ROUTER not in json.dumps([lab.view("jam"), events(lab)])


# --------------------------------------------------------------------------- #
# learning
# --------------------------------------------------------------------------- #
def test_it_learns_for_six_hours_and_a_disturbance_is_not_learned():
    box = Quick()
    v = box.run(1000).view()
    assert (v["state"], v["headline"]) == ("learning", "Learning: 0 of 6\u00a0h")
    assert v["verdict"] is None and v["summary"] == "4 signs, not compared yet"
    assert all(s["value"] and not s["word"] and not s["bad"] for s in v["signs"])
    assert box.run(3 * 3600).view()["learned_h"] == 3
    box.disturb()
    assert box.run(3600).view()["state"] == "learning" and box.events == []
    box.calm_again()
    assert box.run(2.5 * 3600).view()["learned_h"] == 5
    v = box.run(1800).view()
    assert v["learned_h"] == 6 and v["headline"] == "Nothing noticed" and box.events == []
    rows = box.files["jam"]["places"][HERE]["rows"]
    assert len(rows) == 6 and all(r["own"] > .9 and r["frames"] == 60 for r in rows)
    box.disturb()
    assert box.run(60).view()["verdict"] == "strong" and box.kinds == ["jam"]


def test_a_disturbance_from_the_very_beginning_is_over_before_it_is_usual():
    """Only the first five minutes can be taken for usual, and they are few of an hour."""
    box = Quick()
    box.disturb()
    box.run(280)
    box.calm_again()
    box.run(7 * 3600)
    assert all(r["own"] > .9 for r in box.files["jam"]["places"][HERE]["rows"])


def test_what_was_learned_belongs_to_the_place():
    box = Quick().run(3900)
    box.part.stop()
    box.time += 30 * 3600                                   # it was switched off for a while
    box.begin()
    assert box.run(200).view()["learned_h"] == 1
    there, here = "00:00:5E:00:53:02", box.where
    box.where = replace(here, points={there: replace(here.points[sim.ROUTER], bssid=there)},
                        link=replace(here.link, bssid=there))
    v = box.run(200).view()
    assert v["learned_h"] == 0 and v["headline"] == "New place: 0 of 6\u00a0h"
    box.where = here
    assert box.run(60).view()["learned_h"] == 1


def test_half_an_hour_counts_when_the_box_goes_out():
    box = Quick().run(120 + 60 + 1700)
    box.part.stop()
    assert box.files["jam"]["places"] == {}
    box = Quick().run(120 + 60 + 1900)
    box.part.stop()
    row, = box.files["jam"]["places"][HERE]["rows"]
    assert 180 <= row["n"] < 200


def test_a_second_own_access_point_is_not_another_place(tmp_path):
    """The connection is lost for a while, and the other one comes first in the list."""
    lab = lab_at(tmp_path)
    second = replace(home().points[sim.ROUTER], bssid=sim.ROUTER_2, how="router")
    lab.home = replace(home(), link=None, points={
        sim.ROUTER_2: second, sim.ROUTER: replace(home().points[sim.ROUTER], how="joined")})
    v = lab.run(120, 1).view("jam")
    assert v["learned_h"] == 24 and v["state"] == "ok"


@pytest.mark.parametrize("why", ("carried", "pinging", "scan"))
def test_nothing_is_learned_from_an_unusual_hour(why):
    box = Quick().run(125)
    box.walking, box.scan, box.motion = why == "carried", why == "scan", {
        "pinging": why == "pinging"}
    before = box.sweeps
    v = box.run(1500).view()
    assert box.part.row == [] and box.events == []
    if why == "carried":
        assert v["headline"] == "Paused: carried" and v["verdict"] is None and v["can_look"]
        assert v["summary"] == "3 signs, not compared yet" and box.sweeps == before


def test_a_deaf_board_does_not_become_usual_but_a_quiet_house_does(tmp_path):
    lab = lab_at(tmp_path, addition=False)
    part = lab.engine.parts["jam"]
    lab.air.scene("covered")
    before = len(part.row)
    lab.run(600, 1)
    assert len(part.row) <= before + 1
    calm_again(lab)
    for r in lab.air.radios.values():                       # everybody has gone on holiday
        r.on = r.mac == sim.ROUTER
        r.rate = 1
    lab.run(900, 1)
    assert len(part.row) > before + 40 and lab.view("jam")["headline"] == "Nothing noticed"


# --------------------------------------------------------------------------- #
# time, restarts, scans
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("step", (201, -3600))
def test_a_clock_that_is_set_changes_no_length(tmp_path, step):
    lab = lab_at(tmp_path)
    disturb(lab)
    lab.run(45, 1)
    lab.set_clock(step)
    lab.run(15, 1)
    calm_again(lab)
    lab.run(80, 1)
    s, = stored(lab)["spells"]
    assert 45 <= s["to"] - s["from"] <= 90 and lab.time - 180 < s["from"] < lab.time
    assert kinds(lab) == ["jam"] and lab.view("jam")["learned_h"] == 24
    assert abs(lab.view("jam")["looked_at"] - lab.time) < 200


def test_a_restart_in_the_middle_makes_no_second_alarm(tmp_path):
    lab = lab_at(tmp_path)
    disturb(lab)
    lab.run(90, 1)
    lab.restart_engine()
    lab.run(100, 1)
    assert lab.view("jam")["state"] == "waiting"            # it begins anew with everybody
    lab.run(100, 1)
    v = lab.view("jam")
    assert v["verdict"] == "strong" and kinds(lab) == ["jam"]
    assert v["since"] == events(lab)[0]["data"]["from"]
    calm_again(lab)
    lab.run(1100, 5)
    assert kinds(lab) == ["jam", "jam_over"] and events(lab)[1]["data"]["cut"] is False


def test_when_it_is_over_after_a_restart_the_end_is_not_known(tmp_path):
    lab = lab_at(tmp_path)
    disturb(lab)
    lab.run(90, 1)
    lab.restart_engine()
    calm_again(lab)
    v = lab.run(200, 1).view("jam")
    assert v["headline"].startswith("Was disturbed") and "end is not known" in v["why"]
    assert "end is not known" in v["last_alarm"]["text"]
    lab.run(900, 5)
    assert kinds(lab) == ["jam", "jam_over"]
    assert events(lab)[1]["title"] == W.JAM_OVER_CUT and events(lab)[1]["data"]["cut"] is True


def test_a_box_that_was_off_for_a_week_begins_a_new_one(tmp_path):
    lab = lab_at(tmp_path)
    disturb(lab)
    lab.run(90, 1)
    lab.restart_engine()
    lab.time += 7 * 86400
    lab.run(260, 1)
    first, second = stored(lab)["spells"]
    assert first["to"] - first["from"] < 200 and first["cut"] and second["to"] is None
    assert kinds(lab) == ["jam", "jam"]


def test_the_clock_may_be_set_only_after_the_restart(tmp_path):
    """Off for a week, and the Pi's clock stood still: a week is no length of a disturbance."""
    lab = lab_at(tmp_path)
    disturb(lab)
    lab.run(90, 1)
    lab.restart_engine()
    lab.run(200, 1)
    lab.set_clock(7 * 86400)
    calm_again(lab)
    lab.run(80, 1)
    s, = stored(lab)["spells"]
    assert s["to"] - s["from"] < 600 and s["from"] > START + 6 * 86400


def test_on_and_off_all_the_time_is_one_disturbance():
    box, looks = Quick(learned_book()).run(200), []
    for _ in range(30):                                     # two hours
        box.disturb()
        box.run(120)
        box.calm_again()
        box.run(120)
        looks.append(box.sweeps)
    assert box.kinds == ["jam"] and len(box.files["jam"]["spells"]) == 1
    assert looks[14] <= 3 * 45 and looks[29] - looks[14] <= 3 * 45
    box.run(960)
    assert box.kinds == ["jam", "jam_over"]
    data = box.events[1][1]
    assert 7000 < data["to"] - data["from"] < 7300 and box.writes < 100
    spell, = box.files["jam"]["spells"]
    away = sum(b - a for a, b in spell["pauses"])
    assert len(spell["pauses"]) == 29 and abs(away - 29 * 120) < 29 * 30
    assert "on and off" in box.view()["last_alarm"]["text"]
    assert "on and off" in box.view()["why"]


def test_a_silence_after_reserved_air_is_another_one(tmp_path):
    """Whether the air is reserved is measured all the time: when it is not, the headline must
    not say that something keeps the Wi-Fi waiting."""
    lab = lab_at(tmp_path)
    lab.home = replace(lab.home, link=None)
    lab.air.scene("reserve")
    seconds_until(lab, "reserved")
    lab.air.nav_ms, lab.air.deaf = 60, 0.0
    lab.run(180, 1)
    lab.air.deaf = .97
    seconds_until(lab, "unclear")
    assert lab.view("jam")["headline"] == "Nothing heard, reason unclear"
    assert [s["verdict"] for s in stored(lab)["spells"]] == ["reserved", "unclear"]


@pytest.mark.parametrize("step", [201, -3600])
def test_a_clock_that_is_set_moves_the_pauses_too(step):
    box = Quick(learned_book()).run(200)
    for _ in range(2):
        box.disturb()
        box.run(120)
        box.calm_again()
        box.run(120)
    box.time += step
    box.part.clock_moved(step)
    spell, = box.files["jam"]["spells"]
    (begin, end), = spell["pauses"]
    assert spell["from"] < begin < end < spell["to"] <= box.time


def test_nothing_noticed_needs_half_a_minute_of_looks():
    """The first moments after a start say nothing yet: a disturbance needs three looks."""
    box = Quick(learned_book())
    box.disturb()
    seen = [box.run(10).view()["headline"] for _ in range(20)]
    first = next(i for i, h in enumerate(seen) if h != "Waiting for the first numbers")
    assert "Nothing noticed" not in seen and seen[first] == "Nothing heard, reason unclear"


def test_a_scan_is_never_disturbed_and_silence_in_it_is_noted(tmp_path):
    lab = lab_at(tmp_path)
    lab.air.scene("ghost_energy")
    assert lab.ask("jam", "check").ok
    lab.run(1, .5)                                          # the first question is on its way
    began, asked = lab.time, scans(lab)
    lab.scan = {"workflow": "full_audit"}
    v = lab.run(600, 1).view("jam")
    assert (v["state"], v["headline"], v["verdict"]) == ("waiting", "Paused by a scan", None)
    assert [s["key"] for s in v["signs"]] == ["heard", "router", "reserved"]     # for the report
    assert not v["checking"] and not v["can_look"]
    assert lab.ask("jam", "check") == Answer(False, W.ANSWERS["scan"])
    lab.air.energy, lab.air.deaf = {}, .97
    cut_off(lab)
    lab.run(120, 1)
    assert lab.view("jam")["verdict"] == "unclear"
    calm_again(lab)
    lab.run(120, 1)
    s, = stored(lab)["spells"]
    assert s["verdict"] == "unclear" and s["scan"] and 90 <= s["to"] - s["from"] <= 150
    assert scans(lab) <= asked + 1 and events(lab) == [] and lab.engine.parts["jam"].row == []
    r = jam_run.during(lab.config, began, lab.time, [
        {"module": "red.recon_nmap", "status": "ran", "seconds": 610},
        {"module": "blue.capture_tshark", "status": "running", "seconds": 0}])
    assert r["disturbed_s"] == 0 and r["silent_s"] == round(s["to"] - s["from"])
    assert r["steps"] and r["listened_s"][0] > 800
    lab.scan = None
    v = lab.run(100, 1).view("jam")
    assert v["headline"] == "Nothing noticed"


def test_an_alarm_goes_on_during_a_scan_and_after_it(tmp_path):
    lab = lab_at(tmp_path)
    disturb(lab)
    seconds_until(lab, "strong", 60)
    lab.scan = {"workflow": "full_audit"}
    v = lab.run(60, 1).view("jam")
    assert v["headline"] == "Paused by a scan" and v["level"] == "warn"
    assert v["why"].startswith("Strong signals disturb the Wi-Fi, since ")
    assert v["verdict"] == "strong"
    lab.scan = None
    assert lab.run(80, 1).view("jam")["headline"] == "Strong signals disturb the Wi-Fi"
    assert kinds(lab) == ["jam"]


def test_a_disturbance_proven_as_the_scan_begins_is_told_after_it():
    box = Quick(learned_book()).run(300)
    box.disturb()
    box.part.watch.last.extend(("strong", "strong"))        # one look more, and it is certain
    box.scan = True
    box.run(30)
    assert box.part.spells.open["verdict"] == "strong" and box.events == []
    assert box.view()["headline"] == "Paused by a scan" and box.view()["level"] == "warn"
    box.scan = False
    box.run(50)
    assert box.events == []                                 # the minute after the scan
    box.run(30)
    assert box.kinds == ["jam"] and box.part.spells.open["scan"]


# --------------------------------------------------------------------------- #
# looking now, and beside others
# --------------------------------------------------------------------------- #
def test_look_now_is_one_look_for_everybody_who_asks(tmp_path):
    lab = lab_at(tmp_path)
    before = scans(lab)
    assert lab.ask("jam", "check") == Answer(True, W.ANSWERS["ok"])
    assert lab.view("jam")["checking"]
    assert lab.ask("jam", "check") == Answer(True, W.ANSWERS["already"])
    lab.run(15, .25)
    v = lab.view("jam")
    assert not v["checking"] and scans(lab) == before + 3
    assert v["looked_at"] >= lab.time - 15 and v["headline"] == "Nothing noticed"
    assert not lab.ask("jam", "dance").ok


def test_look_now_leaves_an_answer_on_the_screen():
    box = Quick(learned_book()).run(300)
    assert box.view()["looked"] == ""
    box.part.act("check", {}, "")
    found = box.run(20).view()["looked"]
    assert re.fullmatch(r"Looked at \d\d:\d\d\. Strong signals 0% of the time on channel 6\. "
                        r"Over 62% is unusual\.", found)
    assert box.run(400).view()["looked"] == ""              # an old answer is none
    box = Quick().run(300)                                  # nothing to compare with yet
    box.part.act("check", {}, "")
    assert box.run(20).view()["looked"].endswith("on channel 6.")
    box.sweep = lambda *a: True                             # nobody answers
    box.part.act("check", {}, "")
    assert box.view()["looked"] == "" and W.NO_ANSWER in box.run(20).view()["looked"]


def test_look_now_ends_also_without_an_answer(tmp_path):
    lab = lab_at(tmp_path)
    lab.board._sweep = lambda verb, passes: lab.board.say(t="heartbeat_lost")
    lab.engine.bridge.ask = lambda command, done: True      # nobody ever answers
    assert lab.ask("jam", "check").ok
    assert lab.run(10, 1).view("jam")["checking"]
    assert not lab.run(5, 1).view("jam")["checking"]


def test_every_refusal_says_why(tmp_path):
    config = Config(root=tmp_path, esp_active_sweep=False)
    lab = lab_at(tmp_path, config=config, seconds=200)
    assert lab.ask("jam", "check") == Answer(False, W.ANSWERS["no_sweeps"])
    v = lab.view("jam")
    assert v["state"] == "unavailable" and "SENTINEL_ESP_ACTIVE_SWEEP=0" in v["why"]
    assert not v["can_look"] and scans(lab) == 0
    settings.save(config, jam=False)
    lab.run(5, 1)
    assert lab.ask("jam", "check") == Answer(False, W.ANSWERS["off"])
    v = lab.view("jam")
    assert (v["state"], v["headline"]) == ("off", "Switched off") and v["signs"] == []
    settings.save(config, jam=True)
    lab.plugged = False
    lab.run(5, 1)
    answer = lab.ask("jam", "check")
    assert not answer.ok and answer.words == lab.view("jam")["why"] != ""
    assert lab.view("jam")["headline"] == "No sensor board"


def test_the_sweeps_of_others_are_enough(tmp_path):
    class Picture(Part):
        """Asks for one sweep after the other, as the live picture of the air does."""
        key, title, order = "air", "Picture", 1
        mine = 0

        def tick(self, now):
            if self.box.sweep(10, lambda frame, why: None, "air"):
                self.mine += 1

        def view(self, now):
            return {"state": "ok"}
    lab = lab_at(tmp_path, Picture)
    disturb(lab)
    assert seconds_until(lab, "strong") <= 60
    assert lab.board.commands.count("scan 12") == 0 and lab.engine.parts["air"].mine > 100


def test_switching_it_off_ends_a_disturbance_with_an_unknown_end(tmp_path):
    lab = lab_at(tmp_path)
    disturb(lab)
    seconds_until(lab, "strong", 60)
    settings.save(lab.config, jam=False)
    lab.run(5, 1)
    s, = stored(lab)["spells"]
    assert s["cut"] and s["to"] is not None
    v = lab.view("jam")
    assert v["verdict"] is None and v["last_alarm"]["to"] == s["to"]


def test_what_is_missing_is_said_in_one_sentence(tmp_path):
    lab = lab_at(tmp_path)
    settings.save(lab.config, guard=False)
    assert lab.run(20, 1).view("jam")["not_measured"] == W.ADDITION_OFF
    settings.save(lab.config, guard=True)
    lab.run(20, 1)
    lab.engine.board.fault, lab.engine._due["switch"] = "No room.", lab.steady + 60
    assert lab.run(2, 1).view("jam")["not_measured"] == "No room."
    far = [{**ROW, "own": None}] * 24
    lab = Lab(tmp_path / "far", JamPart, addition=True)
    lab.air.radios[sim.ROUTER].rssi = -94
    remember(lab.config, places={HERE: {"at": 1, "rows": far, "calm": [[.05, 0]] * 8}})
    v = lab.run(200, 1).view("jam")
    assert v["not_measured"] == W.TOO_FAR and v["level"] == "none"
    assert sign(lab, "router")["word"] == "" and not sign(lab, "router")["bad"]


# --------------------------------------------------------------------------- #
# costs
# --------------------------------------------------------------------------- #
def test_a_calm_day_costs_few_writes_and_few_looks():
    box = Quick(learned_book())
    began = time.thread_time()
    box.run(86400, 5)
    spent = time.thread_time() - began
    assert box.writes <= 30 and box.sweeps <= 3 * 105 and box.events == []
    assert box.view()["learned_h"] in (47, 48) and spent < 10
    assert len(json.dumps(box.files["jam"])) < 200_000


def test_a_damaged_file_means_learning_anew(tmp_path):
    lab = lab_at(tmp_path)
    lab.restart_engine()
    path = jam_book.path(lab.config)
    path.write_bytes(path.read_bytes()[:len(path.read_bytes()) // 2])
    v = lab.run(200, 1).view("jam")
    assert v["state"] == "learning" and v["learned_h"] == 0 and lab.engine._failing == {}


def test_the_view_hardly_ever_changes_and_has_no_seconds(tmp_path):
    lab = lab_at(tmp_path)
    lab.run(70, 1)
    seen, same = None, 0
    for _ in range(60):
        v = {k: x for k, x in lab.run(1, 1).view("jam").items() if k != "at"}
        same, seen = same + (v == seen), v
    assert same >= 50
    disturb(lab)
    lab.run(100, 1)
    calm = lab.view("jam")
    calm_again(lab)
    lab.run(100, 1)
    texts = json.dumps([seen, calm, lab.view("jam"), events(lab)], ensure_ascii=False)
    words = " ".join(re.findall(r'"((?:[^"\\]|\\.)*)"', texts))
    assert not re.search(r"\d\d:\d\d:\d\d|\d\.\d|\d+ ?s\b", words)
    for bad in ("jammer", "jammed", "attack", "neighbour", "safe", "!"):
        assert bad not in words.lower()


def test_one_line_and_one_tick_cost_next_to_nothing(tmp_path):
    lab = lab_at(tmp_path, rows=168)
    part = lab.engine.parts["jam"]
    lab.run(3000, 5)
    lab.board.command("scan 12")
    lines = {}
    for _at, f in lab.board.until(lab.board.now + 40, 1):
        lines[f["t"]] = f
    part.band.want(lab.steady)
    for kind, f in lines.items():
        lab.engine.said = protocol.parse(f)
        spent = min(_timed(part.frame, f, lab.time) for _ in range(20))
        assert spent < .003, kind
    lab.engine.said = None
    ticks = sorted(_timed(_tick, lab, part) for _ in range(400))
    assert sum(ticks[:380]) / 380 < .001


def _tick(lab, part):
    lab.steady += .25
    part.tick(lab.time)


def _timed(work, *args) -> float:
    began = time.thread_time()
    work(*args)
    return time.thread_time() - began


# --------------------------------------------------------------------------- #
# what a scan writes down
# --------------------------------------------------------------------------- #
def scanned(lab, seconds=120) -> dict:
    """The block of the report about a scan that begins now."""
    began, lab.scan = lab.time, {"workflow": "watch"}
    lab.run(seconds, 1)
    return block.view(jam_run.during(lab.config, began, lab.time), {}, {})


@pytest.mark.parametrize("what, said", (
    ("channel", "Set the router to channel 6"), ("sweeps off", "SENTINEL_ESP_ACTIVE_SWEEP=0"),
    ("in use", "in use on the ESP page"), ("tin", "Is the big antenna screwed on?"),
    ("partly", "Many of your router's calls are lost.")))
def test_the_report_says_when_no_alarm_was_possible(tmp_path, what, said):
    lab = lab_at(tmp_path)
    if what == "channel":
        lab.air.move_channel(11)
        lab.home = home(channel=11)
    elif what == "sweeps off":
        lab.config.esp_active_sweep = False
    elif what == "in use":
        lab.board.resting = False
        lab.board.command("status")
    else:
        lab.air.scene("covered" if what == "tin" else "microwave")
        lab.air.deaf = .55 if what == "partly" else lab.air.deaf
    lab.run(100, 1)
    lead = scanned(lab)["lead"]
    assert said in lead and "No disturbance" not in lead
    assert lead.startswith("No alarm was possible. ") is (what != "partly")


def test_the_report_speaks_only_of_the_time_in_which_it_watched(tmp_path):
    lab = lab_at(tmp_path)
    settings.save(lab.config, jam=False)
    disturb(lab)
    lab.run(1800, 5)
    calm_again(lab)
    settings.save(lab.config, jam=True)
    lab.run(5, 1)
    on = lab.time
    lab.run(120, 1)
    r = scanned(lab)
    assert r["level"] == "none" and r["lead"].startswith("No disturbance")
    assert W.clock(on, lab.time) in r["lead"] or W.clock(on + 60, lab.time) in r["lead"]


def test_the_report_names_a_router_that_was_off_in_the_scan(tmp_path):
    lab = lab_at(tmp_path)
    lab.air.scene("router_off")
    cut_off(lab)
    seconds_until(lab, "router_off")
    r = scanned(lab)
    assert r["level"] == "warn" and r["lead"].startswith("The router was not heard for 2")
    v = lab.view("jam")                                     # and advice stands below its reason
    assert v["why"].startswith("Your router seems to be off, since ") and v["todo"]
    lab.scan = None
    assert lab.run(10, 1).view("jam")["level"] == "warn"


def test_the_minute_after_a_scan_does_not_say_that_one_runs(tmp_path):
    lab = lab_at(tmp_path)
    lab.scan = {"workflow": "watch"}
    lab.run(20, 1)
    lab.scan = None
    v = lab.run(5, 1).view("jam")
    assert v["why"] == W.STATES["after_scan"][3] == lab.ask("jam", "check").words


def test_a_scan_tells_what_fell_into_it(tmp_path):
    config = Config(root=tmp_path)
    spells = [{"from": START - 5000, "to": START - 4000, "verdict": "strong"},
              {"from": START + 60, "to": START + 120, "verdict": "strong", "signs": [
                  {"key": "strong", "text": "Strong signals 97% of the time on channel 6.",
                   "usual": "Usually up to 5%."}]},
              {"from": START + 200, "to": START + 230, "verdict": "unclear"},
              {"from": START + 300, "to": None, "verdict": "reserved"}]
    files.write_json(jam_book.path(config), {"v": 1, "at": START + 310, "places": {},
                                             "spells": spells}, durable=True)
    steps = [{"module": "one", "status": "ran", "seconds": 50, "chain_seconds": 0},
             {"module": "two", "status": "ran", "seconds": 60, "chain_seconds": 20},
             {"module": "three", "status": "skipped"}, {"module": "four", "status": "ran",
                                                       "seconds": "x"},
             {"module": "five", "status": "running"}, None]
    r = jam_run.during(config, START, START + 400, steps)
    assert [s["in_run"] for s in r["spells"]] == [False, True, True, True]
    last = r["spells"][-1]                                  # nobody watches any more
    assert (last["to"], last["cut"], last["lasts"]) == (START + 310, True, False)
    assert r["disturbed_s"] == 70 and r["silent_s"] == 30
    assert r["steps"] == ["two", "five"] and r["state"] == "unavailable"
    assert r["since"] == START - 86400 and r["until"] == START + 400
    assert jam_run.spells(config, START + 130, START + 190) == []
    assert jam_run.during(Config(root=tmp_path / "x"), START, START + 1)["spells"] == []


def test_a_scan_sees_a_disturbance_that_lasts(tmp_path):
    lab = lab_at(tmp_path)
    began = lab.time
    disturb(lab)
    lab.run(200, 1)
    assert client.live(lab.config, lab.time).fresh
    r = jam_run.during(lab.config, began, lab.time)
    spell, = r["spells"]
    assert spell["lasts"] and not spell["cut"] and spell["to"] == lab.time
    assert r["verdict"] == "strong" and 150 < r["disturbed_s"] <= 200
    assert r["listened_s"][0] >= 190 and [s["key"] for s in spell["signs"]] == [
        "heard", "router", "strong"]
