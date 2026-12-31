# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Find it on 5 GHz: which ear follows whom, what happens when the device changes the band on the
way, and what there is without an ear for 5 GHz. Nobody has walked with a real stick yet."""
from dataclasses import replace
from types import SimpleNamespace

import pytest

from core import adapters, airsearch, state
from core.config import Config
from core.radio import adapter, find_words as words, part_find
from core.radio.far_ear import KEY as STANDING
from core.radio.find_math import WORDS, near
from core.radio.known import Heard, Point
from core.radio.part_find import FindPart
from core.radio.parts import Part
from tests.core.iw_world import CHIP, NANO, STICK_24, World
from tests.radio import simboard as sim
from tests.radio.helpers import Lab
from tests.radio.simfar import HIGH
from tests.radio.test_find_live import (CAMERA, LAMP, ROUTER, Pings, ask, change, listen,
                                        nothing_left, part_of)

ONLY_SEARCHED, NO_EAR = adapters.ONLY_SEARCHED["5"], adapters.NO_EAR["5"]


class Doors(Part):
    key, title, order = "doors", "Side doors", 60
    doors = [{"kind": "hotspot", "sure": True, "bssid": sim.LAMP_HOTSPOT, "channel": 149,
              "device": {"key": LAMP}}]

    def view(self, now):
        return {"state": "ok", "doors": self.doors}


class Flat:
    """The router sends on both bands. ``low``, ``high``: is there an adapter that hears 2.4 GHz,
    and one for 5 GHz; ``searches``: the bands on which one can look for networks."""

    def __init__(self, root, monkeypatch, *, board, low, high, searches=(), only=False):
        self.busy = {}                         # band -> who has that adapter
        self.lab = lab = Lab(root, FindPart, Doors, addition=board)
        lab.engine.pinger, lab.hold = Pings(lab), {"adapter find"}
        lab.plug()
        lab.stick, lab.adapter = "wlan7" if high else "", "wlan8" if low else ""
        if only:
            self.home(points={HIGH: Point(HIGH, sim.OWN_NAME, 36, "router")}, link=None)
        self.has = {"2.4": low, "5": high}
        self.searches, self.found = searches, []

        def free(config, channels=()):
            band = "5" if channels and channels[0] > 14 else "2.4"
            return (False, self.busy[band]) if band in self.busy else (self.has[band], "")

        def pick(config, job, channels=(), **_more):
            band = "5" if channels[0] > 14 else "2.4"
            return (["wlan0"], "") if band in self.searches else ([], "None.")

        def search(config, channels, stopping=None):
            strength = self.found.pop(0) if self.found else None
            rows = () if strength is None else (SimpleNamespace(bssid=HIGH.lower(), dbm=strength),)
            return SimpleNamespace(rows=rows, channels=tuple(channels), why="")
        monkeypatch.setattr(part_find, "_free_adapter", free)
        monkeypatch.setattr(part_find, "neighbours", lambda: [])
        monkeypatch.setattr(adapters, "pick", pick)
        monkeypatch.setattr(airsearch, "search", search)
        lab.watch("find", 3)

    def home(self, **changes):
        self.lab.home = self.lab.engine.home = replace(self.lab.home, **changes)

    def on_five(self, key, mac=HIGH):
        """The last scan has heard this device on 5 GHz."""
        change(self.lab, key, air=Heard(1.0, mac))
        return self

    @property
    def view(self):
        return self.lab.view("find")

    @property
    def ear(self):
        s = part_of(self.lab)._search
        return s and (s.ear, s.channel)

    def start(self, key=CAMERA, **more):
        answer = ask(self.lab, "start", key=key, **more)
        self.lab.run(.5)
        return answer

    def back(self):
        """The borrowed adapter has come back."""
        self.lab.finish("adapter find")
        self.lab.run(.5)


@pytest.fixture
def flat(tmp_path, monkeypatch):
    def flat(board=True, low=True, high=True, **more):
        return Flat(tmp_path, monkeypatch, board=board, low=low, high=high, **more)
    return flat


# --- the right ear ---------------------------------------------------------------------------
def test_a_device_on_5_ghz_is_followed_there(flat):
    f = flat().on_five(CAMERA)
    assert f.start().ok and f.ear == ("adapter", 36) and f.lab.board.track == ""
    last = listen(f.lab, 8, -60)[-1]
    assert (last["word"], last["rssi"]) == ("Warm", -60)
    assert (f.view["source"], f.view["band"], f.view["note"]) == ("adapter", "5", "")
    ask(f.lab, "stop")
    nothing_left(f.lab)


def test_the_same_spot_is_weaker_on_5_ghz():
    for ear in ("adapter", "link", "search"):
        assert 6 <= near(ear, 6) - near(ear, 36) <= 10
    assert near("board", 6) == near("board", None) == -34


def test_everybody_else_is_followed_as_ever(flat):
    f = flat()
    assert f.start().ok and f.ear == ("board", 6) and f.view["band"] == "2.4"
    assert f.lab.watch("find", 8)[-1]["word"] in WORDS
    ask(f.lab, "stop")
    assert f.start(ROUTER).ok and f.ear == ("board", 6), "its radio on 2.4 GHz reaches further"


def test_a_router_that_is_only_on_5_ghz(flat):
    f = flat(only=True)
    assert f.start(ROUTER).ok and f.ear == ("adapter", 36)
    listen(f.lab, 90)
    assert f.ear == ("adapter", 36), "a radio does not change the band"


def test_a_hotspot_on_5_ghz(flat):
    f = flat()
    assert f.start(LAMP, door=True).ok and f.ear == ("adapter", 149)
    listen(f.lab, 90)
    assert f.ear == ("adapter", 149)


# --- it changes the band ---------------------------------------------------------------------
def test_a_device_that_goes_to_the_other_band_is_found_again(flat):
    f = flat().on_five(CAMERA)
    f.start()
    part_of(f.lab)._search.heard_on.add("2.4")
    listen(f.lab, 12, -58)
    f.lab.air.radios[sim.CAMERA].on = False
    quiet = listen(f.lab, 9)[-1]
    assert f.ear == ("adapter", 36) and quiet["word"] == "Quiet" and f.view["note"] == ""
    listen(f.lab, 2)
    assert f.ear == ("board", 6) and f.lab.board.track == sim.CAMERA
    assert f.view["note"] == words.NOW_ON["2.4"] and f.view["band"] == "2.4"
    f.back()                                       # the stick is given back meanwhile
    f.lab.air.radios[sim.CAMERA].on = True
    here = f.lab.watch("find", 8)[-1]
    assert here["word"] in WORDS and f.view["note"] == ""
    assert sum(v is not None for v in here["series"]) < 12, "each band has its own curve"
    f.lab.air.radios[sim.CAMERA].on = False
    f.lab.watch("find", 11)
    assert f.ear == ("adapter", 36) and f.view["note"] == words.NOW_ON["5"]
    assert f.lab.board.track == "" and "adapter find" in f.lab.held
    back = listen(f.lab, 3, -58)[-1]
    assert back["word"] == "Warm" and sum(v is not None for v in back["series"]) >= 14, \
        "and it is still there after the way back"


def test_one_that_was_never_on_5_ghz_is_not_left_for_it_so_soon(flat):
    """A sensor that sleeps for half a minute has only 2.4 GHz: the board must not miss it."""
    f = flat()
    f.start(LAMP)
    f.lab.watch("find", 10)
    f.lab.air.radios[sim.LAMP].on = False
    f.lab.watch("find", 50)
    assert f.ear == ("board", 6)
    f.lab.watch("find", 14)
    assert f.ear == ("adapter", 36)
    f.lab.watch("find", 21)
    assert f.ear == ("board", 6)


def test_never_heard_at_all_is_looked_for_everywhere(flat):
    f = flat()
    f.lab.air.radios[sim.LAMP].on = False
    f.start(LAMP)
    seen, said = [], []
    for _ in range(9):
        said += f.lab.watch("find", 10)
        seen.append(f.ear)
        if "adapter find" in f.lab.held and f.ear[0] == "board":
            f.back()
    assert set(seen) == {("board", 6), ("adapter", 36)}
    assert said[-1]["word"] == "Not heard yet" and said[-1]["hint"] == words.UNHEARD_BOTH
    assert said[60]["hint"] == ("" or said[60]["hint"]) and "5 GHz" not in said[-1]["hint"]


def test_with_one_adapter_for_both_bands_and_no_board(flat):
    f = flat(board=False)
    f.lab.run(50, step=1)                          # the board says what it has not
    f.on_five(LAMP)
    f.lab.watch("find", 1)
    f.start(LAMP)
    assert f.ear == ("adapter", 36)
    listen(f.lab, 4, -60, receiver=HIGH)
    part_of(f.lab)._search.heard_on.add("2.4")
    listen(f.lab, 11)
    assert f.ear == ("adapter", 6) and list(f.lab.held) == ["adapter find"], "the same loan"
    assert listen(f.lab, 6, -60, receiver=sim.ROUTER)[-1]["word"] == "Cool"


def test_an_adapter_that_cannot_go_there_gives_way_to_one_that_can(flat, monkeypatch):
    f = flat(board=False)
    f.start(LAMP)
    assert f.ear == ("adapter", 6)
    s, part = part_of(f.lab)._search, part_of(f.lab)
    monkeypatch.setattr(adapter, "tune", lambda iface, channel: False)

    def tap(iface, each, stopping, **_more):
        part._tune(s, 36, f.lab.steady)
        assert stopping()
    monkeypatch.setattr("core.ear.tap", tap)
    result = part._listen(s)("wlan8")
    part._returned(s, s.turn, result, None)
    assert f.view["active"] and not s.lent
    f.lab.held.clear()
    f.lab.engine._jobs.clear()
    f.lab.run(.5)
    assert s.lent and f.ear == ("adapter", 36)


def test_when_nobody_can_listen_there_the_board_goes_on(flat):
    f = flat().on_five(CAMERA)
    f.start()
    part_of(f.lab)._search.heard_on.add("2.4")
    listen(f.lab, 5, -58)
    f.lab.air.radios[sim.CAMERA].on = False
    listen(f.lab, 11)
    f.back()
    f.lab.watch("find", 11)
    assert f.ear == ("adapter", 36)
    f.lab.unplug()                                 # pulled out at that moment
    f.back()
    assert f.ear == ("board", 6) and f.view["active"]
    f.lab.watch("find", 30)
    assert f.ear == ("board", 6), "it is not tried again in this search"
    f.lab.air.radios[sim.CAMERA].on = True
    assert f.lab.watch("find", 5)[-1]["word"] in WORDS


def test_what_the_old_ear_says_is_not_heard_any_more(flat, monkeypatch):
    f = flat().on_five(CAMERA)
    f.start()
    s, part = part_of(f.lab)._search, part_of(f.lab)

    def tap(iface, each, stopping, **_more):
        s.ears.insert(0, ("board", 6))
        part._close(s)
        part._open(s, f.lab.steady)
        each(SimpleNamespace(dbm=-40, receiver=""))
        assert stopping() and not s.heard
    monkeypatch.setattr("core.ear.tap", tap)
    turn = s.turn
    assert part._listen(s)("wlan7") is None
    part._returned(s, turn, None, RuntimeError("late"))
    assert f.view["active"] and f.ear == ("board", 6)


def test_a_scan_goes_first(flat):
    f = flat().on_five(CAMERA)
    f.start()
    f.lab.scan = {"id": "run-2"}
    f.lab.run(.75)
    f.back()
    assert f.ear == ("board", 6), "the board goes on beside a scan"
    f.lab.watch("find", 30)
    assert f.ear == ("board", 6)


# --- without an ear for 5 GHz ---------------------------------------------------------------
def test_without_an_ear_for_5_ghz_it_is_as_before_and_says_what_is_missing(flat):
    f = flat(high=False)
    assert f.view["note"] == f"{words.EARS['board']} {NO_EAR}"
    f.on_five(CAMERA)
    assert f.start().ok and f.ear == ("board", 6) and f.view["note"] == words.NOT_THERE
    assert f.lab.watch("find", 8)[-1]["word"] in WORDS, "it has come back to 2.4 GHz"
    assert f.view["note"] == ""
    f.lab.air.radios[sim.CAMERA].on = False
    f.lab.watch("find", 90)
    assert f.ear == ("board", 6), "there is nowhere to go"


def test_the_stick_is_noticed_when_it_comes_and_when_it_goes(flat):
    f = flat(high=False, searches=("5",))
    assert f.view["note"] == f"{words.EARS['board']} {ONLY_SEARCHED}"
    f.has["5"], f.lab.stick = True, "wlan7"
    f.lab.watch("find", 35, step=1)
    assert f.view["note"] == f"{words.EARS['board']} {words.BOTH}"
    f.has["5"], f.lab.stick = False, ""
    f.lab.watch("find", 65, step=1)
    assert f.view["note"] == f"{words.EARS['board']} {ONLY_SEARCHED}"


def test_who_has_the_stick_is_said(flat):
    f = flat(only=True)
    f.busy["5"] = "Kismet"
    f.lab.watch("find", 35, step=1)
    assert f.start(ROUTER).words == "Not started: the USB Wi-Fi adapter is busy (Kismet). Look " \
        "again when it is free."


@pytest.mark.parametrize("searches, why", [((), NO_EAR), (("5",), None)])
def test_an_access_point_can_at_least_be_searched_for(flat, searches, why):
    f = flat(high=False, only=True, searches=searches)
    answer = f.start(ROUTER)
    if why:
        assert answer.words == \
            f"Not started: this access point is on channel 36 (5 GHz). {why}"
        return
    assert answer.ok and f.ear == ("search", 36)
    f.found = [-52] * 20
    last = f.lab.watch("find", 20)[-1]
    assert (last["word"], last["rssi"]) == ("Hot", -52)
    assert last["say"] == "Stand still for 10 s", "one value every 3 s has no direction"
    assert f.view["note"] == words.EARS["search"] and 13 <= len(f.found) <= 14
    f.found = []
    assert f.lab.watch("find", 12)[-1]["word"] == "Quiet"
    assert f.view["active"], "not heard is no reason to end it"


def test_a_search_that_cannot_look_any_more_ends(flat, monkeypatch):
    f = flat(high=False, only=True, searches=("5",))
    f.start(ROUTER)
    monkeypatch.setattr(airsearch, "search", lambda *_a: SimpleNamespace(
        rows=(), channels=(), why="It is in use."))
    f.lab.watch("find", 20)
    assert f.view["ended"]["why"] == words.NO_SEARCH and nothing_left(f.lab)


def test_with_a_search_only_the_access_points_are_offered(flat):
    f = flat(board=False, low=False, high=False, only=True, searches=("5",))
    f.lab.run(50, step=1)
    f.lab.watch("find", 1)
    v = f.view
    assert (v["state"], v["source"], v["headline"]) == ("not_installed", "search",
                                                       "Only access points")
    assert v["why"] == words.POINTS_ONLY and [r["name"] for r in v["candidates"]] == ["router"]
    f.on_five(CAMERA)
    assert f.start(CAMERA).words == \
        f"Not started: this device is on channel 36 (5 GHz). {ONLY_SEARCHED}"


# --- the list, and the real adapters ---------------------------------------------------------
def test_who_was_heard_on_5_ghz_lately_is_marked(tmp_path):
    lab = Lab(tmp_path, FindPart, addition=True)
    lab.plug()
    lab.air.radios[sim.CAMERA].on = False
    lab.air.radios["far"] = sim.Radio(sim.LAPTOP, -58, 36, bssid=HIGH, rate=12)
    lab.air.radios[sim.LAPTOP].on = lab.air.radios[sim.LAMP].on = False
    change(lab, LAMP, air=Heard(1.0, HIGH))
    lab.run(100)
    rows = {r["name"]: r["heard"] for r in lab.view("find")["candidates"]}
    assert (rows["laptop"], rows["camera"], rows["lamp"]) == (True, False, False)
    lab.unplug()
    lab.run(100)
    rows = {r["name"]: r["heard"] for r in lab.view("find")["candidates"]}
    assert rows["lamp"] is None, "no ear can say that it is silent there"


def test_only_plug_it_in(tmp_path, monkeypatch):
    pi, config = World(tmp_path, monkeypatch), Config(root=tmp_path)
    pi.plug("wlan0", STICK_24, linked=True)
    pi.plug("wlan1", CHIP)
    look = part_find._look_at_adapters
    assert look(config, (36,)) == ((False, ""), (False, ""), {"2.4", "5"})
    pi.plug("wlan2", NANO)
    assert look(config, (36,))[:2] == ((True, ""), (True, ""))
    assert look(config, ())[1] == (False, ""), "the own network is not there"
    registry = state.get_interface_registry(config)
    registry.claim("wlan2", f"{state.LOAN}{STANDING}", label="Ear for 5 GHz")
    assert look(config, (36,))[:2] == ((True, ""), (True, "")), "the standing ear gives way"
    registry.release("wlan2")
    registry.claim("wlan2", "run-1", label="Kismet")
    assert look(config, (36,))[1] == (False, "Kismet")
    registry.release("wlan2")
    pi.unplug("wlan2")
    assert look(config, (36,))[1] == (False, "")


def test_one_look_for_networks(monkeypatch):
    rows = (SimpleNamespace(bssid=HIGH.lower(), dbm=-61), SimpleNamespace(bssid="x", dbm=-20))
    said = SimpleNamespace(rows=rows, channels=(36,), why="")
    monkeypatch.setattr(airsearch, "search", lambda config, channels, stopping: said)
    assert part_find._seen_in_search(None, HIGH, 36, bool) == (-61, "")
    assert part_find._seen_in_search(None, sim.TWIN, 36, bool) == (None, "")
    said.channels, said.why = (), "It is in use."
    assert part_find._seen_in_search(None, HIGH, 36, bool)[1] == "It is in use."
