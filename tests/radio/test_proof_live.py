# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Wi-Fi alarms, the live part: what the own router does all day is one calm row, and what does
not fit it is one case, told once, whatever happens around it. Every frame here is invented."""
from __future__ import annotations

import json
import random
from dataclasses import replace
from typing import Callable, List, Optional

import pytest

from core import deauth
from core.radio import files, history, protocol, record, settings
from core.radio.known import Link, Point
from core.radio.link import Reading
from core.radio.part_proof import ProofPart
from core.radio.proof_incidents import SLOT, Book, Ledger
from core.radio.proof_passport import OTHER, RESTARTED, SAME, BoardClock, Passport, clock_says
from tests.radio import proof_air as air
from tests.radio import simboard as sim
from tests.radio.helpers import START, Lab

HOUR = 3600.0
LOST = Reading(False)
FOUND = Reading(True, sim.ROUTER, signal=-53, inactive_ms=20)


# --------------------------------------------------------------------------- #
# a laboratory whose board keeps frames with clocks, and mixes senders
# --------------------------------------------------------------------------- #
class Kept:
    """What the board keeps: the own router's last ten seconds, and what others send in its
    name. ``strikes``: when (seconds since the board's start) a forger sends a second of frames."""

    def __init__(self, lab: Lab, kicks: float = 10.0) -> None:
        self.lab, self.kicks, self.strikes, self.late = lab, kicks, [], 0.0
        self.forger: dict = {}
        self.to = air.DEVICES[:3]
        self.id, self.burst = 0, -1e9
        lab.board._proof = self.answer
        lab.air.scene("router_kicks")

    def rows(self, up: float) -> List[air.Row]:
        up -= self.late                                # it kept nothing newer
        begin = max(0.0, up - 10)
        rows = air.router(begin, up - begin, self.kicks, to=self.to, first=round(begin * 40),
                          running=9e5 + begin)
        for at in self.strikes:
            if begin <= at <= up:
                rows += [r for r in air.forger(at, 20, seed=round(at), **self.forger)
                         if r[0] <= up]
        return air.rings(rows)

    def answer(self, why: str) -> None:
        up = self.lab.board.uptime / 1000
        if why == "burst":                             # by itself once a minute at most
            if up - self.burst < 60:
                return
            self.burst = up
        self.id += 1
        for line in air.lines(self.rows(up), self.id, up=up, why=why):
            self.lab.board.say(**line)

    def strike(self, seconds: float) -> None:
        """Somebody forges for so long, beginning now."""
        up = self.lab.board.uptime / 1000
        self.strikes += [up + n for n in range(int(seconds))]

    def attack(self, seconds: float, step: float = .25) -> None:
        """The same, and the time passes. The board counts the frames as well, so it sends
        what it has kept without being asked."""
        self.strike(seconds)
        self.lab.air.scene("attack")
        self.lab.run(seconds, step)
        self.lab.air.kicks.pop()


def make(tmp_path, addition: bool = True, two: bool = False, **more) -> Lab:
    lab = Lab(tmp_path, ProofPart, addition=addition, **more)
    if two:                                            # two own access points with one name
        lab.air.scene("second_point")
        lab.home = replace(lab.home, points={**lab.home.points, sim.ROUTER_2: Point(
            sim.ROUTER_2, sim.OWN_NAME, 6, "joined")})
    return lab


def say(lab: Lab, *frames: dict) -> None:
    """Lines of the board, sent now."""
    lab.engine._waiting.extend((lab.time, {**f, "uptime_ms": lab.board.uptime}
                                if "uptime_ms" in f else f) for f in frames)


def part(lab: Lab) -> ProofPart:
    return lab.engine.parts["proof"]


def events(lab: Lab, kind: Optional[str] = None) -> List[dict]:
    return [e for e in history.events(lab.config, 0) if kind in (None, e["kind"])]


def cases(lab: Lab, kind: Optional[str] = None) -> List[dict]:
    return [c for c in lab.view("proof")["incidents"] if kind in (None, c["kind"])]


def stored(lab: Lab) -> dict:
    return files.read_json(files.folder(lab.config) / "proof.json", {})


def kill(lab: Lab) -> None:
    """The power goes: nothing is stored any more, and everything starts anew."""
    lab.engine = lab._engine((ProofPart,))
    lab.board.restart()


def twin(lab: Lab, mac: str, seconds: float, ssid: str = sim.OWN_NAME, every: float = 3.0) -> None:
    for _ in range(int(seconds / every)):
        say(lab, air.alarm("twin", mac, ssid, 3))
        lab.run(every)


# --------------------------------------------------------------------------- #
# the own router
# --------------------------------------------------------------------------- #
def test_an_ordinary_evening_is_one_calm_row(tmp_path):
    lab = make(tmp_path, two=True)
    Kept(lab)
    lab.run(60).run(3 * HOUR, 15)
    v = lab.view("proof")
    assert v["state"] == "ok" and v["incidents"] == [] and events(lab) == []
    assert v["headline"] in ("No attack seen in 2 hours", "No attack seen in 3 hours")
    assert v["level"] == "good" and v["limits"].startswith("On channel 6 only")
    router = v["router"]
    assert (router["verdict"], router["level"], router["when"]) == ("own", "good", "normal")
    assert [s["fits"] for s in router["signs"]] == [True, True]
    assert any("share one name" in n for n in router["notes"])
    assert v["today"] == {"attack": 0, "own": 1, "gone": 0, "unclear": 0, "last": None}
    assert not v["can_scan"] and not v["can_clear"]


def test_without_the_addition_nothing_is_called_proven(tmp_path):
    """Not even when a scan has proved it: that was another hour."""
    lab = make(tmp_path, addition=False)
    lab.run(5)
    part(lab)._have_scan(("run-0", START, {"kismet": {sim.ROUTER: {
        "verdict": "own", "frames": 400, "compared": 180, "fitting": 180, "one_row": True,
        "first": START - 6 * HOUR - 90, "last": START - 6 * HOUR}}}), None)
    lab.run(700, 1)
    v = lab.view("proof")
    router = v["router"]
    assert router["count"] > 300 and router["verdict"] == "unclear" and v["today"]["own"] == 0
    assert "not proven" in router["words"] and router["when"].startswith("a scan checked it at ")
    assert (v["state"], v["headline"]) == ("ok", "Probably your router, not proven")
    assert v["why"].startswith("Needs the radio addition on the board.") and v["can_scan"]
    assert lab.board.commands == [] and events(lab) == []


def test_the_device_that_most_of_them_go_to_is_named_when_it_is_ours(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab)
    kept.to = (sim.LAMP,)
    lab.run(100)
    assert any('Most went to "lamp".' in n for n in lab.view("proof")["router"]["notes"])
    lab.forget_device(sim.LAMP)
    lab.run(70)
    said = json.dumps(lab.view("proof"))
    assert "Most went to" not in said and sim.LAMP not in said


def test_a_router_with_two_counters_is_never_an_attack_and_never_proven(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab)
    kept.rows = lambda up: air.rings(air.router(up - 10, 10, two_counters=True))
    lab.run(300)
    v = lab.view("proof")
    assert v["incidents"] == [] and v["router"]["verdict"] == "unclear"
    assert any("proves nothing" in n for n in v["router"]["notes"])
    # It is not asked every ten seconds for ever.
    assert lab.board.commands.count("guard proof") <= 9


def test_frames_from_before_the_alarm_prove_nothing_about_it(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab)
    kept.late = 50.0
    lab.board._due["alarm"] = START + 75               # the kept frames end long before that
    lab.run(90)
    assert lab.board.commands.count("guard proof") >= 1
    router = lab.view("proof")["router"]
    assert router["verdict"] == "unclear" and ["Proof", "asked too late"] in router["facts"]


# --------------------------------------------------------------------------- #
# an attack
# --------------------------------------------------------------------------- #
def test_an_attack_beside_a_busy_router_is_found_and_told_once(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab)
    lab.run(600, 1)
    asked = lab.board.commands.count("guard proof")
    assert cases(lab) == [] and 8 <= asked <= 12       # once a minute
    struck = lab.time
    kept.strike(90)
    lab.run(75)
    (c,), v = cases(lab), lab.view("proof")
    assert (c["kind"], c["verdict"], c["level"]) == ("disconnect", "attack", "bad")
    assert c["on"] and c["runs"] and c["when"] == "" and c["source"] == sim.ROUTER
    assert v["headline"] == "Probably an attack on your Wi-Fi" and v["level"] == "bad"
    assert "in the name of your router" in c["words"] and v["today"]["attack"] == 1
    assert {s["key"] for s in c["signs"] if s["fits"] is False} == {
        "numbers", "strength", "everybody"}
    (e,) = events(lab)
    assert (e["kind"], e["level"], e["title"]) == (
        "attack", "bad", "Probably an attack on your Wi-Fi")
    assert e["data"]["id"] == c["id"] and e["data"]["source"] == sim.ROUTER
    assert e["data"]["last"] is None and len(e["data"]["signs"]) == 3
    lab.run(120)
    (over,), v = cases(lab), lab.view("proof")
    assert not over["on"] and over["id"] == c["id"] and "threw" in over["words"]
    # It was found within a minute, and ends with the last forged frames.
    assert 30 <= over["last"] - over["first"] <= 91
    assert over["last"] == pytest.approx(struck + 90, abs=21)
    assert v["headline"].startswith("Probably an attack, ") and v["can_clear"]
    assert v["today"]["last"] == over["last"] and v["router"]["verdict"] == "own"
    assert len(events(lab)) == 1


def test_an_attack_is_told_within_seconds_when_the_router_was_calm(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab, kicks=0)
    lab.board._due["alarm"] = 1e12                     # this router disconnects nobody
    lab.run(100)
    assert lab.view("proof")["router"] is None and lab.board.commands.count("guard proof") == 0
    kept.strike(30)
    lab.run(1)
    for _ in range(10):
        say(lab, air.alarm("kick", sim.ROUTER), air.alarm("many"))
        lab.run(1)
    (c,) = cases(lab)
    assert c["verdict"] == "attack" and len(events(lab, "attack")) == 1
    assert part(lab).book.cases[0].count == 10         # shown within a minute
    assert lab.view("proof")["router"] is None         # none of these alarms were its own


def test_an_attack_that_the_board_still_remembers_is_over(tmp_path):
    """A calm house: the forged frames stay in the board's memory for hours, and the router
    disconnects somebody now and then, as it does after an attack."""
    lab = make(tmp_path)
    kept = Kept(lab, kicks=0)
    lab.board._due["alarm"] = 1e12
    lab.run(100)
    up = lab.board.uptime / 1000
    old = air.router(up - 10, 10, 0, first=100) + air.forger(up - 1, 20)
    kept.rows = lambda up: air.rings(old + air.router(up - 5, 5, 1, first=round(up * 11)))
    say(lab, air.alarm("kick", sim.ROUTER))
    lab.run(5)
    assert cases(lab)[0]["on"]
    for _ in range(12):
        say(lab, air.alarm("kick", sim.ROUTER))
        lab.run(20)
    (c,), v = cases(lab), lab.view("proof")
    assert not c["on"] and c["last"] - c["first"] < 60
    assert v["router"]["verdict"] == "own" and len(events(lab)) == 1


def test_one_attack_in_pieces_stays_one(tmp_path):
    """30 seconds every two minutes, for an hour."""
    lab = make(tmp_path)
    kept = Kept(lab)
    lab.run(60)
    for _ in range(30):
        kept.attack(30, 1)
        lab.run(90, 5)
    assert [c["verdict"] for c in cases(lab)] == ["attack"] and len(events(lab)) == 1


def test_one_sign_is_a_warning_and_no_event(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab)
    kept.forger = {"to": sim.PHONE, "signal": -53}     # as strong as the router, to one device
    lab.run(130)
    kept.strike(70)
    lab.run(80)
    (c,), v = cases(lab), lab.view("proof")
    assert (c["verdict"], c["level"], c["title"]) == ("unclear", "warn", "Unclear alarm")
    assert "do not fit it" in c["words"] and "not proven" in c["words"]
    assert v["headline"] == "1 unclear alarm" and v["can_scan"] and events(lab) == []


def test_an_attack_stays_first_through_a_day_and_a_restart(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab)
    lab.run(130)
    kept.strike(70)
    lab.run(200)
    book, mono = part(lab).book, lab.steady
    for n in range(300):                               # harmless ones, a quarter of an hour apart
        book.alarm(air.alarm("many"), mono + 100 + 1000 * n)
        book.turn(mono + 100 + 1000 * n + 90)
    lab.steady, lab.time = mono + 300_200, lab.time + 300_200
    first = book.listed(lab.steady)[0]
    assert first.verdict == "attack" and len(book.cases) <= 50
    lab.restart_engine()
    lab.run(5)
    c = cases(lab)[0]
    assert c["verdict"] == "attack" and not c["on"] and len(events(lab, "attack")) == 1
    assert [s["key"] for s in c["signs"]] == ["numbers", "strength", "everybody"]


def test_an_attack_is_on_the_card_before_the_battery_dies(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab)
    lab.run(130)
    kept.strike(70)
    while not cases(lab):
        lab.run(.25)
    lab.run(1)
    kill(lab)
    lab.run(10)
    (c,) = cases(lab)
    assert c["verdict"] == "attack" and len(events(lab, "attack")) == 1


def test_the_board_falls_silent_in_an_attack(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab)
    lab.run(130)
    kept.strike(75)
    lab.run(70)
    id_ = cases(lab)[0]["id"]
    lab.board.silent = True
    lab.run(80)
    v = lab.view("proof")
    (c,) = v["incidents"]
    assert v["state"] == "unavailable" and v["headline"].startswith("Probably an attack, ")
    assert not c["on"] and c["when"].startswith("last heard ") and not v["can_clear"]
    lab.board.silent = False
    kept.strike(70)
    lab.run(70)
    (c,) = cases(lab)
    assert c["id"] == id_ and c["on"] and len(events(lab, "attack")) == 1
    lab.board.silent = True
    lab.run(1100, 1)                                   # now nobody can say how it ended
    (c,) = cases(lab)
    assert any(n.startswith("We stopped hearing at ") for n in c["notes"])
    assert lab.view("proof")["can_clear"]


def test_a_walk_with_the_box_raises_nothing(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab)
    kept.forger = {"to": sim.PHONE, "number": lambda n: 0}
    lab.run(130)
    lab.engine._carried_until = lab.steady + 1e6
    fits = part(lab).near.habits[sim.ROUTER].fits
    lab.air.scene("router_off")
    lab.reading = LOST
    lab.run(70)
    twin(lab, sim.TWIN, 30)
    assert events(lab) == [] and cases(lab, "gone") == []
    assert part(lab).near.habits[sim.ROUTER].fits == fits   # and teaches nothing


# --------------------------------------------------------------------------- #
# asking the board
# --------------------------------------------------------------------------- #
def test_nothing_but_the_question_for_the_frames_is_ever_sent(tmp_path):
    lab = make(tmp_path, two=True)
    kept = Kept(lab)
    kept.strike(400)
    lab.air.scene("twin")
    lab.run(400)
    assert {c for c in lab.board.commands if not c.startswith("guard own ")} <= {
        "guard on", "guard proof", "guard status"}


def test_a_frame_only_collects_and_nothing_is_judged_in_it(tmp_path, monkeypatch):
    lab = make(tmp_path)
    Kept(lab)
    lab.run(30)
    judged = []
    real = deauth.judge
    monkeypatch.setattr(deauth, "judge", lambda *a: judged.append(1) or real(*a))
    p, up = part(lab), lab.board.uptime / 1000
    for n in range(10):
        for line in air.lines(air.rings(air.router(up - 10, 10)), 100 + n, up=up):
            lab.engine.said = protocol.parse(line)
            p.frame(line, lab.time)
    lab.engine.said = None
    for _ in range(1000):
        p.frame(air.alarm("kick", sim.ROUTER), lab.time)
    assert judged == [] and len(p.near.parts) <= 4
    before = len(judged)
    p.tick(lab.time)
    assert len(judged) - before == 1                   # one at a time


def test_mixed_and_broken_proofs(tmp_path):
    """Parts 0, 2 and 3 of one, between all parts of another: both are judged."""
    lab = make(tmp_path)
    lab.run(20)
    seen = []
    book = part(lab).book
    real = book.proof
    book.proof = lambda v, now, **more: seen.append(
        {k: x.frames for k, x in v.items()}) or real(v, now, **more)
    up = lab.board.uptime / 1000
    a = air.lines(air.rings(air.router(up - 10, 10)), 7, up=up)
    b = air.lines(air.rings(air.router(up - 10, 10, seed=2)), 8, up=up)
    b[1]["frames"] += [["x", None, 5], [1, -50, "zz"], [1, -50, "00", 9], None]
    say(lab, a[0], b[0], b[1], a[2], b[2], a[3], b[3])
    lab.run(5)
    counts = [s[sim.ROUTER] for s in seen if sim.ROUTER in s]
    assert 32 in counts and any(0 < n < 32 for n in counts) and len(counts) == 2


# --------------------------------------------------------------------------- #
# a second access point with the own name
# --------------------------------------------------------------------------- #
def test_an_unknown_access_point_is_told_once_beside_the_own_pair(tmp_path):
    lab = make(tmp_path, two=True)
    Kept(lab)
    lab.run(60).run(HOUR, 15)
    lab.air.scene("twin")
    lab.air.radios[sim.TWIN].open = False
    lab.run(15)
    (c,), (e,) = cases(lab), events(lab)
    assert (c["kind"], c["verdict"], c["level"]) == ("second", "unclear", "warn")
    assert c["source"] == c["mine"] == sim.TWIN and c["on"]
    assert (e["kind"], e["level"]) == ("twin", "warn") and sim.TWIN in e["detail"]
    lab.run(HOUR, 15)
    assert len(cases(lab)) == 1 and len(events(lab)) == 1
    assert ["Address", sim.TWIN] in cases(lab)[0]["facts"]
    assert "Has a password" in [s["short"] for s in cases(lab)[0]["signs"]]


def test_one_without_a_password_is_worse(tmp_path):
    lab = make(tmp_path)
    Kept(lab)
    lab.run(130)
    lab.air.scene("twin")
    lab.run(50)
    (c,), v = cases(lab), lab.view("proof")
    assert (c["verdict"], c["level"]) == ("attack", "bad") and "no password" in c["words"]
    assert v["headline"] == "Second Wi-Fi with your name" and v["level"] == "bad"
    # A warning at once; once more only because it turned out to be worse.
    assert [e["level"] for e in events(lab, "twin")] in (["bad"], ["warn", "bad"])
    lab.run(200)
    assert len(events(lab, "twin")) <= 2


def test_it_is_mine_ends_the_question_for_good(tmp_path):
    lab = make(tmp_path)
    Kept(lab)
    lab.run(130)
    lab.air.scene("second_point")
    lab.run(30)
    (c,) = cases(lab)
    assert not lab.ask("proof", "mine", id=c["id"] + 1).ok
    assert not lab.ask("proof", "mine", id="x").ok and not lab.ask("proof", "mine").ok
    answer = lab.ask("proof", "mine", id=c["id"])
    assert answer.ok and answer.words.startswith("Noted.")
    assert settings.load(lab.config).mine == (sim.ROUTER_2,) and cases(lab) == []
    lab.run(HOUR, 15)
    assert cases(lab) == [] and len(events(lab)) == 1
    assert lab.view("proof")["headline"].startswith("No attack seen in ")


def test_twenty_access_points_with_one_name_are_a_big_network(tmp_path):
    lab = make(tmp_path)
    Kept(lab)
    lab.run(60)
    for _ in range(10):
        for n in range(20):
            say(lab, air.alarm("twin", f"00:00:5E:00:53:{0x80 + n:02X}", sim.OWN_NAME, 21))
        lab.run(3)
    (c,) = cases(lab)
    assert (c["level"], c["title"]) == ("note", "Your Wi-Fi name is used by many")
    assert c["words"].startswith("20 unknown access points") and events(lab) == []
    assert c["mine"] == "" and c["source"] == ""


def test_names_of_other_places_and_other_people_are_only_counted(tmp_path):
    lab = make(tmp_path)
    lab.home = replace(lab.home, elsewhere=frozenset({"00:00:5E:00:53:70"}))
    lab.run(5)
    for n in range(6):
        say(lab, air.alarm("twin", f"00:00:5E:00:53:{0x70 + n:02X}", "Campus", 6))
    lab.run(70)
    assert cases(lab) == [] and lab.view("proof")["others"] == {"devices": 0, "networks": 6}


def test_a_flood_of_invented_addresses_and_an_attack_before_it(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab)
    lab.run(130)
    kept.strike(70)
    lab.run(70)
    rnd, before = random.Random(4), len(events(lab))
    for n in range(5000):
        mac = "00:%02X:%02X:%02X:%02X:%02X" % tuple(rnd.randrange(256) for _ in range(5))
        say(lab, air.alarm(("kick", "twin", "names")[n % 3], mac,
                           sim.OWN_NAME if n % 2 else f"net {n}"))
        if n % 100 == 99:
            lab.run(1)
    lab.run(5)
    v = lab.view("proof")
    assert len(v["incidents"]) <= 10 and v["incidents"][0]["verdict"] == "attack"
    assert len(events(lab)) - before <= 2 and len(files.dumps(v)) < 12_000
    assert len(files.dumps(stored(lab))) < 12_000


def test_devices_that_leave_are_only_counted(tmp_path):
    lab = make(tmp_path)
    Kept(lab)
    lab.run(100)
    asked = lab.board.commands.count("guard proof")
    for _ in range(25):
        say(lab, air.alarm("kick", sim.LAMP))
    lab.run(5)
    lab.engine.parts["proof"]._due["numbers"] = 0
    lab.run(2)
    assert lab.view("proof")["others"]["devices"] == 25 and cases(lab) == []
    assert events(lab) == [] and lab.board.commands.count("guard proof") <= asked + 1


def test_alarms_that_name_nobody(tmp_path):
    lab = make(tmp_path, addition=False)
    lab.board._due["alarm"] = 1e12
    lab.run(20)
    say(lab, air.alarm("many"))
    lab.run(3)
    say(lab, air.alarm("kick", sim.CAMERA))            # that was it
    lab.run(20)
    assert cases(lab) == []
    say(lab, air.alarm("many"))
    lab.run(15)
    (c,) = cases(lab)
    assert (c["level"], c["source"], c["title"]) == ("note", "", "Unclear alarm")
    assert c["words"].startswith("The board only counted these messages")
    assert lab.view("proof")["headline"] == "1 unclear alarm"


def test_many_invented_names_are_one_case(tmp_path):
    lab = make(tmp_path)
    lab.run(20)
    for kind in ("flood", "names", "names", "flood"):
        say(lab, air.alarm(kind, "", "x"))
        lab.run(3)
    (c,) = cases(lab)
    assert (c["kind"], c["level"]) == ("names", "note") and c["count"] in (1, 4)
    assert events(lab) == []


# --------------------------------------------------------------------------- #
# gone, and back
# --------------------------------------------------------------------------- #
def test_the_router_goes_off_and_comes_back(tmp_path):
    lab = make(tmp_path)
    Kept(lab)
    lab.run(130)
    lab.air.scene("router_off")
    lab.reading = LOST
    lab.run(45)
    (c,), v = cases(lab), lab.view("proof")
    assert (c["kind"], c["verdict"], c["level"]) == ("gone", "gone", "warn")
    assert v["headline"].startswith("Your Wi-Fi is gone since ") and c["on"]
    assert "probably switched off" in c["words"]
    lab.run(300)
    assert [e["kind"] for e in events(lab)] == ["router_gone"]
    lab.air.router_back(lab.board.now)
    lab.reading = FOUND
    lab.run(30)
    (c,) = cases(lab)
    assert not c["on"] and c["level"] == "note" and "clock began anew" in c["words"]
    assert [e["kind"] for e in events(lab)] == ["router_gone", "router_back"]
    assert events(lab)[1]["detail"] in ("It was gone for 5 min.", "It was gone for 6 min.")


def test_the_router_keeps_its_name_when_the_connection_is_lost_with_it(tmp_path):
    lab = make(tmp_path, two=True)
    lab.home = replace(lab.home, router=("192.0.2.1", ""))
    Kept(lab)
    lab.run(130)
    lab.air.scene("router_off")
    lab.home, lab.reading = replace(lab.home, link=None), LOST
    lab.run(60)
    assert cases(lab, "gone")[0]["words"].startswith("Your router is not heard")


def test_other_words_when_something_disturbs_the_radio(tmp_path):
    lab = make(tmp_path)
    Kept(lab)
    lab.run(130)
    lab.engine.views["jam"] = {"verdict": "strong"}
    lab.air.scene("router_off")
    lab.reading = LOST
    lab.run(45)
    (c,) = cases(lab)
    assert "cannot say whether it is switched off" in c["words"]


def _moves(lab):
    lab.air.scene("move_channel", 11)                  # and the Pi follows it there


def _crowded(lab):
    """The addition's table is full of others: the own one has no line any more."""
    def beacons():
        rows = [{"b": f"00:00:5E:00:53:{0x80 + n:02X}", "ssid": "x", "rssi": -70, "n": 97,
                 "iv": 100} for n in range(12)]
        lab.board.say(t="guard_beacons", up=lab.board.uptime, ch=6, aps=rows)
    lab.reading, lab.board._beacons = LOST, beacons


def _silent(lab):
    lab.board.silent, lab.reading = True, LOST


def _restarts(lab):
    lab.board.restart()


def _covered(lab):
    lab.air.scene("covered")
    lab.reading = LOST


def _carried(lab):
    lab.walk((60, -45))


@pytest.mark.parametrize("what", [_moves, _crowded, _silent, _restarts, _covered, _carried])
def test_not_gone(tmp_path, what: Callable[[Lab], None]):
    lab = make(tmp_path)
    Kept(lab)
    lab.run(130)
    what(lab)
    lab.run(130)
    assert cases(lab, "gone") == [] and events(lab) == []


def test_gone_ends_when_nobody_listens_any_more(tmp_path):
    lab = make(tmp_path)
    Kept(lab)
    lab.run(130)
    lab.air.scene("router_off")
    lab.home, lab.reading = replace(lab.home, link=None), LOST
    lab.run(60)
    lab.plugged = False
    lab.run(1200, 1)
    (c,) = cases(lab)
    assert not c["on"] and "stopped listening" in c["words"] and lab.view("proof")["can_clear"]
    assert [e["kind"] for e in events(lab)] == ["router_gone"]     # nobody heard it come back


def test_the_link_shows_that_it_is_back(tmp_path):
    """It came back on another channel, where the board does not hear it."""
    lab = make(tmp_path)
    Kept(lab)
    lab.run(130)
    lab.air.scene("router_off")
    lab.reading = LOST
    lab.run(150)
    assert cases(lab)[0]["on"]
    lab.reading = FOUND
    lab.run(40)
    assert not cases(lab)[0]["on"]
    assert [e["kind"] for e in events(lab)] == ["router_gone", "router_back"]


def test_somebody_else_answers_under_the_routers_address(tmp_path):
    lab = make(tmp_path)
    Kept(lab)
    lab.run(130)
    lab.air.scene("router_off")
    lab.reading = LOST
    lab.run(60)
    lab.air.router_back(START - 5e5)                   # its clock ran before the old one stopped
    lab.run(30)
    second = cases(lab, "second")[0]
    assert second["level"] == "warn" and "Perhaps somebody copies your router" in second["words"]
    assert second["mine"] == "" and len(events(lab, "twin")) == 1


def test_two_senders_under_one_address(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab)
    lab.run(130)
    real, n = lab.board.say, [0]

    def say_both(**f):
        """Every other line has the clock of the copy, and twice as many beacons came."""
        if f["t"] == "guard_beacons":
            n[0] += 1
            for a in f["aps"]:
                if a["b"] == sim.ROUTER:
                    a["n"] = 190
                    a["tsf"] = str(int(a["tsf"]) - (n[0] % 2) * 10 ** 11)
        real(**f)
    lab.board.say = say_both
    rows = kept.rows
    kept.rows = lambda up: air.rings(rows(up) + air.router(
        up - 9.99, 9.9, 0, running=77, first=100, signal=-35), size=64)
    lab.run(90)
    second = cases(lab, "second")[0]
    assert (second["verdict"], second["level"], second["how" if "how" in second else "mine"]) \
        == ("attack", "bad", "")
    assert "Probably somebody copies your router" in second["words"]
    assert {"clocks", "too_many"} <= {s["key"] for s in second["signs"]}


# --------------------------------------------------------------------------- #
# what is shown
# --------------------------------------------------------------------------- #
def test_a_view_without_news_does_not_change(tmp_path):
    lab = make(tmp_path, two=True)
    Kept(lab)
    lab.run(700, 1)
    p, seen = part(lab), []
    for _ in range(300):
        lab.run(1)
        v = {k: x for k, x in lab.view("proof").items() if k != "at"}
        if not seen or v != seen[-1]:
            seen.append(v)
    assert len(seen) <= 6                              # once a minute the numbers move
    assert all(isinstance(e, int) for v in seen for e in (v["router"]["first"],
                                                          v["router"]["last"]))
    assert p._shown is not None


def test_what_is_in_the_way_is_said(tmp_path):
    lab = make(tmp_path)
    empty = replace(lab.home, points={}, link=None, names=frozenset())
    home, lab.home = lab.home, empty
    lab.run(3)
    v = lab.view("proof")
    assert (v["state"], v["headline"], v["level"]) == ("waiting", "Which Wi-Fi is yours?", "note")
    lab.home = replace(home, points={sim.ROUTER: Point(sim.ROUTER, sim.OWN_NAME, 11)})
    lab.engine._due["facts"] = 0
    lab.run(3)
    v = lab.view("proof")
    assert (v["state"], v["headline"]) == ("waiting", "Wrong channel: Wi-Fi 11, board 6")
    assert v["limits"] == ""
    five = Link("wlan9", sim.ROUTER, sim.OWN_NAME, 36, 5180, -50, True)
    lab.home = replace(home, link=five, points={sim.ROUTER: Point(sim.ROUTER, sim.OWN_NAME, 36)})
    lab.engine.presence.forget()
    lab.engine._due["facts"] = 0
    lab.run(3)
    assert lab.view("proof")["headline"] == "The box uses 5 GHz, the board 2.4"
    lab.home, lab.plugged = home, False
    lab.engine._due["facts"] = 0
    lab.run(3)
    assert lab.view("proof")["headline"] == "No sensor board"


def test_too_far_from_the_router_to_say_anything(tmp_path):
    lab = make(tmp_path)
    lab.air.radios[sim.ROUTER].rssi = -93
    lab.run(130)
    v = lab.view("proof")
    assert (v["state"], v["headline"]) == ("ok", "Cannot say: heard too little")
    assert "of 100 calls of your router were heard" in v["why"]


def test_listening_day_and_night_is_switched_off(tmp_path):
    lab = make(tmp_path)
    settings.save(lab.config, guard=False)
    lab.run(60)
    v = lab.view("proof")
    assert v["state"] == "ok" and v["why"].startswith("Alarms are only counted, because")
    assert "guard proof" not in lab.board.commands and "guard on" not in lab.board.commands


def test_a_part_that_never_saw_a_board(tmp_path):
    lab = make(tmp_path)
    lab.plugged = False
    lab.run(5)
    v = lab.view("proof")
    assert v["state"] == "unavailable" and v["router"] is None and v["incidents"] == []


def test_clear_puts_away_what_is_over(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab)
    lab.run(130)
    assert lab.ask("proof", "clear").words == "There is nothing to clear."
    kept.strike(70)
    lab.run(200)
    twin(lab, sim.TWIN, 15)
    assert len(cases(lab)) == 2
    answer = lab.ask("proof", "clear")
    assert answer.ok and answer.words == "Cleared. What still goes on stays."
    v = lab.view("proof")
    assert [c["kind"] for c in v["incidents"]] == ["second"]
    assert [c["title"] for c in v["cleared"]] == ["Probably an attack on your Wi-Fi"]
    assert v["today"]["last"] and v["today"]["attack"] == 1
    lab.run(70)                                        # the board may still keep its frames
    assert [c["kind"] for c in cases(lab)] == ["second"]
    lab.restart_engine()
    lab.run(5)
    assert len(lab.view("proof")["cleared"]) == 1
    assert not lab.ask("proof", "fetch").ok


# --------------------------------------------------------------------------- #
# for a scan
# --------------------------------------------------------------------------- #
def test_what_a_scan_asks_for(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab)
    lab.run(100)
    since = lab.time
    say(lab, air.alarm("kick", sim.LAMP), air.alarm("twin", sim.NEIGHBOUR, "Next door"))
    kept.strike(70)
    lab.run(200)
    data = lab.ask("proof", "during", since=since, until=lab.time).data
    (row,) = data["rows"]
    assert (row["source"], row["verdict"]) == (sim.ROUTER, "attack") and row["checks"] >= 3
    assert "do not continue its count" in row["words"] and row["stretches"] >= row["covered"] >= 1
    assert data["addition"] is True and data["since"] == pytest.approx(since, abs=1)
    assert 195 <= data["heard_s"] <= 200 and data["others"] == {"devices": 1, "networks": 1}
    assert [c["verdict"] for c in data["cases"]] == ["attack"]
    before = lab.ask("proof", "during", since=START - 900, until=START - 700).data
    assert before["rows"] == [] and before["heard_s"] == 0
    for odd in ({}, {"since": "x", "until": None}, {"since": float("nan")},
                {"since": 9e99, "until": -9e99}, {"since": [1]}):
        assert json.loads(files.dumps(lab.ask("proof", "during", **odd).data))["rows"] is not None


def test_a_silent_board_counts_as_not_heard(tmp_path):
    lab = make(tmp_path)
    lab.run(100)
    lab.board.silent = True
    lab.run(100)
    lab.board.silent = False
    lab.run(100)
    heard = lab.ask("proof", "during", since=START, until=lab.time).data["heard_s"]
    assert 205 <= heard <= 230


def test_what_a_scan_has_recorded(tmp_path):
    lab = make(tmp_path)
    lab.run(5)
    at = lab.time - 600
    kismet = {sim.ROUTER: {"verdict": "forged", "frames": 300, "compared": 200, "fitting": 20,
                           "odd": 180, "broadcast": 200, "weaker": -20, "one_row": True,
                           "signs": ["numbers", "strength", "everybody"], "first": at,
                           "last": at + 60},
              sim.NEIGHBOUR: {"verdict": "forged", "first": at, "last": at}, "x": 1,
              sim.LAMP: {"verdict": [], "first": "a"}}
    part(lab)._have_scan(("run-7", at + 90, {"kismet": kismet}), None)
    lab.run(5)
    (c,) = cases(lab)
    assert c["verdict"] == "attack" and not c["on"] and events(lab) == []
    assert any(f[0] == "Proof" and f[1].startswith("scan, ") for f in c["facts"])
    lab.ask("proof", "clear")
    lab.restart_engine()
    lab.run(3)
    part(lab)._have_scan(("run-7", at + 90, {"kismet": kismet}), None)
    lab.run(5)
    assert cases(lab) == []                            # the same record tells nothing twice


def test_the_newest_scan_is_read_by_itself(tmp_path, monkeypatch):
    lab = make(tmp_path)
    found = ("run-1", START - 3000, {"kismet": {sim.ROUTER: {
        "verdict": "own", "frames": 9, "first": START - 3600, "last": START - 3500}}})
    monkeypatch.setattr(record, "newest", lambda config, key: found)
    lab.run(10)
    assert list(part(lab).book.by_scan) == [sim.ROUTER]


# --------------------------------------------------------------------------- #
# clocks and files
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("step", [201.0, -3600.0])
def test_the_time_of_day_is_set(tmp_path, step):
    lab = make(tmp_path)
    kept = Kept(lab)
    lab.run(130)
    kept.strike(100)
    lab.run(70)
    before = cases(lab)[0]
    lab.set_clock(step)
    lab.run(5)
    (c,) = cases(lab)
    assert c["id"] == before["id"] and c["on"] and c["first"] <= c["last"]
    assert c["first"] - before["first"] == pytest.approx(step, abs=1)
    assert len(events(lab)) == 1


def test_what_was_stored_keeps_its_time_when_the_clock_is_corrected(tmp_path):
    """A Pi without a battery clock begins too early, and is put right minutes later."""
    lab = make(tmp_path)
    kept = Kept(lab)
    lab.run(130)
    kept.strike(70)
    lab.run(200)
    first = cases(lab)[0]["first"]
    lab.time -= 900
    kill(lab)
    lab.run(20)
    assert not cases(lab)[0]["on"]
    lab.set_clock(900)
    lab.run(70)
    assert cases(lab)[0]["first"] == pytest.approx(first, abs=2)


@pytest.mark.parametrize("junk", [
    b"", b"{", b"[]", b"5", b'{"v": 2, "incidents": [{"id": 1}]}',
    b'{"v": 1, "next": "x", "incidents": {"a": 1}, "habits": [1], "scan": [1]}',
    json.dumps({"v": 1, "next": -4, "habits": {sim.ROUTER: {"fits": 1e99, "gaps": {
        "x": 1, "5": "a", "\u0664": 3}}, "bad": 5}, "incidents": [
            5, {}, {"id": True, "kind": "gone"}, {"id": 1, "kind": ["gone"]},
            {"id": 2, "kind": "disconnect", "verdict": "attack", "level": "bad", "first": 9,
             "last": 3}, {"id": 3, "kind": "second", "verdict": "unclear", "level": "warn",
                          "first": 1e300, "last": 1e300, "source": "<b>"},
            {"id": 4, "kind": "disconnect", "verdict": "attack", "level": "bad", "signs": 5,
             "first": START - 99, "last": START - 90, "judged": {"odd": "x", "weaker": []},
             "checked": [1, "2", 3], "ssid": "<b>\u202e", "how": 5, "told": {}, "many": -1}]}
               ).encode()])
def test_a_damaged_file_is_an_empty_one(tmp_path, junk):
    lab = make(tmp_path)
    folder = files.folder(lab.config)
    folder.mkdir(parents=True)
    (folder / "proof.json").write_bytes(junk)
    lab.run(5)
    v = lab.view("proof")
    assert v["state"] == "ok" and len(v["incidents"]) <= 1
    json.dumps(v, allow_nan=False)


def test_no_strangers_address_reaches_the_card_and_names_stay_text(tmp_path):
    lab = make(tmp_path)
    evil = "<img src=x onerror=1>\u202e\x07'\";--"
    lab.home = replace(lab.home, names=frozenset({protocol.text(evil)}), points={
        sim.ROUTER: Point(sim.ROUTER, protocol.text(evil), 6)})
    kept = Kept(lab)
    kept.rows = lambda up: air.rings(
        air.router(up - 5, 5) + air.router(up - 5, 5, mac=sim.NEIGHBOUR)
        + air.forger(up - 1, 20, mac=sim.NEIGHBOUR) + air.forger(up - 1, 20), size=64)
    lab.run(30)
    for mac in (sim.NEIGHBOUR, sim.STRANGER, "FF:FF:FF:FF:FF:FF", "", "x", None, 5):
        say(lab, *({**air.alarm(k), "mac": mac, "ssid": s} for k in air.TYPES
                   for s in ("x", "Lab-WiFi (yours)", evil[:9], None, 7)))
    say(lab, {"t": "detection"}, {"t": "detection", "type": ["evil_twin"]},
        {"t": "detection", "type": "evil_twin", "mac": sim.TWIN, "ssid": evil, "evidence": 5},
        {"t": "detection", "type": "evil_twin", "mac": sim.ROUTER, "ssid": evil,
         "evidence": "by 99999999999999999999 BSSIDs"},
        {"t": "guard_proof", "id": 9, "of": 3, "part": 1, "frames": {"a": 1}},
        {"t": "guard_beacons", "aps": [{"b": sim.ROUTER, "tsf": "9" * 20, "at": -5}]})
    lab.run(60)
    part(lab)._store(lab.steady)
    raw = json.dumps(stored(lab))
    assert sim.TWIN in raw and all(m not in raw for m in (sim.STRANGER, sim.CAMERA))
    v = lab.view("proof")
    assert "onerror" not in json.dumps([v["headline"], [
        (c["title"], c["words"], c["when"], c["do"]) for c in v["incidents"]]])
    assert "\u202e" not in json.dumps(v, ensure_ascii=False)


def test_the_card_is_written_rarely(tmp_path):
    lab = make(tmp_path, two=True)
    Kept(lab)
    written = []
    real = files.write_json
    lab.run(60)
    part(lab).box.store = lambda name, value: written.append(name) or real(
        tmp_path / "x.json", value) or True
    lab.run(HOUR, 15)
    assert len(written) <= 2


# --------------------------------------------------------------------------- #
# a whole day
# --------------------------------------------------------------------------- #
def test_a_day_of_real_shape(tmp_path):
    """About 60,000 alarms, no attack: nothing to look at but what names nobody, and hardly any
    work. The part alone, a second at a time."""
    lab = make(tmp_path, addition=False, two=True)
    lab.run(5)
    p, now, mono = part(lab), lab.time, lab.steady
    alarms, count, views = list(air.day()), 0, 0
    last: Optional[dict] = None
    for second in range(1, 86401):
        lab.time, lab.steady = now + second, mono + second
        lab.engine.board.last = lab.steady
        while count < len(alarms) and alarms[count][0] <= second:
            p.frame(alarms[count][1], lab.time)
            count += 1
        p.tick(lab.time)
        if second % 5 == 0:
            v = {k: x for k, x in p.view(lab.time).items() if k != "at"}
            views, last = views + (v != last), v
    assert count > 55_000 and events(lab) == [] and last is not None
    assert 5000 < last["router"]["count"] < 40_000 and last["others"]["devices"] == 24
    assert ["Same name twice", "55k"] in last["router"]["facts"]
    assert all(c["level"] == "note" for c in last["incidents"]) and len(last["incidents"]) <= 20
    assert views < 1600 and len(files.dumps(last)) < 12_000


# --------------------------------------------------------------------------- #
# the pieces
# --------------------------------------------------------------------------- #
def test_the_sums_of_a_day_stay_small():
    ledger = Ledger()
    for n in range(300_000 // 60):
        ledger.add(sim.ROUTER, n * 60.0)
        ledger.add(f"00:00:5E:00:{n >> 8:02X}:{n & 255:02X}", n * 60.0)
    assert len(ledger._slots) == 144 and all(len(s) <= 41 for s in ledger._slots.values())
    ledger.add(sim.ROUTER, 5.0)                        # older than everything that is kept
    assert len(ledger._slots) == 144
    end = 299_940.0
    (router, *_rest) = ledger.rows(end - 3 * SLOT, end)
    assert router.source == sim.ROUTER and router.stretches in (3, 4)
    assert router.alarms == pytest.approx(3.5 * SLOT / 60, abs=6)


def test_the_boards_clock_is_known_by_the_earliest_line():
    clock = BoardClock()
    assert clock.start is None
    for mono, up, late in ((100, 10, 0), (105, 15, 4), (110, 20, .1)):
        clock.feed(mono + late, up * 1000)
    assert clock.start == 90
    for n in range(4000):                              # it runs slow: 5 s in a day
        clock.feed(200 + 60 * n + 60 * n * 6e-5, (110 + 60 * n) * 1000)
    assert clock.start == pytest.approx(90 + 60 * 4000 * 6e-5, abs=.1)
    clock.feed(5e5, 1000)                              # it has begun again
    assert clock.start == pytest.approx(5e5 - 1)


def test_what_a_clock_says():
    assert clock_says(0, 1000, .3, 1100) == SAME
    assert clock_says(0, 1000, 1050, 1100) == RESTARTED
    assert clock_says(0, 1000, 500, 1100) == OTHER


def test_a_passport_needs_a_minute_and_others_on_the_air():
    p = Passport(sim.ROUTER)
    for n in range(5):
        p.line(10.0 * n, 95, 98, others=90)
    assert p.usual_share() is None and [p.line(50 + 10 * n, 0, 98, others=90, linked=False)
                                        for n in range(5)] == [""] * 5
    p = Passport(sim.ROUTER)
    for n in range(8):
        p.line(10.0 * n, 95, 98, others=0)
    assert [p.line(80 + 10 * n, 0, 98, others=0, linked=False) for n in range(5)] == [""] * 5


def test_a_verdict_of_the_same_seconds_only():
    book = Book(lambda mac: "own" if mac == sim.ROUTER else "", lambda mac: False,
                lambda: {sim.OWN_NAME})
    book.alarm(air.alarm("kick", sim.ROUTER), 1000.0)
    own = deauth.Verdict(sim.ROUTER, "own", 32, 32, 32, one_row=True, first=940.0, last=950.0)
    book.proof({sim.ROUTER: own}, 1001.0)
    assert book.episodes[sim.ROUTER].checked is None
    book.proof({sim.ROUTER: replace(own, first=995.0, last=1000.5)}, 1001.0)
    assert book.episodes[sim.ROUTER].verdict == "own"
    stranger = deauth.Verdict(sim.NEIGHBOUR, "forged", 32, 32, 0, odd=32, signs=["numbers"])
    book.proof({sim.NEIGHBOUR: stranger}, 1001.0)
    assert book.cases == []
