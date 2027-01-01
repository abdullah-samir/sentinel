# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which lines the movement radar watches: the three rings, single ones, and what became of the
others: not asked, in no answer, but known. The place is invented (``simworlds.py``); that the
rings lie well in a real home is not proven here."""
import json
import math
from dataclasses import replace

import pytest

from core.radio import motion_words as words
from core.radio.motion_lines import FIRM_S, LEAVE_S
from core.radio.motion_watch import EVERY, Choice, Watch
from tests.radio.helpers import Lab, sim
from tests.radio.simplace import Person
from tests.radio.simsignals import answer, invented, line
from tests.radio.simworlds import people, put_all, truth, world
from tests.radio.test_motion_signals import physics

OTHER_ROUTER = "00:00:5E:00:53:F1"


def begun(root, name="flat", seconds=20, says=invented, **more) -> Lab:
    lab = world(root, name, **more)
    lab.signals.says = says
    assert lab.ask("motion", "on").ok
    return lab.run(seconds)


@pytest.fixture
def lab(tmp_path) -> Lab:
    return begun(tmp_path)


def view(lab) -> dict:
    return lab.view("motion")


def lines(lab) -> dict:
    return lab.engine.parts["motion"].run.lines.all


def watched(lab) -> set:
    return {p["key"] for p in view(lab)["map"]["points"] if p["watched"]}


def ring(lab, *rings) -> set:
    return {k for k, x in lines(lab).items() if x.ring in rings}


def asked(lab) -> set:
    """Who gets pings."""
    return {k for k, _, rate in lab.engine.parts["motion"].asker.wishes if rate}


def choose(lab, seconds=1.5, **args):
    said = lab.ask("motion", "watch", **args)
    assert said.ok, said.words
    lab.run(seconds)
    return said


def at_device(lab, key, moving=True) -> None:
    """Somebody walks up and down half way to this device, or nobody does."""
    x = lines(lab)[key]
    mac = next(m for m in lab.air.radios if m.lower() == x.ident)
    dx, dy = lab.air.place.spots[mac]
    lab.air.place.people = [Person([(.5 * dx, .5 * dy), (.6 * dx, .6 * dy)])] if moving else []
    lab.air.moving = moving


def nothing_of(lab, out: set) -> None:
    """Nothing is said of these, and nobody asks them."""
    p, v = lab.watch("motion", .5)[-1], view(lab)
    order = [q["key"] for q in v["map"]["points"]]
    assert not asked(lab) & out and not set(p["chain"] or ()) & out and not set(p["asks"]) & out
    assert not {x["key"] for x in v["lines"]} & out
    assert all(row is None for k, row in zip(order, p["waves"]["rows"][0]) if k in out)
    assert not any(q["used"] for q in v["map"]["points"] if q["key"] in out)


# --- the rings ---------------------------------------------------------------------------------
def test_a_ring_that_is_switched_off_is_out_at_once_and_comes_back_as_it_was(lab):
    near, others = ring(lab, 1), ring(lab, 2, 3)
    assert near and others and watched(lab) == near | others == asked(lab)
    assert view(lab)["watch"]["say"] == f"Watching all {len(lines(lab))} devices"
    known = {k: lines(lab)[k].fit for k in others}
    said = choose(lab, rings=[1])
    assert said.words == f"Watching {len(near)} of {len(near | others)} devices."
    assert watched(lab) == near == asked(lab), "and the router, when it lies in another ring"
    nothing_of(lab, others)
    assert lab.signals.out == others and others <= set(lab.signals.told), "their waves stay known"
    v = view(lab)
    assert v["headline"].startswith("Quiet on ") and v["headline"].endswith(" you watch")
    choose(lab, 3, rings=[1, 2, 3], only=[])
    assert watched(lab) == near | others == asked(lab) and lab.signals.out == set()
    assert all(lines(lab)[k].fit is known[k] for k in others), "nothing begins anew"
    assert view(lab)["headline"] == "Quiet now"


def test_what_moves_at_a_line_that_nobody_watches_is_no_movement(lab):
    put_all(lab)
    a, b = sorted(k for k in lines(lab) if k != "router")[:2]
    far = sorted(ring(lab, 2, 3) - {"router", a, b})[-1]
    at_device(lab, far)
    lab.run(6)
    before = lab.watch("motion", .5)[-1]
    assert before["now"] == "moving" and before["clouds"] and before["moved"] <= 1
    choose(lab, .5, only=[a, b])
    p = lab.watch("motion", .25)[-1]
    assert p["now"] != "moving" and p["clouds"] == [] and p["moved"] is None, "at once"
    lab.run(5)
    v = view(lab)
    assert v["now"] == "still" and v["headline"] == "Quiet on the 2 devices you watch"
    assert v["where"] == "" and v["least"] == 0 and v["watch"]["say"].startswith("Watching 2 of ")
    nothing_of(lab, set(lines(lab)) - {a, b})
    at_device(lab, a)
    lab.run(5)
    v = view(lab)
    assert v["now"] == "moving" and lines(lab)[a].name in v["where"]


def test_the_last_minute_is_that_of_the_lines_that_count(lab):
    a = sorted(k for k in lines(lab) if k != "router")[0]
    where = truth(lab)
    b = max(where, key=lambda k: math.dist(where[k], where[a]))
    at_device(lab, a)
    lab.run(8)
    assert view(lab)["now"] == "moving"
    choose(lab, .25, only=[a])
    p = lab.watch("motion", .25)[-1]
    assert p["now"] == "moving" and max(x or 0 for x in p["series"]) > .4, "nobody has to wait"
    choose(lab, .25, only=[b])
    p = lab.watch("motion", .25)[-1]
    assert p["now"] == "still" and max(x or 0 for x in p["series"][-6:]) <= .4


def test_a_device_at_the_edge_of_a_ring_does_not_come_and_go(lab):
    choose(lab, rings=[1])
    key = sorted(watched(lab) - {"router"})[0]
    x, seen = lines(lab)[key], set()
    for i in range(6):                                     # to and fro, some seconds each
        for _ in range(FIRM_S - 4):
            x.ring = 2 - i % 2
            x._settle()
        seen.add(x.lies)
    assert seen == {1}
    for _ in range(FIRM_S):
        x.ring = 2
        x._settle()
    assert x.lies == 2


def test_who_is_not_heard_strongly_enough_to_have_a_ring_waits(tmp_path):
    lab = world(tmp_path, "flat")
    for mac, r in lab.air.radios.items():
        r.rate = r.rate if mac == sim.ROUTER else 0.0      # they speak only when they are asked
    lab.ask("motion", "on")
    lab.ask("motion", "watch", rings=[1])
    assert view(lab)["watch"]["none"] == "", "it only begins"
    lab.run(2)
    assert all(x.lies == 1 for x in lines(lab).values() if x.watched)
    gently = [rate for k, _, rate in lab.engine.parts["motion"].asker.wishes if k != "router"]
    assert len(gently) == 10 and set(gently) == {1.0}, "one a second, until its strength is known"
    lab.run(25)
    assert watched(lab) == ring(lab, 1) != set() and len(lines(lab)) == 11


def test_a_phone_that_is_carried_away_leaves_the_near_ring_and_comes_back(tmp_path):
    lab = begun(tmp_path, phones=1)
    phone = next(m for m in lab.air.radios if m.startswith("02:00:00:00:55"))
    key = next(k for k, x in lines(lab).items() if x.kind == "phone")
    lab.air.radios[phone].rssi = -48
    lab.run(25)
    choose(lab, rings=[1])
    assert key in watched(lab)
    lab.air.radios[phone].rssi = -80
    lab.run(8)
    assert key in watched(lab), "not for a moment's weakness"
    lab.run(20)
    assert key not in watched(lab) and key not in asked(lab)
    lab.air.radios[phone].rssi = -48
    lab.run(40)
    assert key in watched(lab)


# --- single lines -------------------------------------------------------------------------------
def test_single_lines_beat_the_rings_and_who_was_left_out_by_hand_stays_out(lab):
    a, b, c = sorted(k for k in lines(lab) if k != "router")[:3]
    choose(lab, rings=[])
    choose(lab, only=[a, b, c, "nobody", 7])
    assert watched(lab) == {a, b, c} and view(lab)["watch"]["chosen"] == 3
    lab.ask("motion", "device", key=b, on=False)
    lab.run(1)
    assert watched(lab) == {a, c} and view(lab)["watch"]["hand"] == 1
    choose(lab, only=[a, b])
    assert watched(lab) == {a}
    said = choose(lab, rings=[1, 2, 3], only=[])
    assert b not in watched(lab) and said.words.endswith(" 1 is left out by hand.")
    choose(lab, hand=[])
    assert watched(lab) == set(lines(lab))


def test_a_new_device_is_out_while_others_are_chosen_and_by_its_ring_else(lab):
    a = sorted(k for k in lines(lab) if k != "router")[0]
    choose(lab, only=[a])
    new = "00:00:5E:00:54:F0"
    lab.air.place.spots[new] = (1.0, 1.0)
    lab.air.radios[new] = sim.Radio(new, -48, bssid=sim.ROUTER, rate=3.0)
    lab.run(15)
    key = next(k for k, x in lines(lab).items() if x.ident == new.lower())
    assert watched(lab) == {a} and key not in asked(lab)
    choose(lab, only=[], rings=[2, 3])
    assert key not in watched(lab)
    choose(lab, rings=[1])
    assert key in watched(lab)


def test_who_was_chosen_and_is_not_heard_any_more_is_told_and_counts_when_he_is_back(lab):
    a = sorted(k for k in lines(lab) if k != "router")[0]
    ident, mac = lines(lab)[a].ident, next(
        m for m in lab.air.radios if m.lower() == lines(lab)[a].ident)
    choose(lab, only=[a])
    lab.air.radios[mac].on = False
    lab.board.numbers.pop(mac)                             # the board forgets him, too
    lab.run(LEAVE_S + 30, step=1)
    v = view(lab)
    assert v["headline"] == "No line is left" and v["why"] == words.NOT_HEARD and not watched(lab)
    lab.air.radios[mac].on = True
    lab.run(20)
    assert {lines(lab)[k].ident for k in watched(lab)} == {ident}
    assert view(lab)["headline"] == "Quiet on the device you watch"


def test_nothing_left_is_never_called_quiet(lab):
    said = choose(lab, 5, rings=[])
    v, p = view(lab), lab.watch("motion", .5)[-1]
    assert said.words == "No line is left. Choose at least one."
    assert (v["headline"], v["why"], v["state"]) == ("No line is left", "Choose at least one.",
                                                     "waiting")
    assert not asked(lab) and p["now"] in ("begins", "unsure") and p["clouds"] == []
    assert v["least"] is None and p["shape"] is None and v["watch"]["say"].startswith("Watching 0 of")
    people(lab, 1)
    lab.run(12)
    assert view(lab)["headline"] == "No line is left"


def test_a_phone_alone_is_no_line(tmp_path):
    lab = begun(tmp_path, phones=1)
    choose(lab, only=[next(k for k, x in lines(lab).items() if x.kind == "phone")])
    assert view(lab)["headline"] == "No line is left" and view(lab)["why"] == words.ONLY_PHONES


def test_a_light_can_be_chosen_and_left_out_but_only_until_the_radar_begins_anew(tmp_path):
    lab = begun(tmp_path, "strangers")
    a, b = sorted(k for k, x in lines(lab).items() if x.kind == "light")[:2]
    lab.ask("motion", "device", key=a, on=False)
    choose(lab, only=[b])
    assert watched(lab) == {b} and view(lab)["watch"]["hand"] == 1
    choose(lab, only=[], hand=[])
    assert watched(lab) == set(lines(lab)) and view(lab)["watch"]["hand"] == 0
    choose(lab, only=[b])
    assert lab.ask("motion", "anew").ok
    lab.run(15)
    assert view(lab)["watch"]["every"] and watched(lab) == set(lines(lab)), "another one has its number"


# --- kept -----------------------------------------------------------------------------------------
def test_the_choice_is_kept_over_a_restart_but_not_the_lights_of_strangers(tmp_path):
    lab = begun(tmp_path)
    a, b, c = sorted(k for k in lines(lab) if k != "router")[:3]
    light = lab.engine.parts["motion"].run.lines._new("n", "n9", lab.steady)
    light.kind, light.ident = "light", light.key
    kept = {lines(lab)[k].ident for k in (a, b)}
    choose(lab, only=[a, b, light.key])
    lab.ask("motion", "device", key=c, on=False)
    left_out = lines(lab)[c].ident
    path = tmp_path / "data" / "state" / "radio" / "motion-watch.json"
    stored = json.loads(path.read_text())["nets"]
    assert list(stored) == [sim.ROUTER] and set(stored[sim.ROUTER]["chosen"]) == kept
    again = begun(tmp_path)                                # another engine, the same folder
    assert {lines(again)[k].ident for k in watched(again)} == kept
    choose(again, rings=[1, 2, 3], only=[])
    assert left_out not in {lines(again)[k].ident for k in watched(again)}


def test_another_network_has_its_own_choice(lab):
    a = sorted(k for k in lines(lab) if k != "router")[0]
    choose(lab, only=[a])
    home = lab.home

    def go(there):
        lab.home, lab.engine._due["facts"] = there, 0
        lab.run(3)
    go(replace(home, router=("192.0.2.1", OTHER_ROUTER), link=replace(home.link, bssid=OTHER_ROUTER)))
    assert view(lab)["watch"]["every"] and watched(lab) == set(lines(lab))
    choose(lab, rings=[1, 2])
    go(replace(home, router=("", ""), link=None))          # no Wi-Fi for a moment: nothing changes
    assert view(lab)["watch"]["rings"] == [1, 2]
    go(home)
    assert view(lab)["watch"]["only"] and watched(lab) == {a}


@pytest.mark.parametrize("stored", [None, [], {"nets": []}, {"nets": {"x": 1, "y": {"rings": "12"}}}, {
    "nets": {"y": {"rings": [1, 9], "only": True, "chosen": [1, "", "n3", "a" * 99], "off": "z"}}}])
def test_an_odd_file_is_as_if_nobody_had_chosen(stored):
    w = Watch(stored)
    w.enter("y")
    assert w.now.every and not w.now.chosen and not w.now.off
    assert json.dumps(w.written())


def test_no_more_than_a_dozen_networks_are_remembered():
    w = Watch()
    for i in range(20):
        w.enter(f"net {i}")
        w.now.rings = frozenset((1,))
        stored = w.written()
    assert list(stored["nets"]) == [f"net {i}" for i in range(8, 20)]
    w = Watch(json.loads(json.dumps(stored)))
    w.enter("net 9")
    assert w.now.rings == {1}


# --- odd wishes, and the panel's row -----------------------------------------------------------------
@pytest.mark.parametrize("args", [
    {}, {"rings": "123"}, {"rings": [0]}, {"rings": [4]}, {"rings": [True]}, {"rings": [1.0]},
    {"rings": [[1]]}, {"rings": [1] * 9}, {"rings": {"1": 1}}, {"only": "d1"}, {"only": ["nobody"]},
    {"only": [None, 3, {}]}, {"only": ["d1"] * 999}, {"hand": ["d1"]}, {"hand": 1}, {"next": 1},
    {"rings": [1], "only": ["<img src=x>"]}, {"rings": [1], "hand": True}])
def test_an_odd_wish_changes_nothing(lab, args):
    before = view(lab)["watch"]
    said = lab.ask("motion", "watch", **args)
    assert not said.ok and said.words in (words.NO_CHOICE, words.NOT_NOW)
    assert "<" not in said.words and view(lab)["watch"] == before


def test_it_can_be_chosen_only_while_it_is_on_but_also_during_a_scan(lab):
    lab.scan = {"id": "run-2"}
    lab.run(2)
    choose(lab, rings=[1])
    assert view(lab)["now"] == "paused" and view(lab)["watch"]["rings"] == [1]
    lab.scan = None
    lab.run(8)
    assert watched(lab) == ring(lab, 1) and view(lab)["headline"].startswith("Quiet on ")
    lab.ask("motion", "off")
    assert not lab.ask("motion", "watch", rings=[1]).ok and view(lab)["watch"] is None


def test_the_panels_row_goes_round(lab):
    a = sorted(k for k in lines(lab) if k != "router")[0]

    def steps(n):
        out = []
        for _ in range(n):
            choose(lab, .25, next=True)
            w = view(lab)["watch"]
            out.append("chosen" if w["only"] else "".join(map(str, w["rings"])))
        return out
    assert steps(4) == ["1", "12", "123", "1"]
    choose(lab, only=[a])
    assert steps(5) == ["123", "1", "12", "chosen", "123"]
    choose(lab, rings=[3])
    assert steps(1) == ["123"], "from anything else back to all"


def test_rules_without_a_radar():
    x = line_(ident="aa", ring=1, lies=1)
    assert Choice().takes(x) and not Choice(frozenset((2, 3))).takes(x)
    assert not Choice(EVERY, True, ("bb",)).takes(x) and Choice(frozenset(), True, ("aa",)).takes(x)
    young = line_(ident="aa")                              # nobody knows how strong it is
    assert Choice().takes(young) is True and Choice(frozenset((1, 2))).takes(young) is None
    assert Choice(frozenset()).takes(young) is False


def line_(**more):
    from core.radio.motion_lines import Line
    x = Line("d1", more.pop("ident"), 0.0)
    for name, value in more.items():
        setattr(x, name, value)
    return x


# --- the signal chain ------------------------------------------------------------------------------------
def test_an_answer_from_before_the_choice_says_nothing_of_the_others(lab):
    keys = sorted(lines(lab))
    a, b = [k for k in keys if k != "router"][:2]
    calm = {k: line() for k in keys}
    lab.signals.says = answer({**calm, b: line(90, .99, speed="walk")}, still=[(15.0, b), (12.0, a)],
                              least=3, ask=[(b, 90)])     # it goes on like that, whatever is chosen
    lab.run(75)
    assert view(lab)["now"] == "moving" and len(view(lab)["still"]) == 2
    before = len(lab.board.commands)
    choose(lab, .5, only=[a])
    p, v = lab.watch("motion", .25)[-1], view(lab)
    assert [s["key"] for s in p["still"]] == [a] and p["speed"] is None and p["asks"] == {}
    assert set(p["chain"]) == {a} and v["now"] != "moving" and v["least"] in (None, 1)
    assert set(p["prints"]) == set(keys), "how they look when nothing moves is no news of them"
    assert not [c for c in lab.board.commands[before:] if "beam" in c]


def test_the_real_arithmetic_keeps_knowing_who_is_not_watched(tmp_path):
    """Nobody else gets his waves, and he need not be learned again."""
    lab = physics(tmp_path, nameless=True)
    lab.run(75)
    all_ = lab.watch("motion", .5)[-1]["chain"]
    keys = sorted(k for k in all_ if k != "router")
    assert len(keys) == 2
    choose(lab, 30, only=keys[:1])
    p = lab.watch("motion", .5)[-1]
    assert set(p["chain"]) == set(keys[:1]) and set(keys) <= set(p["prints"])
    assert not [x for x in lines(lab).values() if x.by_look], "his waves are still his"
    choose(lab, 3, only=[])
    said = lab.signals.answer()["lines"]
    assert set(keys) <= set(said) and said[keys[1]]["learned"] >= .9


# --- the examples of "Teach" ---------------------------------------------------------------------------------
def test_examples_of_other_lines_say_nothing_and_are_not_mixed(lab):
    part = lab.engine.parts["motion"]
    a = sorted(k for k in lines(lab) if k != "router")[0]
    part.teacher.schools["people"].rounds[0][0] = [[0.0] * 4]
    part.teacher.here = True
    assert part.teacher.taught and part._knows()
    choose(lab, only=[a])
    assert not part._knows()
    said = lab.ask("motion", "teach", what="people", n=1)
    assert not said.ok and said.words == words.OTHER_LINES
    choose(lab, only=[])
    assert part._knows() and lab.ask("motion", "teach", what="people", n=1).ok
    lab.run(2)
    assert view(lab)["teach"]["step"] == "walk"
    choose(lab, rings=[1])
    assert view(lab)["teach"]["step"] == "choose", "a lesson with half of the lines is none"


def test_who_has_left_out_all_others_is_not_told_that_only_the_router_is_heard(tmp_path):
    lab = world(tmp_path, "flat")
    lab.ask("motion", "on")
    lab.run(70)
    for p in lab.view("motion")["map"]["points"]:
        if p["kind"] != "router":
            assert lab.ask("motion", "device", key=p["key"], on=False).ok
    lab.run(5)
    assert "Only the router is heard" not in lab.view("motion")["hint"]
