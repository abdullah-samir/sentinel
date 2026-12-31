# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the radar makes of the signal chain: movement at once, a breath, a fan, how many at least, where
more waves are asked for, "Test it". Most answers of the chain are written down here; the last tests
have the real arithmetic on waves made by physics. None of it has met a real room."""
import json
import math
import time
from dataclasses import replace

import pytest

from core.radio import motion_words as words, protocol, settings
from core.radio.motion_lines import EDGE
from core.radio.motion_rooms import Level
from core.radio.motion_test import BEFORE, PIECE, PIECES, STEPS, Said, Trial
from core.radio.part_motion import MotionPart
from core.radio.signals.worker import Worker
from tests.radio import simwaves
from tests.radio.helpers import Lab, sim
from tests.radio.simplace import Person
from tests.radio.simsignals import answer, invented, line, real
from tests.radio.simworlds import people, put_all, world

CALM = {k: line() for k in ("router", "d1", "d2", "d3")}


def lab_(root, **more) -> Lab:
    lab = Lab(root, MotionPart, addition=True, **more)
    lab.board._listen = lambda passed: None
    lab.run(8)
    assert lab.ask("motion", "on").ok
    return lab


@pytest.fixture
def lab(tmp_path) -> Lab:
    lab = lab_(tmp_path)
    lab.signals.says = answer(CALM)
    return lab.run(75)


def view(lab):
    return lab.view("motion")


def pulse(lab, seconds=.5):
    return lab.watch("motion", seconds)[-1]


def restless(key="d1", move=80, **more):
    return answer({**CALM, key: line(move, .99, **more)})


# --- the process ------------------------------------------------------------------------------
def test_it_runs_as_long_as_the_radar_and_gets_the_waves_of_all_who_stand_somewhere(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True).run(8)
    lab.board._listen = lambda passed: None
    assert lab.signals.state == "off" and lab.signals.begun == 0
    lab.ask("motion", "on")
    lab.run(20)
    assert lab.signals.state == "on" and "guard quick" in lab.board.commands, "nobody looks at it"
    phones = {p["key"] for p in view(lab)["map"]["points"] if p["kind"] == "phone"}
    told = set(lab.signals.told)
    assert phones and "router" in told and not told & phones, "a phone changes its own waves"
    rows = lab.signals.rows
    assert {r.line for r in rows} <= told and len({r.line for r in rows}) > 2
    late = lab.board.uptime / 1000 - max(r.t for r in rows)
    assert all(len(r.iq) == 104 for r in rows) and 0 <= late < 1, "the board's own clock"
    lab.ask("motion", "off")
    assert lab.signals.state == "off"
    lab.ask("motion", "on")
    lab.run(5)
    lab.ask("motion", "anew")
    lab.run(1)
    assert lab.signals.begun == 3 and lab.signals.state == "on", "a new place is learned anew"
    lab.board.restart()
    lab.run(60)
    assert view(lab)["now"] != "off" and lab.signals.state != "off"     # both go on by themselves
    lab.ask("motion", "off")
    lab.run(5)
    assert view(lab)["now"] == "off" and lab.signals.state == "off"


def test_the_real_process_begins_and_ends_with_the_radar(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True).run(8)
    lab.board._listen = lambda passed: None
    signals = lab.engine.parts["motion"].signals
    worker = signals.worker = Worker()                     # its clock is the real one
    lab.ask("motion", "on")
    lab.run(1)
    process, end = worker._proc, time.monotonic() + 60
    while not signals.said and time.monotonic() < end:
        lab.run(.25)
        time.sleep(.05)
    assert set(signals.said["lines"]) <= set(signals._who) and signals.said["lines"]
    lab.ask("motion", "off")
    while worker._old is not None and time.monotonic() < end + 20:
        lab.run(.25)
        time.sleep(.05)
    assert worker._old is None and process.returncode == 0, "it ended by itself, and nothing is left"


@pytest.mark.parametrize("state", ["cannot", "waits"])
def test_without_it_everything_is_as_before(tmp_path, state):
    lab = lab_(tmp_path)
    lab.signals.turn = lambda: setattr(lab.signals, "state", state)
    lab.run(75)
    v = view(lab)
    assert v["now"] == "still" and v["fitted"] and v["signals"]["state"] == state
    assert v["signals"]["say"] == words.SIGNALS[state] and v["still"] == [] and v["still_say"] == ""
    lab.air.scene("movement")
    lab.run(5)
    v = view(lab)
    assert v["now"] == "moving" and v["least"] == 1 and v["speed"] is None
    assert pulse(lab)["chain"] is None


def test_an_older_addition_without_raw_waves_is_no_trouble(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True)
    lab.board.everybody = False
    lab.board._listen = lambda passed: None
    lab.run(8)
    lab.ask("motion", "on")
    lab.signals.says = restless()
    lab.run(75)
    v = view(lab)
    assert v["now"] == "still" and v["signals"]["state"] == "none" and v["signals"]["say"] == ""


def test_while_it_learns_it_says_what_it_can_do_and_what_comes_when(tmp_path):
    lab = lab_(tmp_path)
    lab.signals.says = answer(CALM)
    lab.run(30)
    s = view(lab)["signals"]
    assert s["state"] == "learns" and 25 < s["breath_in"] < 50
    assert s["say"] == words.signals("learns", s["breath_in"])
    assert s["say"].endswith(f'minute: {s["breath_in"]} s more.')
    assert words.signals("learns", 0).endswith("a calm minute."), "no zero seconds"
    lab.run(50)
    s = view(lab)["signals"]
    assert s == {"state": "on", "breath_in": None, "learned": 100, "say": ""}
    assert view(lab)["still_say"] == words.NO_BREATH, "never that nobody is there"


# --- movement ------------------------------------------------------------------------------------
def test_a_movement_that_it_is_sure_of_is_shown_at_once(lab):
    assert view(lab)["now"] == "still"
    lab.signals.says = restless(speed="walk")
    p = pulse(lab, 1)
    assert p["now"] == "moving" and p["speed"] == "walk" and p["clouds"]
    lab.run(2)
    v = view(lab)
    assert v["least"] == 1 and v["many"] == "At least 1: one moves (walking)" and v["speed"] == "walk"
    d1 = [q["key"] for q in v["map"]["points"]].index("d1")
    assert pulse(lab)["waves"]["rows"][0][d1] > EDGE
    lab.signals.says = answer(CALM)
    lab.run(8)
    assert view(lab)["now"] == "still" and view(lab)["speed"] is None


def test_where_it_knows_a_line_the_boards_score_says_nothing_against_it(lab):
    """A fan moves the waves of its line all the time, and that is no movement."""
    x = lab.engine.parts["motion"].run.lines.all["d1"]
    lab.signals.says = answer({**CALM, "d1": line(machine=True)})
    lab.air.scene("walk_near", next(m for m in lab.air.radios if m.lower() == x.ident.lower()
                                    or any(d.key == x.ident and d.mac == m
                                           for d in lab.known.devices)))
    lab.run(6)
    assert x._score > EDGE > x.share, "the board alone would call it restless"
    v = view(lab)
    assert v["turning"] == ["d1"] and "perhaps a fan" in v["turning_say"] \
        and "does not count" in v["turning_say"]
    assert all(c["heat"] < 1 for c in pulse(lab)["clouds"])


def test_a_line_that_gets_few_waves_counts_by_whichever_sees_more(lab):
    lab.signals.says = answer({**CALM, "d1": line(rate=4.0), "d2": line(70, .99, rate=4.0)})
    lab.run(2)
    all_ = lab.engine.parts["motion"].run.lines.all
    assert all_["d1"].share == all_["d1"]._score and all_["d2"].share > EDGE


# --- who keeps still --------------------------------------------------------------------------------
def test_somebody_who_keeps_still_is_told_with_his_line_and_never_written_down(lab):
    lab.signals.says = answer(CALM, still=[(14.6, "d2")])
    lab.run(3)
    v, p = view(lab), pulse(lab)
    near = v["still"][0]["near"]
    assert v["still"] == [{"key": "d2", "keys": ["d2"], "rate": 15, "near": near}] and near
    assert v["still_say"] == f"Somebody keeps still near the line to {near}, about 15 breaths a minute."
    assert v["now"] == "still" and v["least"] == 1 and v["many"] == "At least 1: one keeps still"
    assert p["still"][0]["rate"] == 14.6 and len(p["still"][0]["swing"]) == 80
    swing = json.dumps(p["still"][0]["swing"])[1:60]
    files = [f for f in lab.config.root.rglob("*") if f.is_file() and f.name != "pulse.json"]
    assert not any(swing in f.read_text("utf-8", "replace") for f in files)
    lab.scan = {"run_id": "x", "workflow": "quick_recon"}
    lab.run(3)
    v = view(lab)
    assert v["now"] == "paused" and v["still"] == [] and v["still_say"] == ""


def test_one_who_moves_and_one_who_keeps_still_are_two(lab):
    lab.signals.says = {**restless("d3", speed="walk"), "least": 2, "why": "move+still",
                        "still": answer(CALM, still=[(12, "d2")])["still"]}
    lab.run(3)
    v = view(lab)
    assert v["least"] == 2 and v["many"] == "At least 2: one moves (walking), one keeps still"


def test_a_breath_beside_a_movement_is_not_a_second_person_by_itself(lab):
    lab.signals.says = {**restless("d3"), "still": answer(CALM, still=[(12, "d2")])["still"]}
    lab.run(3)
    assert view(lab)["least"] == 1 and view(lab)["many"] == "At least 1: one moves"


def test_two_who_keep_still(lab):
    lab.signals.says = answer(CALM, still=[(12, "d2"), (18, "d1")])
    lab.run(3)
    assert view(lab)["many"] == "At least 2: 2 keep still" and len(view(lab)["still"]) == 2


# --- more waves where something goes on ---------------------------------------------------------------
def test_the_lines_that_it_wants_get_more_pings_and_a_beam(lab):
    before = {k: rate for k, _, rate in lab.engine.parts["motion"].asker.wishes}
    lab.board.commands.clear()
    lab.signals.says = {**restless("d1"), "ask": [{"line": "d1", "rate": 90}, {"line": "d2", "rate": 30}]}
    lab.run(12)
    after = {k: rate for k, _, rate in lab.engine.parts["motion"].asker.wishes}
    number = lab.engine.parts["motion"].run.lines.all["d1"].number
    beams = [c for c in lab.board.commands if c.startswith("guard beam")]
    assert beams[0] == f"guard beam {number}" and 2 <= len(beams) <= 4
    assert after["d1"] > 2 * before["d1"] and sum(after.values()) <= 201
    assert all(r >= 4 for k, r in after.items() if not k.startswith("p"))
    assert pulse(lab)["asks"] == {"d1": 90, "d2": 30}


def shifted(now=-20.0, usual=-25.0, **more):
    """A line of an answer that also tells its shift."""
    return line(80, .99, shift={"now": now, "floor": -40.0, "usual": usual, "spread": 4.0,
                                "loud": -18.0}, **more)


def test_the_chain_is_asked_for_the_shifts_and_learns_only_while_it_listens(lab):
    assert lab.signals.wanted == {"shift", "learns"}
    signals, lines = lab.engine.parts["motion"].signals, lab.engine.parts["motion"].run.lines
    signals.turn(lines, lab.steady, True, learns=False)            # the air is disturbed
    assert lab.signals.wanted == {"shift"}
    signals.turn(lines, lab.steady, False)                         # somebody turns round with it
    assert lab.signals.wanted == {"shift"}


def test_the_levels_are_those_of_everybody_who_stands_somewhere_and_counts(lab):
    part = lab.engine.parts["motion"]
    assert part.signals.levels(part.run.lines.all) == {} == part.signals.shifts()
    assert part.signals.doubt == {"now": False, "on": False, "loud": 0}
    lab.signals.says = {**answer({"router": shifted(), "d1": shifted(-30.0, None),
                                  "d2": shifted(machine=True), "d3": line(),
                                  "d99": shifted()}), "doubt": {"now": True, "on": False, "loud": 7}}
    lab.run(1)
    lines = part.run.lines.all
    got = part.signals.levels(lines)
    assert set(got) == {lines["router"].ident, lines["d1"].ident}
    assert got[lines["router"].ident] == Level(-20.0, -40.0, -25.0, 4.0)
    assert got[lines["d1"].ident].usual is None and part.signals.doubt["loud"] == 7
    assert set(part.signals.shifts()) == {"router", "d1", "d2", "d99"}
    lines["d1"].kind = "phone"                                     # it is carried
    assert set(part.signals.levels(lines)) == {lines["router"].ident}
    lines["d1"].kind, lines["d1"].band = "fixed", "5"              # there it has another pattern
    assert set(part.signals.levels(lines)) == {lines["router"].ident, f"5 {lines['d1'].ident}"}


def test_who_is_to_be_left_alone_gets_no_ping_however_much_it_is_wanted(lab):
    part = lab.engine.parts["motion"]
    x = part.run.lines.all["d1"]
    assert x.ip
    settings.save(lab.config, leave_alone=[x.ip])
    lab.signals.says = {**restless("d1"), "ask": [{"line": "d1", "rate": 90}]}
    lab.run(15)
    assert "d1" not in [k for k, _, _ in part.asker.wishes]


# --- how it calculates -----------------------------------------------------------------------------------
def test_the_inside_of_a_line_comes_only_while_somebody_asks(lab):
    lab.signals.says = lambda lab: {**answer(CALM), **(
        {"inside": {"line": lab.signals.asked}} if lab.signals.asked else {})}
    assert pulse(lab)["inside"] is None
    assert lab.ask("motion", "inside", key="d1").ok and not lab.ask("motion", "inside", key="x").ok
    assert pulse(lab, 1)["inside"] == {"line": "d1"} and lab.signals.asked == "d1"
    lab.run(12)
    assert lab.signals.asked == "" and pulse(lab)["inside"] is None


# --- "Test it" --------------------------------------------------------------------------------------------
def test_a_step_counts_ten_pieces_after_the_time_to_get_there():
    trial = Trial()
    assert trial.begin("walk", 100.0) and not trial.begin("fly", 100.0)
    ends = []
    for i in range(BEFORE["walk"] + PIECE * PIECES + 5):
        moves = i % 10 != 0                                # one second in ten it is missed
        ends.append(trial.second(Said(moves, 0, int(moves)), 100.0 + i))
    assert ends.index(True) == BEFORE["walk"] + PIECE * PIECES - 1 and ends.count(True) == 1
    assert trial.results == {"walk": (10, 10)} and trial.total == (10, 10)
    assert trial.next == "alone" and words.test(trial) == "Right in 10 of 10 while somebody walked."


def test_a_single_wrong_second_spoils_a_piece_where_nobody_is():
    trial = Trial()
    trial.begin("alone", 0.0)
    for i in range(200):
        trial.second(Said(i in (40, 50, 51), 0, 0), float(i))
    assert trial.results == {"alone": (8, 10)}


def test_it_leads_through_the_steps_and_tells_how_often_it_was_right(lab):
    assert view(lab)["test"] is None
    for n, (what, says) in enumerate((
            ("alone", answer(CALM)), ("still", answer(CALM, still=[(15, "d1")])),
            ("walk", restless()), ("two", {**restless(), "least": 2, "why": "move+still"}))):
        said = lab.ask("motion", "test")
        assert said.ok and said.words == words.TEST[what]
        lab.run(2)
        t = view(lab)["test"]
        assert t["step"] == "ready" and t["what"] == what and len(t["done"]) == n
        assert pulse(lab)["test"]["of"] == BEFORE[what]
        lab.signals.says = says
        lab.run(BEFORE[what])
        assert view(lab)["test"]["step"] == "run" and pulse(lab)["test"]["of"] == 60
        lab.run(60)
    t = view(lab)["test"]
    assert t["step"] == "choose" and [d[0] for d in t["done"]] == list(STEPS)
    assert t["total"][1] == 40 and t["total"][0] >= 39 and t["next"] == "alone"
    assert t["say"].startswith("Right in 10 of 10 in the empty room, in 10 of 10 while somebody kept")
    lab.ask("motion", "anew")
    lab.run(2)
    assert view(lab)["test"]["total"] == t["total"], "it is the same place, and the results belong to it"
    lab.ask("motion", "test", what="walk")
    assert lab.ask("motion", "test_forget").ok
    lab.run(1)
    assert view(lab)["test"] is None


def test_it_can_be_stopped_and_a_scan_or_a_turn_ends_it(lab):
    lab.ask("motion", "test", what="walk")
    assert lab.ask("motion", "test_stop").ok
    lab.run(1)
    assert view(lab)["test"] is None
    assert not lab.ask("motion", "test", what="dance").ok
    lab.ask("motion", "test", what="walk")
    lab.ask("motion", "round")
    lab.run(1)
    assert view(lab)["test"] is None and not lab.ask("motion", "test").ok


def test_without_the_chain_only_what_can_be_found_is_tested(tmp_path):
    lab = lab_(tmp_path)
    lab.signals.turn = lambda: setattr(lab.signals, "state", "cannot")
    lab.run(30)
    assert not lab.ask("motion", "test", what="still").ok and lab.ask("motion", "test").ok
    lab.run(1)
    assert view(lab)["test"]["steps"] == ["alone", "walk"]


# --- anywhere -----------------------------------------------------------------------------------------------
def test_other_makers_give_the_same_lines_clouds_breaths_and_words(tmp_path):
    """Nothing depends on who made a device: with other names and addresses only the names differ."""
    said = []
    for made in ("smart_device", "unknown"):
        lab = world(tmp_path / made, "room")
        if made == "unknown":                              # no scan has ever seen anybody here
            lab.known = replace(lab.known, devices=tuple(
                replace(d, name=f"thing {i}", kind="smart_device", vendor="Another maker")
                for i, d in enumerate(lab.known.devices)))
        lab.signals.says = invented
        lab.ask("motion", "on")
        lab.run(70)
        put_all(lab)
        lab.air.place.people = [Person([(1.0, 1.5)], rest=1e9)]
        lab.run(4)
        still = view(lab)
        people(lab, 1)
        p, v = lab.watch("motion", 10)[-1], view(lab)
        names = {q["name"]: q["key"] for q in v["map"]["points"]}
        text = json.dumps([still["still_say"], still["many"], v["where"], v["many"], v["turning_say"]])
        for name in sorted(names, key=len, reverse=True):
            text = text.replace(name, names[name])
        lab.ask("motion", "watch", rings=[1])
        lab.run(2)
        few = [q["key"] for q in view(lab)["map"]["points"] if q["watched"]]
        assert 0 < len(few) < len(names) + 1
        said.append((text, p["clouds"], p["waves"], p["chain"], [s["rate"] for s in p["still"]], few))
    assert said[0] == said[1] and "Somebody keeps still" in said[0][0]


# --- the real arithmetic on waves made by physics ----------------------------------------------------------
def physics(root, *bodies, nameless=False) -> Lab:
    lab = Lab(root, MotionPart, addition=True)
    lab.board.nameless = nameless
    lab.board._listen = lambda passed: None
    lab.air.radios = {m: r for m, r in lab.air.radios.items()
                      if m in (sim.PI, sim.ROUTER, sim.LAMP, sim.CAMERA)}
    place = simwaves.Place({sim.ROUTER: simwaves.Device((4.5, 3.4, 1.2), 4.0, how="r"),
                            sim.LAMP: simwaves.Device((4.0, .8, 1.0), 0.0),
                            sim.CAMERA: simwaves.Device((.6, 3.5, 1.5), 0.0)}, list(bodies), seed=5)
    real(lab, place)
    lab.run(8)
    assert lab.ask("motion", "on").ok
    return lab


def test_real_arithmetic_finds_a_walk_at_once_and_nothing_before_it(tmp_path):
    lab = physics(tmp_path, simwaves.Walker(way=((1.0, 3.0), (4.2, 2.0)), begin=55, end=90))
    begins = lab.board.uptime / 1000
    seen, loud = [], []
    part = lab.engine.parts["motion"]
    while lab.board.uptime / 1000 < 100:
        lab.run(1)
        seen.append((lab.board.uptime / 1000, view(lab)["now"], view(lab)["least"]))
        loud.append((seen[-1][0], part.signals.levels(part.run.lines.all)))
    calm = [now for t, now, _ in seen if begins + 12 < t < 54.5]
    assert calm.count("still") == len(calm) > 20
    assert next(t for t, now, _ in seen if t > 55 and now == "moving") < 58
    walk = [now for t, now, _ in seen if 58 < t < 89]
    assert walk.count("moving") >= .9 * len(walk)
    assert max(least or 0 for _, _, least in seen) == 1, "one person is never two"
    # How loud each line is, for the rooms: of all three, much more while he walks, and by then the
    # radar knows what is usual.
    calm = [x.shift for t, levels in loud if begins + 12 < t < 54.5 for x in levels.values()]
    walk = [levels for t, levels in loud if 80 < t < 89]
    assert {len(levels) for levels in walk} == {3} and calm
    assert min(max(x.shift for x in levels.values()) for levels in walk) > max(calm) + 5
    assert all(x.usual is not None and x.much >= x.floor for x in walk[-1].values())
    assert part.signals.doubt["loud"] > 20 and not part.signals.doubt["on"]


def test_a_restart_of_the_board_is_only_a_pause_for_what_was_learned(tmp_path):
    """The room has not changed, so nothing is learned anew and nothing moves; who walks is seen as
    soon as the board measures again."""
    somebody = simwaves.Walker(way=((1.0, 3.0), (4.2, 2.0)), begin=1e9)        # nobody yet
    lab = physics(tmp_path, somebody)
    lab.board.slow = True
    lab.run(50)
    v = view(lab)
    assert v["now"] == "still" and v["signals"]["learned"] == 100
    begun, seen = lab.signals.begun, []
    lab.board.hang()                                       # after it the board's clock begins at 0
    for _ in range(18):
        lab.run(.5)
        seen.append(view(lab)["now"])
    assert "paused" in seen and "moving" not in seen and seen[-1] == "still", seen
    assert view(lab)["signals"]["learned"] == 100, "it knows everything that it knew"
    lab.board.hang()
    lab.run(2)
    somebody.begin, somebody.end = 6.0, 40.0               # seconds of the board's new clock
    seen = []
    while lab.board.uptime < 12_000:
        lab.run(.5)
        seen.append((lab.board.uptime / 1000, view(lab)["now"]))
    assert next(t for t, now in seen if now == "moving") < 9, seen
    assert lab.signals.begun == begun and lab.resets == 2


def test_the_clock_of_the_waves_goes_on_whatever_the_board_and_the_pi_do(tmp_path):
    """Restarts, one after the other, a Pi that reads late, a board whose numbers begin again: the
    waves come in order, and the time between them is the true one."""
    lab = Lab(tmp_path, MotionPart, addition=True).run(8)
    lab.board._listen = lambda passed: None
    lab.board.slow = True
    lab.ask("motion", "on")
    lab.run(20)
    signals = lab.engine.parts["motion"].signals
    off, last = [lab.steady - lab.signals.rows[-1].t], 0.0
    for wait in (6, 20, 2, 3.9, 40):                       # after the short ones it has said no wave
        last = lab.signals.rows[-1].t
        lab.board.restart()
        lab.run(wait)
        if lab.signals.rows[-1].t > last:
            off.append(lab.steady - lab.signals.rows[-1].t)
    t = [r.t for r in lab.signals.rows]
    assert len(off) == 4 and max(abs(a - off[0]) for a in off) < .3, off
    assert all(b > a - .3 for a, b in zip(t, t[1:])) and lab.board.uptime < 45_000
    assert t[-1] > 80 and signals._ahead > 40


def test_real_arithmetic_finds_who_keeps_still_by_his_breath(tmp_path):
    lab = physics(tmp_path, simwaves.Sitter(at=(2.6, 1.4), rate=15, deep=.009, fidget=0))
    rates = []
    for _ in range(26):
        lab.run(5)
        rates += [b["rate"] for b in view(lab)["still"]]
        if len(rates) > 3:
            break
    assert len(rates) > 3 and all(abs(r - 15) <= 1.5 for r in rates)
    v = view(lab)
    assert v["least"] == 1 and "breaths a minute." in v["still_say"] and math.isfinite(len(rates))
    assert lab.ask("motion", "inside", key="router").ok
    inside = lab.watch("motion", 2)[-1]["inside"]
    json.dumps(inside, allow_nan=False)
    assert inside["measured"] and inside["clean"] and len(inside["clean"][0][0]) == 52
    assert inside["energy"]["limit"] > 0 and len(inside["rhythm"]["all"]) == 60
    assert len(json.dumps(inside)) < 5000 and protocol.command("beam", "3")


# --------------------------------------------------------------------------- #
# receipts without a name (signals/whose.py)
# --------------------------------------------------------------------------- #
def test_devices_that_only_send_receipts_get_their_own_waves(tmp_path):
    """The board hears nothing of the small devices but receipts that it cannot name. The names
    come from the questions; then a walk beside them is seen as with any other line."""
    lab = physics(tmp_path, simwaves.Walker(way=((1.0, 3.0), (4.2, 2.0)), begin=70, end=100),
                  nameless=True)
    run = lab.engine.parts["motion"].run
    now = []
    while lab.board.uptime / 1000 < 99:
        lab.run(1)
        now.append((lab.board.uptime / 1000, view(lab)["now"]))
    fixed = [x for x in run.lines.all.values() if x.kind == "fixed" and x.ip and not x.point]
    got = [x for x in fixed if x.chain is not None and x.measured > 3]
    assert len(got) >= 2 and all(x.samples == 0 for x in got)
    assert not any(state == "moving" for t, state in now if 40 < t < 69)
    assert sum(state == "moving" for t, state in now if t > 74) > 18


def test_the_radar_tells_the_chain_who_was_asked_and_where_he_is(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True).run(8)
    lab.board.nameless = True
    lab.ask("motion", "on")
    lab.run(12)
    signals, lines = lab.signals, lab.engine.parts["motion"].run.lines
    assert any(r.how == "n" and r.line == "router" for r in signals.rows)
    keys = {key for key, _, _ in signals.pings}
    assert keys and keys <= set(lines.all) and all(sent < got for _, sent, got in signals.pings)
    fixed = {k for k in keys if lines.all[k].kind == "fixed"}
    assert fixed and all(signals.told[k]["at"] == "router" for k in fixed)
    assert signals.told["router"]["at"] == ""


def test_a_device_without_a_name_is_a_line_until_it_has_one(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True).run(8)
    lab.board.nameless = True
    lab.ask("motion", "on")
    lab.run(3)
    lines = lab.engine.parts["motion"].run.lines
    found = {"kept": .9, "named": [], "others": {"x4": {"dbm": -70, "at": "router"}},
             "loudest": -31}
    lab.signals.says = {**answer({"x4": line(40, .99), "router": line()}), "whose": found}
    lab.run(3)
    x = lines.all["x4"]
    assert (x.kind, x.name, x.ip, x.ring, x.counts) == ("light", "A device", "", 2, True)
    assert x.share and x.measured == 28.0 and "x4" not in lab.signals.told
    shown = next(p for p in view(lab)["map"]["points"] if p["key"] == "x4")
    assert shown["name"] == "A device" and "02:" not in str(shown)
    lab.run(12)
    assert "guard waves on -31" in lab.board.commands, "the box's own receipts are not wanted"
    lab.signals.says = {**answer({"router": line()}), "whose": {**found, "others": {}}}
    lab.run(2)
    assert "x4" not in lines.all


def test_an_older_board_gets_no_limit_and_the_chain_no_pings(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True).run(8)
    lab.ask("motion", "on")
    lab.run(30)
    assert "guard waves on" in lab.board.commands and not lab.signals.pings
    assert not any(c.startswith("guard waves on ") for c in lab.board.commands)
