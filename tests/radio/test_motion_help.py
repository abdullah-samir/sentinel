# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What else helps the movement radar: the shapes of the waves, phones that are carried, the USB
adapter and the two small radios. Whatever is missing is left out, and nobody else waits for it."""
import base64
import math
import random
from statistics import median

import pytest

from core import ear
from core.radio import motion_help as help_, motion_shape as shape
from core.radio.motion_cloud import Cloud
from core.radio.motion_help import Disturber, SecondEar
from core.radio.motion_lines import Line
from core.radio.motion_map import angle_of, apart
from core.radio.motion_move import Dots
from core.radio.motion_shape import Shapes, energies, letters
from tests.radio.helpers import sim
from tests.radio.simworlds import people, put_all, world


# --- the shapes of the waves -----------------------------------------------------------------
def shapes(rng, moving, many=10, felt=range(10, 26), noise=.03, wild=0):
    """``felt``: the carriers on which this movement shows."""
    out = []
    for i in range(many):
        body, gain = 1 + rng.gauss(0, .12) if moving else 1.0, rng.uniform(.8, 1.2)
        row = [rng.uniform(0, 250) if i < wild else
               (80 + 20 * math.sin(c / 6)) * rng.gauss(1, noise) * (body if c in felt else 1)
               for c in range(52)]
        out.append(bytes(max(0, min(255, round(v * gain))) for v in row))
    return out


def feed(s, rng, moving, at, **more):
    for i, raw in enumerate(shapes(rng, moving, **more)):
        s.add("d1", "d", at - 1 + i / 10, raw)
    return s.second("d1", moving, at)


def test_the_sensitive_carriers_make_a_movement_stand_out_and_calm_stay_calm():
    rng, s, at = random.Random(3), Shapes(), 0.0
    assert feed(s, rng, True, at) == 1.0                       # nothing is known yet
    for _ in range(40):
        at += 2
        feed(s, rng, False, at)
    for _ in range(10):
        at += 2
        feed(s, rng, True, at)
    moved = [feed(s, rng, True, at + 2 * i) for i in range(1, 15)]
    calm = [feed(s, rng, False, at + 40 + 2 * i) for i in range(1, 15)]
    assert median(moved) > 1.3 and median(calm) <= 1.05
    assert all(shape.LEAST <= g <= shape.MOST for g in moved + calm)


def test_one_wild_sample_does_not_look_like_a_movement():
    rng = random.Random(5)

    def total(moving, wild):
        return max(0.0, sum(energies(shapes(rng, moving, many=12, wild=wild))))
    calm = median([total(False, 1) for _ in range(20)])
    assert calm < .1 * median([total(True, 0) for _ in range(20)])


def test_too_few_shapes_change_nothing():
    s = Shapes()
    s.add("d1", "d", 1.0, bytes(52))
    assert s.second("d1", True, 1.0) == 1.0 and s.second("nobody", True, 1.0) == 1.0
    assert energies([bytes(52)] * 9) is None


def test_receipts_and_other_frames_are_never_mixed():
    rng, s = random.Random(1), Shapes()
    for i, raw in enumerate(shapes(rng, False)):
        s.add("d1", "t", i / 10, raw)
    s.add("d1", "d", 1.0, shapes(rng, False)[0])
    s.add("d1", "t", 1.1, shapes(rng, False)[0])
    assert len(s._lines["d1"].rows) == 1


def test_the_picture_of_the_waves_shows_the_router_or_who_is_heard_most():
    rng, s = random.Random(2), Shapes()
    assert s.shown(1.0) is None
    for at in (1.0, 2.0):
        for i, raw in enumerate(shapes(rng, False, many=5)):
            s.add("d1", "d", at + i / 10, raw)
        s.choose("router", ("router", "d1", "d2"))
    flow = s.shown(3.0)
    assert flow["ms"] == 100 and {len(r) for r in flow["rows"]} <= {0, 52}
    assert any(r and set(r) <= set(shape.LETTERS) for r in flow["rows"])
    assert letters(bytes(52)) == "" and letters(bytes(range(52)))[-1] == "z"


# --- phones ----------------------------------------------------------------------------------
def phone(key="p1", rssis=(-60,) * 10):
    x = Line(key, key, 0.0, kind="phone")
    for r in rssis:
        x.second(None, r)
    return x


CARRIED = (-66, -54, -70, -56, -71, -58, -69, -57, -70, -59)
EAST = Cloud(.5, 0.0, .2, .1, 0.0, .8)


def test_a_carried_phone_is_where_the_only_movement_is():
    dots, x = Dots(), phone(rssis=CARRIED)
    assert x.carried() is True and phone().carried() is False
    dots.second([x], [EAST], True, 1.0)
    d = dots.all["p1"]
    assert d.known and apart(angle_of(d.x, d.y), 90) < 1 and dots.moving() == [
        ("p1", round(d.x, 3), round(d.y, 3), .3)]


@pytest.mark.parametrize("clouds, looked, phones", [
    ([EAST], False, 1), ([EAST, EAST], True, 1), ([EAST], True, 2), ([], True, 1)])
def test_else_it_is_somewhere_on_its_ring(clouds, looked, phones):
    dots, all_ = Dots(), [phone(f"p{i}", CARRIED) for i in range(phones)]
    dots.second(all_, clouds, looked, 1.0)
    d = dots.all["p0"]
    assert not d.known and (d.x, d.y) == (0.0, 0.0) and d.doubt == .66


def test_a_phone_that_lies_still_stays_and_is_not_said_to_move():
    dots, x = Dots(), phone(rssis=CARRIED)
    dots.second([x], [EAST], True, 1.0)
    before = dots.all["p1"].x
    for _ in range(10):
        x.second(None, -55)
    dots.second([x], [EAST], True, 12.0)
    assert dots.moving() == [] and dots.all["p1"].x == before


def test_steps_and_compass_make_a_path_and_the_doubt_grows_by_a_tenth_of_the_way():
    dots, x = Dots(), phone(rssis=CARRIED)
    dots.second([x], [EAST], True, 1.0)
    d = dots.all["p1"]
    x0, y0, doubt = d.x, d.y, d.doubt
    for i in range(4):                                         # the box faces 90, he walks to 90
        dots.step(x, 90.0, 1, 90.0, 2.0 + i)
    assert d.y - y0 == pytest.approx(.2, abs=.01) and d.x == pytest.approx(x0, abs=.01)
    assert d.doubt == pytest.approx(doubt + .02, abs=.001)
    dots.step(x, 90.0, 10_000, 90.0, 9.0)
    assert d.y <= 1                                            # nobody jumps through the picture


def test_without_the_compass_of_the_box_steps_are_no_path():
    dots, x = Dots(), phone(rssis=CARRIED)
    dots.step(x, 90.0, 3, None, 1.0)
    d = dots.all["p1"]
    assert (d.x, d.y) == (0.0, 0.0) and not d.known and dots.helps(2.0) and d.moves


def test_a_phone_as_strong_as_only_beside_the_box_is_beside_the_box():
    dots, x = Dots(), phone(rssis=(-40,) * 10)
    dots.step(x, 0.0, 1, 0.0, 1.0)
    d = dots.all["p1"]
    assert d.doubt == .3 and (d.x ** 2 + d.y ** 2) ** .5 <= .41


def test_only_a_phone_of_the_network_may_tell_its_way(tmp_path):
    lab = world(tmp_path, "flat", phones=1)
    lab.ask("motion", "on")
    lab.run(12)
    ip = next(d.ip for d in lab.known.devices if d.kind == "phone")
    lamp = next(d.ip for d in lab.known.devices if d.kind == "smart_device")
    assert lab.ask("motion", "heading", deg=90, steps=2, ip=ip).ok
    assert not lab.ask("motion", "heading", deg=90, steps=2, ip=lamp).ok
    for odd in ({"deg": "x"}, {"deg": 1, "steps": -1}, {"deg": 1, "steps": 1e9}, {"deg": 5},
                {"deg": 5, "ip": "192.0.2.250"}, {"deg": 5, "ip": ""}, {"deg": float("nan")}):
        assert not lab.ask("motion", "heading", **odd).ok
    lab.run(1)
    assert "Phone compass" in lab.view("motion")["helping"]


# --- the USB adapter -------------------------------------------------------------------------
def heard(e, at, spread, rng, many=20):
    for i in range(many):
        dbm = round(rng.gauss(-60, spread))
        e._frame(ear.Frame(at - 1.9 + i * .09, sim.CAMERA, sim.ROUTER, dbm))


def test_a_restless_strength_confirms_a_line_and_a_calm_one_doubts_it():
    rng, now = random.Random(3), [0.0]
    e = SecondEar(lambda: now[0])
    assert e.says(sim.CAMERA) == 1.0 and not e.helps
    for at in range(2, 90, 2):
        heard(e, at, 1.0, rng)
        e.second(float(at))
    assert e.says(sim.CAMERA.lower()) in (help_.DOUBTS, 1.0)
    heard(e, 92, 5.0, rng, 60)
    e.second(92.0)
    assert e.says(sim.CAMERA) == help_.CONFIRMS and e.says(sim.LAMP) == 1.0
    now[0] = 93.0
    assert e.helps
    now[0] = 200.0
    assert not e.helps


def test_the_adapter_is_borrowed_only_while_somebody_looks(tmp_path):
    lab = world(tmp_path, "room")
    tapped = []
    real = lab.tap
    lab.tap = lambda iface, each, stopping, **more: (tapped.append(more["senders"]),
                                                     real(iface, each, stopping, **more))
    lab.ask("motion", "on")
    lab.engine._looks.clear()
    lab.run(20)
    assert not tapped and "USB adapter" not in lab.view("motion")["helping"]
    lab.watch("motion", 5)
    assert len(tapped) == 1 and sim.ROUTER in tapped[0] and len(tapped[0]) == 4
    assert "USB adapter" in lab.view("motion")["helping"]
    assert "motion" in lab.engine._quick


def test_without_an_adapter_nothing_is_missing(tmp_path):
    lab = world(tmp_path, "room")
    lab.adapter = ""
    lab.ask("motion", "on")
    lab.watch("motion", 80)
    v = lab.view("motion")
    assert v["now"] == "still" and "USB adapter" not in v["helping"]


def test_who_needs_the_adapter_gets_it_back(tmp_path):
    lab = world(tmp_path, "room")
    lab.hold.add("adapter motion")
    lab.ask("motion", "on")
    lab.watch("motion", 5)
    run = lab.engine.parts["motion"].run
    assert "adapter motion" in lab.held and run.ear_wanted
    lab.scan = {"id": 1}
    lab.run(1)
    assert not run.ear_wanted
    lab.scan = None
    lab.watch("motion", 2)
    assert run.ear_wanted
    lab.ask("motion", "off")
    assert not run.ear_wanted


# --- the two small radios --------------------------------------------------------------------
def test_an_oven_is_disturbed_and_not_movement(tmp_path):
    lab = world(tmp_path, "flat")
    lab.ask("motion", "on")
    lab.run(130)
    assert "Two small radios" in lab.view("motion")["helping"]
    lab.air.scene("microwave")
    place = lab.air.place
    calm = type(place).score
    place.score = lambda mac, now, weak=1.0: calm(place, mac, now, weak) + 90
    seen = []
    for _ in range(25):
        lab.run(1)
        v = lab.view("motion")
        seen.append((v["now"], bool(v["disturbed"])))
    assert all(s == ("unsure", True) for s in seen[10:]) and seen.count(("moving", False)) <= 8
    assert lab.view("motion")["headline"] == "Disturbed" and lab.view("motion")["places"] is None
    assert lab.watch("motion", .25)[-1]["clouds"] == []
    del place.score
    lab.air.energy = {}
    lab.run(20)
    assert lab.view("motion")["now"] == "still" and not lab.view("motion")["disturbed"]


def test_people_everywhere_are_movement_although_all_lines_are_restless():
    d = Disturber()
    d.second([2.0] * 6, 1.0)
    assert d.wants(1.0) and not d.disturbed(1.0)               # it looks at once, but says nothing


@pytest.mark.parametrize("scene", ["quiet", "download", "ghost_energy", "bluetooth"])
def test_what_is_no_oven_does_not_stop_the_radar(scene):
    """A download on the own channel, and what the real radios show now and then for a moment."""
    air = sim.Air(3)
    board, d = sim.SimBoard(air, addition=True), Disturber()

    def look(at):
        board.command("scan 12")
        frame, = [f for _, f in board.until(board.now + .5) if f["t"] == "scan_result"]
        d.frame(frame, 6, at)
    for at in range(5):
        look(60.0 * at)
    d.second([2.0] * 6, 400.0)
    air.scene(scene)
    look(400.0)
    if scene == "ghost_energy":
        air.energy = {}
    look(402.0)
    assert not d.disturbed(403.0) and d.looked == 402.0


def test_the_band_is_looked_at_once_a_minute_and_at_once_when_all_are_restless():
    d = Disturber()
    assert d.wants(0.0)
    d.asked(0.0)
    d.second([.2] * 6, 30.0)
    assert not d.wants(30.0) and d.wants(60.0)
    d.second([2.0] * 6, 31.0)
    assert d.wants(31.0)
    d.asked(31.0)
    assert not d.wants(32.0) and d.wants(33.0)


def test_while_the_jamming_alarm_rings_it_cannot_tell(tmp_path):
    lab = world(tmp_path, "room")
    lab.ask("motion", "on")
    lab.run(60)
    lab.engine.views["jam"] = {"verdict": "strong"}
    people(lab, 1, "room")
    lab.run(12)
    v = lab.view("motion")
    assert v["now"] == "unsure" and "jamming alarm" in v["disturbed"] and v["places"] is None


# --- everything together ---------------------------------------------------------------------
def test_at_least_so_many_is_one_who_moves_or_the_phones_and_never_the_clouds(tmp_path):
    lab = world(tmp_path, "flat", phones=2)
    lab.ask("motion", "on")
    lab.run(70)
    put_all(lab)
    people(lab, 2, phones=True)
    seen = []
    for _ in range(30):
        lab.run(1)
        v = lab.view("motion")
        if v["now"] == "moving":
            assert v["least"] == max(1, v["carried"] or 0)       # one person can be two clouds
            seen.append((v["least"], v["places"]))
    assert (1, 2) in seen


def test_the_shapes_reach_the_picture(tmp_path):
    lab = world(tmp_path, "room")
    lab.ask("motion", "on")
    rows = lab.watch("motion", 8)[-1]["shape"]["rows"]
    assert sum(len(r) == 52 for r in rows) > 10
    assert base64.b64decode(lab.air.place.shape(sim.ROUTER, 5)).__len__() == 52


def test_a_phone_near_the_box_of_which_only_the_strength_is_known_has_no_direction():
    dots, x = Dots(), phone(rssis=(-40,) * 10)
    dots.second([x], [], True, 1.0)
    d = dots.all["p1"]
    assert x.ring == 1 and (d.x, d.y) == (0.0, 0.0) and not d.known
