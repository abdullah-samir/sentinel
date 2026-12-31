# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the page gets of a device with several lines, field by field. A key of a line where the page looks for a device
leaves something dark, and nobody sees an error: so each field is tried with a router of which three lines are heard, and
of which not its own but the one on 5 GHz, or the one for guests, shows something. An invented home."""
from collections import Counter
from dataclasses import replace

import pytest

from core import device_names
from core.radio import places, settings
from core.radio.known import Device, Point
from core.radio.motion_lines import ROUTER
from core.radio.motion_one import Row
from core.radio.part_motion import MotionPart
from tests.radio.helpers import START, Lab, sim
from tests.radio.simfive import Radio as Five
from tests.radio.simsignals import answer, line as said, looks

CABLE = sim.ROUTER                         # its address on the cable, and of its radio on 2.4 GHz
GUESTS = "02:00:5E:00:53:01"               # the same radio calls a second name: one bit is another one
FIVE = CABLE[:-2] + "00"                   # its radio on 5 GHz: the number beside it
OLD_PHONE = "02:00:00:00:00:99"            # an address that the phone had in this network before


@pytest.fixture
def lab(tmp_path) -> Lab:
    lab = Lab(tmp_path, MotionPart, addition=True)
    lab.board._listen = lambda passed: None
    lab.air.radios[GUESTS] = replace(lab.air.radios[CABLE], mac=GUESTS, ssid="Lab-Guests", rssi=-75)
    channel = lab.home.points[CABLE].channel
    lab.home = replace(lab.home, points={**lab.home.points, GUESTS: Point(GUESTS, "Lab-Guests", channel, "router"),
                                         FIVE: Point(FIVE, sim.OWN_NAME + "-5G", 36, "router")})
    lab.five.there, lab.five.radios = True, {FIVE: Five(10, -52, True)}
    lab.signals.says = lambda lab: chain(lab)
    device_names.save(lab.config, CABLE, "Hall router")
    lab.run(3)
    places.set_place(lab.config, CABLE, "Hall, On the wall", START)
    lab.ask("motion", "on")
    return lab.run(30)


def chain(lab, moves=(), still=(), ask=(), fans=(), **more):
    """What the signal chain says of all lines: calm, but for those that are named."""
    names = [k for k in lab.signals.told if k not in lab.signals.out]
    names = {k: said(80, .99, heard=7) if k.lower() in moves else said(machine=k.lower() in fans, heard=3) for k in names}
    upper = {k.lower(): k for k in names}
    out = answer(names, [(r, upper[k]) for r, k in still], None, [(upper[k], r) for k, r in ask])
    for i, b in enumerate(out["still"]):
        b["lines"] = [upper[k] for k in [still[i][1], *more.get("beside", ())]]
    return {**out, "prints": {k: looks(k) for k in names}}


def says(lab, seconds=2.0, **what):
    """From now on the chain says this. The newest view and pulse."""
    lab.signals.says = lambda lab: chain(lab, **what)
    lab.run(1)
    pulse = lab.watch("motion", seconds)[-1]
    return lab.view("motion"), pulse


def keys(lab) -> dict:
    """The keys of the router's three lines."""
    by = {x.ident: k for k, x in lab.engine.parts["motion"].run.lines.all.items()}
    return {"own": by[CABLE.lower()], "guests": by[GUESTS.lower()], "five": by[FIVE.lower()]}


def hidden(lab) -> set:
    return set(keys(lab).values()) - {ROUTER}


def router(v) -> dict:
    return next(p for p in v["map"]["points"] if p["key"] == ROUTER)


def everywhere(value, wanted, path="") -> set:
    """Where one of these strings stands, as a key or as a value."""
    out = set()
    for k, x in value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, (list, tuple)) else ():
        here = f"{path}.{k}" if isinstance(value, dict) else path + "[]"
        if isinstance(k, str) and k in wanted:
            here = path + "{}"
            out.add(here)
        out |= {here} if isinstance(x, str) and x in wanted else everywhere(x, wanted, here)
    return out


# --------------------------------------------------------------------------- one device
def test_three_lines_are_one_entry_of_the_picture_and_stand_below_it(lab):
    v = lab.view("motion")
    p, k = router(v), keys(lab)
    assert Counter(q["key"] for q in v["map"]["points"]).most_common(1)[0][1] == 1 and k["own"] == ROUTER
    assert (p["name"], p["kind"], p["room"], p["near"], p["on"], p["watched"], p["used"]) == (
        "Hall router", "router", "Hall", "Hall, On the wall", True, True, True)
    assert p["in"] == lab.engine.parts["motion"].things.shown(CABLE.lower()) != ""
    assert p["ring"] == 1, "as near as the nearest of its lines"
    assert p["one"]["by"] == "box" and [(x["key"], x["name"], x["band"], x["stands"]) for x in p["one"]["lines"]] == [
        (ROUTER, sim.OWN_NAME, "2.4", True), (k["guests"], "Lab-Guests", "2.4", False),
        (k["five"], sim.OWN_NAME + "-5G", "5", False)]
    assert [x["dbm"] for x in p["one"]["lines"]] == [-53, -75, -52] and all(x["rate"] > 5 for x in p["one"]["lines"])
    assert not hidden(lab) & {q["key"] for q in v["map"]["points"]}


def test_who_is_alone_has_nothing_below_it(lab):
    points = {p["name"]: p for p in lab.view("motion")["map"]["points"]}
    assert "one" not in points["lamp"] and points["lamp"]["in"] == "" == points["lamp"]["room"]
    assert points["Sam's phone"]["in"] is None is points["Sam's phone"]["room"]


def test_no_field_that_goes_by_device_has_the_key_of_a_line_below_one(lab):
    """All of the view and of the pulse, whatever happens: only these fields go by line."""
    lines, k = hidden(lab), keys(lab)
    lab.ask("motion", "inside", key=k["five"])
    seen = set()
    for what in ({"moves": [k["five"]], "ask": [(k["five"], 90)]}, {"still": [(15, k["guests"])], "beside": [k["five"]]},
                 {"fans": [k["guests"], k["five"]]}, {}):
        v, pulse = says(lab, 5, **what)
        seen |= everywhere(v, lines, "view") | everywhere(pulse, lines, "pulse")
        lab.ask("motion", "inside", key=k["five"])
    assert seen <= {"view.map.points[].one.lines[].key", "pulse.rooms.lines{}", "pulse.inside.line"}, seen


# --------------------------------------------------------------------------- the fields, one after the other
def test_the_line_that_moves_speaks_for_the_device_in_every_number(lab):
    k = keys(lab)
    calm, _ = says(lab)
    v, pulse = says(lab, moves=[k["five"]])
    p = router(v)
    assert router(calm)["band"] == "2.4" and p["band"] == "5"
    assert [x["key"] for x in p["one"]["lines"] if x["stands"]] == [k["five"]]
    assert p["key"] == ROUTER and p["ring"] == 1 and v["now"] == "moving"
    # chain: how much, how sure, speed, machine, waves a second, waves so far
    assert pulse["chain"][ROUTER][:2] == [80, 99] and pulse["chain"][ROUTER][5] == 7
    assert pulse["prints"][ROUTER] == looks(k["five"].upper()), "the picture of the line that speaks for it"
    assert not hidden(lab) & (pulse["chain"].keys() | pulse["prints"].keys())


def test_lines_has_one_row_for_each_device(lab):
    k = keys(lab)
    v, _ = says(lab, 6, moves=[k["guests"]])               # they are renewed every five seconds
    rows = {x["key"]: x for x in v["lines"]}
    assert len(rows) == len(v["lines"]) == len(v["map"]["points"]) and not hidden(lab) & set(rows)
    assert rows[ROUTER]["share"] > 1 / 3 > rows[next(p["key"] for p in v["map"]["points"] if p["name"] == "lamp")]["share"]


def test_the_columns_of_the_waves_are_the_devices_of_the_picture(lab):
    k = keys(lab)
    v, pulse = says(lab, moves=[k["five"]])
    order, rows = [p["key"] for p in v["map"]["points"]], pulse["waves"]["rows"]
    assert all(len(r) == len(order) for r in rows[:20])
    assert rows[0][order.index(ROUTER)] > 1 / 3 and max(x or 0 for i, x in enumerate(rows[0]) if i != order.index(ROUTER)) < 1 / 3


def test_what_the_chain_wants_closely_and_who_is_asked_now_are_devices(lab):
    k = keys(lab)
    lamp = next(p["key"] for p in lab.view("motion")["map"]["points"] if p["name"] == "lamp")
    _, pulse = says(lab, moves=[k["five"]], ask=[(k["five"], 60), (ROUTER, 30), (lamp, 90)])
    assert pulse["asks"] == {ROUTER: 60, lamp: 90}
    beams = {p["beam"] for p in lab.watch("motion", 5)}
    assert ROUTER in beams and beams <= {p["key"] for p in lab.view("motion")["map"]["points"]}


def test_somebody_who_keeps_still_does_so_beside_a_device(lab):
    k = keys(lab)
    lamp = next(p["key"] for p in lab.view("motion")["map"]["points"] if p["name"] == "lamp")
    v, pulse = says(lab, still=[(15, k["guests"])], beside=[k["five"], lamp])
    assert [(b["key"], b["keys"]) for b in v["still"]] == [(ROUTER, [ROUTER, lamp])] == [(b["key"], b["keys"]) for b in pulse["still"]]
    assert v["still"][0]["near"] == "Hall router (Hall, On the wall)" and "Hall router" in v["still_say"]


def test_a_fan_turns_beside_a_device(lab):
    k = keys(lab)
    v, _ = says(lab, fans=[k["guests"], k["five"]])
    assert v["turning"] == [ROUTER]
    assert v["turning_say"].startswith("Something turns steadily near the line to Hall router (Hall, On the wall), perhaps a fan.")


def test_looking_round_shows_each_device_once(lab):
    k = keys(lab)
    lab.ask("motion", "round")
    lab.run(12)
    seen = lab.watch("motion", 3)[-1]["round"]["seen"]
    assert ROUTER in seen and len(seen[ROUTER]) == 36 and not hidden(lab) & set(seen)
    heard = set(lab.engine.parts["motion"].run.round._heard)
    assert set(k.values()) <= heard, "each line is measured by itself, because their strengths are not the same"


def test_the_devices_of_the_room_that_is_named_are_devices(lab, monkeypatch):
    part = lab.engine.parts["motion"]
    asked = []
    monkeypatch.setattr(part.walk, "view", lambda box, stand, *a: asked.append(stand) or {})
    part._rooms(part.run)
    assert asked[0][ROUTER] == "Hall" and not hidden(lab) & set(asked[0]) and sum(map(bool, asked[0].values())) == 1


def test_a_phone_with_two_addresses_is_one_dot(lab):
    lab.air.radios[OLD_PHONE] = replace(lab.air.radios[sim.PHONE], mac=OLD_PHONE)
    lab.known = replace(lab.known, devices=(*lab.known.devices, Device(
        OLD_PHONE.lower(), OLD_PHONE, "192.0.2.21", "phone", "phone", here=True, in_last_run=True)))
    lab.run(8)
    by = {x.ident: k for k, x in lab.engine.parts["motion"].run.lines.all.items()}
    both = [by[sim.PHONE.lower()], by[OLD_PHONE.lower()]]
    assert lab.ask("motion", "one", keys=both).ok
    lab.run(2)
    part = lab.engine.parts["motion"]
    row = part.rows.of(both[1])
    for i, x in enumerate(part.run.lines.all[k] for k in both):
        x.strengths.extend([-50 - i, -70 - i] * 5)         # somebody carries it about
    lab.watch("motion", 1)
    v = lab.view("motion")
    assert v["carried"] == 1, "one phone, not two"
    dots = part.run.dots.all
    assert len(set(both) & set(dots)) == 1, "one dot for both"
    dot = dots[next(k for k in both if k in dots)]
    dot.x, dot.y, dot.doubt, dot.moves = .3, .4, .1, True
    part._picture(part.run)
    assert part.run.spots[row.key] == (.3, .4, True)
    assert [m for m in part.pulse(0.0)["moves"] if m[0] in both] == [[row.key, .3, .4, .1]]
    point = next(p for p in part._points(part.run) if p["key"] == row.key)
    assert (point["name"], point["kind"], point["room"], len(point["one"]["lines"])) == ("Sam's phone", "phone", None, 2)


# --------------------------------------------------------------------------- what goes by line
def test_how_it_calculates_can_be_seen_for_each_line_below_a_device(lab):
    k = keys(lab)
    chosen = []
    lab.signals.inside = chosen.append
    for line in (k["five"], k["guests"], ROUTER):
        assert lab.ask("motion", "inside", key=line).ok
        assert chosen[-1].lower() == line, "exactly this one, not the one that speaks for it"
        said_ = chain(lab)
        lab.signals.says = lambda lab, name=chosen[-1]: {**said_, "inside": {"line": name, "x": 1}}
        lab.run(1)
        assert lab.watch("motion", 1)[-1]["inside"]["line"] == line


def test_the_shift_of_each_line_is_told_for_itself(lab):
    k = keys(lab)
    lab.signals.says = lambda lab: {**(a := chain(lab)), "lines": {n: {**x, "shift": {
        "now": -20.0, "floor": -30.0, "usual": -25.0, "spread": 1.0, "loud": -10.0}} for n, x in a["lines"].items()}}
    lab.run(1)
    assert set(k.values()) <= set(lab.watch("motion", 1)[-1]["rooms"]["lines"])


def test_which_ear_hears_it_is_told_for_each_line(lab, monkeypatch):
    k, part = keys(lab), lab.engine.parts["motion"]
    monkeypatch.setattr(type(part.extra), "there", property(lambda self: True))
    monkeypatch.setattr(type(part.signals), "by_ear", property(lambda self: {k["guests"]: "b", ROUTER: ""}))
    monkeypatch.setattr(type(part.signals), "heard_by", lambda self: {k["guests"]: {"b": 5.0}, ROUTER: {"": 9.0}})
    own = part._chain(part.run)
    assert own["by_ear"] == {k["guests"]: "b"} and own["heard_by"] == {k["guests"]: {"b": 5.0}, ROUTER: {"": 9.0}}


def test_what_is_neither_stays_as_it_is(lab):
    k = keys(lab)
    v, pulse = says(lab, moves=[k["five"]])
    assert isinstance(pulse["evidence"], float) and pulse["doubt"].keys() == {"now", "on", "loud"}
    assert pulse["shape"] is None or "key" not in pulse["shape"]
    assert "Built-in Wi-Fi on 5 GHz" in v["helping"] and all(isinstance(x, str) for x in v["helping"])


# --------------------------------------------------------------------------- counting
def test_devices_are_counted_and_not_lines(lab):
    v = lab.view("motion")
    n, w, b = len(v["map"]["points"]), v["watch"], v["bands"]
    lines = lab.engine.parts["motion"].run.lines.all
    assert len(lines) == n + 2 == v["found"] + 2 == w["of"] + 2 and w["on"] == n and w["hand"] == 0
    assert w["say"] == f"Watching all {n} devices" and w["quiet"] == ""
    assert v["using"] == sum(p["used"] for p in v["map"]["points"]) or v["using"] < n
    assert sum(b["lines"].values()) == len(lines) and b["lines"]["5"] == 1, "each band says how many LINES it has"


def test_a_choice_is_counted_in_devices(lab):
    lamp = next(p["key"] for p in lab.view("motion")["map"]["points"] if p["name"] == "lamp")
    said_ = lab.ask("motion", "watch", only=[ROUTER, lamp])
    n = len(lab.view("motion")["map"]["points"])
    assert said_.ok and said_.words == f"Watching 2 of {n} devices."
    v, _ = says(lab, 5)
    assert (v["watch"]["chosen"], v["watch"]["on"], v["watch"]["quiet"]) == (2, 2, "Quiet on the 2 devices you watch")
    assert v["headline"] == v["watch"]["quiet"]


def test_who_waits_to_be_asked_is_counted_once_and_not_while_another_line_of_it_is_asked(lab):
    k, part = keys(lab), lab.engine.parts["motion"]
    run = part.run
    lamp = next(p["key"] for p in lab.view("motion")["map"]["points"] if p["name"] == "lamp")
    for waiting, asked, waits in (([k["guests"], k["five"], lamp], [lamp], 2), ([k["guests"], lamp], [ROUTER], 1), ([], [ROUTER], 0)):
        run.turns.waiting, run.turns.asked = waiting, asked
        assert part._waiting(run) == waits


def test_three_restless_lines_of_the_router_are_one_restless_device(lab, monkeypatch):
    """The simple count, without the signal chain: "movement" needs more than one device, or one for long."""
    from core.radio import motion_math as maths
    part, seen = lab.engine.parts["motion"], []
    real = maths.together
    monkeypatch.setattr(maths, "together", lambda rows: seen.append(rows) or real(rows))
    lab.run(3)
    counted = {part.rows.row_of(k) for k, x in part.run.lines.all.items() if x.counts and x.level is not None}
    assert len(seen[-1]) == len(counted) < sum(x.counts and x.level is not None for x in part.run.lines.all.values())


def test_neighbours_on_the_picture_are_devices(lab):
    k = keys(lab)
    part = lab.engine.parts["motion"]
    says(lab, 12, moves=[k["own"], k["guests"], k["five"]])
    alone = part.place.beside.written()["alone"]
    assert ROUTER in alone and not hidden(lab) & set(alone)
    assert not hidden(lab) & set(part.place.beside.order)


def test_how_sure_it_is_counts_the_best_line_of_each_device(lab):
    part = lab.engine.parts["motion"]
    lines, signals = part.run.lines.all, part.signals
    says(lab)
    k = keys(lab)
    signals._each = {"lines": {k["own"]: said(good=.5), k["guests"]: said(good=.95), "d99": said()}}
    assert [x[2] for x in signals.seen_by(lines, part.rows.row_of)] == [.95] and len(signals.seen_by(lines)) == 2
    signals._each["lines"][k["guests"]]["learned"] = .3    # the better one does not know its noise yet
    assert [x[2] for x in signals.seen_by(lines, part.rows.row_of)] == [.5]


def test_people_are_taught_with_devices(lab, monkeypatch):
    part, seen = lab.engine.parts["motion"], []
    real = part.teacher.second
    monkeypatch.setattr(part.teacher, "second", lambda now, *a: seen.append(now) or real(now, *a))
    says(lab, moves=[keys(lab)["five"]])
    assert CABLE.lower() in seen[-1].shares and not {GUESTS.lower(), FIVE.lower()} & set(seen[-1].shares)
    assert seen[-1].shares[CABLE.lower()] > 1 / 3, "the larger of its lines"


def test_the_row_that_the_other_parts_get_for_each_entry(lab, monkeypatch):
    part, seen = lab.engine.parts["motion"], []
    monkeypatch.setattr(type(part), "_point_plan", lambda self, run, row: seen.append(row) or {})
    lab.run(2)
    k = keys(lab)
    assert seen[0] == Row(ROUTER, (ROUTER, k["guests"], k["five"]), CABLE.lower(), ROUTER)


def test_no_address_stands_in_it(lab):
    import json
    v, pulse = says(lab, 4)
    text = json.dumps([v, pulse]).upper()
    assert not any(m in text or m.replace(":", "") in text for m in (CABLE, GUESTS, FIVE, sim.LAMP))


def test_the_simple_score_alone(tmp_path):
    """Where the chain says nothing the loudest line speaks for the device."""
    lab = Lab(tmp_path, MotionPart, addition=True)
    assert settings.load(lab.config).radar_simple
    lab.air.radios[GUESTS] = replace(lab.air.radios[CABLE], mac=GUESTS, ssid="Lab-Guests")
    lab.home = replace(lab.home, points={**lab.home.points, GUESTS: Point(GUESTS, "Lab-Guests", 6, "router")})
    lab.run(3)
    lab.ask("motion", "on")
    lab.run(20)
    part = lab.engine.parts["motion"]
    row = part.rows.of(ROUTER)
    guests = next(k for k in row.lines if k != ROUTER)
    lab.board._listen = lambda passed: None
    part.run.lines.all[guests].share, part.run.lines.all[ROUTER].share = .9, .1
    part._picture(part.run)
    assert part.rows.of(ROUTER).stands == guests and part.run.lines.rows._shares[0][ROUTER] == .9


def test_a_bond_changes_nothing_of_what_is_measured_and_learned(lab):
    """The chain hears each line, the walk learns with each line, and the choice of lines that a walk was made with is the
    same one: else binding two entries would cost the rooms."""
    from core import device_bonds
    lab.signals.says = lambda lab: {**(a := chain(lab)), "lines": {n: {**x, "shift": {
        "now": -20.0, "floor": -30.0, "usual": -25.0, "spread": 1.0, "loud": -10.0}} for n, x in a["lines"].items()}}
    part = lab.engine.parts["motion"]

    def learned():
        lab.run(3)
        lines = part.run.lines.all
        return (dict(lab.signals.told), set(lab.signals.out), part.signals.levels(lines), part._strengths(part.run),
                part._by(), part._walk_by(part.run), part._learned(), {k: x.ident for k, x in lines.items()})
    bound = learned()
    device_bonds.path(lab.config).unlink()
    part._sound = False                                    # or the box would do it again
    alone = learned()
    assert not list(part.rows.bound) and len(bound[2]) >= 5 and bound == alone
