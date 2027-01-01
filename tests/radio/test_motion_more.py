# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Devices that the owner wants to hear more often: the way up, stepping back, the share of the
pings, the choice that is kept, and what the page is told. Nothing is sent."""
import json
from dataclasses import replace

import pytest

from core.radio.motion_ask import Round
from core.radio.motion_lines import ROUTER, Line
from core.radio.motion_more import (AFTER_FALL_S, CALM_S, DAY_S, FREE_S, MOST, OF_PHONE, RESTS_S,
                                    STEP_S, STEPS, More, Seen)
from core.radio.motion_plan import FULL, Turns
from core.radio.motion_run import LINES_S
from tests.radio.test_motion_watch import begun, lines, view

GOOD = Seen(1.0, 0, 0.0, MOST, asked=MOST)


def goes(more, at, until, seen=GOOD, usual=4.0, chosen=None):
    out = {}
    while at < until:
        out = more.turn(at, chosen or {"d": MOST}, {"d": seen}, usual)
        at += 1
    return out


# --- up and back ---------------------------------------------------------------------------
def test_it_goes_up_in_steps_while_the_device_answers_well():
    m, rates = More(), []
    for at in range(int(STEPS * STEP_S) + 1):
        rates.append(m.turn(at, {"d": MOST}, {"d": GOOD}, 4.0).get("d", 4.0))
    assert rates == sorted(rates) and rates[-1] == MOST
    assert len(set(rates)) == STEPS and 4 < rates[0] < MOST
    assert m.state("d", at)["is"] == "more"


@pytest.mark.parametrize("bad, why", [(Seen(2.0), "late"), (Seen(1.0, 6), "away"),
                                      (Seen(1.0, 0, 3.0), "silent")])
def test_at_a_bad_sign_it_is_asked_as_usual_and_rests(bad, why):
    m = More()
    goes(m, 0, 60)
    assert m.turn(60, {"d": MOST}, {"d": bad}, 4.0) == {}
    s = m.state("d", 60)
    assert (s["is"], s["why"], s["left"]) == ("rests", why, RESTS_S[0])
    assert goes(m, 61, 60 + RESTS_S[0]) == {}
    again = goes(m, 60 + RESTS_S[0], 60 + RESTS_S[0] + STEPS * STEP_S + 1)
    assert again == {"d": pytest.approx(4 + (MOST - 4) * (STEPS - 1) / STEPS)}   # one step less


def test_it_rests_longer_each_time_and_a_day_when_it_falls_silent_again():
    m, at, rests = More(), 0.0, []
    for bad in (Seen(2.0), Seen(2.0), Seen(2.0), Seen(2.0), Seen(1.0, 0, 9.0)):
        goes(m, at, at + 60)
        at += 60
        m.turn(at, {"d": MOST}, {"d": bad}, 4.0)
        rests.append(m.state("d", at)["left"])
        at += rests[-1]
    assert rests == [*RESTS_S, RESTS_S[-1], DAY_S]


def test_a_device_that_sleeps_may_waver_by_half_a_call():
    for later, rests in ((2.0, False), (3.0, True)):         # its usual answer comes after 40 ms
        m = More()
        goes(m, 0, 60)
        m.turn(60, {"d": MOST}, {"d": Seen(later, waves=MOST, usual=40.0)}, 4.0)
        assert (m.state("d", 60)["is"] == "rests") == rests


def test_it_finds_what_the_device_bears_and_stays_there_for_a_day():
    m, at, out = More(), 0, {}
    while at < 7200:                                 # it bears twelve a second
        out = m.turn(at, {"d": MOST}, {"d": Seen(2.0 if out.get("d", 0) > 12 else 1.0, 0, 0.0,
                                                 MOST)}, 4.0)
        at += 1
    assert 8 < out["d"] <= 12 and m.state("d", at)["is"] == "bears"
    while at < 7200 + DAY_S:
        out, at = m.turn(at, {"d": MOST}, {"d": GOOD}, 4.0), at + 10
    assert out == {"d": MOST} and m.state("d", at)["is"] == "more"


def test_a_device_that_is_not_well_is_not_asked_more_at_all():
    m = More()
    assert goes(m, 0, 100, Seen(2.0)) == {}
    assert m.state("d", 100)["is"] == "usual"        # and it is not blamed for that


def test_who_chooses_again_begins_anew():
    m = More()
    goes(m, 0, 60)
    m.turn(60, {"d": MOST}, {"d": Seen(2.0)}, 4.0)
    m.forget("d")
    assert goes(m, 61, 80) == {"d": MOST}


def test_when_no_more_waves_arrive_it_is_not_asked_for_nothing():
    m = More()
    out = goes(m, 0, 120, Seen(1.0, 0, 0.0, 8.0, asked=MOST))
    assert out["d"] == pytest.approx(10.0) and m.state("d", 120)["is"] == "little"
    m = More()                                       # there was no room for more: that is not it
    goes(m, 0, 120, Seen(1.0, 0, 0.0, 8.0, asked=9.0))
    assert m.state("d", 120)["is"] == "more"


def test_after_a_fall_of_the_board_and_in_full_air_nobody_gets_more():
    m = More()
    goes(m, 0, 60)
    m.fell(60)
    assert m.held(60) == "fall" and goes(m, 60, 60 + AFTER_FALL_S) == {}
    assert goes(m, 60 + AFTER_FALL_S, 80 + AFTER_FALL_S) == {"d": MOST}
    m.air(1500, 200)
    assert m.held(200) == "full" and m.turn(201, {"d": MOST}, {"d": GOOD}, 4.0) == {}
    m.air(1100, 205)                                 # not calm enough yet: it waits on
    assert m.held(200 + FREE_S + 1) == "full"
    m.air(300, 210)
    assert not m.held(206 + FREE_S)


def test_when_everybody_answers_late_no_single_device_is_blamed():
    m = More()
    goes(m, 0, 60)
    m.air(100, 60, True)
    assert m.turn(60, {"d": MOST}, {"d": Seen(2.0)}, 4.0) == {}
    assert m.state("d", 60)["is"] == "held"
    n = More()                                       # it shows it first, because it is asked more
    goes(n, 0, 60)
    n.turn(60, {"d": MOST}, {"d": Seen(2.0)}, 4.0)
    assert n.state("d", 61)["is"] == "rests"
    n.air(100, 68, True)
    assert goes(n, 68, 68 + CALM_S + STEPS * STEP_S + 1) == {"d": MOST}
    assert goes(m, 60, 60 + CALM_S + STEPS * STEP_S + 1) == {"d": MOST}


def test_after_a_scan_the_way_up_begins_anew():
    m = More()
    goes(m, 0, 60)
    assert m.turn(600, {"d": MOST}, {"d": GOOD}, 4.0) == {}
    assert goes(m, 601, 601 + STEPS * STEP_S + 1) == {"d": MOST}


def test_who_gets_as_much_as_that_already_is_left_as_it_is():
    m = More()
    assert goes(m, 0, 60, usual=MOST) == {}


# --- the share of the pings ----------------------------------------------------------------
def home(n, phones=0):
    out = {ROUTER: Line(ROUTER, "r", 0.0, kind="router", ip="192.0.2.1", rssi=-50)}
    for i in range(n + phones):
        out[f"d{i}"] = Line(f"d{i}", f"i{i}", 0.0, ip=f"192.0.2.{10 + i}", rssi=-60,
                            kind="phone" if i >= n else "fixed")
    for x in out.values():
        x.fit.limit = 20
    return out


def shares(all_, pace, **more):
    t = Turns()
    return t, {k: r for k, _, r in t.share_out(all_, lambda ip: True, pace, {}, 0.0, **more)}


def test_the_chosen_ones_get_more_and_nobody_else_less_than_a_line_needs():
    for n in (3, 10, 30):
        t, w = shares(home(n), 200.0, wide=True, more={"d0": MOST, "d1": MOST})
        assert w["d0"] == w["d1"] == MOST and t.fewer == 1.0
        assert sum(w.values()) <= 201 and all(r >= FULL for k, r in w.items() if k != ROUTER)


def test_when_there_is_no_room_they_get_an_equal_share_of_what_is_left():
    t, w = shares(home(9), 45.0, more={"d0": MOST, "d1": MOST})
    assert w["d0"] == w["d1"] < MOST and 0 < t.fewer < 1 and sum(w.values()) <= 46
    t, w = shares(home(30), 45.0, more={"d5": MOST})
    assert w["d5"] == FULL                           # it is always among those that are asked


def test_a_chosen_one_that_rests_gets_what_the_others_get_but_never_waits():
    t, w = shares(home(30), 45.0, more={f"d{i}": 0.0 for i in (3, 17, 29)})
    assert all(w[k] == FULL for k in ("d3", "d17", "d29")) and t.waits > 10
    _, w = shares(home(10), 200.0, wide=True, more={"d3": 0.0})
    assert w["d3"] == w["d4"] > 15
    _, w = shares(home(10, 1), 200.0, wide=True, more={"d3": 0.0, "d10": 0.0}, wants={"d3": 90.0})
    assert w["d3"] >= 60 and w["d10"] == 2           # the chain may still want it; a phone stays one


def test_the_chain_still_gets_waves_where_something_moves():
    _, w = shares(home(10), 200.0, wide=True, more={f"d{i}": MOST for i in range(5)},
                  wants={"d8": 90.0})
    assert w["d8"] >= 60 and all(w[f"d{i}"] > FULL for i in range(5)) and sum(w.values()) <= 201
    _, both = shares(home(10), 200.0, wide=True, more={"d0": MOST}, wants={"d0": 90.0})
    assert both["d0"] == 90 and sum(both.values()) <= 201


def test_a_phone_that_was_chosen_gets_a_little_more_and_the_others_do_not():
    _, w = shares(home(10, 2), 200.0, wide=True, more={"d10": OF_PHONE})
    assert w["d10"] == OF_PHONE and w["d11"] == 2 and w[ROUTER] == 5


def test_nobody_who_may_not_be_asked_is_asked_more():
    t = Turns()
    out = t.share_out(home(4), lambda ip: ip != "192.0.2.10", 200.0, {}, 0.0, more={"d0": MOST})
    assert "d0" not in {k for k, _, _ in out}


def test_the_round_knows_when_everybody_suffers_and_not_only_the_one_who_is_asked_more():
    def answers(late_ones):
        r, at, n = Round(lambda: .5), 0.0, 0
        r.plan([(f"d{i}", f"192.0.2.{i}", 4.0) for i in range(6)], at)
        while at < 20:
            r.spare(at)
            r.plan([(k, x.ip, 4.0) for k, x in r.rows.items()], at)
            who = r.turn(at)
            if who:
                n += 1
                r.asked(n, who[0], at)
                slow = at > 15 and who[0] in late_ones
                r.answered(n, who[1], at + (.05 if slow else .004))
            at += .01
        return r
    assert not answers(["d0"]).suffers()
    assert answers([f"d{i}" for i in range(4)]).suffers()
    assert not answers(["d0", "d1", "d2"]).suffers(["d0", "d1", "d2"])


# --- in the radar --------------------------------------------------------------------------
@pytest.fixture
def lab(tmp_path):
    return begun(tmp_path)


def some(lab):
    return next(k for k, x in lines(lab).items() if x.kind == "fixed" and x.ip and x.watched)


def rate(lab, key):
    return lab.engine.parts["motion"].asker.rates().get(key, 0.0)


def test_the_choice_is_kept_and_shown_and_can_be_taken_back(lab, tmp_path):
    key = some(lab)
    before = rate(lab, key)
    said = lab.ask("motion", "more", key=key, on=True)
    assert said.ok and "more often" in said.words
    lab.run(25)
    assert rate(lab, key) > before or before >= MOST
    p = next(p for p in view(lab)["map"]["points"] if p["key"] == key)
    assert p["more"]["on"] and p["more"]["is"] in ("more", "up", "little", "fewer")
    assert "answers a second" in p["more"]["say"]
    ident = lines(lab)[key].ident
    kept = json.loads((tmp_path / "data/state/radio/motion-more.json").read_text())
    assert any(ident in n["more"] for n in kept["nets"].values())
    assert lab.ask("motion", "more", key=key, on=False).ok
    lab.run(2)
    off = next(p for p in view(lab)["map"]["points"] if p["key"] == key)["more"]
    assert (off["on"], off["is"], off["cannot"], off["warn"]) == (False, "off", "", "")


def test_before_it_is_switched_on_the_page_knows_what_to_warn_of(lab):
    key = some(lab)
    lab.engine.parts["motion"].asker.how[key] = Seen(1.0, usual=80.0)
    lab.run(LINES_S + 1)                             # what is said of a device is renewed in such steps
    by = {p["key"]: p["more"] for p in view(lab)["map"]["points"]}
    assert "sleeps" in by[key]["warn"] and "already" in by[ROUTER]["cannot"]


def test_a_flood_that_the_board_sees_and_a_scan_hold_it(lab):
    key, part = some(lab), lab.engine.parts["motion"]
    assert lab.ask("motion", "more", key=key, on=True).ok
    lab.run(25)
    assert part.more.held(lab.steady) == ""                  # its own pings are no flood
    said = lab.engine.board.addition
    part.run.reported = replace(said, uptime_ms=said.uptime_ms - 2000, seen=said.seen - 4000)
    assert part._frames(part.run) == 2000 and part._frames(part.run) is None
    part.more.air(2000, lab.steady)
    lab.run(2)
    p = next(p for p in view(lab)["map"]["points"] if p["key"] == key)["more"]
    assert (p["is"], p["why"]) == ("held", "full") and "very full" in p["say"]


def test_five_are_the_most(lab):
    some_ = [k for k, x in lines(lab).items() if x.kind == "fixed" and x.ip and x.watched]
    said = [lab.ask("motion", "more", key=k, on=True) for k in some_]
    assert [s.ok for s in said] == [i < 5 for i in range(len(some_))]
    assert len(some_) > 5 and "5 devices" in said[5].words


# --- a device with two addresses -------------------------------------------------------------
def two_of_one(lab, by=1):
    """Two devices of the flat are one from now on: the key of its row, the keys of both lines. ``by``: the second
    one is heard so much better, in dB."""
    a, b = [k for k, x in lines(lab).items() if x.kind == "fixed" and x.ip and x.watched][:2]
    said = lab.ask("motion", "one", keys=[a, b])
    assert said.ok, said
    strength(lab, a, b, by)
    return said.data["key"], a, b


def strength(lab, a, b, by):
    all_ = lines(lab)
    all_[a].rssi, all_[b].rssi = -60, -60 + by


def more_of(lab, key):
    lab.run(1)
    return next(p for p in view(lab)["map"]["points"] if p["key"] == key)["more"]


def test_a_device_with_two_addresses_is_asked_more_at_the_one_that_is_heard_better(lab):
    row, a, b = two_of_one(lab, 9)
    part = lab.engine.parts["motion"]
    run, lead = part.run, part.things.lead(lines(lab)[a].ident)
    assert lab.ask("motion", "more", key=b, on=True).ok
    assert part.kept.more(part.places.net) == {lead}, "the wish hangs on the first entry"
    assert set(part._more(run, lab.steady)) == {b}
    strength(lab, a, b, -4)
    assert set(part._more(run, lab.steady)) == {b}, "not to and fro"
    strength(lab, a, b, -9)
    assert set(part._more(run, lab.steady)) == {a}
    lines(lab)[a].ip = ""                            # its address is not known any more
    assert set(part._more(run, lab.steady)) == {b}
    assert more_of(lab, row)["on"]


def test_what_was_found_out_about_a_device_stays_when_the_other_address_is_asked(lab):
    row, a, b = two_of_one(lab, 9)
    part = lab.engine.parts["motion"]
    assert lab.ask("motion", "more", key=row, on=True).ok
    lab.run(30)
    part.asker.how[b] = Seen(2.0)                    # its answers come late
    lab.run(1.5)
    assert more_of(lab, row)["is"] == "rests"
    strength(lab, a, b, -20)
    assert part.more.state(part.rows.of(a).lead, lab.steady)["is"] == "rests"


def test_the_wish_of_any_entry_counts_and_is_taken_away_at_all_of_them(lab):
    part = lab.engine.parts["motion"]
    a, b = [k for k, x in lines(lab).items() if x.kind == "fixed" and x.ip and x.watched][:2]
    assert lab.ask("motion", "more", key=b, on=True).ok
    said = lab.ask("motion", "one", keys=[a, b])
    assert said.ok and more_of(lab, said.data["key"])["on"], "one of them was asked more"
    assert lab.ask("motion", "one_apart", key=a).ok
    assert not more_of(lab, a)["on"] and more_of(lab, b)["on"], "each has what it had"
    assert lab.ask("motion", "one", keys=[a, b]).ok
    assert lab.ask("motion", "more", key=a, on=False).ok and part.kept.more(part.places.net) == set()
    assert lab.ask("motion", "one_apart", key=a).ok and not more_of(lab, b)["on"]


def test_five_devices_are_the_most_and_one_of_two_entries_is_one(lab):
    part = lab.engine.parts["motion"]
    row, a, b = two_of_one(lab)
    others = [k for k, x in lines(lab).items() if x.kind == "fixed" and x.ip and x.watched and k not in (a, b)]
    part.kept.ask_more(part.places.net, [lines(lab)[k].ident for k in (a, b)], True)       # each had been chosen before
    lab.run(1)
    said = [lab.ask("motion", "more", key=k, on=True).ok for k in others[:5]]
    assert said == [True] * 4 + [False]
    assert "5 devices" in more_of(lab, others[5])["cannot"] and more_of(lab, row)["cannot"] == ""


def test_a_scan_and_a_restart_let_the_way_up_begin_anew_and_the_wish_stays(lab, tmp_path):
    key, part = some(lab), lab.engine.parts["motion"]
    ident = lines(lab)[key].ident
    assert lab.ask("motion", "more", key=key, on=True).ok
    lab.run(2)
    lead = part.rows.of(key).lead
    part.more._all[lead].step = STEPS                # it is all the way up
    lab.scan = {"id": "run-9", "at": lab.time}
    lab.run(12)
    assert part.asker.rates() == {} and more_of(lab, key)["on"], "nobody is asked anything beside a scan"
    lab.scan = None
    lab.run(2)
    assert part.more._all[lead].step < STEPS
    lab.engine.close()
    again = begun(tmp_path, seconds=5)
    key = next(k for k, x in lines(again).items() if x.ident == ident)
    assert more_of(again, key)["on"] and rate(again, key) > 0


def test_odd_wishes_and_who_is_left_alone(lab):
    key = some(lab)
    for args in ({}, {"key": key}, {"key": key, "on": 1}, {"key": "nobody", "on": True}):
        assert not lab.ask("motion", "more", **args).ok
    said = lab.ask("motion", "more", key=ROUTER, on=True)
    assert not said.ok and "already" in said.words
    assert lab.ask("motion", "device", key=key, on=False).ok
    assert not lab.ask("motion", "more", key=key, on=True).ok
