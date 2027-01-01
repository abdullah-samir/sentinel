# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The round of pings: whose turn it is, how many there are, and who gets fewer. Nothing is sent:
the network is invented, and the clock is turned by the test."""
import heapq
import math
import random
import struct
from dataclasses import replace

import pytest

from core.radio import motion_ask as ask, motion_plan as plan
from core.radio.motion_ask import Asker, Pace, Round
from core.radio.motion_lines import Line


def wishes(n, rate=4.0):
    return [(f"d{i}", f"192.0.2.{i + 1}", rate) for i in range(n)]


def play(round_, seconds, *, answer=lambda key, at: .005, begin=0.0, plan_=None, pace=45):
    """Lets time pass; ``answer``: seconds until it comes, None: never. Gives who was asked when."""
    asked, on_the_way, at, number = [], [], begin, 0
    while at < begin + seconds:
        if plan_ is not None:
            round_.plan(plan_, at, pace)
        for due, n, ip in [x for x in on_the_way if x[0] <= at]:
            round_.answered(n, ip, due)
        on_the_way = [x for x in on_the_way if x[0] > at]
        who = round_.turn(at)
        if who:
            number += 1
            asked.append((at, *who))
            round_.asked(number, who[0], at)
            late = answer(who[0], at)
            if late is not None:
                on_the_way.append((at + late, number, who[1]))
        at += .001 + round_.wait(at) / 2
    return asked


def test_everybody_gets_what_was_planned_and_not_more_at_once():
    many = wishes(10)
    asked = play(Round(), 20, plan_=many)
    for key, _, _ in many:
        assert 3.5 <= sum(k == key for _, k, _ in asked) / 20 <= 5
    gaps = [b[0] - a[0] for a, b in zip(asked, asked[1:])]
    assert min(gaps) >= .8 / 45 - .001                       # one small ping after the other


def test_the_beam_goes_round_in_the_order_of_the_plan_and_asks_who_is_in_it():
    r, many, seen = Round(), wishes(5), []
    r.plan(many, 0.0)
    at = 0.0
    while at < 3 * 5 * ask.BEAM_S:
        r.plan(many, at)
        who = r.turn(at)
        if not seen or seen[-1] != r.beam:
            assert who and who[0] == r.beam                  # asked at this very moment
            seen.append(r.beam)
        at += .01
    assert seen[:10] == [k for k, _, _ in many] * 2


def test_a_plan_that_nobody_renews_ends_by_itself():
    r = Round()
    r.plan(wishes(3), 0.0)
    assert max(at for at, _, _ in play(r, 10)) < ask.HOLDS_S


def test_who_does_not_answer_gets_fewer_and_is_not_blamed_on_the_air():
    r = Round()
    many = wishes(6)
    asleep = lambda key, at: None if key == "d2" else .005          # noqa: E731
    at = 0.0
    for _ in range(12):
        play(r, 5, answer=asleep, begin=at, plan_=many)
        r.spare(at + 5)
        at += 5
    last = play(r, 10, answer=asleep, begin=at, plan_=many)
    counts = {k: sum(x[1] == k for x in last) for k, _, _ in many}
    assert counts["d2"] < counts["d1"] / 2 and r.rows["d2"].less < .2
    assert r.away <= .02 * r.sent + 10                       # only its first ones counted
    for _ in range(20):                                      # it wakes up
        play(r, 5, begin=at, plan_=many)
        r.spare(at + 5)
        at += 5
    assert r.rows["d2"].less == 1.0


def test_the_pace_grows_to_200_while_nobody_suffers():
    pace, seen = Pace(), []
    for at in range(0, 200):
        pace.judge(float(at), 500, 0, 1.0)
        seen.append(pace.now)
    assert seen[0] == seen[15] == ask.BEGIN and seen[-1] == ask.MOST
    assert all(b - a <= ask.MORE for a, b in zip(seen, seen[1:]))


@pytest.mark.parametrize("sent, away, slower, harm, why", [
    (500, 25, 1.0, "", "away"), (500, 0, 1.6, "", "slow"),
    (500, 0, 1.0, "the board loses frames", "the board loses frames")])
def test_the_pace_is_halved_at_the_first_sign_and_stays_below_it(sent, away, slower, harm, why):
    pace = Pace()
    for at in range(0, 60):
        pace.judge(float(at), 500, 0, 1.0)
    before = pace.now
    assert pace.judge(60.0, sent, away, slower, harm) and pace.now == before / 2
    assert pace.why == why
    for at in range(61, 300):
        pace.judge(float(at), 500, 0, 1.0)
        assert pace.now <= .8 * before
    for at in range(361, 700):
        pace.judge(float(at), 500, 0, 1.0)
    assert pace.now == ask.MOST


@pytest.mark.parametrize("usual, spread, lost, least, most", [
    (.006, .4, .0, 150, 200),                  # quick devices
    (.090, .7, .0, 150, 200),                  # they doze: late and uneven, but nobody suffers
    (.006, .4, .01, 100, 200), (.006, .4, .10, 10, 30)])
def test_the_pace_that_a_network_bears(usual, spread, lost, least, most):
    """Ten minutes with six devices."""
    rng, r, pace = random.Random(1), Round(), Pace()
    many, at, number, way, seen = wishes(6, 8.0), 0.0, 0, [], []
    for tick in range(600):
        r.spare(at)
        if pace.judge(at, r.sent, r.away, r.slower()):
            r.sent = r.away = 0
        r.plan(many, at, pace.now)
        seen.append(pace.now)
        while at < tick + 1:
            while way and way[0][0] <= at:
                due, n, ip = heapq.heappop(way)
                r.answered(n, ip, due)
            who = r.turn(at)
            if who:
                number += 1
                r.asked(number, who[0], at)
                if rng.random() >= lost:
                    heapq.heappush(way, (at + rng.lognormvariate(math.log(usual), spread),
                                         number, who[1]))
            at += max(.004, r.wait(at))
    assert least <= sorted(seen[300:])[150] <= most


def test_it_does_not_grow_when_hardly_anybody_answers():
    pace = Pace()
    for at in range(0, 200):
        pace.judge(float(at), 20, 0, 1.0)
    assert pace.now == ask.BEGIN


def test_the_pace_never_falls_to_nothing():
    pace = Pace()
    for at in range(0, 3000, 10):
        pace.judge(float(at), 500, 400, 9.0, "harm")
    assert pace.now == ask.LEAST


def test_an_answer_that_waited_for_this_thread_came_when_the_kernel_got_it():
    def stamp(ago):
        at = 1_000_000_100.5 - ago
        return [(ask.socket.SOL_SOCKET, ask._STAMP, struct.pack("@ll", int(at), int(at % 1 * 1e9)))]
    assert abs(ask._waited(stamp(.004), 1_000_000_100.5) - .004) < 1e-6
    for odd in ([], stamp(-2), stamp(7), [(1, 2, b"x")], [(*stamp(.004)[0][:2], b"short")]):
        assert ask._waited(odd, 1_000_000_100.5) == 0.0


class Net:
    """A socket that answers in the name of everybody."""

    def __init__(self, clock):
        self.clock, self.waiting, self.sent = clock, [], []

    def sendto(self, data, to):
        self.sent.append((data, to[0]))
        number = struct.unpack_from("!H", data, 6)[0]
        self.waiting.append((struct.pack("!BBHHH", 0, 0, 0, 0, number), (to[0], 0)))

    def recvmsg(self, _n, _more):
        data, ip = self.waiting.pop(0)
        return data, [], 0, ip


def test_the_real_loop_counts_the_answers(monkeypatch):
    now = [0.0]
    asker = Asker(lambda: now[0])
    monkeypatch.setattr(ask.threading.Thread, "start", lambda self: None)
    net = Net(now)

    def select(r, _w, _x, timeout):
        if net.waiting:
            now[0] += .003
            return r, [], []
        now[0] += max(timeout, .001)
        return [], [], []
    monkeypatch.setattr(ask.select, "select", select)
    asker.look(["192.0.2.200", "192.0.2.201"])
    number = 0
    for _ in range(3000):
        if number % 20 == 0:
            asker.plan(wishes(4))
        if now[0] > 10:
            break
        assert asker._turn(net, number)
        number += 1
    assert asker.busy and asker.beam in {"d0", "d1", "d2", "d3"} and asker.looking == 0
    assert asker.answers("d1") == 1.0 and asker.answers("d9") is None
    assert set(asker.usual()) == set(asker.rates()) == set(asker.seen()) and all(2 < ms < 6 for ms in asker.usual().values())
    assert {ip for _, ip in net.sent} == {f"192.0.2.{i}" for i in (1, 2, 3, 4, 200, 201)}
    assert all(len(data) == 16 and data[0] == 8 for data, _ in net.sent)
    told = asker.told()                                # only of devices that are lines
    assert {key for key, _, _ in told} == {"d0", "d1", "d2", "d3"} and not asker.told()
    assert all(0 < answered - sent < .02 for _, sent, answered in told)
    asker.end()
    assert not asker.busy and not asker._turn(net, number) and asker.beam == ""


def test_a_kernel_that_forbids_it_is_told_and_nothing_is_tried_again(monkeypatch):
    def forbidden(*_a):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(ask.socket, "socket", forbidden)
    asker = Asker()
    asker.plan(wishes(2))
    asker._thread.join(2)
    assert "not permitted" in asker.broken and not asker.busy
    asker.plan(wishes(2))
    assert not asker._thread.is_alive()


# --- who is asked how often ------------------------------------------------------------------
def line(key, ip, rssi=-60, kind="fixed", samples=2):
    x = Line(key, key, 0.0, kind=kind, ip=ip, heard=0.0)
    x.rssi = rssi
    x.got.extend([samples] * 12)
    return x


def crowd(n, **more):
    out = {"router": line("router", "192.0.2.1", -50, "router")}
    out.update({f"d{i}": line(f"d{i}", f"192.0.2.{i + 10}", -55 - i, **more) for i in range(n)})
    return out


def test_the_router_alone_gets_twenty_and_among_others_five():
    turns = plan.Turns()
    assert turns.share_out(crowd(0), lambda ip: True, 45, {}, 0) == [("router", "192.0.2.1", 20.0)]
    rates = {k: r for k, _, r in turns.share_out(crowd(5), lambda ip: True, 45, {}, 0)}
    assert rates["router"] == 5.0 and all(rates[f"d{i}"] == 8.0 for i in range(5))


def test_more_devices_than_the_pace_allows_take_turns_and_nobody_is_forgotten():
    turns, lines, seen = plan.Turns(), crowd(40), set()
    for at in range(0, 400, 1):
        wish = turns.share_out(lines, lambda ip: True, 45, {}, float(at))
        assert sum(r for _, _, r in wish) <= 45 + 4
        seen |= {k for k, _, _ in wish}
    assert turns.waits == 31 and len(seen) == 41
    steady = {k for k, _, _ in wish}
    assert {"d0", "d1", "d2"} <= steady                      # the strongest are always asked
    wide = turns.share_out(lines, lambda ip: True, 200, {}, 400.0)
    assert turns.waits == 0 and len(wide) == 41


def test_a_line_that_brings_nothing_makes_room():
    turns, lines = plan.Turns(), crowd(40)
    lines["d0"].got.extend([0] * 12)                         # the strongest, but it says nothing
    for at in range(0, 60):
        wish = turns.share_out(lines, lambda ip: True, 45, {}, float(at))
    assert "d0" not in {k for k, _, _ in wish} or turns.waits


def test_lines_in_other_directions_come_before_a_second_one_in_the_same():
    lines = crowd(12)
    angles = {f"d{i}": float(i) for i in range(11)} | {"d11": 180.0}
    wish = plan.Turns().share_out(lines, lambda ip: True, 30, angles, 0.0)
    assert "d11" in {k for k, _, _ in wish}


def test_the_plan_goes_round_the_picture_and_asks_only_who_may_be_asked():
    lines = crowd(4)
    lines["d3"].on = False
    lines["d4"] = line("d4", "", -50)
    angles = {"router": 300.0, "d0": 200.0, "d1": 100.0, "d2": 10.0}
    wish = plan.Turns().share_out(lines, lambda ip: ip != "192.0.2.11", 45, angles, 0.0)
    assert [k for k, _, _ in wish] == ["d2", "d0", "router"]


def test_phones_get_less_and_never_more_than_a_quarter_together():
    lines = crowd(20, kind="phone")
    rates = {k: r for k, _, r in plan.Turns().share_out(lines, lambda ip: True, 45, {}, 0.0)}
    assert sum(r for k, r in rates.items() if k != "router") == pytest.approx(45 / 4)


def test_with_extra_ears_more_devices_are_asked_and_each_one_less_often():
    """Every ear hears the same receipt, so what counts is how many devices there are."""
    lines, turns = crowd(12), plan.Turns()
    alone = plan.Turns().share_out(lines, lambda ip: True, 45, {}, 0.0)
    wish = turns.share_out(lines, lambda ip: True, 45, {}, 0.0, ears=True)
    assert len(alone) < 13 and len(wish) == 13 and turns.waits == 0
    assert min(r for _, _, r in wish) >= plan.FOR_EARS and sum(r for _, _, r in wish) <= 45
    few = plan.Turns().share_out(crowd(5), lambda ip: True, 45, {}, 0.0, ears=True)
    assert {k: r for k, _, r in few}["d1"] == 8.0, "where there is room, as many as before"


def test_with_extra_ears_a_line_that_gives_three_a_second_is_worth_it():
    turns, lines = plan.Turns(), crowd(40)
    for x in lines.values():
        x.got.clear()
        x.got.extend([1, 0] * 6)                              # two a second
    for at in range(0, 60):
        turns.share_out(lines, lambda ip: True, 45, {}, float(at), ears=True)
    assert not turns._rests


def test_the_kernels_table_is_read_as_it_is(tmp_path):
    path = tmp_path / "arp"
    path.write_text("IP address  HW type  Flags  HW address  Mask  Device\n"
                    "192.0.2.7   0x1  0x2  02:00:00:00:00:07  *  wlan9\n"
                    "192.0.2.8   0x1  0x0  00:00:00:00:00:00  *  wlan9\n"
                    "rubbish\n".replace("\n", "\n"))
    assert plan.neighbours(path) == {"192.0.2.7": "02:00:00:00:00:07"}
    assert plan.neighbours(tmp_path / "none") == {}
    assert len(plan.addresses("192.0.2.1")) == 254 and plan.addresses("") == []


def test_after_a_pause_it_begins_gently_and_remembers_what_was_too_much():
    pace = Pace()
    for at in range(200):
        pace.judge(float(at), 500, 0, 1.0)
    pace.judge(200.0, 500, 0, 1.0, "the board loses frames")
    pace.again()
    assert pace.now == ask.BEGIN
    for at in range(201, 400):                               # what is usual is learned first
        pace.judge(float(at), 500, 0, 1.0)
        assert pace.now <= (ask.BEGIN if at < 201 + ask.USUAL_S else .8 * ask.MOST)


def test_a_pace_that_nobody_uses_does_not_grow():
    pace = Pace()
    for at in range(300):                                    # the router alone
        pace.judge(float(at), 500, 0, 1.0, wanted=20)
    assert pace.now == ask.BEGIN
    pace.judge(305.0, 500, 0, 1.0, wanted=45)                # fifty devices come
    assert pace.now == ask.BEGIN + ask.MORE


def test_who_is_to_be_left_alone_from_now_on_is_not_looked_for_any_more():
    r = Round()
    r.plan(wishes(1), 0.0)
    r.look(["192.0.2.50", "192.0.2.51", "192.0.2.52"])
    r.keep(lambda ip: ip != "192.0.2.51")
    asked = [ip for _, key, ip in play(r, 5, plan_=wishes(1)) if not key]
    assert asked == ["192.0.2.50", "192.0.2.52"]


def test_pings_come_a_little_early_or_late_but_as_many_as_planned():
    """The hum of the mains must not look like something slow."""
    def times(chance):
        turn, now, out = Round(chance), 0.0, []
        while now < 60:
            turn.plan([(f"d{i}", f"192.0.2.{i + 8}", 10) for i in range(4)], now, 200)
            got = turn.turn(now)
            if got and got[0] == "d1":
                out.append(now)
            now += .001
        return out
    even, uneven = times(lambda: .5), times(random.Random(4).random)
    assert abs(len(even) - len(uneven)) <= .06 * len(even)

    def on_time(all_):
        return sum(abs(b - a - .1) < .0015 for a, b in zip(all_, all_[1:])) / len(all_)
    assert on_time(even) > .4 and on_time(uneven) < .25


def line_(key, ip):
    return Line(key, key, 0.0, ip=ip, kind="router" if key == "router" else "fixed")


@pytest.mark.parametrize("pace, count", [(45, 3), (45, 10), (120, 10), (200, 10), (200, 30)])
def test_the_wanted_lines_come_first_and_the_others_keep_what_they_need(pace, count):
    lines = {"router": line_("router", "192.0.2.1"),
             **{f"d{i}": line_(f"d{i}", f"192.0.2.{i + 10}") for i in range(count)}}
    plain = dict((k, r) for k, _, r in plan.Turns().share_out(lines, lambda ip: True, pace, {}, 0.0, wide=True))
    wants = {"d1": 90, "d2": 90}
    got = dict((k, r) for k, _, r in plan.Turns().share_out(lines, lambda ip: True, pace, {}, 0.0,
                                                      wants=wants, wide=True))
    assert sum(got.values()) <= pace + 1e-6 or pace == 45 and sum(got.values()) <= 50
    assert set(got) >= set(wants) and len(got) >= min(len(plain), len(got)) >= min(count, 8) - 1
    assert min(got.values()) >= 4 and got["d1"] >= plain.get("d1", 0) * .9
    if pace == 200:
        assert got["d1"] > 50, "fewer waves show no speed"


# --------------------------------------------------------------------------- #
# devices that the kernel has lost
# --------------------------------------------------------------------------- #
TABLE = """IP address       HW type     Flags       HW address            Mask     Device
192.0.2.1        0x1         0x2         00:00:5e:00:53:01     *        wlan9
192.0.2.30       0x1         0x0         00:00:5e:00:53:34     *        wlan9
192.0.2.31       0x1         0x0         00:00:00:00:00:00     *        wlan9
192.0.2.40       0x1         0x6         00:00:5e:00:53:40     *        eth9
192.0.2.50       0x1         a line that is broken
"""


def test_the_kernels_table_says_whom_it_can_reach_and_by_which_adapter(tmp_path):
    table = tmp_path / "arp"
    table.write_text(TABLE, encoding="ascii")
    assert plan.reached(table) == {"192.0.2.1": "wlan9", "192.0.2.40": "eth9"}
    assert plan.reached(tmp_path / "none") == {}


def test_who_is_heard_but_lost_is_told_to_the_kernel_now_and_then():
    def known(n, **more):
        x = line_(f"00:00:5E:00:53:{n:02X}", f"192.0.2.{n}")
        for name, value in more.items():
            setattr(x, name, value)
        return x
    there, lost, waits = known(0x10), known(0x11), known(0x12, chosen=False, waits=True)
    twin = replace(known(0x13), ip=lost.ip)                    # he had the same address once
    others = [known(0x14, on=False), known(0x15, chosen=False), known(0x16, ip=""), known(0x17),
              line_("192.0.2.88", "192.0.2.88")]               # no hardware address is known of him
    lines = {x.key: x for x in (there, lost, twin, waits, *others)}
    turns, may = plan.Turns(), lambda ip: ip != "192.0.2.23"
    want = [(lost.ip, lost.key), (waits.ip, waits.key)]
    assert turns.lost(lines, {there.ip: "wlan9"}, may, 100.0) == want
    assert turns.lost(lines, {there.ip: "wlan9"}, may, 105.0) == [(lost.ip, twin.key)]     # his turn
    assert turns.lost(lines, {there.ip: "wlan9"}, may, 110.0) == []
    answered = {there.ip: "wlan9", waits.ip: "wlan9"}
    assert turns.lost(lines, answered, may, 100 + plan.REMIND_S) == [(lost.ip, lost.key)]


def test_the_kernel_is_told_by_one_call_or_it_says_why_not(monkeypatch):
    asked = []

    class Kernel:
        def neigh_probe(self, adapter, pairs):
            asked.append((adapter, pairs))
            return answer
    monkeypatch.setattr(plan.hostdisc, "default_backend", Kernel)
    pairs = [("192.0.2.30", "00:00:5E:00:53:34")]
    for answer, said in (((True, "one was refused"), ""), ((False, "a password is needed"), "a password is needed"),
                         ((False, ""), "not permitted")):
        assert plan.remind("wlan9", pairs) == said
    assert asked == [("wlan9", pairs)] * 3
