# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The guard's rules with invented boards, routers and devices. Clocks are plain numbers."""
import json

import pytest

from core.radio import guard_store, guard_words
from core.radio.guard_rules import (GAP_S, KEEP, LEARN_S, MIN_RATE, WRAP, Channel, Gap, Listening,
                                    Newcomers, Steady, channel, epoch, heard, join, previous_end)

OWN, OWN2, STRANGER = "00:00:5E:00:53:01", "00:00:5E:00:53:F1", "00:00:5E:00:53:99"


def beats(lis, mono, n, up=100_000, count=0, rate=70, block=""):
    """n heartbeats, one every 5 s; returns the next (mono, uptime, count)."""
    for _ in range(n):
        lis.heartbeat(up, count, mono, block)
        mono, up, count = mono + 5, up + 5000, count + 5 * rate
        lis.tick(mono - 4.9, mono - 5, "silent", block)
    return mono, up, count


# --- how long it listened -------------------------------------------------------
def test_an_hour_of_heartbeats_is_an_hour_of_listening():
    lis = Listening()
    beats(lis, 0.0, 721)
    assert lis.heard == 3600 and lis.listed(3600.0) == [] and lis.frames_s == 70 and lis.since == 0


def test_a_crash_of_the_board_costs_seconds_and_is_not_listed():
    lis = Listening()
    m, _, _ = beats(lis, 0.0, 100)
    beats(lis, m + 6, 100, up=5_000)                    # it speaks again 5 s after its start
    assert 975 <= lis.heard <= 990 and lis.listed(m + 600) == []


@pytest.mark.parametrize("quiet, up, pause, why", [
    ("closed", 5_000, 600, "closed"), ("silent", None, 600, "silent"),
    ("silent", 5_000, 100, "restart"), ("silent", 5_000, 600, "silent"),
    ("unlinked", 5_000, 600, "unlinked")])
def test_pulled_plug_silence_and_restart_are_told_apart(quiet, up, pause, why):
    lis = Listening()
    m, up_next, count = beats(lis, 0.0, 10)
    for t in range(int(m), int(m + pause), 5):
        lis.tick(float(t), m - 5, quiet)
    beats(lis, m + pause, 10, up=up or up_next + 1000 * pause, count=count if up is None else 0)
    assert lis.listed(m + pause + 60) == [Gap(m - 5, m + pause, why)]


def test_a_gap_that_goes_on_has_no_end():
    lis = Listening()
    m, _, _ = beats(lis, 0.0, 10)
    lis.tick(m + 90, m - 5, "silent")
    assert lis.listed(m + 90) == [Gap(m - 5, None, "silent")]
    assert lis.why == "silent" and lis.frames_s is None


def test_a_board_that_never_speaks_was_deaf_from_the_start():
    lis = Listening(100.0)
    for t in range(100, 400, 5):
        lis.tick(float(t), None, "closed")
    assert lis.listed(400.0) == [Gap(100.0, None, "closed")] and lis.first is None
    beats(lis, 400.0, 3)
    assert lis.listed(420.0) == [Gap(100.0, 400.0, "closed")] and lis.first == lis.since == 400


def test_a_gap_is_called_by_the_reason_that_held_longest():
    """Silent for two minutes, and then the router is on another channel for five hours."""
    lis = Listening()
    m, _, _ = beats(lis, 0.0, 10)
    for t in range(int(m), int(m) + 120, 5):
        lis.tick(float(t), m - 5, "silent")
    end, up, count = beats(lis, m + 120, 3600, block="channel")
    assert lis.listed(end) == [Gap(m - 5, None, "channel")] and lis.why == "channel"
    beats(lis, end, 5, up, count)
    (gap,) = lis.listed(end + 25)
    assert gap.why == "channel" and gap.end == pytest.approx(end, abs=6)


def test_switched_off_is_a_gap_of_its_own_whatever_the_board_does():
    lis = Listening()
    m, up, count = beats(lis, 0.0, 10)
    m, up, count = beats(lis, m, 100, up, count, block="off")
    for t in range(int(m), int(m) + 200, 5):             # the cable is pulled meanwhile
        lis.tick(float(t), m - 5, "closed", "off")
    assert lis.why == "off" and lis.heard == 45
    beats(lis, m + 200, 10, up + 200_000, count)
    (gap,) = lis.listed(m + 300)
    assert gap.why == "off" and gap.end == m + 200


def test_a_late_reader_costs_nothing():
    """The Pi was busy for 20 s, then four lines arrive at once: the board's own clock counts."""
    lis = Listening()
    m, up, count = beats(lis, 0.0, 10)
    lis.tick(m + 14, m - 5, "silent")
    for i in range(4):
        lis.heartbeat(up + i * 5000, count + i * 350, m + 15)
    assert lis.heard == 45 + 20 and lis.listed(m + 15) == []
    lis = Listening()                                    # the same, two minutes late
    m, up, count = beats(lis, 0.0, 10)
    lis.tick(m + 114, m - 5, "silent")
    for i in range(24):
        lis.heartbeat(up + i * 5000, count + i * 350, m + 115)
    assert lis.heard == 45 + 120 and lis.listed(m + 115) == []


def test_lost_lines_an_empty_air_and_a_wrong_channel_are_no_listening():
    for step, rate, block, why in ((20_000, 70, "", "silent"), (5_000, MIN_RATE - 1, "", "nothing"),
                                   (5_000, 70, "channel", "channel")):
        lis = Listening()
        m, up, count = beats(lis, 0.0, 10)
        for i in range(1, 30):
            lis.heartbeat(up - 5000 + i * step, count - 350 + int(i * rate * step / 1000),
                          m - 5 + i * step / 1000, block)
        assert lis.heard == 45 and lis.listed(m + 600)[0].why == why


def test_the_board_counts_in_32_bits():
    lis = Listening()
    beats(lis, 0.0, 20, up=WRAP - 50_000)
    assert lis.heard == 95 and not lis.why
    lis = Listening()
    lis.heartbeat(4_294_960_000, 0, 0.0)
    assert lis.heartbeat(2_000, 700, 9.3) == pytest.approx(9.296) and not lis.why


def test_a_heartbeat_with_absurd_numbers_does_no_harm():
    lis = Listening()
    m, up, count = beats(lis, 0.0, 10)
    for odd in ((0, 0), (2 ** 53, 2 ** 53), (up, 0), (up, -5), (up, 2 ** 53)):
        lis.heartbeat(*odd, m)
    m, _, _ = beats(lis, m, 30, up, count)
    assert not lis.why and lis.listed(m) == [] and lis.heard >= 45 + 100


def test_times_follow_the_corrected_clock():
    """At its start the Pi believes it is 11:01; two minutes later it learns that it is 11:03:30."""
    assert epoch(100.0, now=1000.0 + 150, mono=250.0) == 1000.0


def test_the_end_of_the_process_before(tmp_path):
    spool = tmp_path / "frames.jsonl"
    assert previous_end(spool) is None
    rows = [{"at": 100.0 + i, "seq": i + 1} for i in range(50)] \
        + [{"at": 60.0 + i, "seq": i + 1} for i in range(5)]
    spool.write_text('{"dropped":true}\n[]\n' + "\n".join(json.dumps(r) for r in rows)
                     + "\n\x00\x00\x00")
    assert previous_end(spool) == 149.0


# --- gaps by the time of day ------------------------------------------------------
def gap(a, b, why="silent"):
    return {"from": a, "to": b, "why": why}


def test_gaps_that_touch_or_overlap_are_one_and_the_longest_gives_the_reason():
    assert join([gap(500, 900), gap(0, 100, "engine"), gap(130, 200)]) == [
        gap(0, 200, "engine"), gap(500, 900)]
    assert join([gap(0, 1000, "pi"), gap(200, 300)]) == [gap(0, 1000, "pi")]
    assert join([gap(0, 100, "engine"), gap(100, None, "channel")]) == [gap(0, None, "channel")]
    assert join([gap(0, None, "off"), gap(700, 800)]) == [gap(0, None, "off")]


def test_damaged_and_reversed_gaps_are_left_out():
    odd = [gap(900, 100), gap(5, 5), gap("a", 9), gap(None, 9), {}, None, 7, gap(1, "b"),
           {"from": 100, "to": 200}]
    assert join(odd) == [{"from": 100, "to": 200, "why": ""}]


def test_the_hours_and_the_gaps_come_from_one_place():
    gaps = [gap(-500, 100, "pi"), gap(50, 200), gap(1000, 1300), gap(3000, None, "off")]
    seconds, cut = heard(gaps, 0, 4000)
    assert seconds == 4000 - 200 - 300 - 1000
    assert cut == [gap(0, 200, "pi"), gap(1000, 1300), gap(3000, 4000, "off")]
    assert heard([], 0, 4000) == (4000, []) and heard(gaps, 10_000, 9000) == (0, [])
    assert heard([gap(9999, 12_000)], 0, 4000) == (4000, [])
    assert heard([gap(0, 60)], 0, 86400)[0] < 86400              # 100 % only without a gap


# --- somebody new ---------------------------------------------------------------------
def look(n, mac=STRANGER, now=1.0, bssid=OWN, keep=lambda m: False, **more):
    return n.look(mac, bssid, now, now, keep=keep, **{
        "joined": True, "in_book": False, "book": True, "private": False, **more})


def test_somebody_new_is_told_once():
    n = Newcomers(learned={OWN: LEARN_S})
    assert look(n, joined=False) == "" and STRANGER not in n.met     # it only knocks
    assert look(n) == "new" and look(n) == ""
    assert look(Newcomers(n.met, n.learned)) == ""


def test_known_private_and_first_day_devices_are_not_news():
    for more in ({"in_book": True}, {"private": True}, {"book": False}):
        assert look(Newcomers(learned={OWN: LEARN_S}), **more) == ""
    n = Newcomers()
    n.listened([OWN], LEARN_S - 1)
    assert look(n) == ""
    n.listened([OWN], 60)
    assert look(n) == "" and STRANGER in n.met                       # met while it learned
    assert look(n, "00:00:5E:00:53:98", bssid=OWN2) == ""            # that one is new to it


def test_a_device_of_the_address_book_stays_met_when_the_scans_are_deleted():
    n = Newcomers(learned={OWN: LEARN_S})
    assert look(n, in_book=True, joined=False) == "" and look(n) == ""


def test_many_new_addresses_are_one_message():
    n = Newcomers(learned={OWN: LEARN_S})
    said = [look(n, f"00:00:5E:00:54:{i:02X}", now=1.0 + i) for i in range(200)]
    assert [s for s in said if s] == ["new"] * 3 + ["crowd"] and len(n.met) == 200
    assert n.crowded(300.0) and not n.crowded(30_000.0)
    assert look(n, now=4000.0) == "new"                              # an hour later it counts


def test_a_flood_never_takes_the_place_of_a_known_device():
    ours = {f"00:00:5E:00:53:{i:02X}" for i in range(20)}
    n = Newcomers(learned={OWN: LEARN_S})
    for mac in sorted(ours):
        look(n, mac, in_book=True)
    for i in range(2000):
        look(n, f"00:00:5E:01:{i >> 8:02X}:{i & 255:02X}", now=1.0 + i, keep=ours.__contains__)
        assert len(n.met) <= KEEP
    assert ours <= set(n.met)


# --- the channel --------------------------------------------------------------------------
def test_the_channel_verdict():
    near = {OWN: 1000.0}
    assert channel(6, 6, OWN, {}, 0.0, 0.0, {}) == Channel(True, 6, "link")
    assert channel(6, 11, OWN, {OWN: 100.0}, 1000.0, 900.0, {}) == Channel(False, 11, "moved")
    assert channel(6, 7, OWN, near, 1000.0, 900.0, {}) == Channel(False, 7, "adjacent")
    assert channel(6, 11, OWN2, near, 1000.0, 900.0, {}) == Channel(True, 6, "heard")
    assert channel(6, None, "", near, 1000.0, 900.0, {}) == Channel(True, 6, "heard")
    assert channel(6, None, "", {}, 1000.0, 900.0, {}).why == "unheard"
    assert channel(6, None, "", {}, 1000.0, 300.0, {}).why == "unknown"
    assert channel(None, 6, OWN, {}, 0.0, 0.0, {}).right is None


def test_a_beacon_that_leaks_from_another_channel_does_not_make_this_one_right():
    near = {OWN: 1000.0, OWN2: 1000.0}
    assert channel(6, None, "", near, 1000.0, 0.0, {OWN: 8, OWN2: 8}) == Channel(
        False, 8, "adjacent")
    assert channel(6, None, "", near, 1000.0, 0.0, {OWN: 8, OWN2: 6}).right is True
    assert channel(6, 11, OWN, near, 1000.0, 0.0, {OWN2: 8}).right is False


def test_a_loss_that_shows_late_counts_from_its_begin():
    lis = Listening()
    m, up, count = beats(lis, 0.0, 200)
    lis.heartbeat(up, count, m, "unheard", 400.0)
    assert lis.listed(m) == [Gap(400.0, None, "unheard")]


def test_a_move_is_said_once_and_a_short_visit_to_another_channel_never():
    s, said = Steady(120.0), []
    plan = [(0, True), (300, None), (360, False), (420, True), (900, False), (1500, True)]
    for t in range(0, 2400, 10):
        value = [v for at, v in plan if at <= t][-1]
        if s.feed(value, float(t)):
            said.append((t, value, s.since))
    assert said == [(1020, False, 900.0), (1620, True, 1500.0)]


# --- the file, and the words ------------------------------------------------------------------
def test_the_file_is_read_without_trust():
    good = guard_store.Kept(5.0, "b", 9.0, {OWN: 60.0}, {STRANGER: 7.0},
                            {STRANGER: {"first": 7.0, "joined": True, "ssid": "Lab-WiFi"}},
                            [gap(1.0, 100.0)], {"at": 3.0, "by": "panel"})
    assert guard_store.parse(json.loads(json.dumps(good.dump()))) == good
    for odd in (None, [], 7, {}, {**good.dump(), "v": 2}):
        assert guard_store.parse(odd) == guard_store.Kept()
    odd = {"v": 1, "begun": "x", "alive": True, "learned": [1], "met": {"lamp": 1, OWN: "a"},
           "new": {STRANGER: 5, "x": {"first": 1}, OWN: {"first": None}}, "gaps": {"a": 1},
           "off": {"at": [], "by": "<b>"}}
    assert guard_store.parse(odd) == guard_store.Kept(off={"at": None, "by": ""})


def test_every_state_and_reason_has_words_that_fit():
    values = {"why": "Because.", "own": 11, "channel": 13, "hours": 23, "new": "12 new devices",
              "devices": "500 devices"}
    said = " ".join(guard_words.GAPS.values())
    for name in guard_words.STATES:
        s = guard_words.state(name, **values)
        assert set(s) == {"word", "headline", "why"} and s["word"]
        assert 0 < len(s["headline"]) <= 34, s["headline"]
        said += " ".join(s.values())
    for wrong in ("safe", "intruder", "all clear", "nobody is", "!"):
        assert wrong not in said.lower()
    assert guard_words.gap("silent") != guard_words.gap("?") == guard_words.gap("other")


def test_lengths_read_like_lengths():
    assert [guard_words.length(s) for s in (0, 59, 119, 150, 3600, 11_400, 200_000, -5)] == [
        "0 s", "59 s", "119 s", "2 min", "1 h", "3 h 10 min", "2 days 7 h", "0 s"]
    assert GAP_S == 60
