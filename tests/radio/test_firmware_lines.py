# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The addition to the board and the Pi speak the same language.

``deploy/esp-guard/test/host/lines.cpp`` holds the very code that makes the lines on the board.
It gets a recording of invented frames, so it is known what every line must say; the Pi's
parser must find these numbers in them, and not only "something that it can read". The same is
asked of a recording of the emulated board (``tests/fixtures/radio``, made by
``deploy/esp-guard/test/record.py``).
"""
from __future__ import annotations

import importlib
import json
import os
import random
import shutil
import statistics
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import pytest

from core.config import Config
from core.radio import beacons, cable, protocol
from dashboard.esp_bridge import EspBridge

ROOT = Path(__file__).resolve().parents[2]
BENCH = ROOT / "deploy/esp-guard/test"
RECORDED = ROOT / "tests/fixtures/radio"


def _of_the_bench(name):
    """A module of the bench. It is no package of the project, so its folder stands on Python's
    path only while it is loaded."""
    sys.path.insert(0, str(BENCH / "emulator"))
    try:
        return importlib.import_module(name)
    finally:
        sys.path.remove(str(BENCH / "emulator"))


air = _of_the_bench("tape")
LONGEST = 480                              # bytes of a line, its end included (the design)
FLAGS = ("-std=c++17 -O1 -pthread -fsanitize=undefined,bounds-strict,object-size "
         "-fno-sanitize-recover=all").split()


@pytest.fixture(scope="module")
def board(tmp_path_factory):
    """``board(frames, "MS:command", ...)`` -> the lines, by the board's own code."""
    if not shutil.which("g++"):
        pytest.skip("no g++ on this machine: the board's code cannot be compiled here")
    folder = tmp_path_factory.mktemp("board")
    program = folder / "lines"
    subprocess.run(["g++", *FLAGS, "-o", str(program), str(BENCH / "host/lines.cpp")], check=True)

    def say(frames, *typed):
        recording = folder / "air"
        recording.write_bytes(air.tape(frames))
        done = subprocess.run([str(program), str(recording), *typed], capture_output=True)
        assert done.returncode == 0, done.stderr.decode()[-2000:]
        return done.stdout.splitlines(keepends=True)
    say.program = program
    return say


def read(raw):
    """Every line as the Pi reads it; none may be lost on the way."""
    out = []
    for line in raw:
        assert len(line) <= LONGEST and line.endswith(b"\n"), line
        frame = json.loads(line)
        said = protocol.parse(frame)
        assert said is not None, line
        for key in ("stations", "aps", "frames"):          # no row that the parser threw away
            if key in frame:
                kept = getattr(said, {"stations": "stations", "aps": "points",
                                      "frames": "rows"}[key])
                assert len(kept) == len(frame[key]), line
        out.append(said)
    return out


def of(kind, said):
    return [s for s in said if isinstance(s, kind)]


HOME = air.home(40)
TYPED = (f"0:guard own {air.ROUTER}", f"1:guard track {air.PHONE}",
         f"2:guard motion on {air.ROUTER}", "5000:guard quick", "39900:guard proof")


@pytest.fixture(scope="module")
def evening(board):
    """An ordinary home for 40 seconds and half a minute of silence, by the board's own code."""
    return read(board(HOME, *TYPED))


@pytest.fixture(scope="module")
def recorded():
    """The same evening, said by the emulated board: the real program with the real task."""
    return read((RECORDED / "guard_lines.jsonl").read_bytes().splitlines(keepends=True))


@pytest.fixture(params=["evening", "recorded"])
def said(request):
    return request.getfixturevalue(request.param)


# --------------------------------------------------------------------------- #
# the values that were fed in
# --------------------------------------------------------------------------- #
def test_the_counts_add_up_to_the_frames_that_were_there(said):
    true = air.truth(HOME)
    lines = of(protocol.Count, said)
    skipped = max(s.lost for s in of(protocol.Status, said))
    assert skipped <= len(HOME) // 100
    for name in ("mgmt", "data", "ctrl", "beacon", "retry", "deauth", "disassoc", "auth",
                 "assoc", "rts", "cts", "bytes"):
        total = sum(getattr(line, name) for line in lines)
        slack = skipped * (1504 if name == "bytes" else 1)
        assert true.counts[name] - slack <= total <= true.counts[name], name
    assert max(line.nav_max for line in lines) == true.nav_max
    assert {line.channel for line in lines} == {6}
    assert all(5000 <= line.ms <= 7000 for line in lines[:7])


def test_the_roster_names_everybody_with_the_right_numbers(said):
    true = air.truth(HOME)
    seen, sums = {}, {n: Counter() for n in ("frames", "data", "to")}
    for roster in of(protocol.Roster, said):
        assert roster.more == 0 and 0 <= roster.part < roster.of
        for s in roster.stations:
            seen[s.mac] = s
            for name, counter in sums.items():
                counter[s.mac] += getattr(s, name) or 0
    assert set(seen) == {p.mac for p in air.POINTS} | {d.mac for d in air.DEVICES}
    skipped = max(s.lost for s in of(protocol.Status, said))
    for device in air.DEVICES:
        mac, got = device.mac, seen[device.mac]
        assert true.sent[mac] - skipped <= sums["frames"][mac] <= true.sent[mac]
        assert true.locked[mac] - skipped <= sums["data"][mac] <= true.locked[mac]
        assert true.to[mac] - skipped <= sums["to"][mac] <= true.to[mac]
        assert abs(got.rssi - device.rssi) <= 5 and got.bssid == device.ap and not got.ap
    for point in air.POINTS:
        got = seen[point.mac]
        assert got.ap and got.channel == point.channel and got.open is not point.locked
        assert abs(got.rssi - point.rssi) <= 2
    assert seen[air.ROUTER].ssid == "Lab-WiFi"
    assert seen[air.NEIGHBOUR].ssid == 'Next "door" \\ é'
    assert seen[air.LAMP].ssid == "Lab-WiFi"               # that of its access point
    assert "\n" not in seen[air.UPSTAIRS].ssid and seen[air.UPSTAIRS].ssid.startswith("Upstairs")


def test_the_beacons_are_the_ones_that_were_heard(said):
    true = air.truth(HOME)
    clocks = {}
    for f in HOME:
        if f.data[:1] == b"\x80":
            by = ":".join(f"{b:02X}" for b in f.data[10:16])
            clocks[by, int.from_bytes(f.data[24:32], "little")] = \
                int.from_bytes(f.data[22:24], "little") >> 4
    heard = Counter()
    for line in of(protocol.Beacons, said):
        for p in line.points:
            heard[p.bssid] += p.heard
            assert clocks[p.bssid, p.clock_us] == p.number and p.interval == 100
            assert p.at_ms <= line.uptime_ms + 2000
    skipped = max(s.lost for s in of(protocol.Status, said))
    for mac in (air.ROUTER, air.NEIGHBOUR):
        assert true.beacons[mac] - skipped <= heard[mac] <= true.beacons[mac]
    assert air.UPSTAIRS not in heard                       # its beacon names another channel


def test_the_share_of_beacons_is_right(evening):
    """5 % of the router's beacons and 20 % of the neighbour's were left out of the recording."""
    meter, share = beacons.Meter(), {}
    for line in of(protocol.Beacons, evening)[:4]:
        for mac, tally in meter.feed(line).items():
            share.setdefault(mac, []).append(tally.share)
            assert not tally.double
    assert statistics.mean(share[air.ROUTER]) == pytest.approx(.95, abs=.03)
    assert statistics.mean(share[air.NEIGHBOUR]) == pytest.approx(.80, abs=.06)


def test_following_a_device_counts_its_frames_and_never_falls_silent(said):
    true, lines = air.truth(HOME), of(protocol.Track, said)
    skipped = max(s.lost for s in of(protocol.Status, said))
    assert {line.mac for line in lines} == {air.PHONE}
    total = sum(line.frames for line in lines)
    assert true.sent[air.PHONE] - skipped - 2 <= total <= true.sent[air.PHONE]
    for line in lines:
        assert 200 <= line.ms <= 2500
        assert (line.rssi is None) == (line.frames == 0)
        if line.frames:
            assert min(true.rssi[air.PHONE]) <= line.rssi <= line.best <= max(true.rssi[air.PHONE])


def test_the_kept_frames_are_the_real_ones(said):
    there = {f.data[:36] for f in HOME if f.data[:1] == b"\x80"} | {
        f.data[:26] for f in HOME if f.data[:1] in (b"\xc0", b"\xa0")}
    series = {}
    for line in of(protocol.Proof, said):
        series.setdefault((line.id, line.why), []).append(line)
    assert {why for _, why in series} >= {"asked", "burst"}
    for parts in series.values():
        assert [p.part for p in parts] == list(range(parts[0].of))
        rows = [row for p in parts for row in p.rows]
        assert rows or len(parts) == 1                     # nothing kept yet: one line says so
        assert all(row[3] in there for row in rows)
        assert [row[0] for row in rows] == sorted(row[0] for row in rows)
    full = max(series.values(), key=lambda parts: sum(len(p.rows) for p in parts))
    kicks = [row for p in full for row in p.rows if row[3][:1] != b"\x80"]
    assert len(kicks) == sum(f.data[:1] in (b"\xc0", b"\xa0") for f in HOME)


def test_waves_that_do_not_change_score_low_and_changing_ones_high(board):
    def scores(moving):
        said = read(board(air.home(30, kicks=False, moving=moving), *TYPED[:3]))
        lines = [m for m in of(protocol.Motion, said) if m.samples]
        assert {m.bssid for m in lines} == {air.ROUTER} and all(m.rssi for m in lines)
        return [m.score for m in lines if m.uptime_ms > 17000]
    assert statistics.median(scores(False)) <= 10
    assert statistics.median(scores(True)) >= 100


# --------------------------------------------------------------------------- #
# the waves of everybody
# --------------------------------------------------------------------------- #
STAMPED = {"at the beginning": False, "at the end": True}      # nobody says which one the chip does
WHO = {air.ROUTER: True, air.NEIGHBOUR: True, air.UPSTAIRS: True, air.CAMERA: False,
       air.LAPTOP: False, air.LAMP: False, air.PHONE: False}   # access point or not


def _asked(board, frames, *more):
    raw = board(frames, f"0:guard own {air.ROUTER}", "500:guard waves on", "15000:guard waves on",
                *more, "rest=8000")
    return [json.loads(line) for line in raw], read(raw)


@pytest.fixture(scope="module", params=STAMPED)
def waves(request, board):
    return _half_a_minute(board, STAMPED[request.param])


def _half_a_minute(board, ends):
    """Half a minute in which every device is asked in turn, the last five seconds on the faster
    line: (the frames, the lines, the same as the Pi reads them)."""
    frames = air.everybody(30, ends=ends, moving=(air.LAMP,))
    return frames, *_asked(board, frames, "15001:guard fast", "20000:guard slow")


@pytest.fixture(scope="module", params=[*STAMPED, "by the emulated board"])
def told(request, board):
    """The same, and once more what the emulated board said with the real task."""
    if request.param in STAMPED:
        return _half_a_minute(board, STAMPED[request.param])
    raw = (RECORDED / "guard_waves.jsonl").read_bytes().splitlines(keepends=True)
    return None, [json.loads(line) for line in raw], read(raw)


def _senders(said):
    return {row.number: row for who in of(protocol.Who, said) for row in who.rows}


def test_everybody_has_a_number_and_a_stranger_only_that(told):
    rows = _senders(told[2]).values()
    named = {row.mac: row for row in rows if row.mac}
    assert set(named) == set(WHO) and all(named[mac].ap is ap for mac, ap in WHO.items())
    router = named[air.ROUTER]
    assert all(row.own == (row.point == router.number) for row in rows)
    strangers = [row for row in rows if not row.mac]
    assert [row.point for row in strangers] == [named[air.NEIGHBOUR].number]


def test_no_wave_stands_under_a_wrong_number(told):
    lines = told[1]
    assert air.misnamed(lines) == []
    how = [line["how"] for line in lines if "how" in line]
    waves, broken, met, receipts, answers, bonds, named, stamps = how[-1]
    assert waves >= met >= named > 0 and broken == 0 and receipts >= answers + bonds
    assert answers > 200 and bonds > 10 and abs(stamps) >= 4


def test_the_raw_waves_come_in_full_rows_with_the_rate_of_their_frames(told):
    rows = [row for line in of(protocol.Shapes, told[2]) for row in line.raw.rows]
    assert len(rows) > 200 and {len(line.rows) for line in of(protocol.Shapes, told[2])} <= {1, 2}
    receipts = {row[6] for row in rows if row[2] != "t"}
    assert receipts == {9} and {row[6] for row in rows} >= {9, 11, 13, 19, 23}


def test_the_receipts_that_nobody_can_name_come_with_their_access_point(told):
    said = told[2]
    points = {n for n, row in _senders(said).items() if row.ap}
    rows = [row for line in of(protocol.Shapes, said) for row in line.raw.rows]
    nameless = [row for row in rows if row[1] < 0]
    assert len(nameless) > 20 and {row[2] for row in nameless} == {"n"}
    assert {-1 - row[1] for row in nameless} <= points
    assert "n" not in {row[2] for line in of(protocol.Shapes, said) for row in line.rows}


def test_the_pis_own_receipts_can_be_left_away(board):
    """The Pi stands beside the board: it is heard with -20 dBm, all others with less than -50."""
    def nameless(limit):
        lines, said = _asked(board, air.everybody(20), "3000:guard fast", "3500:guard fast",
                             f"4000:guard waves on{limit}")
        assert air.misnamed(lines) == []
        return Counter((row[3] or -99) > -40 for line in of(protocol.Shapes, said)
                       if 4600 < line.uptime_ms < 15_000 for row in line.raw.rows if row[1] < 0)
    every, others = nameless(""), nameless(" -40")
    assert every[True] > 100 and others[True] == 0 and others[False] >= every[False] > 20


@pytest.mark.parametrize("ends", STAMPED.values(), ids=STAMPED)
def test_nor_when_half_of_all_is_not_heard(board, ends):
    for seed in range(4):
        frames = air.everybody(20, seed=seed, asked=120, ends=ends, unread=.5)
        lines, _ = _asked(board, frames, "3000:guard fast", "3500:guard fast")
        assert sum(len(line["w"]) for line in lines if line["t"] == "guard_raw") > 1000
        assert air.misnamed(lines) == []


def test_only_the_line_beside_which_somebody_moves_is_restless(waves):
    frames, _, said = waves
    number = {row.mac: n for n, row in _senders(said).items()}
    scores, samples = {}, Counter()
    for line in of(protocol.Waves, said):
        for row in line.rows:
            samples[row.number] += row.samples
            if line.uptime_ms > 2000 and row.samples:
                scores.setdefault(row.number, []).append(row.score)
    there = Counter(f.by for f in frames if f.shape is not None)
    assert statistics.median(scores[number[air.LAMP]]) >= 25
    for mac in (air.ROUTER, air.CAMERA, air.LAPTOP, air.PHONE, air.NEIGHBOUR):
        assert statistics.median(scores[number[mac]]) <= 10, mac
        assert there[mac] / 6 < samples[number[mac]] <= there[mac], mac
    rssi = [row.rssi for line in of(protocol.Waves, said) for row in line.rows
            if row.number == number[air.CAMERA] and row.rssi is not None]
    assert abs(statistics.median(rssi) + 67) <= 2


def test_the_lines_come_four_times_a_second_and_end_when_nobody_asks(waves):
    _, _, said = waves
    at = [line.uptime_ms for line in of(protocol.Waves, said)]
    assert 750 <= at[0] <= 1000 and 34_000 < at[-1] <= 35_000       # asked for the last time at 15 s
    steps = [b - a for a, b in zip(at, at[1:]) if b < 30_000]
    assert min(steps) >= 250 and statistics.mean(steps) < 300 and max(steps) < 700
    assert of(protocol.Status, said)[-1].waves is False


def test_the_raw_waves_only_come_on_the_faster_line_and_never_too_many(waves):
    _, lines, said = waves
    rows = of(protocol.Shapes, said)
    at = [line.uptime_ms for line in rows]
    assert 15_000 <= at[0] < 15_200 and 19_800 < at[-1] <= 20_000
    size = sum(len(json.dumps(line, separators=(",", ":"))) + 1 for line in lines
               if line["t"] == "guard_raw")
    assert 80_000 < size <= 5.1 * 38_000
    assert all(ago <= 510 for line in rows for ago, *_ in line.rows)


def _on_the_air(frames):
    """When each wave was sent, in milliseconds: by its sender's shape and the gains with it."""
    at, out = 0, {}
    for frame in frames:
        at += frame.gap_us
        if frame.shape is not None:
            out.setdefault(tuple(air.gains(frame.shape)), []).append((at + frame.late_us) / 1000)
    return out


def test_every_raw_wave_is_told_once_and_with_the_time_when_it_was_on_the_air(waves):
    """To a tenth of a millisecond, however late the board got it: only one shift for all of them,
    because nobody can say how long the shortest way from the chip to us takes. (In the recording a
    frame that is stamped at its end is heard before that: so the shift can be larger there.)"""
    frames, _, said = waves
    sent = _on_the_air(frames)
    rows = [(line.uptime_ms - ago / 10, sent[agc, fft]) for line in of(protocol.Shapes, said)
            for ago, _number, _how, _dbm, agc, fft, _rate, _iq in line.raw.rows]
    near = [[t for t in times if abs(t - at) < 3] for at, times in rows]
    shift = statistics.median(at - t[0] for (at, _), t in zip(rows, near) if len(t) == 1)
    assert -2.5 < shift < .3
    told = Counter()
    for at, times in rows[len(rows) // 4:]:                          # first it learns the shift
        around = [t for t in times if abs(at - shift - t) < .2]      # the same sender may have sent
        assert around                                                # twice in so short a time
        told[around[0], len(around)] += 1
    assert len(rows) > 400 and all(n <= there for (_t, there), n in told.items())


def test_the_shape_is_made_of_the_raw_wave_as_the_board_makes_its_own(board, tmp_path):
    """The very code of the board beside that of the Pi, with the waves that can overflow, too."""
    chance = random.Random(8)
    some = [chance.randbytes(104) for _ in range(300)]
    some += [bytes(104), b"\x80" * 104, b"\x80\x80" + bytes(102), b"\x7f" * 104, b"\x01" * 104]
    some += [bytes(chance.choice((0, 1, 2, 255)) for _ in range(104)) for _ in range(50)]
    source = tmp_path / "shape.cpp"
    source.write_text(f"""#include "{ROOT}/deploy/esp-guard/src/guard_talk.h"
        #include <stdio.h>
        int main() {{ int8_t iq[104]; uint8_t out[52];
          while (fread(iq, 1, 104, stdin) == 104) {{
            guard::shape_of(iq, out); fwrite(out, 1, 52, stdout); }} }}""")
    subprocess.run(["g++", "-std=c++17", "-O1", "-w", "-o", str(tmp_path / "shape"), str(source)],
                   check=True)
    said = subprocess.run([str(tmp_path / "shape")], input=b"".join(some), capture_output=True,
                          check=True).stdout
    assert said == b"".join(map(protocol.shape_of, some))


def test_a_beam_brings_more_of_one_line_for_five_seconds(board):
    """The router answers a hundred times a second; a line gets 33 without a beam."""
    frames = air.everybody(16, asked=100, moving=(air.LAMP,))
    lines, said = _asked(board, frames, "3000:guard fast", "3500:guard fast")
    number = next(n for n, row in _senders(said).items() if row.mac == air.ROUTER)
    more, _ = _asked(board, frames, "3000:guard fast", "3500:guard fast",
                     f"6000:guard beam {number}")

    def told(lines, start, end):
        return sum(row[1] == number for line in lines if line["t"] == "guard_raw"
                   for row in line["w"] if start <= line["up"] < end) / (end - start) * 1000

    assert told(more, 6500, 11_000) > 1.4 * told(lines, 6500, 11_000)
    assert abs(told(more, 12_000, 16_000) - told(lines, 12_000, 16_000)) < 6
    scores = [[line["l"] for line in some if line["t"] == "guard_lines"] for some in (lines, more)]
    assert sum(row[2] for row in sum(scores[0], []) if row[0] == number) == pytest.approx(
        sum(row[2] for row in sum(scores[1], []) if row[0] == number), rel=.05)
    assert air.misnamed(more) == []


def test_ten_lines_a_second_tell_every_frame_once(evening):
    """Each one goes on where the last one ended, so what one of them left out is in the next."""
    lines = of(protocol.Live, evening)
    assert 165 <= len(lines) <= 200                        # 20 seconds, beside all other lines
    start, end = lines[0].uptime_ms - lines[0].ms, lines[-1].uptime_ms
    assert start == 5000 and 24_000 < end <= 25_200
    at, there = 0, []
    for frame in HOME:
        at += frame.gap_us
        if (start - 1) * 1000 < at <= end * 1000:
            there.append(frame)
    true = air.truth(there).counts
    for name in ("mgmt", "data", "ctrl", "bytes"):
        assert sum(getattr(line, name) for line in lines) == true[name] > 0, name
    assert sum(line.kicks for line in lines) == true["deauth"] + true["disassoc"] > 0


def test_the_live_lines_follow_each_other(said):
    lines = of(protocol.Live, said)
    assert len(lines) >= 100
    for a, b in zip(lines, lines[1:]):
        # The board's uptime and its ticks do not begin at the same moment.
        assert abs(b.uptime_ms - a.uptime_ms - b.ms) <= 1 and b.ms >= 100
    assert max(line.ms for line in lines) < 1500           # also while a roster is told


def test_the_temperature_stands_in_both_lines(said):
    assert {line.temp for line in of(protocol.Count, said)} == {53}
    status = [s for s in of(protocol.Status, said) if s.uptime_ms > 10_000]
    assert status and {s.temp for s in status} == {53}


def test_the_recorded_board_says_how_long_it_took():
    lines = [json.loads(line) for line in (RECORDED / "guard_lines.jsonl").read_bytes().splitlines()]
    status = [line for line in lines if line["t"] == "guard_status"]
    for line in status:
        assert all((name in line) == line["on"] for name in ("cb", "slow", "looked"))
        assert ("avg" in line) == bool(line.get("looked"))
        assert line.get("slow", 0) <= line.get("looked", 0)
    assert sum(line.get("looked", 0) for line in status) > 1000


def test_the_pace_of_the_lines(evening):
    def steps(kind, name="uptime_ms"):
        at = sorted({getattr(line, name) for line in of(kind, evening)})
        return [b - a for a, b in zip(at, at[1:])]
    assert all(4900 <= s <= 5600 for s in steps(protocol.Count))
    assert all(9900 <= s <= 10600 for s in steps(protocol.Beacons))
    assert all(29900 <= s <= 30600 for s in steps(protocol.Roster))
    assert all(240 <= s <= 800 for s in steps(protocol.Motion))


def test_the_same_when_the_boards_clock_runs_over(board, evening):
    """The ticks begin again after 49.7 days, their sign changes after 24.8."""
    for start in (2 ** 32 - 20_000, 2 ** 31 - 20_000):
        assert read(board(HOME, f"clock={start}", *TYPED)) == evening


# --------------------------------------------------------------------------- #
# what anybody can send
# --------------------------------------------------------------------------- #
def test_hostile_frames_make_no_broken_line(board):
    said = read(board(air.hostile(12000), "0:guard proof", "3000:guard proof"))
    names = {s.ssid for r in of(protocol.Roster, said) for s in r.stations}
    assert len(names) > 3 and all(name.isprintable() or not name for name in names)
    assert sum(len(r.stations) for r in of(protocol.Roster, said)) > 20


def test_a_crowd_of_access_points_in_several_lines_calls_nobody_silent(board):
    frames = []
    points = [f"02:00:00:00:07:{n:02X}" for n in range(9)]
    for k in range(300):
        for n, mac in enumerate(points):
            frames.append(air.beacon(mac, b"n%d" % n * 6, k, (k + 1) * 102_400, rssi=-50 - n,
                                     gap_us=102_400 if n == 0 else 0))
    said = of(protocol.Beacons, read(board(frames, "rest=1000")))
    assert len(said) >= 10                                 # 9 of them: five lines for one round
    meter = beacons.Meter()
    tallies = [tally for line in said for tally in meter.feed(line).values()]
    assert tallies and all(tally.heard > 0 for tally in tallies)


# --------------------------------------------------------------------------- #
# the commands
# --------------------------------------------------------------------------- #
VERBS = ("NONE STATUS ON OFF PROOF TRACK TRACK_OFF MOTION MOTION_OFF OWN KEEP NARROW "
         "QUICK FAST SLOW WAVES WAVES_OFF BEAM").split()


def understood(board, text):
    done = subprocess.run([str(board.program), "read"], input=text, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    rows = [line.split() for line in done.stdout.splitlines()]
    return [(VERBS[int(verb)], "" if mac == "-" else mac) for verb, mac in rows]


def test_the_board_understands_every_command_of_the_pi(board):
    mac = "02:00:00:00:20:01"
    all_of_them = {protocol.command("status"): ("STATUS", ""), protocol.command("on"): ("ON", ""),
                   protocol.command("off"): ("OFF", ""), protocol.command("proof"): ("PROOF", ""),
                   protocol.command("quick"): ("QUICK", ""),
                   protocol.command("track", mac): ("TRACK", mac),
                   protocol.command("track", "off"): ("TRACK_OFF", ""),
                   protocol.command("motion", "on", mac): ("MOTION", mac),
                   protocol.command("motion", "off"): ("MOTION_OFF", ""),
                   protocol.command("own", mac): ("OWN", mac),
                   protocol.command("waves", "on"): ("WAVES", ""),
                   protocol.command("waves", "on", "-40"): ("WAVES", "-40"),
                   protocol.command("waves", "off"): ("WAVES_OFF", ""),
                   protocol.command("beam", "12,3,87"): ("BEAM", "12,3,87"),
                   cable.COMMANDS[cable.FAST].decode().strip(): ("FAST", ""),
                   cable.COMMANDS[cable.USUAL].decode().strip(): ("SLOW", "")}
    assert understood(board, "\n".join(all_of_them) + "\n") == list(all_of_them.values())
    assert all(len(line) <= 47 and len(line.split()) <= 4 for line in all_of_them)
    assert {verb for verb, _ in all_of_them.values()} == set(VERBS) - {"NONE", "KEEP", "NARROW"}


def test_what_the_pi_refuses_to_send_does_nothing_on_the_board(board):
    """But for the two commands that belong to the kit alone."""
    for line in ("guard", "guard nonsense", "guard track", "guard track FF:FF:FF:FF:FF:FF",
                 "guard track 02:00:00:00:20", "guard motion on", "guard own off", "guard on now",
                 "guard beam", "guard beam 1,2,3,4", "guard beam 1,", "guard beam ,1",
                 "guard beam x", "guard beam 0001", "guard beam 256", "guard beam -1",
                 "guard beam 1 2", "guard waves", "guard waves on 40", "guard waves on -",
                 "guard waves on -0", "guard waves on -128", "guard waves on -4x",
                 "guard waves on -0040", "guard waves off -40"):
        assert not protocol.is_command(line)
        verb, mac = understood(board, line + "\n")[0]
        assert mac == "" and verb in ("NONE", "TRACK", "MOTION", "OWN"), line
    for line in ("guard keep", "guard narrow"):
        assert not protocol.is_command(line)
        assert understood(board, line + "\n")[0][0] in ("KEEP", "NARROW")


# --------------------------------------------------------------------------- #
# the Pi's bridge, as it is, with a board that has the addition
# --------------------------------------------------------------------------- #
class _Port:
    """A serial port that plays a recording in odd pieces."""

    def __init__(self, data):
        self.data, self.at, self.sent = data, 0, []

    def read(self, size=1):
        n = min(size, 1 + self.at * 7 % 61)
        piece = self.data[self.at:self.at + n]
        self.at += len(piece)
        if not piece:
            time.sleep(.005)
        return piece

    @property
    def in_waiting(self):
        return len(self.data) - self.at

    def write(self, data):
        self.sent.append(data)
        return len(data)

    def close(self):
        pass


def _until(what, seconds=60.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if what():
            return True
        time.sleep(.02)
    return False


def _heard(tmp_path, raw):
    """What the bridge makes of these bytes: (status, detections, results, everything)."""
    port, frames = _Port(raw), []
    bridge = EspBridge(Config(root=tmp_path, esp_serial_port="/dev/recorded"),
                       serial_factory=lambda *_a, **_k: port)
    bridge.add_tap(lambda frame: frames.append(frame))
    bridge.start()
    try:
        assert _until(lambda: port.at == len(raw))
        time.sleep(.1)
        return bridge.latest_status(), bridge.latest_result("search_result"), frames
    finally:
        bridge.stop()


def test_the_old_lines_reach_the_bridge_as_before(tmp_path):
    """The emulated board's whole talk, once with the lines of the addition, once without."""
    whole = (RECORDED / "guard_board.txt").read_bytes()
    ours = (b'{"t":"guard_', b'{"t":"wifi_roster"')
    old = b"".join(line for line in whole.splitlines(keepends=True) if not line.startswith(ours))
    assert len(old) < len(whole)
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    status, search, frames = _heard(tmp_path / "a", whole)
    status_, search_, frames_ = _heard(tmp_path / "b", old)
    assert status and search and frames_

    def bare(frame):
        return {k: v for k, v in frame.items() if k not in ("at", "ts", "received_at")}
    kept = [bare(f) for f in frames if protocol.parse(f) is None]
    assert kept == [bare(f) for f in frames_]
    assert bare(status) == bare(status_) and bare(search) == bare(search_)
    assert sum(protocol.parse(f) is not None for f in frames) == \
        sum(line.startswith(ours) for line in whole.splitlines())


def _emulated_port(**kw):
    """pyserial on a pseudo-terminal. The project's tests open no real port (conftest.py), and
    this one does not either: it refuses everything else."""
    from serial.serialposix import Serial
    assert kw["port"].startswith("/dev/pts/"), kw["port"]
    return Serial(**kw)


def test_the_bridge_and_the_emulated_board(tmp_path):
    """The real bridge through pyserial, the real program of the chip behind it. Only where the
    bench has built it (``ESP_GUARD_BENCH`` names its folder)."""
    folder = os.environ.get("ESP_GUARD_BENCH")
    if not folder or not (Path(folder) / "air/joined/firmware.flash").exists():
        pytest.skip("the emulated board is not built: deploy/esp-guard/test/prove.sh does it")
    chip = _of_the_bench("chip")
    said, heard = [], []
    with chip.on_a_port(Path(folder) / "air/joined/firmware.flash", "beat=700 det=300",
                        air.tape(HOME)) as port:
        bridge = EspBridge(Config(root=tmp_path, esp_serial_port=port),
                           serial_factory=_emulated_port)
        bridge.add_tap(lambda frame: (heard.append(frame), said.append(protocol.parse(frame))))
        bridge.start()
        try:
            def status():
                return ([s for s in said if isinstance(s, protocol.Status)] or [None])[-1]
            assert _until(lambda: status() is not None), "no guard_status after the start"
            assert status().on is False and bridge.latest_status() is not None
            assert bridge.send_command(protocol.command("on"))
            assert _until(lambda: status().on)
            assert bridge.send_command(protocol.command("track", air.PHONE))
            assert _until(lambda: status().track == air.PHONE)
            assert bridge.send_command("play 3000")
            assert bridge.send_command("search 10")
            assert _until(lambda: bridge.latest_result("search_result") is not None)
            assert _until(lambda: any(isinstance(s, protocol.Count) and s.data for s in said))
            # The faster cable, with the real program on the other side. (A pseudo-terminal has no
            # speed: tests/radio/test_cable.py shows what a wrong one does.)
            bridge.want_fast(True)
            assert _until(lambda: bridge._cable.speed == cable.FAST and not bridge._cable.holding)
            speeds = [s.baud for s in said if isinstance(s, protocol.Speed)]
            assert speeds[:2] == [cable.FAST] * 2 and set(speeds) == {cable.FAST}
            assert bridge.send_command("search 7")
            assert _until(lambda: any(f.get("t") == "search_result" and f["passes"] == 7
                                      for f in heard))
            bridge.want_fast(False)
            assert _until(lambda: bridge._cable.speed == cable.USUAL and not bridge._cable.holding)
            assert bridge.send_command(protocol.command("off"))
            assert _until(lambda: not status().on)
        finally:
            bridge.stop()



def test_what_the_board_says_about_the_blocks_that_it_gave_back(tmp_path):
    """The line of ``struct Blocks`` by the board's own code: the Pi finds both counts in it."""
    if not shutil.which("g++"):
        pytest.skip("no g++ on this machine: the board's code cannot be compiled here")
    source, program = tmp_path / "blocks.cpp", tmp_path / "blocks"
    source.write_text(f"""#include "{ROOT}/deploy/esp-guard/src/guard_talk.h"
#include <cstdio>
using namespace guard;
int main() {{
  char out[LINE_LONGEST + 1];
  Blocks b = {{}};
  fwrite(out, 1, static_cast<size_t>(write_blocks(out, b, 7)), stdout);
  b.shorts = 31; b.many = 1; b.word = 0xC003E8A4; b.head = 0x8000; b.odd = 2;
  fwrite(out, 1, static_cast<size_t>(write_blocks(out, b, 5000)), stdout);
}}""")
    subprocess.run(["g++", *FLAGS, "-o", str(program), str(source)], check=True)
    nothing, some = subprocess.run([str(program)], capture_output=True, check=True).stdout.splitlines(True)
    assert read([nothing, some]) == [protocol.Blocks(0, 0, 7), protocol.Blocks(31, 2, 5000)]
    word, head = (int(json.loads(some)["last"][k], 16) for k in (1, 4))
    assert word >> 12 & 0xfff == 62 and head >> 8 & 0x3ff == 128     # what was there, and the wave it announced
