# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core.esp_link: the command allow-list, the bounded spool, the snapshot's freshness, the
request/answer queue and the reading of the nRF24 frames. Files in tmp_path only; the
"device" is a function."""
from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

import pytest

from core import esp_link as L
from core.config import Config

PORT = "/dev/fake"
FIX = Path(__file__).resolve().parents[1] / "dashboard" / "fixtures"


def fixture(name):
    return json.loads((FIX / f"{name}_sample.json").read_text(encoding="utf-8"))


class Clock:
    def __init__(self, t=None):
        self.t = time.time() if t is None else t

    def __call__(self):
        return self.t


class Device:
    """A bridge without a serial port: what it 'sends' is recorded, and `replies` maps a
    command's first word to the frames the ESP answers with."""

    def __init__(self, tmp_path, *, replies=None, send_ok=True, clock=None):
        self.cfg = Config(root=tmp_path, esp_serial_port=PORT)
        self.clock = clock or Clock()
        self.sent = []
        self.replies = replies or {}
        self.send_ok = send_ok
        self.outbox = []
        self.pub = L.LinkPublisher(self.cfg, PORT, self._send, clock=self.clock,
                                   mono=self.clock)

    def _send(self, text):
        if not self.send_ok:
            return False
        self.sent.append(text)
        self.outbox.extend(self.replies.get(text.split()[0], []))
        return True

    def up(self):
        self.pub.connected()
        self.pub.frame(fixture("heartbeat"))
        self.clock.t += 1.1
        self.pub.tick()
        return self

    def turn(self, _seconds=0.0):
        """One turn of the bridge's reader loop; usable as request_command's `sleep`."""
        self.clock.t += 0.3
        frames, self.outbox = self.outbox, []
        for f in frames:
            self.pub.frame(f)
        self.pub.tick()

    @property
    def dir(self):
        return L.link_dir(self.cfg)

    def queue(self, name, **request):
        body = {"cmd": "status", "expires_at": self.clock.t + 20, **request}
        (self.dir / "requests" / name).write_text(json.dumps(body), encoding="utf-8")

    def result(self, rid):
        return json.loads((self.dir / "results" / f"{rid}.json").read_text(encoding="utf-8"))


RID = "1766400000000-0123abcd"


# --------------------------------------------------------------------------- #
# the allow-list
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("text,canonical", [
    ("status", "status"), ("diag", "diag"), ("scan", "scan"), ("search", "search"),
    ("scan 1", "scan 1"), ("scan 200", "scan 200"), ("search 007", "search 7"),
    ("  scan   5 ", "scan 5")])
def test_passive_commands_are_accepted(text, canonical):
    assert L.validate_command(text) == canonical


@pytest.mark.parametrize("text", [
    # everything that changes the device or starts its radios
    "start", "stop", "power 3", "ch 6", "ch auto", "en both", "dwell 100", "debug 4",
    "selftest", "help", "r", "w", "b", "u", "v", "c", "f", "i", "wifich 6", "reboot",
    # disguises
    "START", "Scan 5", "scan5", "scan;start", "scan 5;start", "scan 5 start", "status start",
    "scan 5\nstart", "scan 5\r\nstart", "status\n", "\tstatus", "scan 5\x00", "sc\u0430n 5",
    # arguments outside 1..200, or not plain digits
    "scan 0", "scan 201", "scan 1000", "scan -1", "scan 1.5", "scan 0x10", "scan +5",
    "scan 5 5", "search \u0663", "scan 1e2", "diag 1", "status 1",
    # nothing, not text, over the console's limits
    "", "   ", None, 5, ["scan"], b"scan", "scan " + " " * 43 + "5", "scan 1 2 3 4"])
def test_everything_else_is_rejected(text):
    with pytest.raises(L.CommandRejected):
        L.validate_command(text)


def test_console_limits():
    assert L.validate_command("scan" + " " * 42 + "5") == "scan 5"            # 47 characters
    with pytest.raises(L.CommandRejected, match="47"):
        L.validate_command("scan" + " " * 43 + "5")                            # 48
    with pytest.raises(L.CommandRejected, match="4 words"):
        L.validate_command("scan 1 1 1 1")
    longest = max((f"{verb} {L.SWEEP_MAX}" for verb in L.PASSIVE_COMMANDS), key=len)
    assert len(longest) <= L.MAX_COMMAND_CHARS


def test_the_list_never_grows_unnoticed():
    """Adding a command that a scan may send by itself is a decision, not a detail."""
    assert set(L.PASSIVE_COMMANDS) == {"status", "diag", "scan", "search"}


# --------------------------------------------------------------------------- #
# the spool
# --------------------------------------------------------------------------- #
def test_every_frame_is_spooled_with_its_arrival_time(tmp_path):
    d = Device(tmp_path)
    d.pub.connected()
    t0 = d.clock.t
    names = ["heartbeat", "detection", "scan_result", "help_result", "ack", "cmd_error"]
    for name in names:
        d.pub.frame(fixture(name))
        d.clock.t += 2
    window = L.read_frames(d.cfg, t0, d.clock.t)
    assert [r.frame for r in window.records] == [fixture(n) for n in names]
    assert [round(r.at - t0) for r in window.records] == [0, 2, 4, 6, 8, 10]
    assert window.corrupt == 0
    middle = L.read_frames(d.cfg, t0 + 3, t0 + 7)
    assert [r.frame["t"] for r in middle.records] == ["scan_result", "help_result"]


def test_spool_is_bounded_by_size_and_keeps_the_newest(tmp_path, monkeypatch):
    monkeypatch.setattr(L, "SPOOL_MAX_BYTES", 4000)
    d = Device(tmp_path)
    d.pub.connected()
    t0 = d.clock.t
    for n in range(500):
        d.clock.t += 0.01
        d.pub.frame({"t": "heartbeat", "n": n, "pad": "x" * 60})
    sizes = {p.name: p.stat().st_size for p in d.dir.glob("frames*")}
    assert set(sizes) == {"frames.jsonl", "frames.1.jsonl"}
    assert max(sizes.values()) <= 4000
    window = L.read_frames(d.cfg, t0, d.clock.t)
    kept = [r.frame["n"] for r in window.records]
    assert kept == list(range(kept[0], 500))               # contiguous, across both files
    assert len(kept) > 30 and window.oldest_at > t0


def test_spool_is_bounded_by_age(tmp_path):
    d = Device(tmp_path)
    d.pub.connected()
    start = d.clock.t
    for _hour in range(60):
        d.pub.frame({"t": "heartbeat"})
        d.clock.t += 3600
    oldest = L.read_frames(d.cfg, 0, d.clock.t).oldest_at
    assert oldest > start and d.clock.t - oldest <= L.SPOOL_MAX_AGE + 3600
    returned = L.read_frames(d.cfg, 0, d.clock.t).records
    assert returned and d.clock.t - returned[0].at <= L.SPOOL_MAX_AGE


def test_corrupt_lines_are_counted_and_skipped(tmp_path):
    d = Device(tmp_path)
    d.pub.connected()
    good = json.dumps({"at": d.clock.t, "seq": 1, "frame": {"t": "ok"}}).encode()
    bad = [b"garbage", b"\xff\xfe\x00", b"[1,2]", b'{"at":1}', b'{"at":"x","seq":1,"frame":{}}',
           b'{"at":NaN,"seq":1,"frame":{}}', b'{"at":true,"seq":1,"frame":{}}', b'"text"',
           b'{"at":1,"seq":1,"frame":[]}', b"[" * 5000, good[:-9]]
    (d.dir / "frames.jsonl").write_bytes(b"\n".join([*bad[:-1], b"", good, bad[-1], b""]))
    window = L.read_frames(d.cfg, d.clock.t - 5, d.clock.t + 5)
    assert [r.frame for r in window.records] == [{"t": "ok"}]
    assert window.corrupt == len(bad)


def test_a_line_cut_short_by_a_crash_costs_only_itself(tmp_path):
    d = Device(tmp_path)
    d.pub.connected()
    whole = json.dumps({"at": d.clock.t, "seq": 0, "frame": {"t": "before"}})
    (d.dir / "frames.jsonl").write_text(whole + "\n" + whole[:20], encoding="utf-8")
    d.pub.frame({"t": "after"})
    window = L.read_frames(d.cfg, d.clock.t - 5, d.clock.t + 5)
    assert [r.frame["t"] for r in window.records] == ["before", "after"]
    assert window.corrupt == 1


def test_a_line_that_is_being_written_is_not_damage(tmp_path, monkeypatch):
    d = Device(tmp_path)
    d.pub.connected()
    d.pub.frame({"t": "before"})
    line = L._line(L.Record(d.clock.t, 9, {"t": "next"}))
    path, real = d.dir / "frames.jsonl", L._record

    def write(part):
        with open(path, "ab") as fh:
            fh.write(part)

    def record(raw):                             # the rest arrives right after the first half
        if raw == line[:30]:
            write(line[30:])
        return real(raw)
    monkeypatch.setattr(L, "_record", record)
    write(line[:30])
    for expected in (["before"], ["before", "next"]):
        window = L.read_frames(d.cfg, 0)
        assert [r.frame["t"] for r in window.records] == expected and window.corrupt == 0


def test_oversized_frame_is_dropped_not_spooled(tmp_path):
    d = Device(tmp_path)
    d.pub.connected()
    d.pub.frame({"t": "scan_result", "junk": "x" * L.FRAME_MAX_BYTES})
    d.pub.frame({"t": "heartbeat"})
    d.clock.t += 2
    d.pub.tick()
    assert [r.frame["t"] for r in L.read_frames(d.cfg, 0).records] == ["heartbeat"]
    state = L.link_state(d.cfg, PORT, now=d.clock.t)
    assert state.snapshot["counts"]["oversized"] == 1 and state.latest("scan_result") is None


def test_unicode_and_duplicates_survive(tmp_path):
    d = Device(tmp_path)
    d.pub.connected()
    frame = {"t": "detection", "ssid": "Caf\u00e9 \U0001f4f6 \u202e", "bad": "\ud800"}
    d.pub.frame(frame)
    d.pub.frame(frame)                          # the same frame twice is two frames
    records = L.read_frames(d.cfg, 0).records
    assert [r.frame for r in records] == [frame, frame]


def test_reading_during_a_rotation_does_not_double_anything(tmp_path):
    d = Device(tmp_path)
    d.pub.connected()
    d.pub.frame({"t": "a"})
    os.link(d.dir / "frames.jsonl", d.dir / "frames.1.jsonl")   # mid-rotation: one file, two names
    assert len(L.read_frames(d.cfg, 0).records) == 1


def test_no_spool_is_an_empty_window(tmp_path):
    window = L.read_frames(Config(root=tmp_path), 0)
    assert window.records == [] and window.corrupt == 0 and window.oldest_at is None
    assert window.missing_until(0) is None and L.last_recorded(Config(root=tmp_path)) is None


def test_overwritten_frames_are_known_to_be_missing(tmp_path, monkeypatch):
    """A gap the spool made itself is not a silence of the sensor."""
    monkeypatch.setattr(L, "SPOOL_MAX_BYTES", 3000)
    d = Device(tmp_path)
    d.pub.connected()
    t0 = d.clock.t
    beats = 0

    def beat(until):
        nonlocal beats
        while not until():
            assert beats < 200
            d.clock.t += 1
            d.pub.frame(fixture("heartbeat"))
            beats += 1
    beat(lambda: (d.dir / "frames.1.jsonl").exists())          # nothing is lost with two files
    window = L.read_frames(d.cfg, t0)
    assert len(window.records) == beats and window.missing_until(t0) is None

    beat(lambda: L.read_frames(d.cfg, t0).dropped)             # the third one overwrote the first
    d = Device(tmp_path, clock=d.clock)                        # and a restart does not forget it
    d.pub.connected()
    d.pub.frame({"t": "detection"})
    window = L.read_frames(d.cfg, t0)
    lost_until = window.missing_until(t0)
    assert len(window.records) < beats and window.corrupt == 0
    assert lost_until == window.oldest_at == window.records[0].at > t0
    assert window.missing_until(lost_until) is None            # complete from there on
    assert max(p.stat().st_size for p in d.dir.glob("frames*")) <= 3000


def test_when_something_was_last_recorded(tmp_path):
    d = Device(tmp_path)
    d.pub.connected()
    d.pub.frame(fixture("detection"))
    first = d.clock.t
    assert L.last_recorded(d.cfg) == first
    d.clock.t += 60
    d.pub.frame({"t": "scan_result", "pad": "x" * (L.FRAME_MAX_BYTES - 200)})
    assert L.last_recorded(d.cfg) == d.clock.t
    with open(d.dir / "frames.jsonl", "ab") as fh:
        fh.write(b"\x00\xff\n{\n" + b"y" * 500)
    assert L.last_recorded(d.cfg) == d.clock.t                 # what follows it is garbage
    (d.dir / "frames.jsonl").unlink()
    assert L.last_recorded(d.cfg) == first


# --------------------------------------------------------------------------- #
# the detections' own file
# --------------------------------------------------------------------------- #
def heard(at, mac="02:00:00:00:00:01", **over):
    return L.Record(at, int(at * 10), {"t": "detection", "type": "deauth_flood_src", "ssid": "",
                                       "severity": "high", "mac": mac, "channel": 6, **over})


def size(records):
    return sum(len(L._line(r)) for r in records)


def sources(records):
    return sum(r.frame.get("merged_sources", 1) for r in records)


def test_other_frames_cannot_push_a_detection_out(tmp_path, monkeypatch):
    monkeypatch.setattr(L, "SPOOL_MAX_BYTES", 4000)
    d = Device(tmp_path)
    d.pub.connected()
    d.pub.frame(fixture("detection"))
    at = d.clock.t
    for _ in range(300):
        d.clock.t += 1
        d.pub.frame(fixture("heartbeat"))
    window = L.read_frames(d.cfg, 0)
    assert [(r.at, r.count) for r in window.records if r.frame["t"] == "detection"] == [(at, 1)]
    assert window.dropped and window.records[1].at > at + 100


def test_a_flood_of_detections_keeps_what_was_there_before(tmp_path, monkeypatch):
    monkeypatch.setattr(L, "DETECTIONS_MAX_BYTES", 20_000)
    d = Device(tmp_path)
    d.pub.connected()
    t0 = d.clock.t
    d.pub.frame(heard(0, "02:00:00:00:00:AA").frame)
    for n in range(3000):                                      # every one from another address
        d.clock.t += 1
        d.pub.frame(heard(0, f"02:00:00:01:{n >> 8:02X}:{n & 255:02X}").frame)
        if n % 100 == 0:
            assert (d.dir / "detections.jsonl").stat().st_size <= 20_000
    window = L.read_frames(d.cfg, t0)
    assert sum(r.count for r in window.records) == sources(window.records) == 3001
    first = window.records[0]
    assert (first.at, first.count, first.frame["mac"]) == (t0, 1, "02:00:00:00:00:AA")
    assert window.corrupt == 0 and not window.dropped and window.missing_until(t0) is None
    end = t0                                                   # one came every second:
    for r in sorted(window.records, key=lambda r: r.begun):    # no second is left out
        assert r.begun <= end + 1
        end = max(end, r.at)
    assert end == d.clock.t


def test_detections_are_forgotten_after_a_day(tmp_path):
    d = Device(tmp_path)
    d.pub.connected()
    for _hour in range(60):
        d.pub.frame(fixture("detection"))
        d.clock.t += 3600
    assert (d.dir / "detections.jsonl").stat().st_size < 30 * 400
    records = L.read_frames(d.cfg, 0, d.clock.t).records
    assert 22 <= len(records) <= 24 and d.clock.t - records[0].at <= L.SPOOL_MAX_AGE


def test_repeats_within_a_stretch_of_time_are_merged():
    a, b = "02:00:00:00:00:0A", "02:00:00:00:00:0B"
    out = L.condense([heard(0, a), heard(5, b), heard(7, a, channel=11), heard(9, a, ssid="x"),
                      heard(400, a, severity="critical"), heard(599, a), heard(601, a)], 10 ** 6)
    assert [(r.frame["mac"][-1], r.at, r.begun, r.count) for r in out] == [
        ("B", 5, 5, 1), ("A", 7, 7, 1), ("A", 9, 9, 1), ("A", 599, 0, 3), ("A", 601, 601, 1)]
    assert out[3].frame["severity"] == "critical"              # the worst one speaks for all
    assert L.condense(out, 10 ** 6) == out                     # nothing is counted twice


def test_the_flood_gives_way_and_not_what_was_there_before():
    quiet = [heard(30, "02:00:00:00:00:AA", severity="low"), heard(700, "02:00:00:00:00:BB")]
    flood = [heard(1200 + n / 10, f"02:00:00:01:{n >> 8:02X}:{n & 255:02X}", channel=1 + n % 2)
             for n in range(4000)]
    flood += [heard(1700, "02:00:00:00:00:CC")] * 5 + [heard(1750, "02:00:00:00:00:DD",
                                                             severity="critical")]
    out = L.condense(quiet + flood, 20_000)
    assert size(out) <= 20_000
    assert sum(r.count for r in out) == 4008 and sources(out) == 4004
    named = {r.frame["mac"]: r for r in out if r.frame["mac"]}
    assert out[:2] == quiet and len(named) > 30
    assert named["02:00:00:00:00:CC"].count == 5 and "02:00:00:00:00:DD" in named
    rest = [r for r in out if not r.frame["mac"]]              # one per type and channel
    assert sorted(r.frame["channel"] for r in rest) == [1, 2]
    for r in rest:
        assert f"{r.frame['merged_sources']} more sources" in r.frame["evidence"]
        assert 1200 <= r.begun < r.at <= 1600 and r.frame["severity"] == "high"
    again = L.condense(out, 10_000)                            # the numbers survive a second time
    assert sum(r.count for r in again) == 4008 and sources(again) == 4004


@pytest.mark.parametrize("limit", [0, 100, 500, 3000])
def test_condensing_ends_even_when_nothing_fits(limit):
    records = [heard(n * 600, evidence="x" * 100, type=t) for n in range(8)
               for t in ("deauth_flood_src", "evil_twin", ["junk"], None)]
    out = L.condense(records, limit)
    assert size(out) <= limit and L.condense([], limit) == []
    assert out == [] or out[-1].at == 7 * 600                  # the oldest stretch goes first


# --------------------------------------------------------------------------- #
# the snapshot: live, silent, disconnected, stale, absent
# --------------------------------------------------------------------------- #
def state(d, **kw):
    return L.link_state(d.cfg, PORT, now=kw.get("now", d.clock.t))


def test_live_snapshot(tmp_path):
    d = Device(tmp_path).up()
    st = state(d)
    assert st.live and st.holds_port and st.reason == ""
    assert st.latest("heartbeat") == fixture("heartbeat")
    assert st.latest("scan_result") is None


def test_no_snapshot_is_absent(tmp_path):
    st = L.link_state(Config(root=tmp_path), PORT)
    assert st.status == "absent" and not st.live and not st.holds_port


def test_snapshot_goes_stale(tmp_path):
    d = Device(tmp_path).up()
    assert state(d, now=d.clock.t + L.SNAPSHOT_MAX_AGE - 1).live
    st = state(d, now=d.clock.t + 300)
    assert st.status == "stale" and "5 min ago" in st.reason and not st.holds_port


def test_snapshot_from_the_future_is_not_trusted(tmp_path):
    d = Device(tmp_path).up()
    assert state(d, now=d.clock.t - 2).live                    # a small clock step is fine
    st = state(d, now=d.clock.t - 3600)
    assert st.status == "stale" and "clock" in st.reason


def test_bridge_whose_process_died_is_stale(tmp_path):
    d = Device(tmp_path).up()
    gone = subprocess.Popen(["true"])
    gone.wait()
    path = d.dir / "snapshot.json"
    snap = json.loads(path.read_text())
    path.write_text(json.dumps({**snap, "pid": gone.pid}))
    st = state(d)
    assert st.status == "stale" and "ended" in st.reason


def test_silent_esp_is_not_live_but_the_port_is_held(tmp_path):
    d = Device(tmp_path)
    d.pub.connected()
    d.clock.t += 6
    d.pub.tick()
    st = state(d)
    assert (st.status, st.holds_port) == ("silent", True) and "sent nothing yet" in st.reason
    d.pub.frame(fixture("heartbeat"))
    d.clock.t += 6
    d.pub.tick()
    assert state(d).live
    for _ in range(20):                                        # the bridge lives, the ESP hangs
        d.clock.t += 5
        d.pub.tick()
    st = state(d)
    assert st.status == "silent" and "silent for" in st.reason


def test_disconnect_and_close_are_published(tmp_path):
    d = Device(tmp_path).up()
    d.pub.disconnected("device unplugged")
    st = state(d, now=d.clock.t + 9999)                        # written once, never goes stale
    assert st.status == "disconnected" and "device unplugged" in st.reason
    assert not st.holds_port
    d.pub.connected()
    assert state(d).status == "silent"                         # the old frames do not count
    d.pub.close()
    assert "switched off" in state(d).reason and not state(d).holds_port


def test_absent_port_is_not_written_over_and_over(tmp_path):
    d = Device(tmp_path)
    d.pub.disconnected("no such file")
    path = d.dir / "snapshot.json"
    first = path.stat().st_ino
    for _ in range(5):
        d.clock.t += 60
        d.pub.disconnected("no such file")
        d.pub.tick()
    assert path.stat().st_ino == first


def test_a_second_bridge_without_the_port_leaves_the_first_alone(tmp_path):
    d = Device(tmp_path).up()
    path = d.dir / "snapshot.json"
    snap = {**json.loads(path.read_text()), "pid": os.getppid()}   # another, living process
    path.write_text(json.dumps(snap))
    other = L.LinkPublisher(d.cfg, PORT, lambda c: True, clock=d.clock, mono=d.clock)
    other.disconnected("busy")
    other.close()
    assert json.loads(path.read_text()) == snap


def test_snapshot_of_another_port_is_not_ours(tmp_path):
    d = Device(tmp_path).up()
    st = L.link_state(d.cfg, "/dev/other", now=d.clock.t)
    assert st.status == "absent" and "/dev/fake" in st.reason


@pytest.mark.parametrize("content", [b"", b"{", b"[]", b"null", b"\xff\xff", b"{}",
                                     b'{"running":true,"connected":true,"port":"/dev/fake"}',
                                     b'{"running":true,"connected":true,"port":"/dev/fake",'
                                     b'"updated_at":"now","pid":"x","latest":[]}'])
def test_unreadable_snapshot_is_never_live(tmp_path, content):
    cfg = Config(root=tmp_path)
    L.link_dir(cfg).mkdir(parents=True)
    (L.link_dir(cfg) / "snapshot.json").write_bytes(content)
    st = L.link_state(cfg, PORT)
    assert not st.live and st.reason and st.latest("heartbeat") is None


def test_snapshot_writes_are_throttled(tmp_path, monkeypatch):
    d = Device(tmp_path).up()
    writes = []
    real = L._write_json
    monkeypatch.setattr(L, "_write_json", lambda p, data: (writes.append(p.name), real(p, data)))
    for _ in range(100):                                       # 10 s with a frame every 0.1 s
        d.clock.t += 0.1
        d.pub.frame({"t": "status_result"})
        d.pub.tick()
    assert 8 <= writes.count("snapshot.json") <= 11
    writes.clear()
    for _ in range(100):                                       # 10 s of silence
        d.clock.t += 0.1
        d.pub.tick()
    assert 1 <= writes.count("snapshot.json") <= 3


def test_a_full_disk_never_reaches_the_reader_loop(tmp_path, monkeypatch, caplog):
    d = Device(tmp_path).up()

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(L, "_write_json", full)
    monkeypatch.setattr(L.os, "replace", full)
    monkeypatch.setattr(d.pub, "_mkdirs", full)
    for _ in range(50):
        d.clock.t += 5
        d.pub.frame(fixture("heartbeat"))
        d.pub.noise()
        d.pub.tick()
    d.pub.disconnected("x")
    d.pub.close()
    assert len([r for r in caplog.records if "esp link" in r.getMessage()]) == 1


def test_link_recovers_when_its_directory_is_deleted(tmp_path):
    import shutil
    d = Device(tmp_path, replies={"status": [fixture("status_result")]}).up()
    shutil.rmtree(d.dir)
    for _ in range(3):
        d.clock.t += 5
        d.pub.frame(fixture("heartbeat"))
        d.pub.tick()
    assert state(d).live and L.read_frames(d.cfg, 0).records
    assert L.request_command(d.cfg, "status", sleep=d.turn, clock=d.clock).ok


def test_largest_possible_snapshot_is_still_readable(tmp_path):
    d = Device(tmp_path).up()
    for kind in L.LATEST_KINDS:
        d.pub.frame({"t": kind, "pad": "x" * (L.FRAME_MAX_BYTES - 100)})
    d.clock.t += 2
    d.pub.tick()
    assert state(d).live and state(d).snapshot["counts"]["oversized"] == 0


def test_files_can_be_read_by_another_user(tmp_path):
    """A scan started with sudo and the dashboard's own user share these files."""
    old = os.umask(0o022)
    try:
        d = Device(tmp_path).up()
    finally:
        os.umask(old)
    assert (d.dir / "snapshot.json").stat().st_mode & 0o044 == 0o044
    assert not list(d.dir.glob(".*tmp"))                       # nothing half-written is left


# --------------------------------------------------------------------------- #
# asking the bridge for a command
# --------------------------------------------------------------------------- #
def test_round_trip(tmp_path):
    result = {**fixture("scan_result"), "passes": 5}
    d = Device(tmp_path, replies={"scan": [{"t": "ack", "cmd": "scan"},
                                           fixture("heartbeat"), result]}).up()
    reply = L.request_command(d.cfg, "scan 5", port=PORT, by="run-1", sleep=d.turn)
    assert reply.ok and reply.status == "ok" and reply.command == "scan 5"
    assert d.sent == ["scan 5"]
    assert reply.record.frame == result
    spooled = [r for r in L.read_frames(d.cfg, 0).records if r.frame["t"] == "scan_result"]
    assert spooled == [reply.record]                           # the same record, not a copy
    assert not list((d.dir / "requests").iterdir()) and not list((d.dir / "results").iterdir())


@pytest.mark.parametrize("command,kind", [("status", "status_result"), ("diag", "diag_result"),
                                          ("search 3", "search_result")])
def test_each_command_waits_for_its_own_answer(tmp_path, command, kind):
    everything = [fixture(k) for k in ("status_result", "scan_result", "diag_result",
                                       "search_result")]
    d = Device(tmp_path, replies={command.split()[0]: everything}).up()
    assert L.request_command(d.cfg, command, sleep=d.turn).record.frame["t"] == kind


@pytest.mark.parametrize("command", ["start", "stop", "power 3", "scan 5\nstart", "scan 500", ""])
def test_client_refuses_before_anything_is_queued(tmp_path, command):
    d = Device(tmp_path).up()
    reply = L.request_command(d.cfg, command, sleep=d.turn)
    assert not reply.ok and reply.status == "refused" and reply.detail
    assert not list((d.dir / "requests").iterdir()) and d.sent == []


@pytest.mark.parametrize("command", ["start", "stop", "power 3", "ch 6", "en both", "r",
                                     "status\nstart", "scan 999", None, 7, ["status"]])
def test_bridge_refuses_a_request_written_by_hand(tmp_path, command):
    d = Device(tmp_path).up()
    d.queue(f"{RID}.json", cmd=command)
    d.turn()
    assert d.sent == []                                        # not one byte to the device
    assert d.result(RID)["status"] == "refused" and d.result(RID)["ok"] is False
    assert not list((d.dir / "requests").iterdir())


def test_bridge_ignores_strange_files_in_the_queue(tmp_path):
    d = Device(tmp_path).up()
    queue = d.dir / "requests"
    for name in ("x.json", "../x.json".replace("/", "_"), ".hidden", f"{RID}.json.tmp"):
        (queue / name).write_text('{"cmd":"status","expires_at":9e12}')
    (queue / f"{RID}.json").write_bytes(b'{"cmd":"status","pad":"' + b"x" * 5000 + b'"}')
    os.symlink("/etc/hostname", queue / "1766400000001-0123abcd.json")
    for _ in range(3):
        d.turn()
    assert d.sent == []


def test_expired_request_never_runs(tmp_path):
    d = Device(tmp_path).up()
    d.queue(f"{RID}.json", expires_at=d.clock.t - 1)
    d.queue("1766400000001-0123abcd.json", expires_at=None)
    d.queue("1766400000002-0123abcd.json", expires_at=d.clock.t + 1e9)
    d.turn()
    assert d.sent == [] and d.result(RID)["status"] == "expired"


def test_requests_from_before_a_reconnect_never_run(tmp_path):
    d = Device(tmp_path).up()
    d.queue(f"{RID}.json")
    d.pub.disconnected("unplugged")
    d.turn()
    d.pub.connected()
    d.turn()
    assert d.sent == []


def test_requests_run_one_at_a_time_in_order(tmp_path):
    d = Device(tmp_path).up()
    d.queue("1766400000002-0123abcd.json", cmd="diag")
    d.queue("1766400000001-0123abcd.json", cmd="status")
    d.turn()
    d.turn()
    assert d.sent == ["status"]                                # diag waits for the answer
    d.pub.frame(fixture("status_result"))
    d.turn()
    assert d.sent == ["status", "diag"]


def test_unanswered_command_times_out_and_unblocks_the_queue(tmp_path):
    d = Device(tmp_path).up()
    d.queue(f"{RID}.json")
    d.turn()
    d.clock.t += L.command_timeout("status") + 1
    d.pub.tick()
    assert d.result(RID)["status"] == "timeout"
    d.queue("1766400000009-0123abcd.json", cmd="diag")
    d.turn()
    assert d.sent == ["status", "diag"]


def test_a_lost_answer_to_a_single_sweep_is_given_up_soon(tmp_path):
    """The live picture asks ten times a second: one lost line must not end it for long."""
    d, said = Device(tmp_path).up(), []
    for command, seconds in (("scan 1", 3.2), ("scan 10", 12.6)):
        assert d.pub.ask(command, lambda *answer: said.append(answer))
        d.clock.t += seconds - 0.2
        d.pub.tick()
        assert said == [] and not d.pub.ask("scan 1", None)
        d.clock.t += 0.2
        d.pub.tick()
        assert said.pop()[0] is False


def test_the_answers_for_the_radio_features_are_not_recorded_and_not_even_written_down(
        tmp_path, monkeypatch):
    d, said, lines = Device(tmp_path).up(), [], []
    real = L._line
    monkeypatch.setattr(L, "_line", lambda record: lines.append(record) or real(record))
    for _ in range(20):
        assert d.pub.ask("scan 1", lambda *answer: said.append(answer))
        d.pub.frame({"t": "scan_result", "passes": 1})
    assert len(said) == 20 and all(ok for ok, _, _ in said) and lines == []
    d.pub.frame({"t": "scan_result", "passes": 1})             # nobody here has asked for this
    assert len(lines) == 1


@pytest.mark.parametrize("passes,command,kind", [
    (50, "scan 50", "result"), (1, "scan 50", "other"), (200, "scan 50", "other"),
    (7, "scan", "result"),                                     # nothing particular was asked for
    (None, "scan 50", "result"), ("x", "scan 50", "result")])  # the firmware does not say
def test_a_sweep_somebody_else_asked_for_is_told_apart(passes, command, kind):
    assert L.answers({"t": "scan_result", "passes": passes}, command) == kind
    assert L.answers({"t": "search_result", "passes": passes}, command) == ""


def test_the_run_gets_its_own_sweep(tmp_path):
    """The control page's 'Scan 1' was still on its way when the run asked."""
    own = {**fixture("scan_result"), "passes": 50}
    d = Device(tmp_path, replies={"scan": [fixture("scan_result"), fixture("heartbeat"), own]})
    reply = L.request_command(d.up().cfg, "scan 50", sleep=d.turn)
    assert reply.ok and reply.record.frame == own


def test_somebody_elses_sweep_is_better_than_none(tmp_path):
    d = Device(tmp_path, replies={"scan": [fixture("scan_result")]}).up()
    begun = d.clock.t
    reply = L.request_command(d.cfg, "scan 50", sleep=d.turn)
    assert reply.ok and reply.record.frame["passes"] == 1      # the frame says what it is
    assert 8 <= d.clock.t - begun <= 10                        # not the whole time limit
    assert d.clock.t - begun < L.command_timeout("scan 50")
    d.queue(f"{RID}.json")
    d.turn()
    assert d.sent[-1] == "status"                              # and the queue goes on


def test_device_error_is_passed_on(tmp_path):
    other = {"t": "cmd_error", "cmd": "commands", "msg": "unknown command"}
    mine = {"t": "cmd_error", "cmd": "scan 5", "msg": "radio busy"}
    d = Device(tmp_path, replies={"scan": [other, mine]}).up()
    reply = L.request_command(d.cfg, "scan 5", sleep=d.turn)
    assert not reply.ok and (reply.status, reply.detail) == ("device_error", "radio busy")
    assert reply.record is None


def test_port_closing_mid_command(tmp_path):
    d = Device(tmp_path).up()
    turns = []

    def sleep(_s):
        turns.append(1)
        d.turn()
        if len(turns) == 2:
            d.pub.disconnected("unplugged")
    reply = L.request_command(d.cfg, "scan 5", sleep=sleep)
    assert not reply.ok and reply.status == "disconnected"


def test_write_failure_is_reported(tmp_path):
    d = Device(tmp_path, send_ok=False).up()
    assert L.request_command(d.cfg, "status", sleep=d.turn).status == "not_sent"


def test_no_live_bridge_means_no_request(tmp_path):
    cfg = Config(root=tmp_path)
    assert L.request_command(cfg, "status").status == "no_bridge"
    assert not L.link_dir(cfg).exists()                        # only the bridge creates it


@pytest.mark.parametrize("how,status", [("timeout", "timeout"), ("stop", "stopped")])
def test_abandoned_request_is_withdrawn(tmp_path, how, status):
    d = Device(tmp_path).up()
    mono = Clock(0.0)

    def sleep(s):                                              # a bridge that never looks
        mono.t += s
    reply = L.request_command(d.cfg, "status", timeout=3, sleep=sleep, mono=mono,
                              should_stop=lambda: how == "stop" and mono.t > 1)
    assert reply.status == status and mono.t < 3.5
    assert not list((d.dir / "requests").iterdir())
    d.turn()
    assert d.sent == []


def test_garbled_answer_is_not_ok(tmp_path):
    d = Device(tmp_path).up()

    def sleep(_s):
        for req in (d.dir / "requests").iterdir():
            (d.dir / "results" / req.name).write_text('{"ok":true,"status":"ok"}')   # no frame
    reply = L.request_command(d.cfg, "status", sleep=sleep)
    assert not reply.ok and reply.status == "error"


def test_old_answers_nobody_fetched_are_removed(tmp_path):
    d = Device(tmp_path).up()
    stray = d.dir / "results" / f"{RID}.json"
    fresh = d.dir / "results" / "1766400000001-0123abcd.json"
    for p in (stray, fresh):
        p.write_text("{}")
    old = time.time() - L.LEFTOVER_AGE - 5
    os.utime(stray, (old, old))
    d.clock.t += 31
    d.pub.tick()
    assert not stray.exists() and fresh.exists()


# --------------------------------------------------------------------------- #
# reading the nRF24 frames
# --------------------------------------------------------------------------- #
def sweep(passes, radios, *, channels=80, kind="scan_result", ok=True):
    """radios: one {MHz: hits} per radio, or None for a radio that failed."""
    return {"t": kind, "ok": ok, "passes": passes, "channels_total": channels, "modules": [
        {"id": n, "name": f"module-{n}", "ok": hits is not None,
         "status": "ok" if hits is not None else "module not ready",
         "hits": [{"ch": m - 2400, "freq": m, "hits": h} for m, h in (hits or {}).items()]}
        for n, hits in enumerate(radios, 1)]}


def test_channel_series_of_the_fixtures():
    assert L.channel_series(fixture("scan_result")) == [{"mhz": 2426, "value": 1}]
    assert L.channel_series(fixture("search_result")) == [
        {"mhz": 2403, "value": 1}, {"mhz": 2442, "value": 1}, {"mhz": 2477, "value": 1}]
    for name in ("status_result", "diag_result", "selftest_result", "heartbeat", "ack"):
        assert L.channel_series(fixture(name)) == []


def test_channel_series_adds_both_radios_and_survives_junk():
    frame = sweep(4, [{2412: 2, 2437: 1}, {2412: 3}])
    frame["modules"] += [None, "x", {"hits": "x"}, {"hits": [None, {}, {"freq": "a"}, {
        "freq": 2412, "hits": "b"}, {"ch": 50, "hits": 2}, {"freq": 2437, "hits": -4}]}]
    assert L.channel_series(frame) == [{"mhz": 2412, "value": 5}, {"mhz": 2437, "value": 1},
                                       {"mhz": 2450, "value": 2}]
    assert L.channel_series(None) == L.channel_series([]) == L.channel_series({}) == []


def test_occupancy_combines_sweeps():
    occ = L.occupancy([sweep(10, [{2437: 8}, {2437: 5}]), sweep(10, [{2437: 2}, {2462: 10}])])
    assert (occ.sweeps, occ.passes, occ.channels) == (2, 20, 80)
    assert occ.hits == {2437: 15, 2462: 10}
    assert occ.busy_pct(2437) == 50.0                          # (8 + 2) of 20, not 15 of 20
    assert occ.busy_pct(2462) == 50.0 and occ.busy_pct(2400) == 0.0
    assert occ.busiest(5) == [2437, 2462]


def test_occupancy_never_exceeds_100_percent():
    occ = L.occupancy([sweep(5, [{2437: 900}])])               # several hits per pass
    assert occ.busy_pct(2437) == 100.0


def test_dead_radios_are_not_a_quiet_band():
    occ = L.occupancy([sweep(50, [None, None])])
    assert occ.sweeps == 0 and occ.passes == 0
    assert [r["ok"] for r in occ.radios.values()] == [False, False]
    one = L.occupancy([sweep(50, [None, {2437: 25}])])         # the other radio still counts
    assert one.sweeps == 1 and one.busy_pct(2437) == 50.0
    assert L.occupancy([sweep(50, [{2437: 5}], ok=False)]).sweeps == 0
    assert L.occupancy([{"t": "scan_result", "ok": True, "passes": 5}]).sweeps == 0


def in_mode(letter, passes, hits, channels, **over):
    return {**sweep(passes, [hits], channels=channels), "mode": letter,
            "mode_name": f"mode  {letter}", **over}


def test_sweeps_of_different_modes_are_never_added_up():
    band = in_mode("r", 50, {2437: 50}, 80)
    few = in_mode("b", 200, {2402: 200, 2426: 3}, 3)
    for frames in ([band, few, band], [few, band, band]):
        occ = L.occupancy(frames)
        assert (occ.mode, occ.sweeps, occ.passes, occ.channels) == ("mode r", 2, 100, 80)
        assert occ.hits == {2437: 100} and occ.busy_pct(2437) == 100.0 and occ.full_band
        (other,) = occ.others
        assert (other.mode, other.sweeps, other.passes, other.channels) == ("mode b", 1, 200, 3)
        assert list(occ.radios) == [1]                         # a radio works in every mode


@pytest.mark.parametrize("frame,first,last,full", [
    (in_mode("r", 5, {}, 80), 2400, 2479, True),
    (in_mode("", 5, {}, 80), 2400, 2479, True),                # an older firmware names no mode
    (in_mode("i", 5, {}, 83), 2401, 2483, True), (in_mode("f", 5, {}, 126), 2400, 2525, True),
    (in_mode("r", 5, {2480: 1}, 80), 2401, 2480, True),        # it starts one channel higher
    (in_mode("r", 5, {}, 69), 2400, 2468, False)])
def test_channels_of_an_unbroken_sweep(frame, first, last, full):
    occ = L.occupancy([frame])
    assert (occ.span()[0], occ.span()[-1], occ.full_band) == (first, last, full)
    assert len(occ.span()) == occ.channels == last - first + 1


@pytest.mark.parametrize("frame", [
    in_mode("b", 5, {2402: 5}, 3), in_mode("w", 5, {}, 80), in_mode("x", 5, {2437: 5}, 126),
    in_mode("r", 5, {2400: 1, 2480: 1}, 80)])                  # 81 channels in 80: not a row
def test_unknown_coverage_is_not_guessed(frame):
    occ = L.occupancy([frame])
    assert occ.span() == () and not occ.full_band and occ.sweeps == 1
    assert occ.mean_pct(2437) is None                          # "not measured", never "0 %"


def test_the_requested_field_says_which_channels_were_swept():
    ble = in_mode("b", 5, {2402: 5}, 3, swept=[[2, 2], [26, 26], [80, 80]])
    occ = L.occupancy([ble])
    assert list(occ.span()) == [2402, 2426, 2480] and not occ.full_band
    assert occ.busy_pct(2426) == 0.0 and occ.mean_pct(2426) == 0.0 and occ.mean_pct(2437) is None
    wide = L.occupancy([in_mode("w", 5, {}, 80, swept=[[0, 39], [40, 82]])])
    assert wide.full_band and wide.channels == 83 and wide.mean_pct(2437) == 0.0
    halves = L.occupancy([in_mode("w", 5, {}, 80, swept=[[0, 79]]),
                          in_mode("w", 9, {}, 80, swept=[[0, 9]])])
    assert (halves.passes, len(halves.others)) == (5, 1)       # same mode, other channels
    for junk in ("0-79", [], [[0]], [["a", "b"]], [[9, 3]], [[-1, 5]], [[0, 126]], [None], 7):
        assert not L.occupancy([in_mode("w", 5, {}, 80, swept=junk)]).full_band, junk


def test_a_frequency_no_radio_can_tune_to_is_ignored():
    occ = L.occupancy([in_mode("r", 5, {2437: 5, 2399: 5, 5180: 5, 2526: 5}, 80)])
    assert occ.hits == {2437: 5} and occ.full_band


def test_mean_occupancy_of_a_wifi_channel():
    full = {m: 10 for m in range(2427, 2448)}                  # all of Wi-Fi channel 6
    occ = L.occupancy([sweep(10, [full])])
    assert occ.mean_pct(2437) == 100.0
    assert occ.mean_pct(2412) == 0.0
    assert occ.mean_pct(2484) is None                          # channel 14 was not covered
    assert L.occupancy([]).mean_pct(2437) is None


def test_occupancy_of_the_real_fixtures():
    occ = L.occupancy([fixture("scan_result"), fixture("search_result")])
    assert occ.passes == 2 and occ.channels == 80
    assert set(occ.hits) == {2403, 2426, 2442, 2477}
    assert {r["name"] for r in occ.radios.values()} == {"module-1", "module-2"}


@pytest.mark.parametrize("mhz,channel", [(2412, 1), (2437, 6), ("2437.0", 6), (2472, 13),
                                         (2484, 14), (5180, None), (2440, None), (None, None),
                                         ("x", None), (float("inf"), None)])
def test_wifi_channel_of_a_frequency(mhz, channel):
    assert L.wifi_channel(mhz) == channel


def test_nearby_names_what_shares_the_frequency():
    assert L.nearby(2426) == "Wi-Fi 2-5, BLE advertising 38"
    assert L.nearby(2480) == "Wi-Fi 13, BLE advertising 39"
    assert L.nearby(2500) == ""


def test_radio_watch_follows_the_radios():
    watch, seen = L.RadioWatch(), []
    beat = fixture("heartbeat")
    for frame in (beat, fixture("status_result"), fixture("ctrl_result_start"), beat,
                  fixture("scan_result"), fixture("ctrl_result_stop"), fixture("boot"),
                  fixture("diag_result"), {"t": "status_result"}, {"t": "status_result",
                                                                   "state": ["running"]},
                  fixture("status_result_running"), {"t": "ack", "state": "standby"}):
        watch.feed(frame)
        seen.append(watch.idle)
    assert seen == [None, True, False, False, False, True, None, True, True, False, False, False]
    assert watch.restarts == 0


@pytest.mark.parametrize("uptimes,restarts,idle", [
    ([5000, 10000, 15000], 0, True), ([5000, 4999], 1, None), ([90000, 5000, 10000, 300], 2, None),
    ([2 ** 32 - 1000, 4000], 0, True),                         # the counter wrapped
    ([5000, None, "x", True, -4, 6000], 0, True)])
def test_radio_watch_notices_a_restart(uptimes, restarts, idle):
    watch = L.RadioWatch()
    watch.feed(fixture("status_result"))
    for uptime in uptimes:
        watch.feed({"t": "heartbeat", "uptime_ms": uptime})
    assert (watch.restarts, watch.idle) == (restarts, idle)


# --------------------------------------------------------------------------- #
# configuration
# --------------------------------------------------------------------------- #
def test_settings_from_the_environment(monkeypatch):
    for key in ("ACTIVE_SWEEP", "SCAN_SWEEPS", "SEARCH_SWEEPS", "LOOKBACK_SECONDS"):
        monkeypatch.delenv(f"SENTINEL_ESP_{key}", raising=False)
    cfg = Config.from_env()
    assert (cfg.esp_active_sweep, cfg.esp_scan_sweeps, cfg.esp_search_sweeps,
            cfg.esp_lookback_seconds) == (True, 50, 20, 0)
    monkeypatch.setenv("SENTINEL_ESP_ACTIVE_SWEEP", "off")
    monkeypatch.setenv("SENTINEL_ESP_SCAN_SWEEPS", "120")
    monkeypatch.setenv("SENTINEL_ESP_SEARCH_SWEEPS", "many")       # ignored, not a crash
    monkeypatch.setenv("SENTINEL_ESP_LOOKBACK_SECONDS", "600")
    cfg = Config.from_env()
    assert (cfg.esp_active_sweep, cfg.esp_scan_sweeps, cfg.esp_search_sweeps,
            cfg.esp_lookback_seconds) == (False, 120, 20, 600)
