# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Tests for dashboard.esp_bridge.EspBridge — deterministic, NO real device.

A fake serial (injected via serial_factory) and a fake clock drive everything;
router/reassembly/getter tests call the synchronous helpers directly, and only the
reconnect test runs the actual reader thread (bounded, fast reconnect)."""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

from core import esp_link
from core.config import Config
from dashboard import esp_bridge as mod
from dashboard.esp_bridge import EspBridge


class FakeClock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, dt):
        self.t += dt


class FakeSerial:
    """Minimal pyserial stand-in. Returns queued chunks from read(), can raise a
    serial error at the Nth read, and records writes."""
    def __init__(self, chunks=None, raise_at=None):
        self._chunks = list(chunks or [])
        self.raise_at = raise_at
        self._reads = 0
        self.written = []
        self.is_open = True

    @property
    def in_waiting(self):
        return len(self._chunks[0]) if self._chunks else 0

    def read(self, n=1):
        self._reads += 1
        if self.raise_at is not None and self._reads >= self.raise_at:
            raise OSError("simulated serial error")
        if self._chunks:
            return self._chunks.pop(0)
        time.sleep(0.005)          # emulate a read-timeout tick
        return b""

    def write(self, data):
        if not self.is_open:
            raise OSError("port closed")
        self.written.append(data)
        return len(data)

    def close(self):
        self.is_open = False


class FakeLoop:
    """Runs call_soon_threadsafe synchronously so a push is observable at once."""
    def call_soon_threadsafe(self, fn, *args):
        fn(*args)


def _bridge(tmp_path, **kw):
    cfg = Config(root=tmp_path, esp_serial_port="/dev/fake")
    return EspBridge(cfg, **kw)


# --- send_command ----------------------------------------------------------
def test_send_command_writes_verbatim_and_false_when_closed(tmp_path):
    b = _bridge(tmp_path)
    assert b.send_command("scan") is False          # no port open yet
    fake = FakeSerial()
    b._serial = fake
    assert b.send_command("scan") is True
    assert fake.written == [b"scan\n"]              # EXACTLY b"scan\n"
    fake.written.clear()
    assert b.send_command("setchannel 20\r\n") is True
    assert fake.written == [b"setchannel 20\n"]     # trailing ws stripped, one \n added
    fake.close()
    assert b.send_command("scan") is False          # closed -> write raises -> False


# --- router ----------------------------------------------------------------
def test_router_routes_by_t(tmp_path):
    b = _bridge(tmp_path, clock=FakeClock())
    b._route_line('{"t":"heartbeat","channel":6,"uptime_ms":5000}')
    assert b.latest_status()["channel"] == 6
    b._route_line('{"t":"detection","type":"deauth_flood_src","mac":"AA"}')
    assert len(b.recent_detections()) == 1
    assert b.latest_detection()["type"] == "deauth_flood_src"
    b._route_line('{"t":"scan_result","id":1,"channels":[]}')
    assert b.latest_result("scan_result")["id"] == 1
    b._route_line('{"t":"ack","id":1,"cmd":"scan"}')
    assert b.last_ack()["cmd"] == "scan"


def test_unknown_t_and_non_json_go_to_logs(tmp_path):
    b = _bridge(tmp_path)
    b._route_line('{"t":"weird","x":1}')            # unknown t
    b._route_line('{"nope":true}')                  # missing t
    b._route_line('[I] human log line')             # non-JSON
    b._route_line('{"t":"boot","sensor":"x"}')      # boot -> logs, not status
    logs = b.recent_logs()
    assert '{"t":"weird","x":1}' in logs
    assert '{"nope":true}' in logs
    assert '[I] human log line' in logs
    assert '{"t":"boot","sensor":"x"}' in logs
    assert b.latest_status() is None               # none of those are heartbeats


def test_line_reassembled_across_two_reads(tmp_path):
    b = _bridge(tmp_path)
    b._feed(b'{"t":"heart')
    assert b.latest_status() is None               # nothing complete yet
    b._feed(b'beat","channel":11}\n')
    assert b.latest_status()["channel"] == 11


# --- sweeps of the surroundings --------------------------------------------
def test_sweeps_count_only_while_the_radios_are_known_to_rest(tmp_path):
    b = _bridge(tmp_path, clock=FakeClock())

    def hear(kind, **over):
        b._route_line(ConsoleSerial.line(kind, **over).decode())
        return [(r["t"], r["passes"]) for r in b.idle_sweeps()]
    b._on_connect()
    assert hear("scan_result", passes=1) == []             # nobody knows what they are doing
    hear("status_result")
    assert hear("scan_result", passes=2) == [("scan_result", 2)]
    b._on_disconnect("unplugged")
    b._on_connect()                                        # started elsewhere in between?
    assert hear("scan_result", passes=3) == [("scan_result", 2)]
    assert b.latest_result("scan_result")["passes"] == 3   # the control page shows them all
    hear("ctrl_result_stop")
    assert hear("search_result", passes=4) == [("scan_result", 2), ("search_result", 4)]
    b.idle_sweeps()[0]["passes"] = 99                      # copies, like every other getter
    assert hear("ack") == [("scan_result", 2), ("search_result", 4)]


# --- liveness --------------------------------------------------------------
def test_a_single_pass_of_the_live_picture_does_not_reach_the_console(tmp_path):
    """In one pass a channel is busy or not: as a chart that would look like a full band."""
    b = _bridge(tmp_path)
    sweep = '{"t":"scan_result","passes":%d,"modules":[]}'
    b._route_line(sweep % 10)
    b._link.is_quiet = lambda frame, acks=False: True      # the answer to a question of the engine
    b._route_line(sweep % 1)
    assert b.latest_result("scan_result")["passes"] == 10
    b._link.is_quiet = lambda frame, acks=False: False     # a person typed "scan 1"
    b._route_line(sweep % 1)
    assert b.latest_result("scan_result")["passes"] == 1


def test_is_alive_tracks_heartbeat_window(tmp_path):
    clk = FakeClock()
    b = _bridge(tmp_path, clock=clk)
    assert b.is_alive() is False                   # no heartbeat yet
    b._route_line('{"t":"heartbeat","channel":1}')
    assert b.is_alive() is True
    clk.advance(14.9)
    assert b.is_alive() is True
    clk.advance(0.2)                               # now > 15 s
    assert b.is_alive() is False


# --- subscribers -----------------------------------------------------------
def test_listener_receives_frames(tmp_path):
    b = _bridge(tmp_path)
    loop, q = FakeLoop(), asyncio.Queue()
    b.add_listener(loop, q)
    b._route_line('{"t":"heartbeat","channel":9}')
    evt, payload = q.get_nowait()
    assert evt == "line" and payload == '{"t":"heartbeat","channel":9}'
    b.remove_listener(loop, q)
    b._route_line('{"t":"heartbeat","channel":10}')
    assert q.empty()                               # no frames after removal


# --- reader thread: reconnect on serial error ------------------------------
def test_thread_releases_claim_and_reconnects_on_error(tmp_path, monkeypatch):
    opens, releases = [], []

    def factory(**kw):
        fs = FakeSerial(chunks=[b'{"t":"heartbeat","channel":3}\n'], raise_at=2)
        opens.append(fs)
        return fs

    monkeypatch.setattr(mod, "claim_serial", lambda port, label="", config=None: None)
    monkeypatch.setattr(mod, "release_serial",
                        lambda port, config=None: releases.append(port) or True)

    b = _bridge(tmp_path, serial_factory=factory, reconnect_delay=0.01)
    b.start()
    deadline = time.time() + 3.0
    while time.time() < deadline and len(opens) < 2:
        time.sleep(0.02)
    alive_during = b._thread is not None and b._thread.is_alive()
    b.stop()

    assert len(opens) >= 2                          # re-opened after the error
    assert releases                                 # claim released on the error path
    assert alive_during                             # thread stayed alive through it
    assert b.latest_status()["channel"] == 3        # the pre-error heartbeat was routed
    assert not (b._thread and b._thread.is_alive())  # stopped cleanly


def test_start_stop_idempotent_without_device(tmp_path):
    # Absent/failing port must never raise from start(); thread just reconnects.
    def failing_factory(**kw):
        raise OSError("no such device")
    b = _bridge(tmp_path, serial_factory=failing_factory, reconnect_delay=0.01)
    b.start()
    b.start()                                       # idempotent
    time.sleep(0.05)
    b.stop()
    b.stop()                                        # idempotent
    assert not (b._thread and b._thread.is_alive())


# --- the link to scans (core.esp_link) -------------------------------------
class ConsoleSerial(FakeSerial):
    """Answers console commands like the flashed firmware and sends heartbeats."""
    FIX = Path(__file__).parent / "fixtures"

    def __init__(self):
        super().__init__(chunks=[self.line("boot"), b"rst:0x1 (POWERON)\r\n",
                                 self.line("heartbeat")])

    @classmethod
    def line(cls, name, **over):
        frame = json.loads((cls.FIX / f"{name}_sample.json").read_text(encoding="utf-8"))
        return json.dumps({**frame, **over}).encode() + b"\n"

    def write(self, data):
        super().write(data)
        verb, *passes = data.decode().split()
        self._chunks.append(json.dumps({"t": "ack", "cmd": verb}).encode() + b"\n")
        self._chunks.append(self.line(f"{verb}_result", **{"passes": int(n) for n in passes}))
        return len(data)


def _wait(condition, seconds=5.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.01)
    return False


def test_scan_uses_the_sensor_while_the_bridge_owns_the_port(tmp_path, monkeypatch):
    """End to end, in one process, as when the dashboard starts a scan: the real bridge
    thread, the real files, the real plugin. Only the serial device is a fake."""
    from core.context import RunContext
    from core.events import EventBus
    from core.hardware import build_hardware
    from core.log import get_logger
    from core.schema import RunResult, utcnow_iso
    from core.store import Store
    from plugins.blue import esp_sensor

    cfg = Config(root=tmp_path, esp_serial_port="/dev/fake", esp_listen_seconds=0)
    ctx = RunContext(target="", workflow="esp_monitor", config=cfg,
                     store=Store(RunResult(run_id="t", workflow="esp_monitor", target="",
                                           started_at=utcnow_iso()), tmp_path / "t.json"),
                     log=get_logger("sentinel.test"), hw=build_hardware(cfg), events=EventBus())
    monkeypatch.setattr(esp_sensor, "_wifi_links", lambda: [])
    monkeypatch.setattr(esp_sensor, "_own_macs", lambda: set())
    monkeypatch.setattr(esp_sensor, "_router", lambda: ("", ""))
    monkeypatch.setattr(esp_sensor, "_serial_present", lambda port: False)
    module = esp_sensor.EspSensor()
    assert module.is_available(ctx)[0] is False            # no bridge, no device

    device = ConsoleSerial()
    b = EspBridge(cfg, serial_factory=lambda **kw: device, reconnect_delay=0.01)
    b.start()
    try:
        assert _wait(lambda: module.is_available(ctx) == (True, ""))
        module.run(ctx)
    finally:
        b.stop()
    assert device.written == [b"status\n", b"scan 50\n", b"search 20\n", b"diag\n"]
    rf = ctx.store.annotation("rf")
    assert (rf["transport"], rf["sweep"], rf["sweep_passes"]) == ("bridge", "done", 70)
    assert {c["mhz"] for c in rf["busiest_channels"]} == {2403, 2426, 2442, 2477}
    assert not [f for f in ctx.store.findings() if f.type in ("esp_sensor_busy", "module_error")]
    assert b.latest_result("scan_result")["passes"] == 50  # the live page saw it too
    assert [r["passes"] for r in b.idle_sweeps()] == [50, 20]

    assert "switched off" in esp_link.link_state(cfg).reason
    assert module.is_available(ctx) == (True, "")          # what it heard in this run is kept
    ctx.store.run.started_at = esp_link.iso_utc(time.time() + 2)
    ok, reason = module.is_available(ctx)                  # for a later run there is nothing
    assert not ok and "not present" in reason


def test_bridge_never_forwards_an_active_command_from_the_queue(tmp_path):
    device = ConsoleSerial()
    cfg = Config(root=tmp_path, esp_serial_port="/dev/fake")
    b = EspBridge(cfg, serial_factory=lambda **kw: device)
    b.start()
    try:
        assert _wait(lambda: esp_link.link_state(cfg).live)
        queue = esp_link.link_dir(cfg) / "requests"
        for n, cmd in enumerate(["start", "stop", "power 3", "r", "ch 6", "scan 5\nstart"]):
            (queue / f"176640000000{n}-0123abcd.json").write_text(
                json.dumps({"cmd": cmd, "expires_at": time.time() + 20}), encoding="utf-8")
        assert _wait(lambda: not list(queue.iterdir()))
        assert esp_link.request_command(cfg, "status").ok  # the queue still works afterwards
    finally:
        b.stop()
    assert device.written == [b"status\n"]


def test_manual_commands_are_not_restricted(tmp_path):
    """The control page keeps every command it had; the allow-list is for scans only."""
    b = _bridge(tmp_path)
    b._serial = fake = FakeSerial()
    for cmd in ("start", "stop", "power 2", "ch auto", "w", "any future command"):
        assert b.send_command(cmd) is True
    assert fake.written == [b"start\n", b"stop\n", b"power 2\n", b"ch auto\n", b"w\n",
                            b"any future command\n"]


def test_constructing_a_bridge_writes_nothing(tmp_path):
    b = _bridge(tmp_path)
    b.stop()
    assert not esp_link.link_dir(b._config).exists()


def test_line_noise_without_newlines_is_bounded(tmp_path):
    b = _bridge(tmp_path)
    for _ in range(40):
        b._feed(b"\xff" * 4096)
    assert len(b._buffer) <= mod._BUFFER_MAX
    b._feed(b'\n{"t":"heartbeat","channel":4}\n')
    assert b.latest_status()["channel"] == 4


def test_broken_link_never_stops_the_reader(tmp_path, monkeypatch):
    b = _bridge(tmp_path)

    def boom(*a):
        raise RuntimeError("boom")
    monkeypatch.setattr(b._link, "frame", boom)
    b._route_line('{"t":"heartbeat","channel":9}')
    assert b.latest_status()["channel"] == 9
