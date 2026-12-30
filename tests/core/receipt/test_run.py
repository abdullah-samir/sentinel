# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The talk with the witness, and above all what happens to a scan when it goes wrong: nothing."""
from __future__ import annotations

import json
import socket
import threading
import time

import pytest

from core import receipt
from core.events import EventBus
from core.receipt import run as run_mod
from tests.core.receipt.test_book import A, FAR, sent

LAN = ["192.0.2.0/24"]


def soon(true):
    end = time.monotonic() + 5
    while time.monotonic() < end:
        if true():
            return True
        time.sleep(.005)
    return False


def begin(config, events=None):
    return receipt.begin(config, "r1", LAN, events, connected=LAN)


def test_a_scan_is_counted_from_its_beginning_to_its_end(config, witness):
    witness.rows, witness.heard = [sent(A, packets=40), sent(A, group=5)], {A: 38}
    events, told = EventBus(), []
    events.subscribe("receipt", lambda _t, now: told.append(now))
    r = begin(config, events)
    assert witness.asked == [{"thread": threading.get_native_id()}]
    assert soon(lambda: told)
    assert soon(lambda: receipt.live(config))
    now = receipt.live(config)
    assert now == told[0] and now["run_id"] == "r1" and now["state"] == "ok"
    assert (now["packets"], now["devices"], now["now"], now["outside"]) == (40, 1, 40, 0)
    record = r.finish()
    assert (record["state"], record["why"], record["verdict"]) == ("ok", "", "inside")
    assert record["total"]["packets"] == 40 and record["own"][0]["packets"] == 1
    assert r.finish() is record and witness.talks == 1
    assert receipt.live(config) is None and len(told) == 1


def test_the_module_at_work_comes_from_the_events_of_the_run(config, witness):
    events = EventBus()
    witness.rows, witness.delay = [sent(A)], .1
    threading.Timer(.02, lambda: events.publish("step.start", {"name": "red.recon_nmap"})).start()
    r = begin(config, events)
    assert r.finish()["steps"][0]["module"] == "red.recon_nmap"
    r._modules.clear()
    for topic, data in (("step.start", {"name": "a"}), ("trigger_queued", {"module": "b"}),
                        ("trigger_done", {"module": "b"}), ("trigger_queued", {"module": "c"}),
                        ("step.start", {"name": "d"}), ("trigger_done", None)):
        events.publish(topic, data)
    assert [name for _at, name in r._modules] == ["a", "b", "a", "c", "d", "d"]


@pytest.mark.parametrize("there, why", [
    ("nothing", run_mod.MISSING), ("a file", run_mod.OFF), ("closed", run_mod.OFF)])
def test_without_a_witness_the_scan_does_not_notice(config, tmp_path, monkeypatch, there, why):
    path = tmp_path / "none.sock"
    if there == "a file":
        path.write_text("")
    elif there == "closed":
        socket.socket(socket.AF_UNIX).bind(str(path))
    monkeypatch.setenv("SENTINEL_WITNESS_SOCKET", str(path))
    t = time.monotonic()
    record = begin(config).finish()
    assert record == {"version": 1, "state": "none", "why": why} and time.monotonic() - t < .5
    assert not (tmp_path / "data").exists()


def test_whoever_watches_is_told_that_nothing_is_counted(config):
    events, said = EventBus(), []
    events.subscribe("receipt", lambda _topic, data: said.append(data))
    receipt.begin(config, "run-1", [], events)
    assert [(d["run_id"], d["state"]) for d in said] == [("run-1", "none")]


def test_a_witness_that_does_not_let_this_user_in(config, monkeypatch):
    class Closed(socket.socket):
        def connect(self, _path):
            raise PermissionError(13, "no")
    monkeypatch.setattr(run_mod.socket, "socket", Closed)
    assert begin(config).finish()["why"] == run_mod.FORBIDDEN


@pytest.mark.parametrize("said, why", [
    (b"", run_mod.SILENT), (b"\0\xff nonsense\n", run_mod.SILENT), (b"[1]\n", run_mod.SILENT),
    (b"{}\n", run_mod.STRANGE), (b'{"version":2,"ready":1}\n', run_mod.STRANGE),
    (b'{"version":1}\n', run_mod.SILENT),
    (b'{"version":1,"ready":1,"group":1,"network":"net:[1]"}\n', run_mod.ELSEWHERE),
    (b'{"version":1,"no":"The kernel cannot."}\n', "The kernel cannot.")])
def test_a_witness_that_says_something_else(config, witness, said, why):
    witness.instead = said
    t = time.monotonic()
    assert begin(config).finish() == {"version": 1, "state": "none", "why": why}
    assert time.monotonic() - t < 1


def test_a_witness_that_dies_leaves_what_it_has_counted(config, witness):
    witness.rows, witness.dies = [sent(A, packets=7)], True
    r = begin(config)
    assert witness.ended.wait(5) and soon(r._done.is_set)
    t = time.monotonic()
    record = r.finish()
    assert time.monotonic() - t < .3
    assert record["state"] == "partly" and record["total"]["packets"] == 7
    assert record["why"].startswith("The witness stopped after 1 second,")


@pytest.mark.parametrize("bad", [b"nonsense\n", b'{"second":1}\n', b'{"second":99999999999999}\n',
                                 b'{"second":"x"}\n', b"[]\n", b'{"second":-5}\n', b"\n"])
def test_a_line_that_cannot_be_read_ends_the_counting_not_the_scan(config, witness, bad):
    hello = {"version": 1, "ready": run_mod.boot_clock(), "group": 77,
             "network": run_mod.os.readlink("/proc/self/ns/net")}
    witness.instead = json.dumps(hello).encode() + b"\n" + bad
    record = begin(config).finish()
    assert record["state"] == "partly" and record["verdict"] == "listened"


def test_a_witness_that_is_late_gives_no_receipt(config, witness, monkeypatch):
    """What the scan has started before is not in its group: "nothing was sent" would be wrong."""
    monkeypatch.setattr(run_mod, "WAIT_BEGIN", .1)
    witness.delay, witness.rows = 5, [sent(A, group=5)]
    t = time.monotonic()
    r = begin(config)
    assert time.monotonic() - t < .5
    witness.go.set()                                        # now it is ready
    assert soon(witness.ended.is_set) and soon(r._done.is_set)      # and was sent away
    assert r.finish() == {"version": 1, "state": "none", "why": run_mod.TOO_LATE}


def test_a_scan_that_is_over_before_the_witness_is_ready(config, witness, monkeypatch):
    monkeypatch.setattr(run_mod, "WAIT_BEGIN", .05)
    witness.delay = 5
    t = time.monotonic()
    assert begin(config).finish() == {"version": 1, "state": "none", "why": run_mod.TOO_LATE}
    assert time.monotonic() - t < .5


def test_a_witness_that_does_not_see_the_end(config, witness, monkeypatch):
    monkeypatch.setattr(run_mod, "WAIT_END", .1)
    witness.rows, witness.deaf = [sent(A, packets=3)], True
    r = begin(config)
    assert soon(lambda: r._book and r._book.packets)
    t = time.monotonic()
    record = r.finish()
    assert time.monotonic() - t < .5
    assert record["state"] == "partly" and record["total"]["packets"] == 3


def test_ctrl_c_while_it_waits_is_not_swallowed(config, witness, monkeypatch):
    def pressed(_self, _timeout=None):
        raise KeyboardInterrupt
    r = begin(config)
    monkeypatch.setattr(r._done, "wait", pressed.__get__(r._done))
    with pytest.raises(KeyboardInterrupt):
        r.finish()
    monkeypatch.undo()
    assert r.finish()["state"] in ("ok", "partly")          # the second time it is written


def test_ctrl_c_at_the_beginning_lets_go_of_the_witness(config, witness, monkeypatch):
    witness.delay = .1
    monkeypatch.setattr(run_mod.Receipt, "_ready", None, raising=False)

    class Pressed(threading.Event):
        def wait(self, timeout=None):
            raise KeyboardInterrupt
    monkeypatch.setattr(run_mod.threading, "Event", Pressed)
    with pytest.raises(KeyboardInterrupt):
        begin(config)
    assert soon(witness.ended.is_set)


def test_whatever_breaks_inside_gives_a_receipt_that_says_so(config, witness, monkeypatch):
    monkeypatch.setattr(run_mod.Book, "record", lambda *_a: 1 / 0)
    assert begin(config).finish() == {"version": 1, "state": "none", "why": run_mod.BROKEN}
    monkeypatch.setattr(run_mod, "Places", lambda *_a: 1 / 0)
    assert begin(config).finish()["why"] == run_mod.BROKEN


def test_what_could_not_be_counted_is_said(config, witness):
    witness.rows = [sent("", "", 1200, port=0, program="")]
    r = begin(config)
    assert soon(lambda: r._book and r._book.packets)
    r._book.blind = ["wlan7"]
    r._missed = 0
    record = r.finish()
    assert record["state"] == "partly" and "1,200 packets were counted without" in record["why"]
    assert run_mod._packets(1) == "1 packet was"


def test_the_clock_is_set_while_a_scan_runs(config, witness, monkeypatch):
    """The times of a receipt fit each other all the same, and the clock at the end counts."""
    witness.rows = [sent(FAR)]
    r = begin(config)
    assert soon(lambda: r._book and r._book.packets)
    real = time.time
    monkeypatch.setattr(run_mod.time, "time", lambda: real() + 86400 * 365)
    record = r.finish()
    assert record["from"][:4] == record["to"][:4] == record["outside"][0]["first"][:4] \
        == time.strftime("%Y", time.gmtime(real() + 86400 * 365))
    assert 1 <= record["seconds"] <= 3


def test_live_numbers_that_are_old_damaged_or_somebody_elses(config, monkeypatch):
    base = run_mod.files.make_live(config)
    path = base / run_mod.FILE
    assert receipt.live(config) is None
    for content in ("", "[]", '{"packets": 1}', '{"boot": "x"}', '{"boot": 1e999}', '{"boot": NaN}',
                    json.dumps({"boot": run_mod.boot_clock() - 6}),
                    json.dumps({"boot": run_mod.boot_clock() + 60})):
        path.write_text(content)
        assert receipt.live(config) is None, content
    path.write_text(json.dumps({"packets": 5, "boot": run_mod.boot_clock()}))
    assert receipt.live(config) == {"packets": 5}
    monkeypatch.setattr(run_mod.files, "ours", lambda *_a: False)
    assert receipt.live(config) is None
