# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The receipt of a scan and the radar's extra ears: what the dashboard tells them is not what the scan
sent. The kernel gives a packet to the group of the thread that has opened its socket. The scan's
thread, and all that it starts, are in a group of their own (``core/receipt/run.py``). So the port of
the ears must never be opened by a scan, nor by a thread that a scan has started."""
from __future__ import annotations

import threading

from core import receipt
from core.radio import outposts
from core.radio.outpost_kit import Updates
from core.receipt.senders import sender
from tests.core.receipt.conftest import witness  # noqa: F401 - a fixture
from tests.core.receipt.test_book import PAGES, A, line, new, record, sent
from tests.radio.test_outposts import WHO, _plugged, _until, wire  # noqa: F401 - a fixture

EAR = "192.0.2.101"


def test_what_the_ears_are_told_is_of_the_dashboard_and_not_of_the_scan():
    book = new()
    to_the_ear = sent(EAR, "udp", 12, port=outposts.o.PORT, group=PAGES, program="python")
    book.add(line(100, sent(A, packets=5), to_the_ear, heard={A: 5, EAR: 9}))
    r = record(book)
    assert r["total"]["packets"] == 5 and [d["ip"] for d in r["devices"]] == [A]
    assert [(x["key"], x["packets"]) for x in r["own"]] == [("dashboard", 12)]
    assert sender("/system.slice/sentinel-dashboard.service")[1].endswith("the movement radar")


def test_a_scan_never_opens_the_port_of_the_ears(wire, witness, monkeypatch):      # noqa: F811
    """With the real thread and a real socket, and a scan in a thread of its own beside it."""
    wire.out.stop()                                        # the dashboard starts once more, and now it is counted
    opened, started, real, start = [], [], outposts.listen, threading.Thread.start
    monkeypatch.setattr(outposts, "listen", lambda *a: opened.append(
        threading.current_thread().name) or real(*a))
    monkeypatch.setattr(threading.Thread, "start", lambda t: started.append(
        (threading.current_thread().name, t.name)) or start(t))
    wire.out = out = outposts.Outposts(wire.config, around=wire.out._around, port=wire.port)
    out.want(WHO)
    ear = _plugged(wire)
    assert _until(lambda: len(out.take()) > 3, ear)

    def scan():
        r = receipt.begin(wire.config, "r1", ["192.0.2.0/24"], connected=["192.0.2.0/24"])
        resting.wait(20)
        r.finish()
    resting = threading.Event()
    thread = threading.Thread(target=scan, name="scan")
    thread.start()
    # Meanwhile the radar goes on in its own thread: the ears rest, and an update is looked for.
    out.want(None)
    Updates(out).turn(False)
    out.look()
    assert _until(lambda: not ear.ear.rate.on, ear), "the ear rests"
    resting.set()
    thread.join(10)
    ear.close()
    out.stop()
    assert not thread.is_alive() and opened == ["radio-outposts"]
    assert [by for by, what in started if what == "radio-outposts"] == ["MainThread"]
    assert [what for by, what in started if by == "scan"] == ["receipt"]
    assert len(witness.asked) == 1, "one group, that of the scan's thread"
