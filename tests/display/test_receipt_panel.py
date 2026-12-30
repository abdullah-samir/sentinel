# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The scan receipt on the front panel: the line of the running scan, which must not push the row
that stops it off the screen, and with the results the verdict and its sheet."""
from __future__ import annotations

import sys
from dataclasses import replace
from types import ModuleType

import pytest

from display.facts import Facts, all_sources
from display.facts_receipt import SOURCES, read_sending
from display.facts_report import build
from display.model import Running, Sending
from display.pages import Clock, View, compose, discover
from display.preview_receipt import CALM, NONE, OUT, PARTLY
from display.preview_report import report
from display.preview_scan import under_way
from display.receipt import _all
from display.sheets import Text
from tests.display.fakes import MODEL, NOW
from tests.display.test_pages import check
from tests.reporting.test_receipt_report import BAD, SILENT, place, record, run

CLOCK = Clock(NOW, 0.0)
PAGES = {p.name: p for p in discover()}
BUSY = replace(MODEL, running=Running("Everything", "192.0.2.0/24", NOW, began="x",
                                      steps=under_way(2, 65, 86), stage="Port sweep"))


def witness(monkeypatch, answer):
    fake = ModuleType("core.receipt")
    fake.live = answer
    monkeypatch.setitem(sys.modules, "core.receipt", fake)


def test_the_present_numbers_come_from_the_witness(config, monkeypatch):
    assert SOURCES[0] in all_sources()
    facts = Facts(config)
    for said, shown in (({"state": "ok", "packets": 12, "now": 3, "outside": 1}, Sending(12, 3, 1)),
                        ({"state": "none"}, None), (None, None), ("x", None),
                        ({"packets": BAD, "now": -1}, Sending())):
        witness(monkeypatch, lambda config, said=said: said)
        assert read_sending(facts) == {"sending": shown}


def test_without_the_witness_nothing_is_missing(config, monkeypatch):
    monkeypatch.setitem(sys.modules, "core.receipt", None)      # as if it were not there
    assert read_sending(Facts(config)) == {"sending": None}
    names = [b.name for b in PAGES["scan"].blocks(BUSY, CLOCK)]
    assert names[:2] == ["running", "stop"]


@pytest.mark.parametrize("sent, names", [
    (Sending(83412, 212), ["running", "sending", "stop", "steps"]),
    (Sending(0, 0), ["running", "sending", "stop", "steps"]),
    (Sending(9_876_543_210, 98_765, 98_765), ["running", "sending-out", "stop", "sending"])])
def test_the_line_of_a_running_scan_leaves_the_stop_on_the_screen(sent, names):
    m = replace(BUSY, sending=sent)
    blocks = PAGES["scan"].blocks(m, CLOCK)
    assert [b.name for b in blocks][:4] == names
    frame = compose(PAGES["scan"], m, CLOCK, View())
    check(frame)
    before = compose(PAGES["scan"], BUSY, CLOCK, View())
    assert frame.asks == before.asks is not None        # OK still stops it at the first look


def test_a_line_of_a_scan_that_is_over_is_not_shown():
    names = [b.name for b in PAGES["scan"].blocks(replace(MODEL, sending=Sending(5, 1)), CLOCK)]
    assert "sending" not in names


@pytest.mark.parametrize("receipt", [CALM, OUT, PARTLY, NONE])
def test_the_row_and_its_sheet(receipt):
    r = report(MODEL.scan, receipt=receipt)
    m = replace(MODEL, report=r)
    row = next(b for b in PAGES["results"].blocks(m, CLOCK) if b.name == "receipt")
    opened = []
    row.on_ok(type("App", (), {"open": staticmethod(opened.append)}))
    check(opened[0].draw(m, CLOCK, 0.0))
    names = [b.name for b in _all(r, m, CLOCK)]
    assert names[0] == "lead" and names[-1] == "origin"
    assert ("place0" in names) == (receipt is OUT) and ("silent0" in names) == (receipt is CALM)
    assert "receipt" not in [b.name for b in PAGES["results"].blocks(replace(
        MODEL, report=report(MODEL.scan)), CLOCK)]


def test_what_the_file_of_a_scan_says(config):
    config.baseline_enabled = False

    def shown(rec):
        r = run(rec)
        r["assets"] = [{"ip": "192.0.2.10", "hostname": "lamp", "alive": True}]
        return build(r, config, {}).receipt
    assert shown("missing") is None
    assert shown({"state": "none", "why": "no root"}).lead.endswith("No root.")
    calm = shown(record(lookups=3))
    assert calm.line[0] == "0 left the network" and not calm.look and not calm.notes
    out = shown(record(outside=[place(1231)]))
    assert out.look and out.line[1] == "1,231 outside" and out.places == (
        "1,231 to 198.51.100.23",)
    alone = build({**run(record(1, outside=[place(2)]), "192.0.2.10")}, config, {}).receipt
    assert alone.line[0] == "2 went elsewhere" and ("Went elsewhere", "2") in alone.numbers
    part = shown(record(state="partly", why="It stopped."))
    assert part.line[0] == "only a part is counted" and "It stopped." in part.notes[0]
    assert shown(record(0)).line == ("nothing was sent",)
    assert shown(record(lost=4)).line[0] == "look at the count"
    rec = record()
    rec["devices"][0]["silent"] = SILENT
    assert shown(rec).silent == ("lamp: 95 seconds",)
    hostile = record(outside=[place(3, address=BAD)], cards=[{"iface": BAD, "counted": 1,
                                                              "card": 99999}])
    check(Text("x", lambda m, clock: _all(report(MODEL.scan, receipt=shown(hostile)), m, clock))
          .draw(MODEL, CLOCK, 0.0))
