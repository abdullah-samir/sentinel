# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The graphs, from the record to the picture: each one shows its own measure and the length of
time that it says. And the record is made without being asked for."""
from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest

from display import graphs, widgets
from display.gfx import CARD, CYAN, Canvas, Image, ImageChops
from display.model import SPANS, Live, Slot
from display.pages import Look
from tests.display.fakes import MODEL
from tests.display.test_live import CLOCK, PAGES, pi  # noqa: F401 - a fixture
from tests.display.test_pages import everything_written
from tests.display.test_pi import words


@pytest.mark.parametrize("page, asleep, every", [
    ("scan", False, 2), ("", True, 2), ("live", False, 1), ("system", False, 1)])
def test_it_is_measured_without_being_asked(pi, page, asleep, every):  # noqa: F811
    pi.facts.look_at(page, asleep)
    looks = set()
    while pi.t < 1030:
        pi.facts.read_due()
        looks.add(pi.facts.cache["live"].at)
        pi.t += pi.facts.idle_time()
    looks = sorted(looks)
    assert {b - a for a, b in zip(looks, looks[1:])} == {every}


def test_idle_time_that_goes_back_is_no_work_above_all(pi):  # noqa: F811
    pi.look()
    (pi.folder / "stat").write_text("cpu 90 0 0 100 50 0 0 0\n")
    pi.look()
    (pi.folder / "stat").write_text("cpu 200 0 0 101 40 0 0 0\n")
    assert pi.look().now["processor"] == 1


# every measure and every length of time has values of its own, so nothing can be mixed up
AT = {"processor": .10, "temperature": 40.0, "memory": .50, "received": 1e6, "sent": 2e6,
      "disk": 4e6}
TITLES = "Processor", "Temperature", "Memory", "Received", "Sent", "Disk"


def around(name, step):
    """(lowest, average, highest) in each column of this length of time."""
    one = AT[name] / 100 if AT[name] > 100 else .01 if AT[name] < 1 else 1.0
    middle = AT[name] + 6 * one * list(SPANS).index(step)
    return middle - one, middle, middle + 3 * one


# while nobody looks there is a value every two seconds: that is no hole
APART = replace(MODEL, live=Live(
    dict(AT), {step: tuple(Slot(n, {name: around(name, step) for name in AT})
                           for n in range(100, 341, 2 if step == 1 else 1)) for step in SPANS},
    (.11, .22, .33, .44), (3 * 2**30, 8 * 2**30)))


@pytest.fixture
def drawn(monkeypatch):
    """What each graph is made of: (averages, highest, mark, box)."""
    out, real = [], widgets.graph

    def graph(c, box, shares, colour, *, peaks=(), mark=None, **more):
        out.append((list(shares), list(peaks), mark, box))
        real(c, box, shares, colour, peaks=peaks, mark=mark, **more)
    monkeypatch.setattr(widgets, "graph", graph)
    return out


def right(got, name, step):
    """The line is the average, the area behind it goes to the highest value."""
    kind, (_, middle, high) = graphs.BY_NAME[name], around(name, step)
    low, top = kind.low, kind.scale(high)
    shares, peaks, mark, _ = got
    for values, value in ((shares, middle), (peaks, high)):     # the oldest second may be a gap
        assert values[1:] == pytest.approx([(value - low) / (top - low)] * (len(shares) - 1))
    assert mark == (pytest.approx(5 / 6) if name == "temperature" else None)    # 80 of 30 to 90


def test_a_graph_fills_its_box_and_nothing_else():
    c = Canvas(40, 40, CARD)
    widgets.graph(c, (7, 9, 27, 31), [1.0] * 20, CYAN)
    changed = ImageChops.difference(c.img, Image.new("RGB", (40, 40), CARD))
    assert changed.getbbox() == (7, 9, 27, 31)


def test_each_card_shows_two_minutes_of_its_own_measure_and_opens_it(drawn):
    text, opened = everything_written(PAGES["live"], APART), []
    assert "Live: 2 min" in text
    drawn.clear()
    blocks = PAGES["live"].blocks(APART, CLOCK)
    assert [block.name for block in blocks] == list(AT)
    for block, name, title in zip(blocks, AT, TITLES):
        block.paint(Canvas(128, 60), (3, 3, 125, 3 + block.height), Look())
        right(drawn.pop(), name, 1)
        assert f"{title} | {graphs.BY_NAME[name].words(AT[name])}" in text
        block.on_ok(SimpleNamespace(open=opened.append))
        assert opened.pop().title == title


def test_the_three_on_system_have_five_seconds_in_a_column(drawn):
    assert "CPU | 10% | Temp | 40 °C | Mem | 50%" in everything_written(PAGES["system"], APART)
    for got, name in zip(drawn, ("processor", "temperature", "memory")):
        right(got, name, 5)
    (_, _, a, _), (b, _, d, _), (e, _, _, _) = (box for *_, box in drawn[:3])
    assert a < b and d < e                              # side by side


@pytest.mark.parametrize("name", AT)
def test_ok_changes_what_the_sheet_shows_and_not_only_what_it_says(drawn, name):
    kind, sheet, spans = graphs.BY_NAME[name], graphs.GraphSheet(graphs.BY_NAME[name]), [*SPANS]
    for i, step in enumerate(spans):
        drawn.clear()
        (low, middle, high), text = around(name, step), words(sheet, APART)
        right(drawn[0], name, step)
        scale = f"{kind.low:.0f}–" * bool(kind.low) + kind.words(kind.scale(high))
        assert text.startswith(scale) and f"{SPANS[step]} ago now" in text
        assert (f"Highest {kind.words(high)} Average {kind.words(middle)} "
                f"Lowest {kind.words(low)}") in text
        graph = sheet.blocks(APART, CLOCK)[0]
        assert graph.ok == SPANS[spans[(i + 1) % len(spans)]]
        graph.on_ok(None)


def test_the_sheets_know_more_about_the_processor_and_the_memory():
    text = words(graphs.GraphSheet(graphs.BY_NAME["processor"]), APART)
    assert "Core 1 11% Core 2 22% Core 3 33% Core 4 44%" in text
    text = words(graphs.GraphSheet(graphs.BY_NAME["memory"]), APART)
    assert "In use 3.0 GB In all 8.0 GB" in text


def test_the_numbers_are_those_of_the_whole_graph():
    live = Live({}, {1: (Slot(100, {"memory": (.1, .2, .3)}), Slot(101, {"memory": (.5, .6, .9)}))})
    text = words(graphs.GraphSheet(graphs.BY_NAME["memory"]), replace(MODEL, live=live))
    assert "Highest 90% Average 40% Lowest 10%" in text


def test_a_hole_in_a_longer_graph_stays_a_hole(drawn):
    """Three columns are 15 seconds there: more than there ever is between two looks."""
    live = Live({}, {5: tuple(Slot(n, {"memory": (.5, .5, .5)}) for n in (100, 104))})
    sheet = graphs.GraphSheet(graphs.BY_NAME["memory"])
    sheet.step = 5
    words(sheet, replace(MODEL, live=live))
    assert drawn[0][0][-5:] == [.5, None, None, None, .5]
