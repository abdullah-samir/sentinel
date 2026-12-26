# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The graphs: what is measured and kept, how it is drawn, and how one gets there."""
from __future__ import annotations

import os
import time
from dataclasses import replace
from datetime import timedelta

import pytest

from core.radio import files, heat
from display import facts_live as V
from display import graphs, preview, widgets, words
from display.facts import Facts, Source
from display.gfx import CARD, CYAN, DANGER, INK, WARN, Canvas
from display.model import COLUMNS, HOLE_S, SPANS, Dropout, Live, Service, Slot, System
from display.pages import Clock, Layout, View, compose, discover
from display.preview_live import BOARD, LIVE, recorded
from tests.display.fakes import MODEL, NOW, Rig
from tests.display.test_pages import check, edges, everything_written

CLOCK = Clock(NOW, 5.0)
USUAL = replace(MODEL, live=LIVE)
PAGES = {p.name: p for p in discover() if p.name in ("live", "system")}


# --------------------------------------------------------------------------- #
# what is measured
# --------------------------------------------------------------------------- #
class Pi:
    """The files the kernel counts in, and a clock the test moves."""

    def __init__(self, config, folder, monkeypatch):
        self.t, self.config, self.folder = 1000.0, config, folder
        self.heat, self.used, self.interface = 50.0, 25.0, "eth9"
        self.cores = [[0, 0], [0, 0]]               # busy, idle
        monkeypatch.setattr(V, "STAT", folder / "stat")
        monkeypatch.setattr(V, "SYS_NET", folder / "net")
        monkeypatch.setattr(V, "disk_file", lambda root: folder / "disk")
        monkeypatch.setattr(V, "read_resources", lambda cpu_interval: {
            "temp_c": self.heat, "mem_percent": self.used, "mem_used": 2 * 2**30,
            "mem_total": 8 * 2**30})
        self.count("eth9", 0, 0)
        self.disk(0, 0)
        self.work(0, 0)
        self.facts = self.panel()

    def panel(self):
        return Facts(self.config, clock=lambda: self.t, sources=(
            Source("network", lambda facts: {"interface": self.interface}, 5, 5), *V.SOURCES))

    def count(self, interface, received, sent):
        folder = self.folder / "net" / interface / "statistics"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "rx_bytes").write_text(f"{received}\n")
        (folder / "tx_bytes").write_text(f"{sent}\n")

    def disk(self, read, written):
        (self.folder / "disk").write_text(f"  9 9 {read // 512} 9 9 9 {written // 512} 9 0 9 9\n")

    def work(self, *busy, ticks=100):
        """Each core was busy for so many of the last hundred ticks."""
        for core, share in zip(self.cores, busy):
            core[0] += share
            core[1] += ticks - share
        line = "{} {} 0 0 {} 0 0 0 0 0 0".format
        (self.folder / "stat").write_text("\n".join([
            line("cpu", *(sum(c[i] for c in self.cores) for i in (0, 1))),
            *(line(f"cpu{i}", *c) for i, c in enumerate(self.cores)), "intr 1 2 3", "ctxt 5"]))

    def look(self, seconds=1.0):
        self.t += seconds
        self.facts.refresh("network", "live")
        return self.facts.model().live


@pytest.fixture
def pi(config, tmp_path, monkeypatch):
    pi = Pi(config, tmp_path, monkeypatch)
    pi.facts.look_at("live")
    return pi


def test_what_can_be_told_from_one_look_and_what_needs_two(pi):
    live = pi.look()
    assert live.now == {"temperature": 50.0, "memory": .25} and live.cores == ()
    pi.work(100, 20)
    pi.count("eth9", 3_000_000, 500_000)
    pi.disk(1024, 2048)
    live = pi.look(2)
    assert live.now == pytest.approx({
        "temperature": 50.0, "memory": .25, "processor": .6, "received": 1_500_000,
        "sent": 250_000, "disk": 1536})
    assert live.cores == pytest.approx((1.0, .2)) and live.memory == (2 * 2**30, 8 * 2**30)


def test_waiting_for_the_disk_is_not_work(pi):
    pi.look()
    (pi.folder / "stat").write_text("cpu 0 0 0 100 300 0 0 0\ncpu0 0 0 0 100 300 0 0 0\n")
    assert pi.look().now["processor"] == 0


def test_more_than_ten_cores_keep_their_order(pi):
    for ticks in (0, 100):
        (pi.folder / "stat").write_text("\n".join(
            f"cpu{i} {ticks * i // 12} 0 0 {ticks - ticks * i // 12} 0 0 0" for i in range(12)))
        live = pi.look()
    assert live.cores == tuple(sorted(live.cores)) and len(live.cores) == 12


def test_a_counter_that_began_again_or_is_another_ones_says_nothing(pi):
    """A driver that is loaded anew counts from zero, and the way to the internet can change."""
    pi.look()
    pi.count("eth9", 9_000, 9_000)
    assert {"received", "sent"} <= set(pi.look().now)
    pi.count("eth9", 100, 9_500)
    now = pi.look().now
    assert "received" not in now and now["sent"] == 500
    pi.count("wlan9", 10**9, 10**9)
    pi.interface = "wlan9"
    assert not {"received", "sent"} & set(pi.look().now)
    pi.count("wlan9", 10**9 + 800, 10**9)
    now = pi.look().now
    assert (now["received"], now["sent"]) == (800, 0)
    pi.interface = ""                               # no network at all
    assert not {"received", "sent"} & set(pi.look().now)


def test_what_cannot_be_read_is_missing_and_not_zero(pi, monkeypatch):
    pi.look()
    (pi.folder / "stat").unlink()
    (pi.folder / "disk").write_text("rubbish")
    pi.heat = pi.used = None
    live = pi.look()
    assert set(live.now) == {"received", "sent"}
    assert live.cores == () and live.memory is None
    assert not pi.facts.model().failed


def test_the_real_files_can_be_read_here(config, monkeypatch):
    """Nothing is started for it (the guard would stop it)."""
    t = [50.0]
    facts = Facts(config, clock=lambda: t[0], sources=V.SOURCES)
    facts.look_at("live")
    facts.refresh("live")
    t[0] += 1
    facts.refresh("live")
    now = facts.model().live.now
    assert not facts.model().failed and 0 < now["memory"] < 1
    assert 0 <= now.get("processor", 0) <= 1


@pytest.mark.parametrize("whole", [True, False])
def test_the_disk_is_counted_as_a_whole(tmp_path, monkeypatch, whole):
    """The folder is on a partition, or on a disk without any."""
    at = os.stat(tmp_path).st_dev
    real = tmp_path / "sys" / "mmcblk9" / ("" if whole else "mmcblk9p2")
    real.mkdir(parents=True)
    if not whole:
        (real / "partition").write_text("2")
    (tmp_path / "dev").mkdir()
    (tmp_path / "dev" / f"{os.major(at)}:{os.minor(at)}").symlink_to(real)
    monkeypatch.setattr(V, "DEVICES", tmp_path / "dev")
    assert V.disk_file(tmp_path) == (tmp_path / "sys" / "mmcblk9" / "stat").resolve()
    assert V.disk_file(tmp_path / "gone") is None
    monkeypatch.setattr(V, "DEVICES", tmp_path / "nowhere")
    assert V.disk_file(tmp_path) is None


# --------------------------------------------------------------------------- #
# what the sensor board says of itself
# --------------------------------------------------------------------------- #
def says(pi, **board):
    """The engine in the dashboard has written this about the board."""
    folder = files.make_live(pi.config)
    files.write_json(folder / "live.json", {"at": time.time(), "pid": os.getpid(), "parts": {},
                                            "board": {"open": True, **board}})


def test_the_temperature_of_the_board_and_the_wifi_heard_are_recorded_like_the_rest(pi):
    assert not {"board", "frames"} & set(pi.look().now)         # no engine
    says(pi, temp=53, frames_s=211.6)
    live = pi.look(2)
    assert (live.now["board"], live.now["frames"]) == (53, 211.6)
    says(pi, temp=None, frames_s=0)                             # without the radio addition
    live = pi.look(2)
    assert "board" not in live.now and live.now["frames"] == 0
    assert live.spans[1][-2].values["board"] == (53, 53, 53)
    assert "board" not in live.spans[1][-1].values


def test_the_file_of_the_engine_is_read_every_two_seconds_at_most(pi, monkeypatch):
    says(pi, temp=53)
    read, real = [], V._board
    monkeypatch.setattr(V, "_board", lambda facts: read.append(pi.t) or real(facts))
    for _ in range(20):
        assert pi.look(1).now["board"] == 53                    # in between it is still known
    assert len(read) == 10


@pytest.mark.parametrize("board", [{"temp": "53", "frames_s": [1]}, {"temp": True},
                                   {"temp": 10**400, "frames_s": None}, {}])
def test_damaged_words_about_the_board_are_not_numbers(pi, board):
    says(pi, **board)
    assert not {"board", "frames"} & set(pi.look(2).now) and not pi.facts.model().failed


def test_an_engine_that_is_gone_says_nothing_about_the_board(pi):
    says(pi, temp=53)
    folder = files.live_dir(pi.config)
    files.write_json(folder / "live.json", {**files.read_json(folder / "live.json"),
                                            "at": time.time() - 60})
    assert "board" not in pi.look(2).now


# --------------------------------------------------------------------------- #
# what is kept
# --------------------------------------------------------------------------- #
def test_each_length_of_time_has_its_own_columns(pi):
    for second in range(400):
        pi.heat = 40.0 + second % 5
        live = pi.look()
    assert set(live.spans) == set(SPANS)
    assert len(live.spans[1]) == COLUMNS + HOLE_S and len(live.spans[5]) == 81
    assert live.spans[1][-1] == Slot(1400, live.spans[1][-1].values)
    assert live.spans[5][-2].values["temperature"] == pytest.approx((40, 42, 44))
    numbers = [slot.number for slot in live.spans[5]]
    assert numbers == list(range(numbers[0], numbers[0] + 81))


def test_a_column_holds_the_lowest_the_average_and_the_highest(pi):
    pi.t = 1799.0                                   # a new column of 30 seconds begins next
    for pi.heat in (40.0, 90.0, 50.0):
        live = pi.look()
    assert live.spans[30][-1].values["temperature"] == (40, 60, 90)
    assert live.spans[1][-1].values["temperature"] == (50, 50, 50)


def test_two_looks_at_the_same_moment_count_once(pi):
    pi.look()
    pi.count("eth9", 10**9, 0)
    assert "received" not in pi.look(.1).now        # over so short a time it would say little
    assert pi.look(.9).now["received"] == pytest.approx(10**9)


def test_it_is_recorded_all_the_time_but_new_only_while_somebody_looks(pi):
    """Each change of the model costs a picture, also on a page without a graph."""
    pi.facts.look_at("scan")
    before = pi.look()
    news = []
    pi.facts.notify = lambda: news.append(1)
    for _ in range(50):
        assert pi.look(2) is before
    pi.facts.look_at("", asleep=True)
    pi.look(2)
    assert not news
    pi.facts.look_at("live")
    live = pi.look(2)
    assert news and len(live.spans[1]) == 53        # and it has its past


def test_a_page_with_graphs_is_up_to_date_as_soon_as_it_opens(pi):
    pi.facts.look_at("scan")
    pi.facts.read_due()
    assert pi.facts.idle_time() > 1
    for page in ("live", "system"):
        pi.t += .6
        pi.facts.look_at(page)
        assert pi.facts.idle_time() < .1
        shown = pi.facts.model().live
        pi.facts.read_due()
        assert pi.facts.model().live is not shown and pi.facts.idle_time() == pytest.approx(1)
        pi.facts.look_at("scan")
        assert pi.facts.idle_time() > .3            # no reason to hurry


@pytest.mark.parametrize("page", ["system", "live"])
def test_the_first_picture_after_a_while_is_not_of_the_last_time(pi, page):
    """The Pi was hot when the panel fell asleep and has long cooled down: it must not wake with
    83 degrees in red."""
    pi.heat = 83.0
    pi.look()
    pi.facts.look_at("", asleep=True)
    pi.heat = 45.0
    for _ in range(200):
        pi.look(2)
    pi.facts.look_at(page)                          # nothing is read in between
    live = pi.facts.model().live
    assert live.now["temperature"] == 45 and live.spans[1][-1].values["temperature"][1] == 45


def test_a_page_with_graphs_may_open_before_anything_was_measured(pi):
    pi.facts = pi.panel()
    pi.facts.look_at("live")
    assert pi.facts.model().live == Live()


def test_nothing_is_written_down(pi):
    before = sorted(p for p in pi.config.root.rglob("*") if p.is_file())
    for _ in range(20):
        pi.look()
    assert sorted(p for p in pi.config.root.rglob("*") if p.is_file()) == before


# --------------------------------------------------------------------------- #
# from the measured to the drawn
# --------------------------------------------------------------------------- #
def slots(*numbers, step=1):
    return Live(spans={step: tuple(Slot(n, {"memory": (n, n, n)}) for n in numbers)})


def test_the_newest_column_is_at_the_right_and_holes_stay_where_they_are():
    seen = graphs.window(slots(100, 101, 104), "memory", 1, 6)
    assert [s and s[1] for s in seen] == [None, 100, 101, None, None, 104]
    assert graphs.window(slots(1, 100), "memory", 1, 6)[:5] == [None] * 5
    assert graphs.window(slots(100), "sent", 1, 3) == [None] * 3
    assert graphs.window(Live(), "memory", 1, 3) == [None] * 3


def test_only_short_holes_are_closed():
    """While nobody looks there is a value every two seconds. A long hole is a hole."""
    assert graphs.closed([None, 2, None, 4, None], 1) == [None, 2, 3, 4, None]
    assert graphs.closed([1, None, None, 4], 1) == [1, None, None, 4]
    assert graphs.closed([1, None, None, 4], 2) == [1, 2, 3, 4]
    assert graphs.closed([], 3) == [] and graphs.closed([None] * 3, 3) == [None] * 3


@pytest.mark.parametrize("highest, top", [
    (0, 100_000), (99_999, 100_000), (100_001, 200_000), (210_000, 500_000), (500_000, 500_000),
    (1_100_000, 2_000_000), (7.2e9, 10e9)])
def test_the_scale_of_a_rate_ends_at_a_round_number(highest, top):
    assert graphs.BY_NAME["disk"].scale(highest) == top


def test_the_other_scales_never_change():
    for name, top in (("processor", 1), ("memory", 1), ("temperature", 90)):
        assert {graphs.BY_NAME[name].scale(v) for v in (0, .5, 200)} == {top}


@pytest.mark.parametrize("count, said", [
    (0, "0 kB/s"), (840_400, "840 kB/s"), (999_499, "999 kB/s"), (999_500, "1.0 MB/s"),
    (1_240_000, "1.2 MB/s"), (9_949_999, "9.9 MB/s"), (9_950_000, "10 MB/s"),
    (118e6, "118 MB/s"), (999.4e6, "999 MB/s"), (999.5e6, "1.0 GB/s"), (12e12, "12000 GB/s")])
def test_a_rate_in_words(count, said):
    assert words.rate(count) == said


def test_a_hole_at_the_left_edge_is_closed_like_any_other():
    """With a value every two seconds, the first column would else go on and off all the time."""
    drawn = []
    for shift in range(4):
        c = Canvas(COLUMNS - 2, 22, CARD)
        live = Live(spans={1: tuple(Slot(n, {"memory": (.5, .5, .5)})
                                    for n in range(shift % 2, COLUMNS + HOLE_S + shift, 2))})
        graphs.draw(c, (0, 0, COLUMNS - 2, 22), live, graphs.BY_NAME["memory"], 1, CYAN)
        drawn.append(c.img.tobytes())
        assert None not in heights(c.img)
    assert len(set(drawn)) == 1


def picture(shares, **more):
    c = Canvas(len(shares), 22, CARD)
    widgets.graph(c, (0, 0, len(shares), 22), shares, CYAN, **more)
    assert not c.problems()
    return c.img


def heights(img):
    """Where the line is in each column, from the top; None without one."""
    out = []
    for x in range(img.width):
        near = [sum(abs(a - b) for a, b in zip(img.getpixel((x, y)), CYAN))
                for y in range(img.height)]
        out.append(near.index(min(near)) if min(near) < 160 else None)
    return out


def test_the_line_is_as_high_as_the_value():
    assert heights(picture([0.0] * 9))[4] in (20, 21)
    assert heights(picture([1.0] * 9))[4] in (0, 1)
    assert heights(picture([.5] * 9))[4] in (10, 11)
    assert heights(picture([7.0] * 9)) == heights(picture([1.0] * 9))
    assert heights(picture([-3.0] * 9)) == heights(picture([0.0] * 9))


def test_nothing_is_drawn_where_nothing_was_measured():
    img = picture([.5] * 4 + [None] * 5 + [.5])
    assert [h is None for h in heights(img)] == [False] * 4 + [True] * 5 + [False]
    assert img.crop((5, 0, 8, 22)).getcolors() == [(3 * 22, CARD)]
    assert picture([None] * 9, mark=.8).getcolors() == [(9 * 22, CARD)]


def test_the_graph_moves_by_whole_columns():
    """Else its edges would shimmer with every second."""
    shares = [(i * 7 % 10) / 10 for i in range(40)]
    a, b = picture(shares), picture([*shares[1:], .5])
    assert a.crop((2, 0, 38, 22)).tobytes() == b.crop((1, 0, 37, 22)).tobytes()


def test_the_peaks_are_behind_the_average_and_the_mark_is_in_front():
    plain, both = picture([.3] * 12), picture([.3] * 12, peaks=[.9] * 12)
    assert plain.getpixel((6, 8)) == CARD != both.getpixel((6, 8))
    assert heights(plain) == heights(both)
    marked = picture([.9] * 12, mark=.5)
    assert len({marked.getpixel((x, 11)) for x in range(12)}) > 1
    assert marked.getpixel((0, 11)) == widgets.mix(CARD, WARN, .7)


def test_the_corners_of_a_card_stay_round():
    img = picture([1.0] * 20, round_below=4)
    assert img.getpixel((0, 21)) == img.getpixel((19, 21)) == CARD != img.getpixel((10, 21))


# --------------------------------------------------------------------------- #
# the page, the sheet and the three on System, whatever the data is
# --------------------------------------------------------------------------- #
def every(value, **more):
    """A record in which every measure always has this value."""
    return recorded(lambda t: dict.fromkeys(graphs.BY_NAME, value), **more)


MODELS = {
    "nothing": MODEL, "usual": USUAL, "just-started": replace(MODEL, live=recorded(seconds=3)),
    "zero": replace(MODEL, live=every(0.0)), "below-zero": replace(MODEL, live=every(-40.0)),
    "huge": replace(MODEL, live=replace(every(1e12), cores=(1.0,) * 64)),
    "no-values": replace(MODEL, live=Live({}, {1: (Slot(5, {}),)}, (), None)),
    "only-now": replace(MODEL, live=Live({"processor": .5, "sent": 9.95e6}), system=System()),
    "holes": replace(MODEL, live=slots(1, 3, 9, 30, 100)),
}


@pytest.mark.parametrize("name", MODELS)
@pytest.mark.parametrize("page", PAGES)
def test_the_pages_keep_everything_in_its_box(page, name):
    m, view = MODELS[name], View()
    for _ in range(60):
        frame = check(compose(PAGES[page], m, CLOCK, view, place=(5, 14)))
        layout = Layout(PAGES[page].blocks(m, CLOCK))
        assert not edges(frame.canvases[1], view.offset, layout.end(view.offset))
        if not layout.can(view, 1):
            return
        layout.move(view, 1)
    pytest.fail("DOWN never comes to an end")


@pytest.mark.parametrize("name", MODELS)
@pytest.mark.parametrize("kind", graphs.KINDS, ids=lambda k: k.name)
def test_the_sheet_keeps_everything_in_its_box(kind, name):
    m, sheet = MODELS[name], graphs.GraphSheet(kind)
    for sheet.step in SPANS:
        sheet.view = View()
        for _ in range(60):
            frame = check(sheet.draw(m, CLOCK, 0.0))
            layout = Layout(sheet.blocks(m, CLOCK))
            assert not edges(frame.canvases[1], sheet.view.offset, layout.end(sheet.view.offset))
            if not layout.can(sheet.view, 1):
                break
            layout.move(sheet.view, 1)
        else:
            pytest.fail("DOWN never comes to an end")


@pytest.mark.parametrize("name, value", [
    ("processor", .004), ("processor", 1.0), ("memory", .97), ("temperature", 105.0),
    ("temperature", -5.0), ("board", -3.0), ("board", -20.0), ("board", 53.0), ("board", 101.0),
    ("frames", 0.0), ("frames", 4800.0), ("frames", 9999.6), ("frames", 98765.0),
    *((name, value) for name in ("received", "sent", "disk")
      for value in (0, 349_000, 999_000, 9.9e6, 118e6, 480e6, 1.2e9))])
def test_every_value_is_shown_whole(name, value):
    """Half a number is worse than none."""
    kind, m = graphs.BY_NAME[name], replace(MODEL, live=every(value))
    alone = replace(MODEL, live=recorded(lambda t: {
        k: value for k in graphs.BY_NAME if k not in V.BOARD}))
    assert f"| {kind.words(value)}" in everything_written(PAGES["live"], m)
    if name in ("processor", "memory", "temperature", "board"):
        short = kind.words(value).replace(" °C", "°")
        assert f"| {short}" in everything_written(PAGES["system"], m)
    if name in ("processor", "memory", "temperature"):
        assert f"| {kind.words(value)}" in everything_written(PAGES["system"], alone)
    frame = graphs.GraphSheet(kind).draw(m, CLOCK, 0.0)
    said = [what for c in frame.canvases for what, _, _ in c.ink if what.startswith("text")]
    assert f"text {kind.words(value)!r}" in said and not any("…" in s for s in said)


def test_the_first_screen_of_system_has_the_three_graphs():
    """As long as nothing is wrong: what is wrong comes first."""
    assert "live" in Layout(PAGES["system"].blocks(preview.MODEL, CLOCK)).usable(0)
    text = everything_written(PAGES["system"], preview.MODEL)
    assert all(f"| {said}" in text for said in ("CPU", "Temp", "Mem", "55%", "62 °C", "38%"))


@pytest.mark.parametrize("more", [
    {}, {"system": replace(preview.SYSTEM, throttled=0xC000C, temperature=83.0)},
    {"system": replace(preview.SYSTEM, throttled=0x50005)},
    {"dropouts": (Dropout(NOW - timedelta(hours=2), 90, ("link",)),)},
    {"network": replace(preview.NETWORK, internet="no")},
    {"network": replace(preview.NETWORK, internet="")},
    {"services": (Service("a.service", "Provisioning", state="failed"),)},
], ids=["fine", "hot", "low-voltage", "lost-today", "offline", "unknown", "service-down"])
def test_whatever_is_wrong_the_temperature_is_on_the_first_screen_of_system(more):
    """The numbers at least, when what is wrong leaves no room for the graphs below them."""
    layout = Layout(PAGES["system"].blocks(replace(preview.MODEL, **more), CLOCK))
    cut, = (top + block.rows[0] for block, top in layout.spots if block.name == "live")
    assert cut <= layout.end(0)


def test_three_graphs_are_on_the_screen_at_the_top_and_at_the_end():
    layout = Layout(PAGES["live"].blocks(USUAL, CLOCK))
    assert len(layout.usable(0)) == len(layout.usable(layout.last)) == 3


def test_without_the_graphs_system_still_has_its_numbers():
    text = everything_written(PAGES["system"], replace(MODEL, failed=("live",)))
    assert "50 °C" in text and "40%" in text


def test_heat_and_a_full_memory_are_in_colour():
    for live, colour in ((every(.5), CYAN), (every(.97), DANGER), (every(.9), WARN)):
        kind = graphs.BY_NAME["memory"]
        assert graphs._now(kind, live.now["memory"])[2] == colour
    assert graphs._now(graphs.BY_NAME["temperature"], 80.0)[1] == DANGER
    assert graphs._now(graphs.BY_NAME["processor"], 1.0)[2] == CYAN     # work is no fault


def test_the_board_has_its_own_scale_and_the_colours_of_the_one_rule():
    kind = graphs.BY_NAME["board"]
    assert (kind.mark, kind.colour(heat.HOT), kind.colour(heat.WARM)) == (heat.HOT, DANGER, WARN)
    assert kind.colour(heat.WARM - 1) == INK and kind.scale(101) > heat.HOT
    assert (kind.low, kind.scale(0)) != (graphs.BY_NAME["temperature"].low, 90)


@pytest.mark.parametrize("highest, top", [(0, 100), (212, 500), (4800, 5000), (12_400, 20_000)])
def test_the_scale_of_the_wifi_heard_begins_smaller_than_that_of_a_rate(highest, top):
    assert graphs.BY_NAME["frames"].scale(highest) == top


@pytest.mark.parametrize("value, said", [(0.0, "0/s"), (211.6, "212/s"), (4800, "4,800/s"),
                                         (9999.6, "10k/s"), (12_400, "12.4k/s")])
def test_the_wifi_heard_in_words(value, said):
    assert graphs.BY_NAME["frames"].words(value) == said


def test_cards_about_the_board_are_only_there_when_there_is_or_was_a_value():
    def names(live):
        return [b.name for b in PAGES["live"].blocks(replace(MODEL, live=live), CLOCK)]
    assert not {"board", "frames"} & set(names(LIVE)) and names(Live()) == names(LIVE)
    assert {"board", "frames"} <= set(names(BOARD))
    was = replace(BOARD, now={k: v for k, v in BOARD.now.items() if k not in V.BOARD})
    assert names(was) == names(BOARD)
    assert "frames" in names(Live({"frames": 0.0})) and "board" not in names(Live({"frames": 0.0}))


def test_system_has_a_fourth_graph_when_the_temperature_of_the_board_is_known():
    text = everything_written(PAGES["system"], replace(MODEL, live=BOARD))
    assert "CPU | " in text and "| Pi | 62° | ESP | 53° |" in text and "Temp" not in text
    was = replace(BOARD, now={k: v for k, v in BOARD.now.items() if k != "board"})
    text = everything_written(PAGES["system"], replace(MODEL, live=was))
    assert "| Temp | 62 °C | Mem | 38% |" in text and "ESP" not in text
    blocks = [graphs.small(replace(MODEL, live=live)) for live in (LIVE, BOARD)]
    assert blocks[0].height == blocks[1].height and blocks[0].rows == blocks[1].rows


def test_the_colour_belongs_to_the_number_that_is_written():
    """Else "80 °C" would be amber now and red a second later."""
    for name, step in (("temperature", 1), ("memory", .01), ("board", 1)):
        seen = {}
        for tenth in range(600, 1050):
            said, colour, _ = graphs._now(graphs.BY_NAME[name], tenth * step / 10)
            assert seen.setdefault(said, colour) == colour, said
        assert set(seen.values()) == {INK, WARN, DANGER}


# --------------------------------------------------------------------------- #
# how one gets there
# --------------------------------------------------------------------------- #
def test_from_system_to_the_graphs_to_one_of_them_and_back(config):
    rig = Rig(config, USUAL).begin()
    while rig.app.view().focus != "live":
        rig.tap("down")
    rig.tap("ok")
    assert rig.app.page.name == "live" and not rig.overlay
    rig.tap("down", "ok")
    assert rig.overlay == "GraphSheet" and rig.app.sheet.title == "Temperature"
    assert rig.facts.looked_at[-1] == ("live", False)       # so it goes on every second
    seen = [rig.app.sheet.step]
    for _ in SPANS:
        rig.tap("ok")
        seen.append(rig.app.sheet.step)
    assert seen == [*SPANS, 1]
    rig.tap("left")
    assert rig.app.page.name == "live" and not rig.overlay
    assert rig.app.view().focus == "temperature"


def test_a_new_value_is_a_new_picture_and_nothing_else_is(config):
    rig = Rig(config, USUAL).begin().go("live")
    shown = len(rig.panel.pictures)
    rig.wait(20)
    assert len(rig.panel.pictures) == shown
    rig.facts_are(live=recorded(lambda t: {"processor": .9}))
    assert len(rig.panel.pictures) == shown + 1


def test_the_idle_screen_does_not_care(config):
    rig = Rig(config, USUAL).begin()
    rig.wait(200)
    assert rig.app.asleep
    shown = len(rig.panel.pictures)
    rig.facts_are(live=recorded(lambda t: {"processor": .9}))
    assert len(rig.panel.pictures) == shown


def test_the_preview_has_everything_the_recorder_has():
    assert set(BOARD.now) == set(graphs.BY_NAME) and set(LIVE.spans) == set(SPANS)
    assert set(BOARD.now) - set(LIVE.now) == {"board", "frames"} == set(V.BOARD)
