# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The picture on the page of a recording: js/radio/recording.js draws what was recorded where and
when it was, says how busy a part was, and is moved by wheel, fingers, keys and buttons. It runs
in the small browser of test_air_page.py with the page of the real dashboard. Invented air."""
from __future__ import annotations

import pytest

from tests.dashboard.radio_web import EVIL, make_web
from tests.dashboard.test_topology_map import needs_node
from tests.radio.air_recorded import recording, save, study
from tests.radio.test_air_page import DASHBOARD, browse

ONE = "20261226-151000-4f3a"
SCRIPTS = [(DASHBOARD / f"static/js/radio/{n}.js").read_text(encoding="utf-8")
           for n in ("air_draw", "air_range", "recording")]
CARD, MOST, HATCH = "rgb(21,29,44)", "rgb(189,242,250)", "hatch"
LEFT, PLOT = 50, 612 - 50 - 36                                     # as in recording.js for 612 pixels

# The places of recording.html by `data-rec`, the picture `g`, and `see(s, MHz)`: the colour there.
# `top`: where the picture begins below the names; `shown`: the part of the time in the address.
AT = """const rec = name => page.querySelector(`[data-rec="${name}"]`), big = rec("stage").querySelector("canvas"), g = big.getContext("2d");
    const go = () => { frames.splice(0).forEach(fn => fn(performance.now())); }, press = name => { page.querySelector(`[data-do="${name}"]`).click(); go(); };
    const texts = () => g.texts.map(t => t[0]), y = mhz => g.texts.find(t => t[0] === "2480")[2] + (2480 - mhz) * 3;
    const part = () => { later(400); const q = window.location.searchParams; return [q.get("from"), q.get("to")]; };
    const mouse = (what, x, y, more = {}) => { let kept = false; const e = { type: what, clientX: x, clientY: y, button: 0, pointerId: 1, pointerType: "mouse", target: big, timeStamp: clock_, deltaMode: 0, deltaX: 0, deltaY: 0, preventDefault() { kept = true; }, ...more };
      if (what === "wheel") window.on.wheel(e); big.on[what](e); go(); return kept; };
    go();
    """


@pytest.fixture(scope="module")
def page(tmp_path_factory):
    web = make_web(tmp_path_factory.mktemp("site"), {})

    def get(rec, found=None, readonly=False):
        web.app_state.dash_config.readonly = readonly
        for old in (web.config.root / "data/state/radio/air/recordings").glob("*"):
            old.unlink()
        save(web.config, rec, found)
        answer = web.get(f"/radio/recording/{rec['id']}")
        assert answer.status_code == 200
        return answer.text
    return get


def play(html, scenario, address="", **data):
    return browse(html, AT + scenario, core="", scripts=SCRIPTS, address=address, **data)


def rows(seconds, *there, each=100):
    """Looks of nothing, and for each (from second, to second, MHz, ...) those places in all."""
    out = []
    for i in range(1, round(1000 * seconds / each) + 1):
        ms = i * each
        bits = 0
        for start, end, *mhz in there:
            if 1000 * start < ms <= 1000 * end:
                bits |= sum(1 << 80 - (m - 2400) for m in mhz)
        out.append([ms, f"{bits:020X}", f"{bits:020X}"])
    return out


def of(looks, seconds, **more):
    return {**recording(1), "seconds": seconds, "rows": looks, "heard": [], "names": [], **more}


# --------------------------------------------------------------------------- where and when
@needs_node
def test_every_look_stands_where_and_when_it_was(page):
    rec = of(rows(60, (10, 20, 2437), (30, 30.1, 2402), (40, 41, 2480, 2401)), 60)
    out = play(page(rec), """
        const x = s => 50 + s / 60 * 526, see = (s, mhz) => g.at(x(s), y(mhz));
        return [see(15, 2437), see(15, 2436), see(15, 2438), see(9.5, 2437), see(20.5, 2437), see(40.5, 2480), see(40.5, 2401), see(40.5, 2479), see(30.05, 2402) !== D.card];
        """, card=CARD)
    assert out == [MOST, CARD, CARD, CARD, CARD, MOST, MOST, CARD, True]


@needs_node
def test_a_part_and_a_channel_are_enlarged(page):
    rec = of(rows(60, (10, 20, 2437)), 60, own_channel=6)
    out = play(page(rec), """
        const line = n => g.texts.find(t => t[0] === String(n))[2], ys = n => line(2436) + (line(2434) - line(2436)) * (2436 - n) / 2, see = (s, mhz) => g.at(50 + (s - 8) / 8 * 526, ys(mhz));
        return [see(9.5, 2437), see(11, 2437), see(11, 2439), texts().includes("2480"), texts().includes("0:08"), texts().includes("0:14"), rec("busy").words()];
        """, address="?show=own&from=8&to=16")
    assert out[:3] == [CARD, MOST, CARD] and out[3:6] == [False, True, True]
    assert out[6] == "Channel 6, yours (2429 to 2445 MHz):"


@needs_node
def test_where_nobody_listened_it_is_hatched(page):
    looks = [r for r in rows(60) if not 20_000 < r[0] <= 30_000]
    out = play(page(of(looks, 60)), """
        const see = (s, mhz) => g.at(50 + s / 60 * 526, y(mhz));
        mouse("pointermove", 50 + 25 / 60 * 526, y(2440)); const said = rec("under").words();
        return [see(10, 2440), see(25, 2440), see(35, 2440), see(10, 2482), said];""")
    assert out[:4] == [CARD, HATCH, CARD, HATCH]
    assert out[4] == "0:25.0 (15:10:25), 2440 MHz, Wi-Fi channel 7: nobody listened"


@needs_node
def test_whole_sweeps_count_like_ten_looks(page):
    """A digit for each place: 5 of 10 in both radios is as busy as every second single look."""
    side = "".join("5" if 2401 + i == 2440 else "A" if 2401 + i == 2450 else "0" for i in range(80))
    out = play(page(of([[500 * i, side, side] for i in range(1, 41)], 20)), """
        const see = mhz => g.at(300, y(mhz));
        mouse("pointermove", 300, y(2440)); const half = rec("under").words(); mouse("pointermove", 300, y(2450));
        return [see(2450), see(2440) !== see(2450), see(2439), half, rec("under").words()];""")
    assert out[:3] == [MOST, True, CARD]
    assert "strong in 50 % of the looks" in out[3] and "strong in 100 % of the looks" in out[4]


@needs_node
def test_one_silent_radio_does_not_halve_the_other(page):
    looks = [[ms, a, None] for ms, a, _ in rows(20, (0, 20, 2440))]
    assert play(page(of(looks, 20)), "return g.at(300, y(2440));") == MOST


# --------------------------------------------------------------------------- numbers
def busy(rec, places, start=0.0, end=1e9):
    """The mean of the seconds and the busiest one, counted by hand."""
    seconds = {}
    for ms, *sides in rec["rows"]:
        if start * 1000 < ms <= end * 1000:
            s = seconds.setdefault((ms - 1) // 1000, [0, 0])
            for side in filter(None, sides):
                bits = f"{int(side, 16):080b}"
                s[0] += sum(bits[p - 1] == "1" for p in places if 1 <= p <= 80)
                s[1] += sum(1 <= p <= 80 for p in places)
    shares = [a / b for a, b in seconds.values()]
    return round(100 * sum(shares) / len(shares)), round(100 * max(shares))


@needs_node
@pytest.mark.parametrize("show, places, start, end", [
    ("all", range(84), 0, 60), ("wifi-11", range(54, 71), 0, 60), ("wifi-11", range(54, 71), 10, 30),
    ("ble", (1, 2, 3, 25, 26, 27, 79, 80, 81), 0, 60), ("2440-2450", range(40, 51), 5, 15)])
def test_how_busy_the_shown_part_was(page, show, places, start, end):
    rec = recording(60, download=(20, 42), oven=(5, 18))
    mean, most = busy(rec, places, start, end)
    out = play(page(rec), 'return rec("busyof").words();',
               address=f"?show={show}" + (f"&from={start}&to={end}" if (start, end) != (0, 60)
                                          else ""))
    part = "" if (start, end) == (0, 60) else f" from 0:{start:02d} to 0:{end:02d}"
    assert out == f"busy in {mean} % of the looks{part}, in the busiest second {most} %"


@needs_node
def test_what_lies_under_the_pointer(page):
    rec = {**recording(60, oven=(5, 18)), "heard": [[1000 * s, 50 * s, None, 0] for s in range(61)]}
    out = play(page(rec), """
        mouse("pointermove", 50 + 10.05 / 60 * 526, y(2452)); const said = [rec("under").words(), rec("crossx").hidden, rec("crossy").hidden];
        mouse("pointermove", 50 + 40 / 60 * 526, 9e9); said.push(rec("under").words(), rec("crossy").hidden);
        mouse("pointerleave", 0, 0); said.push(rec("under").words(), rec("crossx").hidden);
        return said;""")
    assert out[0].startswith("0:10.0 (15:10:10), 2452 MHz, Wi-Fi channel 9: ")
    assert "Microwave oven (maybe)" in out[0] and "Wi-Fi, channel 6 (sure)" in out[0]
    assert "Wi-Fi heard: 5" in out[0] and out[1:3] == [False, False]
    assert out[3].startswith("0:40.0 (15:10:40). Wi-Fi heard: 2,0") and out[4] is True
    assert out[5:] == ["Shown: all of it, 1:00 minutes.", True]


# --------------------------------------------------------------------------- moving
@needs_node
def test_the_wheel_zooms_where_the_pointer_is_and_lets_the_page_go_on(page):
    out = play(page(recording(60)), """
        const x = 50 + 526 / 4, said = [part()];
        clock_ += 1000; window.on.wheel({ target: page, timeStamp: clock_ });             // begins beside the picture
        said.push(mouse("wheel", x, 200, { deltaY: -120, timeStamp: clock_ + 100 }), part()[0]);
        clock_ += 1000; for (let i = 0; i < 8; i++) { clock_ += 50; said.push(mouse("wheel", x, 200, { deltaY: -200 })); }
        const [a, b] = part().map(Number); said.push(Math.round((a + (b - a) / 4) * 10) / 10, b - a);
        for (let i = 0; i < 20; i++) { clock_ += 50; mouse("wheel", x, 200, { deltaY: 200 }); }
        clock_ += 50; said.push(mouse("wheel", x, 200, { deltaY: 200 }), part());          // all is shown: the page scrolls
        return said;""")
    assert out[0] == [None, None] and out[1:3] == [False, None]
    assert out[3:11] == [True] * 8 and abs(out[11] - 15) <= .1 and 2 < out[12] < 6
    assert out[13:] == [False, [None, None]]


@needs_node
def test_dragging_and_two_fingers(page):
    out = play(page(recording(60)), """
        const said = [], touch = (what, id, x) => mouse(what, x, 200, { pointerId: id, pointerType: "touch" });
        touch("pointerdown", 1, 150); touch("pointerdown", 2, 250); touch("pointermove", 2, 450); said.push(part());
        touch("pointerup", 2, 450); touch("pointermove", 1, 200); said.push(part()); touch("pointerup", 1, 200);
        touch("pointermove", 1, 300); said.push(part()); return said;""")
    (a, b), (c, d), after = [[float(v) for v in p] for p in out]
    assert abs((b - a) - 20) < .2                                  # three times as large
    assert abs((a + (150 - 50) / 526 * (b - a)) - 100 / 526 * 60) < .2       # the first one stays
    assert abs((d - c) - (b - a)) < .2 and c < a and after == [c, d]


@needs_node
def test_keys_and_buttons(page):
    out = play(page(recording(60)), """
        const said = [], key = (k, more) => { mouse("keydown", 0, 0, { key: k, ...more }); said.push(part()); };
        for (const k of ["+", "ArrowRight", "ArrowLeft", "End", "Home", "-", "0"]) key(k);
        key("+", { ctrlKey: true });                                    // the browser's own zoom stays
        ["in", "in", "right", "left", "out", "all"].forEach(b => { press(b); said.push(part()); });
        for (let i = 0; i < 12; i++) press("in"); said.push(part()); return said;""")
    none = [None, None]
    assert out[:8] == [["15.0", "45.0"], ["24.0", "54.0"], ["15.0", "45.0"], ["30.0", "60.0"],
                       ["0.0", "30.0"], none, none, none]
    assert out[8:14] == [["15.0", "45.0"], ["22.5", "37.5"], ["27.0", "42.0"], ["22.5", "37.5"],
                         ["15.0", "45.0"], none]
    assert out[14] == ["29.0", "31.0"]                             # two seconds at least


@needs_node
def test_the_small_picture_chooses_a_part(page):
    out = play(page(recording(60)), """
        const small = rec("small"), said = [], at_ = s => ({ clientX: 50 + s / 60 * 526, clientY: 5, button: 0, pointerId: 1 });
        said.push(rec("window").hidden);
        small.on.pointerdown(at_(20)); small.on.pointermove(at_(10)); small.on.pointerup(at_(10)); go(); said.push(part(), rec("window").hidden, rec("window").style.left);
        small.on.pointerdown(at_(40)); small.on.pointerup(at_(40)); go(); said.push(part()); return said;""")
    assert out[0] is True and out[1:3] == [["10.0", "20.0"], False]
    assert float(out[3].removesuffix("px")) == pytest.approx(LEFT + PLOT / 6)
    assert out[4] == ["35.0", "45.0"]


@needs_node
def test_a_range_along_the_mhz_and_out_of_the_lists(page):
    rec = recording(60, download=(20, 42))
    out = play(page(rec, study(rec)), """
        const said = [], show = () => window.location.searchParams.get("show");
        const a = y(2450), b = y(2430); mouse("pointerdown", 20, a); mouse("pointermove", 20, b); said.push(rec("under").words(), rec("pick").hidden); mouse("pointerup", 20, b);
        said.push(show(), rec("pick").hidden);
        const list = page.querySelectorAll(".rec-at"), event = list.find(n => n.dataset.ms), place = list.find(n => !n.dataset.ms && n.dataset.show.startsWith("2453"));
        event.click(); go(); said.push(part(), document.getElementById("rec-picture").shown); place.click(); go(); said.push(show()); return said;""")
    assert out == ["2430 to 2450 MHz", False, "2430-2450", True, ["10.0", "40.0"], True,
                   "2453-2471"]


@needs_node
def test_a_mark_says_what_changed_and_only_where_it_is_shown(page):
    rec = recording(60, download=(20, 42), oven=(5, 18))
    out = play(page(rec, study(rec)), """
        const marks = rec("marks").children, said = [marks.length, marks[0].style.left, marks[0].attrs["aria-label"]];
        marks[0].click(); said.push(rec("under").words()); press("in"); press("in"); said.push(marks.map(m => m.hidden));
        return said;""")
    assert out[0] == 2 and float(out[1].removesuffix("px")) == pytest.approx(LEFT + PLOT / 3)
    assert out[2] == "0:20: Much busier from here on: 2453 to 2471 MHz."
    assert out[3] == "0:20 (15:10:20): Much busier from here on: 2453 to 2471 MHz."
    assert out[4] == [True, True]                                  # 22 to 37 is shown


@needs_node
def test_an_address_with_nonsense_shows_all_of_it(page):
    html = page(recording(60))
    for address in ("?show=x&from=a&to=b", "?from=50&to=10", "?from=-5&to=9e9", "?from=1e999&to=5"):
        assert play(html, "return [part(), rec('busy').words()];", address=address)[1] == \
            "The whole band:"


# --------------------------------------------------------------------------- how much work it is
@needs_node
def test_it_is_drawn_with_a_few_images_and_no_box_for_each_place(page):
    rec = recording(150, each=.05, download=(100, 120))
    assert len(rec["rows"]) == 3_000
    out = play(page(rec), """
        const count = () => [g.boxes.filter(b => typeof b[4] === "function").length, g.boxes.length], said = [count()];
        for (let i = 0; i < 8; i++) { press("in"); said.push(count()); } return said;""")
    assert all(images <= 3 and boxes < 40 for images, boxes in out)


# --------------------------------------------------------------------------- the rest of the page
@needs_node
def test_it_waits_for_the_study_and_loads_itself_again(page):
    out = play(page(recording(6)), """
        let loads = 0; world.location.reload = () => loads++; const said = [every.length > 0];
        const tell = async state => { answer = { parts: { air: { recordings: [{ id: D.id, state }] } } }; asked = []; pass(4000); await settle(); said.push(loads); };
        await tell("studying"); await tell("ready"); return said;""", id=ONE)
    assert out == [True, 0, 1]


@needs_node
def test_renaming_and_deleting_with_two_presses(page):
    out = play(page(recording(6), study(recording(6))), """
        let loads = 0; world.location.reload = () => loads++;
        const form = document.getElementById("rec-rename"), remove = document.getElementById("rec-delete"), told = document.getElementById("rec-told"), said = [];
        form.querySelector("input").value = " Oven "; form.on.submit({ preventDefault() {} }); await settle(); said.push(asked.at(-1), loads);
        remove.click(); said.push(asked.length, remove.words()); later(5000); said.push(remove.words());
        remove.click(); answer = { ok: false, words: "It is still being saved." }; remove.click(); await settle(); said.push(asked.at(-1), told.words(), world.location.href);
        remove.click(); answer = { ok: true }; remove.click(); await settle(); said.push(told.words(), world.location.href); return said;""")
    assert out == [["record_rename", {"id": ONE, "name": "Oven"}], 1, 1, "Really delete it?",
                   "Delete this recording", ["record_delete", {"id": ONE}],
                   "It is still being saved.", None, "", "/radio#radio-air"]


@needs_node
def test_hostile_contents_break_nothing(page):
    names = [{"kind": "wifi", "name": EVIL, "short": EVIL, "sure": "maybe", "from_ms": 0,
              "to_ms": 5000, "lo": 2410, "hi": 2420}]
    rec = {**recording(6), "names": names, "fast": 0}
    found = study(rec, events=[{"ms": EVIL, "words": 5}, None, {"ms": 1e300, "words": EVIL},
                               {"ms": 100, "words": EVIL}], busy=EVIL, names=EVIL)
    out = play(page(rec, found), """
        mouse("pointermove", 100, y(2440)); press("in");
        return [page.all().filter(n => n.tag === "img" && n.className !== "rec-image").length, rec("marks").children.length, rec("under").words().length > 5];""")
    assert out == [0, 2, True]


@needs_node
def test_a_picture_on_a_read_only_page_can_be_moved_as_well(page):
    out = play(page(recording(6), readonly=True), """
        press("in"); return [part(), !!document.getElementById("rec-rename"), asked.length];""")
    assert out == [["1.5", "4.5"], False, 0]
